// SPDX-License-Identifier: Apache-2.0

//! SecretVM PoC policy engine support (Nebius PoC, plan task K1).
//!
//! The stock auth webhook receives `BootInfo`, which has no individual
//! measurement registers and no platform data. The PoC policy engine needs
//! them to check the image, the guest platform and the host platform, so the
//! KMS extracts them from the verified quote and sends them as `tdx`.

use anyhow::{bail, Context, Result};
use dcap_qvl::quote::{Quote, Report, TDReport10};
use ra_tls::attestation::VerifiedAttestation;
use serde::{Deserialize, Serialize};
use serde_human_bytes as hex_bytes;

/// RTMR3 events written by the SecretVM initramfs (`dstack-util`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Rtmr3Events {
    #[serde(with = "hex_bytes")]
    pub app_id: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub compose_hash: Vec<u8>,
    /// `os-image-hash` event payload: the rootfs hash measured by the guest.
    /// Unlike `BootInfo.osImageHash`, this does not come from the host-supplied
    /// `vm_config`.
    #[serde(with = "hex_bytes")]
    pub os_image_hash: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub instance_id: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub docker_files_hash: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub key_provider: Vec<u8>,
    /// Names of all events in order, including ones the policy does not use.
    pub names: Vec<String>,
}

/// The TCB level in the PCK certificate (Intel SGX extension).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PckTcb {
    /// The 16 platform TCB component SVNs (CPUSVN).
    pub components: Vec<u8>,
    pub pcesvn: u16,
}

/// Every TDX field the PoC policy checks or logs (plan 2.2 step 5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TdxEvidence {
    // TD report
    #[serde(with = "hex_bytes")]
    pub mr_td: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub rtmr0: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub rtmr1: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub rtmr2: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub rtmr3: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub td_attributes: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub xfam: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub mr_config_id: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub mr_owner: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub mr_owner_config: Vec<u8>,
    // TDX module
    #[serde(with = "hex_bytes")]
    pub mr_seam: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub mr_signer_seam: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub seam_attributes: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub tee_tcb_svn: Vec<u8>,
    /// Only in TD 1.5 reports; empty otherwise.
    #[serde(with = "hex_bytes")]
    pub tee_tcb_svn2: Vec<u8>,
    // Quote header (QE and PCE, logged only)
    pub qe_svn: u16,
    pub pce_svn: u16,
    // PCK certificate
    #[serde(with = "hex_bytes")]
    pub fmspc: Vec<u8>,
    pub pck_tcb: PckTcb,
    // Appraisal by dcap-qvl
    pub tcb_status: String,
    pub advisory_ids: Vec<String>,
    pub platform_tcb_status: String,
    pub qe_tcb_status: String,
    /// sha256 of the PPID, same as `BootInfo.deviceId`.
    #[serde(with = "hex_bytes")]
    pub device_id: Vec<u8>,
    pub rtmr3_events: Rtmr3Events,
}

fn status_str<T: Serialize + std::fmt::Debug>(status: &T) -> String {
    match serde_json::to_value(status) {
        Ok(serde_json::Value::String(s)) => s,
        _ => format!("{status:?}"),
    }
}

impl TdxEvidence {
    /// Extract the evidence from an attestation that has already been verified
    /// (DCAP signature chain, collateral, RTMR3 replay).
    pub fn from_attestation(att: &VerifiedAttestation) -> Result<Self> {
        let verified = att.report.tdx_report().context("not a TDX attestation")?;
        let quote = att
            .decode_tdx_quote()
            .context("failed to decode TDX quote")?;
        let mut evidence = Self::from_quote(&quote)?;
        evidence.tcb_status = verified.status.clone();
        evidence.advisory_ids = verified.advisory_ids.clone();
        evidence.platform_tcb_status = status_str(&verified.platform_status.status);
        evidence.qe_tcb_status = status_str(&verified.qe_status.status);
        evidence.device_id = sha2_256(&verified.ppid);
        evidence.rtmr3_events = Rtmr3Events::from_events(
            att.runtime_events
                .iter()
                .map(|e| (e.event.as_str(), &e.payload[..])),
        );
        Ok(evidence)
    }

    /// Fields that come from the quote bytes alone. Appraisal results and
    /// RTMR3 events are left empty.
    pub fn from_quote(quote: &Quote) -> Result<Self> {
        let (td, tee_tcb_svn2): (&TDReport10, Vec<u8>) = match &quote.report {
            Report::TD10(r) => (r, Vec::new()),
            Report::TD15(r) => (&r.base, r.tee_tcb_svn2.to_vec()),
            Report::SgxEnclave(_) => bail!("SGX quote, expected TDX"),
        };
        let pem = quote
            .raw_cert_chain()
            .context("quote has no PCK certificate chain")?;
        let pck = dcap_qvl::intel::parse_pck_extension_from_pem(pem)
            .context("failed to parse the PCK certificate")?;
        Ok(Self {
            mr_td: td.mr_td.to_vec(),
            rtmr0: td.rt_mr0.to_vec(),
            rtmr1: td.rt_mr1.to_vec(),
            rtmr2: td.rt_mr2.to_vec(),
            rtmr3: td.rt_mr3.to_vec(),
            td_attributes: td.td_attributes.to_vec(),
            xfam: td.xfam.to_vec(),
            mr_config_id: td.mr_config_id.to_vec(),
            mr_owner: td.mr_owner.to_vec(),
            mr_owner_config: td.mr_owner_config.to_vec(),
            mr_seam: td.mr_seam.to_vec(),
            mr_signer_seam: td.mr_signer_seam.to_vec(),
            seam_attributes: td.seam_attributes.to_vec(),
            tee_tcb_svn: td.tee_tcb_svn.to_vec(),
            tee_tcb_svn2,
            qe_svn: quote.header.qe_svn,
            pce_svn: quote.header.pce_svn,
            fmspc: pck.fmspc.to_vec(),
            pck_tcb: PckTcb {
                components: pck.cpu_svn.to_vec(),
                pcesvn: pck.pce_svn,
            },
            tcb_status: String::new(),
            advisory_ids: Vec::new(),
            platform_tcb_status: String::new(),
            qe_tcb_status: String::new(),
            device_id: sha2_256(&pck.ppid),
            rtmr3_events: Rtmr3Events::default(),
        })
    }
}

impl Rtmr3Events {
    /// Same lookup rule as `Attestation::find_event`: the first event with the
    /// name, ignoring everything after `system-ready`.
    pub fn from_events<'a>(events: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Self {
        let mut out = Self::default();
        let mut sealed = false;
        for (name, payload) in events {
            out.names.push(name.to_string());
            if sealed {
                continue;
            }
            let slot = match name {
                "system-ready" => {
                    sealed = true;
                    continue;
                }
                "app-id" => &mut out.app_id,
                "compose-hash" => &mut out.compose_hash,
                "os-image-hash" => &mut out.os_image_hash,
                "instance-id" => &mut out.instance_id,
                "docker-files-hash" => &mut out.docker_files_hash,
                "key-provider" => &mut out.key_provider,
                _ => continue,
            };
            if slot.is_empty() {
                *slot = payload.to_vec();
            }
        }
        out
    }
}

fn sha2_256(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(data).to_vec()
}

/// Extended response of the PoC policy engine (plan task A4). Every field the
/// decision log needs is required: a response without them is a deny.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyDecision {
    pub policy_contract: String,
    pub policy_version: u64,
    pub policy_block: u64,
    pub policy_hash: String,
    /// check name -> "pass" | "fail" | "skip"
    pub checks: std::collections::BTreeMap<String, String>,
    pub reasons: Vec<String>,
    /// Verified GPU claims (model, driver, VBIOS, UEID per GPU), when the
    /// request carried GPU evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<serde_json::Value>,
    /// Policy and DstackKms events up to `policy_block` that concern this app
    /// (plus KMS-wide ones), each with a unique `id`. Logged as separate
    /// `policy-change` entries, not inside the decision.
    #[serde(default, skip_serializing)]
    pub changes: Vec<serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUOTE: &[u8] = include_bytes!("../../../ra-tls/assets/tdx_quote");

    #[test]
    fn policy_changes_are_read_but_not_put_in_the_decision() {
        let p: PolicyDecision = serde_json::from_value(serde_json::json!({
            "policyContract": "0x01", "policyVersion": 2, "policyBlock": 9,
            "policyHash": "0x02", "checks": {}, "reasons": [],
            "changes": [{"id": "0xaa:0", "event": "Approved"}]
        }))
        .unwrap();
        assert_eq!(p.changes.len(), 1);
        let logged = crate::decision_log::fields(&p);
        assert!(!logged.contains_key("changes"));
        assert_eq!(logged["policyVersion"], 2);
    }

    /// Raw offsets in a TDX v4 quote: 48-byte header, then the TD report.
    fn raw(off: usize, len: usize) -> Vec<u8> {
        QUOTE[48 + off..48 + off + len].to_vec()
    }

    #[test]
    fn evidence_fields_come_from_the_right_offsets() {
        let quote = Quote::parse(QUOTE).unwrap();
        let ev = TdxEvidence::from_quote(&quote).unwrap();
        // TD report layout (Intel TDX DCAP Quote Generation Library, A.3.2)
        assert_eq!(ev.tee_tcb_svn, raw(0, 16));
        assert_eq!(ev.mr_seam, raw(16, 48));
        assert_eq!(ev.mr_signer_seam, raw(64, 48));
        assert_eq!(ev.seam_attributes, raw(112, 8));
        assert_eq!(ev.td_attributes, raw(120, 8));
        assert_eq!(ev.xfam, raw(128, 8));
        assert_eq!(ev.mr_td, raw(136, 48));
        assert_eq!(ev.mr_config_id, raw(184, 48));
        assert_eq!(ev.mr_owner, raw(232, 48));
        assert_eq!(ev.mr_owner_config, raw(280, 48));
        assert_eq!(ev.rtmr0, raw(328, 48));
        assert_eq!(ev.rtmr1, raw(376, 48));
        assert_eq!(ev.rtmr2, raw(424, 48));
        assert_eq!(ev.rtmr3, raw(472, 48));
        // header: qe_svn at 8, pce_svn at 10
        assert_eq!(ev.qe_svn, u16::from_le_bytes([QUOTE[8], QUOTE[9]]));
        assert_eq!(ev.pce_svn, u16::from_le_bytes([QUOTE[10], QUOTE[11]]));
        // PCK certificate
        assert_eq!(ev.fmspc, quote.fmspc().unwrap().to_vec());
        assert_eq!(ev.pck_tcb.components.len(), 16);
        assert_eq!(ev.device_id.len(), 32);
        assert!(ev.tee_tcb_svn2.is_empty() || ev.tee_tcb_svn2.len() == 16);
    }

    /// A quote from a running SecretVM (green-silkworm on ovh2, v0.0.35 small
    /// prod, KMS=dstack), fetched from its public /cpu endpoint on 2026-12-02.
    /// Expected values are from `secretvm-verify --raw`, an independent parser.
    const SILKWORM_HEX: &str = include_str!("fixtures/green-silkworm-tdx-quote.hex");

    #[test]
    fn real_secretvm_quote_matches_secretvm_verify() {
        let bytes = hex::decode(SILKWORM_HEX.trim()).unwrap();
        let quote = Quote::parse(&bytes).unwrap();
        let ev = TdxEvidence::from_quote(&quote).unwrap();
        let h = |v: &[u8]| hex::encode(v);
        assert_eq!(h(&ev.mr_td), "ba87a347454466680bfd267446df89d8117c04ea9f28234dd3d84e1a8a957d5adaf02d4aa88433b559fb13bd40f0109e");
        assert_eq!(h(&ev.rtmr0), "671800f0b5fefa5ca79b63bde0ee0e55f38944cedfa69282ac014a9fc5f6a4a19b0cdfe33661012b3390d2aecb8e486a");
        assert_eq!(h(&ev.rtmr1), "f019bdd985d30a1f3059912583f8fd82af19c6e3d6b4fffb676b6d8e8fab27e03c1107adc3308b43ce069b58cd8ab536");
        assert_eq!(h(&ev.rtmr2), "adcefa80dcb1298728dc2e8e3dc8513f28b42744736f1575de22ffc6bdd6ebc92db2e95b4555630756dd9889eb89c321");
        assert_eq!(h(&ev.rtmr3), "83a27123112db62287d5048df0f47ba80d84599b4221917a7c7fce93b8dd38a2aa9c3b7c3a88d958724fc6cc16e98404");
        assert_eq!(h(&ev.mr_seam), "346bc77a1846cac214dd2e8edeb9ee4349449d6c3f9ff2c52149a634c27b7fd1bd314c2ef6b973eeebd55742952531a1");
        assert_eq!(h(&ev.tee_tcb_svn), "0e010400000000000000000000000000");
        assert_eq!(h(&ev.td_attributes), "0000001000000000");
        assert_eq!(h(&ev.xfam), "e702060000000000");
        assert_eq!(h(&ev.fmspc), "b0c06f000000");
        assert_eq!(ev.mr_config_id, vec![0; 48]);
        assert_eq!(ev.mr_owner, vec![0; 48]);
        assert_eq!(ev.mr_owner_config, vec![0; 48]);
        // Intel-signed production TDX module.
        assert_eq!(ev.mr_signer_seam, vec![0; 48]);
        assert_eq!(ev.seam_attributes, vec![0; 8]);
        assert_eq!((ev.qe_svn, ev.pce_svn), (0, 0));
        // PCK TCB level, cross-checked with `openssl asn1parse` of the PCK
        // certificate (SGX extension 1.2.840.113741.1.13.1.2.{1..16,17}).
        assert_eq!(
            ev.pck_tcb.components,
            [4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(ev.pck_tcb.pcesvn, 11);
        assert_eq!(ev.device_id.len(), 32);
    }

    #[test]
    fn evidence_serializes_as_camel_case_hex() {
        let quote = Quote::parse(QUOTE).unwrap();
        let ev = TdxEvidence::from_quote(&quote).unwrap();
        let v = serde_json::to_value(&ev).unwrap();
        assert_eq!(v["mrTd"].as_str().unwrap(), hex::encode(&ev.mr_td));
        assert_eq!(v["pckTcb"]["components"].as_array().unwrap().len(), 16);
        assert!(v["rtmr3Events"]["osImageHash"].is_string());
        let back: TdxEvidence = serde_json::from_value(v).unwrap();
        assert_eq!(back, ev);
    }

    #[test]
    fn events_take_first_and_stop_at_system_ready() {
        let ev = Rtmr3Events::from_events([
            ("app-id", &[1u8, 2][..]),
            ("compose-hash", &[3u8][..]),
            ("os-image-hash", &[4u8][..]),
            ("compose-hash", &[9u8][..]),
            ("system-ready", &[][..]),
            ("docker-files-hash", &[5u8][..]),
        ]);
        assert_eq!(ev.app_id, vec![1, 2]);
        assert_eq!(ev.compose_hash, vec![3]);
        assert_eq!(ev.os_image_hash, vec![4]);
        assert!(ev.docker_files_hash.is_empty());
        assert_eq!(ev.names.len(), 6);
    }
}
