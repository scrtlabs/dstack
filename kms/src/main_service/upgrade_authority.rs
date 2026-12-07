// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use super::secretvm_policy::{PolicyDecision, TdxEvidence};
use crate::config::{AuthApi, KmsConfig, SecretvmPolicy, Webhook};
use anyhow::{bail, Context, Result};
use dstack_guest_agent_rpc::{
    dstack_guest_client::DstackGuestClient, AttestResponse, RawQuoteArgs,
};
use http_client::prpc::PrpcClient;
use ra_tls::attestation::AttestationMode;
use ra_tls::attestation::VerifiedAttestation;
use ra_tls::attestation::VersionedAttestation;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_human_bytes as hex_bytes;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BootInfo {
    pub attestation_mode: AttestationMode,
    #[serde(with = "hex_bytes")]
    pub mr_aggregated: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub os_image_hash: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub mr_system: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub app_id: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub compose_hash: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub instance_id: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub device_id: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub key_provider_info: Vec<u8>,
    pub tcb_status: String,
    pub advisory_ids: Vec<String>,
    /// Extended TDX evidence for the SecretVM policy engine. Stock webhooks
    /// ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdx: Option<TdxEvidence>,
    /// Why `tdx` could not be extracted, if it could not.
    #[serde(skip)]
    pub tdx_error: Option<String>,
    /// GPU evidence from GetAppKey, for the SecretVM policy engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<GpuEvidence>,
}

/// The guest's GPU evidence and the nonce it must carry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GpuEvidence {
    /// sha256("secretvm-gpu-nonce:" || SPKI of the verified client cert).
    #[serde(with = "hex_bytes")]
    pub expected_nonce: Vec<u8>,
    /// The NRAS request JSON exactly as the guest sent it.
    pub evidence: String,
}

impl GpuEvidence {
    pub const NONCE_TAG: &'static [u8] = b"secretvm-gpu-nonce:";

    pub fn expected_nonce(client_spki_der: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(Self::NONCE_TAG);
        h.update(client_spki_der);
        h.finalize().to_vec()
    }

    /// None when the guest sent no evidence. Evidence without a verified
    /// client key cannot be bound to the request and is an error.
    pub fn from_request(evidence: &str, client_spki_der: Option<&[u8]>) -> Result<Option<Self>> {
        if evidence.is_empty() {
            return Ok(None);
        }
        let Some(spki) = client_spki_der else {
            bail!("GPU evidence without an attested client certificate");
        };
        Ok(Some(Self {
            expected_nonce: Self::expected_nonce(spki),
            evidence: evidence.to_string(),
        }))
    }
}

pub(crate) fn build_boot_info(
    att: &VerifiedAttestation,
    use_boottime_mr: bool,
    vm_config_str: &str,
) -> Result<BootInfo> {
    let tcb_status;
    let advisory_ids;
    match att.report.tdx_report() {
        Some(report) => {
            tcb_status = report.status.clone();
            advisory_ids = report.advisory_ids.clone();
        }
        None => {
            tcb_status = "".to_string();
            advisory_ids = Vec::new();
        }
    };
    let app_info = att.decode_app_info_ex(use_boottime_mr, vm_config_str)?;
    let (tdx, tdx_error) = if att.report.tdx_report().is_some() {
        match TdxEvidence::from_attestation(att) {
            Ok(evidence) => (Some(evidence), None),
            Err(err) => (None, Some(format!("{err:#}"))),
        }
    } else {
        (None, Some("not a TDX attestation".to_string()))
    };
    Ok(BootInfo {
        attestation_mode: att.quote.mode(),
        mr_aggregated: app_info.mr_aggregated.to_vec(),
        os_image_hash: app_info.os_image_hash,
        mr_system: app_info.mr_system.to_vec(),
        app_id: app_info.app_id,
        compose_hash: app_info.compose_hash,
        instance_id: app_info.instance_id,
        device_id: app_info.device_id,
        key_provider_info: app_info.key_provider_info,
        tcb_status,
        advisory_ids,
        tdx,
        tdx_error,
        gpu: None,
    })
}

pub(crate) async fn local_kms_boot_info(pccs_url: Option<&str>) -> Result<BootInfo> {
    let response = app_attest(pad64([0u8; 32]))
        .await
        .context("Failed to get local KMS attestation")?;
    let attestation = VersionedAttestation::from_scale(&response.attestation)
        .context("Failed to decode local KMS attestation")?
        .into_inner();
    let verified = attestation
        .verify(pccs_url)
        .await
        .context("Failed to verify local KMS attestation")?;
    build_boot_info(&verified, false, "")
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BootResponse {
    pub is_allowed: bool,
    pub gateway_app_id: String,
    pub reason: String,
    /// Present only in SecretVM policy engine responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyDecision>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuthApiInfoResponse {
    pub status: String,
    pub kms_contract_addr: String,
    pub gateway_app_id: String,
    pub chain_id: u64,
    pub app_implementation: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GetInfoResponse {
    pub is_dev: bool,
    pub gateway_app_id: Option<String>,
    pub kms_contract_address: Option<String>,
    pub chain_id: Option<u64>,
    pub app_implementation: Option<String>,
}

async fn http_get<R: DeserializeOwned>(url: &str) -> Result<R> {
    send_request(reqwest::Client::new().get(url), url).await
}

async fn http_post<R: DeserializeOwned>(url: &str, body: &impl Serialize) -> Result<R> {
    send_request(reqwest::Client::new().post(url).json(body), url).await
}

async fn http_post_with_timeout<R: DeserializeOwned>(
    url: &str,
    body: &impl Serialize,
    timeout: std::time::Duration,
) -> Result<R> {
    let req = reqwest::Client::new().post(url).timeout(timeout).json(body);
    send_request(req, url).await
}

fn deny(reason: String) -> BootResponse {
    BootResponse {
        is_allowed: false,
        gateway_app_id: String::new(),
        reason,
        policy: None,
    }
}

async fn send_request<R: DeserializeOwned>(req: reqwest::RequestBuilder, url: &str) -> Result<R> {
    static USER_AGENT: &str = concat!("dstack-kms/", env!("CARGO_PKG_VERSION"));
    let response = req.header("User-Agent", USER_AGENT).send().await?;
    let status = response.status();
    let body = response.text().await?;
    let short_body = &body[..body.len().min(512)];
    if !status.is_success() {
        bail!("auth api {url} returned {status}: {short_body}");
    }
    serde_json::from_str(&body).with_context(|| {
        format!("failed to decode response from {url}, status={status}, body={short_body}")
    })
}

impl AuthApi {
    pub async fn is_app_allowed(&self, boot_info: &BootInfo, is_kms: bool) -> Result<BootResponse> {
        match self {
            AuthApi::Dev { dev } => Ok(BootResponse {
                is_allowed: true,
                reason: "".to_string(),
                gateway_app_id: dev.gateway_app_id.clone(),
                policy: None,
            }),
            AuthApi::Webhook { webhook } => {
                let path = if is_kms {
                    "bootAuth/kms"
                } else {
                    "bootAuth/app"
                };
                let url = url_join(&webhook.url, path);
                http_post(&url, &boot_info).await
            }
            AuthApi::SecretvmPolicy { secretvm_policy } => {
                let cfg = secretvm_policy;
                if is_kms {
                    // KMS replication and self checks stay on DstackKms.
                    let url = url_join(&cfg.url, "bootAuth/kms");
                    return http_post_with_timeout(&url, &boot_info, cfg.timeout).await;
                }
                if boot_info.tdx.is_none() {
                    let why = boot_info.tdx_error.as_deref().unwrap_or("missing");
                    return Ok(deny(format!(
                        "cpu.evidence: TDX evidence unavailable: {why}"
                    )));
                }
                let url = url_join(&cfg.url, "secretvm/bootAuth/app");
                let response: BootResponse =
                    http_post_with_timeout(&url, &boot_info, cfg.timeout).await?;
                check_policy_response(response)
            }
        }
    }

    pub async fn get_info(&self) -> Result<GetInfoResponse> {
        match self {
            AuthApi::Dev { dev } => Ok(GetInfoResponse {
                is_dev: true,
                kms_contract_address: None,
                gateway_app_id: Some(dev.gateway_app_id.clone()),
                chain_id: None,
                app_implementation: None,
            }),
            AuthApi::Webhook {
                webhook: Webhook { url },
            }
            | AuthApi::SecretvmPolicy {
                secretvm_policy: SecretvmPolicy { url, .. },
            } => {
                let info: AuthApiInfoResponse = http_get(url).await?;
                Ok(GetInfoResponse {
                    is_dev: false,
                    kms_contract_address: Some(info.kms_contract_addr.clone()),
                    chain_id: Some(info.chain_id),
                    gateway_app_id: Some(info.gateway_app_id.clone()),
                    app_implementation: Some(info.app_implementation.clone()),
                })
            }
        }
    }
}

/// Fail closed: an allow must carry the full decision record, otherwise the
/// decision cannot be logged and is turned into a deny.
fn check_policy_response(response: BootResponse) -> Result<BootResponse> {
    if !response.is_allowed {
        return Ok(response);
    }
    match &response.policy {
        Some(p) if !p.checks.is_empty() && p.checks.values().all(|r| r != "fail") => Ok(response),
        Some(_) => Ok(deny(
            "policy engine allowed with no checks or with failed checks".to_string(),
        )),
        None => Ok(deny(
            "policy engine response has no decision record".to_string(),
        )),
    }
}

fn url_join(url: &str, path: &str) -> String {
    let mut url = url.to_string();
    if !url.ends_with('/') {
        url.push('/');
    }
    url.push_str(path);
    url
}

pub(crate) fn dstack_client() -> DstackGuestClient<PrpcClient> {
    let address = dstack_types::dstack_agent_address();
    let http_client = PrpcClient::new(address);
    DstackGuestClient::new(http_client)
}

pub(crate) async fn app_attest(report_data: Vec<u8>) -> Result<AttestResponse> {
    dstack_client().attest(RawQuoteArgs { report_data }).await
}

pub(crate) fn pad64(hash: [u8; 32]) -> Vec<u8> {
    let mut padded = Vec::with_capacity(64);
    padded.extend_from_slice(&hash);
    padded.resize(64, 0);
    padded
}

pub(crate) async fn ensure_self_kms_allowed(cfg: &KmsConfig) -> Result<()> {
    let boot_info = local_kms_boot_info(cfg.pccs_url.as_deref())
        .await
        .context("failed to build local KMS boot info")?;
    let response = cfg
        .auth_api
        .is_app_allowed(&boot_info, true)
        .await
        .context("failed to call KMS auth check")?;
    if !response.is_allowed {
        bail!("boot denied: {}", response.reason);
    }
    Ok(())
}

pub(crate) async fn ensure_kms_allowed(
    cfg: &KmsConfig,
    attestation: &VerifiedAttestation,
) -> Result<()> {
    let mut boot_info = build_boot_info(attestation, false, "")
        .context("failed to build KMS boot info from attestation")?;
    // Workaround: old source KMS instances use the legacy cert format (separate TDX_QUOTE +
    // EVENT_LOG OIDs) which lacks vm_config, resulting in an empty os_image_hash.
    // Fill it from the local KMS's own value. This is safe because mrAggregated already
    // validates OS image integrity transitively through the RTMR measurement chain.
    // TODO: remove once all source KMS instances use the unified PHALA_RATLS_ATTESTATION format.
    if boot_info.os_image_hash.is_empty() {
        let local_info = local_kms_boot_info(cfg.pccs_url.as_deref())
            .await
            .context("failed to get local KMS boot info for os_image_hash fallback")?;
        boot_info.os_image_hash = local_info.os_image_hash;
    }
    let response = cfg
        .auth_api
        .is_app_allowed(&boot_info, true)
        .await
        .context("failed to call KMS auth check")?;
    if !response.is_allowed {
        bail!("boot denied: {}", response.reason);
    }
    Ok(())
}

#[cfg(test)]
mod secretvm_policy_tests {
    //! K4: the SecretVM policy path fails closed.
    use super::*;
    use crate::config::SecretvmPolicy;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn boot_info(with_tdx: bool) -> BootInfo {
        let quote =
            dcap_qvl::quote::Quote::parse(include_bytes!("../../../ra-tls/assets/tdx_quote"))
                .unwrap();
        BootInfo {
            attestation_mode: AttestationMode::DstackTdx,
            mr_aggregated: vec![0; 32],
            os_image_hash: vec![0; 32],
            mr_system: vec![0; 32],
            app_id: vec![0; 20],
            compose_hash: vec![0; 32],
            instance_id: vec![0; 20],
            device_id: vec![0; 32],
            key_provider_info: vec![],
            tcb_status: "UpToDate".into(),
            advisory_ids: vec![],
            tdx: with_tdx.then(|| TdxEvidence::from_quote(&quote).unwrap()),
            tdx_error: (!with_tdx).then(|| "no PCK certificate".to_string()),
            gpu: None,
        }
    }

    #[test]
    fn gpu_nonce_is_bound_to_the_client_key() {
        // Same as the guest: sha256("secretvm-gpu-nonce:" || SPKI DER).
        // printf 'secretvm-gpu-nonce:\x01\x02\x03' | sha256sum
        let n = GpuEvidence::expected_nonce(&[1, 2, 3]);
        assert_eq!(
            hex::encode(&n),
            "a4aff858935ade357c8444f16e32a94191e376fc766774fce812c21e718d1cf2"
        );
        assert_ne!(n, GpuEvidence::expected_nonce(&[1, 2, 4]));
    }

    #[test]
    fn gpu_evidence_needs_an_attested_client_key() {
        assert!(GpuEvidence::from_request("", None).unwrap().is_none());
        assert!(GpuEvidence::from_request("{}", None).is_err());
        let g = GpuEvidence::from_request("{\"nonce\":\"x\"}", Some(&[1, 2, 3]))
            .unwrap()
            .unwrap();
        assert_eq!(g.expected_nonce, GpuEvidence::expected_nonce(&[1, 2, 3]));
    }

    #[test]
    fn gpu_field_reaches_the_policy_engine_only_when_present() {
        let mut b = boot_info(true);
        let v = serde_json::to_value(&b).unwrap();
        assert!(v.get("gpu").is_none());
        b.gpu = GpuEvidence::from_request("{}", Some(&[9])).unwrap();
        let v = serde_json::to_value(&b).unwrap();
        assert_eq!(v["gpu"]["evidence"], "{}");
        assert_eq!(
            v["gpu"]["expectedNonce"],
            hex::encode(GpuEvidence::expected_nonce(&[9]))
        );
    }

    /// One-shot HTTP server answering every request with `status` and `body`,
    /// optionally after `delay`. Returns the base URL and the paths it saw.
    async fn serve(
        status: u16,
        body: &'static str,
        delay: Duration,
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 1 << 20];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                let _ = tx.send(path);
                tokio::time::sleep(delay).await;
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (url, rx)
    }

    fn api(url: String, timeout: Duration) -> AuthApi {
        AuthApi::SecretvmPolicy {
            secretvm_policy: SecretvmPolicy { url, timeout },
        }
    }

    const FULL_ALLOW: &str = r#"{"isAllowed":true,"gatewayAppId":"","reason":"",
        "policy":{"policyContract":"0x1","policyVersion":3,"policyBlock":10,"policyHash":"0xab",
        "checks":{"cpu.image":"pass","app.compose":"pass"},"reasons":[]}}"#;

    #[tokio::test]
    async fn allow_with_full_record_is_allowed_and_uses_the_secretvm_path() {
        let (url, mut seen) = serve(200, FULL_ALLOW, Duration::ZERO).await;
        let r = api(url, Duration::from_secs(5))
            .is_app_allowed(&boot_info(true), false)
            .await
            .unwrap();
        assert!(r.is_allowed);
        assert_eq!(r.policy.unwrap().policy_version, 3);
        assert_eq!(seen.recv().await.unwrap(), "/secretvm/bootAuth/app");
    }

    #[tokio::test]
    async fn missing_tdx_evidence_is_denied_without_calling_the_engine() {
        let (url, mut seen) = serve(200, FULL_ALLOW, Duration::ZERO).await;
        let r = api(url, Duration::from_secs(5))
            .is_app_allowed(&boot_info(false), false)
            .await
            .unwrap();
        assert!(!r.is_allowed);
        assert!(r.reason.contains("no PCK certificate"), "{}", r.reason);
        assert!(seen.try_recv().is_err());
    }

    #[tokio::test]
    async fn allow_without_decision_record_is_denied() {
        let (url, _) = serve(
            200,
            r#"{"isAllowed":true,"gatewayAppId":"","reason":""}"#,
            Duration::ZERO,
        )
        .await;
        let r = api(url, Duration::from_secs(5))
            .is_app_allowed(&boot_info(true), false)
            .await
            .unwrap();
        assert!(!r.is_allowed);
    }

    #[tokio::test]
    async fn allow_with_a_failed_check_is_denied() {
        let body = r#"{"isAllowed":true,"gatewayAppId":"","reason":"","policy":{"policyContract":"0x1",
            "policyVersion":1,"policyBlock":1,"policyHash":"0x","checks":{"cpu.image":"fail"},"reasons":[]}}"#;
        let (url, _) = serve(200, body, Duration::ZERO).await;
        let r = api(url, Duration::from_secs(5))
            .is_app_allowed(&boot_info(true), false)
            .await
            .unwrap();
        assert!(!r.is_allowed);
    }

    #[tokio::test]
    async fn engine_errors_are_errors() {
        // Each of these must not produce an allow. `is_app_allowed` returns
        // Err, which `get_app_key` turns into a refusal.
        let cases: [(u16, &'static str, Duration); 3] = [
            (500, r#"{"error":"boom"}"#, Duration::ZERO),
            (200, "not json", Duration::ZERO),
            (200, FULL_ALLOW, Duration::from_secs(3)),
        ];
        for (status, body, delay) in cases {
            let (url, _) = serve(status, body, delay).await;
            let r = api(url, Duration::from_secs(1))
                .is_app_allowed(&boot_info(true), false)
                .await;
            assert!(r.is_err(), "status={status} body={body} delay={delay:?}");
        }
        // Nothing listening.
        let r = api("http://127.0.0.1:1".into(), Duration::from_secs(1))
            .is_app_allowed(&boot_info(true), false)
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn kms_self_check_goes_to_the_stock_path() {
        let (url, mut seen) = serve(
            200,
            r#"{"isAllowed":true,"gatewayAppId":"","reason":""}"#,
            Duration::ZERO,
        )
        .await;
        let r = api(url, Duration::from_secs(5))
            .is_app_allowed(&boot_info(true), true)
            .await
            .unwrap();
        assert!(r.is_allowed);
        assert_eq!(seen.recv().await.unwrap(), "/bootAuth/kms");
    }
}
