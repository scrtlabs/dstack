// SPDX-FileCopyrightText: © 2024-2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

use std::{path::PathBuf, sync::Arc};

use anyhow::{bail, Context, Result};
use dstack_kms_rpc::{
    kms_server::{KmsRpc, KmsServer},
    AppId, AppKeyResponse, ClearImageCacheRequest, GetAppKeyRequest, GetKmsKeyRequest,
    GetMetaResponse, GetTempCaCertResponse, KmsKeyResponse, KmsKeys, PublicKeyResponse,
    SignCertRequest, SignCertResponse,
};
use dstack_verifier::{CvmVerifier, VerificationDetails};
use fs_err as fs;
use k256::ecdsa::SigningKey;
use ra_rpc::{CallContext, RpcCall};
use ra_tls::{
    attestation::VerifiedAttestation,
    cert::{CaCert, CertRequest, CertSigningRequestV1, CertSigningRequestV2, Csr},
    kdf,
};
use scale::Decode;
use sha2::Digest;
use tokio::sync::OnceCell;
use tracing::info;
use upgrade_authority::{build_boot_info, local_kms_boot_info, BootInfo, GpuEvidence};

use crate::{
    config::{AuthApi, KmsConfig},
    crypto::{derive_k256_key, sign_message, sign_message_with_timestamp},
    decision_log::{fields, DecisionLog, EntryRef},
};
use secretvm_policy::PolicyDecision;

pub(crate) mod secretvm_policy;
pub(crate) mod upgrade_authority;

#[derive(Clone)]
pub struct KmsState {
    inner: Arc<KmsStateInner>,
}

impl std::ops::Deref for KmsState {
    type Target = KmsStateInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

pub struct KmsStateInner {
    config: KmsConfig,
    root_ca: CaCert,
    k256_key: SigningKey,
    temp_ca_cert: String,
    temp_ca_key: String,
    verifier: CvmVerifier,
    self_boot_info: OnceCell<BootInfo>,
    decision_log: Option<Arc<DecisionLog>>,
}

impl KmsState {
    pub fn new(config: KmsConfig) -> Result<Self> {
        let root_ca = CaCert::load(config.root_ca_cert(), config.root_ca_key())
            .context("Failed to load root CA certificate")?;
        let key_bytes = fs::read(config.k256_key()).context("Failed to read ECDSA root key")?;
        let k256_key =
            SigningKey::from_slice(&key_bytes).context("Failed to load ECDSA root key")?;
        let temp_ca_key =
            fs::read_to_string(config.tmp_ca_key()).context("Faeild to read temp ca key")?;
        let temp_ca_cert =
            fs::read_to_string(config.tmp_ca_cert()).context("Faeild to read temp ca cert")?;
        let verifier = CvmVerifier::new(
            config.image.cache_dir.display().to_string(),
            config.image.download_url.clone(),
            config.image.download_timeout,
            config.pccs_url.clone(),
        );
        let decision_log = if config.decision_log.enabled {
            let kms_info = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "rootK256PublicKey": hex::encode(k256_key.verifying_key().to_sec1_bytes()),
            });
            Some(Arc::new(
                DecisionLog::open(&config.decision_log.dir, &k256_key, kms_info)
                    .context("Failed to open the decision log")?,
            ))
        } else {
            if matches!(config.auth_api, AuthApi::SecretvmPolicy { .. }) {
                bail!("auth_api type secretvm-policy requires core.decision_log.enabled = true");
            }
            None
        };
        Ok(Self {
            inner: Arc::new(KmsStateInner {
                config,
                root_ca,
                k256_key,
                temp_ca_cert,
                temp_ca_key,
                verifier,
                self_boot_info: OnceCell::new(),
                decision_log,
            }),
        })
    }

    pub(crate) fn decision_log(&self) -> Option<&Arc<DecisionLog>> {
        self.inner.decision_log.as_ref()
    }

    /// Signed statement that the log key belongs to this KMS: the root k256
    /// key signs the log key's public key.
    pub(crate) fn decision_log_key_info(&self) -> Option<serde_json::Value> {
        let log = self.decision_log()?;
        let pubkey = log.public_key();
        let sig =
            sign_message(&self.k256_key, b"dstack-kms-decision-log-key", b"", &pubkey).ok()?;
        Some(serde_json::json!({
            "address": log.address(),
            "publicKey": hex::encode(&pubkey),
            "rootK256PublicKey": hex::encode(self.k256_key.verifying_key().to_sec1_bytes()),
            "rootSignature": hex::encode(sig),
            "signedMessage": "keccak256(\"dstack-kms-decision-log-key:\" || publicKey)",
            "epoch": log.epoch(),
        }))
    }
}

/// Boot info for the decision log. GPU evidence can be hundreds of KB, so the
/// log keeps its sha256; the verified GPU claims are in the policy decision.
fn boot_log_fields(b: &BootInfo) -> serde_json::Map<String, serde_json::Value> {
    let mut m = fields(b);
    if let Some(g) = &b.gpu {
        m.insert(
            "gpu".into(),
            serde_json::json!({
                "expectedNonce": hex::encode(&g.expected_nonce),
                "evidenceSha256": hex::encode(sha2::Sha256::digest(g.evidence.as_bytes())),
                "evidenceLen": g.evidence.len(),
            }),
        );
    }
    m
}

pub struct RpcHandler {
    state: KmsState,
    attestation: Option<VerifiedAttestation>,
    /// SPKI of the client certificate `attestation` came from.
    ra_pubkey: Option<Vec<u8>>,
}

struct SignCertAllowed {
    csr: CertSigningRequestV2,
    cfg: BootConfig,
}

struct BootConfig {
    boot_info: BootInfo,
    gateway_app_id: String,
    policy: Option<PolicyDecision>,
}

/// A refused request with what is known about it, for the decision log.
struct Denied {
    error: anyhow::Error,
    boot_info: Option<BootInfo>,
    policy: Option<PolicyDecision>,
}

impl Denied {
    fn bare(error: anyhow::Error) -> Self {
        Self {
            error,
            boot_info: None,
            policy: None,
        }
    }
}

impl RpcHandler {
    async fn ensure_self_allowed(&self) -> Result<()> {
        let boot_info = self
            .state
            .self_boot_info
            .get_or_try_init(|| local_kms_boot_info(self.state.config.pccs_url.as_deref()))
            .await
            .context("Failed to load cached self boot info")?;
        let response = self
            .state
            .config
            .auth_api
            .is_app_allowed(boot_info, true)
            .await
            .context("Failed to call self KMS auth check")?;
        if !response.is_allowed {
            bail!("KMS is not allowed: {}", response.reason);
        }
        Ok(())
    }

    fn ensure_attested(&self) -> Result<&VerifiedAttestation> {
        let Some(attestation) = &self.attestation else {
            bail!("No attestation provided");
        };
        Ok(attestation)
    }

    async fn ensure_kms_allowed(&self, vm_config: &str) -> Result<BootConfig, Denied> {
        let att = self.ensure_attested().map_err(Denied::bare)?;
        self.ensure_app_attestation_allowed(att, true, false, vm_config, None)
            .await
    }

    async fn ensure_app_boot_allowed(
        &self,
        vm_config: &str,
        gpu_evidence: &str,
    ) -> Result<BootConfig, Denied> {
        let att = self.ensure_attested().map_err(Denied::bare)?;
        let gpu = GpuEvidence::from_request(gpu_evidence, self.ra_pubkey.as_deref())
            .map_err(Denied::bare)?;
        self.ensure_app_attestation_allowed(att, false, false, vm_config, gpu)
            .await
    }

    fn image_cache_dir(&self) -> PathBuf {
        self.state.config.image.cache_dir.join("images")
    }

    fn remove_cache(&self, parent_dir: &PathBuf, sub_dir: &str) -> Result<()> {
        if sub_dir.is_empty() {
            return Ok(());
        }
        if sub_dir == "all" {
            fs::remove_dir_all(parent_dir)?;
        } else {
            let path = parent_dir.join(sub_dir);
            if path.is_dir() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    fn ensure_admin(&self, token: &str) -> Result<()> {
        let token_hash = sha2::Sha256::new_with_prefix(token).finalize();
        if token_hash.as_slice() != self.state.config.admin_token_hash.as_slice() {
            bail!("Invalid token");
        }
        Ok(())
    }

    async fn verify_os_image_hash(
        &self,
        vm_config: String,
        report: &VerifiedAttestation,
    ) -> Result<()> {
        if !self.state.config.image.verify {
            info!("Image verification is disabled");
            return Ok(());
        }
        let mut detail = VerificationDetails::default();
        self.state
            .verifier
            .verify_os_image_hash(vm_config, report, false, &mut detail)
            .await
            .context("Failed to verify os image hash")?;
        Ok(())
    }

    async fn ensure_app_attestation_allowed(
        &self,
        att: &VerifiedAttestation,
        is_kms: bool,
        use_boottime_mr: bool,
        vm_config_str: &str,
        gpu: Option<GpuEvidence>,
    ) -> Result<BootConfig, Denied> {
        let mut boot_info =
            build_boot_info(att, use_boottime_mr, vm_config_str).map_err(Denied::bare)?;
        boot_info.gpu = gpu;
        let response = match self
            .state
            .config
            .auth_api
            .is_app_allowed(&boot_info, is_kms)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return Err(Denied {
                    error: e.context("policy check failed"),
                    boot_info: Some(boot_info),
                    policy: None,
                })
            }
        };
        if !response.is_allowed {
            return Err(Denied {
                error: anyhow::anyhow!("Boot denied: {}", response.reason),
                boot_info: Some(boot_info),
                policy: response.policy,
            });
        }
        if let Err(e) = self.verify_os_image_hash(vm_config_str.into(), att).await {
            return Err(Denied {
                error: e.context("Failed to verify os image hash"),
                boot_info: Some(boot_info),
                policy: response.policy,
            });
        }
        Ok(BootConfig {
            boot_info,
            gateway_app_id: response.gateway_app_id,
            policy: response.policy,
        })
    }

    fn log_entry(
        &self,
        operation: &str,
        decision: &str,
        boot_info: Option<&BootInfo>,
        policy: Option<&PolicyDecision>,
        reason: &str,
    ) -> Result<Option<EntryRef>> {
        let Some(log) = self.state.decision_log() else {
            return Ok(None);
        };
        // Changes first, so the log reads "change, then the decisions made
        // under it". Each change is written once per epoch.
        for change in policy.map(|p| p.changes.as_slice()).unwrap_or_default() {
            let (Some(id), serde_json::Value::Object(m)) =
                (change.get("id").and_then(|v| v.as_str()), change)
            else {
                continue;
            };
            let mut m = m.clone();
            m.remove("id");
            log.append_once("policy-change", id, m)?;
        }
        let mut f = serde_json::Map::new();
        f.insert("operation".into(), operation.into());
        f.insert("decision".into(), decision.into());
        f.insert("reason".into(), reason.into());
        f.insert(
            "boot".into(),
            boot_info.map_or(serde_json::Value::Null, |b| {
                serde_json::Value::Object(boot_log_fields(b))
            }),
        );
        f.insert(
            "policy".into(),
            policy.map_or(serde_json::Value::Null, |p| {
                serde_json::Value::Object(fields(p))
            }),
        );
        log.append("decision", f).map(Some)
    }

    /// Log a refusal (best effort: a refusal is returned either way) and turn
    /// it into the error the client sees, with a reference to the entry.
    fn deny(&self, operation: &str, d: Denied) -> anyhow::Error {
        let reason = format!("{:#}", d.error);
        let entry = self.log_entry(
            operation,
            "deny",
            d.boot_info.as_ref(),
            d.policy.as_ref(),
            &reason,
        );
        match entry {
            Ok(Some(r)) => d.error.context(format!("{operation} denied ({r})")),
            Ok(None) => d.error,
            Err(e) => d.error.context(format!(
                "{operation} denied (decision-log write failed: {e:#})"
            )),
        }
    }

    /// Log a release. Fail closed: if the entry is not on disk, the caller
    /// must not return the keys.
    fn log_allow(&self, operation: &str, cfg: &BootConfig) -> Result<()> {
        self.log_entry(
            operation,
            "allow",
            Some(&cfg.boot_info),
            cfg.policy.as_ref(),
            "",
        )
        .context("decision log write failed; keys withheld")?;
        Ok(())
    }

    async fn sign_cert_checks(
        &self,
        request: &SignCertRequest,
    ) -> Result<(CertSigningRequestV2, VerifiedAttestation)> {
        self.ensure_self_allowed()
            .await
            .context("KMS self authorization failed")?;
        let csr = match request.api_version {
            1 => {
                let csr = CertSigningRequestV1::decode(&mut &request.csr[..])
                    .context("Failed to parse csr")?;
                csr.verify(&request.signature)
                    .context("Failed to verify csr signature")?;
                csr.try_into().context("Failed to upgrade csr v1 to v2")?
            }
            2 => {
                let csr = CertSigningRequestV2::decode(&mut &request.csr[..])
                    .context("Failed to parse csr")?;
                csr.verify(&request.signature)
                    .context("Failed to verify csr signature")?;
                csr
            }
            _ => bail!("Unsupported API version: {}", request.api_version),
        };
        let attestation = csr
            .attestation
            .clone()
            .into_inner()
            .verify_with_ra_pubkey(&csr.pubkey, self.state.config.pccs_url.as_deref())
            .await
            .context("Quote verification failed")?;
        Ok((csr, attestation))
    }

    async fn sign_cert_allowed(
        &self,
        request: &SignCertRequest,
    ) -> Result<SignCertAllowed, Denied> {
        let (csr, attestation) = self.sign_cert_checks(request).await.map_err(Denied::bare)?;
        let cfg = self
            .ensure_app_attestation_allowed(&attestation, false, true, &request.vm_config, None)
            .await?;
        Ok(SignCertAllowed { csr, cfg })
    }

    fn derive_app_ca(&self, app_id: &[u8]) -> Result<CaCert> {
        let context_data = vec![app_id, b"app-ca"];
        let app_key = kdf::derive_p256_key_pair(&self.state.root_ca.key, &context_data)
            .context("Failed to derive app disk key")?;
        let req = CertRequest::builder()
            .key(&app_key)
            .org_name("Dstack")
            .subject("Dstack App CA")
            .ca_level(0)
            .app_id(app_id)
            .special_usage("app:ca")
            .build();
        let app_ca = self
            .state
            .root_ca
            .sign(req)
            .context("Failed to sign App CA")?;
        Ok(CaCert::from_parts(app_key, app_ca))
    }
}

impl KmsRpc for RpcHandler {
    async fn get_app_key(self, request: GetAppKeyRequest) -> Result<AppKeyResponse> {
        if request.api_version > 1 {
            bail!("Unsupported API version: {}", request.api_version);
        }
        const OP: &str = "GetAppKey";
        if let Err(e) = self.ensure_self_allowed().await {
            return Err(self.deny(OP, Denied::bare(e.context("KMS self authorization failed"))));
        }
        let cfg = match self
            .ensure_app_boot_allowed(&request.vm_config, &request.gpu_evidence)
            .await
        {
            Ok(cfg) => cfg,
            Err(d) => return Err(self.deny(OP, d).context("App not allowed")),
        };
        let app_id = cfg.boot_info.app_id.clone();
        let instance_id = cfg.boot_info.instance_id.clone();
        let gateway_app_id = cfg.gateway_app_id.clone();

        let context_data = vec![&app_id[..], &instance_id[..], b"app-disk-crypt-key"];
        let app_disk_key = kdf::derive_dh_secret(&self.state.root_ca.key, &context_data)
            .context("Failed to derive app disk key")?;
        let env_crypt_key = {
            let secret =
                kdf::derive_dh_secret(&self.state.root_ca.key, &[&app_id[..], b"env-encrypt-key"])
                    .context("Failed to derive env encrypt key")?;
            let secret = x25519_dalek::StaticSecret::from(secret);
            secret.to_bytes()
        };

        let (k256_key, k256_signature) = {
            let (k256_app_key, signature) = derive_k256_key(&self.state.k256_key, &app_id)
                .context("Failed to derive app ecdsa key")?;
            (k256_app_key.to_bytes().to_vec(), signature)
        };

        // Written before the keys leave the KMS.
        self.log_allow(OP, &cfg)?;
        Ok(AppKeyResponse {
            ca_cert: self.state.root_ca.pem_cert.clone(),
            disk_crypt_key: app_disk_key.to_vec(),
            env_crypt_key: env_crypt_key.to_vec(),
            k256_key,
            k256_signature,
            tproxy_app_id: gateway_app_id.clone(),
            gateway_app_id,
            os_image_hash: cfg.boot_info.os_image_hash,
        })
    }

    async fn get_app_env_encrypt_pub_key(self, request: AppId) -> Result<PublicKeyResponse> {
        self.ensure_self_allowed()
            .await
            .context("KMS self authorization failed")?;
        let secret = kdf::derive_dh_secret(
            &self.state.root_ca.key,
            &[&request.app_id[..], "env-encrypt-key".as_bytes()],
        )
        .context("Failed to derive env encrypt key")?;
        let secret = x25519_dalek::StaticSecret::from(secret);
        let pubkey = x25519_dalek::PublicKey::from(&secret);

        let public_key = pubkey.to_bytes().to_vec();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("System time before UNIX epoch")?
            .as_secs();

        // Legacy signature (without timestamp) for backward compatibility
        let signature = sign_message(
            &self.state.k256_key,
            b"dstack-env-encrypt-pubkey",
            &request.app_id,
            &public_key,
        )
        .context("Failed to sign the public key")?;

        // New signature with timestamp to prevent replay attacks
        let signature_v1 = sign_message_with_timestamp(
            &self.state.k256_key,
            b"dstack-env-encrypt-pubkey",
            &request.app_id,
            timestamp,
            &public_key,
        )
        .context("Failed to sign the public key with timestamp")?;

        Ok(PublicKeyResponse {
            public_key,
            signature,
            timestamp,
            signature_v1,
        })
    }

    async fn get_meta(self) -> Result<GetMetaResponse> {
        let bootstrap_info = fs::read_to_string(self.state.config.bootstrap_info())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        let info = self.state.config.auth_api.get_info().await?;
        Ok(GetMetaResponse {
            ca_cert: self.state.inner.root_ca.pem_cert.clone(),
            allow_any_upgrade: self.state.inner.config.auth_api.is_dev(),
            k256_pubkey: self
                .state
                .inner
                .k256_key
                .verifying_key()
                .to_sec1_bytes()
                .to_vec(),
            bootstrap_info,
            is_dev: self.state.config.auth_api.is_dev(),
            kms_contract_address: info.kms_contract_address,
            chain_id: info.chain_id,
            gateway_app_id: info.gateway_app_id,
            app_auth_implementation: info.app_implementation,
        })
    }

    async fn get_kms_key(self, request: GetKmsKeyRequest) -> Result<KmsKeyResponse> {
        const OP: &str = "GetKmsKey";
        if let Err(e) = self.ensure_self_allowed().await {
            return Err(self.deny(OP, Denied::bare(e.context("KMS self authorization failed"))));
        }
        let cfg = match self.ensure_kms_allowed(&request.vm_config).await {
            Ok(cfg) => cfg,
            Err(d) => return Err(self.deny(OP, d)),
        };
        // Root keys are leaving: logged first, like app keys.
        self.log_allow(OP, &cfg)?;
        Ok(KmsKeyResponse {
            temp_ca_key: self.state.inner.temp_ca_key.clone(),
            keys: vec![KmsKeys {
                ca_key: self.state.inner.root_ca.key.serialize_pem(),
                k256_key: self.state.inner.k256_key.to_bytes().to_vec(),
            }],
        })
    }

    async fn get_temp_ca_cert(self) -> Result<GetTempCaCertResponse> {
        self.ensure_self_allowed()
            .await
            .context("KMS self authorization failed")?;
        Ok(GetTempCaCertResponse {
            temp_ca_cert: self.state.inner.temp_ca_cert.clone(),
            temp_ca_key: self.state.inner.temp_ca_key.clone(),
            ca_cert: self.state.inner.root_ca.pem_cert.clone(),
        })
    }

    async fn sign_cert(self, request: SignCertRequest) -> Result<SignCertResponse> {
        const OP: &str = "SignCert";
        let SignCertAllowed { csr, cfg } = match self.sign_cert_allowed(&request).await {
            Ok(allowed) => allowed,
            Err(d) => return Err(self.deny(OP, d)),
        };
        let app_ca = self.derive_app_ca(&cfg.boot_info.app_id)?;
        let cert = app_ca
            .sign_csr(&csr, Some(&cfg.boot_info.app_id), "app:custom")
            .context("Failed to sign certificate")?;
        self.log_allow(OP, &cfg)?;
        Ok(SignCertResponse {
            certificate_chain: vec![
                cert.pem(),
                app_ca.pem_cert.clone(),
                self.state.root_ca.pem_cert.clone(),
            ],
        })
    }

    async fn clear_image_cache(self, request: ClearImageCacheRequest) -> Result<()> {
        self.ensure_admin(&request.token)?;
        self.remove_cache(&self.image_cache_dir(), &request.image_hash)
            .context("Failed to clear image cache")?;
        // Clear measurement cache (now handled by verifier's cache in measurements/ dir)
        let mr_cache_dir = self.state.config.image.cache_dir.join("measurements");
        self.remove_cache(&mr_cache_dir, &request.config_hash)
            .context("Failed to clear measurement cache")?;
        Ok(())
    }
}

impl RpcCall<KmsState> for RpcHandler {
    type PrpcService = KmsServer<Self>;

    fn construct(context: CallContext<'_, KmsState>) -> Result<Self> {
        Ok(RpcHandler {
            state: context.state.clone(),
            attestation: context.attestation,
            ra_pubkey: context.remote_ra_pubkey,
        })
    }
}

pub fn rpc_methods() -> &'static [&'static str] {
    <KmsServer<RpcHandler>>::supported_methods()
}
