// SPDX-License-Identifier: Apache-2.0

//! Signed, numbered decision log (Nebius PoC plan 2.5, task K3).
//!
//! One JSON line per entry: `{"body":"<entry JSON>","sig":"0x…"}`. `body` is
//! the exact signed text. `sig` is an Ethereum personal-message signature
//! (EIP-191) over `body` by the log key, so `ethers.verifyMessage(body, sig)`
//! returns the log key's address.
//!
//! Each entry has `epoch` (random per KMS start) and `seq` (1, 2, 3, … within
//! the epoch, no gaps). The first entry of an epoch is `epoch-start`; a
//! `heartbeat` entry ("last seq is N") is written every few minutes, so a cut
//! tail is visible even without new decisions.
//!
//! The log key is derived from the KMS root k256 key, so it exists only inside
//! the measured KMS. The root key signs the log key's public key
//! (`GET /log/key`), which ties the log to the KMS identity.
//!
//! Policy changes (approve/revoke/flags in the app's policy contract, app
//! registration and KMS-wide changes in DstackKms) are logged as
//! `policy-change` entries, each once per epoch, before the first decision
//! that sees them. A new epoch logs the history again, so every epoch reads
//! on its own: change, then the decisions made under it.

use std::{
    collections::HashSet,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

use anyhow::{Context, Result};
use k256::ecdsa::SigningKey;
use ra_tls::kdf;
use serde::Serialize;
use serde_json::{json, Map, Value};
use sha3::{Digest, Keccak256};

pub(crate) const PRODUCER: &str = "poc-kms";
const LOG_FILE: &str = "decision-log.jsonl";

/// Signed line as stored and served.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub(crate) struct SignedLine {
    pub body: String,
    pub sig: String,
}

/// Where an appended entry landed, for the client-facing error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EntryRef {
    pub epoch: String,
    pub seq: u64,
}

impl std::fmt::Display for EntryRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "decision-log:{}:{}", self.epoch, self.seq)
    }
}

pub(crate) struct DecisionLog {
    key: SigningKey,
    epoch: String,
    path: PathBuf,
    inner: Mutex<Inner>,
}

struct Inner {
    file: File,
    seq: u64,
    /// Ids of the `append_once` entries already in this epoch.
    once: HashSet<String>,
    /// Fail the next appends (tests only).
    #[cfg(test)]
    fail_writes: bool,
}

pub(crate) fn derive_log_key(root_k256: &SigningKey) -> Result<SigningKey> {
    let bytes: [u8; 32] = kdf::derive_key(&root_k256.to_bytes(), &[b"decision-log-key"], 32)?
        .try_into()
        .ok()
        .context("invalid derived key length")?;
    Ok(SigningKey::from_bytes(&bytes.into())?)
}

/// Ethereum address of a k256 key (keccak of the uncompressed point).
pub(crate) fn eth_address(key: &k256::ecdsa::VerifyingKey) -> String {
    let point = key.to_encoded_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    format!("0x{}", hex::encode(&hash[12..]))
}

/// EIP-191 personal-message signature, `r ‖ s ‖ v` with v in {27, 28}.
pub(crate) fn personal_sign(key: &SigningKey, message: &[u8]) -> Result<Vec<u8>> {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let digest = Keccak256::new_with_prefix([prefix.as_bytes(), message].concat());
    let (sig, recid) = key.sign_digest_recoverable(digest)?;
    let mut out = sig.to_vec();
    out.push(27 + recid.to_byte());
    Ok(out)
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

impl DecisionLog {
    /// Open (or create) the log in `dir`, start a new epoch and write its
    /// `epoch-start` entry.
    pub fn open(dir: &Path, root_k256: &SigningKey, kms_info: Value) -> Result<Self> {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        let path = dir.join(LOG_FILE);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        let epoch = hex::encode(rand::random::<[u8; 16]>());
        let log = Self {
            key: derive_log_key(root_k256)?,
            epoch,
            path,
            inner: Mutex::new(Inner {
                file,
                seq: 0,
                once: HashSet::new(),
                #[cfg(test)]
                fail_writes: false,
            }),
        };
        let mut start = Map::new();
        start.insert("logKeyAddress".into(), json!(log.address()));
        start.insert("kms".into(), kms_info);
        log.append("epoch-start", start)?;
        Ok(log)
    }

    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    pub fn address(&self) -> String {
        eth_address(self.key.verifying_key())
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.key.verifying_key().to_sec1_bytes().to_vec()
    }

    /// Append one entry and flush it to disk. Returns only after the entry is
    /// durable; an error means the entry may not be in the log.
    pub fn append(&self, kind: &str, fields: Map<String, Value>) -> Result<EntryRef> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("log lock poisoned"))?;
        self.append_locked(&mut inner, kind, fields)
    }

    /// Append an entry unless one with the same `id` was already appended in
    /// this epoch. `id` is stored in the entry. Returns `None` for a repeat.
    pub fn append_once(
        &self,
        kind: &str,
        id: &str,
        mut fields: Map<String, Value>,
    ) -> Result<Option<EntryRef>> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("log lock poisoned"))?;
        if inner.once.contains(id) {
            return Ok(None);
        }
        fields.insert("id".into(), json!(id));
        let entry = self.append_locked(&mut inner, kind, fields)?;
        // Only after it is on disk: a failed write is retried next time.
        inner.once.insert(id.to_string());
        Ok(Some(entry))
    }

    fn append_locked(
        &self,
        inner: &mut Inner,
        kind: &str,
        fields: Map<String, Value>,
    ) -> Result<EntryRef> {
        let seq = inner.seq + 1;
        // Fixed fields first, then the entry's own fields.
        let mut entry = Map::new();
        entry.insert("producer".into(), json!(PRODUCER));
        entry.insert("epoch".into(), json!(self.epoch));
        entry.insert("seq".into(), json!(seq));
        entry.insert("time".into(), json!(now()));
        entry.insert("type".into(), json!(kind));
        for (k, v) in fields {
            if !entry.contains_key(&k) {
                entry.insert(k, v);
            }
        }
        let body = serde_json::to_string(&Value::Object(entry))?;
        let sig = format!(
            "0x{}",
            hex::encode(personal_sign(&self.key, body.as_bytes())?)
        );
        let mut line = serde_json::to_string(&SignedLine { body, sig })?;
        line.push('\n');

        #[cfg(test)]
        if inner.fail_writes {
            anyhow::bail!("injected write failure");
        }
        inner
            .file
            .write_all(line.as_bytes())
            .and_then(|_| inner.file.sync_data())
            .context("failed to write the decision log")?;
        // Advance only after the entry is on disk, so seq has no gaps.
        inner.seq = seq;
        Ok(EntryRef {
            epoch: self.epoch.clone(),
            seq,
        })
    }

    pub fn heartbeat(&self) -> Result<EntryRef> {
        let last = self.inner.lock().map(|i| i.seq).unwrap_or(0);
        let mut f = Map::new();
        f.insert("lastSeq".into(), json!(last));
        self.append("heartbeat", f)
    }

    /// Entries of `epoch` (default: the current one) with `seq >= from`.
    pub fn read(&self, epoch: Option<&str>, from: u64, limit: usize) -> Result<Vec<SignedLine>> {
        let epoch = epoch.unwrap_or(&self.epoch);
        // Hold the lock so a half-written line is never read.
        let _guard = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("log lock poisoned"))?;
        let reader = BufReader::new(File::open(&self.path)?);
        let mut out = Vec::new();
        for line in reader.lines() {
            let line = line?;
            let Ok(signed) = serde_json::from_str::<SignedLine>(&line) else {
                continue;
            };
            let Ok(body) = serde_json::from_str::<Value>(&signed.body) else {
                continue;
            };
            if body["epoch"] == epoch && body["seq"].as_u64().unwrap_or(0) >= from {
                out.push(signed);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// All epochs in the file, oldest first.
    pub fn epochs(&self) -> Result<Vec<Value>> {
        let _guard = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("log lock poisoned"))?;
        let reader = BufReader::new(File::open(&self.path)?);
        let mut out = Vec::new();
        for line in reader.lines() {
            let line = line?;
            let Ok(signed) = serde_json::from_str::<SignedLine>(&line) else {
                continue;
            };
            let Ok(body) = serde_json::from_str::<Value>(&signed.body) else {
                continue;
            };
            if body["type"] == "epoch-start" {
                out.push(json!({"epoch": body["epoch"], "time": body["time"]}));
            }
        }
        Ok(out)
    }

    #[cfg(test)]
    pub fn set_fail_writes(&self, fail: bool) {
        self.inner.lock().unwrap().fail_writes = fail;
    }
}

/// Turn a serializable value into JSON object fields.
pub(crate) fn fields(value: impl Serialize) -> Map<String, Value> {
    match serde_json::to_value(value) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> SigningKey {
        SigningKey::from_slice(&[7u8; 32]).unwrap()
    }

    fn recover(line: &SignedLine) -> String {
        let sig = hex::decode(line.sig.trim_start_matches("0x")).unwrap();
        let prefix = format!("\x19Ethereum Signed Message:\n{}", line.body.len());
        let digest = Keccak256::new_with_prefix([prefix.as_bytes(), line.body.as_bytes()].concat());
        let signature = k256::ecdsa::Signature::from_slice(&sig[..64]).unwrap();
        let recid = k256::ecdsa::RecoveryId::from_byte(sig[64] - 27).unwrap();
        let key =
            k256::ecdsa::VerifyingKey::recover_from_digest(digest, &signature, recid).unwrap();
        eth_address(&key)
    }

    #[test]
    fn entries_are_numbered_and_signed_by_the_log_key() {
        let dir = tempdir();
        let log = DecisionLog::open(&dir, &root(), json!({"version": "test"})).unwrap();
        let mut f = Map::new();
        f.insert("decision".into(), json!("deny"));
        let r = log.append("decision", f).unwrap();
        assert_eq!(r.seq, 2);
        log.heartbeat().unwrap();

        let lines = log.read(None, 1, 100).unwrap();
        assert_eq!(lines.len(), 3);
        let bodies: Vec<Value> = lines
            .iter()
            .map(|l| serde_json::from_str(&l.body).unwrap())
            .collect();
        assert_eq!(bodies[0]["type"], "epoch-start");
        assert_eq!(bodies[0]["logKeyAddress"], log.address());
        assert_eq!(bodies[1]["decision"], "deny");
        assert_eq!(bodies[2]["type"], "heartbeat");
        assert_eq!(bodies[2]["lastSeq"], 2);
        for (i, b) in bodies.iter().enumerate() {
            assert_eq!(b["seq"], (i + 1) as u64);
            assert_eq!(b["epoch"], log.epoch());
            assert_eq!(b["producer"], PRODUCER);
        }
        for l in &lines {
            assert_eq!(recover(l), log.address());
        }
        // Same root key, same log key; a different root key, a different one.
        assert_eq!(
            derive_log_key(&root()).unwrap().to_bytes(),
            log.key.to_bytes()
        );
        let other = SigningKey::from_slice(&[8u8; 32]).unwrap();
        assert_ne!(
            derive_log_key(&other).unwrap().to_bytes(),
            log.key.to_bytes()
        );
    }

    #[test]
    fn caller_fields_cannot_override_seq_or_epoch() {
        let dir = tempdir();
        let log = DecisionLog::open(&dir, &root(), json!({})).unwrap();
        let mut f = Map::new();
        f.insert("seq".into(), json!(999));
        f.insert("epoch".into(), json!("forged"));
        log.append("decision", f).unwrap();
        let b: Value = serde_json::from_str(&log.read(None, 2, 1).unwrap()[0].body).unwrap();
        assert_eq!(b["seq"], 2);
        assert_eq!(b["epoch"], log.epoch());
    }

    #[test]
    fn failed_write_leaves_no_gap() {
        let dir = tempdir();
        let log = DecisionLog::open(&dir, &root(), json!({})).unwrap();
        log.set_fail_writes(true);
        assert!(log.append("decision", Map::new()).is_err());
        log.set_fail_writes(false);
        let r = log.append("decision", Map::new()).unwrap();
        assert_eq!(r.seq, 2);
    }

    #[test]
    fn append_once_logs_each_id_once_per_epoch() {
        let dir = tempdir();
        let mut f = Map::new();
        f.insert("event".into(), json!("Approved"));
        let log = DecisionLog::open(&dir, &root(), json!({})).unwrap();
        assert!(log.append_once("policy-change", "0xaa:1", f.clone()).unwrap().is_some());
        assert!(log.append_once("policy-change", "0xaa:1", f.clone()).unwrap().is_none());
        assert!(log.append_once("policy-change", "0xaa:2", f.clone()).unwrap().is_some());

        // A failed write is not remembered, so the change is retried.
        log.set_fail_writes(true);
        assert!(log.append_once("policy-change", "0xaa:3", f.clone()).is_err());
        log.set_fail_writes(false);
        assert!(log.append_once("policy-change", "0xaa:3", f.clone()).unwrap().is_some());

        let bodies: Vec<Value> = log
            .read(None, 1, 100)
            .unwrap()
            .iter()
            .map(|l| serde_json::from_str(&l.body).unwrap())
            .collect();
        let ids: Vec<&str> = bodies[1..].iter().map(|b| b["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["0xaa:1", "0xaa:2", "0xaa:3"]);
        assert_eq!(bodies[1]["type"], "policy-change");

        // A new epoch logs the history again.
        drop(log);
        let log = DecisionLog::open(&dir, &root(), json!({})).unwrap();
        assert!(log.append_once("policy-change", "0xaa:1", f).unwrap().is_some());
    }

    #[test]
    fn restart_starts_a_new_epoch_in_the_same_file() {
        let dir = tempdir();
        let a = DecisionLog::open(&dir, &root(), json!({})).unwrap();
        a.append("decision", Map::new()).unwrap();
        let first = a.epoch().to_string();
        drop(a);
        let b = DecisionLog::open(&dir, &root(), json!({})).unwrap();
        assert_ne!(b.epoch(), first);
        assert_eq!(b.epochs().unwrap().len(), 2);
        assert_eq!(b.read(Some(&first), 1, 100).unwrap().len(), 2);
        assert_eq!(b.read(None, 1, 100).unwrap().len(), 1);
    }

    fn tempdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "kms-log-test-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}

#[cfg(test)]
mod fixture {
    //! Writes a real log for the TypeScript verifier tests:
    //! `KMS_LOG_FIXTURE=<dir> cargo test -p dstack-kms write_log_fixture`.
    use super::*;

    #[test]
    fn write_log_fixture() {
        let Ok(dir) = std::env::var("KMS_LOG_FIXTURE") else {
            return;
        };
        let dir = PathBuf::from(dir);
        let _ = std::fs::remove_file(dir.join(LOG_FILE));
        let root = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
        let log = DecisionLog::open(&dir, &root, json!({"version": "fixture"})).unwrap();
        for (i, decision) in ["allow", "deny", "allow", "deny"].iter().enumerate() {
            let mut f = Map::new();
            f.insert("operation".into(), json!("GetAppKey"));
            f.insert("decision".into(), json!(decision));
            f.insert(
                "reason".into(),
                json!(if *decision == "deny" {
                    "cpu.image: no approved entry"
                } else {
                    ""
                }),
            );
            f.insert("boot".into(), json!({"appId": format!("{:040x}", i)}));
            log.append("decision", f).unwrap();
        }
        log.heartbeat().unwrap();
        let pubkey = log.public_key();
        let sig = crate::crypto::sign_message(&root, b"dstack-kms-decision-log-key", b"", &pubkey)
            .unwrap();
        let key = json!({
            "address": log.address(),
            "publicKey": hex::encode(&pubkey),
            "rootK256PublicKey": hex::encode(root.verifying_key().to_sec1_bytes()),
            "rootSignature": hex::encode(sig),
            "epoch": log.epoch(),
        });
        std::fs::write(
            dir.join("log-key.json"),
            serde_json::to_string_pretty(&key).unwrap(),
        )
        .unwrap();
    }
}
