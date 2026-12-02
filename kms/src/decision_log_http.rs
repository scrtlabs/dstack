// SPDX-License-Identifier: Apache-2.0

//! HTTP side of the decision log (Nebius PoC, K3).
//!
//! - `GET /log?epoch=<epoch>&from=<seq>&limit=<n>`: signed entries, read-only.
//!   No client attestation: entries are signed and hold no secrets.
//! - `GET /log/epochs`: every epoch in the file.
//! - `GET /log/key`: the log key, signed by the KMS root k256 key.
//! - A fairing that logs key requests refused before the KMS handler ran
//!   (e.g. a quote that does not verify or is not bound to the TLS key).

use std::{io::Cursor, sync::Arc};

use rocket::{
    fairing::{Fairing, Info, Kind},
    http::{ContentType, Status},
    mtls::Certificate,
    Request, Response, State,
};
use serde_json::{json, Map};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::{decision_log::DecisionLog, main_service::KmsState};

const MAX_LIMIT: usize = 1000;

type JsonResponse = (Status, (ContentType, String));

fn json_ok(v: serde_json::Value) -> JsonResponse {
    (Status::Ok, (ContentType::JSON, v.to_string()))
}

fn not_enabled() -> JsonResponse {
    (
        Status::NotFound,
        (
            ContentType::JSON,
            json!({"error": "decision log is not enabled"}).to_string(),
        ),
    )
}

#[rocket::get("/?<epoch>&<from>&<limit>")]
pub(crate) fn get_log(
    state: &State<KmsState>,
    epoch: Option<String>,
    from: Option<u64>,
    limit: Option<usize>,
) -> JsonResponse {
    let Some(log) = state.decision_log() else {
        return not_enabled();
    };
    let limit = limit.unwrap_or(MAX_LIMIT).clamp(1, MAX_LIMIT);
    match log.read(epoch.as_deref(), from.unwrap_or(1), limit) {
        Ok(entries) => json_ok(json!({
            "epoch": epoch.as_deref().unwrap_or(log.epoch()),
            "currentEpoch": log.epoch(),
            "entries": entries,
        })),
        Err(e) => (
            Status::InternalServerError,
            (
                ContentType::JSON,
                json!({"error": format!("{e:#}")}).to_string(),
            ),
        ),
    }
}

#[rocket::get("/epochs")]
pub(crate) fn get_epochs(state: &State<KmsState>) -> JsonResponse {
    let Some(log) = state.decision_log() else {
        return not_enabled();
    };
    match log.epochs() {
        Ok(e) => json_ok(json!({"currentEpoch": log.epoch(), "epochs": e})),
        Err(e) => (
            Status::InternalServerError,
            (
                ContentType::JSON,
                json!({"error": format!("{e:#}")}).to_string(),
            ),
        ),
    }
}

#[rocket::get("/key")]
pub(crate) fn get_key(state: &State<KmsState>) -> JsonResponse {
    match state.decision_log_key_info() {
        Some(v) => json_ok(v),
        None => not_enabled(),
    }
}

/// Key-releasing RPCs. prpc paths are `/prpc/<Method>` or `/prpc/KMS.<Method>`.
pub(crate) fn key_operation(path: &str) -> Option<&'static str> {
    let method = path.strip_prefix("/prpc/")?;
    let method = method.strip_prefix("KMS.").unwrap_or(method);
    let method = method.split(['?', '/']).next().unwrap_or("");
    match method {
        "GetAppKey" => Some("GetAppKey"),
        "SignCert" => Some("SignCert"),
        "GetKmsKey" => Some("GetKmsKey"),
        _ => None,
    }
}

/// The handler marks every entry it writes in the error text it returns.
pub(crate) fn handler_logged(body: &str) -> bool {
    body.contains("decision-log:") || body.contains("decision-log write failed")
}

pub(crate) struct PreHandlerDenials {
    pub log: Arc<DecisionLog>,
}

#[rocket::async_trait]
impl Fairing for PreHandlerDenials {
    fn info(&self) -> Info {
        Info {
            name: "Log key requests refused before the handler",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, req: &'r Request<'_>, res: &mut Response<'r>) {
        let Some(operation) = key_operation(req.uri().path().as_str()) else {
            return;
        };
        if res.status() == Status::Ok {
            return;
        }
        // Bytes, not a string: protobuf error bodies need not be UTF-8, and the
        // client must get the body back unchanged.
        let bytes = res.body_mut().to_bytes().await.unwrap_or_default();
        res.set_sized_body(bytes.len(), Cursor::new(bytes.clone()));
        let body = String::from_utf8_lossy(&bytes).into_owned();
        if handler_logged(&body) {
            return;
        }
        let client_cert = req
            .guard::<Certificate<'_>>()
            .await
            .succeeded()
            .map(|c| hex::encode(Sha256::digest(c.as_bytes())));
        let mut f = Map::new();
        f.insert("operation".into(), operation.into());
        f.insert("decision".into(), "deny".into());
        f.insert("stage".into(), "request".into());
        f.insert("httpStatus".into(), res.status().code.into());
        f.insert(
            "reason".into(),
            body.chars().take(2000).collect::<String>().into(),
        );
        f.insert("clientCertSha256".into(), client_cert.into());
        f.insert(
            "remote".into(),
            req.client_ip().map(|ip| ip.to_string()).into(),
        );
        if let Err(e) = self.log.append("decision", f) {
            warn!("failed to log a refused {operation} request: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_operations_are_recognised() {
        assert_eq!(key_operation("/prpc/GetAppKey"), Some("GetAppKey"));
        assert_eq!(key_operation("/prpc/KMS.GetAppKey"), Some("GetAppKey"));
        assert_eq!(key_operation("/prpc/KMS.SignCert?json"), Some("SignCert"));
        assert_eq!(key_operation("/prpc/GetKmsKey"), Some("GetKmsKey"));
        assert_eq!(key_operation("/prpc/GetMeta"), None);
        assert_eq!(key_operation("/log"), None);
    }

    #[rocket::post("/GetAppKey")]
    fn refused_before_handler() -> (Status, &'static str) {
        (
            Status::BadRequest,
            r#"{"error":"invalid quote: report data mismatch"}"#,
        )
    }

    #[rocket::post("/SignCert")]
    fn refused_by_handler() -> (Status, &'static str) {
        (
            Status::BadRequest,
            r#"{"error":"SignCert denied (decision-log:ab:7): Boot denied"}"#,
        )
    }

    #[rocket::post("/GetMeta")]
    fn other_method() -> (Status, &'static str) {
        (Status::BadRequest, "nope")
    }

    #[rocket::post("/GetKmsKey")]
    fn allowed() -> &'static str {
        "keys"
    }

    /// prpc protobuf error: a length-prefixed message that is not UTF-8.
    #[rocket::post("/KMS.GetAppKey")]
    fn refused_protobuf() -> (Status, Vec<u8>) {
        let mut body = vec![0x0a, 0x96, 0x01];
        body.extend(std::iter::repeat_n(b'x', 150));
        (Status::BadRequest, body)
    }

    #[rocket::async_test]
    async fn fairing_logs_only_refusals_the_handler_did_not_log() {
        use rocket::local::asynchronous::Client;
        let dir = std::env::temp_dir().join(format!(
            "kms-fairing-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        let root = k256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let log = Arc::new(DecisionLog::open(&dir, &root, json!({})).unwrap());
        let rocket = rocket::build()
            .mount(
                "/prpc",
                rocket::routes![
                    refused_before_handler,
                    refused_by_handler,
                    other_method,
                    allowed,
                    refused_protobuf
                ],
            )
            .attach(PreHandlerDenials { log: log.clone() });
        let client = Client::tracked(rocket).await.unwrap();

        let res = client.post("/prpc/GetAppKey").dispatch().await;
        assert_eq!(res.status(), Status::BadRequest);
        // The client still gets the original body.
        assert!(res.into_string().await.unwrap().contains("invalid quote"));
        client.post("/prpc/SignCert").dispatch().await;
        client.post("/prpc/GetMeta").dispatch().await;
        client.post("/prpc/GetKmsKey").dispatch().await;

        let res = client.post("/prpc/KMS.GetAppKey").dispatch().await;
        let mut expected = vec![0x0a, 0x96, 0x01];
        expected.extend(std::iter::repeat_n(b'x', 150));
        assert_eq!(res.into_bytes().await.unwrap(), expected);

        let entries = log.read(None, 1, 100).unwrap();
        // epoch-start + two refusals (GetAppKey json and protobuf)
        assert_eq!(entries.len(), 3);
        let b: serde_json::Value = serde_json::from_str(&entries[1].body).unwrap();
        assert_eq!(b["operation"], "GetAppKey");
        assert_eq!(b["decision"], "deny");
        assert_eq!(b["stage"], "request");
        assert!(b["reason"].as_str().unwrap().contains("invalid quote"));
    }

    #[test]
    fn handler_marker_matches_the_deny_text() {
        let r = crate::decision_log::EntryRef {
            epoch: "ab".into(),
            seq: 3,
        };
        assert!(handler_logged(&format!(
            "GetAppKey denied ({r}): Boot denied"
        )));
        assert!(!handler_logged("invalid quote"));
    }
}
