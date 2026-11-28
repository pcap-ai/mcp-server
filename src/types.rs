use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

// ── Serde types for the Pcap AI REST API ────────────────────────────────────

/// Response body from `POST /uploads/{upload_id}/complete`: the analysis job.
#[derive(Debug, Deserialize)]
pub struct UploadResponse {
    pub id: String,
}

/// Response body from `POST /uploads`: where and how to send the file.
#[derive(Debug, Deserialize)]
pub struct OpenUploadResponse {
    pub upload_id: String,
    pub upload: UploadLink,
}

/// A signed storage link that accepts the file for a limited time.
#[derive(Debug, Deserialize)]
pub struct UploadLink {
    #[serde(default = "default_upload_method")]
    pub method: String,
    pub url: String,
    /// Headers the request must carry unchanged.
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

fn default_upload_method() -> String {
    "PUT".to_string()
}

/// An error body from the Pcap AI API.
#[derive(Debug, Deserialize)]
pub struct ApiError {
    pub error: Option<String>,
    pub code: Option<String>,
}

/// Response body from `GET /check`.
#[derive(Debug, Deserialize)]
pub struct CheckResponse {
    pub status: String,
    pub download_url: Option<String>,
}

/// Response body from `GET /teaser`.
#[derive(Debug, Deserialize)]
pub struct TeaserResponse {
    pub markdown: String,
}

// ── Serde types for the MCP JSON-RPC 2.0 wire protocol ──────────────────────

/// An inbound JSON-RPC 2.0 request or notification.
/// Notifications have no `id` field.
#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// An outbound JSON-RPC 2.0 response (success or error).
#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
}
