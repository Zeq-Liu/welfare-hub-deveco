//! 官方形态的会话 / 消息 / 项目 ID。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use sha2::{Digest, Sha256};

use crate::endpoints::BASE62;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 32 位 hex 的 UUIDv4（官方把横线去掉了）：版本位与变体位按 RFC 4122 置位。
pub fn uuid32(bytes: &[u8]) -> String {
    let mut raw = [0u8; 16];
    let take = bytes.len().min(16);
    raw[..take].copy_from_slice(&bytes[..take]);
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    hex(&raw)
}

/// 同一会话固定：把会话摘要塞进 UUIDv4 的位形态，看起来就是官方那种随机 UUID。
pub fn uuid32_stable(seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let digest = hasher.finalize();
    uuid32(&digest)
}

pub fn uuid32_random() -> Result<String> {
    let raw = sdk::host("random.bytes", json!({ "length": 16 }))?;
    let bytes = base64_decode(raw.as_str().unwrap_or(""))?;
    if bytes.len() != 16 {
        return Err(Error::http(503, "主程序随机数据长度无效"));
    }
    Ok(uuid32(&bytes))
}

/// 官方 ID 形态：前缀 + 12 位小写 hex + 14 位 base62（`ses_` / `msg_` 后缀共 26 位）。
pub fn deveco_suffix(bytes: &[u8]) -> String {
    let mut raw = [0u8; 16];
    for (index, slot) in raw.iter_mut().enumerate() {
        *slot = bytes.get(index).copied().unwrap_or(0);
    }
    let mut out = hex(&raw[..6]);
    for index in 0..14 {
        let byte = raw[6 + (index % 10)];
        out.push(BASE62[(byte as usize) % 62] as char);
    }
    out
}

/// 会话 ID：`ses_` + 26 位，同一对话稳定（官方跨轮次/跨进程复用同一个 Session-Id）。
pub fn session_id_for(conversation: &str) -> String {
    let digest = Sha256::digest(format!("session:{conversation}").as_bytes());
    format!("ses_{}", deveco_suffix(&digest[..16]))
}

/// 当前用户消息的 ID：`msg_` + 26 位。
///
/// 由「会话 + 最后一条 user 文本」派生，所以同一条用户消息触发的多步工具循环
/// 复用同一个 task id；用户发出新消息才换新 id。不能用随机数：每一步都换 id
/// 等于每步一个新任务，上游会按任务重新排队。
pub fn message_id_for(conversation: &str, body: &Value) -> String {
    let last_user = body["messages"]
        .as_array()
        .and_then(|messages| messages.iter().rev().find(|message| message["role"] == "user"))
        .map(|message| message["content"].to_string())
        .unwrap_or_default();
    let digest = Sha256::digest(format!("task:{conversation}:{last_user}").as_bytes());
    format!("msg_{}", deveco_suffix(&digest[..16]))
}

/// 官方项目 ID：40 位 hex（项目首次打开时生成并持久化）。插件没有项目目录概念，用固定派生值。
pub fn project_id() -> String {
    let digest = Sha256::digest(b"agent2api-wasm-deveco:project");
    hex(&digest[..20])
}

pub fn base64_decode(value: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| Error::http(503, "主程序随机数据编码无效"))
}

pub fn encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
