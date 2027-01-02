//! 网络错误与上游拒绝的归一。

use agent2api_wasm_sdk::{json, Error, Value};

pub fn transport(error: Error) -> Error {
    match error.code.as_deref() {
        Some("timeout") => Error::http(504, "DevEco Code 请求超时").with_code("timeout"),
        Some("aborted") => Error::http(499, "DevEco Code 请求已取消").with_code("aborted"),
        Some("forbidden") => Error::http(403, "请求缺少主程序授权").with_code("forbidden"),
        _ => Error::http(502, "DevEco Code 网络请求失败，请检查代理或稍后重试")
            .with_code("deveco_transport"),
    }
}

/// 上游的拒绝可能藏在三种地方：真实非 2xx、HTTP 200 包着的 JSON 错误体、SSE 里的错误帧。
/// 返回 `(应报给宿主的 status, 是否只是排队)`。
///
/// 这套映射来自同类实现的实测（magpie-deveco-auth v0.1.6 / v0.1.7）：
/// - `type: "WaitingInLine"` 或 406 + 排队字样 → 429（让宿主切下一个账号/模型，而不是当成格式错误）
/// - `当前内置模型服务繁忙` / `ModelServiceError` / `QueueCapacityExceeded` → 503（过载，可退避重试）
/// - `OverLimitRequestBody` → 400（上下文超限）
pub fn refusal_status(parsed: &Value, http_status: u16) -> Option<(u16, bool)> {
    if !parsed.is_object() {
        return None;
    }
    let err = if parsed["error"].is_object() { &parsed["error"] } else { parsed };
    let kind = err["type"].as_str().unwrap_or("");
    let message = err["message"].as_str().unwrap_or("");
    let code = err["code"]
        .as_i64()
        .or_else(|| err["code"].as_str().and_then(|text| text.trim().parse().ok()));
    let text = format!("{kind} {message}").to_ascii_lowercase();
    let busy = text.contains("服务繁忙")
        || text.contains("model service")
        || kind.contains("QueueCapacityExceeded")
        || kind.contains("QueueFull")
        || kind.contains("QueueExceeded");
    let waiting = kind == "WaitingInLine"
        || ((code == Some(406) || http_status == 406)
            && (text.contains("waitinginline") || text.contains("排队") || text.contains("队列")));
    if waiting {
        return Some((429, true));
    }
    // 「新会话创建过密」：上游用 403 + UserSessionLimitExceeded 表达，但它不是凭证
    // 失效，而是账号维度的限流。必须映射成 429：宿主对 429 是「冷却 + 换号」，
    // 对 403 只会「刷新同一账号再试一次」——那会连刷两次限流、仍然失败。
    let session_limit = kind.contains("SessionLimit")
        || text.contains("session request rate")
        || text.contains("new session");
    if session_limit {
        return Some((429, false));
    }
    if (http_status == 403 || code == Some(403) || kind.contains("ModelServiceError")) && busy {
        return Some((503, false));
    }
    if kind == "OverLimitRequestBody" {
        return Some((400, false));
    }
    if let Some(code) = code.filter(|code| (400..=599).contains(code)) {
        return Some((code as u16, false));
    }
    None
}

pub fn refusal_error(status: u16, raw: &str, _waiting: bool) -> Error {
    let snippet: String = raw.chars().take(400).collect();
    let message = format!("DevEco Code 返回 HTTP {status}：{snippet}");
    let code = match status {
        429 => "deveco_quota_limited",
        401 | 403 => "deveco_token_rejected",
        451 => "deveco_region_blocked",
        _ => "deveco_upstream",
    };
    Error::http(status, message).with_code(code)
}
/// 从上游错误体里取业务码（`code` 数字或数字字符串 / `error.code`）。
pub fn upstream_error_code(body: &Value) -> Option<i64> {
    let candidates = [
        &body["error"]["code"],
        &body["upstreamCode"],
        &body["code"],
        &body["providerCode"],
    ];
    candidates.iter().find_map(|value| {
        value
            .as_i64()
            .or_else(|| value.as_str().and_then(|text| text.trim().parse::<i64>().ok()))
    })
}

/// 内容策略拦截的弱识别：上游没有统一业务码，只能在文案上找典型措辞。
pub fn content_blocked(message: &str, provider_code: Option<&str>) -> bool {
    let text = message.to_ascii_lowercase();
    let code = provider_code.unwrap_or("").to_ascii_lowercase();
    code.contains("content_block")
        || code.contains("content_policy")
        || [
            "content policy",
            "content filter",
            "content blocked",
            "content moderation",
            "sensitive content",
            "inappropriate content",
            "内容审核",
            "内容违规",
            "违规内容",
            "敏感词",
            "合规拦截",
        ]
        .iter()
        .any(|keyword| text.contains(keyword))
}

/// 返回 provider-protocol 的 `ErrorClass`（封闭四档：quota_limited / token_expired /
/// content_blocked / fatal）。宿主会把这个 JSON 直接反序列化成那个枚举；多写一个
/// kind（如以前误用的 auth / rate_limit / transient）会让整次分类解析失败，宿主把
/// 所有上游错误退化成 Fatal 并吞掉原始文案。
pub fn classify(status: u16, body: &Value) -> Value {
    let message = body["error"]["message"]
        .as_str()
        .or_else(|| body["message"].as_str())
        .unwrap_or("")
        .to_string();
    let provider_code = body["providerCode"]
        .as_str()
        .or_else(|| body["error"]["code"].as_str());
    let upstream_code = upstream_error_code(body);

    if status == 401 || status == 403 {
        return json!({ "kind": "token_expired", "message": message });
    }
    // 排队（WaitingInLine / code 406）在类目的实现里会被误判成格式错误而中止整条路由，
    // 这里统一按限流处理，让宿主去切下一个账号或模型。
    if let Some((mapped, waiting)) = refusal_status(body, status) {
        if mapped == 429 || waiting {
            return json!({
                "kind": "quota_limited",
                "status": 429,
                "message": message,
                "reset_at": body["resetAt"].as_i64().or_else(|| body["reset_at"].as_i64()),
                "upstream_code": upstream_code
            });
        }
    }
    if status == 429 {
        let reset_at = body["resetAt"]
            .as_i64()
            .or_else(|| body["reset_at"].as_i64());
        return json!({
            "kind": "quota_limited",
            "status": status,
            "message": message,
            "reset_at": reset_at,
            "upstream_code": upstream_code
        });
    }
    // 451 / 4xx / 5xx 等在协议里没有更细的档位，统一 Fatal 原样透传；
    // 5xx 的原地退避由宿主对 Fatal 的通用重试兜底负责。
    let status = if (400..600).contains(&status) { status } else { 502 };
    if content_blocked(&message, provider_code) {
        return json!({
            "kind": "content_blocked",
            "status": status,
            "message": message,
            "upstream_code": upstream_code
        });
    }
    json!({ "kind": "fatal", "status": status, "message": message, "upstream_code": upstream_code })
}
