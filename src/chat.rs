//! 对话转发：会话 ID、上游请求头、SSE 逐帧透传。

use agent2api_wasm_sdk::{self as sdk, http, json, sse::SseDecoder, Error, Result, Value};
use sha2::{Digest, Sha256};

use crate::endpoints::{CHAT_COMPLETIONS_UA, CHAT_UA, CLIENT_VERSION, EXIT_QUEUE, MAAS, MAX_ERROR_BYTES};
use crate::errors::{refusal_error, refusal_status, transport, upstream_error_code};
use crate::ids::{encode, hex, message_id_for, project_id, session_id_for, uuid32_stable};
use crate::models::model_segment;
use crate::token::ensure;

/// 稳定会话键：system + 第一条 user 文本，sha256 截 32 hex（网关限制 Session-Id ≤32）。
pub fn conversation_key(body: &Value) -> String {
    let mut hasher = Sha256::new();
    if let Some(system) = body["messages"]
        .as_array()
        .and_then(|messages| messages.iter().find(|message| message["role"] == "system"))
    {
        hasher.update(system["content"].to_string().as_bytes());
    }
    if let Some(user) = body["messages"]
        .as_array()
        .and_then(|messages| messages.iter().find(|message| message["role"] == "user"))
    {
        hasher.update(user["content"].to_string().as_bytes());
    }
    let digest = hasher.finalize();
    hex(&digest[..16])
}

/// 释放这一轮占的上游队列槽；失败不影响已经发出的回复。
/// 官方 0.2.6 实测：`POST ?modelId=<model>`，头只带 Authorization / Chat-Id / Content-Type /
/// Session-Id / UA / Accept，body 为空（没有 x-deveco-session / x-deveco-task）。
pub fn exit_queue(model: &str, token: &str, session_id: &str, chat_id: &str) {
    let url = format!("{EXIT_QUEUE}?modelId={}", encode(model));
    let headers = json!({
        "accept": "*/*",
        "content-type": "application/json",
        "authorization": format!("Bearer {token}"),
        "Session-Id": session_id,
        "Chat-Id": chat_id,
        "user-agent": CHAT_UA
    });
    if let Ok(response) = http::open("POST", &url, headers, None) {
        let _ = response;
    }
}

pub fn forward(mut params: Value) -> Result<()> {
    let input = sdk::take_body(&mut params).unwrap_or(Value::Null);
    if !input.is_object() {
        return Err(Error::http(400, "对话请求体必须是 JSON 对象"));
    }
    let model = model_segment(input["model"].as_str().unwrap_or(""))?;
    let mut body = input;
    body["model"] = json!(model);
    // 上游只认 `thinking: {"type":"enabled"}` 才开思考；档位来自 reasoning_effort
    // （客户端自带或宿主 reasoning_patch 注入），这里补齐开关并归一档位。
    crate::reasoning::apply(&mut body);
    // 上游分两条路：`/chat/completions` 只出 SSE（对 application/json 回 406），
    // `/no-stream/chat/completions` 只出 JSON。0.0.24 一律强改 stream=true，
    // 于是非流式调用方也被塞进 SSE。这里按调用方原始意图选路径。
    let wants_stream = body["stream"].as_bool().unwrap_or(true);
    body["stream"] = json!(wants_stream);

    let token = ensure(false)?;

    // 官方 0.3.1 的头组装（`Gp` 函数）：
    //   x-deveco-session / Session-Id  = ses_...   （跨轮次稳定，≤31 字符）
    //   Chat-Id                        = 32 位无连字符 UUIDv4（按 session 复用）
    //   x-deveco-task                  = **当前用户消息的 msg_ id**（同一条消息的多步工具循环复用）
    //   x-deveco-client                = deveco-code@<version>（插件形态时是 deveco-code-plugin@…）
    // 0.0.24 把这条写成了 `"cli"`，还没发 x-deveco-task —— 上游按会话/任务做限流与排队，
    // 缺任务头会退化成一条消息一个新任务的观感。
    let conversation = conversation_key(&body);
    let session_id = session_id_for(&conversation);
    let chat_id = uuid32_stable(&format!("chat:{conversation}"));
    let task_id = message_id_for(&conversation, &body);
    let headers = json!({
        "accept": "*/*",
        "content-type": "application/json",
        "authorization": format!("Bearer {token}"),
        "Chat-Id": chat_id,
        "Session-Id": session_id,
        "user-agent": CHAT_COMPLETIONS_UA,
        "X-DevEco-Improvement-Enabled": "false",
        "lang": "en",
        "x-deveco-client": format!("deveco-code@{CLIENT_VERSION}"),
        "x-deveco-project": project_id(),
        "x-deveco-task": task_id,
        "x-deveco-session": session_id
    });

    let url = if wants_stream {
        format!("{MAAS}/chat/completions")
    } else {
        format!("{MAAS}/no-stream/chat/completions")
    };
    // 对话超时交给宿主，插件不写死上限（流式长回答靠数据持续到达）。
    let mut response = http::open("POST", &url, headers, Some(&body))
        .map_err(transport)?;
    // 排队/过载不在插件里 sleep 重试：WASM 没有定时器，硬等只会占住并发槽。
    // 这里统一把 406(排队) / 403(过载) 归一成 429，交给宿主的冷却与换号策略——
    // 同类实现 v0.1.6/v0.1.7 正是靠这一步让高峰期能自动切换账号。
    let _ = &mut response;

    if !(200..300).contains(&response.status) {
        let status = response.status;
        let bytes = response.bytes(MAX_ERROR_BYTES).map_err(transport)?;
        let text = String::from_utf8_lossy(&bytes);
        let snippet: String = text.chars().take(400).collect();
        let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let upstream_code = upstream_error_code(&parsed);
        // 上游原始文案尽量带上：宿主 classify 会把这条 message 原样回给客户端。
        let detail = if snippet.trim().is_empty() {
            String::new()
        } else {
            format!("：{snippet}")
        };
        // 先看上游在正文里给了什么：排队 / 过载 / 上下文超限都要单独归一，
        // 否则 403 会被当成「令牌被拒」直接让账号进入冷却，403 其实是忙。
        let refusal = refusal_status(&parsed, status);
        let effective = refusal.map(|(mapped, _)| mapped).unwrap_or(status);
        let mut failure = match effective {
            401 => Error::http(
                401,
                format!("DevEco Code 拒绝了令牌（HTTP {status}），请重新导入 JWT 或 access token{detail}"),
            )
            .with_code("deveco_token_rejected"),
            429 => Error::http(429, format!("DevEco Code 排队或额度已用尽，请稍后重试（HTTP {status}）{detail}"))
                .with_code("deveco_quota_limited"),
            503 => Error::http(503, format!("DevEco Code 模型服务繁忙，请稍后重试（HTTP {status}）{detail}"))
                .with_code("deveco_upstream_busy"),
            400 => Error::http(400, format!("DevEco Code 拒绝了这次请求（HTTP {status}）{detail}"))
                .with_code("deveco_bad_request"),
            451 => Error::http(451, format!("DevEco Code 在当前地区/合规状态下不可用{detail}"))
                .with_code("deveco_region_blocked"),
            _ => Error::http(effective, format!("DevEco Code 返回 HTTP {status}{detail}")),
        };
        failure.upstream_code = upstream_code;
        return Err(failure);
    }

    // 非流式：上游给整块 JSON，原样包成一个 SSE 事件回给宿主（宿主侧统一走流）。
    if !wants_stream {
        let bytes = response.bytes(MAX_ERROR_BYTES).map_err(transport)?;
        let text = String::from_utf8_lossy(&bytes);
        let trimmed = text.trim();
        // 上游有时用 HTTP 200 包一个错误体，这层在同类实现里是常见坑，这里先认出来。
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            if let Some(refusal) = refusal_status(&parsed, 200) {
                exit_queue(&model, &token, &session_id, &chat_id);
                return Err(refusal_error(refusal.0, trimmed, refusal.1));
            }
        }
        sdk::stream_head(200)?;
        if !trimmed.is_empty() {
            sdk::stream_bytes(format!("data: {trimmed}\n\n").as_bytes())?;
        }
        sdk::stream_bytes(b"data: [DONE]\n\n")?;
        exit_queue(&model, &token, &session_id, &chat_id);
        return Ok(());
    }

    // ── 边读边转发；首个可解析事件决定「发不发 200」────────────────────
    //
    // 上游（DevEco MaaS）会把「限流 / 会话过密」包在 HTTP 200 的 SSE 首帧里，
    // 老顺序是先发 200 再读流，客户端只看到「200 然后断流」。所以首个事件要先判一次：
    // 是拒绝就返回真实状态码（宿主据此冷却换号），是正文才发 200 并原样转发。
    //
    // ⚠ 绝不能「读到第一帧就 break」：一个 TCP chunk 里常常有多个 data: 帧
    // （role 帧与首段正文同批到达），跳出会把同批次剩下的帧丢掉，
    // 客户端表现为「回复从中间开始」——这里用 head_sent 标记逐帧处理，任何一帧都不跳过。
    let mut decoder = SseDecoder::default();
    let mut head_sent = false;
    while let Some(bytes) = response.read().map_err(transport)? {
        for data in decoder.push(&bytes)? {
            let event = data.trim();
            if event.is_empty() {
                continue;
            }
            if event == "[DONE]" {
                // 上游收尾。若一帧正文都没发过，也要先补上 200 再收尾。
                if !head_sent {
                    sdk::stream_head(200)?;
                }
                sdk::stream_bytes(b"data: [DONE]\n\n")?;
                exit_queue(&model, &token, &session_id, &chat_id);
                return Ok(());
            }
            let Ok(parsed) = serde_json::from_str::<Value>(event) else {
                // 不是 JSON 的帧：当作正文原样转发（也算上游已开始出字）。
                if !head_sent {
                    sdk::stream_head(200)?;
                    head_sent = true;
                }
                sdk::stream_bytes(format!("data: {event}\n\n").as_bytes())?;
                continue;
            };
            // 拒绝帧是数据不是正文：转发出去客户端会当成正常增量。
            // 尚未发 200 时返回真实状态码；已发 200 只能按错误收尾（无法回收状态码）。
            if let Some(refusal) = refusal_status(&parsed, 200).filter(|_| parsed.get("choices").is_none()) {
                exit_queue(&model, &token, &session_id, &chat_id);
                return Err(refusal_error(refusal.0, event, refusal.1));
            }
            if !head_sent {
                sdk::stream_head(200)?;
                head_sent = true;
            }
            sdk::stream_bytes(format!("data: {event}\n\n").as_bytes())?;
        }
    }
    // 上游没给 [DONE] 也要给客户端一个正常收尾，否则部分客户端会一直等。
    if !head_sent {
        sdk::stream_head(200)?;
    }
    sdk::stream_bytes(b"data: [DONE]\n\n")?;
    exit_queue(&model, &token, &session_id, &chat_id);
    Ok(())
}
