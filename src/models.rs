//! 模型目录：远程拉取、按账号缓存、失败不内置快照。
use agent2api_wasm_sdk::{self as sdk, http, json, state::Scope, Error, Result, Value};

use crate::endpoints::{CHAT_UA, MAX_ERROR_BYTES, MAX_MODEL_LEN, MODELS_KEY, MODELS_TTL_MS, PLUGIN_VERSION};
use crate::errors::transport;
use crate::token::ensure;

pub fn model_row_caps(id: &str, name: &str, tools: bool, reasoning: bool, images: bool) -> Value {
    json!({
        "id": id,
        "name": name,
        "supportsToolCall": tools,
        "supportsReasoning": reasoning,
        "supportsImages": images
    })
}

/// 登录后按服务端 modelConfig 动态刷新模型表；不保留内置快照。
pub fn fetch_models(access: &str) -> Result<(Vec<Value>, i64)> {
    let url = format!(
        "https://cn.devecostudio.huawei.com/codeGenie/modelConfig?localVersion=0&pluginVersion={PLUGIN_VERSION}"
    );
    let headers = json!({
        "accept": "*/*",
        "content-type": "application/json",
        "user-agent": CHAT_UA,
        "authorization": format!("Bearer {access}")
    });
    let response = http::open("GET", &url, headers, None).map_err(transport)?;
    if !(200..300).contains(&response.status) {
        return Err(Error::http(response.status, "模型目录读取失败").with_code("deveco_model_list"));
    }
    let bytes = response.bytes(MAX_ERROR_BYTES).map_err(transport)?;
    let body: Value = serde_json::from_slice(&bytes)
        .map_err(|_| Error::http(502, "模型目录没有返回 JSON").with_code("deveco_model_list"))?;
    let mut models = Vec::new();
    if let Some(groups) = body["body"]["inner_models"].as_array() {
        for group in groups {
            let Some(configs) = group["model_configs"].as_array() else {
                continue;
            };
            for config in configs {
                let Some(id) = config["model_id"].as_str().filter(|id| !id.is_empty()) else {
                    continue;
                };
                let tools = config["tool_call_mode"].as_str() == Some("tool_calls");
                let reasoning = config["thinking_mode"].as_str() == Some("on");
                let images = config["input_modalities"]
                    .as_array()
                    .is_some_and(|items| items.iter().any(|item| item.as_str() == Some("image")));
                models.push(model_row_caps(id, id, tools, reasoning, images));
            }
        }
    }
    if models.is_empty() {
        return Err(Error::http(502, "服务端 modelConfig 没有返回任何模型").with_code("deveco_model_empty"));
    }
    Ok((models, sdk::now()))
}

/// 读当前账号的模型缓存（账号作用域）。没有账号或缓存过期时返回 None。
pub fn cached_models() -> Option<(Vec<Value>, i64)> {
    let snapshot = sdk::state::get(Scope::Account, MODELS_KEY, 1).ok()?;
    if !snapshot.compatible {
        return None;
    }
    let refreshed_at = snapshot.value["refreshed_at"].as_i64().unwrap_or(0);
    if refreshed_at <= 0 || sdk::now().saturating_sub(refreshed_at) > MODELS_TTL_MS {
        return None;
    }
    let models = snapshot.value["models"]
        .as_array()?
        .iter()
        .filter(|model| model["id"].as_str().is_some_and(|id| !id.is_empty()))
        .cloned()
        .collect::<Vec<_>>();
    (!models.is_empty()).then_some((models, refreshed_at))
}

pub fn remember_models(models: &[Value], refreshed_at: i64) {
    if models.is_empty() {
        return;
    }
    let Ok(snapshot) = sdk::state::get(Scope::Account, MODELS_KEY, 1) else {
        return;
    };
    let _ = sdk::state::compare_exchange(
        Scope::Account,
        MODELS_KEY,
        1,
        snapshot.revision,
        json!({ "models": models, "refreshed_at": refreshed_at }),
        7 * 24 * 60 * 60 * 1000,
    );
}

pub fn model_payload(models: Vec<Value>, refreshed_at: i64, remote: bool) -> Value {
    let count = models.len();
    json!({
        "models": models,
        "refreshed": remote,
        "count": count,
        "meta": { "remote": remote, "refreshed_at": refreshed_at }
    })
}

/// 添加账号后宿主第一次取模型清单时自动拉远程目录；失败不阻断账号添加。
pub fn load_models() -> Value {
    if let Some((models, refreshed_at)) = cached_models() {
        return model_payload(models, refreshed_at, true);
    }
    match ensure(false).and_then(|access| fetch_models(&access)) {
        Ok((models, refreshed_at)) => {
            remember_models(&models, refreshed_at);
            model_payload(models, refreshed_at, true)
        }
        Err(error) => json!({
            "models": [],
            "refreshed": false,
            "count": 0,
            "message": format!("自动获取模型失败：{}", error.message),
            "meta": { "remote": false, "refreshed_at": 0 }
        }),
    }
}

/// 只允许字母、数字、点、下划线和横线：它要进请求体。
pub fn model_segment(raw: &str) -> Result<String> {
    let model = raw.trim();
    if model.is_empty() {
        return Err(Error::http(400, "请求没有指定模型"));
    }
    if model.len() > MAX_MODEL_LEN
        || !model
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(Error::http(400, "模型名只能是字母、数字、点、下划线或横线"));
    }
    Ok(model.to_string())
}
