//! DevEco Code 内置模型通道（华为 codeGenie MaaS）适配。
//!
//! 对齐 @deveco/deveco-code 0.3.1（2026-12-21 npm latest）的登录实现：
//! - 对话：`POST https://cn.devecostudio.huawei.com/sse/codeGenie/maas/v2/chat/completions`
//!   （模型只放在请求体 `model` 字段，路径里不带模型段）
//! - 凭据：`GET /authrouter/auth/api/jwToken/check`，头 `refresh: false|true` + `jwtToken`
//!   返回 `{status, userInfo:{accessToken, refreshToken, nationalCode, realName}}`
//! 账号导入方式（网页登录已移除：华为 1008 的回跳是 Origin: null 的跨站 POST 表单，
//! 宿主 loopback 会按 Origin 白名单拒掉，WASM 插件也开不了 socket，故改由仓库自带的
//! `tools/login-helper.mjs` 在本机代收、当场换出 JWT）：
//! 1. 粘贴 JWT：推荐。用 `tools/login-helper.mjs` 登录后自动复制，可自动续期
//!    （`refresh=true` 会顺带换新 JWT，必须回写）。
//! 2. 粘贴 access：一次性。
//! 3. 导入凭据文件：`tools/decrypt-token.mjs` 导出的明文 JSON / 密文配置包。

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use agent2api_wasm_sdk::{self as sdk, http, json, state::Scope, sse::SseDecoder, Error, Result, Value};
use sha2::{Digest, Sha256};

sdk::export_provider!(handle);

mod import;

const PROVIDER: &str = "deveco";
const LABEL: &str = "DevEco Code";
const MAAS: &str = "https://cn.devecostudio.huawei.com/sse/codeGenie/maas/v2";
const JWT_CHECK: &str = "https://cn.devecostudio.huawei.com/authrouter/auth/api/jwToken/check";
const USAGE_QUOTA: &str = "https://cn.devecostudio.huawei.com/sse/codeGenie/queryUsageQuota";
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const MODELS_KEY: &str = "deveco.models";
/// 模型目录缓存一天；添加账号后的第一次 `models.list` 会自动拉远程目录。
const MODELS_TTL_MS: i64 = 24 * 60 * 60 * 1000;
/// 0.3.1 二进制里的 `Pe = "0.3.1"`：`x-deveco-client` 是 `deveco-code@${Pe}`，
/// `User-Agent` 走 `deveco/${Pe}`。保持裸版本号，加 `-stable` 反而是另一套标识。
const CLIENT_VERSION: &str = "0.3.1";
const CHAT_UA: &str = "deveco/0.3.1";
/// 对话 UA：`deveco/<version>` 由 ai-sdk 追加 provider-utils / bun 版本。
const CHAT_COMPLETIONS_UA: &str = "deveco/0.3.1 ai-sdk/provider-utils/4.0.23 runtime/bun/1.4.2";
/// 模型目录的 pluginVersion 必须是 `CLI.<clientVersion>`。
/// 0.3.1 二进制里是 `pluginVersion=CLI.${Pe}`，而 `Pe = "0.3.1"`，
/// 所以真实取值是 `CLI.0.3.1`；裸版本号会被上游当成另一个插件。
const PLUGIN_VERSION: &str = "CLI.0.3.1";
/// 官方会话 / 消息 ID 用的 base62 字母表（0-9A-Za-z）。
const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const EXIT_QUEUE: &str = "https://cn.devecostudio.huawei.com/sse/codeGenie/exitSessionQueue";
/// 单次对话请求的硬上限（毫秒）。官方客户端没有固定上限，这里是防挂死的保守值。
const CHAT_TIMEOUT_MS: u64 = 10 * 60 * 1000;
const MAX_ERROR_BYTES: usize = 256 * 1024;
const MAX_MODEL_LEN: usize = 96;
/// access 的寿命没有随响应下发；按客户端习惯保守估 30 分钟，提前 5 分钟换。
const ACCESS_TTL_MS: i64 = 30 * 60 * 1000;
const ACCESS_LEAD_MS: i64 = 5 * 60 * 1000;

fn model_row_caps(id: &str, name: &str, tools: bool, reasoning: bool, images: bool) -> Value {
    json!({
        "id": id,
        "name": name,
        "supportsToolCall": tools,
        "supportsReasoning": reasoning,
        "supportsImages": images
    })
}

/// 登录后按服务端 modelConfig 动态刷新模型表；不保留内置快照。
fn fetch_models(access: &str) -> Result<(Vec<Value>, i64)> {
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
fn cached_models() -> Option<(Vec<Value>, i64)> {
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

fn remember_models(models: &[Value], refreshed_at: i64) {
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

fn model_payload(models: Vec<Value>, refreshed_at: i64, remote: bool) -> Value {
    let count = models.len();
    json!({
        "models": models,
        "refreshed": remote,
        "count": count,
        "meta": { "remote": remote, "refreshed_at": refreshed_at }
    })
}

/// 添加账号后宿主第一次取模型清单时自动拉远程目录；失败不阻断账号添加。
fn load_models() -> Value {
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

fn metadata() -> Value {
    use sdk::error_rules::{attach, class};
    let meta = json!({
        "id": PROVIDER,
        "label": LABEL,
        "order": 43,
        "capabilities": {
            "chat": true, "stateful": false, "refresh": true, "model_refresh": true,
            "usage": true, "checkin": false, "claims": false, "web_login": false,
            "sse_model_rewrite": false, "sse_strip_newline_chunks": false,
            "anonymous_default_session": false, "system_proxy_when_unset": false,
            "refresh_uses_account": true, "supports_default_model": false,
            "env_credentials": false
        },
        "login_methods": [
            {
                "kind": "token",
                "label": "粘贴 JwtToken",
                "placeholder": "三段式 JWT，例如 eyJhbGciOi...",
                "extra_fields": []
            },
            {
                "kind": "token",
                "label": "粘贴 AccessToken",
                "placeholder": "Bearer 后面那串，例如 eyJhbGciOi...",
                "extra_fields": []
            },
            {
                "kind": "token",
                "label": "导入凭据文件",
                "placeholder": "decrypt-token.mjs --json / --bundle 导出的 JSON",
                "extra_fields": []
            }
        ],
        "account_features": {
            "identifier": ["uid"],
            "long_lived": false,
            "usage": true,
            // 余额格「积分明细」入口：申报后宿主才会给可点击的明细卡片。
            // 承诺 query_usage 产出 credits[]（见 credit_report / usage_report）。
            "credit_detail": true
        }
    });
    attach(
        meta,
        vec![
            class("rate_limit", &[429], &["deveco_quota_limited"]),
            class("auth", &[401, 403], &["deveco_token_rejected"]),
            class("unsupported", &[451], &["deveco_region_blocked"]),
            class("transient", &[500, 502, 503, 504], &[]),
        ],
        vec![],
    )
}

/// 只允许字母、数字、点、下划线和横线：它要进请求体。
fn model_segment(raw: &str) -> Result<String> {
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

fn access_token(secret: &Value) -> Result<String> {
    let token = secret["access"]
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::http(401, "DevEco Code 账号缺少 access token，请重新导入"))?;
    if token.len() > 8192 {
        return Err(Error::http(401, "access token 过长，请确认复制的是令牌本身"));
    }
    Ok(token.to_string())
}

fn stored_jwt(secret: &Value) -> Option<String> {
    secret["jwt"]
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// 上游把布尔值写成字符串很常见："true" / "1" / true 都算真。
fn truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::String(text) => text.trim().eq_ignore_ascii_case("true") || text.trim() == "1",
        Value::Number(number) => number.as_i64() == Some(1),
        _ => false,
    }
}

fn tail(token: &str) -> String {
    token.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect()
}

fn identity_of(value: &str) -> String {
    format!("deveco-{}", &format!("{:x}", Sha256::digest(value.as_bytes()))[..16])
}

/// 拿 JWT 换一对新令牌。refresh=true 时由服务端顺带续期 JWT 自身。
fn exchange(jwt: &str, refresh: bool) -> Result<Value> {
    exchange_with(jwt, refresh, json!({}))
}

fn exchange_with(jwt: &str, refresh: bool, extra: Value) -> Result<Value> {
    let mut headers = json!({
        "accept": "application/json",
        "accept-language": "zh-CN",
        "lang": "zh-CN",
        "user-agent": UA,
        "refresh": if refresh { "true" } else { "false" },
        "jwtToken": jwt
    });
    if let Some(extra) = extra.as_object() {
        for (key, value) in extra {
            headers[key] = value.clone();
        }
    }
    let response = http::open("GET", JWT_CHECK, headers, None).map_err(transport)?;
    let status = response.status;
    let bytes = response.bytes(MAX_ERROR_BYTES).map_err(transport)?;
    if !(200..300).contains(&status) {
        let text = String::from_utf8_lossy(&bytes);
        let snippet: String = text.trim().chars().take(160).collect();
        let detail = if snippet.is_empty() {
            String::new()
        } else {
            format!("：{snippet}")
        };
        return Err(Error::http(status, format!("DevEco 登录校验返回 HTTP {status}{detail}"))
            .with_code("deveco_jwt_rejected"));
    }
    let body: Value = serde_json::from_slice(&bytes)
        .map_err(|_| Error::http(502, "DevEco 登录校验没有返回 JSON").with_code("deveco_jwt_rejected"))?;
    if body["status"].as_bool() != Some(true) {
        return Err(Error::http(
            401,
            body["message"].as_str().unwrap_or("DevEco 拒绝了这个 JWT，请重新登录后再粘贴"),
        )
        .with_code("deveco_jwt_rejected"));
    }
    let info = &body["userInfo"];
    let access = info["accessToken"]
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::http(502, "登录校验没给 accessToken").with_code("deveco_jwt_rejected"))?;
    let country = info["nationalCode"].as_str().unwrap_or("").trim().to_uppercase();
    if !country.is_empty() && country != "CN" {
        return Err(Error::http(451, "DevEco Code 只对中国区华为账号开放").with_code("deveco_region_blocked"));
    }
    Ok(json!({
        "access": access,
        "jwt": jwt,
        "refreshToken": info["refreshToken"].as_str().unwrap_or(""),
        // 华为这个字段是字符串 "true"/"false"，`as_bool()` 对字符串一律 None，
        // 于是已实名账号全被标成未实名（magpie-deveco-auth Issue #1 就是这个）。
        "realName": truthy(&info["realName"]),
        "country": country,
        "rotatedAt": sdk::now()
    }))
}

fn transport(error: Error) -> Error {
    match error.code.as_deref() {
        Some("timeout") => Error::http(504, "DevEco Code 请求超时").with_code("timeout"),
        Some("aborted") => Error::http(499, "DevEco Code 请求已取消").with_code("aborted"),
        Some("forbidden") => Error::http(403, "请求缺少主程序授权").with_code("forbidden"),
        _ => Error::http(502, "DevEco Code 网络请求失败，请检查代理或稍后重试")
            .with_code("deveco_transport"),
    }
}

/// 面板把「粘贴 DevEco 登录 JWT / access」这类 API 方式填的值放在
/// `source.payload.inputs`（键为 prompt key），旧入口才平铺在 `source.payload` 上。
/// 只读顶层会让合法粘贴被判成「没填」，所以两层都查：inputs 优先，顶层兜底。
fn manual_raw(payload: &Value) -> Option<String> {
    const KEYS: [&str; 7] = [
        "credentialJson",
        "jwtToken",
        "jwt",
        "accessToken",
        "access",
        "token",
        "credential",
    ];
    let layers = [payload.get("inputs"), Some(payload)];
    for layer in layers.into_iter().flatten() {
        for key in KEYS {
            if let Some(value) = layer.get(key).and_then(Value::as_str) {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    // 有的入口会把值塞进单个未命名输入：inputs 里只有一个非空字符串时也收下。
    if let Some(inputs) = payload.get("inputs").and_then(Value::as_object) {
        let mut values = inputs.values().filter_map(Value::as_str).map(str::trim).filter(|v| !v.is_empty());
        if let (Some(only), None) = (values.next(), values.next()) {
            return Some(only.to_string());
        }
    }
    None
}

fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let imported = match source["kind"].as_str() {
        Some("manual") => {
            let raw = manual_raw(&source["payload"]).ok_or_else(|| {
                Error::http(400, "请粘贴 DevEco 的 jwtToken、access token 或凭据文件内容")
            })?;
            import::from_text(&raw)
        }
        Some("file_text") => import::from_text(source["content"].as_str().unwrap_or("")),
        Some("file_base64") => Err(Error::http(
            400,
            "DevEco Code 只接受文本凭据文件（JSON / txt），不支持二进制文件",
        )),
        _ => Err(Error::http(400, "DevEco Code 不支持这种导入方式")
            .with_code("deveco_import_unsupported")),
    }?;
    build_account(imported, params["name"].as_str())
}

fn build_account(imported: import::Imported, preferred: Option<&str>) -> Result<Value> {
    let preferred = preferred.map(str::trim).filter(|name| !name.is_empty());
    let identity_source = imported
        .jwt
        .as_deref()
        .or(imported.access.as_deref())
        .ok_or_else(|| Error::http(400, "凭据文件里没有可用的令牌"))?;
    let default_name = format!("{LABEL} {}", tail(identity_source));
    let name = preferred.unwrap_or(&default_name).to_string();

    let secret = if let Some(jwt) = imported.jwt.as_deref() {
        match exchange(jwt, false) {
            Ok(mut entry) => {
                if entry["refreshToken"].as_str().unwrap_or("").is_empty() {
                    if let Some(refresh) = imported.refresh.as_deref() {
                        entry["refreshToken"] = json!(refresh);
                    }
                }
                entry["name"] = json!(name);
                entry
            }
            // JWT 过期但文件里还有 access：先按一次性账号导入，至少能马上对话。
            Err(error) => match imported.access.as_deref() {
                Some(access) if !access.is_empty() => json!({
                    "access": access,
                    "name": name,
                    "refreshToken": imported.refresh,
                    "rotatedAt": sdk::now()
                }),
                _ => return Err(error),
            },
        }
    } else {
        let access = imported
            .access
            .as_deref()
            .ok_or_else(|| Error::http(400, "凭据文件里没有可用的令牌"))?;
        json!({
            "access": access,
            "name": name,
            "refreshToken": imported.refresh,
            "rotatedAt": sdk::now()
        })
    };
    Ok(json!({
        "identity": identity_of(identity_source),
        "public": view(&secret),
        "secret": secret,
        "desktop": false
    }))
}

fn view(secret: &Value) -> Value {
    let token = secret["access"].as_str().unwrap_or("");
    // 「可续期」只对真正的母凭据成立：jwtAsAccess 那种是拿 JWT 直接当 Bearer，
    // ensure() 见到标记就原样交回，一次都不会续，标成可续期是骗界面。
    let long_lived = stored_jwt(secret).is_some() && secret["jwtAsAccess"].as_bool() != Some(true);
    json!({
        "name": secret["name"].as_str().unwrap_or(LABEL),
        "tokenTail": tail(token),
        "hasApiKey": !token.is_empty(),
        "hasSession": !token.is_empty(),
        "longLived": long_lived,
        "canRefresh": long_lived,
        "realName": secret["realName"].as_bool().unwrap_or(false)
    })
}

fn ensure(force: bool) -> Result<String> {
    let record = sdk::account()?;
    if sdk::account_disabled(&record) {
        return Err(Error::http(403, "账号已停用").with_code("account_disabled"));
    }
    let mut secret = record["secret"].clone();
    // 历史兜底：某些账号曾把 JWT 直接当 Bearer 存下，这类不再走 jwToken/check。
    if secret["jwtAsAccess"].as_bool() == Some(true) {
        return access_token(&secret);
    }
    let Some(jwt) = stored_jwt(&secret) else {
        // 只粘贴了 access：没有续期凭据，原样交回。
        return access_token(&secret);
    };
    let age = sdk::now().saturating_sub(secret["rotatedAt"].as_i64().unwrap_or(0));
    let stale = secret["access"]
        .as_str()
        .map(str::trim)
        .map(str::is_empty)
        .unwrap_or(true)
        || age >= ACCESS_TTL_MS - ACCESS_LEAD_MS;
    if !force && !stale {
        return access_token(&secret);
    }
    let fresh = exchange(&jwt, true).map_err(|error| {
        if error.status == Some(401) {
            Error::http(401, "DevEco 的登录 JWT 失效了，请重新登录 DevEco Code 后粘贴新的 JWT")
                .with_code("deveco_relogin")
        } else {
            error
        }
    })?;
    secret["access"] = fresh["access"].clone();
    secret["refreshToken"] = fresh["refreshToken"].clone();
    secret["realName"] = fresh["realName"].clone();
    secret["rotatedAt"] = fresh["rotatedAt"].clone();
    // refresh=true 时服务端顺带给的新 JWT 才是母凭据的续期结果：
    // 不回写就一直是旧的那颗，所谓自动续期只能撑到原始 JWT 自己的 exp。
    if let Some(rotated) = fresh["jwt"]
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if rotated != jwt {
            secret["jwt"] = json!(rotated);
        }
    }
    let updated = sdk::host(
        "account.update",
        json!({ "expect": record["secret"], "secret": secret, "public": view(&secret) }),
    )?;
    if updated["updated"].as_bool() == Some(false) {
        // 另一个调用已经换过了：用它写下的值。
        return access_token(&sdk::account()?["secret"]);
    }
    access_token(&secret)
}

/// 从额度响应里取一组同池读数。官方返回的 `usage` 是按模型名展开的 map，
/// 但每个条目数值相同（账号级共享池），所以取第一条有效记录即可。
fn quota_numbers(window: &Value) -> Option<(f64, f64, f64)> {
    let usage = window["usage"].as_object()?;
    for value in usage.values() {
        let Some(total) = value["total"].as_f64().filter(|n| n.is_finite()) else {
            continue;
        };
        let Some(used) = value["used"].as_f64().filter(|n| n.is_finite()) else {
            continue;
        };
        let remaining = value["remaining"]
            .as_f64()
            .filter(|n| n.is_finite())
            .unwrap_or_else(|| (total - used).max(0.0));
        return Some((total, used, remaining.max(0.0)));
    }
    None
}

/// 把额度数字压成中文紧凑串（和同系插件一致的「万 / 亿」口径），
/// 账号余额常常是九位数，直接铺开会把余额列撑爆。
fn amount_text(value: f64) -> String {
    let trim = |v: f64| {
        let text = format!("{v:.2}");
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    };
    if value.abs() >= 1e8 {
        format!("{}亿", trim(value / 1e8))
    } else if value.abs() >= 1e4 {
        format!("{}万", trim(value / 1e4))
    } else {
        format!("{}", value as i64)
    }
}

/// `nextResetTime` 是华为返回的北京时间 `YYYY-MM-DD HH:MM:SS`；
/// 转成宿主额度卡片使用的毫秒时间戳（UTC epoch）。
fn reset_millis(text: &str) -> Option<i64> {
    let parts = text
        .split(|ch: char| !ch.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(str::parse::<i64>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    if parts.len() != 6 {
        return None;
    }
    let (year, month, day, hour, minute, second) =
        (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);
    if !(1970..=2100).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..60).contains(&second)
    {
        return None;
    }
    // Howard Hinnant 的 days_from_civil：先把公历日期换成 UTC 天数。
    let adjusted_year = year - if month <= 2 { 1 } else { 0 };
    let era = if adjusted_year >= 0 { adjusted_year } else { adjusted_year - 399 } / 400;
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    // 华为的 nextResetTime 是北京时间，减 8 小时得到 UTC 时间戳。
    let seconds = days * 86400 + hour * 3600 + minute * 60 + second - 8 * 3600;
    Some(seconds * 1000)
}

/// 积分余额：`POST /codeGenie/credit/query`。
///
/// 返回 `Ok(Some(..))` 表示这个账号开通了积分且读到了；`Ok(None)` 表示没开通（交给额度窗口）；
/// `Err` 只在令牌被拒时抛，避免把「没开通」当成错误打断整张卡片。
fn credit_report(access: &str) -> Result<Option<Value>> {
    let url = "https://cn.devecostudio.huawei.com/codeGenie/credit/query";
    let headers = json!({
        "accept": "*/*",
        "content-type": "application/json;charset=UTF-8",
        "authorization": format!("Bearer {access}"),
        "lang": "cn",
        "user-agent": CHAT_UA
    });
    let response = match http::open("POST", url, headers, Some(&json!({}))) {
        Ok(response) => response,
        // 网络层问题不该让额度卡片整体失败，退回额度窗口。
        Err(_) => return Ok(None),
    };
    let status = response.status;
    let Ok(bytes) = response.bytes(MAX_ERROR_BYTES) else {
        return Ok(None);
    };
    let Ok(body) = serde_json::from_slice::<Value>(&bytes) else {
        return Ok(None);
    };
    let code = body["code"].as_i64();
    let error_code = body["errorCode"].as_i64();
    if code == Some(401) || matches!(error_code, Some(4016) | Some(5002)) {
        return Err(Error::http(401, "DevEco Code 拒绝了令牌，请重新登录")
            .with_code("deveco_token_rejected"));
    }
    // 404 / 501 / 124002：这家没有积分接口；200 + 409：账号未开通积分。
    let missing = status == 404 || status == 501 || (status == 401 && code == Some(124002));
    let not_enabled = status == 200 && code == Some(409);
    if missing || not_enabled || status != 200 || code != Some(200) {
        return Ok(None);
    }
    let data = &body["data"];
    let number = |key: &str| data[key].as_f64().filter(|value| value.is_finite());
    let Some(balance) = number("availableCredit") else {
        return Ok(None);
    };
    let used = number("totalUsedCredit");
    let total = number("totalGrantedCredit");
    let remain = balance.max(0.0);
    // 一比一照 WPS CoMate 的余额形状：钱包只给「余额 + 展示串」，**不带 total**。
    // 宿主 usagePool 见到钱包有 total 就画进度条；comate 不画条、只出文字读数，
    // 已用/总量放余额明细（balanceView + credits 的 grantReason）。带 total 反而会
    // 把这一格变成进度条——这是「还是进度条」的根因。
    let available_view = format!("可用 {} 积分", amount_text(remain));
    let balance_view = match (used, total) {
        (Some(used), Some(total)) => format!(
            "剩 {} / {}（已用 {}）",
            amount_text(remain),
            amount_text(total),
            amount_text(used)
        ),
        _ => format!("剩 {}", amount_text(remain)),
    };
    Ok(Some(json!({
        "provider": PROVIDER,
        "unit": "积分",
        "available": remain,
        "availableView": available_view,
        "balance": remain,
        "used": used,
        "wallets": [{
            "type": "credit_plan",
            "displayName": "积分 · 总量",
            "balance": remain,
            "balanceView": balance_view,
            "unit": "积分"
        }],
        "credits": [{
            "name": "积分",
            "unit": "积分",
            "remain": remain,
            "total": total,
            "used": used,
            "grantReason": match (used, total) {
                (Some(used), Some(total)) => format!("已用 {} / 总量 {}", amount_text(used), amount_text(total)),
                _ => String::new()
            }
        }],
        "subscription": { "planName": LABEL, "status": Value::Null }
    })))
}
/// `usage.query`：复用账号的 access，读取 DevEco 的 24 小时共享额度。
/// 注意不能用 JWT 直接查：JWT 太长，网关会在 header 1000 字符处拒绝。
fn usage_report() -> Result<Value> {
    let access = ensure(false)?;
    // 先查积分：开通了积分的账号，`queryUsageQuota` 并不会给出用户真正看到的池子。
    // 未开通时它回 200 + code 409（或 404/501 表示这家没有积分），再退回额度窗口。
    if let Some(report) = credit_report(&access)? {
        return Ok(report);
    }
    let chat_id = uuid32_random()?;
    let headers = json!({
        "accept": "*/*",
        "content-type": "application/json",
        "authorization": format!("Bearer {access}"),
        "lang": "en",
        "Chat-Id": chat_id,
        "user-agent": CHAT_UA
    });
    let response = http::open("POST", USAGE_QUOTA, headers, Some(&json!({}))).map_err(transport)?;
    let status = response.status;
    let bytes = response.bytes(MAX_ERROR_BYTES).map_err(transport)?;
    let body: Value = serde_json::from_slice(&bytes).map_err(|_| {
        Error::http(502, "DevEco 额度接口没有返回 JSON").with_code("deveco_usage_query")
    })?;
    if matches!(status, 401 | 403) {
        return Err(Error::http(401, "DevEco Code 拒绝了令牌，请重新登录")
            .with_code("deveco_token_rejected"));
    }
    if !(200..300).contains(&status) {
        let snippet: String = String::from_utf8_lossy(&bytes).chars().take(200).collect();
        return Err(Error::http(502, format!("DevEco 额度接口返回 HTTP {status}: {snippet}"))
            .with_code("deveco_usage_query"));
    }
    if body["code"].as_i64().is_some_and(|code| code != 200) {
        let message = body["message"]
            .as_str()
            .or_else(|| body["errorMsg"].as_str())
            .unwrap_or("未知错误");
        return Err(Error::http(502, format!("DevEco 额度接口返回：{message}"))
            .with_code("deveco_usage_query"));
    }
    let data = &body["data"];
    for (key, _window, label) in [
        ("userHourly", "daily", "今日额度"),
        ("userWeekly", "weekly", "本周额度"),
        ("userMonthly", "monthly", "本月额度"),
    ] {
        if data[key]["enabled"] != true {
            continue;
        }
        let Some((total, used, remaining)) = quota_numbers(&data[key]) else {
            continue;
        };
        let reset = data[key]["nextResetTime"].as_str().unwrap_or("");
        let reset_at = reset_millis(reset);
        let period_hours = data[key]["periodHours"].as_i64().unwrap_or(0);
        let validity = (period_hours > 0).then(|| format!("有效期 {period_hours} 小时"));
        // 与积分那条一致：钱包不带 total（否则宿主画进度条），只给展示串；
        // 摘要只放「可用 X Token」，有效期/已用/总量/重置进余额明细（悬停可见）。
        let available_view = format!("可用 {} Token", amount_text(remaining));
        let mut balance_view = format!(
            "剩 {} / {}（已用 {}）",
            amount_text(remaining),
            amount_text(total),
            amount_text(used)
        );
        if let Some(validity) = validity.as_ref() {
            balance_view.push_str(" · ");
            balance_view.push_str(validity);
        }
        if let Some(_at) = reset_at {
            if !reset.is_empty() {
                balance_view.push_str(" · 重置 ");
                balance_view.push_str(reset);
            }
        }
        let wallet_name = match validity.as_ref() {
            Some(validity) => format!("Token · {label}（{validity}）"),
            None => format!("Token · {label}"),
        };
        return Ok(json!({
            "provider": PROVIDER,
            "unit": "Token",
            "available": remaining,
            "availableView": available_view,
            "balance": remaining,
            "used": used,
            "periodHours": period_hours,
            "wallets": [{
                "type": "token_plan",
                "displayName": wallet_name,
                "balance": remaining,
                "balanceView": balance_view,
                "unit": "Token"
            }],
            "credits": [{
                "name": label,
                "remain": remaining,
                "total": total,
                "used": used,
                "unit": "Token",
                "daily": true,
                "grantReason": format!("已用 {} / 总量 {}", amount_text(used), amount_text(total))
            }],
            "subscription": { "planName": LABEL, "status": Value::Null }
        }));
    }
    Err(Error::http(502, "DevEco 额度接口没有启用的额度窗口").with_code("deveco_usage_empty"))
}

/// 稳定会话键：system + 第一条 user 文本，sha256 截 32 hex（网关限制 Session-Id ≤32）。
fn conversation_key(body: &Value) -> String {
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
fn exit_queue(model: &str, token: &str, session_id: &str, chat_id: &str) {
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

fn forward(mut params: Value) -> Result<()> {
    let input = sdk::take_body(&mut params).unwrap_or(Value::Null);
    if !input.is_object() {
        return Err(Error::http(400, "对话请求体必须是 JSON 对象"));
    }
    let model = model_segment(input["model"].as_str().unwrap_or(""))?;
    let mut body = input;
    body["model"] = json!(model);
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
    // 上游静默挂死会把账号槽位一直占住（同类实现踩过：单并发下整账号不可用），
    // 这里给对话请求一个硬上限。流式长回答靠数据持续到达，10 分钟足够，
    // 真的超时就明确报 504，让宿主去冷却换号而不是干等。
    let mut response = http::open_timeout("POST", &url, headers, Some(&body), CHAT_TIMEOUT_MS)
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

/// 上游的拒绝可能藏在三种地方：真实非 2xx、HTTP 200 包着的 JSON 错误体、SSE 里的错误帧。
/// 返回 `(应报给宿主的 status, 是否只是排队)`。
///
/// 这套映射来自同类实现的实测（magpie-deveco-auth v0.1.6 / v0.1.7）：
/// - `type: "WaitingInLine"` 或 406 + 排队字样 → 429（让宿主切下一个账号/模型，而不是当成格式错误）
/// - `当前内置模型服务繁忙` / `ModelServiceError` / `QueueCapacityExceeded` → 503（过载，可退避重试）
/// - `OverLimitRequestBody` → 400（上下文超限）
fn refusal_status(parsed: &Value, http_status: u16) -> Option<(u16, bool)> {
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

fn refusal_error(status: u16, raw: &str, _waiting: bool) -> Error {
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
fn upstream_error_code(body: &Value) -> Option<i64> {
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
fn content_blocked(message: &str, provider_code: Option<&str>) -> bool {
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
fn classify(status: u16, body: &Value) -> Value {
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 32 位 hex 的 UUIDv4（官方把横线去掉了）：版本位与变体位按 RFC 4122 置位。
fn uuid32(bytes: &[u8]) -> String {
    let mut raw = [0u8; 16];
    let take = bytes.len().min(16);
    raw[..take].copy_from_slice(&bytes[..take]);
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    hex(&raw)
}

/// 同一会话固定：把会话摘要塞进 UUIDv4 的位形态，看起来就是官方那种随机 UUID。
fn uuid32_stable(seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let digest = hasher.finalize();
    uuid32(&digest)
}

fn uuid32_random() -> Result<String> {
    let raw = sdk::host("random.bytes", json!({ "length": 16 }))?;
    let bytes = base64_decode(raw.as_str().unwrap_or(""))?;
    if bytes.len() != 16 {
        return Err(Error::http(503, "主程序随机数据长度无效"));
    }
    Ok(uuid32(&bytes))
}

/// 官方 ID 形态：前缀 + 12 位小写 hex + 14 位 base62（`ses_` / `msg_` 后缀共 26 位）。
fn deveco_suffix(bytes: &[u8]) -> String {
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
fn session_id_for(conversation: &str) -> String {
    let digest = Sha256::digest(format!("session:{conversation}").as_bytes());
    format!("ses_{}", deveco_suffix(&digest[..16]))
}

/// 当前用户消息的 ID：`msg_` + 26 位。
///
/// 由「会话 + 最后一条 user 文本」派生，所以同一条用户消息触发的多步工具循环
/// 复用同一个 task id；用户发出新消息才换新 id。不能用随机数：每一步都换 id
/// 等于每步一个新任务，上游会按任务重新排队。
fn message_id_for(conversation: &str, body: &Value) -> String {
    let last_user = body["messages"]
        .as_array()
        .and_then(|messages| messages.iter().rev().find(|message| message["role"] == "user"))
        .map(|message| message["content"].to_string())
        .unwrap_or_default();
    let digest = Sha256::digest(format!("task:{conversation}:{last_user}").as_bytes());
    format!("msg_{}", deveco_suffix(&digest[..16]))
}

/// 官方项目 ID：40 位 hex（项目首次打开时生成并持久化）。插件没有项目目录概念，用固定派生值。
fn project_id() -> String {
    let digest = Sha256::digest(b"agent2api-wasm-deveco:project");
    hex(&digest[..20])
}

fn base64_decode(value: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| Error::http(503, "主程序随机数据编码无效"))
}

fn encode(value: &str) -> String {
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

fn handle(method: &str, params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata()),
        "admin.action" if params["action"] == "auth.methods" => Ok(json!({ "methods": [
            {
                "methodIndex": 0,
                "type": "api",
                "label": "粘贴 JwtToken",
                "prompts": [{ "key": "jwtToken", "type": "text", "label": "jwtToken", "secret": true }],
                "instructions": "先运行 Release 附件 login-helper.mjs（Node 18+，无需装依赖）：`node login-helper.mjs`。它会打开链接让你登录华为账号，成功后当场换出 jwtToken 并自动复制到剪贴板，粘进来即可；带 JWT 时插件用 jwToken/check 自动续 access。"
            },
            {
                "methodIndex": 1,
                "type": "api",
                "label": "粘贴 AccessToken",
                "prompts": [{ "key": "accessToken", "type": "text", "label": "access token", "secret": true }],
                "instructions": "DevEco 凭据库里的 access；有效期约 30 分钟，过期后要重新粘贴。"
            },
            {
                "methodIndex": 2,
                "type": "api",
                "label": "导入凭据文件",
                "prompts": [{ "key": "credentialJson", "type": "text", "label": "凭据 JSON", "secret": true }],
                "instructions": "选择或粘贴 DevEco 凭据文件：先在 Release 附件里下载 decrypt-token.mjs，用 `node decrypt-token.mjs --json` 导出明文 JSON，或 `--bundle` 导出密文配置包，粘进来即可；带 jwtToken 时自动续期。"
            }
        ] })),
        "admin.action" if params["action"] == "quota.sources" => Ok(json!([])),
        "account.normalize" => normalize(&params),
        "account.view" => Ok(view(&params["secret"])),
        "account.identity" => Ok(json!(identity_of(
            stored_jwt(&params["secret"])
                .as_deref()
                .unwrap_or(&access_token(&params["secret"])?)
        ))),
        "token.ensure" => Ok(json!(ensure(false)?)),
        "usage.query" => usage_report(),
        "token.refresh" => Ok(json!(ensure(true)?)),
        "token.expiring" => {
            let secret = &sdk::account()?["secret"];
            if secret["jwtAsAccess"].as_bool() == Some(true) {
                return Ok(json!(false));
            }
            let has_jwt = stored_jwt(secret).is_some();
            let age = sdk::now().saturating_sub(secret["rotatedAt"].as_i64().unwrap_or(0));
            Ok(json!(has_jwt && age >= ACCESS_TTL_MS - ACCESS_LEAD_MS))
        }
        "models.list" => Ok(load_models()),
        "models.refresh" => {
            // 宿主按 ModelsRefreshResult 反序列化，顶层必须有 refreshed。
            match ensure(false).and_then(|access| fetch_models(&access)) {
                Ok((models, refreshed_at)) => {
                    remember_models(&models, refreshed_at);
                    Ok(model_payload(models, refreshed_at, true))
                }
                Err(error) => Ok(json!({
                    "models": [],
                    "refreshed": false,
                    "count": 0,
                    "message": format!("DevEco 目录刷新失败：{}", error.message),
                    "meta": { "remote": false, "refreshed_at": 0 }
                })),
            }
        }
        "conversation" => {
            forward(params)?;
            Ok(Value::Null)
        }
        "classify" => Ok(classify(
            params["status"]
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .unwrap_or(502),
            &params["body"],
        )),
        "is_error_response" => Ok(json!(
            params["status"].as_u64().unwrap_or(502) >= 400
                || params["body"].get("error").is_some_and(|value| !value.is_null())
        )),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "reasoning_patch" => Ok(json!({ "action": "skip", "reason": "透传客户端已有的思考参数" })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        _ => Err(Error::unsupported()),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        classify, conversation_key, manual_raw, project_id, refusal_status,
        reset_millis, session_id_for, truthy, uuid32_stable, view,
    };
    use agent2api_wasm_sdk::json;

    #[test]
    fn continuation_keeps_session_and_new_chat_gets_new_id() {
        let turn1 = json!({"messages":[
            {"role":"system","content":"sys"},
            {"role":"user","content":"hi"}
        ]});
        let turn2 = json!({"messages":[
            {"role":"system","content":"sys"},
            {"role":"user","content":"hi"},
            {"role":"assistant","content":"hello"},
            {"role":"user","content":"again"}
        ]});
        let fresh = json!({"messages":[
            {"role":"system","content":"sys"},
            {"role":"user","content":"other"}
        ]});
        let sid1 = session_id_for(&conversation_key(&turn1));
        let sid2 = session_id_for(&conversation_key(&turn2));
        let sid3 = session_id_for(&conversation_key(&fresh));
        assert_eq!(sid1, sid2);
        assert_ne!(sid1, sid3);
        assert_eq!(uuid32_stable(&format!("chat:{}", conversation_key(&turn1))),
                   uuid32_stable(&format!("chat:{}", conversation_key(&turn2))));
    }

    #[test]
    fn reset_time_converts_beijing_midnight() {
        assert_eq!(reset_millis("2026-12-14 00:00:00"), Some(1797177600000));
    }

    #[test]
    fn chat_ids_look_like_uuid_v4() {
        let id = uuid32_stable("chat:abc");
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_eq!(&id[12..13], "4");
        assert!(matches!(&id[16..17], "8" | "9" | "a" | "b"));
        assert_eq!(id, uuid32_stable("chat:abc"));
    }

    #[test]
    fn session_ids_match_official_shape() {
        let id = session_id_for("abc");
        assert!(id.starts_with("ses_"));
        assert_eq!(id.len(), 30);
        let suffix = &id[4..];
        assert!(suffix[..12]
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));
        assert!(suffix[12..].chars().all(|ch| ch.is_ascii_alphanumeric()));
        assert_eq!(id, session_id_for("abc"));
        assert_ne!(id, session_id_for("other"));
    }

    #[test]
    fn project_id_is_40_hex() {
        let id = project_id();
        assert_eq!(id.len(), 40);
        assert!(id.chars().all(|ch| ch.is_ascii_hexdigit()));
    }

    /// 面板 API 方式把值放在 source.payload.inputs（键为 prompt key）；旧入口才平铺。
    /// 只读顶层会把合法粘贴判成「没填」——这条钉住两层都认。
    #[test]
    fn manual_raw_reads_inputs_then_top_level() {
        let nested = json!({ "inputs": { "jwtToken": "eyJ.a.b" }, "methodIndex": 0 });
        assert_eq!(manual_raw(&nested).as_deref(), Some("eyJ.a.b"));
        let flat = json!({ "accessToken": "acc-1" });
        assert_eq!(manual_raw(&flat).as_deref(), Some("acc-1"));
        let single = json!({ "inputs": { "credentialJson": "  eyJ.x.y  " } });
        assert_eq!(manual_raw(&single).as_deref(), Some("eyJ.x.y"));
        let empty = json!({ "inputs": {}, "methodIndex": 1 });
        assert_eq!(manual_raw(&empty), None);
    }

    /// 只有真正的母凭据才算可续期；jwtAsAccess 那种是拿 JWT 直接当 Bearer，
    /// ensure() 见到标记就原样交回，界面不能标成「可自动续期」。
    #[test]
    fn only_real_jwt_is_advertised_as_refreshable() {
        let jwt_only = json!({ "access": "a", "jwt": "j", "name": "n" });
        assert_eq!(view(&jwt_only)["canRefresh"], true);
        assert_eq!(view(&jwt_only)["longLived"], true);
        let bearer = json!({ "access": "j", "jwt": "j", "jwtAsAccess": true, "name": "n" });
        assert_eq!(view(&bearer)["canRefresh"], false);
        assert_eq!(view(&bearer)["longLived"], false);
        let access_only = json!({ "access": "a", "name": "n" });
        assert_eq!(view(&access_only)["canRefresh"], false);
    }

    /// 上游把布尔写成字符串：`as_bool()` 一律 None，会把已实名账号标成未实名。
    #[test]
    fn truthy_accepts_string_booleans() {
        assert!(truthy(&json!("true")));
        assert!(truthy(&json!(true)));
        assert!(truthy(&json!("1")));
        assert!(!truthy(&json!("false")));
        assert!(!truthy(&json!(false)));
        assert!(!truthy(&json!(null)));
        assert!(!truthy(&json!("yes")));
    }

    /// 排队/过载/超限各自归一：403 的「服务繁忙」不能当令牌被拒，406 排队要当限流。
    #[test]
    fn refusal_status_normalizes_queue_and_busy() {
        let waiting = json!({ "type": "WaitingInLine", "code": "406", "message": "当前模型服务繁忙，您已进入排队队列" });
        assert_eq!(refusal_status(&waiting, 200), Some((429, true)));
        let busy_403 = json!({ "code": 403, "message": "当前内置模型服务繁忙，请稍后重试" });
        assert_eq!(refusal_status(&busy_403, 200), Some((503, false)));
        let busy_err = json!({ "error": { "type": "ModelServiceError", "code": 503 } });
        assert_eq!(refusal_status(&busy_err, 200), Some((503, false)));
        let overflow = json!({ "type": "OverLimitRequestBody" });
        assert_eq!(refusal_status(&overflow, 400), Some((400, false)));
        let plain = json!({ "choices": [{ "index": 0 }] });
        assert_eq!(refusal_status(&plain, 200), None);
    }

    /// classify 对排队要出 quota_limited（合法四档之一），而不是 fatal。
    /// 「新会话创建过密」必须是 429（冷却换号），不能落到 403（刷同一账号重试）。
    /// 上游原样：{"error":{"type":"UserSessionLimitExceeded","code":"403",...}}
    #[test]
    fn session_limit_maps_to_quota_limited_not_token_expired() {
        let body = json!({
            "error": {
                "message": "New session request rate exceeded. Please retry later or set up a custom model.",
                "type": "UserSessionLimitExceeded",
                "code": "403"
            }
        });
        assert_eq!(refusal_status(&body, 200), Some((429, false)));
        // classify 侧同样要落到 quota_limited 这一档（宿主据此冷却并换号）
        let classed = classify(429, &body);
        assert_eq!(classed["kind"], "quota_limited");
    }

    #[test]
    fn classify_maps_queue_to_quota_limited() {
        let body = json!({ "type": "WaitingInLine", "code": "406", "message": "排队中" });
        let classed = classify(406, &body);
        assert_eq!(classed["kind"], "quota_limited");
        assert_eq!(classed["status"], 429);
    }

    #[test]
    fn classify_emits_only_closed_error_class_kinds() {
        let token = classify(401, &json!({ "message": "token expired" }));
        assert_eq!(token["kind"], "token_expired");
        assert_eq!(token["message"], "token expired");

        let quota = classify(
            429,
            &json!({ "message": "slow down", "upstreamCode": 4291200, "resetAt": 1900000000000i64 }),
        );
        assert_eq!(quota["kind"], "quota_limited");
        assert_eq!(quota["status"], 429);
        assert_eq!(quota["message"], "slow down");
        assert_eq!(quota["reset_at"], 1900000000000i64);

        let blocked = classify(400, &json!({ "message": "blocked by content policy" }));
        assert_eq!(blocked["kind"], "content_blocked");
        assert_eq!(blocked["status"], 400);

        let transient = classify(503, &json!({ "message": "upstream down", "code": 503001 }));
        assert_eq!(transient["kind"], "fatal");
        assert_eq!(transient["status"], 503);
        assert_eq!(transient["upstream_code"], 503001);

        let unsupported = classify(451, &json!({ "message": "region blocked" }));
        assert_eq!(unsupported["kind"], "fatal");
        assert_eq!(unsupported["status"], 451);
    }
}
