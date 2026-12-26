//! 账号三件套：normalize / view / identity，以及登录输入的解析。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use sha2::{Digest, Sha256};

use crate::endpoints::LABEL;
use crate::import;
use crate::token::{exchange, stored_jwt};

/// 上游把布尔值写成字符串很常见："true" / "1" / true 都算真。
pub fn truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::String(text) => text.trim().eq_ignore_ascii_case("true") || text.trim() == "1",
        Value::Number(number) => number.as_i64() == Some(1),
        _ => false,
    }
}

pub fn tail(token: &str) -> String {
    token.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect()
}

pub fn identity_of(value: &str) -> String {
    format!("deveco-{}", &format!("{:x}", Sha256::digest(value.as_bytes()))[..16])
}

/// 面板把「粘贴 DevEco 登录 JWT / access」这类 API 方式填的值放在
/// `source.payload.inputs`（键为 prompt key），旧入口才平铺在 `source.payload` 上。
/// 只读顶层会让合法粘贴被判成「没填」，所以两层都查：inputs 优先，顶层兜底。
pub fn manual_raw(payload: &Value) -> Option<String> {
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

pub fn normalize(params: &Value) -> Result<Value> {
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

pub fn build_account(imported: import::Imported, preferred: Option<&str>) -> Result<Value> {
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

pub fn view(secret: &Value) -> Value {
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
