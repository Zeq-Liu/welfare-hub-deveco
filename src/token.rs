//! 令牌：JWT 换 access、到期续期、账号凭据写回。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::account::{truthy, view};
use crate::errors::transport;
use crate::endpoints::{ACCESS_LEAD_MS, ACCESS_TTL_MS, JWT_CHECK, MAX_ERROR_BYTES, UA};

pub fn access_token(secret: &Value) -> Result<String> {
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

pub fn stored_jwt(secret: &Value) -> Option<String> {
    secret["jwt"]
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// 拿 JWT 换一对新令牌。refresh=true 时由服务端顺带续期 JWT 自身。
pub fn exchange(jwt: &str, refresh: bool) -> Result<Value> {
    exchange_with(jwt, refresh, json!({}))
}

pub fn exchange_with(jwt: &str, refresh: bool, extra: Value) -> Result<Value> {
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

pub fn ensure(force: bool) -> Result<String> {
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
