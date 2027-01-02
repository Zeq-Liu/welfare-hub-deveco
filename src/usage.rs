//! 额度：积分余额与 24 小时共享 Token 池。

use agent2api_wasm_sdk::{http, json, Error, Result, Value};

use crate::endpoints::{CHAT_UA, CREDIT_QUERY, LABEL, MAX_ERROR_BYTES, PROVIDER, USAGE_QUOTA};
use crate::errors::transport;
use crate::ids::uuid32_random;
use crate::token::ensure;

/// 从额度响应里取一组同池读数。官方返回的 `usage` 是按模型名展开的 map，
/// 但每个条目数值相同（账号级共享池），所以取第一条有效记录即可。
pub fn quota_numbers(window: &Value) -> Option<(f64, f64, f64)> {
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
pub fn amount_text(value: f64) -> String {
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
pub fn reset_millis(text: &str) -> Option<i64> {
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
pub fn credit_report(access: &str) -> Result<Option<Value>> {
    let url = CREDIT_QUERY;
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
pub fn usage_report() -> Result<Value> {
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
