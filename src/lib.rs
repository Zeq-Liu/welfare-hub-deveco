//! DevEco Code 内置模型通道（华为 codeGenie MaaS）适配。
//!
//! 对齐 @deveco/deveco-code 0.3.1 的登录实现；网页登录已移除（华为 1008 的回跳是
//! Origin: null 的跨站 POST 表单，宿主 loopback 会拒，WASM 也开不了 socket），
//! 改由仓库自带的 \`tools/login-helper.mjs\` 在本机代收、当场换出 JWT。

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod account;
mod chat;
mod endpoints;
mod errors;
mod ids;
mod import;
mod login;
mod metadata;
mod models;
mod token;
mod usage;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

use crate::account::{identity_of, normalize, view};
use crate::chat::forward;
use crate::endpoints::{ACCESS_LEAD_MS, ACCESS_TTL_MS};
use crate::errors::classify;
use crate::models::{fetch_models, load_models, model_payload, remember_models};
use crate::token::{access_token, ensure, stored_jwt};
use crate::usage::usage_report;

sdk::export_provider!(handle);

fn handle(method: &str, params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata::info()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata::info()),
        "admin.action" if params["action"] == "auth.methods" => Ok(login::methods()),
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
    use crate::account::{manual_raw, truthy, view};
    use crate::chat::conversation_key;
    use crate::errors::{classify, refusal_status};
    use crate::ids::{project_id, session_id_for, uuid32_stable};
    use crate::usage::reset_millis;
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
