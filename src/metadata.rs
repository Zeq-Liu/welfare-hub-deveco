//! provider 元数据。

use agent2api_wasm_sdk::{error_rules::{attach, class}, json, Value};

use crate::endpoints;

pub fn info() -> Value {
    let meta = json!({
        "id": endpoints::PROVIDER,
        "label": endpoints::LABEL,
        "order": endpoints::ORDER,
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
