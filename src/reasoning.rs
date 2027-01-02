//! 思考控制：DevEco MaaS 只有在请求体带 `thinking: {"type":"enabled"}` 时才返回
//! `reasoning_content`；单发 `reasoning_effort` 时上游照常作答但不思考（实测
//! reasoning_tokens 恒为 0）。而 `reasoning_effort` 只决定思考档位（low / high / max，
//! minimal、medium 会被上游拒绝）。
//!
//! 宿主的 `reasoning_patch` 一次只能写回一个字段：这里返回 `reasoning_effort`（档位），
//! 由 `chat::forward` 在看到有效档位时补 `thinking` 开关，两者一起发给上游。

use agent2api_wasm_sdk::{json, Value};

/// 通用思考档位 → 上游认得的三档。
pub fn normalize(level: &str) -> Option<&'static str> {
    match level.trim().to_ascii_lowercase().as_str() {
        "minimal" | "low" => Some("low"),
        "medium" | "high" => Some("high"),
        "xhigh" | "max" => Some("max"),
        _ => None,
    }
}

/// `reasoning_patch`：把宿主绑定的思考等级翻成上游的 `reasoning_effort`。
pub fn patch(params: &Value) -> Value {
    let level = params["level"].as_str().unwrap_or("");
    match normalize(level) {
        Some(value) => json!({ "action": "set", "field": "reasoning_effort", "value": value }),
        None => json!({
            "action": "skip",
            "reason": "该思考档位不在 DevEco 支持的 low / high / max 内，未注入"
        }),
    }
}

fn thinking_disabled(body: &Value) -> bool {
    if body["enable_thinking"].as_bool() == Some(false) {
        return true;
    }
    body["thinking"]["type"]
        .as_str()
        .is_some_and(|kind| kind.eq_ignore_ascii_case("disabled"))
}

/// 发上游前：有有效思考档位（客户端自带或宿主注入）时补 `thinking: enabled`，
/// 并把档位归一成上游认得的三档。
pub fn apply(body: &mut Value) {
    if thinking_disabled(body) {
        return;
    }
    let raw = body["reasoning_effort"]
        .as_str()
        .or_else(|| body["reasoningEffort"].as_str())
        .unwrap_or("");
    let Some(level) = normalize(raw) else {
        return;
    };
    body["reasoning_effort"] = json!(level);
    body["thinking"] = json!({ "type": "enabled" });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_maps_generic_levels_to_supported_efforts() {
        for (level, expected) in [
            ("minimal", "low"),
            ("low", "low"),
            ("medium", "high"),
            ("high", "high"),
            ("xhigh", "max"),
            ("max", "max"),
            ("HIGH", "high"),
        ] {
            let patch = patch(&json!({ "level": level }));
            assert_eq!(patch["action"], "set", "level={level}");
            assert_eq!(patch["field"], "reasoning_effort");
            assert_eq!(patch["value"], expected, "level={level}");
        }
        for level in ["off", "none", "ultra", ""] {
            let patch = patch(&json!({ "level": level }));
            assert_eq!(patch["action"], "skip", "level={level}");
        }
    }

    #[test]
    fn apply_enables_thinking_and_keeps_level() {
        let mut body = json!({ "model": "m", "reasoning_effort": "max" });
        apply(&mut body);
        assert_eq!(body["reasoning_effort"], "max");
        assert_eq!(body["thinking"]["type"], "enabled");

        let mut body = json!({ "model": "m", "reasoning_effort": "medium" });
        apply(&mut body);
        assert_eq!(body["reasoning_effort"], "high");
        assert_eq!(body["thinking"]["type"], "enabled");

        let mut body = json!({ "model": "m", "reasoningEffort": "low" });
        apply(&mut body);
        assert_eq!(body["reasoning_effort"], "low");
        assert_eq!(body["thinking"]["type"], "enabled");
    }

    #[test]
    fn apply_skips_without_level_or_when_thinking_disabled() {
        let mut plain = json!({ "model": "m" });
        apply(&mut plain);
        assert!(plain.get("thinking").is_none());

        let mut off = json!({ "model": "m", "reasoning_effort": "high", "thinking": { "type": "disabled" } });
        apply(&mut off);
        assert_eq!(off["thinking"]["type"], "disabled");

        let mut disabled = json!({ "model": "m", "reasoning_effort": "high", "enable_thinking": false });
        apply(&mut disabled);
        assert!(disabled.get("thinking").is_none());
    }
}
