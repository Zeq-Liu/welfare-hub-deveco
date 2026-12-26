//! 「添加账号」弹窗里申报的登录方式。

use agent2api_wasm_sdk::{json, Value};

pub fn methods() -> Value {
    json!({ "methods": [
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
        ] })
}
