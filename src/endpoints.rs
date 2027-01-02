//! 上游地址、客户端指纹与超时。
pub const PROVIDER: &str = "deveco";
pub const LABEL: &str = "DevEco Code";
pub const MAAS: &str = "https://cn.devecostudio.huawei.com/sse/codeGenie/maas/v2";
pub const JWT_CHECK: &str = "https://cn.devecostudio.huawei.com/authrouter/auth/api/jwToken/check";
pub const USAGE_QUOTA: &str = "https://cn.devecostudio.huawei.com/sse/codeGenie/queryUsageQuota";
pub const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
pub const MODELS_KEY: &str = "deveco.models";
/// 模型目录缓存一天；添加账号后的第一次 `models.list` 会自动拉远程目录。
pub const MODELS_TTL_MS: i64 = 24 * 60 * 60 * 1000;
/// 0.3.1 二进制里的 `Pe = "0.3.1"`：`x-deveco-client` 是 `deveco-code@${Pe}`，
/// `User-Agent` 走 `deveco/${Pe}`。保持裸版本号，加 `-stable` 反而是另一套标识。
pub const CLIENT_VERSION: &str = "0.3.1";
pub const CHAT_UA: &str = "deveco/0.3.1";
/// 对话 UA：`deveco/<version>` 由 ai-sdk 追加 provider-utils / bun 版本。
pub const CHAT_COMPLETIONS_UA: &str = "deveco/0.3.1 ai-sdk/provider-utils/4.0.23 runtime/bun/1.4.2";
/// 模型目录的 pluginVersion 必须是 `CLI.<clientVersion>`。
/// 0.3.1 二进制里是 `pluginVersion=CLI.${Pe}`，而 `Pe = "0.3.1"`，
/// 所以真实取值是 `CLI.0.3.1`；裸版本号会被上游当成另一个插件。
pub const PLUGIN_VERSION: &str = "CLI.0.3.1";
/// 官方会话 / 消息 ID 用的 base62 字母表（0-9A-Za-z）。
pub const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
pub const EXIT_QUEUE: &str = "https://cn.devecostudio.huawei.com/sse/codeGenie/exitSessionQueue";
pub const MAX_ERROR_BYTES: usize = 256 * 1024;
pub const MAX_MODEL_LEN: usize = 96;
/// access 的寿命没有随响应下发；按客户端习惯保守估 30 分钟，提前 5 分钟换。
pub const ACCESS_TTL_MS: i64 = 30 * 60 * 1000;
pub const ACCESS_LEAD_MS: i64 = 5 * 60 * 1000;

pub const ORDER: i64 = 43;
pub const CREDIT_QUERY: &str = "https://cn.devecostudio.huawei.com/codeGenie/credit/query";
