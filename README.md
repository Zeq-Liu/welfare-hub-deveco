# AI 福利社 · DevEco Code

把 DevEco Code（华为 codeGenie MaaS）的模型额度接入 Agent2API。

> 非官方插件，`verified: false`。仅支持中国大陆实名华为账号（`siteId=1`）。存在 ToS 与账号风控风险，请低频、单账号使用。

## 装什么

DevEco Code 是华为的编程助手，模型走 `cn.devecostudio.huawei.com` 的 OpenAI
兼容 SSE 通道。这个插件把这条链路适配成 Agent2API 的 provider，
顺带做每日 Token 额度查询与登录凭据续期。

## 登录

插件是 WASM（无 socket），华为的网页登录回调只能由本机一个小脚本代收，所以登录助手**不打进插件包**，随 Release 附件单独提供（`login-helper.mjs` / `decrypt-token.mjs`，Node 18+，无需装依赖）。

三种方式：

| 方式 | 需要 | 说明 |
| --- | --- | --- |
| 粘贴 JwtToken | `node login-helper.mjs` 取到的 JWT | 推荐，可自动续期 |
| 粘贴 AccessToken | 凭据库里的 access | 一次性，约 30 分钟失效 |
| 导入凭据文件 | `node decrypt-token.mjs --json` / `--bundle` 导出的 JSON | 带 JWT 时自动续期 |

推荐流程：

```bash
# 从本仓库 Release 附件下载 login-helper.mjs 后
node login-helper.mjs
```

它会打印一条 `https://cn.devecostudio.huawei.com/console/DevEcoIDE/apply?...` 链接，浏览器打开、登录华为账号、点「允许」，成功后当场换出 jwtToken 并自动复制到剪贴板；回到「添加账号 → DevEco Code → 粘贴 JwtToken」粘进去即可（可自动续期）。登录成功后凭据存在 Agent2API 的账号库里，插件不另外落盘。

已在本机装过 DevEco CLI/Studio 的，也可直接 `node decrypt-token.mjs --bundle` 从本机凭据目录导出密文配置包，再走「导入凭据文件」，无需重新登录。

## 模型

模型目录完全以服务端为准：添加首个账号后自动拉取远程目录并按账号缓存 24 小时，
插件不内置模型快照。目录请求 `GET /codeGenie/modelConfig?localVersion=0&pluginVersion=CLI.0.3.1`，以服务端实际返回为准。

## 额度

账号页可查 DevEco 的 24 小时共享 Token 池，显示剩余 / 总量、`有效期 24 小时`
与重置倒计时。额度是账号级共享池，不是每模型独立额度。

## 权限

| 项 | 值 |
| --- | --- |
| 出网域名 | `https://cn.devecostudio.huawei.com` |
| 内存 | 128 MiB |
| 并发 | 4 |

完整声明见 `wasm.json`。

## 构建

需要 Rust 与 `wasm32-unknown-unknown`：

```bash
rustup target add wasm32-unknown-unknown
cargo build --target wasm32-unknown-unknown --release
```

产物在 `target/wasm32-unknown-unknown/release/agent2api_wasm_deveco.wasm`。

SDK 用 [`ProvidersPlugin/Agent2Providers`](https://github.com/ProvidersPlugin/Agent2Providers)
的 `wasm/sdk`，走 git 依赖，不需要额外准备。

## 打包

```bash
node build.mjs
```

打成 `welfare-hub-deveco-<version>-wasm32-unknown-unknown.zip`，同目录附 `.sha256`。

## 安装

「插件 → 更多操作 → 从文件安装」，选打包出来的 zip。

## 许可

AGPL-3.0-only，完整许可文本见 `LICENSE`。
