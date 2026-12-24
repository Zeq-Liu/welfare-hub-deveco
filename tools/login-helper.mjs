#!/usr/bin/env node
// DevEco 登录助手：本机代收官方回调，当场换出 jwtToken / accessToken，并自动复制。
//
// 为什么需要它：DevEco 的网页登录把 tempToken 用 POST 表单发到 http://localhost:<port>/callback，
// 而 Agent2API 的插件是 WASM（没有 socket），宿主 loopback 又只收 GET query、且会按 Origin 白名单
// 拒掉华为这个 Origin: null 的跨站表单，所以必须有这么一个本机小程序替你在本机收下 POST，
// 当场换 JWT，再粘到 Agent2API 里（粘贴 JWT 这条路可自动续期）。
//
// 用法（不需要装依赖，Node 18+ 即可）：
//   node tools/login-helper.mjs
//   # 终端会打印一条 https://cn.devecostudio.huawei.com/console/DevEcoIDE/apply?port=...&appid=1008&code=...
//   # 在浏览器里打开它、登录华为账号、点“允许”
//   # 浏览器显示“登录完成”后，jwtToken 会自动复制到剪贴板
//   # 回到 Agent2API → 添加账号 → DevEco Code →「粘贴 JwtToken」，Ctrl+V 即可（自动续期）
//
// 可选：
//   --port 10101     起始端口（默认 10101，占用时自动顺延）
//   --appid 1008     DevEco Code；DevEco Studio 是 1001
//   --keep           成功后继续等下一次（默认成功即退出）
//   --no-copy        不自动写剪贴板
//   --out <路径>     额外把凭据写一份到这个路径（默认不落盘）

import http from "node:http";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ORIGIN = "https://cn.devecostudio.huawei.com";
const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
};
const hasFlag = (name) => args.includes(`--${name}`);
const APPID = opt("appid", "1008");
const KEEP = hasFlag("keep");
const NO_COPY = hasFlag("no-copy");
// 默认不落盘：令牌只进剪贴板。要存文件必须显式 --out。
const OUT = hasFlag("out") ? opt("out", "") : "";
const startPort = Number(opt("port", "10101"));

const hex = (n) => crypto.randomBytes(n).toString("hex");

function form(obj) {
  return Object.entries(obj)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");
}

function readBody(req) {
  return new Promise((done) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 4096) req.destroy();
    });
    req.on("end", () => done(raw));
  });
}

function parseForm(raw) {
  const out = {};
  for (const pair of raw.split("&")) {
    if (!pair) continue;
    const i = pair.indexOf("=");
    const k = decodeURIComponent((i < 0 ? pair : pair.slice(0, i)).replace(/\+/g, " "));
    const v = i < 0 ? "" : decodeURIComponent(pair.slice(i + 1).replace(/\+/g, " "));
    out[k] = v;
  }
  return out;
}

function html(title, detail) {
  return `<!doctype html><meta charset="utf-8"><title>${title}</title><body style="font:16px/1.7 system-ui;margin:60px auto;max-width:640px"><h2>${title}</h2><p>${detail}</p></body>`;
}

export async function temptokenToJwt(tempToken, appid = APPID) {
  // 官方 CLI 是把 tempToken 的第一段（& 之前）拿去换 JWT；票是一次性的。
  const first = tempToken.split("&")[0];
  const url = `${ORIGIN}/authrouter/auth/api/temptoken/check?${form({
    tempToken: first,
    site: "CN",
    version: "1.0.0",
    appid,
  })}`;
  // 这个端点明确拒绝 application/json（会 406），只能用 */*
  const res = await fetch(url, { headers: { accept: "*/*" } });
  const text = (await res.text()).trim();
  if (text.split(".").length !== 3) {
    throw new Error(`temptoken/check 没返回 JWT（HTTP ${res.status}，响应 ${text.slice(0, 120) || "为空"}）`);
  }
  return text;
}

export async function jwtToTokens(jwt) {
  // 0.3.1 的 checkJwtToken 走 GET（POST 会被 console 网关回 401/124002）。
  const res = await fetch(`${ORIGIN}/authrouter/auth/api/jwToken/check`, {
    method: "GET",
    headers: { accept: "application/json", refresh: "false", jwtToken: jwt },
  });
  const body = await res.json().catch(() => ({}));
  if (!body?.status || !body?.userInfo?.accessToken) {
    throw new Error(`jwToken/check 拒绝了这个 JWT（HTTP ${res.status}）：${body?.message || JSON.stringify(body).slice(0, 120)}`);
  }
  return body.userInfo;
}

// 把文本写进系统剪贴板：macOS pbcopy / Windows clip / Linux wl-copy 或 xclip。
export function copyToClipboard(text) {
  const candidates =
    process.platform === "darwin"
      ? [["pbcopy", []]]
      : process.platform === "win32"
        ? [["clip", []]]
        : [["wl-copy", []], ["xclip", ["-selection", "clipboard"]], ["xsel", ["--clipboard", "--input"]]];
  if (!candidates.length) return false;
  const [cmd, cmdArgs] = candidates[0];
  try {
    const child = spawn(cmd, cmdArgs, { stdio: ["pipe", "ignore", "ignore"] });
    child.on("error", () => {});
    child.stdin.on("error", () => {});
    child.stdin.end(text);
    return true;
  } catch {
    return false;
  }
}

function writeCredentialFile(jwt, info) {
  if (!OUT) return null;
  const payload = {
    jwtToken: jwt,
    accessToken: info.accessToken,
    refreshToken: info.refreshToken || "",
    realName: String(info.realName),
    nationalCode: info.nationalCode || "",
    savedAt: new Date().toISOString(),
  };
  const path = resolve(process.cwd(), OUT);
  writeFileSync(path, JSON.stringify(payload, null, 2), { encoding: "utf8", mode: 0o600 });
  return path;
}

function report(jwt, info) {
  const file = writeCredentialFile(jwt, info);
  const copied = NO_COPY ? false : copyToClipboard(jwt);
  console.log("\n================ 登录成功 ================");
  console.log(`账号      : ${info.name || "-"}（realName=${info.realName}，地区=${info.nationalCode || "-"}）`);
  console.log(`access    : ${String(info.accessToken).slice(0, 24)}…（${String(info.accessToken).length} 字符，约 30 分钟）`);
  console.log(`refresh   : ${info.refreshToken ? String(info.refreshToken).slice(0, 16) + "…" : "-"}`);
  console.log(`jwtToken  : ${jwt}`);
  console.log("");
  if (NO_COPY) console.log("（--no-copy：未写剪贴板）");
  else if (copied) console.log("✔ jwtToken 已复制到剪贴板，直接 Ctrl+V 粘贴即可。");
  else console.log("⚠ 没能自动复制，请手动选中上面的 jwtToken 复制。");
  if (file) console.log(`✔ 凭据文件已写入：${file}`);
  console.log("");
  console.log("回到 Agent2API → 添加账号 → DevEco Code →「粘贴 JwtToken」，Ctrl+V 粘贴即可。");
  console.log("这条路会带着 JWT，之后插件用 jwToken/check 自动续 access，不用再跑本脚本。");
  console.log("==========================================\n");
  return { copied, file };
}

export async function processCallback(tempToken) {
  console.log(`收到 tempToken（${tempToken.length} 字符），换 JWT…`);
  const jwt = await temptokenToJwt(tempToken);
  console.log("拿到 JWT，换 access…");
  const info = await jwtToTokens(jwt);
  report(jwt, info);
  return true;
}

const handler = async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  if (url.pathname !== "/callback") {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    res.end("not found");
    return;
  }
  const fields = req.method === "POST" ? parseForm(await readBody(req)) : Object.fromEntries(url.searchParams);
  const tempToken = fields.tempToken || "";
  if (!tempToken) {
    res.writeHead(400, { "content-type": "text/html; charset=utf-8" });
    res.end(html("没拿到 tempToken", "请求里没有 tempToken，可能是直接打开了 /callback。请从登录页正常走一遍。"));
    return;
  }
  try {
    await processCallback(tempToken);
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html("登录完成", "jwtToken 已复制到剪贴板，可以关闭这个页面，回到终端 / Agent2API 粘贴。"));
    if (!KEEP) setTimeout(() => process.exit(0), 800);
  } catch (error) {
    console.error("失败：", error.message);
    res.writeHead(502, { "content-type": "text/html; charset=utf-8" });
    res.end(html("换取令牌失败", String(error.message).replace(/</g, "&lt;")));
    if (!KEEP) setTimeout(() => process.exit(1), 800);
  }
};

// 双栈监听：华为表单打的是 http://localhost:<port>，在 Windows 上可能先解析到 ::1，
// 只绑 127.0.0.1 会收不到。这里同时在 127.0.0.1 与 ::1 上监听同一个端口；
// 某一族不可用（没有 IPv6）就只用另一族。
let port = startPort;

function startAll() {
  const v4 = http.createServer(handler);
  const v6 = http.createServer(handler);
  let settled = false;
  const fail = (error) => {
    if (settled) return;
    settled = true;
    if (error && error.code === "EADDRINUSE" && port - startPort < 100) {
      port += 1;
      startAll();
    } else {
      console.error(error ? error.message : "监听失败");
      process.exit(1);
    }
  };
  v4.once("error", fail);
  v4.listen(port, "127.0.0.1", () => {
    if (settled) return;
    settled = true;
    v4.removeListener("error", fail);
    v6.once("error", () => {});
    v6.listen(port, "::1");
    onListening();
  });
}

function onListening() {
  const code = hex(16);
  const url = `${ORIGIN}/console/DevEcoIDE/apply?port=${port}&appid=${APPID}&code=${code}`;
  console.log(`\n本机回调已监听：http://127.0.0.1:${port}/callback（+ ::1 双栈）`);
  console.log("在浏览器里打开下面这条，登录华为账号并点「允许」：\n");
  console.log(url);
  console.log("\n浏览器显示「登录完成」后，jwtToken 会自动复制到剪贴板。Ctrl+C 可随时退出。\n");
}

export { report };

// 只有直接运行才起服务；被 import（测试/复用）时不起监听。
const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) startAll();
