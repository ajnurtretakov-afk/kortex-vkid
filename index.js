/* Kortex — вход через VK ID (Yandex Cloud Functions, Node.js 18+, без внешних библиотек).
 *
 * Что делает:
 *   1. Получает от приложения code + code_verifier + device_id + state (OAuth 2.1 + PKCE).
 *   2. САМ обменивает code на access_token у VK ID (id.vk.com) — подделать ответ VK нельзя.
 *   3. Получает профиль (user_info) и выпускает Firebase custom token для uid "vk_<id VK>"
 *      с пометкой vk:true. Приложение входит с ним через signInWithCustomToken.
 *
 * Переменные окружения функции:
 *   VK_CLIENT_ID     — ID приложения VK ID (только цифры)
 *   VK_REDIRECT_URI  — https://kortex-3af27.web.app/vk  (тот же адрес, что в кабинете VK ID)
 *   FB_CLIENT_EMAIL  — client_email из ключа сервисного аккаунта Firebase
 *   FB_PRIVATE_KEY   — private_key из того же ключа (можно с \n вместо переносов строк)
 */
"use strict";
const crypto = require("crypto");

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Max-Age": "86400",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store"
};
const reply = (code, obj) => ({ statusCode: code, headers: CORS, body: JSON.stringify(obj) });
const b64url = (buf) => Buffer.from(buf).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

function firebaseCustomToken(uid, claims) {
  const email = process.env.FB_CLIENT_EMAIL;
  const key = String(process.env.FB_PRIVATE_KEY || "").replace(/\\n/g, "\n");
  if (!email || !key.includes("PRIVATE KEY")) throw new Error("server_not_configured");
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const body = b64url(JSON.stringify({
    iss: email, sub: email,
    aud: "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit",
    iat: now, exp: now + 3600, uid, claims
  }));
  const sig = crypto.createSign("RSA-SHA256").update(head + "." + body).sign(key);
  return head + "." + body + "." + b64url(sig);
}

async function vkPost(url, params) {
  const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), 10000);
  try {
    const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(params).toString(), signal: ctl.signal });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.error) throw Object.assign(new Error(j.error || ("http_" + r.status)), { vk: j.error_description || "" });
    return j;
  } finally { clearTimeout(t); }
}

module.exports.handler = async function (event) {
  if ((event.httpMethod || "").toUpperCase() === "OPTIONS") return { statusCode: 204, headers: CORS, body: "" };
  if ((event.httpMethod || "").toUpperCase() !== "POST") return reply(405, { error: "method_not_allowed" });
  let inp = {};
  try { inp = JSON.parse(event.isBase64Encoded ? Buffer.from(event.body || "", "base64").toString("utf8") : (event.body || "{}")); }
  catch (e) { return reply(400, { error: "bad_json" }); }

  const clientId = String(process.env.VK_CLIENT_ID || "");
  const redirect = String(process.env.VK_REDIRECT_URI || "");
  if (!/^\d{3,15}$/.test(clientId) || !/^https:\/\//.test(redirect)) return reply(500, { error: "server_not_configured" });

  const code = String(inp.code || ""), verifier = String(inp.code_verifier || ""), deviceId = String(inp.device_id || ""), state = String(inp.state || "");
  if (!/^[\x21-\x7e]{8,2000}$/.test(code) || !/^[\w\-~.]{43,128}$/.test(verifier) || !/^[\x21-\x7e]{4,300}$/.test(deviceId) || !/^[\w\-]{16,128}$/.test(state)) {
    return reply(400, { error: "bad_request" });
  }
  try {
    const tok = await vkPost("https://id.vk.com/oauth2/auth", {
      grant_type: "authorization_code", code, code_verifier: verifier, client_id: clientId,
      device_id: deviceId, redirect_uri: redirect, state
    });
    if (!tok.access_token) return reply(401, { error: "vk_denied" });
    const info = await vkPost("https://id.vk.com/oauth2/user_info", { client_id: clientId, access_token: tok.access_token });
    const u = info.user || {};
    const vkId = String(u.user_id || tok.user_id || "");
    if (!/^\d{1,20}$/.test(vkId)) return reply(401, { error: "vk_denied" });
    const token = firebaseCustomToken("vk_" + vkId, { vk: true });
    return reply(200, {
      token,
      first_name: String(u.first_name || "").slice(0, 40),
      last_name: String(u.last_name || "").slice(0, 40),
      avatar: /^https:\/\//.test(String(u.avatar || "")) ? String(u.avatar).slice(0, 500) : ""
    });
  } catch (e) {
    console.error("vk auth failed:", e.message, e.vk || "");
    return reply(e.message === "server_not_configured" ? 500 : 401, { error: e.message === "server_not_configured" ? "server_not_configured" : "vk_denied" });
  }
};
