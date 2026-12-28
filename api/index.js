try {
  if (process.env.FB_SERVICE_ACCOUNT) {
    const sa = JSON.parse(process.env.FB_SERVICE_ACCOUNT);
    if (sa.client_email) process.env.FB_CLIENT_EMAIL = sa.client_email;
    if (sa.private_key) process.env.FB_PRIVATE_KEY = sa.private_key;
  }
} catch (e) {}
/* Kortex — сервер входа через VK ID (Layero, Node.js 18+, без внешних библиотек).
 *
 * 1.1.7: кроме обычного входа умеет ПРИВЯЗЫВАТЬ VK ID к уже существующему аккаунту Kortex
 * (зарегистрированному по почте). После привязки вход через VK ID открывает тот же аккаунт.
 *
 * POST /  (JSON)
 *   Вход:      { code, code_verifier, device_id, state }
 *              → { token, first_name, last_name, avatar }   (token — Firebase custom token)
 *              uid = привязанный аккаунт из vkLinks/{vkId}, иначе "vk_<id VK>"; claim vk=true
 *   Привязка:  { mode: "link", id_token, code, code_verifier, device_id, state }
 *              → { linked: true, vk_id, first_name, last_name }
 *              Ошибки: vk_has_account (у этого VK уже есть отдельный аккаунт vk_<id>),
 *                      vk_linked_other (VK привязан к другому аккаунту), bad_session, email_not_verified
 *
 * Переменные окружения:
 *   VK_CLIENT_ID     — ID приложения VK ID (55000662)
 *   VK_REDIRECT_URI  — https://kortex-3af27.web.app/vk
 *   FB_CLIENT_EMAIL  — client_email из ключа сервисного аккаунта Firebase
 *   FB_PRIVATE_KEY   — private_key из того же ключа (можно с \n вместо переносов строк)
 *   FB_PROJECT_ID    — (необязательно) по умолчанию kortex-3af27
 *   FB_API_KEY       — (необязательно) публичный ключ Firebase Web API для проверки сессии
 *   PORT             — (необязательно) по умолчанию 3000
 */
"use strict";
const crypto = require("crypto");
const http = require("http");

const PROJECT_ID = process.env.FB_PROJECT_ID || "kortex-3af27";
const API_KEY = process.env.FB_API_KEY || "AIzaSyALSRgSJGlTloV-VXSoAoHwkyaaPPjI1OI";
const FS = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents`;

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
const fail = (code, status = 400) => Object.assign(new Error(code), { status });

function saCreds() {
  const email = process.env.FB_CLIENT_EMAIL;
  const key = String(process.env.FB_PRIVATE_KEY || "").replace(/\\n/g, "\n");
  if (!email || !key.includes("PRIVATE KEY")) throw fail("server_not_configured", 500);
  return { email, key };
}
function signJwt(payload, key) {
  const head = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const body = b64url(JSON.stringify(payload));
  const sig = crypto.createSign("RSA-SHA256").update(head + "." + body).sign(key);
  return head + "." + body + "." + b64url(sig);
}
function firebaseCustomToken(uid, claims) {
  const { email, key } = saCreds();
  const now = Math.floor(Date.now() / 1000);
  return signJwt({
    iss: email, sub: email,
    aud: "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit",
    iat: now, exp: now + 3600, uid, claims
  }, key);
}

async function timedFetch(url, init = {}, ms = 10000) {
  const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), ms);
  try { return await fetch(url, { ...init, signal: ctl.signal }); } finally { clearTimeout(t); }
}
async function vkPost(url, params) {
  const r = await timedFetch(url, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(params).toString() });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw Object.assign(fail("vk_denied", 401), { vk: (j.error || "http_" + r.status) + " " + (j.error_description || "") });
  return j;
}

/* ---------- Google OAuth-токен сервисного аккаунта (для Firestore REST) ---------- */
let gTok = null;
async function googleToken() {
  if (gTok && gTok.exp > Date.now() + 60000) return gTok.v;
  const { email, key } = saCreds();
  const now = Math.floor(Date.now() / 1000);
  const assertion = signJwt({ iss: email, scope: "https://www.googleapis.com/auth/datastore", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 }, key);
  const r = await timedFetch("https://oauth2.googleapis.com/token", {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }).toString()
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw Object.assign(fail("firestore_unavailable", 500), { vk: "oauth " + r.status + " " + (j.error || "") });
  gTok = { v: j.access_token, exp: Date.now() + (Number(j.expires_in) || 3600) * 1000 };
  return gTok.v;
}
async function fsGet(path) {
  const r = await timedFetch(`${FS}/${path}`, { headers: { Authorization: "Bearer " + await googleToken() } });
  if (r.status === 404) return null;
  if (!r.ok) throw Object.assign(fail("firestore_unavailable", 500), { vk: "get " + path + " " + r.status });
  return r.json();
}
async function fsSet(path, fields) {
  const r = await timedFetch(`${FS}/${path}`, {
    method: "PATCH", headers: { Authorization: "Bearer " + await googleToken(), "Content-Type": "application/json" },
    body: JSON.stringify({ fields })
  });
  if (!r.ok) throw Object.assign(fail("firestore_unavailable", 500), { vk: "set " + path + " " + r.status });
}
async function fsDelete(path) {
  await timedFetch(`${FS}/${path}`, { method: "DELETE", headers: { Authorization: "Bearer " + await googleToken() } }).catch(() => {});
}
/* uid привязанного аккаунта или "" (удалённый аккаунт — привязка снимается) */
async function linkedUid(vkId) {
  const d = await fsGet(`vkLinks/${vkId}`);
  const uid = d?.fields?.uid?.stringValue || "";
  if (!uid) return "";
  if (await fsGet(`deletedUsers/${encodeURIComponent(uid)}`)) { await fsDelete(`vkLinks/${vkId}`); return ""; }
  return uid;
}

/* Проверка сессии Kortex (Firebase ID token) для привязки */
async function sessionUser(idToken) {
  if (!/^[\w\-.]{100,4000}$/.test(idToken)) throw fail("bad_session", 401);
  const r = await timedFetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${API_KEY}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ idToken })
  });
  const j = await r.json().catch(() => ({}));
  const u = j?.users?.[0];
  if (!r.ok || !u?.localId) throw fail("bad_session", 401);
  return u;
}

async function vkIdentity(clientId, redirect, inp) {
  const tok = await vkPost("https://id.vk.com/oauth2/auth", {
    grant_type: "authorization_code", code: inp.code, code_verifier: inp.verifier, client_id: clientId,
    device_id: inp.deviceId, redirect_uri: redirect, state: inp.state
  });
  if (!tok.access_token) throw fail("vk_denied", 401);
  const info = await vkPost("https://id.vk.com/oauth2/user_info", { client_id: clientId, access_token: tok.access_token });
  const u = info.user || {};
  const vkId = String(u.user_id || tok.user_id || "");
  if (!/^\d{1,20}$/.test(vkId)) throw fail("vk_denied", 401);
  return {
    vkId,
    first_name: String(u.first_name || "").slice(0, 40),
    last_name: String(u.last_name || "").slice(0, 40),
    avatar: /^https:\/\//.test(String(u.avatar || "")) ? String(u.avatar).slice(0, 500) : ""
  };
}

async function handler(event) {
  const method = (event.httpMethod || "").toUpperCase();
  if (method === "OPTIONS") return { statusCode: 204, headers: CORS, body: "" };
  if (method !== "POST") return reply(405, { error: "method_not_allowed" });
  let body = {};
  try { body = JSON.parse(event.isBase64Encoded ? Buffer.from(event.body || "", "base64").toString("utf8") : (event.body || "{}")); }
  catch (e) { return reply(400, { error: "bad_json" }); }

  const clientId = String(process.env.VK_CLIENT_ID || "");
  const redirect = String(process.env.VK_REDIRECT_URI || "");
  if (!/^\d{3,15}$/.test(clientId) || !/^https:\/\//.test(redirect)) return reply(500, { error: "server_not_configured" });

  const inp = { code: String(body.code || ""), verifier: String(body.code_verifier || ""), deviceId: String(body.device_id || ""), state: String(body.state || "") };
  if (!/^[\x21-\x7e]{8,2000}$/.test(inp.code) || !/^[\w\-~.]{43,128}$/.test(inp.verifier) || !/^[\x21-\x7e]{4,300}$/.test(inp.deviceId) || !/^[\w\-]{16,128}$/.test(inp.state)) {
    return reply(400, { error: "bad_request" });
  }
  try {
    if (body.mode === "link") {
      /* ---------- Привязка VK ID к аккаунту, вошедшему по почте ---------- */
      const user = await sessionUser(String(body.id_token || ""));
      const uid = user.localId;
      if (/^vk_\d+$/.test(uid)) return reply(400, { error: "already_vk" });
      if (!user.emailVerified) return reply(403, { error: "email_not_verified" });
      const vk = await vkIdentity(clientId, redirect, inp);
      if (await fsGet(`users/vk_${vk.vkId}`)) return reply(409, { error: "vk_has_account" });
      const cur = await linkedUid(vk.vkId);
      if (cur && cur !== uid) return reply(409, { error: "vk_linked_other" });
      await fsSet(`vkLinks/${vk.vkId}`, {
        uid: { stringValue: uid },
        name: { stringValue: [vk.first_name, vk.last_name].filter(Boolean).join(" ").slice(0, 80) },
        linkedAt: { timestampValue: new Date().toISOString() }
      });
      console.log("vk linked:", vk.vkId, "->", uid);
      return reply(200, { linked: true, vk_id: vk.vkId, first_name: vk.first_name, last_name: vk.last_name });
    }

    /* ---------- Обычный вход ---------- */
    const vk = await vkIdentity(clientId, redirect, inp);
    const uid = (await linkedUid(vk.vkId)) || "vk_" + vk.vkId;
    const token = firebaseCustomToken(uid, { vk: true });
    return reply(200, { token, first_name: vk.first_name, last_name: vk.last_name, avatar: vk.avatar, linked: uid !== "vk_" + vk.vkId });
  } catch (e) {
    console.error("vk auth failed:", e.message, e.vk || "");
    const code = ["server_not_configured", "firestore_unavailable", "bad_session"].includes(e.message) ? e.message : "vk_denied";
    return reply(e.status || 401, { error: code });
  }
}
module.exports.handler = handler;

/* ---------- HTTP-сервер (Layero) ---------- */
function startServer() {
  const port = Number(process.env.PORT) || 3000;
  http.createServer((req, res) => {
    const chunks = []; let size = 0;
    req.on("data", (c) => { size += c.length; if (size > 64 * 1024) { req.destroy(); return; } chunks.push(c); });
    req.on("end", async () => {
      let out;
      try { out = await handler({ httpMethod: req.method, body: Buffer.concat(chunks).toString("utf8") }); }
      catch (e) { console.error("handler crash:", e); out = reply(500, { error: "internal" }); }
      res.writeHead(out.statusCode, out.headers); res.end(out.body);
    });
  }).listen(port, () => console.log("Kortex VK server running on port " + port));
}
if (require.main === module) startServer();
module.exports.startServer = startServer;
