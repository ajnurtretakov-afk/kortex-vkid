try {
  if (process.env.FB_SERVICE_ACCOUNT) {
    const sa = JSON.parse(process.env.FB_SERVICE_ACCOUNT);
    if (sa.client_email) process.env.FB_CLIENT_EMAIL = sa.client_email;
    if (sa.private_key) process.env.FB_PRIVATE_KEY = sa.private_key;
  }
} catch (e) {}

/* Kortex — сервер входа через VK ID (Layero, Node.js 18+, без внешних библиотек). Версия 1.1.9.
 *
 * 1.1.9: освобождение почты от незавершённой регистрации / удалённого аккаунта (mode "free_email").
 * 1.1.7: привязка VK ID к аккаунту, зарегистрированному по почте.
 * 1.1.8: — вкладки «Вход» и «Регистрация» различаются (поле intent):
 *            intent "login"    — входим только в существующий аккаунт, иначе ошибка vk_not_registered;
 *            intent "register" — если аккаунт уже есть, ошибка vk_already_registered; если VK ID
 *                                свободен или его прежний аккаунт удалён — создаётся НОВЫЙ аккаунт
 *                                (для удалённого — новый uid vk_<id>_<суффикс>, старые данные недоступны);
 *            без intent (старые версии приложения) — как в 1.1.7.
 *        — полное удаление аккаунтов: профиль, приватные данные, фото, сессии, push-токены, username,
 *          номер телефона, привязки VK ID и учётная запись входа (Firebase Auth) — после удаления
 *          войти в старый аккаунт нельзя, можно только зарегистрироваться заново;
 *        — фоновая проверка (раз в 3 часа и при запросах): автоудаление неактивных аккаунтов
 *          (30/90/180/365 дней), дочистка удалённых аккаунтов, снятие истёкших временных блокировок.
 *
 * POST /  (JSON)
 *   Вход/регистрация: { code, code_verifier, device_id, state, intent? }
 *              → { token, first_name, last_name, avatar }   (token — Firebase custom token, claim vk=true)
 *   Привязка:  { mode: "link", id_token, code, code_verifier, device_id, state }
 *              → { linked: true, vk_id, first_name, last_name }
 *              Ошибки: vk_has_account, vk_linked_other, bad_session, email_not_verified
 *   Очистка:   { mode: "purge", id_token, uid }   — удалённый аккаунт (сам человек или разработчик)
 *   Проверка:  { mode: "sweep" }                   — запустить фоновую проверку (не чаще раза в 10 мин)
 *   Почта:     { mode: "free_email", email, id_token? } — 1.1.9: если почта занята учётной записью
 *              без профиля Kortex (регистрацию не закончили) или удалённым аккаунтом — она освобождается
 *              → { free: true } | { freed: true } | { taken: true }
 *
 * Переменные окружения:
 *   FB_SERVICE_ACCOUNT — JSON ключа сервисного аккаунта Firebase (мост в начале файла)
 *                        или FB_CLIENT_EMAIL + FB_PRIVATE_KEY
 *   VK_CLIENT_ID     — ID приложения VK ID (55000662)
 *   VK_REDIRECT_URI  — https://kortex-3af27.web.app/vk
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
  const assertion = signJwt({ iss: email, scope: "https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/identitytoolkit https://www.googleapis.com/auth/cloud-platform", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 }, key);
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

/* ---------- 1.1.8: служебные функции Firestore REST ---------- */
const OWNER_EMAIL = "ajnurtretakov@gmail.com";
const FS_ROOT = "https://firestore.googleapis.com/v1/";
async function fsPatch(path, fields) {
  const mask = Object.keys(fields).map((k) => "updateMask.fieldPaths=" + encodeURIComponent(k)).join("&");
  const r = await timedFetch(`${FS}/${path}?${mask}`, {
    method: "PATCH", headers: { Authorization: "Bearer " + await googleToken(), "Content-Type": "application/json" },
    body: JSON.stringify({ fields })
  });
  if (!r.ok) throw Object.assign(fail("firestore_unavailable", 500), { vk: "patch " + path + " " + r.status });
}
async function fsDeleteName(name) {
  await timedFetch(FS_ROOT + name, { method: "DELETE", headers: { Authorization: "Bearer " + await googleToken() } }).catch(() => {});
}
/* все документы коллекции (имена + поля), постранично */
async function fsList(path, max = 2000) {
  const out = []; let page = "";
  for (let i = 0; i < 20 && out.length < max; i++) {
    const r = await timedFetch(`${FS}/${path}?pageSize=300${page ? "&pageToken=" + encodeURIComponent(page) : ""}`, { headers: { Authorization: "Bearer " + await googleToken() } }, 15000);
    if (r.status === 404) break;
    if (!r.ok) throw Object.assign(fail("firestore_unavailable", 500), { vk: "list " + path + " " + r.status });
    const j = await r.json().catch(() => ({}));
    out.push(...(j.documents || []));
    page = j.nextPageToken || ""; if (!page) break;
  }
  return out;
}
/* простой запрос по одному полю (одиночные индексы Firestore создаются автоматически) */
async function fsQuery(collectionId, field, op, value, limit = 300) {
  const r = await timedFetch(`${FS}:runQuery`, {
    method: "POST", headers: { Authorization: "Bearer " + await googleToken(), "Content-Type": "application/json" },
    body: JSON.stringify({ structuredQuery: { from: [{ collectionId }], where: { fieldFilter: { field: { fieldPath: field }, op, value } }, limit } })
  }, 15000);
  if (!r.ok) throw Object.assign(fail("firestore_unavailable", 500), { vk: "query " + collectionId + " " + r.status });
  const j = await r.json().catch(() => []);
  return (Array.isArray(j) ? j : []).map((x) => x.document).filter(Boolean);
}
const docId = (d) => decodeURIComponent(String(d?.name || "").split("/").pop());
const fStr = (d, k) => d?.fields?.[k]?.stringValue ?? "";
const fInt = (d, k) => Number(d?.fields?.[k]?.integerValue ?? d?.fields?.[k]?.doubleValue ?? 0) || 0;
const fTime = (d, k) => { const v = d?.fields?.[k]?.timestampValue; return v ? Date.parse(v) || 0 : 0; };
const fBool = (d, k) => d?.fields?.[k]?.booleanValue === true;
const fType = (d, k) => d?.fields?.[k] ? Object.keys(d.fields[k])[0] : "";

/* Удалить учётную запись входа (почта/пароль, Google, VK ID) — после этого старый вход невозможен */
async function authDelete(uid) {
  const r = await timedFetch(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT_ID}/accounts:delete`, {
    method: "POST", headers: { Authorization: "Bearer " + await googleToken(), "Content-Type": "application/json" },
    body: JSON.stringify({ localId: uid })
  });
  if (r.ok) return true;
  const j = await r.json().catch(() => ({}));
  const msg = String(j?.error?.message || "");
  if (msg.includes("USER_NOT_FOUND")) return true; /* уже удалена */
  console.warn("auth delete", uid, r.status, msg);
  return false;
}
async function authLookup(uid) {
  const r = await timedFetch(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT_ID}/accounts:lookup`, {
    method: "POST", headers: { Authorization: "Bearer " + await googleToken(), "Content-Type": "application/json" },
    body: JSON.stringify({ localId: [uid] })
  });
  const j = await r.json().catch(() => ({}));
  return j?.users?.[0] || null;
}

/* 1.1.9: учётная запись входа по адресу почты */
async function authLookupEmail(email) {
  const r = await timedFetch(`https://identitytoolkit.googleapis.com/v1/projects/${PROJECT_ID}/accounts:lookup`, {
    method: "POST", headers: { Authorization: "Bearer " + await googleToken(), "Content-Type": "application/json" },
    body: JSON.stringify({ email: [email] })
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw fail("firestore_unavailable", 500);
  return j?.users?.[0] || null;
}

/* 1.1.9: освободить почту, если она занята учётной записью без профиля Kortex
   (регистрацию не довели до конца) или удалённым аккаунтом. Действующие аккаунты не трогаются. */
async function freeEmail(email, idToken) {
  email = String(email || "").trim().toLowerCase();
  if (!/^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/.test(email) || email.length > 254) return { status: 400, body: { error: "bad_email" } };
  if (email === OWNER_EMAIL) return { status: 409, body: { taken: true } };
  let me = null;
  if (idToken) me = await sessionUser(idToken);
  const acc = await authLookupEmail(email);
  if (!acc?.localId) return { status: 200, body: { free: true } };
  const id = acc.localId;
  if (me && me.localId === id) return { status: 200, body: { free: true, mine: true } };
  const enc = encodeURIComponent(id);
  const marker = await fsGet(`deletedUsers/${enc}`);
  const profile = await fsGet(`users/${enc}`);
  if (profile && !marker) return { status: 409, body: { taken: true } };
  if (marker) {
    await purgeUser(id, ["self", "admin", "inactive"].includes(fStr(marker, "reason")) ? fStr(marker, "reason") : "admin");
  } else {
    /* профиля нет и не было: удаляем только учётную запись входа и её привязку VK ID */
    for (const d of await fsQuery("vkLinks", "uid", "EQUAL", { stringValue: id }).catch(() => [])) await fsDeleteName(d.name);
    for (const d of await fsQuery("phones", "uid", "EQUAL", { stringValue: id }).catch(() => [])) await fsDeleteName(d.name);
    await authDelete(id);
  }
  const still = await authLookupEmail(email).catch(() => null);
  console.log("free email:", id, still ? "(not freed)" : "(freed)");
  return still ? { status: 409, body: { taken: true } } : { status: 200, body: { freed: true } };
}

/* Полное удаление аккаунта. reason: "self" | "admin" | "inactive" */
async function purgeUser(uid, reason) {
  if (!/^[A-Za-z0-9_\-]{6,128}$/.test(uid)) return false;
  const au = await authLookup(uid).catch(() => null);
  if (au && String(au.email || "").toLowerCase() === OWNER_EMAIL) { console.warn("purge: владелец не удаляется"); return false; }
  const enc = encodeURIComponent(uid);
  const marker = await fsGet(`deletedUsers/${enc}`);
  if (!marker) {
    await fsSet(`deletedUsers/${enc}`, { at: { timestampValue: new Date().toISOString() }, reason: { stringValue: reason } });
  }
  const user = await fsGet(`users/${enc}`);
  const username = fStr(user, "username").toLowerCase();
  let phoneHash = "";
  const contacts = await fsGet(`users/${enc}/private/contacts`).catch(() => null);
  phoneHash = fStr(contacts, "phoneHash");
  /* подколлекции профиля */
  for (const k of ["profile", "prefs", "contacts", "presence", "hidden"]) await fsDelete(`users/${enc}/private/${k}`);
  for (const sub of ["photos", "sessions", "private"]) {
    const docs = await fsList(`users/${enc}/${sub}`).catch(() => []);
    for (const d of docs) await fsDeleteName(d.name);
  }
  await fsDelete(`users/${enc}`);
  await fsDelete(`pushTokens/${enc}`);
  /* username, номер телефона, привязки VK ID */
  if (username) { const un = await fsGet(`usernames/${encodeURIComponent(username)}`).catch(() => null); if (!un || fStr(un, "uid") === uid || !fStr(un, "uid")) await fsDelete(`usernames/${encodeURIComponent(username)}`); }
  for (const d of await fsQuery("usernames", "uid", "EQUAL", { stringValue: uid }).catch(() => [])) await fsDeleteName(d.name);
  if (phoneHash) { const ph = await fsGet(`phones/${encodeURIComponent(phoneHash)}`).catch(() => null); if (ph && fStr(ph, "uid") === uid) await fsDelete(`phones/${encodeURIComponent(phoneHash)}`); }
  for (const d of await fsQuery("phones", "uid", "EQUAL", { stringValue: uid }).catch(() => [])) await fsDeleteName(d.name);
  for (const d of await fsQuery("vkLinks", "uid", "EQUAL", { stringValue: uid }).catch(() => [])) await fsDeleteName(d.name);
  /* учётная запись входа */
  const authGone = await authDelete(uid).catch(() => false);
  if (authGone) await fsPatch(`deletedUsers/${enc}`, { purgedAt: { timestampValue: new Date().toISOString() } }).catch(() => {});
  console.log("purged:", uid, reason, authGone ? "(auth deleted)" : "(auth pending)");
  return true;
}

/* ---------- 1.1.8: фоновая проверка ---------- */
let lastSweep = 0, sweeping = null;
const SWEEP_EVERY = 3 * 3600e3;
const AUTO_DEL_DAYS = [30, 90, 180, 365];
async function sweep() {
  if (sweeping) return sweeping;
  lastSweep = Date.now();
  sweeping = (async () => {
    const now = Date.now(); const stat = { inactive: 0, purged: 0, unbanned: 0 };
    /* а) автоудаление: кто не заходил дольше выбранного срока */
    try {
      const old = await fsQuery("users", "activeAt", "LESS_THAN", { timestampValue: new Date(now - 30 * 864e5).toISOString() }, 500);
      for (const d of old) {
        const days = fInt(d, "autoDelete"), at = fTime(d, "activeAt");
        if (!AUTO_DEL_DAYS.includes(days) || !at || at + days * 864e5 >= now) continue;
        if (await purgeUser(docId(d), "inactive").catch((e) => { console.warn("inactive", e.message); return false; })) stat.inactive++;
      }
    } catch (e) { console.warn("sweep inactive:", e.message, e.vk || ""); }
    /* б) дочистка аккаунтов, удалённых из приложения (сам человек, разработчик, неактивность) */
    try {
      const del = await fsList("deletedUsers", 3000);
      for (const d of del) {
        if (fType(d, "purgedAt")) continue;
        const r = fStr(d, "reason");
        if (await purgeUser(docId(d), ["self", "admin", "inactive"].includes(r) ? r : "admin").catch((e) => { console.warn("purge", e.message); return false; })) stat.purged++;
      }
    } catch (e) { console.warn("sweep deleted:", e.message, e.vk || ""); }
    /* в) истёкшие временные блокировки снимаются сами */
    try {
      const banned = await fsQuery("users", "status", "EQUAL", { stringValue: "banned" }, 500);
      for (const d of banned) {
        const until = fTime(d, "bannedUntil");
        if (!until || until > now || fBool(d, "updateLock")) continue;
        await fsPatch(`users/${encodeURIComponent(docId(d))}`, {
          status: { stringValue: "active" }, bannedUntil: { nullValue: null }, bannedAt: { nullValue: null }, banReason: { stringValue: "" }
        }).then(() => stat.unbanned++).catch((e) => console.warn("unban", e.message));
      }
    } catch (e) { console.warn("sweep bans:", e.message, e.vk || ""); }
    console.log("sweep done:", JSON.stringify(stat));
    return stat;
  })().finally(() => { sweeping = null; });
  return sweeping;
}
function maybeSweep() {
  if (Date.now() - lastSweep < SWEEP_EVERY) return;
  try { saCreds(); } catch (e) { return; }
  sweep().catch((e) => console.warn("sweep", e.message));
}

/* 1.1.8: прежний аккаунт этого VK ID удалён — новый аккаунт получает новый uid vk_<id>_<суффикс>,
   а VK ID запоминается за ним (vkLinks/{vkId}, kind "vk"). Старые чаты и данные ему недоступны. */
async function freshVkUid(vk) {
  for (let i = 0; i < 5; i++) {
    const uid = "vk_" + vk.vkId + "_" + crypto.randomBytes(5).toString("hex").slice(0, 8);
    if (await fsGet(`users/${uid}`) || await fsGet(`deletedUsers/${uid}`)) continue;
    await fsSet(`vkLinks/${vk.vkId}`, {
      uid: { stringValue: uid },
      name: { stringValue: [vk.first_name, vk.last_name].filter(Boolean).join(" ").slice(0, 80) },
      linkedAt: { timestampValue: new Date().toISOString() },
      kind: { stringValue: "vk" }
    });
    console.log("vk re-register:", vk.vkId, "->", uid);
    return uid;
  }
  throw fail("firestore_unavailable", 500);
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

  /* 1.1.8: дочистка удалённого аккаунта и фоновая проверка — без кода VK */
  if (body.mode === "sweep") {
    if (Date.now() - lastSweep < 10 * 60e3) return reply(200, { ok: true, skipped: true });
    try { saCreds(); } catch (e) { return reply(500, { error: "server_not_configured" }); }
    sweep().catch(() => {});
    return reply(200, { ok: true, started: true });
  }
  if (body.mode === "purge") {
    try {
      const me = await sessionUser(String(body.id_token || ""));
      const target = String(body.uid || "");
      const owner = String(me.email || "").toLowerCase() === OWNER_EMAIL && me.emailVerified;
      let admin = owner;
      try { admin = admin || JSON.parse(me.customAttributes || "{}").admin === true; } catch (e) { /* ignore */ }
      if (!target || (target !== me.localId && !admin)) return reply(403, { error: "forbidden" });
      if (target === me.localId && owner) return reply(403, { error: "forbidden" });
      /* удаляем только то, что уже помечено удалённым в приложении */
      if (!(await fsGet(`deletedUsers/${encodeURIComponent(target)}`))) return reply(409, { error: "not_deleted" });
      const ok = await purgeUser(target, target === me.localId ? "self" : "admin");
      return reply(200, { ok });
    } catch (e) {
      console.error("purge failed:", e.message, e.vk || "");
      return reply(e.status || 500, { error: ["server_not_configured", "firestore_unavailable", "bad_session"].includes(e.message) ? e.message : "purge_failed" });
    }
  }
  /* 1.1.9: почта, оставшаяся от незавершённой регистрации или удалённого аккаунта */
  if (body.mode === "free_email") {
    try {
      saCreds();
      const r = await freeEmail(body.email, String(body.id_token || ""));
      return reply(r.status, r.body);
    } catch (e) {
      console.error("free email failed:", e.message, e.vk || "");
      return reply(e.status || 500, { error: ["server_not_configured", "firestore_unavailable", "bad_session"].includes(e.message) ? e.message : "free_failed" });
    }
  }
  maybeSweep();

  const inp = { code: String(body.code || ""), verifier: String(body.code_verifier || ""), deviceId: String(body.device_id || ""), state: String(body.state || "") };
  if (!/^[\x21-\x7e]{8,2000}$/.test(inp.code) || !/^[\w\-~.]{43,128}$/.test(inp.verifier) || !/^[\x21-\x7e]{4,300}$/.test(inp.deviceId) || !/^[\w\-]{16,128}$/.test(inp.state)) {
    return reply(400, { error: "bad_request" });
  }
  try {
    if (body.mode === "link") {
      /* ---------- Привязка VK ID к аккаунту, вошедшему по почте ---------- */
      const user = await sessionUser(String(body.id_token || ""));
      const uid = user.localId;
      if (/^vk_\d+(_[a-z0-9]+)?$/.test(uid)) return reply(400, { error: "already_vk" });
      if (!user.emailVerified) return reply(403, { error: "email_not_verified" });
      const vk = await vkIdentity(clientId, redirect, inp);
      if (await fsGet(`users/vk_${vk.vkId}`)) return reply(409, { error: "vk_has_account" });
      const cur = await linkedUid(vk.vkId);
      /* 1.1.8: VK ID уже открывает отдельный аккаунт (созданный заново через VK ID) */
      if (cur && cur !== uid) return reply(409, { error: /^vk_/.test(cur) ? "vk_has_account" : "vk_linked_other" });
      await fsSet(`vkLinks/${vk.vkId}`, {
        uid: { stringValue: uid },
        name: { stringValue: [vk.first_name, vk.last_name].filter(Boolean).join(" ").slice(0, 80) },
        linkedAt: { timestampValue: new Date().toISOString() }
      });
      console.log("vk linked:", vk.vkId, "->", uid);
      return reply(200, { linked: true, vk_id: vk.vkId, first_name: vk.first_name, last_name: vk.last_name });
    }

    /* ---------- Вход / регистрация ---------- */
    const intent = body.intent === "login" || body.intent === "register" ? body.intent : "";
    const vk = await vkIdentity(clientId, redirect, inp);
    const base = "vk_" + vk.vkId;
    const link = await linkedUid(vk.vkId);
    const candidate = link || base;
    const candDeleted = !link && !!(await fsGet(`deletedUsers/${base}`));
    const registered = !candDeleted && !!(await fsGet(`users/${encodeURIComponent(candidate)}`));
    let uid = candidate;
    if (intent === "login") {
      /* «Вход»: только в существующий аккаунт */
      if (!registered) return reply(404, { error: "vk_not_registered" });
    } else if (intent === "register") {
      /* «Регистрация»: занятый VK ID не даём зарегистрировать повторно */
      if (registered) return reply(409, { error: "vk_already_registered" });
      if (candDeleted) uid = await freshVkUid(vk);
    } else if (candDeleted) {
      /* старые версии приложения: прежнее поведение (приложение покажет, что аккаунт удалён) */
      uid = base;
    }
    const token = firebaseCustomToken(uid, { vk: true });
    return reply(200, { token, first_name: vk.first_name, last_name: vk.last_name, avatar: vk.avatar, linked: !!link && !/^vk_/.test(link) });
  } catch (e) {
    console.error("vk auth failed:", e.message, e.vk || "");
    const code = ["server_not_configured", "firestore_unavailable", "bad_session"].includes(e.message) ? e.message : "vk_denied";
    return reply(e.status || 401, { error: code });
  }
}
module.exports.handler = handler;
module.exports.sweep = sweep;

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
  /* 1.1.8: фоновая проверка — через минуту после запуска и затем каждые 3 часа */
  setTimeout(maybeSweep, 60e3);
  setInterval(maybeSweep, 15 * 60e3).unref?.();
}
if (require.main === module) startServer();
module.exports.startServer = startServer;
