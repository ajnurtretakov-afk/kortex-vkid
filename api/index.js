"use strict";
const crypto = require("crypto");
const http = require("http");

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Max-Age": "86400",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store"
};
const reply = (code, obj) => ({ statusCode: code, headers: CORS, body: JSON.stringify(obj) });
const b64url = (buf) =>
  Buffer.from(buf).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

function firebaseCredentials() {
  const raw = process.env.FB_SERVICE_ACCOUNT;
  if (raw) {
    try {
      const sa = JSON.parse(raw.trim());
      if (sa.client_email && sa.private_key) {
        return { email: sa.client_email, key: sa.private_key };
      }
    } catch (e) {
      console.error("FB_SERVICE_ACCOUNT JSON parse failed:", e.message);
    }
  }
  const email = process.env.FB_CLIENT_EMAIL;
  let key = String(process.env.FB_PRIVATE_KEY || "").trim();
  if ((key.startsWith('"') && key.endsWith('"')) || (key.startsWith("'") && key.endsWith("'"))) {
    key = key.slice(1, -1);
  }
  key = key.replace(/\\n/g, "\n");
  return { email, key };
}

function firebaseCustomToken(uid, claims) {
  const { email, key } = firebaseCredentials();
  if (!email || !key || !key.includes("PRIVATE KEY")) {
    throw new Error("server_not_configured");
  }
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
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 10000);
  try {
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(params).toString(),
      signal: ctl.signal
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || j.error) throw Object.assign(new Error(j.error || ("http_" + r.status)), { vk: j.error_description || "" });
    return j;
  } finally {
    clearTimeout(t);
  }
}

async function handler(event) {
  if ((event.httpMethod || "").toUpperCase() === "OPTIONS") return { statusCode: 204, headers: CORS, body: "" };
  if ((event.httpMethod || "").toUpperCase() !== "POST") return reply(405, { error: "method_not_allowed" });

  let inp = {};
  try {
    inp = JSON.parse(event.isBase64Encoded
      ? Buffer.from(event.body || "", "base64").toString("utf8")
      : (event.body || "{}"));
  } catch (e) {
    return reply(400, { error: "bad_json" });
  }

  const clientId = String(process.env.VK_CLIENT_ID || "");
  const redirect = String(process.env.VK_REDIRECT_URI || "");
  if (!/^\d{3,15}$/.test(clientId) || !/^https:\/\//.test(redirect)) return reply(500, { error: "server_not_configured" });

  const code = String(inp.code || ""), verifier = String(inp.code_verifier || ""), deviceId = String(inp.device_id || ""), state = String(inp.state || "");
  if (!/^[\x21-\x7e]{8,2000}$/.test(code) || !/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier) || !/^[\w\-]{4,300}$/.test(deviceId) || !/^[\w\-]{16,128}$/.test(state)) {
    return reply(400, { error: "bad_request" });
  }

  try {
    const tok = await vkPost("https://id.vk.com/oauth2/auth", {
      grant_type: "authorization_code",
      code, code_verifier: verifier,
      client_id: clientId,
      device_id: deviceId,
      redirect_uri: redirect,
      state
    });
    if (!tok.access_token) return reply(401, { error: "vk_denied" });

    const info = await vkPost("https://id.vk.com/oauth2/user_info", {
      client_id: clientId,
      access_token: tok.access_token
    });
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
    return reply(e.message === "server_not_configured" ? 500 : 401, {
      error: e.message === "server_not_configured" ? "server_not_configured" : "vk_denied"
    });
  }
}

const PORT = process.env.PORT || 3000;

http.createServer(async (req, res) => {
  let body = "";
  req.on("data", chunk => { body += chunk; });
  req.on("end", async () => {
    const event = {
      httpMethod: req.method,
      headers: req.headers,
      body,
      isBase64Encoded: false
    };
    try {
      const result = await handler(event);
      res.writeHead(result.statusCode || 200, result.headers || {});
      res.end(result.body || "");
    } catch (e) {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "internal_error" }));
    }
  });
}).listen(PORT, "0.0.0.0", () => {
  console.log("Kortex VK server running on port " + PORT);
});
