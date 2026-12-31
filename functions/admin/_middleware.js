function getCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

function base64UrlDecode(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 ? "=".repeat(4 - (b64.length % 4)) : "";
  const bin = atob(b64 + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function verifyJWT(token, secret) {
  if (!token || !secret) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [hB64, pB64, sB64] = parts;
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlDecode(hB64)));
    payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(pB64)));
  } catch {
    return null;
  }

  if (header?.alg !== "HS256" || header?.typ !== "JWT") return null;
  if (!payload?.username || typeof payload?.exp !== "number") return null;

  const now = Math.floor(Date.now() / 1000);
  if (payload.exp <= now) return null;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );

  const data = new TextEncoder().encode(`${hB64}.${pB64}`);
  const sig = base64UrlDecode(sB64);
  const ok = await crypto.subtle.verify("HMAC", key, sig, data);
  return ok ? payload : null;
}

function forbiddenResponse(username) {
  const safeUser = String(username || "").replace(/[<>&"]/g, "");
  const html = `<!doctype html>
<html lang="vi">
<head><meta charset="utf-8"><title>403 Forbidden</title></head>
<body>
  <h1>403 – Truy cập bị từ chối</h1>
  <p>Tài khoản <strong>${safeUser}</strong> không nằm trong danh sách ALLOWED_USERS.</p>
  <footer>Sinh viên thực hiện: Trang Sỉ Giàu – MSSV: 23004305</footer>
</body>
</html>`;
  return new Response(html, {
    status: 403,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

function normalizePath(rawPathname) {
  let decoded = rawPathname;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return "/admin/__invalid__";
  }
  decoded = decoded.replace(/\\/g, "/").replace(/\/+/g, "/").toLowerCase();
  const segments = [];
  for (const seg of decoded.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") segments.pop();
    else segments.push(seg);
  }
  return "/" + segments.join("/");
}

function applyAdminHeaders(response) {
  const headers = new Headers(response.headers);
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.set("Cache-Control", "no-store");

  if (response.status === 204 || response.status === 304 || response.status === 101) {
    return new Response(null, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);
  const normalized = normalizePath(url.pathname);
  const isAdminPath = normalized === "/admin" || normalized.startsWith("/admin/");

  if (!isAdminPath) {
    return next();
  }

  const cookieHeader = request.headers.get("Cookie");
  const token = getCookie(cookieHeader, "cf_lab_session");
  if (!token) {
    return applyAdminHeaders(
      Response.redirect(`${url.origin}/login.html?reason=unauthenticated`, 302)
    );
  }

  const payload = await verifyJWT(token, env.SESSION_SECRET);
  if (!payload) {
    return applyAdminHeaders(
      Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302)
    );
  }

  const allowedUsers = (env.ALLOWED_USERS || "")
    .split(",")
    .map((u) => u.trim().toLowerCase())
    .filter(Boolean);

  if (!allowedUsers.includes(String(payload.username || "").toLowerCase())) {
    return applyAdminHeaders(forbiddenResponse(payload.username));
  }

  const res = await next();
  return applyAdminHeaders(res);
}
