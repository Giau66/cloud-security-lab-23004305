const ADMIN_CSP =
  "default-src 'self'; " +
  "script-src 'self'; " +
  "style-src 'self' https://fonts.googleapis.com https://cdnjs.cloudflare.com; " +
  "img-src 'self' data: https://avatars.githubusercontent.com; " +
  "font-src 'self' https://fonts.gstatic.com; " +
  "object-src 'none'; " +
  "base-uri 'self'; " +
  "frame-ancestors 'none'; " +
  "upgrade-insecure-requests";

function getCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) {
      const raw = part.slice(idx + 1).trim();
      try {
        return decodeURIComponent(raw);
      } catch {
        return raw;
      }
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

async function verifyJWT(token, secret) {
  if (!token || !secret) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [hB64, pB64, sB64] = parts;
  try {
    const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(hB64)));
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(pB64)));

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
  } catch {
    return null;
  }
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function forbiddenResponse(username) {
  const safeUser = escapeHtml(username);
  const html = `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>403 Forbidden – Cloud Security Lab 2 (23004305)</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <header class="hero">
    <div class="container">
      <span class="badge">HTTP 403 Forbidden</span>
      <h1>Truy cập bị từ chối (Authorization Failed)</h1>
      <p>Danh tính đã được xác thực nhưng tài khoản không có quyền vào /admin</p>
    </div>
  </header>
  <main class="container">
    <section class="card">
      <p>Tài khoản GitHub <strong>${safeUser}</strong> không nằm trong danh sách <code>ALLOWED_USERS</code>.</p>
      <div class="actions">
        <a class="btn btn-danger" href="/api/logout">Đăng xuất</a>
        <a class="btn btn-secondary" href="/">Quay lại trang chủ</a>
      </div>
    </section>
  </main>
  <footer class="footer">
    <p>Sinh viên thực hiện: Trang Sỉ Giàu – MSSV: 23004305</p>
  </footer>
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
  headers.set("Content-Security-Policy", ADMIN_CSP);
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
