function getCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const cookies = cookieHeader.split(";");
  for (const item of cookies) {
    const [k, ...v] = item.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

function base64UrlToUint8Array(str) {
  const base64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = base64.length % 4 === 0 ? "" : "=".repeat(4 - (base64.length % 4));
  const binary = atob(base64 + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function verifyJWT(token, secret) {
  if (!token || !secret) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [headerB64, payloadB64, sigB64] = parts;
  try {
    const header = JSON.parse(
      new TextDecoder().decode(base64UrlToUint8Array(headerB64))
    );
    if (header.alg !== "HS256" || header.typ !== "JWT") return null;

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const data = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    const signature = base64UrlToUint8Array(sigB64);
    const isValid = await crypto.subtle.verify("HMAC", key, signature, data);
    if (!isValid) return null;

    const payload = JSON.parse(
      new TextDecoder().decode(base64UrlToUint8Array(payloadB64))
    );
    const now = Math.floor(Date.now() / 1000);
    if (!payload.exp || now >= payload.exp) return null;
    if (!payload.username) return null;

    return payload;
  } catch {
    return null;
  }
}

function forbiddenResponse(username) {
  const safeUser = escapeHtml(username);
  const html = `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>403 Forbidden – Không có quyền truy cập</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <header class="site-header">
    <div class="container">
      <span class="badge">HTTP 403 Forbidden</span>
      <h1>Truy cập bị từ chối (Authorization Failed)</h1>
      <p class="subtitle">Danh tính đã được xác thực nhưng tài khoản không có quyền vào /admin</p>
    </div>
  </header>
  <main class="container main-content">
    <section class="card">
      <div class="alert-box">
        Tài khoản GitHub <strong>${safeUser}</strong> không nằm trong danh sách <code>ALLOWED_USERS</code>.
      </div>
      <div class="btn-group">
        <a class="btn btn-danger" href="/api/logout">Đăng xuất</a>
        <a class="btn btn-secondary" href="/">Quay lại trang chủ</a>
      </div>
    </section>
  </main>
  <footer class="site-footer">
    Sinh viên thực hiện: Trang Sỉ Giàu – MSSV: 23004305
  </footer>
</body>
</html>`;

  return new Response(html, {
    status: 403,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);
  const cookieHeader = request.headers.get("Cookie");
  const token = getCookie(cookieHeader, "cf_lab_session");

  if (!token) {
    return Response.redirect(`${url.origin}/login.html?reason=unauthenticated`, 302);
  }

  const payload = await verifyJWT(token, env.SESSION_SECRET);
  if (!payload) {
    return Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302);
  }

  const allowedUsers = (env.ALLOWED_USERS || "")
    .split(",")
    .map((u) => u.trim().toLowerCase())
    .filter(Boolean);

  if (!allowedUsers.includes(String(payload.username).toLowerCase())) {
    return forbiddenResponse(payload.username);
  }

  return next();
}
