function normalizePath(rawPathname) {
  let decoded = rawPathname;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return "/__invalid_path__";
  }
  const collapsed = decoded.replace(/\/+/g, "/").toLowerCase();
  const segments = [];
  for (const seg of collapsed.split("/")) {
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
