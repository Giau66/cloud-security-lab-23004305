const CLEAR_STATE_COOKIE =
  "oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";

function getCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      const val = part.slice(idx + 1).trim();
      try {
        return decodeURIComponent(val);
      } catch {
        return val;
      }
    }
  }
  return null;
}

function timingSafeEqual(a, b) {
  const enc = new TextEncoder();
  const bufA = enc.encode(a);
  const bufB = enc.encode(b);
  if (bufA.length !== bufB.length) return false;
  let diff = 0;
  for (let i = 0; i < bufA.length; i++) diff |= bufA[i] ^ bufB[i];
  return diff === 0;
}

function base64UrlEncode(input) {
  const bytes =
    typeof input === "string"
      ? new TextEncoder().encode(input)
      : new Uint8Array(input);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function signJWT(payload, secret) {
  const header = { alg: "HS256", typ: "JWT" };
  const hB64 = base64UrlEncode(JSON.stringify(header));
  const pB64 = base64UrlEncode(JSON.stringify(payload));
  const data = `${hB64}.${pB64}`;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(data)
  );

  return `${data}.${base64UrlEncode(sigBuf)}`;
}

function redirectWithClear(locationUrl, sessionCookie = null) {
  const headers = new Headers({
    Location: locationUrl,
    "Cache-Control": "no-store",
  });
  headers.append("Set-Cookie", CLEAR_STATE_COOKIE);
  if (sessionCookie) {
    headers.append("Set-Cookie", sessionCookie);
  }
  return new Response(null, { status: 302, headers });
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);

  // 1. Kiểm tra tham số state chống Login CSRF
  const stateParam = url.searchParams.get("state") || "";
  const cookieState = getCookie(request.headers.get("Cookie"), "oauth_state") || "";

  if (!stateParam || !cookieState || !timingSafeEqual(stateParam, cookieState)) {
    return redirectWithClear(`${url.origin}/login.html?reason=invalid_state`);
  }

  // 2. Kiểm tra mã code và biến môi trường
  const code = url.searchParams.get("code") || "";
  if (!code) {
    return redirectWithClear(`${url.origin}/login.html?reason=missing_code`);
  }

  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET || !env.SESSION_SECRET) {
    return redirectWithClear(`${url.origin}/login.html?reason=server_config_error`);
  }

  try {
    // 3. Đổi code lấy access_token từ GitHub
    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: `${url.origin}/api/callback`,
      }),
    });

    if (!tokenRes.ok) {
      return redirectWithClear(`${url.origin}/login.html?reason=oauth_failed`);
    }

    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) {
      return redirectWithClear(`${url.origin}/login.html?reason=oauth_failed`);
    }

    // 4. Lấy thông tin username từ GitHub API
    const userRes = await fetch("https://api.github.com/user", {
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "cloud-security-lab-23004305",
      },
    });

    if (!userRes.ok) {
      return redirectWithClear(`${url.origin}/login.html?reason=oauth_failed`);
    }

    const userData = await userRes.json();
    if (!userData?.login) {
      return redirectWithClear(`${url.origin}/login.html?reason=oauth_failed`);
    }

    // 5. Ký JWT HS256 (khớp với verifyJWT trong functions/_middleware.js)
    const now = Math.floor(Date.now() / 1000);
    const jwt = await signJWT(
      {
        username: userData.login,
        provider: "github",
        iat: now,
        exp: now + 3600,
      },
      env.SESSION_SECRET
    );

    const sessionCookie = `cf_lab_session=${jwt}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=3600`;

    // 6. Chuyển vào /admin/ đồng thời xóa cookie oauth_state đã dùng
    return redirectWithClear(`${url.origin}/admin/`, sessionCookie);
  } catch {
    return redirectWithClear(`${url.origin}/login.html?reason=oauth_failed`);
  }
}
