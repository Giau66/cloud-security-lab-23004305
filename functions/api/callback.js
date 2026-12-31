function uint8ArrayToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function encodeJsonBase64Url(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  return uint8ArrayToBase64Url(bytes);
}

async function signJWT(payload, secret) {
  const headerB64 = encodeJsonBase64Url({ alg: "HS256", typ: "JWT" });
  const payloadB64 = encodeJsonBase64Url(payload);
  const data = new TextEncoder().encode(`${headerB64}.${payloadB64}`);

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign("HMAC", key, data);
  const signatureB64 = uint8ArrayToBase64Url(new Uint8Array(signature));
  return `${headerB64}.${payloadB64}.${signatureB64}`;
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const code = url.searchParams.get("code");

  if (!code) {
    return Response.redirect(`${url.origin}/login.html?reason=oauth_cancelled`, 302);
  }

  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET || !env.SESSION_SECRET) {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }

  try {
    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: `${url.origin}/api/callback`,
      }),
    });

    const tokenData = await tokenRes.json();
    if (!tokenRes.ok || !tokenData.access_token) {
      return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
    }

    const userRes = await fetch("https://api.github.com/user", {
      headers: {
        Authorization: `Bearer ${tokenData.access_token}`,
        "User-Agent": "Cloud-Security-Lab-2-23004305",
        Accept: "application/vnd.github+json",
      },
    });

    const userData = await userRes.json();
    if (!userRes.ok || !userData.login) {
      return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
    }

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

    const headers = new Headers();
    headers.set("Location", `${url.origin}/admin/`);
    headers.set(
      "Set-Cookie",
      `cf_lab_session=${jwt}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=3600`
    );

    return new Response(null, { status: 302, headers });
  } catch {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }
}
