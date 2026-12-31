function getCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

// Đặt đoạn này ngay đầu onRequest(context) trước khi đổi code lấy access token:
const url = new URL(request.url);
const stateParam = url.searchParams.get("state") || "";
const cookieState = getCookie(request.headers.get("Cookie"), "oauth_state") || "";
const clearStateCookie = "oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";

if (!stateParam || !cookieState || stateParam !== cookieState) {
  const headers = new Headers({ Location: `${url.origin}/login.html?reason=invalid_state` });
  headers.append("Set-Cookie", clearStateCookie);
  return new Response(null, { status: 302, headers });
}
// Sau khi kiểm tra khớp, nhớ append thêm clearStateCookie vào response trả về ở cuối luồng thành công.
