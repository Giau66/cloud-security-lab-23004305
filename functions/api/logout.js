export async function onRequest(context) {
  const url = new URL(context.request.url);
  const headers = new Headers();
  headers.set("Location", `${url.origin}/`);
  headers.set(
    "Set-Cookie",
    "cf_lab_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
  );
  return new Response(null, { status: 302, headers });
}
