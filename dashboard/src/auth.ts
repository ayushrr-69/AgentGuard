import { decodeCsrf, decodeSession, request, type Session } from "./api.ts";

export async function restoreOperator(fetcher: typeof fetch = fetch): Promise<{ csrf: string; session: Session }> {
  const csrf = decodeCsrf(await request("/api/v1/auth/restore", { method: "POST", restore: true }, fetcher));
  const session = decodeSession(await request("/api/v1/auth/session", {}, fetcher));
  return { csrf, session };
}

export async function loginOperator(id: string, password: string, fetcher: typeof fetch = fetch):
  Promise<{ csrf: string; session: Session }> {
  const pre = decodeCsrf(await request("/api/v1/auth/init", { method: "POST" }, fetcher));
  const csrf = decodeCsrf(await request("/api/v1/auth/login", {
    method: "POST", csrf: pre, body: { id, password } }, fetcher));
  const session = decodeSession(await request("/api/v1/auth/session", {}, fetcher));
  return { csrf, session };
}

export async function rotateOperator(csrf: string, fetcher: typeof fetch = fetch): Promise<string> {
  return decodeCsrf(await request("/api/v1/auth/rotate", { method: "POST", csrf }, fetcher));
}

export async function logoutOperator(csrf: string, fetcher: typeof fetch = fetch): Promise<void> {
  const result = await request("/api/v1/auth/logout", { method: "POST", csrf }, fetcher);
  if (typeof result !== "object" || result === null || !("logged_out" in result) || result.logged_out !== true)
    throw new Error("unconfirmed_logout");
}
