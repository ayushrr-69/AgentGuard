import { ApiError } from "./api.ts";

export function restorationFailure(error: unknown): "signedout" | "limited" | "error" {
  if (error instanceof ApiError && error.status === 401) return "signedout";
  if (error instanceof ApiError && error.status === 429) return "limited";
  return "error";
}
export function logoutFailure(error: unknown): "signedout" | "logout_unconfirmed" {
  return error instanceof ApiError && error.status === 401 ? "signedout" : "logout_unconfirmed";
}
