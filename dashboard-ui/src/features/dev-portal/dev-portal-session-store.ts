const TOKEN_KEY = "auth_dev_portal_token";

export function getDevPortalToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setDevPortalToken(token: string) {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearDevPortalToken() {
  localStorage.removeItem(TOKEN_KEY);
}
