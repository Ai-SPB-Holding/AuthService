/** URL segment for dev keys without linked client or preset (not a real OAuth client_id). */
export const DEV_PORTAL_SETUP_PLACEHOLDER = "setup";

export function isDevPortalPlaceholderSegment(segment: string): boolean {
  return segment.trim().toLowerCase() === DEV_PORTAL_SETUP_PLACEHOLDER;
}

/** 6..12 ASCII alphanumeric (base62-style), matches backend validation. */
export function isValidDevPortalClientId(id: string): boolean {
  const s = id.trim();
  return s.length >= 6 && s.length <= 12 && /^[0-9A-Za-z]+$/.test(s);
}

export function devPortalSetupPath(
  routeClientId: string,
  sessionClientId?: string | null,
): string {
  const preset = sessionClientId?.trim();
  if (preset) return `/${preset}/setup`;
  if (isDevPortalPlaceholderSegment(routeClientId)) {
    return `/${DEV_PORTAL_SETUP_PLACEHOLDER}/setup`;
  }
  return `/${routeClientId}/setup`;
}

export function devPortalEditPath(
  routeClientId: string,
  sessionClientId?: string | null,
): string {
  const preset = sessionClientId?.trim();
  if (preset) return `/${preset}/edit`;
  if (isDevPortalPlaceholderSegment(routeClientId)) {
    return `/${DEV_PORTAL_SETUP_PLACEHOLDER}/edit`;
  }
  return `/${routeClientId}/edit`;
}
