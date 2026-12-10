export interface OriginCheckInput {
  nextUrlOrigin?: string | null;
  hostHeader?: string | null;
  forwardedHost?: string | null;
  forwardedProto?: string | null;
  originHeader?: string | null;
  refererHeader?: string | null;
}

function normalizeOrigin(raw: string | null | undefined): string | null {
  if (!raw || raw.trim() === "" || raw.trim().toLowerCase() === "null") {
    return null;
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export function buildAllowedServerOrigins(input: OriginCheckInput): Set<string> {
  const allowed = new Set<string>();
  const urlOrigin = normalizeOrigin(input.nextUrlOrigin);
  if (urlOrigin) {
    allowed.add(urlOrigin);
  }

  const proto =
    input.forwardedProto?.split(",")[0]?.trim() ||
    (urlOrigin ? new URL(urlOrigin).protocol.replace(":", "") : "http");

  const host = input.hostHeader?.split(",")[0]?.trim();
  if (host) {
    const hostOrigin = normalizeOrigin(`${proto}://${host}`);
    if (hostOrigin) {
      allowed.add(hostOrigin);
    }
  }

  const fwdHost = input.forwardedHost?.split(",")[0]?.trim();
  if (fwdHost) {
    const fwdOrigin = normalizeOrigin(`${proto}://${fwdHost}`);
    if (fwdOrigin) {
      allowed.add(fwdOrigin);
    }
  }

  return allowed;
}

/**
 * Enforce strict same-origin validation for cookie-bearing BFF session routes.
 * Rejects missing Origin/Referer, `"null"` origins, and cross-origin callers.
 */
export function isTrustedSameOrigin(input: OriginCheckInput): boolean {
  const allowed = buildAllowedServerOrigins(input);
  if (allowed.size === 0) {
    return false;
  }

  if (input.originHeader !== null && input.originHeader !== undefined) {
    const callerOrigin = normalizeOrigin(input.originHeader);
    return callerOrigin !== null && allowed.has(callerOrigin);
  }

  if (input.refererHeader !== null && input.refererHeader !== undefined) {
    const refOrigin = normalizeOrigin(input.refererHeader);
    return refOrigin !== null && allowed.has(refOrigin);
  }

  return false;
}
