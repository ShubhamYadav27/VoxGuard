import { NextResponse, type NextRequest } from "next/server";

import { isTrustedSameOrigin } from "@/lib/auth/origin-check";

export const REFRESH_COOKIE_NAME = "vg_refresh_token";

export interface BackendTokenBundle {
  access_token: string;
  refresh_token: string;
  token_type: "Bearer";
  expires_in: number;
  refresh_expires_in: number;
  principal: Record<string, unknown>;
}

/**
 * Candidate backend origins for Next.js server Route Handlers.
 * In Docker Compose (`NODE_ENV=production`), tries internal `http://api:8000`
 * before falling back to public URL or host localhost for local builds.
 */
function candidateBackendOrigins(): string[] {
  const raw = [
    process.env.VOXGUARD_INTERNAL_API_URL,
    process.env.API_INTERNAL_URL,
    ...(process.env.NODE_ENV === "production" ? ["http://api:8000"] : []),
    process.env.NEXT_PUBLIC_API_BASE_URL,
    "http://127.0.0.1:8000",
  ];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    const trimmed = item?.trim().replace(/\/+$/, "");
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export async function forwardAuthRequest(
  path: string,
  init: RequestInit,
): Promise<Response> {
  let lastError: unknown = null;
  for (const origin of candidateBackendOrigins()) {
    try {
      return await fetch(`${origin}${path}`, {
        ...init,
        cache: "no-store",
      });
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError instanceof Error
    ? lastError
    : new Error("Unable to reach VoxGuard backend authentication service");
}

function shouldUseSecureCookie(request: NextRequest): boolean {
  const forwardedProto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
  if (forwardedProto) {
    return forwardedProto === "https";
  }
  return request.nextUrl.protocol === "https:";
}

export function setRefreshTokenCookie(
  request: NextRequest,
  response: NextResponse,
  refreshToken: string,
  maxAgeSeconds: number,
): void {
  response.cookies.set({
    name: REFRESH_COOKIE_NAME,
    value: refreshToken,
    httpOnly: true,
    sameSite: "lax",
    secure: shouldUseSecureCookie(request),
    path: "/api/session",
    maxAge: Math.max(60, Math.floor(maxAgeSeconds)),
  });
}

export function clearRefreshTokenCookie(
  request: NextRequest,
  response: NextResponse,
): void {
  response.cookies.set({
    name: REFRESH_COOKIE_NAME,
    value: "",
    httpOnly: true,
    sameSite: "lax",
    secure: shouldUseSecureCookie(request),
    path: "/api/session",
    maxAge: 0,
  });
}

export function requireSameOrigin(request: NextRequest): NextResponse | null {
  const ok = isTrustedSameOrigin({
    nextUrlOrigin: request.nextUrl.origin,
    hostHeader: request.headers.get("host"),
    forwardedHost: request.headers.get("x-forwarded-host"),
    forwardedProto: request.headers.get("x-forwarded-proto"),
    originHeader: request.headers.get("origin"),
    refererHeader: request.headers.get("referer"),
  });
  if (!ok) {
    return NextResponse.json(
      {
        title: "CSRF Validation Failed",
        detail: "Untrusted or missing request origin for session operation.",
      },
      { status: 403 },
    );
  }
  return null;
}
