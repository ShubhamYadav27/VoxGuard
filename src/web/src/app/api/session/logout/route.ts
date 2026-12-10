import { NextRequest, NextResponse } from "next/server";

import {
  REFRESH_COOKIE_NAME,
  clearRefreshTokenCookie,
  forwardAuthRequest,
  requireSameOrigin,
} from "@/lib/auth/session-server";

export async function POST(request: NextRequest): Promise<NextResponse> {
  const originRejection = requireSameOrigin(request);
  if (originRejection) {
    return originRejection;
  }

  const refreshToken = request.cookies.get(REFRESH_COOKIE_NAME)?.value ?? null;
  const authHeader = request.headers.get("authorization");
  let allSessions = false;
  try {
    const body = (await request.json()) as { all_sessions?: boolean };
    allSessions = Boolean(body.all_sessions);
  } catch {
    allSessions = false;
  }

  if (authHeader && (refreshToken || allSessions)) {
    try {
      await forwardAuthRequest("/api/v1/auth/logout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: authHeader,
        },
        body: JSON.stringify({
          refresh_token: refreshToken,
          all_sessions: allSessions,
        }),
      });
    } catch {
      // Clear browser session cookie even if backend network call fails.
    }
  }

  const response = NextResponse.json({ revoked: true }, { status: 200 });
  clearRefreshTokenCookie(request, response);
  return response;
}
