import { NextRequest, NextResponse } from "next/server";

import {
  type BackendTokenBundle,
  REFRESH_COOKIE_NAME,
  clearRefreshTokenCookie,
  forwardAuthRequest,
  requireSameOrigin,
  setRefreshTokenCookie,
} from "@/lib/auth/session-server";

export async function POST(request: NextRequest): Promise<NextResponse> {
  const originRejection = requireSameOrigin(request);
  if (originRejection) {
    return originRejection;
  }

  const refreshToken = request.cookies.get(REFRESH_COOKIE_NAME)?.value;
  if (!refreshToken) {
    return NextResponse.json(
      { detail: "No active session refresh cookie." },
      { status: 401 },
    );
  }

  let backendResp: Response;
  try {
    backendResp = await forwardAuthRequest("/api/v1/auth/refresh", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": request.headers.get("user-agent") ?? "voxguard-web",
      },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
  } catch {
    return NextResponse.json(
      {
        title: "Authentication Service Unavailable",
        detail: "Unable to reach the VoxGuard API backend for token rotation.",
      },
      { status: 503 },
    );
  }

  const rawText = await backendResp.text();
  if (!backendResp.ok) {
    const failed = new NextResponse(rawText, {
      status: backendResp.status,
      headers: {
        "Content-Type":
          backendResp.headers.get("content-type") ?? "application/json",
      },
    });
    clearRefreshTokenCookie(request, failed);
    return failed;
  }

  const bundle = JSON.parse(rawText) as BackendTokenBundle;
  const response = NextResponse.json(
    {
      access_token: bundle.access_token,
      token_type: bundle.token_type,
      expires_in: bundle.expires_in,
      principal: bundle.principal,
    },
    { status: 200 },
  );
  setRefreshTokenCookie(
    request,
    response,
    bundle.refresh_token,
    bundle.refresh_expires_in,
  );
  return response;
}
