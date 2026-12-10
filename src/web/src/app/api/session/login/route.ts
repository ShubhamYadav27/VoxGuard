import { NextRequest, NextResponse } from "next/server";

import {
  type BackendTokenBundle,
  forwardAuthRequest,
  requireSameOrigin,
  setRefreshTokenCookie,
} from "@/lib/auth/session-server";

export async function POST(request: NextRequest): Promise<NextResponse> {
  const originRejection = requireSameOrigin(request);
  if (originRejection) {
    return originRejection;
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { detail: "Invalid login payload." },
      { status: 400 },
    );
  }

  let backendResp: Response;
  try {
    backendResp = await forwardAuthRequest("/api/v1/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": request.headers.get("user-agent") ?? "voxguard-web",
      },
      body: JSON.stringify(body),
    });
  } catch {
    return NextResponse.json(
      {
        title: "Authentication Service Unavailable",
        detail: "Unable to connect to the VoxGuard API backend.",
      },
      { status: 503 },
    );
  }

  const rawText = await backendResp.text();
  if (!backendResp.ok) {
    return new NextResponse(rawText, {
      status: backendResp.status,
      headers: {
        "Content-Type":
          backendResp.headers.get("content-type") ?? "application/json",
      },
    });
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
