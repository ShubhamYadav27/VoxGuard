"""RFC 9457 / RFC 7807 problem+json error types and FastAPI handlers."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from voxguard.core.ids import uuid7

PROBLEM_CONTENT_TYPE = "application/problem+json"


class VoxGuardError(Exception):
    """Domain/HTTP error rendered as application/problem+json."""

    def __init__(
        self,
        *,
        status_code: int,
        error_code: str,
        title: str,
        detail: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.error_code = error_code
        self.title = title
        self.detail = detail
        self.headers = headers or {}


def problem_response(
    *,
    request: Request,
    status_code: int,
    error_code: str,
    title: str,
    detail: str,
    errors: list[dict[str, Any]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Build an RFC 9457 application/problem+json response without leaking secrets."""
    body: dict[str, Any] = {
        "type": f"https://voxguard.dev/errors/{error_code}",
        "title": title,
        "status": status_code,
        "detail": detail,
        "instance": request.url.path,
        "trace_id": str(uuid7()),
    }
    if errors is not None:
        body["errors"] = errors
    return JSONResponse(
        status_code=status_code,
        content=body,
        media_type=PROBLEM_CONTENT_TYPE,
        headers=headers,
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Register uniform problem+json exception handlers on the FastAPI app."""

    @app.exception_handler(VoxGuardError)
    async def handle_voxguard_error(request: Request, exc: VoxGuardError) -> JSONResponse:
        return problem_response(
            request=request,
            status_code=exc.status_code,
            error_code=exc.error_code,
            title=exc.title,
            detail=exc.detail,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_errors: list[dict[str, Any]] = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err.get("loc", ()))
            sanitized_errors.append(
                {
                    "field": loc,
                    "code": str(err.get("type", "validation_error")),
                    # Never reflect raw submitted input values (e.g. passwords/tokens)
                    "message": str(err.get("msg", "Invalid value")),
                }
            )
        return problem_response(
            request=request,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            error_code="validation-error",
            title="Request Validation Failed",
            detail="One or more request fields failed validation.",
            errors=sanitized_errors,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else "HTTP request error."
        return problem_response(
            request=request,
            status_code=exc.status_code,
            error_code=f"http-{exc.status_code}",
            title="HTTP Error",
            detail=detail,
            headers=dict(exc.headers or {}),
        )
