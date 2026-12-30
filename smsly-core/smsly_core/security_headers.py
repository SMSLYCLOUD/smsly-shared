"""
Security Headers Middleware
===========================

Adds security-related HTTP headers to all responses.
"""

from starlette.datastructures import MutableHeaders
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response, JSONResponse
from typing import Callable, Awaitable
import structlog

logger = structlog.get_logger(__name__)

# Frozen Wave 5A must match database.py:50-51.
_PROD_ENVS = {"production", "staging", "prod"}
_DEV_ENVS = {"test", "testing", "dev", "development", "local"}


class SecurityHeadersMiddleware:
    """
    Pure ASGI middleware that adds security headers to all responses.
    """

    def __init__(
        self,
        app,
        enable_hsts: bool = True,
        hsts_max_age: int = 31536000,  # 1 year
        frame_options: str = "DENY",
        content_type_options: bool = True,
        referrer_policy: str = "strict-origin-when-cross-origin",
        csp_policy: str = None,
    ):
        self.app = app
        self.enable_hsts = enable_hsts
        self.hsts_max_age = hsts_max_age
        self.frame_options = frame_options
        self.content_type_options = content_type_options
        self.referrer_policy = referrer_policy
        self.csp_policy = csp_policy or self._default_csp()

    def _default_csp(self) -> str:
        """Default Content-Security-Policy for API services."""
        return "; ".join([
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: https:",
            "font-src 'self'",
            "frame-ancestors 'none'",
            "form-action 'self'",
            "base-uri 'self'",
        ])

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                if self.content_type_options:
                    headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = self.frame_options
                headers["X-XSS-Protection"] = "1; mode=block"
                headers.setdefault("Referrer-Policy", self.referrer_policy)
                if "text/html" in headers.get("content-type", ""):
                    headers.setdefault("Content-Security-Policy", self.csp_policy)
                if self.enable_hsts:
                    headers["Strict-Transport-Security"] = (
                        f"max-age={self.hsts_max_age}; includeSubDomains"
                    )
                headers["Permissions-Policy"] = (
                    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
                    "magnetometer=(), microphone=(), payment=(), usb=()"
                )
            await send(message)

        await self.app(scope, receive, send_wrapper)


class SanitizedErrorMiddleware(BaseHTTPMiddleware):
    """
    Middleware that sanitizes error responses to prevent information leakage.
    
    In production mode:
    - Removes internal stack traces
    - Removes internal service/path details
    - Returns generic error messages for 5xx errors
    """
    
    def __init__(self, app, environment: str = "production"):
        super().__init__(app)
        self.is_production = environment.strip().lower() not in _DEV_ENVS
    
    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        try:
            response = await call_next(request)
            
            # In production, sanitize 5xx error responses
            if self.is_production and response.status_code >= 500:
                logger.warning(
                    "sanitized_error_response",
                    status_code=response.status_code,
                    path=request.url.path,
                )
                return JSONResponse(
                    status_code=response.status_code,
                    content={"detail": "Internal server error"},
                )
            
            return response
            
        except Exception as e:
            # Catch any unhandled exceptions and return generic error
            logger.error(
                "unhandled_exception",
                error=str(e),
                path=request.url.path,
                method=request.method,
            )
            
            if self.is_production:
                # Return generic error without details
                return JSONResponse(
                    status_code=500,
                    content={"detail": "Internal server error"},
                )
            else:
                # In development, re-raise for debugging
                raise


def get_rate_limit_headers(
    remaining: int,
    limit: int,
    reset_at: int,
) -> dict:
    """
    Generate standard rate limit headers.
    
    Args:
        remaining: Number of requests remaining in window
        limit: Maximum requests per window
        reset_at: Unix timestamp when window resets
        
    Returns:
        Dict of headers to add to response
    """
    return {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(max(0, remaining)),
        "X-RateLimit-Reset": str(reset_at),
    }
