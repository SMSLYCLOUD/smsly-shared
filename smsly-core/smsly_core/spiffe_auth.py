"""
SPIFFE/SPIRE mTLS Authentication Module
========================================
Phase 4: HMAC removed. Only mTLS accepted.

Validates incoming requests by verifying the peer's X.509 SVID
certificate from the TLS handshake. The SPIFFE ID is extracted
from the certificate, not from headers.

Usage:
    from smsly_core.spiffe_auth import (
        DualAuthValidator,
        get_spiffe_feature_flags,
        extract_spiffe_id_from_cert,
        is_spiffe_mtls_enabled,
        SPIFFE_TRUST_DOMAIN,
    )

    # In middleware:
    validator = DualAuthValidator(
        service_name="smsly-rate-limit",
        allowed_callers={"spiffe://ecosystem.local/service/gateway"},
    )
    result = validator.validate(
        peer_cert_der=peer_certificate_bytes,
        method=request.method,
        path=request.url.path,
    )
    if result.authenticated:
        ...
"""

from __future__ import annotations

import enum
import ipaddress
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Optional, Set

class _StdlibKwargsLogger:
    """Thin adapter so structlog-style kwargs never raise TypeError on stdlib logging."""

    def __init__(self, base: logging.Logger):
        self._base = base

    def _emit(self, level: int, msg: str, *args, **kwargs):
        exc_info = kwargs.pop("exc_info", None)
        stack_info = kwargs.pop("stack_info", False)
        stacklevel = kwargs.pop("stacklevel", 1)
        extra = kwargs.pop("extra", None)
        if kwargs:
            kv = " ".join(f"{k}={v!r}" for k, v in kwargs.items())
            formatted = msg % args if args else msg
            msg = f"{formatted} {kv}"
            args = ()
        self._base.log(
            level,
            msg,
            *args,
            exc_info=exc_info,
            stack_info=stack_info,
            stacklevel=stacklevel + 1,
            extra=extra,
        )

    def debug(self, msg: str, *args, **kwargs):
        self._emit(logging.DEBUG, msg, *args, **kwargs)

    def info(self, msg: str, *args, **kwargs):
        self._emit(logging.INFO, msg, *args, **kwargs)

    def warning(self, msg: str, *args, **kwargs):
        self._emit(logging.WARNING, msg, *args, **kwargs)

    def error(self, msg: str, *args, **kwargs):
        self._emit(logging.ERROR, msg, *args, **kwargs)

    def critical(self, msg: str, *args, **kwargs):
        self._emit(logging.CRITICAL, msg, *args, **kwargs)

    def exception(self, msg: str, *args, **kwargs):
        kwargs.setdefault("exc_info", True)
        self._emit(logging.ERROR, msg, *args, **kwargs)


try:
    import structlog
    logger = structlog.get_logger(__name__)
except ImportError:
    logger = _StdlibKwargsLogger(logging.getLogger(__name__))

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SPIFFE_TRUST_DOMAIN = os.getenv("SPIFFE_TRUST_DOMAIN", "trulay.co")
SPIFFE_ID_PREFIX = f"spiffe://{SPIFFE_TRUST_DOMAIN}/service/"
_LEGACY_SPIFFE_TRUST_DOMAINS = ("ecosystem.local", "trulay.co")
_DEV_ENVS = frozenset({"test", "testing", "dev", "development", "local"})

# SPIFFE OID: 1.3.6.1.4.1.57264.1.1
SPIFFE_OID_DOTTED = "1.3.6.1.4.1.57264.1.1"


def _is_prod_like_env() -> bool:
    """Frozen env classification: prod_like = env not in _DEV_ENVS."""
    env = (
        os.getenv("ENVIRONMENT")
        or os.getenv("RATE_LIMIT_ENVIRONMENT")
        or os.getenv("APP_ENV")
        or os.getenv("ENV")
        or ""
    ).strip().lower()
    return env not in _DEV_ENVS


def extract_peer_cert_der(request_or_scope) -> Optional[bytes]:
    """DER peer cert from an ASGI request/scope, or None.

    Primary source is the MtlsHTTPProtocol extension
    (scope["extensions"]["tls"]["client_cert_der"]) — stock uvicorn never
    exposes peer certs to ASGI, which blinded every scope["connection"]
    reader (2026-09-26: all :8443 callers unauthenticated). Legacy
    scope["connection"]._ssl_object kept as fallback for other servers.
    Only present on mTLS listeners; plaintext never has one.
    """
    try:
        scope = getattr(request_or_scope, "scope", request_or_scope) or {}
        ext = (scope.get("extensions") or {}).get("tls") or {}
        der = ext.get("client_cert_der")
        if der:
            return der if isinstance(der, bytes) else bytes(der)
    except Exception:
        pass
    try:
        scope = getattr(request_or_scope, "scope", request_or_scope) or {}
        connection = scope.get("connection")
        if connection is None:
            return None
        ssl_obj = getattr(connection, "_ssl_object", None)
        if ssl_obj is None:
            return None
        return ssl_obj.getpeercert(binary_form=True) or None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Migration Phase Enum (backward compat for .value callers)
# ---------------------------------------------------------------------------

class MigrationPhase(str, enum.Enum):
    """Migration phase — str+Enum so both `phase` and `phase.value` work."""
    PHASE2 = "phase2"
    PHASE3 = "phase3"
    PHASE4 = "phase4"


# ---------------------------------------------------------------------------
# Feature Flags (Phase 4 only)
# ---------------------------------------------------------------------------

@dataclass
class SPIFFEFeatureFlags:
    """
    Feature flags for mTLS authentication.
    Phase 4: HMAC removed, mTLS required.
    """
    feature_spiffe_mtls: bool = True
    spiffe_mtls_strict_mode: bool = True
    hmac_fallback_enabled: bool = False
    auth_metrics_enabled: bool = False
    spiffe_identity_forwarding: bool = True
    caller_svid_validation: bool = True
    migration_phase: MigrationPhase = MigrationPhase.PHASE4  # type: ignore[assignment]

    @classmethod
    def from_env(cls) -> "SPIFFEFeatureFlags":
        _raw_phase = os.getenv("MIGRATION_PHASE", "phase4").lower()
        try:
            _phase = MigrationPhase(_raw_phase)
        except ValueError:
            _phase = MigrationPhase.PHASE4
        return cls(
            feature_spiffe_mtls=_env_bool("FEATURE_SPIFFE_MTLS", True),
            spiffe_mtls_strict_mode=_env_bool("SPIFFE_MTLS_STRICT_MODE", True),
            hmac_fallback_enabled=_env_bool("HMAC_FALLBACK_ENABLED", False),
            auth_metrics_enabled=_env_bool("AUTH_METRICS_ENABLED", False),
            spiffe_identity_forwarding=_env_bool("SPIFFE_IDENTITY_FORWARDING", True),
            caller_svid_validation=_env_bool("CALLER_SVID_VALIDATION", True),
            migration_phase=_phase,  # type: ignore[arg-type]
        )


def _env_bool(key: str, default: bool) -> bool:
    val = os.getenv(key, "").lower()
    if val in ("true", "1", "yes"):
        return True
    if val in ("false", "0", "no"):
        return False
    return default


def get_spiffe_feature_flags() -> SPIFFEFeatureFlags:
    """Get current SPIFFE feature flags from environment."""
    return SPIFFEFeatureFlags.from_env()


def is_spiffe_mtls_enabled() -> bool:
    """Quick check: is SPIFFE mTLS enabled?"""
    return _env_bool("FEATURE_SPIFFE_MTLS", True)


# ---------------------------------------------------------------------------
# Auth Result
# ---------------------------------------------------------------------------

@dataclass
class AuthResult:
    """Result of mTLS validation attempt."""
    authenticated: bool
    method: str = "spiffe"
    spiffe_id: Optional[str] = None
    reason: Optional[str] = None


# ---------------------------------------------------------------------------
# SPIFFE ID Extraction from Certificate
# ---------------------------------------------------------------------------

def extract_spiffe_id_from_cert(
    peer_cert_der: bytes,
    trust_domain: Optional[str] = None,
) -> Optional[str]:
    """
    Extract SPIFFE ID from a peer's X.509 certificate (DER-encoded).

    Looks for the SPIFFE OID (1.3.6.1.4.1.57264.1.1) in the certificate
    extensions, or URI SANs starting with "spiffe://".

    Args:
        peer_cert_der: DER-encoded X.509 certificate from TLS handshake.
        trust_domain: Optional explicit trust domain constraint.

    Returns:
        SPIFFE ID string or None.
    """
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(peer_cert_der)
        return _extract_spiffe_from_cert_obj(cert, trust_domain=trust_domain)
    except ImportError:
        logger.error("cryptography library required for SPIFFE ID extraction")
        return None
    except Exception as e:
        logger.warning("Failed to extract SPIFFE ID from cert: %s", e)
        return None


def extract_spiffe_id_from_pem(
    cert_pem: bytes,
    trust_domain: Optional[str] = None,
) -> Optional[str]:
    """Extract SPIFFE ID from a PEM-encoded certificate."""
    try:
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(cert_pem)
        return _extract_spiffe_from_cert_obj(cert, trust_domain=trust_domain)
    except Exception as e:
        logger.warning("Failed to extract SPIFFE ID from PEM cert: %s", e)
        return None


def _extract_spiffe_from_cert_obj(
    cert,
    trust_domain: Optional[str] = None,
) -> Optional[str]:
    """Extract SPIFFE ID from a cryptography.x509.Certificate object.

    Enforces X.509 validity window (notBefore <= now < notAfter) and the
    SPIFFE X.509-SVID single-URI-SAN rule: certificates outside their
    validity window or containing multiple URI SAN entries (or disagreeing
    OID vs URI SAN) are rejected.
    """
    try:
        from cryptography import x509

        now = datetime.now(timezone.utc)
        nb = getattr(cert, "not_valid_before_utc", None)
        if nb is None:
            nb = cert.not_valid_before
        na = getattr(cert, "not_valid_after_utc", None)
        if na is None:
            na = cert.not_valid_after
        if nb.tzinfo is None:
            nb = nb.replace(tzinfo=timezone.utc)
        if na.tzinfo is None:
            na = na.replace(tzinfo=timezone.utc)
        if not (nb <= now < na):
            logger.warning(
                "spiffe_cert_outside_validity_window",
                not_before=nb.isoformat(),
                not_after=na.isoformat(),
            )
            return None

        oid_spiffe_id: Optional[str] = None
        san_spiffe_id: Optional[str] = None

        # Method 1: SPIFFE OID extension
        SPIFFE_OID = x509.ObjectIdentifier(SPIFFE_OID_DOTTED)
        try:
            san_ext = cert.extensions.get_extension_for_oid(SPIFFE_OID)
            raw_oid_val = san_ext.value.value
            candidate = raw_oid_val.decode("utf-8", errors="strict") if isinstance(raw_oid_val, bytes) else str(raw_oid_val)
            if not _is_valid_spiffe_id(candidate, trust_domain=trust_domain):
                logger.warning("spiffe_oid_invalid", candidate=candidate)
                return None
            oid_spiffe_id = candidate
        except x509.ExtensionNotFound:
            pass
        except UnicodeDecodeError:
            return None

        # Method 2: URI SAN entries (SPIFFE spec mandates strictly ONE URI SAN)
        try:
            san_ext = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            uris = list(
                san_ext.value.get_values_for_type(
                    x509.UniformResourceIdentifier
                )
            )
            if len(uris) != 1:
                logger.warning("spiffe_san_uri_count_invalid", uri_count=len(uris))
                return None
            uri = uris[0]
            if not uri.startswith("spiffe://") or not _is_valid_spiffe_id(uri, trust_domain=trust_domain):
                logger.warning("spiffe_uri_san_invalid", uri=uri)
                return None
            san_spiffe_id = uri
        except x509.ExtensionNotFound:
            pass

        if oid_spiffe_id and san_spiffe_id and oid_spiffe_id != san_spiffe_id:
            logger.warning("spiffe_oid_san_mismatch", oid=oid_spiffe_id, san=san_spiffe_id)
            return None

        return oid_spiffe_id or san_spiffe_id

    except ImportError:
        pass

    return None


def _is_valid_spiffe_id(spiffe_id: str, trust_domain: Optional[str] = None) -> bool:
    """Validate SPIFFE ID format, URI hygiene (no traversal/query/fragment), and trust domain."""
    if not spiffe_id or not isinstance(spiffe_id, str):
        return False
    if not spiffe_id.startswith("spiffe://"):
        return False
    # Reject control chars, whitespace, query, fragment, backslash, percent-encoding, userinfo
    if any(
        c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F or c in "?#\\%@"
        for c in spiffe_id
    ):
        return False

    rest = spiffe_id[len("spiffe://"):]
    domain, sep, workload_path = rest.partition("/")
    if not domain or not sep or not workload_path:
        return False
    if ":" in domain or ".." in domain:
        return False

    if trust_domain is not None:
        td = trust_domain.strip()
        if not td:
            return False
        allowed_domains = {td}
    else:
        allowed_domains = {SPIFFE_TRUST_DOMAIN, *_LEGACY_SPIFFE_TRUST_DOMAINS}
        env_td = os.getenv("SPIFFE_TRUST_DOMAIN", "").strip()
        if env_td:
            allowed_domains.add(env_td)

    if domain not in allowed_domains:
        return False

    if (
        ".." in workload_path
        or "//" in workload_path
        or workload_path.startswith("/")
        or workload_path.endswith("/")
    ):
        return False

    segments = workload_path.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        return False
    if workload_path == "service":
        return False
    return True


def is_loopback_peer(peer_host: Optional[str]) -> bool:
    """Return True if peer_host parses cleanly as a loopback IP (127.0.0.0/8 or ::1)."""
    if not peer_host:
        return False
    try:
        return ipaddress.ip_address(peer_host.strip()).is_loopback
    except ValueError:
        return False


def _split_xfcc_outside_quotes(raw: str, delimiter: str) -> list[str]:
    """Split an XFCC header outside double-quoted segments, returning [] on unclosed quotes."""
    parts: list[str] = []
    cur: list[str] = []
    in_quotes = False
    escaped = False
    for ch in raw:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            cur.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            cur.append(ch)
            continue
        if ch == delimiter and not in_quotes:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if in_quotes:
        return []
    parts.append("".join(cur))
    return parts


def _spiffe_uri_matches_allowed(
    uri: str,
    allowed_callers: Optional[Set[str]],
    trust_domain: Optional[str] = None,
) -> bool:
    """Validate SPIFFE URI trust domain and match against explicit allowed_callers when given."""
    valid = _is_valid_spiffe_id(uri) or bool(
        trust_domain and _is_valid_spiffe_id(uri, trust_domain=trust_domain)
    )
    if not valid:
        return False
    if allowed_callers is None:
        return not _is_prod_like_env()
    if not allowed_callers:
        return False
    if uri in allowed_callers or "*" in allowed_callers:
        return True
    for entry in allowed_callers:
        if entry.endswith("/*") and uri.startswith(entry[:-1]):
            return True
        if entry.endswith("/") and uri.startswith(entry):
            return True

    env_td = os.getenv("SPIFFE_TRUST_DOMAIN", "").strip()
    trusted_domains = {SPIFFE_TRUST_DOMAIN, *_LEGACY_SPIFFE_TRUST_DOMAINS}
    if env_td:
        trusted_domains.add(env_td)
    if trust_domain:
        trusted_domains.add(trust_domain.strip())

    uri_domain, _, uri_path = uri[len("spiffe://"):].partition("/")
    if uri_domain not in trusted_domains:
        return False
    for entry in allowed_callers:
        if not entry.startswith("spiffe://"):
            continue
        entry_domain, _, entry_path = entry[len("spiffe://"):].partition("/")
        if entry_domain in trusted_domains and entry_path and entry_path == uri_path:
            return True
    return False


def extract_verified_xfcc_spiffe_id(
    xfcc_header: str,
    allowed_callers: Optional[Set[str]] = None,
    trust_domain: Optional[str] = None,
) -> Optional[str]:
    """Validate a single-hop SANITIZE_SET Envoy XFCC header and return its SPIFFE URI."""
    if not xfcc_header:
        return None
    elements = _split_xfcc_outside_quotes(xfcc_header.strip(), ",")
    if len(elements) != 1:
        return None
    fields = _split_xfcc_outside_quotes(elements[0], ";")
    if not fields:
        return None
    spiffe_uris: list[str] = []
    for field in fields:
        item = field.strip()
        if "=" not in item:
            continue
        key, _, val = item.partition("=")
        if key.strip().lower() != "uri":
            continue
        val = val.strip()
        if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
            val = val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        if val.startswith("spiffe://"):
            spiffe_uris.append(val)
    if len(spiffe_uris) != 1:
        return None
    if not _spiffe_uri_matches_allowed(spiffe_uris[0], allowed_callers, trust_domain=trust_domain):
        return None
    return spiffe_uris[0]


def verify_envoy_loopback_xfcc(
    request_or_scope,
    allowed_callers: Optional[Set[str]] = None,
    trust_domain: Optional[str] = None,
) -> Optional[str]:
    """Accept Envoy SANITIZE_SET X-Forwarded-Client-Cert only over actual loopback TCP socket."""
    raw_envoy = os.getenv("TRUST_ENVOY_XFCC", "").strip().lower()
    if raw_envoy in ("0", "false", "no"):
        return None
    raw_mesh = os.getenv("TRUST_ATTESTED_MESH", "").strip().lower()
    if raw_mesh in ("0", "false", "no") and raw_envoy not in ("1", "true", "yes"):
        return None
    if _is_prod_like_env():
        if raw_envoy not in ("1", "true", "yes") and raw_mesh not in ("1", "true", "yes"):
            return None

    scope = getattr(request_or_scope, "scope", request_or_scope) or {}
    client = getattr(request_or_scope, "client", None)
    peer_host = client.host if client is not None else None
    if not peer_host:
        raw_client = scope.get("client")
        if isinstance(raw_client, (tuple, list)) and raw_client:
            peer_host = str(raw_client[0] or "")
    if not is_loopback_peer(peer_host):
        return None

    headers = getattr(request_or_scope, "headers", None)
    xfcc = ""
    if headers is not None and hasattr(headers, "getlist"):
        xfcc = ", ".join(
            str(v or "").strip() for v in headers.getlist("x-forwarded-client-cert")
        )
    elif headers is not None and hasattr(headers, "get"):
        xfcc = str(headers.get("x-forwarded-client-cert", "") or "").strip()
    else:
        values: list[str] = []
        for k, v in scope.get("headers") or ():
            try:
                key_str = k.decode("latin-1") if isinstance(k, (bytes, bytearray)) else str(k)
                if key_str.lower() == "x-forwarded-client-cert":
                    val_str = v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)
                    values.append(val_str.strip())
            except Exception:
                continue
        xfcc = ", ".join(values)
    return extract_verified_xfcc_spiffe_id(
        xfcc,
        allowed_callers=allowed_callers,
        trust_domain=trust_domain,
    )


# ---------------------------------------------------------------------------
# mTLS Validator
# ---------------------------------------------------------------------------

class DualAuthValidator:
    """
    Validates requests using mTLS (Phase 4).

    Extracts SPIFFE ID from the peer's X.509 SVID certificate.
    HMAC is completely removed — only mTLS is accepted.

    The validator is stateless — create one per service and reuse.
    """

    def __init__(
        self,
        service_name: str,
        allowed_callers: Optional[Set[str]] = None,
        flags: Optional[SPIFFEFeatureFlags] = None,
        trust_domain: Optional[str] = None,
    ):
        self.service_name = service_name
        self._explicit_trust_domain = trust_domain is not None
        self.trust_domain = (
            trust_domain
            or os.getenv("SPIFFE_TRUST_DOMAIN")
            or SPIFFE_TRUST_DOMAIN
            or "trulay.co"
        ).strip()
        self.allowed_callers = set(allowed_callers) if allowed_callers else set()
        self.flags = flags or get_spiffe_feature_flags()

        logger.info(
            "spiffe_validator_initialized",
            service=service_name,
            trust_domain=self.trust_domain,
            phase=self.flags.migration_phase,
            spiffe_enabled=self.flags.feature_spiffe_mtls,
            strict_mode=self.flags.spiffe_mtls_strict_mode,
        )

    def _is_caller_allowed(self, extracted_spiffe_id: str) -> bool:
        """Return True if extracted_spiffe_id matches explicit allowlist or trust-domain-scoped '*'."""
        if extracted_spiffe_id in self.allowed_callers:
            return True
        if "*" in self.allowed_callers:
            return _is_valid_spiffe_id(extracted_spiffe_id, trust_domain=self.trust_domain)
        return False

    def validate(
        self,
        peer_cert_der: Optional[bytes] = None,
        spiffe_id: Optional[str] = None,
        method: str = "",
        path: str = "",
        warn_on_missing: bool = True,
    ) -> AuthResult:
        """
        Validate a request using mTLS.

        STRICT MODE (Phase 4): identity is extracted ONLY from the peer's
        X.509 SVID certificate presented in the TLS handshake. The
        `spiffe_id` parameter is retained for interface compatibility but
        is IGNORED — headers are attacker-forgeable and must never be
        trusted as an identity source.

        Args:
            peer_cert_der: DER-encoded peer certificate from TLS handshake.
            spiffe_id: IGNORED (kept for backward call-site compatibility).
            method: HTTP method (for logging).
            path: Request path (for logging).

        Returns:
            AuthResult indicating whether the request is authenticated.
        """
        if not self.flags.feature_spiffe_mtls:
            logger.error(
                "spiffe_disabled_in_phase4",
                service=self.service_name,
                msg="SPIFFE is disabled but we're in Phase 4",
            )
            return AuthResult(
                authenticated=False,
                method="none",
                reason="No auth method available (Phase 4 but SPIFFE disabled)",
            )

        # STRICT: certificate is the only identity source
        extracted_spiffe_id = None
        if peer_cert_der:
            extracted_spiffe_id = extract_spiffe_id_from_cert(
                peer_cert_der,
                trust_domain=self.trust_domain if self._explicit_trust_domain else None,
            )

        if not extracted_spiffe_id:
            if warn_on_missing:
                logger.warning(
                    "no_spiffe_id",
                    service=self.service_name,
                    path=path,
                    has_cert=peer_cert_der is not None,
                )
            return AuthResult(
                authenticated=False,
                method="none",
                reason="mTLS required but no valid SPIFFE identity found",
            )

        # Validate caller — always fail closed on empty allowlist in prod-like envs
        if self.flags.caller_svid_validation or _is_prod_like_env():
            if not self.allowed_callers:
                logger.error(
                    "spiffe_empty_allowlist_fail_closed",
                    service=self.service_name,
                    spiffe_id=extracted_spiffe_id,
                )
                return AuthResult(
                    authenticated=False,
                    method="spiffe",
                    spiffe_id=extracted_spiffe_id,
                    reason="Empty allowed-callers — deny by default (misconfigured rules)",
                )
            if not self._is_caller_allowed(extracted_spiffe_id):
                logger.warning(
                    "spiffe_caller_rejected",
                    service=self.service_name,
                    spiffe_id=extracted_spiffe_id,
                    allowed=list(self.allowed_callers),
                )
                return AuthResult(
                    authenticated=False,
                    method="spiffe",
                    spiffe_id=extracted_spiffe_id,
                    reason=f"SPIFFE ID {extracted_spiffe_id} not in allowed callers",
                )

        logger.debug(
            "spiffe_auth_passed",
            service=self.service_name,
            spiffe_id=extracted_spiffe_id,
        )
        if self.flags.auth_metrics_enabled:
            _record_auth_metric("spiffe", self.service_name)

        return AuthResult(
            authenticated=True,
            method="spiffe",
            spiffe_id=extracted_spiffe_id,
        )


# ---------------------------------------------------------------------------
# Auth Metrics (Prometheus-compatible)
# ---------------------------------------------------------------------------

_AUTH_METRICS: Dict[str, int] = {}


def _record_auth_metric(method: str, service: str) -> None:
    """Record auth method metric. Replace with Prometheus counter in production."""
    key = f"auth_method_{method}_{service}"
    _AUTH_METRICS[key] = _AUTH_METRICS.get(key, 0) + 1


def get_auth_metrics() -> Dict[str, int]:
    """Get accumulated auth metrics (for debugging / health endpoints)."""
    return dict(_AUTH_METRICS)


# ---------------------------------------------------------------------------
# Allowed Callers Registry
# ---------------------------------------------------------------------------
# Loaded from INFRA/spire/communication_rules.json at startup.
# Falls back to hardcoded defaults if the file is not found.

import json as _json
import os as _os
from pathlib import Path as _Path

def _load_communication_rules() -> Dict[str, Set[str]]:
    """Load service communication rules from communication_rules.json."""
    here = _Path(__file__).resolve()
    candidates = [
        _os.environ.get("COMMUNICATION_RULES_PATH", ""),
    ]
    for parent in here.parents:
        trust_rules = parent / "TRUST" / "communication_rules.json"
        if trust_rules.is_file():
            candidates.append(str(trust_rules))
            break
    for parent in here.parents:
        infra_rules = parent / "INFRA" / "spire" / "communication_rules.json"
        if infra_rules.is_file():
            candidates.append(str(infra_rules))
            break
    candidates.append("/opt/spire/communication_rules.json")
    
    rules_file = None
    for candidate in candidates:
        if candidate and _Path(candidate).is_file():
            rules_file = candidate
            break
    
    if not rules_file:
        return _FALLBACK_ALLOWED_CALLERS
    
    try:
        with open(rules_file, encoding="utf-8") as f:
            data = _json.load(f)
        
        # Resolve {trust_domain} placeholder using configured trust domain (default trulay.co)
        trust_domain = (_os.environ.get("SPIFFE_TRUST_DOMAIN") or "trulay.co").strip() or "trulay.co"
        
        rules = data.get("rules", {})
        result: Dict[str, Set[str]] = {}
        
        for svc_name, svc_rules in rules.items():
            callers = svc_rules.get("allowed_callers", [])
            # Resolve placeholders and preserve trust-domain-scoped wildcard '*'
            resolved = set()
            for caller in callers:
                if caller == "*":
                    resolved.add("*")
                elif "{trust_domain}" in caller:
                    resolved.add(caller.replace("{trust_domain}", trust_domain))
                elif caller.startswith("spiffe://trulay.co/"):
                    resolved.add(f"spiffe://{trust_domain}/{caller[len('spiffe://trulay.co/'):]}")
                else:
                    resolved.add(caller)
            result[svc_name] = resolved
        
        return result
    except Exception:
        return _FALLBACK_ALLOWED_CALLERS


# Hardcoded fallback (used when communication_rules.json is not available)
# This is intentionally empty — rules should be configured per-deployment
_FALLBACK_ALLOWED_CALLERS: Dict[str, Set[str]] = {}

# Load rules at module import time
DEFAULT_ALLOWED_CALLERS = _load_communication_rules()


def get_allowed_callers(service_name: str) -> Set[str]:
    """Get the default allowed callers for a service."""
    return DEFAULT_ALLOWED_CALLERS.get(service_name, set())


# NOTE: build_spiffe_forwarding_headers() was REMOVED in strict mode.
# Forwarding identity via X-SPIFFE-ID headers is forgeable plaintext;
# the only trusted identity source is the mTLS peer certificate.
