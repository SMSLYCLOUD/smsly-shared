"""
SPIFFE mTLS Helpers for Services (dual-port pattern)
====================================================

Mesh layout (per platform topology):
  - Port 8080  : plain HTTP — Traefik edge (Host rules, ACME termination),
                 orchestrator health probes (/health, /ready), metrics.
  - Port 8443  : mTLS — direct service-to-service calls with SPIFFE SVID
                 identity (both directions verified).

This module provides:
  - create_server_ssl_context()  — inbound mTLS context from own SVID + bundle
  - create_client_ssl_context()  — outbound mTLS context from own SVID + bundle
  - create_mesh_client_context() — outbound context for :80 Traefik mesh
    (system CA chain verification, hostname check off — internal mesh
    names never match public certs; edge identity is the Traefik Host rule)
  - verify_for_url()             — route any mesh URL to the right verify
    setting (SVID ctx for :8443, mesh ctx for other https, False for http)
  - create_mtls_httpx_client()    — httpx.AsyncClient wired to SVID context
  - SVID lifecycle: build_tag()/is_stale()/svid_expiring_soon()/
    is_cert_expired_error()/start_svid_watcher() — expiry-aware refresh
    for long-lived clients and :8443 listeners (SVID TTL is 1h)
  - is_spire_available()         — probe (socket or SVID dir)
  - MESH_HTTP_PORT / MESH_MTLS_PORT constants

SVID sources (both tried, in order):
  1. SPIFFE_SVID_DIR files (svid.0.pem, svid.0.key, bundle.0.pem) — the
     platform SPIRE agent writes these; SVIDRotator keeps them fresh.
  2. SPIRE Workload API via UDS socket (SPIFFE_ENDPOINT_SOCKET) when the
     spire python helper package is present.

Security notes:
  - TLS 1.3 only; CA bundle REQUIRED; client cert REQUIRED (mutual).
  - check_hostname=False is intentional: SPIFFE IDs are URI SANs, not DNS
    names. Caller allowlisting happens at the application layer via
    smsly_core.spiffe_auth.DualAuthValidator + communication_rules.json.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

MESH_HTTP_PORT = 8080   # plain HTTP behind Traefik edge
MESH_MTLS_PORT = 8443   # direct service-to-service mTLS

# Rebuild long-lived TLS clients/listeners when the loaded SVID has less
# than this much lifetime left (SVID TTL is 1h — 15min gives rotation ample
# headroom even if the agent is late).
REFRESH_THRESHOLD_SECONDS = 15 * 60
# Cache negative/positive expiry probes briefly — cert parsing on every
# hot-path call would be wasteful.
_CHECK_CACHE_TTL_SECONDS = 60.0
_check_cache: dict = {"at": 0.0, "expiring": False, "tag": ""}
_not_after_cache: dict = {"key": None, "na": None}
_resolve_cache: dict = {"at": 0.0, "env": None, "files": None}

SVID_DIR = Path(os.getenv("SPIFFE_SVID_DIR", "/opt/spire/svids"))
WORKLOAD_API_SOCKET = os.getenv("SPIFFE_ENDPOINT_SOCKET", "/opt/spire/run/agent.sock")

_DEV_ENVS = frozenset({"test", "testing", "dev", "development", "local"})


def _is_prod_like_env() -> bool:
    """Canonical prod-like classification: unset/empty/unknown/prod -> True."""
    env = ""
    for key in ("ENVIRONMENT", "RATE_LIMIT_ENVIRONMENT", "ENV", "APP_ENV"):
        val = (os.getenv(key) or "").strip().lower()
        if val:
            env = val
            break
    return env not in _DEV_ENVS


def _is_strict_mtls_mode() -> bool:
    """Strict mTLS mode is enabled by default; explicit falsy env value opts out."""
    val = (os.getenv("SPIFFE_MTLS_STRICT_MODE") or "").strip().lower()
    if val in ("0", "false", "no", "off"):
        return False
    return True


def _is_direct_mtls_port_url(url: str) -> bool:
    """True when `url` explicitly targets the direct mTLS listener port (:8443)."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        return parsed.port == MESH_MTLS_PORT
    except Exception:
        return f":{MESH_MTLS_PORT}" in url

_TLS_CIPHERS = (
    "TLS_AES_256_GCM_SHA384:"
    "TLS_CHACHA20_POLY1305_SHA256:"
    "TLS_AES_128_GCM_SHA256"
)


def is_spire_available() -> bool:
    """True if SVID files or the workload API socket are present."""
    if _svid_files_present():
        return True
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        sock.connect(WORKLOAD_API_SOCKET)
        sock.close()
        return True
    except OSError:
        return False


def _cert_dates_via_stdlib(cert_path: Path) -> tuple[datetime, datetime]:
    """Parse X.509 notBefore/notAfter via Python stdlib OpenSSL without cryptography."""
    decoded = ssl._ssl._test_decode_cert(str(cert_path))  # type: ignore[attr-defined]
    nb = datetime.fromtimestamp(ssl.cert_time_to_seconds(decoded["notBefore"]), tz=timezone.utc)
    na = datetime.fromtimestamp(ssl.cert_time_to_seconds(decoded["notAfter"]), tz=timezone.utc)
    return nb, na


def _is_cert_valid_now(cert_path: Path) -> bool:
    """Return True ONLY when the leaf cert parses cleanly and is currently valid (fail-closed)."""
    try:
        try:
            from cryptography import x509 as _x509
        except ImportError:
            nb, na = _cert_dates_via_stdlib(cert_path)
            now = datetime.now(timezone.utc)
            return nb <= now < na

        data = cert_path.read_bytes()
        try:
            cert = _x509.load_pem_x509_certificate(data)
        except ValueError:
            cert = _x509.load_der_x509_certificate(data)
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
        return nb <= now < na
    except Exception as exc:
        logger.warning("cert_validity_check_failed path=%s error=%s", cert_path, exc)
        return False


def _is_readable_file(path: Path) -> bool:
    try:
        return path.is_file() and os.access(path, os.R_OK)
    except OSError:
        return False


def _resolve_svid_files() -> Optional[tuple[Path, Path, Path]]:
    """Locate (cert, key, bundle), skipping expired leaf certs when a valid fallback exists."""
    env_dir_raw = os.getenv("SPIFFE_SVID_DIR", "").strip()
    env_cert = os.getenv("SPIFFE_SVID_CERT_PATH")
    env_key = os.getenv("SPIFFE_SVID_KEY_PATH")
    env_bundle = os.getenv("SPIFFE_BUNDLE_PATH")

    candidates = (
        ("cert.pem", "key.pem", "bundle.pem"),
        ("svid.0.pem", "svid.0.key", "bundle.0.pem"),
    )

    ordered: list[tuple[Path, Path, Path]] = []

    # Prefer an explicit service-specific SPIFFE_SVID_DIR when container defaults
    # point SPIFFE_SVID_CERT_PATH at the shared volume root cert.
    if env_dir_raw and Path(env_dir_raw) != Path("/opt/spire/svids"):
        env_dir = Path(env_dir_raw)
        if not env_cert or Path(env_cert) == Path("/opt/spire/svids/cert.pem"):
            for c_cert, c_key, c_bundle in candidates:
                ordered.append((env_dir / c_cert, env_dir / c_key, env_dir / c_bundle))

    if env_cert and env_key and env_bundle:
        ordered.append((Path(env_cert), Path(env_key), Path(env_bundle)))

    dirs: list[Path] = []
    for d in (Path(os.getenv("SPIFFE_SVID_DIR", str(SVID_DIR))), SVID_DIR, Path("/opt/spire/svids")):
        if d not in dirs:
            dirs.append(d)

    service_name = os.getenv("SERVICE_NAME", "").strip()
    service_name_safe = bool(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", service_name)
        and ".." not in service_name
    )
    if service_name_safe:
        for d in dirs:
            svc_dir = d / service_name
            for c_cert, c_key, c_bundle in candidates:
                ordered.append((svc_dir / c_cert, svc_dir / c_key, svc_dir / c_bundle))

    for d in dirs:
        for c_cert, c_key, c_bundle in candidates:
            ordered.append((d / c_cert, d / c_key, d / c_bundle))

    seen: set[tuple[Path, Path, Path]] = set()
    existing: list[tuple[Path, Path, Path]] = []
    for triple in ordered:
        if triple in seen:
            continue
        seen.add(triple)
        if all(_is_readable_file(p) for p in triple):
            if _is_cert_valid_now(triple[0]):
                return triple
            existing.append(triple)
        elif all(p.is_file() for p in triple):
            logger.debug("spiffe_svid_unreadable_skip cert=%s key=%s bundle=%s", triple[0], triple[1], triple[2])
            continue

    if existing:
        if _is_prod_like_env():
            logger.error(
                "spiffe_svid_expired_fail_closed path=%s",
                existing[0][0],
            )
            return None
        logger.warning(
            "spiffe_svid_expired_dev_fallback path=%s",
            existing[0][0],
        )
        return existing[0]
    return None


def _svid_files_present() -> bool:
    return _resolve_svid_files() is not None


def _load_from_files(server_side: bool = False) -> ssl.SSLContext:
    resolved = _resolve_svid_files()
    if resolved is None:
        raise FileNotFoundError(
            f"Valid (non-expired) SVID files missing in {SVID_DIR} "
            "(need cert.pem/key.pem/bundle.pem or svid.0.pem/svid.0.key/bundle.0.pem)"
        )
    cert, key, bundle = resolved
    if not _is_cert_valid_now(cert) and _is_prod_like_env():
        raise ssl.SSLError(f"SVID certificate is expired or not yet valid: {cert}")
    return _build_context(
        certfile=str(cert),
        keyfile=str(key),
        cafile=str(bundle),
        server_side=server_side,
    )


def _load_from_workload_api(server_side: bool = False) -> ssl.SSLContext:
    """Load via the spire python helper when available."""
    try:
        from spire.helpers.tls_context import create_mtls_context  # type: ignore
    except ModuleNotFoundError:
        raise ModuleNotFoundError(
            "spire helper package not installed; set SPIFFE_SVID_DIR to the "
            "agent-written SVID directory instead"
        )
    return create_mtls_context(mode="server" if server_side else "client")


def _build_context(
    certfile: str,
    keyfile: str,
    cafile: str,
    server_side: bool = False,
) -> ssl.SSLContext:
    protocol = ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(protocol)
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    ctx.load_verify_locations(cafile=cafile)
    ctx.verify_mode = ssl.CERT_REQUIRED
    if not server_side:
        ctx.check_hostname = False  # SPIFFE URI SANs, not DNS — app-layer allowlist validates identity
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def _load_svid_context(server_side: bool = False) -> ssl.SSLContext:
    if _svid_files_present():
        return _load_from_files(server_side=server_side)
    return _load_from_workload_api(server_side=server_side)


def create_client_ssl_context() -> ssl.SSLContext:
    """Outbound mTLS context (presents own SVID, verifies peer against bundle)."""
    return _load_svid_context(server_side=False)


def create_server_ssl_context() -> ssl.SSLContext:
    """Inbound mTLS context for the :8443 direct-mTLS listener (PROTOCOL_TLS_SERVER)."""
    return _load_svid_context(server_side=True)


def create_mtls_httpx_client(**kwargs: Any):
    """httpx.AsyncClient pre-wired for direct mTLS mesh calls (:8443).

    Usage:
        client = create_mtls_httpx_client(base_url="https://smsly-policy-service:8443")
        resp = await client.post("/v1/evaluate", json=payload)
    """
    import httpx

    verify = kwargs.pop("verify", create_client_ssl_context())
    return httpx.AsyncClient(verify=verify, **kwargs)


def direct_mtls_url(service_slug: str) -> str:
    """Direct mTLS URL for a mesh service (Host `smsly-<slug>`)."""
    return f"https://smsly-{service_slug}:{MESH_MTLS_PORT}"


# ---------------------------------------------------------------------------
# Mesh verify routing
# ---------------------------------------------------------------------------

def _resolve_spiffe_bundle_file() -> Optional[Path]:
    """Locate a SPIFFE CA bundle for verify-only internal mesh TLS clients."""
    candidates: list[Path] = []
    env_bundle = os.getenv("SPIFFE_BUNDLE_PATH", "").strip()
    if env_bundle:
        candidates.append(Path(env_bundle))
    env_dir_raw = os.getenv("SPIFFE_SVID_DIR", "").strip()
    dirs: list[Path] = []
    for d in (
        Path(env_dir_raw) if env_dir_raw else SVID_DIR,
        SVID_DIR,
        Path("/opt/spire/svids"),
    ):
        if d not in dirs:
            dirs.append(d)
    for d in dirs:
        candidates.append(d / "bundle.pem")
        candidates.append(d / "bundle.0.pem")
    for p in candidates:
        try:
            if p.is_file():
                return p
        except OSError:
            continue
    return None


def create_mesh_client_context(
    ca_bundle: Optional[str] = None,
    use_spiffe_bundle: bool = True,
) -> ssl.SSLContext:
    """Outbound context for :80 Envoy/Traefik mesh or public HTTPS calls.

    When ``use_spiffe_bundle=False`` (public HTTPS URLs), loads system CA roots
    ONLY and preserves ``check_hostname=True`` + TLSv1_3 minimum.
    When ``use_spiffe_bundle=True`` and a SPIFFE CA bundle (or explicit
    ``ca_bundle``) is present, trusts it for Envoy/internal mesh TLS
    verification with ``check_hostname=False`` (SPIFFE SVIDs use URI SANs,
    not DNS hostnames). When falling back to system CA roots,
    ``check_hostname`` stays True.
    """
    if not use_spiffe_bundle:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        return ctx

    bundle = ca_bundle
    if not bundle:
        found = _resolve_spiffe_bundle_file()
        if found is not None:
            bundle = str(found)
    if bundle:
        ctx = ssl.create_default_context(cafile=bundle)
        ctx.check_hostname = False
    else:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def _is_internal_mtls_url(url: str) -> bool:
    """True if `url` targets an internal SPIFFE mTLS host, not a public ACME edge.

    Internal hosts must be localhost, a private/loopback/link-local IP, an
    internal mesh suffix (.internal, .local, .svc, .cluster.local), or a
    single-label Docker service name. External public hostnames (even on
    :8080 or :8443) return False so system-CA + hostname checks remain enforced.
    """
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            return False
        if host in ("localhost", "127.0.0.1", "::1"):
            return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            return ip.is_private or ip.is_loopback or ip.is_link_local
        if host.endswith((".internal", ".local", ".svc", ".cluster.local")):
            return True
        if "." not in host and ":" not in host:
            return True
    except Exception:
        return False
    return False


def verify_for_url(url: str, prefer_mtls: bool = True):
    """Route any mesh URL to the correct httpx `verify` setting.

    - http://...                    -> False (plain mesh, no TLS)
    - internal https://...          -> SVID client context (direct mTLS);
                                       raises RuntimeError in prod-like envs on
                                       direct :8443 URLs by default (unless
                                       SPIFFE_MTLS_STRICT_MODE=false) instead of
                                       silently downgrading; otherwise falls back
                                       to internal mesh context
    - public https://...            -> system-CA context with hostname check
                                       preserved and TLSv1_3 minimum
                                       (use_spiffe_bundle=False)
    """
    if not url.startswith("https://"):
        return False

    is_internal = _is_internal_mtls_url(url)
    strict_direct_mtls = (
        prefer_mtls
        and _is_direct_mtls_port_url(url)
        and _is_prod_like_env()
        and _is_strict_mtls_mode()
    )
    try:
        if prefer_mtls and is_internal:
            try:
                return create_client_ssl_context()
            except Exception as e:
                if strict_direct_mtls:
                    logger.error("mtls_strict_port_fail_closed url=%s error=%s", url, e)
                    raise RuntimeError(
                        f"Strict SPIFFE mTLS required for {url}, but client SVID context failed: {e}"
                    ) from e
                logger.warning(
                    "mtls_unavailable_mesh_verify error=%s", e,
                )
        if is_internal:
            return create_mesh_client_context(use_spiffe_bundle=True)
        return create_mesh_client_context(use_spiffe_bundle=False)
    except RuntimeError:
        if strict_direct_mtls:
            raise
        logger.warning("mesh_verify_fallback_standard error=runtime_error")
        return True
    except Exception as e:
        if strict_direct_mtls:
            raise
        logger.warning("mesh_verify_fallback_standard error=%s", e)
        return True


# ---------------------------------------------------------------------------
# SVID lifecycle (expiry-aware refresh)
# ---------------------------------------------------------------------------

def _svid_cert_path() -> Path:
    resolved = _resolve_svid_files()
    if resolved is not None:
        return resolved[0]
    return SVID_DIR / "svid.0.pem"


def get_svid_not_after() -> Optional[datetime]:
    """Expiry of the currently-mounted SVID, cached by (path, mtime_ns, size)."""
    try:
        cert_path = _svid_cert_path()
        st = cert_path.stat()
        cache_key = (str(cert_path), st.st_mtime_ns, st.st_size)
        if _not_after_cache.get("key") == cache_key:
            return _not_after_cache.get("na")

        try:
            from cryptography import x509 as _x509
        except ImportError:
            _, na = _cert_dates_via_stdlib(cert_path)
            _not_after_cache.update(key=cache_key, na=na)
            return na

        data = cert_path.read_bytes()
        try:
            cert = _x509.load_pem_x509_certificate(data)
        except ValueError:
            cert = _x509.load_der_x509_certificate(data)
        na = getattr(cert, "not_valid_after_utc", None)
        if na is None:
            na = cert.not_valid_after
        if na.tzinfo is None:
            na = na.replace(tzinfo=timezone.utc)
        _not_after_cache.update(key=cache_key, na=na)
        return na
    except Exception:
        return None


def build_tag() -> str:
    """Opaque tag of the currently-mounted SVID (rotation + expiry).

    Long-lived clients record this at construction; a tag change means the
    agent rotated files (rebuild to pick up the fresh cert).
    """
    try:
        p = _svid_cert_path()
        st = p.stat()
        na = get_svid_not_after()
        return f"{st.st_mtime_ns}:{st.st_size}:{(na.isoformat() if na else '-')}"
    except OSError:
        return ""


def _uncached_expiring_soon(threshold_seconds: int) -> bool:
    na = get_svid_not_after()
    if na is None:
        return False  # unreadable (dev/no SPIRE) — nothing to refresh
    remaining = (na - datetime.now(timezone.utc)).total_seconds()
    return remaining < threshold_seconds


def svid_expiring_soon(threshold_seconds: int = REFRESH_THRESHOLD_SECONDS) -> bool:
    """True if the mounted SVID expires within `threshold_seconds`.

    Result cached briefly to keep hot paths cheap.
    """
    now = time.monotonic()
    if now - _check_cache["at"] < _CHECK_CACHE_TTL_SECONDS:
        return _check_cache["expiring"]
    expiring = _uncached_expiring_soon(threshold_seconds)
    _check_cache.update(at=now, expiring=expiring)
    return expiring


def is_stale(tag: Optional[str], threshold_seconds: int = REFRESH_THRESHOLD_SECONDS) -> bool:
    """True if a client/listener built under `tag` should rebuild.

    Stale when: never tagged (None/""), the agent rotated files since
    (tag mismatch), or the cert is within the refresh threshold.
    """
    if not tag:
        return True
    try:
        if tag != build_tag():
            return True
    except Exception:
        return False
    return svid_expiring_soon(threshold_seconds)


def is_cert_expired_error(exc: BaseException) -> bool:
    """True if an exception chain is an SVID/TLS expiry failure."""
    seen = 0
    cur: Optional[BaseException] = exc
    while cur is not None and seen < 8:
        seen += 1
        name = type(cur).__name__
        msg = str(cur) or ""
        if name == "SSLCertVerificationError" and "has expired" in msg:
            return True
        if "certificate has expired" in msg:
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def start_svid_watcher(
    on_stale: Callable[[], None],
    interval_s: float = 300.0,
    threshold_s: int = REFRESH_THRESHOLD_SECONDS,
) -> threading.Event:
    """Background watchdog: calls `on_stale()` when the SVID rotates or nears expiry.

    Intended for :8443 listeners (rebuild server context / graceful restart)
    and long-lived pools. Tracks the SVID tag observed at startup so disk
    rotations trigger an immediate reload (otherwise checking only on-disk
    expiry misses rotations and lets the in-memory cert expire). Callback
    exceptions are logged, never raised. Returns a stop Event.
    """
    stop = threading.Event()
    loaded_tag = build_tag()

    def _loop() -> None:
        nonlocal loaded_tag
        while not stop.wait(interval_s):
            try:
                current_tag = build_tag()
                rotated = bool(current_tag) and current_tag != loaded_tag
                if rotated or _uncached_expiring_soon(threshold_s) or (
                    _svid_files_present() is False and current_tag != ""
                ):
                    try:
                        on_stale()
                        if current_tag:
                            loaded_tag = current_tag
                    except Exception as e:
                        logger.warning("svid_watcher_callback_failed error=%s", e)
            except Exception as e:
                logger.warning("svid_watcher_check_failed error=%s", e)

    t = threading.Thread(target=_loop, name="svid-watcher", daemon=True)
    t.start()
    return stop
