"""
IP Utility Functions
====================
Utilities for IP address checking and validation.
"""

import os
from .config import INTERNAL_PREFIXES, GATEWAY_IPS

# Frozen Wave5A must match direct_access_protection.py
_PROD_ENVS = {"production", "staging", "prod"}
_DEV_ENVS = {"test", "testing", "dev", "development", "local"}


def is_internal_ip(ip: str) -> bool:
    """Check if IP is internal/local."""
    return any(ip.startswith(prefix) for prefix in INTERNAL_PREFIXES)


def is_gateway_ip(ip: str) -> bool:
    """Check if request comes from the Security Gateway."""
    if not ip:
        return False
    
    # Check configured gateway IPs
    if GATEWAY_IPS and ip in GATEWAY_IPS:
        return True
    
    # Do NOT fall back to trusting all internal IPs when GATEWAY_IPS is unset.
    # Production must explicitly configure GATEWAY_IPS. Mirrors
    # direct_access_protection.is_gateway_ip: only explicit dev envs
    # trust internal peers; unset/empty/unknown/prod-like envs do not.
    if not GATEWAY_IPS:
        environment = os.getenv("ENVIRONMENT", "").strip().lower()
        if environment not in _DEV_ENVS:
            return False
        if is_internal_ip(ip):
            return True
    
    return False
