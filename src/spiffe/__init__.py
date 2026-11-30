"""Public interface for the sec7-spiffe-workload exercise."""

from .workload import (
    abort,
    advance,
    authorize,
    canonical_domain,
    issue,
    new_issuance,
    parse_spiffe_id,
    selector_match,
    verify_svid,
)

__all__ = [
    "parse_spiffe_id",
    "canonical_domain",
    "selector_match",
    "verify_svid",
    "authorize",
    "new_issuance",
    "advance",
    "abort",
    "issue",
]