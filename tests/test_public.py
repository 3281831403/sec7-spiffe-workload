"""Public smoke tests for SPIFFE workload identity handling."""

from __future__ import annotations

from spiffe import (
    advance,
    authorize,
    new_issuance,
    parse_spiffe_id,
    selector_match,
)


def test_public_trust_domain_is_case_folded() -> None:
    identity = parse_spiffe_id("spiffe://PROD.Example.COM/ns/a/sa/b")
    assert identity is not None
    assert identity["trust_domain"] == "prod.example.com"


def test_public_dot_segments_are_rejected() -> None:
    assert parse_spiffe_id("spiffe://prod.example.com/ns/../a") is None


def test_public_wildcard_stays_inside_its_selector_type() -> None:
    assert selector_match(["k8s:*"], ["unix:uid:1000"]) is False


def test_public_unmatched_workload_is_denied() -> None:
    identity = {"trust_domain": "prod.example.com", "path": "/ns/a/sa/b"}
    decision = authorize({"rules": []}, identity, ["k8s:ns:a"])
    assert decision["allowed"] is False
    assert decision["reason"] == "no matching rule"


def test_public_stage_machine_rejects_a_repeated_stage() -> None:
    ctx = new_issuance()
    assert advance(ctx, "new") is False
    assert ctx["stage"] == "new"