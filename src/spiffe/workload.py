"""SPIFFE workload identity parsing, SVID verification and issuance flow."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json

STAGES = ("new", "parsed", "attested", "verified", "authorized", "issued")
_SELECTOR_TYPES = ("k8s", "unix", "docker")
_IDENTITY_FIELDS = ("identity", "selectors", "claims", "decision", "token")
_STAGE_FIELD = {
    "parsed": "identity",
    "attested": "selectors",
    "verified": "claims",
    "authorized": "decision",
    "issued": "token",
}
_SPIFFE_PREFIX = "spiffe://"
_MAX_IDENTITY_LENGTH = 2048


def _valid_segment(segment: str) -> bool:
    if not 1 <= len(segment) <= 255:
        return False
    for ch in segment:
        if not (ch.isascii() and (ch.isalnum() or ch in "-._")):
            return False
    return True


def canonical_domain(domain):
    """Fold a trust domain to lowercase DNS form, or return None when invalid."""
    if not isinstance(domain, str):
        return None
    text = domain.strip()
    if text.endswith("."):
        text = text[:-1]
    text = text.lower()
    if not text or len(text) > 253:
        return None
    for block in text.split("."):
        if not 1 <= len(block) <= 63:
            return None
        if not (block[0].isascii() and block[0].isalnum()):
            return None
        if not (block[-1].isascii() and block[-1].isalnum()):
            return None
        for ch in block:
            if not (ch.isascii() and (ch.isalnum() or ch == "-")):
                return None
    return text


def parse_spiffe_id(text):
    """Parse a spiffe:// URI into trust domain and path."""
    if not isinstance(text, str):
        return None
    text = text.strip()
    if not text.startswith(_SPIFFE_PREFIX) or len(text) > _MAX_IDENTITY_LENGTH:
        return None
    rest = text[len(_SPIFFE_PREFIX):]
    if not rest or any(mark in rest for mark in ("?", "#", "@")):
        return None
    parts = rest.split("/")
    domain = canonical_domain(parts[0])
    if domain is None:
        return None
    suffix = rest[len(parts[0]):]
    if suffix == "":
        path = ""
    else:
        if not suffix.startswith("/"):
            return None
        segments = suffix[1:].split("/")
        for segment in segments:
            if segment in ("", ".", "..") or not _valid_segment(segment):
                return None
        path = suffix
    return {"trust_domain": domain, "path": path}


def _selector(text):
    if not isinstance(text, str) or ":" not in text:
        return None
    kind, _, value = text.partition(":")
    if kind not in _SELECTOR_TYPES or not value:
        return None
    return kind, value


def selector_match(selectors, workload):
    """Return True when every required selector is satisfied by the workload."""
    if not isinstance(selectors, list) or not isinstance(workload, list):
        return False
    pairs = []
    for item in workload:
        parsed = _selector(item)
        if parsed is None:
            return False
        pairs.append(parsed)
    for item in selectors:
        parsed = _selector(item)
        if parsed is None:
            return False
        kind, value = parsed
        if value.endswith("*"):
            prefix = value[:-1]
            if not any(
                candidate_kind == kind and candidate_value.startswith(prefix)
                for candidate_kind, candidate_value in pairs
            ):
                return False
            continue
        if (kind, value) not in pairs:
            return False
    return True


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str):
    if not isinstance(text, str) or not text:
        return None
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return None


def verify_svid(token, bundle, now, expected_domain, audience="mesh"):
    """Verify a JWT-SVID style token against a keyed bundle and policy context."""
    if not isinstance(token, str) or not isinstance(bundle, dict):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    kid, body, signature = parts
    secret = bundle.get(kid)
    if not isinstance(secret, str) or not secret:
        return None
    expected = hmac.new(secret.encode("utf-8"), (kid + "." + body).encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    raw = _b64decode(body)
    if raw is None:
        return None
    try:
        claims = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims, dict):
        return None
    domain = canonical_domain(expected_domain)
    if domain is None:
        return None
    sub_identity = parse_spiffe_id(claims.get("sub"))
    if sub_identity is None or sub_identity["trust_domain"] != domain:
        return None
    iss_identity = parse_spiffe_id(claims.get("iss"))
    if iss_identity is None or iss_identity["trust_domain"] != domain:
        return None
    aud = claims.get("aud")
    if not isinstance(aud, list) or audience not in aud:
        return None
    exp = claims.get("exp")
    iat = claims.get("iat")
    if not isinstance(exp, int) or not isinstance(iat, int):
        return None
    if iat > now:
        return None
    if now >= exp:
        return None
    if not claims.get("jti"):
        return None
    return dict(claims)


def authorize(policy, identity, selectors):
    """Return the first matching authorization decision, denying by default."""
    invalid = {"allowed": False, "reason": "invalid-policy", "rule": None}
    if not isinstance(policy, dict) or not isinstance(identity, dict):
        return invalid
    if not isinstance(selectors, list):
        return invalid
    rules = policy.get("rules")
    if rules is None:
        rules = []
    if not isinstance(rules, list):
        return invalid
    domain = canonical_domain(identity.get("trust_domain"))
    candidates = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        priority = rule.get("priority", 0)
        if not isinstance(priority, int) or isinstance(priority, bool):
            continue
        candidates.append(rule)
    ordered = sorted(candidates, key=lambda rule: rule.get("priority", 0))
    for rule in ordered:
        domains = rule.get("trust_domains") or []
        if not isinstance(domains, list):
            continue
        if domains:
            folded = [
                folded_domain
                for folded_domain in (canonical_domain(item) for item in domains)
                if folded_domain is not None
            ]
            if domain not in folded:
                continue
        required = rule.get("selectors") or []
        if not isinstance(required, list):
            continue
        if not selector_match(required, selectors):
            continue
        action = rule.get("action")
        if action not in ("allow", "deny"):
            return {"allowed": False, "reason": "invalid action", "rule": rule.get("name")}
        reason = rule.get("reason") or rule.get("name") or action
        return {"allowed": action == "allow", "reason": reason, "rule": rule.get("name")}
    return {"allowed": False, "reason": "no matching rule", "rule": None}


def new_issuance():
    """Create a fresh issuance context parked at the new stage."""
    return {
        "stage": "new",
        "identity": None,
        "selectors": None,
        "claims": None,
        "decision": None,
        "token": None,
        "audit": [],
        "checkpoint": {},
    }


def _checkpoint(ctx):
    return {
        "stage": ctx["stage"],
        "identity": copy.deepcopy(ctx["identity"]),
        "selectors": copy.deepcopy(ctx["selectors"]),
        "claims": copy.deepcopy(ctx["claims"]),
        "decision": copy.deepcopy(ctx["decision"]),
        "token": copy.deepcopy(ctx["token"]),
    }


def advance(ctx, stage, payload=None):
    """Move the flow exactly one stage forward, rejecting repeats and skips."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current_stage = ctx.get("stage")
    if current_stage not in STAGES:
        return False
    current = STAGES.index(current_stage)
    target = STAGES.index(stage)
    if target != current + 1:
        return False
    if stage == "parsed":
        if not isinstance(payload, dict) or "trust_domain" not in payload:
            return False
    elif stage == "attested":
        if not isinstance(payload, list) or any(not isinstance(item, str) for item in payload):
            return False
    elif stage == "verified":
        if payload is not None and not isinstance(payload, dict):
            return False
    elif stage == "authorized":
        if not isinstance(payload, dict) or "allowed" not in payload:
            return False
    elif stage == "issued":
        if not isinstance(payload, str) or not payload:
            return False
    ctx["checkpoint"] = _checkpoint(ctx)
    if stage == "parsed":
        ctx["identity"] = copy.deepcopy(payload)
    elif stage == "attested":
        ctx["selectors"] = list(payload)
    elif stage == "verified":
        ctx["claims"] = copy.deepcopy(payload)
    elif stage == "authorized":
        ctx["decision"] = copy.deepcopy(payload)
    elif stage == "issued":
        ctx["token"] = payload
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    return True


def abort(ctx, reason="abort"):
    """Undo the last stage by restoring its checkpoint and clearing its output."""
    if not isinstance(ctx, dict):
        return None
    stage = ctx.get("stage")
    if stage not in STAGES or stage == "new":
        return ctx
    snapshot = ctx.get("checkpoint")
    previous = STAGES[STAGES.index(stage) - 1]
    if not isinstance(snapshot, dict) or snapshot.get("stage") != previous:
        return ctx
    ctx["stage"] = snapshot["stage"]
    for field in _IDENTITY_FIELDS:
        ctx[field] = copy.deepcopy(snapshot.get(field))
    # The cleared product belongs to the stage that was just undone. Derive
    # the next checkpoint from the restored snapshot so another abort rolls
    # back to the next-nearest checkpoint instead of getting stuck here.
    rollback = copy.deepcopy(snapshot)
    if previous != "new":
        rollback["stage"] = STAGES[STAGES.index(previous) - 1]
        rollback[_STAGE_FIELD[previous]] = None
    ctx["checkpoint"] = rollback
    ctx["audit"].append("abort:" + str(reason))
    return ctx


def issue(identity_text, workload, policy, bundle=None, token=None, now=0, audience="mesh"):
    """Run parse, attest, verify, authorize and issue for one workload."""
    ctx = new_issuance()

    def result(reason, allowed=False):
        return {
            "allowed": allowed,
            "reason": reason,
            "rule": (ctx.get("decision") or {}).get("rule"),
            "stage": ctx["stage"],
            "identity": copy.deepcopy(ctx["identity"]),
            "claims": copy.deepcopy(ctx["claims"]),
            "token": ctx["token"],
            "audit": list(ctx["audit"]),
        }

    identity = parse_spiffe_id(identity_text)
    if identity is None:
        ctx["audit"].append("parse-failed")
        return result("invalid-identity")
    advance(ctx, "parsed", identity)
    if not isinstance(workload, list) or any(_selector(item) is None for item in workload):
        ctx["audit"].append("attest-failed")
        return result("invalid-selectors")
    advance(ctx, "attested", list(workload))
    claims = None
    if token is not None:
        claims = verify_svid(token, bundle or {}, now, identity["trust_domain"], audience)
        if claims is None:
            ctx["audit"].append("verify-failed")
            return result("invalid-svid")
    advance(ctx, "verified", claims)
    decision = authorize(policy, identity, workload)
    advance(ctx, "authorized", decision)
    if not decision["allowed"]:
        return result(decision["reason"])
    material = json.dumps(
        {"identity": identity, "selectors": sorted(workload), "rule": decision["rule"]},
        sort_keys=True,
        separators=(",", ":"),
    )
    svid = "svid-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
    advance(ctx, "issued", svid)
    return result(decision["reason"], True)
