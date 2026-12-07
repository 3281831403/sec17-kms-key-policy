"""Public acceptance tests for the KMS key policy review."""

from __future__ import annotations

import pytest

from kmsguard import (
    STAGES,
    authorize,
    check_context,
    check_key_state,
    compile_key,
    decide,
    eval_key_policy,
    match_grant,
    profile,
    resolve_key,
)

ACCOUNT = "123456789012"
KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/key-1a2b"


def stmt(effect="Allow", principal=None, action=None, condition=None):
    return {
        "effect": effect,
        "principal": principal or ["user:alice"],
        "action": action or ["kms:*"],
        "condition": condition or {},
    }


def doc(**over):
    raw = {
        "account": ACCOUNT,
        "keyId": "key-1a2b",
        "region": "us-east-1",
        "keyState": "Enabled",
        "keyUsage": "ENCRYPT_DECRYPT",
        "keyPolicy": {"statements": [stmt()]},
        "grants": [],
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "principal": "user:alice",
        "operation": "Decrypt",
        "resource": KEY_ARN,
        "context": {"app": "db"},
        "viaService": "s3.amazonaws.com",
    }
    raw.update(over)
    return raw


def test_profile_and_public_key_policy_is_refused():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["max_grants"] == 4
    assert compile_key(doc())["state"] == "configured"
    with pytest.raises(ValueError):
        compile_key(doc(region="us-east"))

    public = doc(keyPolicy={"statements": [stmt(principal=["*"])]})
    state = authorize(public, req(), 100)
    assert state["state"] == "skipped" and state["reason"] == "public"
    assert state["stages"] == list(STAGES[:2])


def test_via_service_condition_is_enforced():
    gated = doc(keyPolicy={"statements": [stmt(condition={
        "kms:ViaService": {"operator": "StringEquals", "values": ["s3.amazonaws.com"]},
    })]})
    assert authorize(gated, req(viaService="ec2.amazonaws.com"), 100)["reason"] == "noallow"
    assert authorize(gated, req(viaService="s3.amazonaws.com"), 100)["state"] == "authorized"


def test_grant_encryption_context_is_enforced():
    gated = doc(keyPolicy={"statements": [stmt(principal=["user:nobody"])]},
                grants=[{"grantee": "user:alice", "operations": ["Decrypt"],
                         "encryptionContextEquals": {"app": "db"}}])
    assert authorize(gated, req(context={"app": "web"}), 100)["state"] == "skipped"
    assert authorize(gated, req(context={"app": "db"}), 100)["state"] == "authorized"


def test_disabled_key_cannot_decrypt():
    state = authorize(doc(keyState="Disabled"), req(), 100)
    assert state["state"] == "skipped" and state["reason"] == "state"
    assert state["stages"] == list(STAGES[:4])


def test_key_arn_and_digest_context_are_bound():
    wrong = authorize(doc(), req(resource="arn:aws:kms:us-west-2:123456789012:key/key-1a2b"), 100)
    assert wrong["state"] == "skipped" and wrong["reason"] == "key"

    left = authorize(doc(), req(context={"app": "db"}), 100)
    right = authorize(doc(), req(context={"app": "db", "tier": "gold"}), 100)
    assert left["digest"] != right["digest"]
    assert left["handle"] == "kms_" + left["digest"] and left["stamp"] == 100
