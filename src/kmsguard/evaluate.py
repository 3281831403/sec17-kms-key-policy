"""KMS key policy review over six ordered stages.

The request is parsed, the key ARN is matched, the key policy is evaluated with
denies and public principals, grants are matched with their encryption context
constraints, the key state and usage are checked, and only then is the request
authorized with an audit handle.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid kms request"
STAGES = ("request", "keypolicy", "grant", "state", "context", "decision")
MAX_STATEMENTS = 4
MAX_GRANTS = 4
MAX_CONDITIONS = 3
ACCOUNT = re.compile(r"^[0-9]{12}$")
ACTION = re.compile(r"^kms:(\*|[A-Za-z]+)$")
USER = re.compile(r"^user:[a-z0-9][a-z0-9._-]{0,31}$")
KEYID = re.compile(r"^key-[a-z0-9]{4,16}$")
REGION = re.compile(r"^[a-z]{2}-[a-z]+-[0-9]$")
CRYPTO = ("Encrypt", "Decrypt", "GenerateDataKey")
OPERATIONS = ("Encrypt", "Decrypt", "GenerateDataKey", "DescribeKey", "CreateGrant", "ScheduleKeyDeletion")

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def profile():
    """Report the stage order and the numeric bounds of the review."""
    return {
        "stages": list(STAGES),
        "max_statements": MAX_STATEMENTS,
        "max_grants": MAX_GRANTS,
        "max_conditions": MAX_CONDITIONS,
        "crypto": list(CRYPTO),
    }


def _principal_list(value):
    if isinstance(value, str):
        items = [value]
    else:
        items = list(_items(value, 1, 3))
    out = []
    for item in items:
        if not isinstance(item, str):
            _fail()
        if item != "*" and ACCOUNT.match(item) is None and USER.match(item) is None:
            _fail()
        out.append(item)
    return out


def _statement(raw):
    body = _exact(raw, ("effect", "principal", "action", "condition"))
    if body["effect"] not in ("Allow", "Deny"):
        _fail()
    principals = _principal_list(body["principal"])
    actions = []
    for item in _items(body["action"], 1, 4):
        if not isinstance(item, str) or ACTION.match(item) is None or item in actions:
            _fail()
        actions.append(item)
    condition = {}
    if not isinstance(body["condition"], dict) or len(body["condition"]) > MAX_CONDITIONS:
        _fail()
    for key, value in body["condition"].items():
        if not isinstance(key, str) or not re.match(r"^[A-Za-z][A-Za-z0-9:/-]{2,63}$", key):
            _fail()
        rule = _exact(value, ("operator", "values"))
        if rule["operator"] != "StringEquals":
            _fail()
        values = []
        for item in _items(rule["values"], 1, 3):
            if not isinstance(item, str) or not item or not item.isascii():
                _fail()
            values.append(item)
        condition[key] = {"operator": rule["operator"], "values": values}
    return {
        "effect": body["effect"],
        "principal": principals,
        "action": actions,
        "condition": condition,
    }


def compile_key(document):
    """Validate the key, the key policy, the grants and the key usage."""
    raw = _exact(document, ("account", "keyId", "region", "keyState", "keyUsage", "keyPolicy", "grants"))
    account = _text(raw["account"], 12)
    if ACCOUNT.match(account) is None:
        _fail()
    key_id = _text(raw["keyId"], 16)
    if KEYID.match(key_id) is None:
        _fail()
    region = _text(raw["region"], 16)
    if REGION.match(region) is None:
        _fail()
    if raw["keyState"] not in ("Enabled", "Disabled", "PendingDeletion"):
        _fail()
    if raw["keyUsage"] not in ("ENCRYPT_DECRYPT", "SIGN_VERIFY"):
        _fail()
    policy = _exact(raw["keyPolicy"], ("statements",))
    statements = [_statement(item) for item in _items(policy["statements"], 1, MAX_STATEMENTS)]
    grants = []
    for item in _items(raw["grants"], 0, MAX_GRANTS):
        body = _exact(item, ("grantee", "operations", "encryptionContextEquals"))
        grantee = _text(body["grantee"], 40)
        if grantee != "*" and ACCOUNT.match(grantee) is None and USER.match(grantee) is None:
            _fail()
        operations = []
        for op in _items(body["operations"], 1, 4):
            if op not in OPERATIONS or op in operations:
                _fail()
            operations.append(op)
        constraints = {}
        if not isinstance(body["encryptionContextEquals"], dict) or len(body["encryptionContextEquals"]) > 3:
            _fail()
        for key, value in body["encryptionContextEquals"].items():
            if not isinstance(key, str) or not re.match(r"^[a-z][a-z0-9-]{1,31}$", key):
                _fail()
            if not isinstance(value, str) or not value.isascii() or not value:
                _fail()
            constraints[key] = value
        grants.append({"grantee": grantee, "operations": operations, "constraints": constraints})
    return {
        "state": "configured",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "account": account,
        "keyId": key_id,
        "region": region,
        "keyState": raw["keyState"],
        "keyUsage": raw["keyUsage"],
        "statements": statements,
        "grants": grants,
    }


def _request(raw):
    body = _exact(raw, ("principal", "operation", "resource", "context", "viaService"))
    principal = _text(body["principal"], 40)
    if principal != "*" and ACCOUNT.match(principal) is None and USER.match(principal) is None:
        _fail()
    if body["operation"] not in OPERATIONS:
        _fail()
    resource = _text(body["resource"], 120)
    if not resource.startswith("arn:aws:kms:"):
        _fail()
    if not isinstance(body["context"], dict) or len(body["context"]) > 4:
        _fail()
    context = {}
    for key, value in body["context"].items():
        if not isinstance(key, str) or not re.match(r"^[a-z][a-z0-9-]{1,31}$", key):
            _fail()
        if not isinstance(value, str) or not value.isascii() or len(value) > 64:
            _fail()
        context[key] = value
    service = _text(body["viaService"], 63, 0)
    return {
        "principal": principal,
        "operation": body["operation"],
        "resource": resource,
        "context": context,
        "viaService": service,
    }


def resolve_key(configured, request):
    """Bind the request to the documented key by account, region and id."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    expected = "arn:aws:kms:%s:%s:key/%s" % (
        configured["region"],
        configured["account"],
        configured["keyId"],
    )
    if body["resource"] != expected:
        return _skip("keypolicy", "key")
    state = dict(configured)
    state.update(
        {
            "state": "keyed",
            "stage": "keypolicy",
            "stages": list(STAGES[:2]),
            "request": body,
        }
    )
    return state


def _principal_match(statement, principal):
    if "*" in statement["principal"]:
        return True
    if principal in statement["principal"]:
        return True
    return False


def _action_match(statement, operation):
    for pattern in statement["action"]:
        if pattern == "*" or pattern == "kms:*" or pattern == "kms:" + operation:
            return True
    return False


def _condition_value(key, body):
    if key == "kms:ViaService":
        return body["viaService"]
    if key.startswith("kms:EncryptionContext:"):
        return body["context"].get(key[len("kms:EncryptionContext:") :])
    return None


def _condition_match(condition, body):
    for key, rule in condition.items():
        value = _condition_value(key, body)
        if value is None or value not in rule["values"]:
            return False
    return True


def _statement_hit(statement, body):
    if not _principal_match(statement, body["principal"]):
        return False
    if not _action_match(statement, body["operation"]):
        return False
    return _condition_match(statement["condition"], body)


def eval_key_policy(keyed, request):
    """Deny wins, a public principal is refused, and an allow is recorded."""
    if keyed.get("state") != "keyed":
        return keyed
    body = _request(request)
    for statement in keyed["statements"]:
        if statement["effect"] != "Deny":
            continue
        if _statement_hit(statement, body):
            return _skip("keypolicy", "deny")
    allowed = False
    for statement in keyed["statements"]:
        if statement["effect"] != "Allow":
            continue
        if not _statement_hit(statement, body):
            continue
        if "*" in statement["principal"]:
            return _skip("keypolicy", "public")
        allowed = True
    state = dict(keyed)
    state.update(
        {
            "state": "policy_ok",
            "stage": "grant",
            "stages": list(STAGES[:3]),
            "policyAllowed": allowed,
        }
    )
    return state


def _grantee_match(grantee, principal):
    return grantee == principal


def match_grant(policy_ok, request):
    """A grant is used only when the policy did not allow; constraints bind."""
    if policy_ok.get("state") != "policy_ok":
        return policy_ok
    body = _request(request)
    if policy_ok["policyAllowed"]:
        state = dict(policy_ok)
        state.update(
            {
                "state": "grant_ok",
                "stage": "grant",
                "stages": list(STAGES[:3]),
                "grantee": "",
            }
        )
        return state
    for grant in policy_ok["grants"]:
        if not _grantee_match(grant["grantee"], body["principal"]):
            continue
        if body["operation"] not in grant["operations"]:
            continue
        if any(body["context"].get(key) != value for key, value in grant["constraints"].items()):
            continue
        state = dict(policy_ok)
        state.update(
            {
                "state": "grant_ok",
                "stage": "grant",
                "stages": list(STAGES[:3]),
                "grantee": grant["grantee"],
            }
        )
        return state
    return _skip("grant", "noallow")


def check_key_state(grant_ok, request):
    """Crypto operations need an enabled key with the right usage."""
    if grant_ok.get("state") != "grant_ok":
        return grant_ok
    body = _request(request)
    if body["operation"] in CRYPTO:
        if grant_ok["keyState"] != "Enabled":
            return _skip("state", "state")
        if grant_ok["keyUsage"] != "ENCRYPT_DECRYPT":
            return _skip("state", "state")
    state = dict(grant_ok)
    state.update({"state": "state_ok", "stage": "state", "stages": list(STAGES[:4])})
    return state


def check_context(state_ok, request):
    """Bind the request context into the final decision input."""
    if state_ok.get("state") != "state_ok":
        return state_ok
    body = _request(request)
    state = dict(state_ok)
    state.update(
        {
            "state": "context_ok",
            "stage": "context",
            "stages": list(STAGES[:5]),
            "contextKeys": sorted(body["context"]),
        }
    )
    return state


def decide(context_ok, now):
    """Bind an authorized request to a digest that includes the context."""
    if context_ok.get("state") not in ("context_ok",):
        return context_ok
    stamp = _int(now, 0, 10 ** 9)
    body = context_ok["request"]
    context = ",".join("%s=%s" % (key, body["context"][key]) for key in sorted(body["context"]))
    material = "|".join(
        [
            context_ok["account"],
            context_ok["keyId"],
            body["principal"],
            body["operation"],
            context,
            body["viaService"],
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(context_ok)
    state.update(
        {
            "state": "authorized",
            "stage": "decision",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "kms_" + digest,
            "stamp": stamp,
        }
    )
    return state


def authorize(document, request, now):
    """Drive request, keypolicy, grant, state, context and decision."""
    try:
        configured = compile_key(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("request", "malformed_key")
    try:
        keyed = resolve_key(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("keypolicy", "malformed_request")
    if keyed["state"] != "keyed":
        return keyed
    try:
        policy_ok = eval_key_policy(keyed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("keypolicy", "malformed_policy")
    if policy_ok["state"] != "policy_ok":
        return policy_ok
    try:
        grant_ok = match_grant(policy_ok, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("grant", "malformed_grant")
    if grant_ok["state"] != "grant_ok":
        return grant_ok
    try:
        state_ok = check_key_state(grant_ok, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("state", "malformed_state")
    if state_ok["state"] != "state_ok":
        return state_ok
    try:
        context_ok = check_context(state_ok, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("context", "malformed_context")
    try:
        return decide(context_ok, now)
    except (ValueError, TypeError):
        return _rejected("decision", "malformed_decision")
