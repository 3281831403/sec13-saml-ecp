"""SAML ECP profile exchange with relay state binding.

An exchange arrives as a line oriented envelope: identifiers for the service
provider and the identity provider, a relay state, a profile binding, one
subject, an audience, a validity window, a release policy and up to six
attribute requests flagged need or want.  The canonical text joins the nine
scalar fields with bars and appends the requests ordered by attribute name.  The
assertion digest is the first thirty two lowercase hex characters of HMAC-SHA256
over that canonical text.  An exchange walks soap, authn, assertion, subject and
release; a refusal stops at the stage that refused, counts that stage as walked,
and yields no subject, no canonical text, no digest and no attribute.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import re

ERROR = "invalid ecp exchange"
STAGES = ("soap", "authn", "assertion", "subject", "release")
BINDINGS = ("paos", "post")
POLICIES = ("strict", "scoped", "open")
NEEDS = ("need", "want")
SKEW = 120
MAX_ATTRIBUTES = 6
MAX_VALUES = 4
MAX_VALUE_LEN = 96
DIGEST_KEY = b"ecp-assertion-binding"
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
FIXED_PATTERN = re.compile(r"[A-Za-z0-9_-]{16,128}")
ATTR_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9-]{1,31}")
SUBJECT_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}@[a-z0-9][a-z0-9.-]{1,62}")
SCALARS = (
    "issuer",
    "idp",
    "relay",
    "binding",
    "subject",
    "audience",
    "notbefore",
    "notonorafter",
    "policy",
)


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _utc(value):
    text = _text(value, 32)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc


def _https(value):
    text = _text(value, 200)
    if not text.startswith("https://") or len(text) < 12:
        raise ValueError(ERROR)
    if any(ch in text for ch in "?#,| "):
        raise ValueError(ERROR)
    return text


def _subject(value):
    text = _text(value, 128)
    if not SUBJECT_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def normalize_relay(value):
    """Validate one relay state token."""
    text = _text(value, 128)
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", text):
        raise ValueError(ERROR)
    return text


def parse_ecp_request(text):
    """Read one ECP envelope into a dictionary."""
    lines = _text(text, 6000).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    fields = {}
    attrs = []
    for line in lines:
        if not line or line != line.strip() or "=" not in line:
            raise ValueError(ERROR)
        key, _, value = line.partition("=")
        if key in SCALARS or key == "relay":
            if key in fields:
                raise ValueError(ERROR)
            fields[key] = value
        elif key == "attribute":
            attrs.append(value)
        else:
            raise ValueError(ERROR)
    if set(fields) != set(SCALARS):
        raise ValueError(ERROR)
    if fields["binding"] not in BINDINGS:
        raise ValueError(ERROR)
    if fields["policy"] not in POLICIES:
        raise ValueError(ERROR)
    start = _utc(fields["notbefore"])
    end = _utc(fields["notonorafter"])
    if start >= end:
        raise ValueError(ERROR)
    if len(attrs) > MAX_ATTRIBUTES:
        raise ValueError(ERROR)
    parsed = []
    names = set()
    for item in attrs:
        parts = item.split(",")
        if len(parts) != 2:
            raise ValueError(ERROR)
        name, need = parts
        if not ATTR_PATTERN.fullmatch(name) or need not in NEEDS:
            raise ValueError(ERROR)
        if name in names:
            raise ValueError(ERROR)
        names.add(name)
        parsed.append({"name": name, "need": need})
    return {
        "issuer": _https(fields["issuer"]),
        "idp": _https(fields["idp"]),
        "relay": normalize_relay(fields["relay"]),
        "binding": fields["binding"],
        "subject": _subject(fields["subject"]),
        "audience": _https(fields["audience"]),
        "notbefore": fields["notbefore"],
        "notonorafter": fields["notonorafter"],
        "policy": fields["policy"],
        "attributes": parsed,
    }


def check_audience(doc):
    """Compare the audience with the issuing entity."""
    result = {"state": "rejected", "reason": ""}
    if doc["audience"] != doc["issuer"]:
        result["reason"] = "audience_mismatch"
        return result
    if doc["idp"] == doc["issuer"]:
        result["reason"] = "unsafe_entity"
        return result
    result["state"] = "ok"
    return result


def canonical_request(doc):
    """Render the text the assertion digest covers."""
    parts = [doc[name] for name in SCALARS]
    for item in sorted(doc["attributes"], key=lambda attr: attr["name"].encode("ascii")):
        parts.append("%s,%s" % (item["name"], item["need"]))
    return "|".join(parts)


def assertion_digest(doc):
    """Digest the canonical text under the fixed binding key."""
    material = canonical_request(doc).encode("ascii")
    return hmac.new(DIGEST_KEY, material, hashlib.sha256).hexdigest()[:32]


def verify_digest(doc, token):
    """Compare a supplied digest with the expected one."""
    result = {"state": "rejected", "reason": ""}
    expected = assertion_digest(doc)
    text = str(token)
    if len(text) != len(expected) or any(ch not in "0123456789abcdef" for ch in text):
        result["reason"] = "malformed_digest"
        return result
    if not hmac.compare_digest(text, expected):
        result["reason"] = "digest_mismatch"
        return result
    result["state"] = "ok"
    return result


def check_subject_window(doc, now):
    """Place one instant inside the confirmation window."""
    result = {"state": "rejected", "reason": ""}
    try:
        moment = _utc(str(now))
        start = _utc(doc["notbefore"])
        end = _utc(doc["notonorafter"])
    except (TypeError, ValueError):
        result["reason"] = "malformed_clock"
        return result
    if moment < start - datetime.timedelta(seconds=SKEW):
        result["reason"] = "not_yet_valid"
        return result
    if moment >= end:
        result["reason"] = "assertion_expired"
        return result
    result["state"] = "ok"
    return result


def _values(values):
    if not isinstance(values, (list, tuple)):
        raise ValueError(ERROR)
    cleaned = []
    for value in values:
        text = _text(value, MAX_VALUE_LEN)
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
            raise ValueError(ERROR)
        cleaned.append(text)
    cleaned = sorted(set(cleaned))
    if len(cleaned) > MAX_VALUES:
        raise ValueError(ERROR)
    return tuple(cleaned)


def release_attributes(doc, directory):
    """Resolve every requested attribute and apply the release policy."""
    result = {"state": "rejected", "reason": "", "attributes": {}}
    entries = directory.get(doc["subject"]) if isinstance(directory, dict) else None
    if not isinstance(entries, dict):
        entries = {}
    resolved = {}
    for item in doc["attributes"]:
        values = entries.get(item["name"])
        if not values:
            if item["need"] == "need":
                result["reason"] = "missing_required"
                return result
            continue
        try:
            resolved[item["name"]] = _values(values)
        except (TypeError, ValueError):
            result["reason"] = "malformed_value"
            return result
    required = {item["name"] for item in doc["attributes"] if item["need"] == "need"}
    if doc["policy"] == "strict":
        chosen = {name: value for name, value in resolved.items() if name in required}
        if not chosen:
            result["reason"] = "policy_denied"
            return result
    elif doc["policy"] == "scoped":
        chosen = {name: value for name, value in resolved.items() if name in required}
        chosen.update({name: value for name, value in resolved.items() if name not in required})
    else:
        chosen = dict(resolved)
    result.update(state="ok", attributes=chosen)
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    index = STAGES.index(stage)
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: index + 1])
    result["subject"] = ""
    result["attributes"] = {}
    result["canonical"] = ""
    result["digest"] = ""
    return result


def run_ecp(text, token, directory, now):
    """Walk soap, authn, assertion, subject and release."""
    result = {
        "state": "rejected",
        "stage": "soap",
        "reason": "",
        "stages": [],
        "subject": "",
        "attributes": {},
        "canonical": "",
        "digest": "",
    }
    try:
        doc = parse_ecp_request(text)
    except (TypeError, ValueError):
        return _reject(result, "soap", "malformed_envelope")
    result["canonical"] = canonical_request(doc)
    verdict = check_audience(doc)
    if verdict["state"] != "ok":
        return _reject(result, "authn", verdict["reason"])
    digest = verify_digest(doc, token)
    if digest["state"] != "ok":
        return _reject(result, "assertion", digest["reason"])
    window = check_subject_window(doc, now)
    if window["state"] != "ok":
        return _reject(result, "subject", window["reason"])
    released = release_attributes(doc, directory)
    if released["state"] != "ok":
        return _reject(result, "release", released["reason"])
    result.update(
        state="accepted",
        stage="release",
        stages=list(STAGES),
        subject=doc["subject"],
        attributes=released["attributes"],
        digest=assertion_digest(doc),
    )
    return result
