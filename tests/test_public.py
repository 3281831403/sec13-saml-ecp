"""Public smoke tests for one SAML ECP style exchange."""

from __future__ import annotations

import pytest

from samlecp import (
    STAGES,
    assertion_digest,
    canonical_request,
    check_audience,
    check_subject_window,
    normalize_relay,
    parse_ecp_request,
    release_attributes,
    run_ecp,
    verify_digest,
)

ECP = (
    "issuer=https://sp.example.org/ecp\n"
    "idp=https://idp.example.org/profile\n"
    "audience=https://sp.example.org/ecp\n"
    "relay=relaystate0a1b2c3d\n"
    "binding=paos\n"
    "subject=alice@example.org\n"
    "notbefore=2026-12-01T00:00:00Z\n"
    "notonorafter=2027-01-01T00:00:00Z\n"
    "policy=strict\n"
    "attribute=mail,need\n"
    "attribute=Role,want\n"
)

CANONICAL = (
    "https://sp.example.org/ecp|https://idp.example.org/profile"
    "|relaystate0a1b2c3d|paos|alice@example.org|https://sp.example.org/ecp"
    "|2026-12-01T00:00:00Z|2027-01-01T00:00:00Z|strict"
    "|Role,want|mail,need"
)

DIRECTORY = {
    "alice@example.org": {
        "mail": ["a@example.org", "b@example.org", "a@example.org"],
        "Role": ["admin", "user"],
    }
}


def test_envelope_and_relay_bounds() -> None:
    doc = parse_ecp_request(ECP)
    assert doc["binding"] == "paos"
    assert doc["policy"] == "strict"
    assert [item["name"] for item in doc["attributes"]] == ["mail", "Role"]
    assert normalize_relay("A" * 16) == "A" * 16
    assert normalize_relay("A" * 128) == "A" * 128
    with pytest.raises(ValueError):
        normalize_relay("A" * 15)
    with pytest.raises(ValueError):
        normalize_relay("A" * 129)
    with pytest.raises(ValueError):
        normalize_relay("A" * 16 + "==")
    with pytest.raises(ValueError):
        parse_ecp_request(ECP.replace("binding=paos", "binding=artifact"))
    with pytest.raises(ValueError):
        parse_ecp_request(ECP.replace("attribute=mail,need\nattribute=Role,want\n",
                                      "attribute=mail,need\nattribute=mail,want\n"))


def test_audience_must_match_issuer_exactly() -> None:
    doc = parse_ecp_request(ECP)
    assert check_audience(doc)["state"] == "ok"
    shifted = dict(doc, audience="https://SP.example.org/ecp")
    assert check_audience(shifted)["state"] == "rejected"
    assert check_audience(shifted)["reason"] == "audience_mismatch"
    same = dict(doc, idp=doc["issuer"])
    assert check_audience(same)["reason"] == "unsafe_entity"
    with pytest.raises(ValueError):
        parse_ecp_request(ECP.replace("subject=alice@example.org", "subject=Alice@example.org"))
    with pytest.raises(ValueError):
        parse_ecp_request(ECP.replace("subject=alice@example.org", "subject=alice b@example.org"))


def test_canonical_text_and_digest_cover_every_field() -> None:
    doc = parse_ecp_request(ECP)
    assert canonical_request(doc) == CANONICAL
    token = assertion_digest(doc)
    assert len(token) == 32
    assert all(ch in "0123456789abcdef" for ch in token)
    assert verify_digest(doc, token)["state"] == "ok"
    late = token[:31] + ("0" if token[31] != "0" else "1")
    assert verify_digest(doc, late)["reason"] == "digest_mismatch"
    assert verify_digest(doc, token.upper())["reason"] == "malformed_digest"
    assert verify_digest(doc, token[:-1])["reason"] == "malformed_digest"


def test_subject_window_edges() -> None:
    doc = parse_ecp_request(ECP)
    assert check_subject_window(doc, "2026-12-01T00:00:00Z")["state"] == "ok"
    assert check_subject_window(doc, "2026-11-30T23:58:01Z")["state"] == "ok"
    assert check_subject_window(doc, "2027-01-01T00:00:00Z")["reason"] == "assertion_expired"
    assert check_subject_window(doc, "2026-11-30T23:57:59Z")["reason"] == "not_yet_valid"
    assert check_subject_window(doc, "2026-12-01 00:00:00Z")["reason"] == "malformed_clock"


def test_full_walk_and_rollback() -> None:
    doc = parse_ecp_request(ECP)
    token = assertion_digest(doc)
    accepted = run_ecp(ECP, token, DIRECTORY, "2026-12-15T00:00:00Z")
    assert accepted["state"] == "accepted"
    assert accepted["stages"] == list(STAGES)
    assert accepted["subject"] == "alice@example.org"
    assert accepted["digest"] == token
    assert accepted["attributes"] == {"mail": ("a@example.org", "b@example.org")}
    expired = run_ecp(ECP, token, DIRECTORY, "2027-02-01T00:00:00Z")
    assert expired["stage"] == "subject"
    assert expired["reason"] == "assertion_expired"
    assert expired["stages"] == ["soap", "authn", "assertion", "subject"]
    assert expired["subject"] == ""
    assert expired["attributes"] == {}
    assert expired["canonical"] == ""
    assert expired["digest"] == ""
    broken = run_ecp("subject=alice@example.org", token, DIRECTORY, "2026-12-15T00:00:00Z")
    assert broken["stage"] == "soap"
    assert broken["stages"] == ["soap"]
    assert broken["reason"] == "malformed_envelope"