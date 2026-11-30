"""Public contract tests for the UDS style diagnostic server."""

from __future__ import annotations

import hashlib
import hmac

from udsdiag import format_response, new_ecu, parse_request, process

DIDS = {
    0xF190: {"value": b"\x01\x02\x03", "writable": True, "level": 1},
    0xF187: {"value": b"\xaa\xbb", "writable": False, "level": 0},
}


def ecu():
    return new_ecu(b"uds-secret", DIDS)


def unlock(target):
    seed = process(b"\x27\x01", target).payload[1:]
    key = hmac.new(target.secret, b"key" + seed, hashlib.sha256).digest()[:4]
    return process(b"\x27\x02" + key, target)


def test_session_control_checks_the_request_length() -> None:
    target = ecu()
    assert process(b"\x10\x03\x00", target).nrc == 0x13
    assert process(b"\x10\x03", target).encode() == b"\x50\x03"


def test_negative_response_echoes_the_service_identifier() -> None:
    response = process(b"\x31", ecu())
    assert response.encode() == b"\x7f\x31\x11"
    assert format_response(response) == "nrc=0x11 service=0x31"


def test_unknown_did_is_out_of_range() -> None:
    assert process(b"\x22\x12\x34", ecu()).nrc == 0x31
    assert process(b"\x22\xf1\x87", ecu()).encode() == b"\x62\xf1\x87\xaa\xbb"


def test_wrong_key_is_rejected() -> None:
    target = ecu()
    process(b"\x27\x01", target)
    assert process(b"\x27\x02\x00\x00\x00\x00", target).nrc == 0x35


def test_session_change_drops_the_security_level() -> None:
    target = ecu()
    process(b"\x10\x03", target)
    assert unlock(target).nrc is None
    assert process(b"\x10\x01", target).nrc is None
    assert process(b"\x2e\xf1\x90\x09\x09\x09", target).nrc == 0x33
    assert parse_request(b"\x10\x03")[0] == 0x10