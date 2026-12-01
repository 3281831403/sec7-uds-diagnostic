"""UDS style diagnostic server for an ECU description.

Requests are decoded by service identifier, checked against the session and
security state, dispatched to the matching handler and finally encoded as a
positive response or a negative response (0x7F, identifier, NRC).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

SUPPRESS = 0x80
SESSIONS = {0x01: "default", 0x02: "programming", 0x03: "extended"}
DEFAULT_SESSION = 0x01

POSITIVE = 0x40
NRC_SERVICE = 0x11
NRC_SUBFUNCTION = 0x12
NRC_LENGTH = 0x13
NRC_SEQUENCE = 0x24
NRC_CONDITIONS = 0x22
NRC_REQUEST_RANGE = 0x31
NRC_SECURITY = 0x33
NRC_KEY = 0x35


class UdsError(ValueError):
    """Raised when a diagnostic request cannot be decoded."""


@dataclass(frozen=True)
class Response:
    identifier: int
    nrc: int | None = None
    payload: bytes = b""
    suppressed: bool = False

    def encode(self):
        """Return the wire form of the response.

        A negative response is always ``0x7F, service identifier, NRC``: the
        identifier is echoed without the suppression bit.  Suppression only
        applies to positive responses, where a hit means no frame at all.
        """
        if self.nrc is not None:
            return bytes([0x7F, self.identifier & 0xFF, self.nrc & 0xFF])
        if self.suppressed:
            return b""
        return bytes([(self.identifier + POSITIVE) & 0xFF]) + self.payload


@dataclass
class Ecu:
    secret: bytes
    dids: dict = field(default_factory=dict)
    session: int = DEFAULT_SESSION
    level: int = 0
    seed: bytes | None = None
    counter: int = 0
    writes: int = 0


def new_ecu(secret=b"ecu-secret", dids=None):
    """Create an ECU with the given DID table."""
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        raise UdsError("secret must be bytes")
    table = {}
    for did, entry in (dids or {}).items():
        table[int(did)] = {
            "value": bytes(entry.get("value", b"")),
            "writable": bool(entry.get("writable", False)),
            "level": int(entry.get("level", 0)),
        }
    return Ecu(secret=bytes(secret), dids=table)


def parse_request(data):
    """Split a request into service identifier, sub-function and payload.

    The high bit of the first byte is the response-suppression bit; it has to
    be removed before the remainder is used as the service identifier.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise UdsError("request must be bytes")
    raw = bytes(data)
    if not raw:
        raise UdsError("empty request")
    suppress = bool(raw[0] & SUPPRESS)
    identifier = raw[0] & ~SUPPRESS
    return identifier, raw[1:], suppress


def _seed_for(ecu):
    ecu.counter += 1
    return hmac.new(
        ecu.secret, b"seed" + ecu.counter.to_bytes(4, "big"), hashlib.sha256
    ).digest()[:4]


def _key_for(ecu, seed):
    return hmac.new(ecu.secret, b"key" + bytes(seed), hashlib.sha256).digest()[:4]


def _nrc(identifier, code):
    return Response(identifier=identifier, nrc=code)


def _session_control(ecu, sub, payload, raw_length):
    # The frame is exactly 0x10 + sub-function, nothing more, nothing less.
    if raw_length != 2:
        return _nrc(0x10, NRC_LENGTH)
    if sub not in SESSIONS:
        return _nrc(0x10, NRC_SUBFUNCTION)
    ecu.session = sub
    # A session switch always drops the security level and any pending seed.
    ecu.level = 0
    ecu.seed = None
    return Response(identifier=0x10, payload=bytes([sub]))


def _security_access(ecu, sub, payload, raw_length):
    if raw_length < 2:
        return _nrc(0x27, NRC_LENGTH)
    if sub not in (0x01, 0x02):
        return _nrc(0x27, NRC_SUBFUNCTION)
    if sub == 0x01:
        if raw_length != 2:
            return _nrc(0x27, NRC_LENGTH)
        if ecu.level > 0:
            # Already unlocked: report the all-zero seed and hand out no
            # usable seed, so the old one cannot be replayed.
            ecu.seed = None
            return Response(identifier=0x27, payload=b"\x01\x00\x00\x00\x00")
        ecu.seed = _seed_for(ecu)
        return Response(identifier=0x27, payload=b"\x01" + ecu.seed)
    if raw_length != 6:
        return _nrc(0x27, NRC_LENGTH)
    if ecu.seed is None:
        return _nrc(0x27, NRC_SEQUENCE)
    expected = _key_for(ecu, ecu.seed)
    if not hmac.compare_digest(expected, bytes(payload[1:5])):
        # A rejected key leaves the state, including the pending seed, as is.
        return _nrc(0x27, NRC_KEY)
    ecu.level = 1
    # The seed is single use: a successful unlock invalidates it.
    ecu.seed = None
    return Response(identifier=0x27, payload=b"\x02")


def _read_did(ecu, payload, raw_length):
    # The frame is exactly 0x22 + two identifier bytes.
    if raw_length != 3:
        return _nrc(0x22, NRC_LENGTH)
    did = int.from_bytes(payload[:2], "big")
    entry = ecu.dids.get(did)
    if entry is None:
        return _nrc(0x22, NRC_REQUEST_RANGE)
    return Response(identifier=0x22, payload=payload[:2] + entry["value"])


def _write_did(ecu, payload, raw_length):
    # Too short to even carry the two-byte identifier: malformed frame.
    if raw_length < 3:
        return _nrc(0x2E, NRC_LENGTH)
    did = int.from_bytes(payload[:2], "big")
    entry = ecu.dids.get(did)
    # Contracted check order: identifier exists and is writable, then the
    # security level, then the value length.  Every rejection leaves the ECU
    # state untouched.
    if entry is None or not entry["writable"]:
        return _nrc(0x2E, NRC_REQUEST_RANGE)
    if ecu.level < entry["level"]:
        return _nrc(0x2E, NRC_SECURITY)
    value = payload[2:]
    if raw_length < 4 or len(value) != len(entry["value"]):
        return _nrc(0x2E, NRC_LENGTH)
    entry["value"] = bytes(value)
    ecu.writes += 1
    return Response(identifier=0x2E, payload=payload[:2])


def process(data, ecu):
    """Process one diagnostic request against the ECU state."""
    if not isinstance(ecu, Ecu):
        raise UdsError("process needs an ecu")
    identifier, payload, suppress = parse_request(data)
    raw_length = len(bytes(data))
    sub = payload[0] if payload else 0
    if identifier == 0x10:
        response = _session_control(ecu, sub, payload, raw_length)
    elif identifier == 0x27:
        response = _security_access(ecu, sub, payload, raw_length)
    elif identifier == 0x22:
        response = _read_did(ecu, payload, raw_length)
    elif identifier == 0x2E:
        response = _write_did(ecu, payload, raw_length)
    elif identifier == 0x3E:
        response = Response(identifier=0x3E, payload=b"\x00")
    else:
        response = _nrc(identifier, NRC_SERVICE)
    # Suppression only mutes positive responses; a negative response is always
    # sent in full.  The handler still ran, so its state changes stand.
    if suppress and response.nrc is None:
        return Response(
            identifier=response.identifier,
            payload=response.payload,
            suppressed=True,
        )
    return response


def format_response(response):
    """Render a response as one stable line."""
    if not isinstance(response, Response):
        raise UdsError("format_response needs a response")
    if response.nrc is not None:
        return "nrc=0x%02x service=0x%02x" % (response.nrc, response.identifier)
    return "positive service=0x%02x length=%d" % (response.identifier, len(response.payload))