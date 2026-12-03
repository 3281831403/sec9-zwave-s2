"""Z-Wave S2 frame parsing, class enforcement and replay control.

Every frame names a security class, a sequence number, a command and a nonce.
The command fixes the required class, the class order decides authorisation,
the sequence number must advance inside a half range window and the digest
binds all four fields.
"""

from __future__ import annotations

import hashlib

CLASSES = ("unauthorized", "authenticated", "access")
COMMANDS = ("door_lock", "firmware_update", "basic_set", "battery_get")
FRAME_FIELDS = ("class", "seq", "cmd", "nonce")
_RANK = {"unauthorized": 1, "authenticated": 2, "access": 3}
_REQUIRED = {
    "door_lock": "access",
    "firmware_update": "access",
    "basic_set": "authenticated",
    "battery_get": "unauthorized",
}
_HEX = set("0123456789abcdef")
_DIGITS = set("0123456789")
_ERROR = "invalid zwave s2 input"


def parse_frame(text):
    """Split the frame; class and command are normalised to lower case."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key not in FRAME_FIELDS:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
    for name in FRAME_FIELDS:
        if name not in fields:
            raise ValueError(_ERROR)
    command = fields["cmd"].lower()
    if command not in COMMANDS:
        raise ValueError(_ERROR)
    return {
        "class": fields["class"].lower(),
        "seq": fields["seq"],
        "cmd": command,
        "nonce": fields["nonce"],
    }


def check_seq(value):
    """Return the sequence number from zero to two hundred fifty five."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    if not value.isascii() or not value.isdigit() or not set(value) <= _DIGITS:
        raise ValueError(_ERROR)
    if len(value) > 1 and value[0] == "0":
        raise ValueError(_ERROR)
    if len(value) > 3:
        raise ValueError(_ERROR)
    number = int(value)
    if not 0 <= number <= 255:
        raise ValueError(_ERROR)
    return number


def check_nonce(value):
    """Return the lowercase sixteen digit nonce."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip().lower()
    if len(text) != 16 or not set(text) <= _HEX:
        raise ValueError(_ERROR)
    return text


def required_class(cmd):
    """Return the minimum class a command requires."""
    if cmd not in COMMANDS:
        raise ValueError(_ERROR)
    return _REQUIRED[cmd]


def class_rank(cls):
    """Return the numeric ordering of a security class."""
    if cls not in CLASSES:
        raise ValueError(_ERROR)
    return _RANK[cls]


def enforce(cls, required):
    """Return whether the frame class covers the required class."""
    if cls not in CLASSES or required not in CLASSES:
        raise ValueError(_ERROR)
    return _RANK[cls] >= _RANK[required]


def accept_seq(last, seq):
    """Accept a strictly newer sequence inside the half range window."""
    for value in (last, seq):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
    if not 0 <= last <= 255 or not 0 <= seq <= 255:
        raise ValueError(_ERROR)
    delta = (seq - last) % 256
    return 1 <= delta <= 127


def frame_digest(frame):
    """Hash the class, sequence number, command and nonce."""
    if not isinstance(frame, dict):
        raise ValueError(_ERROR)
    try:
        cls = frame["class"]
        seq = frame["seq"]
        cmd = frame["cmd"]
        nonce = frame["nonce"]
    except KeyError:
        raise ValueError(_ERROR) from None
    if cls not in CLASSES or cmd not in COMMANDS:
        raise ValueError(_ERROR)
    if isinstance(seq, bool) or not isinstance(seq, int) or not 0 <= seq <= 255:
        raise ValueError(_ERROR)
    nonce = check_nonce(nonce)
    payload = "|".join((cls, str(seq), cmd, nonce))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def evaluate(text, ctx):
    """Walk parse, class, seq, nonce, enforce, replay, digest and settle."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "digest": None,
        "class": None,
        "seq": None,
    }
    if not isinstance(ctx, dict):
        return result
    try:
        frame = parse_frame(text)
        last_seq = ctx["last_seq"]
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "class"
    result["reason"] = "bad_class"
    if frame["class"] not in CLASSES:
        return result
    required = required_class(frame["cmd"])
    result["class"] = required
    result["stage"] = "seq"
    result["reason"] = "bad_seq"
    try:
        seq = check_seq(frame["seq"])
    except ValueError:
        return result
    result["seq"] = seq
    result["stage"] = "nonce"
    result["reason"] = "bad_nonce"
    try:
        nonce = check_nonce(frame["nonce"])
    except ValueError:
        return result
    result["stage"] = "enforce"
    result["reason"] = "weak_class"
    if not enforce(frame["class"], required):
        return result
    result["stage"] = "replay"
    result["reason"] = "replayed"
    try:
        if not accept_seq(last_seq, seq):
            return result
    except (ValueError, TypeError):
        return result
    result["stage"] = "digest"
    result["reason"] = "bad_digest"
    try:
        digest = frame_digest({"class": frame["class"], "seq": seq,
                               "cmd": frame["cmd"], "nonce": nonce})
    except (ValueError, TypeError):
        return result
    result["digest"] = digest
    result["verdict"] = "allow"
    result["stage"] = "settle"
    result["reason"] = ""
    return result
