"""Public smoke tests for Z-Wave S2 frame handling."""

from __future__ import annotations

import hashlib

import pytest

from zwave_s2 import (
    accept_seq,
    check_nonce,
    check_seq,
    class_rank,
    enforce,
    evaluate,
    frame_digest,
    parse_frame,
    required_class,
)

NONCE = "0011223344556677"


def frame(cls="access", seq="7", cmd="door_lock", nonce=NONCE):
    return ("class=" + cls + "; seq=" + seq + "; cmd=" + cmd + "; nonce=" + nonce)


def digest(cls="access", seq=7, cmd="door_lock", nonce=NONCE):
    payload = "|".join((cls, str(seq), cmd, nonce))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def held(stage, reason, cls=None, seq=None, digest=None):
    return {
        "verdict": "none",
        "stage": stage,
        "reason": reason,
        "digest": digest,
        "class": cls,
        "seq": seq,
    }


def test_frame_parses_four_fields_strictly() -> None:
    parsed = parse_frame(frame(cls="ACCESS", cmd="DOOR_LOCK"))
    assert parsed["class"] == "access"
    assert parsed["cmd"] == "door_lock"
    assert parsed["seq"] == "7"
    assert parsed["nonce"] == NONCE
    with pytest.raises(ValueError):
        parse_frame(frame() + "; seq=8")
    with pytest.raises(ValueError):
        parse_frame(frame() + "; note=1")
    with pytest.raises(ValueError):
        parse_frame(frame(cmd="reboot"))
    with pytest.raises(ValueError):
        parse_frame("class=access; seq=7; cmd=door_lock")


def test_sequence_and_nonce_are_canonical() -> None:
    assert check_seq("0") == 0
    assert check_seq("255") == 255
    assert check_nonce(NONCE.upper()) == NONCE
    for bad in ("007", "256", "-1", "1e1", " 7"):
        with pytest.raises(ValueError):
            check_seq(bad)
    for bad in (NONCE[:15], NONCE + "0", "z" * 16):
        with pytest.raises(ValueError):
            check_nonce(bad)


def test_class_mapping_and_enforcement() -> None:
    assert required_class("door_lock") == "access"
    assert required_class("firmware_update") == "access"
    assert required_class("basic_set") == "authenticated"
    assert required_class("battery_get") == "unauthorized"
    assert class_rank("access") == 3
    assert class_rank("authenticated") == 2
    assert enforce("access", "access") is True
    assert enforce("authenticated", "access") is False
    assert enforce("access", "unauthorized") is True
    with pytest.raises(ValueError):
        required_class("reboot")


def test_replay_window_and_digest_binding() -> None:
    assert accept_seq(10, 11) is True
    assert accept_seq(10, 10) is False
    assert accept_seq(255, 0) is True
    assert accept_seq(0, 127) is True
    assert accept_seq(0, 128) is False
    assert accept_seq(10, 200) is False
    access = {"class": "access", "seq": 7, "cmd": "door_lock", "nonce": NONCE}
    authenticated = dict(access, **{"class": "authenticated"})
    assert frame_digest(access) == digest()
    assert frame_digest(authenticated) != digest()
    assert frame_digest(authenticated) == digest(cls="authenticated")


def test_pipeline_allow_weak_and_replay() -> None:
    assert evaluate(frame(), {"last_seq": 6}) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "digest": digest(),
        "class": "access",
        "seq": 7,
    }
    assert evaluate(frame(cls="authenticated"), {"last_seq": 6}) == held(
        "enforce", "weak_class", "access", 7)
    assert evaluate(frame(), {"last_seq": 7}) == held(
        "replay", "replayed", "access", 7)
    assert evaluate(frame(seq="007"), {"last_seq": 6}) == held(
        "seq", "bad_seq", "access")