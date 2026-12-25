# SPDX-License-Identifier: GPL-3.0-only OR MPL-2.0
# Copyright (C) 2026 Henri David (hdavid), Optimist (github.com/w0ts/optimist)
(
    "tools/fm1_remote.py wifi command parsing: tune's letters and the bounded explicit TKIP opt-in. "
    "Test with tunable letters abc/g and security tkip on/off; arbitrary values are rejected. "
    "Run from tests/wifi/run.sh."
)
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
fm1_remote = importlib.import_module("fm1_remote")    # (the tool's own module, its directory on the path first)

FAILS = 0


def check(ok: bool, what: str) -> None:
    global FAILS
    if not ok:
        FAILS += 1
        print("FAIL:", what)


check(fm1_remote.WIFI_OP["security"] == 13, "security op 13")
check(fm1_remote.security_value(["tkip", "on"]) == 1, "security on value")
check(fm1_remote.security_value(["tkip", "off"]) == 0, "security off value")


class FakeRemote:
    def __init__(self):
        self.sent = []

    def sysex(self, frame):
        self.sent.append(frame)

    def frames(self, head, secs, until=None):
        return []


for args in (["wifi", "security", "tkip", "on"],
             ["wifi", "security", "tkip", "off", "wifi", "status"]):
    words = args[3:]
    remote = FakeRemote()
    fm1_remote.FM1.run(remote, args)
    expected = [fm1_remote.LW + [fm1_remote.WIFI_OP["security"], int(words[0] == "on")]]
    if len(args) > 4:
        expected.append(fm1_remote.LW + [fm1_remote.WIFI_OP["status"]])
    check(remote.sent == expected, "security command encoding and exact argument consumption")
for bad in (["wifi", "security", "ccmp", "on"], ["wifi", "security", "tkip"], ["wifi", "security", "tkip", "enable"]):
    try:
        fm1_remote.security_value(bad[2:])
        check(False, f"{bad!r} refused")
    except SystemExit:
        pass
check(fm1_remote.tune_mask("abcf") == 15, "abcf = 15")
check(fm1_remote.tune_mask("fa") == 9, "fa = 9")
check(fm1_remote.tune_mask("bb") == 2, "a letter twice counts once")
check(fm1_remote.tune_mask("none") == 0, "none = 0")
for bad in ("", "x", "abcd"):
    try:
        fm1_remote.tune_mask(bad)
        check(False, f"{bad!r} refused")
    except SystemExit:
        pass
print("remote_tune:", "ok" if not FAILS else f"{FAILS} failed")
sys.exit(FAILS)
