#!/usr/bin/env python3
"""FIXTURE SMOKE TEST ONLY: the observer and recorder, with no tendcf code.

A pass says the measuring tools notice change, counts and corruption. It says
nothing about how tendcf behaves.
"""

from __future__ import annotations

import hashlib
import json
import plistlib
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True  # keep run artifacts out of the source tree

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lib  # noqa: E402
import observe  # noqa: E402


def main() -> int:
    lib.refuse_root()
    rec = lib.Recorder(
        "fixture-smoke", [HERE / "lib.py", HERE / "observe.py", HERE / "smoke.py"],
        {"environment_class": "fixture smoke test (no tendcf component runs)"},
    )  # fmt: skip
    with lib.Workspace() as ws:
        root = ws.root
        resource, counter = root / "resource", root / "counter.log"
        store, anchor = root / "store", root / "anchor.json"
        store.mkdir()
        state = json.dumps({"approval_seq": -1, "voided": False}).encode()
        (store / "replay-store.v1.json").write_bytes(state)
        anchor.write_text(
            json.dumps({"store_generation": 1, "store_sha256": hashlib.sha256(state).hexdigest()})
        )

        def look() -> dict[str, Any]:
            done = subprocess.run(
                [sys.executable, "-I", "-B", str(HERE / "observe.py"), "--resource", str(resource),
                 "--counter", str(counter), "--store-dir", str(store), "--anchor", str(anchor)],
                capture_output=True, text=True, timeout=60, check=True,
            )  # fmt: skip
            return json.loads(done.stdout)

        rec.scenario("observer", "none")
        rec.check("absent file", False, look()["resources"]["resource"]["exists"])
        unit = root / "unit.plist"
        unit.write_bytes(plistlib.dumps({"Label": "x"}))
        parsed = observe.observe_file(unit)
        rec.check("plist parsed", {"Label": "x"}, parsed.get("plist"))
        unit.write_bytes(b"not a plist")
        rec.check("bad plist reported", True, "plist_error" in observe.observe_file(unit))
        lib.atomic_write(resource, b"one")
        first = look()["resources"]["resource"]
        rec.check("content hash", hashlib.sha256(b"one").hexdigest(), first["sha256"])
        lib.atomic_write(resource, b"one")
        rec.check(
            "same-content rewrite is visible (inode)",
            True, look()["resources"]["resource"]["inode"] != first["inode"],
        )  # fmt: skip
        rec.check("empty counter", 0, look()["reload_counter"]["count"])
        counter.write_text('{"n": 1}\n{"n": 2}\n')
        rec.check("two reloads counted", 2, look()["reload_counter"]["count"])
        resource.chmod(0)
        rec.check("unreadable file reported", True, look()["resources"]["resource"].get("unreadable"))
        rec.check("store digest matches", True, look()["store"]["anchor_digest_matches"])
        (store / "replay-store.v1.json").write_bytes(state + b" ")
        rec.check("tampered store detected", False, look()["store"]["anchor_digest_matches"])

        rec.scenario("workspace-guard", "none")
        other = lib.Workspace()
        (other.root / lib.SENTINEL).unlink()
        rec.check("cleanup refuses without sentinel", True, other.cleanup().startswith("refused"))
        rec.check("directory kept", True, other.root.is_dir())
        other.root.rmdir()
        return rec.finish(ws, None)


if __name__ == "__main__":
    sys.exit(main())
