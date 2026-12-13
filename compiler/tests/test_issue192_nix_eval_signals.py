"""Issue #192: Nix evaluator process-group cleanup, `killpg` EPERM and caller-signal tests.

Every test drives `plugins/frontends/nix/eval.py` through a fast fake
`nix-instantiate` executable (a Python script), never a real Nix install.
"""

from __future__ import annotations

import errno
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest

from tendcf.plugins import load_plugin

nix = load_plugin("frontend", "nix")

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX process groups and signals"
)


def _alive(pid: int) -> bool:
    """True while `pid` is a live (non-zombie) process."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
            state = fh.read().rsplit(")", 1)[1].split()[0]
    except OSError:
        return True
    return state != "Z"


def _wait_dead(pid: int, limit: float = 10.0) -> bool:
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.05)
    return not _alive(pid)


def _wait_for(path: Path, limit: float = 15.0) -> str:
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        if path.exists() and path.read_text(encoding="utf-8").strip():
            return path.read_text(encoding="utf-8").strip()
        time.sleep(0.02)
    raise AssertionError(f"{path} was not written within {limit}s")


@pytest.fixture
def recipe(tmp_path: Path) -> tuple[Path, Path]:
    site = tmp_path / "site"
    site.mkdir()
    entry = site / "site.nix"
    entry.write_text("{}\n", encoding="utf-8")
    return site, entry


def _fake_nix(tmp_path: Path, body: str) -> Path:
    stub = tmp_path / "fake-nix-instantiate"
    stub.write_text(f"#!{sys.executable}\n{textwrap.dedent(body)}", encoding="utf-8")
    stub.chmod(0o700)
    return stub


def _sleeper_with_descendant(tmp_path: Path, *, extra: str = "") -> tuple[Path, Path, Path]:
    """A fake nix that spawns a sleeping descendant and records both pids."""
    leader_pid = tmp_path / "leader.pid"
    child_pid = tmp_path / "child.pid"
    stub = _fake_nix(
        tmp_path,
        f"""
        import os, subprocess, sys, time
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
        open({str(child_pid)!r} + ".tmp", "w").write(str(child.pid))
        os.rename({str(child_pid)!r} + ".tmp", {str(child_pid)!r})
        open({str(leader_pid)!r} + ".tmp", "w").write(str(os.getpid()))
        os.rename({str(leader_pid)!r} + ".tmp", {str(leader_pid)!r})
        {extra}
        time.sleep(300)
        """,
    )
    return stub, leader_pid, child_pid


def _reap_if_alive(*pids: int) -> None:
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def test_timeout_reports_nix_eval_timeout_and_kills_descendants(
    tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    site, entry = recipe
    stub, leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    started = time.monotonic()
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=3.0)
        assert err.value.code == "nix_eval_timeout"
        assert time.monotonic() - started < 30
        leader, child = int(leader_pid.read_text()), int(child_pid.read_text())
        assert _wait_dead(leader), "fake nix leader survived the timeout"
        assert _wait_dead(child), "descendant in the nix process group survived the timeout"
    finally:
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))


def _killpg_always_eperm(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Make `os.killpg` kill for real, then raise macOS' zombie-only-group `EPERM`."""
    real_killpg = os.killpg
    calls: list[int] = []

    def fake_killpg(pgid: int, sig: int) -> None:
        calls.append(pgid)
        real_killpg(pgid, sig)
        raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(nix.os, "killpg", fake_killpg)
    return calls


def test_killpg_eperm_does_not_replace_nix_eval_timeout(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    site, entry = recipe
    stub, _leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    calls = _killpg_always_eperm(monkeypatch)
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=2.5)
        assert err.value.code == "nix_eval_timeout"
        assert calls, "the process-group cleanup never ran"
    finally:
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))


def test_killpg_eperm_does_not_replace_nix_eval_output_limit(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    site, entry = recipe
    monkeypatch.setattr(nix, "MAX_STDOUT_BYTES", 1024)
    stub, _leader_pid, child_pid = _sleeper_with_descendant(
        tmp_path, extra='sys.stdout.write("x" * 100000); sys.stdout.flush()'
    )
    calls = _killpg_always_eperm(monkeypatch)
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=30.0)
        assert err.value.code == "nix_eval_output_limit"
        assert calls
    finally:
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))


def test_killpg_eperm_on_successful_run_is_not_an_error(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    site, entry = recipe
    stub = _fake_nix(tmp_path, 'print("{}")\n')
    # A clean exit reaps the leader first, so no killpg is attempted at all.
    calls = _killpg_always_eperm(monkeypatch)
    assert nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=30.0) == {}
    assert not calls, "a reaped leader must never trigger killpg"


def test_handlers_restored_after_normal_and_failed_runs(
    tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    site, entry = recipe
    before = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
    ok = _fake_nix(tmp_path, 'print("{}")\n')
    assert nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=ok) == {}
    assert {s: signal.getsignal(s) for s in before} == before
    bad = tmp_path / "bad-nix"
    bad.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(3)\n", encoding="utf-8")
    bad.chmod(0o700)
    with pytest.raises(nix.NixEvalError) as err:
        nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=bad)
    assert err.value.code == "nix_eval_failed"
    assert {s: signal.getsignal(s) for s in before} == before


def test_non_main_thread_runs_without_installing_handlers(
    tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    site, entry = recipe
    stub = _fake_nix(tmp_path, 'print("{\\"a\\": 1}")\n')
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["value"] = nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    thread = threading.Thread(target=work)
    thread.start()
    thread.join(30)
    assert "error" not in box, box.get("error")
    assert box["value"] == {"a": 1}


@pytest.mark.parametrize("signame", ["SIGTERM", "SIGHUP"])
def test_caller_signal_kills_child_process_group_and_reaches_caller_default(
    tmp_path: Path, recipe: tuple[Path, Path], signame: str
) -> None:
    """`SIGTERM`/`SIGHUP` sent to the caller (not its group) must not orphan the evaluator."""
    site, entry = recipe
    stub, leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    runner = tmp_path / "runner.py"
    runner.write_text(
        textwrap.dedent(
            f"""
            from pathlib import Path
            from tendcf.plugins import load_plugin
            nix = load_plugin("frontend", "nix")
            nix.eval_nix_file(Path({str(entry)!r}), recipe_dir=Path({str(site)!r}),
                              nix_instantiate={str(stub)!r}, timeout=120)
            """
        ),
        encoding="utf-8",
    )
    proc = subprocess.Popen([sys.executable, str(runner)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        leader, child = int(_wait_for(leader_pid)), int(_wait_for(child_pid))
        assert _alive(leader) and _alive(child)
        # Signal only the caller's pid: the nix child sits in its own session.
        os.kill(proc.pid, getattr(signal, signame))
        try:
            rc = proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise AssertionError("evaluator caller ignored the signal") from None
        assert rc == -getattr(signal, signame), "caller did not terminate by the delivered signal"
        assert _wait_dead(leader), "fake nix leader survived the caller signal"
        assert _wait_dead(child), "descendant survived the caller signal"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for stream in (proc.stdout, proc.stderr):
            if stream:
                stream.close()
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))
        if leader_pid.exists():
            _reap_if_alive(int(leader_pid.read_text()))


def test_caller_signal_honours_existing_handler_and_fails_closed(
    tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    site, entry = recipe
    stub, leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    seen: list[int] = []

    def caller_handler(signum: int, _frame: Any) -> None:
        seen.append(signum)

    previous = signal.signal(signal.SIGTERM, caller_handler)

    def deliver() -> None:
        _wait_for(leader_pid)  # published after child.pid: both pids exist before we signal
        os.kill(os.getpid(), signal.SIGTERM)

    sender = threading.Thread(target=deliver, daemon=True)
    sender.start()
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=120)
        assert err.value.code == "nix_eval_interrupted"
        assert seen == [signal.SIGTERM], "the caller's own handler must still see the signal"
        assert signal.getsignal(signal.SIGTERM) is caller_handler, "handler not restored"
        assert _wait_dead(int(leader_pid.read_text()))
        assert _wait_dead(int(child_pid.read_text()))
    finally:
        signal.signal(signal.SIGTERM, previous)
        sender.join(5)
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))


def test_handler_only_records_and_never_signals_a_process_group(monkeypatch: pytest.MonkeyPatch) -> None:
    """The handler must not own any kill: a reap could have freed the group id already."""
    calls: list[int] = []
    monkeypatch.setattr(nix.os, "killpg", lambda pgid, sig: calls.append(pgid))
    guard = nix._CallerSignalGuard()
    guard._handler(signal.SIGTERM, None)
    guard._handler(signal.SIGHUP, None)
    guard._handler(signal.SIGTERM, None)  # duplicate: kept once
    assert guard.received == [signal.SIGTERM, signal.SIGHUP]
    assert not calls
    with pytest.raises(nix._CallerSignal) as caught:
        guard.check()
    assert caught.value.signum == signal.SIGTERM


class _SpyPopen(subprocess.Popen):  # type: ignore[type-arg]
    instances: list[Any] = []

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        type(self).instances.append(self)


def _spy_killpg(monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """Record, per `killpg`, whether the leader was still unreaped at that moment."""
    _SpyPopen.instances = []
    monkeypatch.setattr(nix.subprocess, "Popen", _SpyPopen)
    real_killpg = os.killpg
    unreaped: list[bool] = []

    def spy(pgid: int, sig: int) -> None:
        unreaped.append(_SpyPopen.instances[-1].returncode is None)
        real_killpg(pgid, sig)

    monkeypatch.setattr(nix.os, "killpg", spy)
    return unreaped


def test_killpg_runs_only_before_reap_on_timeout_and_never_after_a_clean_exit(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    site, entry = recipe
    unreaped = _spy_killpg(monkeypatch)
    ok = _fake_nix(tmp_path, 'print("{}")\n')
    assert nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=ok) == {}
    assert unreaped == [], "a reaped leader must never be signalled"

    stub, _leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=2.5)
        assert err.value.code == "nix_eval_timeout"
        assert unreaped == [True], "killpg must run exactly once, before the leader is reaped"
    finally:
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))


def test_signal_while_waiting_after_pipes_close_kills_group_before_reap(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wait/status-publication boundary: pipes at EOF, leader still running, signal arrives."""
    site, entry = recipe
    started = tmp_path / "started"
    pid_file = tmp_path / "leader.pid"
    stub = _fake_nix(
        tmp_path,
        f"""
        import os, time
        os.close(1)
        os.close(2)
        open({str(pid_file)!r}, "w").write(str(os.getpid()))
        open({str(started)!r}, "w").write("1")
        time.sleep(300)
        """,
    )
    unreaped = _spy_killpg(monkeypatch)
    seen: list[int] = []
    previous = signal.signal(signal.SIGTERM, lambda signum, _frame: seen.append(signum))

    def deliver() -> None:
        _wait_for(started)
        time.sleep(0.3)  # let the loop reach the post-EOF wait
        os.kill(os.getpid(), signal.SIGTERM)

    sender = threading.Thread(target=deliver, daemon=True)
    sender.start()
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=120)
        assert err.value.code == "nix_eval_interrupted"
        assert seen == [signal.SIGTERM]
        assert unreaped == [True]
        assert _wait_dead(int(pid_file.read_text()))
    finally:
        signal.signal(signal.SIGTERM, previous)
        sender.join(5)
        if pid_file.exists():
            _reap_if_alive(int(pid_file.read_text()))


def test_two_distinct_caller_signals_are_both_replayed_in_order(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    site, entry = recipe
    seen: list[int] = []
    prev_hup = signal.signal(signal.SIGHUP, lambda signum, _frame: seen.append(signum))
    prev_term = signal.signal(signal.SIGTERM, lambda signum, _frame: seen.append(signum))

    def guarded(argv: Any, env: Any, cwd: Any, timeout: Any, guard: Any) -> Any:
        guard._handler(signal.SIGHUP, None)
        guard._handler(signal.SIGTERM, None)
        guard._handler(signal.SIGHUP, None)
        guard.check()

    monkeypatch.setattr(nix, "_run_nix_guarded", guarded)
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=_fake_nix(tmp_path, "pass\n"))
        assert err.value.code == "nix_eval_interrupted"
        assert seen == [signal.SIGHUP, signal.SIGTERM], "the second distinct signal must not be dropped"
    finally:
        signal.signal(signal.SIGHUP, prev_hup)
        signal.signal(signal.SIGTERM, prev_term)


def test_already_signalled_guard_never_spawns_the_child(tmp_path: Path) -> None:
    ran = tmp_path / "ran"
    stub = _fake_nix(tmp_path, f"open({str(ran)!r}, 'w').close()\n")
    guard = nix._CallerSignalGuard()
    guard.received = [signal.SIGTERM]
    with pytest.raises(nix._CallerSignal):
        nix._run_nix_guarded([str(stub)], {}, str(tmp_path), 30.0, guard)
    assert not ran.exists()


def test_signal_during_timeout_cleanup_is_not_lost_and_does_not_hang(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Signal after `TimeoutExpired`, inside the `finally:` kill: group still dies, signal reaches the caller."""
    site, entry = recipe
    stub, leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    seen: list[int] = []
    previous = signal.signal(signal.SIGTERM, lambda signum, _frame: seen.append(signum))
    real_killpg = os.killpg
    fired: list[bool] = []

    def killpg_with_signal(pgid: int, sig: int) -> None:
        if not fired:
            fired.append(True)
            os.kill(os.getpid(), signal.SIGTERM)  # handler runs here, guard disarmed
        real_killpg(pgid, sig)

    monkeypatch.setattr(nix.os, "killpg", killpg_with_signal)
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=3.0)
        assert err.value.code == "nix_eval_timeout", "the original error must survive"
        assert seen == [signal.SIGTERM], "a signal absorbed while disarmed must still reach the caller"
        assert _wait_dead(int(leader_pid.read_text()))
        assert _wait_dead(int(child_pid.read_text()))
    finally:
        signal.signal(signal.SIGTERM, previous)
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))


def test_ignored_sighup_is_left_ignored_and_does_not_abort_evaluation(
    tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    """`nohup` semantics: a caller that ignores SIGHUP keeps ignoring it and the evaluation completes."""
    site, entry = recipe
    started = tmp_path / "started"
    stub = _fake_nix(
        tmp_path,
        f"""
        import time
        open({str(started)!r}, "w").write("1")
        time.sleep(1.5)
        print("{{}}")
        """,
    )
    previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)

    def deliver() -> None:
        _wait_for(started)
        os.kill(os.getpid(), signal.SIGHUP)

    sender = threading.Thread(target=deliver, daemon=True)
    sender.start()
    try:
        assert nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=60) == {}
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, previous)
        sender.join(5)


def test_signal_recorded_before_handler_restore_is_forwarded_on_normal_return(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A signal recorded after a successful run (before restore) still reaches the caller's disposition."""
    site, entry = recipe
    stub = _fake_nix(tmp_path, 'print("{}")\n')
    seen: list[int] = []
    previous = signal.signal(signal.SIGHUP, lambda signum, _frame: seen.append(signum))
    real_guarded = nix._run_nix_guarded

    def guarded_then_signal(argv: Any, env: Any, cwd: Any, timeout: Any, guard: Any) -> Any:
        out = real_guarded(argv, env, cwd, timeout, guard)
        guard.received.append(signal.SIGHUP)  # as if it landed between disarm and restore
        return out

    monkeypatch.setattr(nix, "_run_nix_guarded", guarded_then_signal)
    try:
        assert nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub) == {}
        assert seen == [signal.SIGHUP]
    finally:
        signal.signal(signal.SIGHUP, previous)


# --- Round 4: exclusive reap ownership, wake-pipe descriptor ownership, replay under a raising handler ---

_HAS_SIGCHLD = hasattr(signal, "SIGCHLD")


@pytest.mark.skipif(not _HAS_SIGCHLD, reason="needs SIGCHLD")
def test_sigchld_ignored_by_caller_still_reports_the_real_exit_status(
    tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    """With `SIGCHLD=SIG_IGN` the kernel would discard the status and `Popen` would report 0."""
    site, entry = recipe
    stub = tmp_path / "exit3-nix"
    stub.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(3)\n", encoding="utf-8")
    stub.chmod(0o700)
    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=30)
        assert err.value.code == "nix_eval_failed"
        assert err.value.returncode == 3
        assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN, "caller disposition not restored"
    finally:
        signal.signal(signal.SIGCHLD, previous)


@pytest.mark.skipif(not _HAS_SIGCHLD, reason="needs SIGCHLD")
def test_caller_sigchld_reaper_cannot_steal_the_child_status(
    tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    site, entry = recipe
    stub = tmp_path / "slow-exit3-nix"
    stub.write_text(
        f"#!{sys.executable}\nimport sys, time\ntime.sleep(0.3)\nsys.exit(3)\n", encoding="utf-8"
    )
    stub.chmod(0o700)
    reaped: list[tuple[int, int]] = []

    def reaper(_signum: int, _frame: Any) -> None:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if pid == 0:
                return
            reaped.append((pid, status))

    previous = signal.signal(signal.SIGCHLD, reaper)
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=30)
        assert err.value.code == "nix_eval_failed"
        assert err.value.returncode == 3, "the caller's reaper stole the child's exit status"
        assert not reaped, "the caller's SIGCHLD handler ran while the evaluator owned the child"
        assert signal.getsignal(signal.SIGCHLD) is reaper, "caller handler not restored"
    finally:
        signal.signal(signal.SIGCHLD, previous)


@pytest.mark.skipif(not _HAS_SIGCHLD, reason="needs SIGCHLD")
def test_output_limit_with_ignored_sigchld_never_signals_a_stale_group(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Buffered output after the leader exited: the zombie keeps the group id reserved."""
    site, entry = recipe
    monkeypatch.setattr(nix, "MAX_STDOUT_BYTES", 1024)
    stub = _fake_nix(tmp_path, 'import sys\nsys.stdout.write("x" * 200000)\n')
    unreaped = _spy_killpg(monkeypatch)
    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=30)
        assert err.value.code == "nix_eval_output_limit"
        assert all(unreaped), "killpg ran after the leader had already been reaped"
    finally:
        signal.signal(signal.SIGCHLD, previous)


@pytest.mark.skipif(not _HAS_SIGCHLD, reason="needs SIGCHLD")
def test_ignored_sigchld_off_the_main_thread_fails_closed(
    tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    site, entry = recipe
    stub = _fake_nix(tmp_path, 'print("{}")\n')
    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["value"] = nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    try:
        thread = threading.Thread(target=work)
        thread.start()
        thread.join(30)
    finally:
        signal.signal(signal.SIGCHLD, previous)
    assert "value" not in box
    assert isinstance(box["error"], nix.NixEvalError)
    assert box["error"].code == "nix_eval_failed"


def _fd_closed(fd: int) -> bool:
    try:
        os.fstat(fd)
    except OSError as exc:
        return exc.errno == errno.EBADF
    return False


@pytest.mark.parametrize("failing_call", [1, 2])
def test_wake_pipe_descriptors_are_closed_when_set_blocking_fails(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, failing_call: int
) -> None:
    site, entry = recipe
    ran = tmp_path / "ran"
    stub = _fake_nix(tmp_path, f"open({str(ran)!r}, 'w').close()\nprint('{{}}')\n")
    real_pipe, real_set_blocking = os.pipe, os.set_blocking
    made: list[tuple[int, int]] = []
    calls: list[int] = []

    def spy_pipe() -> tuple[int, int]:
        pair = real_pipe()
        made.append(pair)
        return pair

    def failing_set_blocking(fd: int, blocking: bool) -> None:
        calls.append(fd)
        if len(calls) == failing_call:
            raise OSError(errno.EMFILE, "injected")
        real_set_blocking(fd, blocking)

    monkeypatch.setattr(nix.os, "pipe", spy_pipe)
    monkeypatch.setattr(nix.os, "set_blocking", failing_set_blocking)
    before = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub)
        assert err.value.code == "nix_eval_failed", "must fail closed, not run with cancellation disabled"
        assert len(made) == 1
        read_fd, write_fd = made[0]
        assert _fd_closed(read_fd) and _fd_closed(write_fd), "wake pipe descriptor leaked"
        assert not ran.exists(), "the evaluator must not start without signal handling"
        assert {s: signal.getsignal(s) for s in before} == before
    finally:
        for fd in made[0] if made else ():
            with suppress(OSError):
                os.close(fd)


def test_replay_continues_after_a_restored_handler_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    site, entry = recipe
    seen: list[int] = []

    def raising(signum: int, _frame: Any) -> None:
        seen.append(signum)
        raise RuntimeError("application handler failed")

    prev_hup = signal.signal(signal.SIGHUP, raising)
    prev_term = signal.signal(signal.SIGTERM, lambda signum, _frame: seen.append(signum))

    def guarded(argv: Any, env: Any, cwd: Any, timeout: Any, guard: Any) -> Any:
        guard._handler(signal.SIGHUP, None)
        guard._handler(signal.SIGTERM, None)
        guard.check()

    monkeypatch.setattr(nix, "_run_nix_guarded", guarded)
    try:
        with pytest.raises(RuntimeError, match="application handler failed"):
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=_fake_nix(tmp_path, "pass\n"))
        assert seen == [signal.SIGHUP, signal.SIGTERM], "a queued signal was dropped"
    finally:
        signal.signal(signal.SIGHUP, prev_hup)
        signal.signal(signal.SIGTERM, prev_term)


def test_replay_continues_to_a_terminating_signal_after_a_raising_handler(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    """Mocked delivery: the first redelivery raises; the queued second one must still be issued."""
    site, entry = recipe
    delivered: list[int] = []

    def fake_raise_signal(signum: int) -> None:
        delivered.append(signum)
        if len(delivered) == 1:
            raise RuntimeError("first handler raised")

    def guarded(argv: Any, env: Any, cwd: Any, timeout: Any, guard: Any) -> Any:
        guard._handler(signal.SIGHUP, None)
        guard._handler(signal.SIGTERM, None)
        guard.check()

    monkeypatch.setattr(nix, "_run_nix_guarded", guarded)
    monkeypatch.setattr(nix.signal, "raise_signal", fake_raise_signal)
    with pytest.raises(RuntimeError, match="first handler raised"):
        nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=_fake_nix(tmp_path, "pass\n"))
    assert delivered == [signal.SIGHUP, signal.SIGTERM]
