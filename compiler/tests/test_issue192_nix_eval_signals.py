"""Issue #192: Nix evaluator process-group cleanup, `killpg` EPERM and caller-signal tests.

Every test drives `plugins/frontends/nix/eval.py` through a fast fake
`nix-instantiate` executable (a Python script), never a real Nix install.
"""

from __future__ import annotations

import ctypes
import errno
import json
import os
import select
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


def _collect_exit_status(pid: int, limit: float) -> int | None:
    """`waitpid` status of our (re-parented) child within `limit` seconds, else `None`."""
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return status
        time.sleep(0.05)
    return None


def _retire_child(pid: int) -> None:
    """Kill and reap a child of this process, but only while it is still our unreaped child."""
    try:
        done, _ = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        return  # not ours (or already reaped): never signal a bare pid we do not own
    if done:
        return
    with suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)  # still our unreaped child, so the pid cannot be recycled
    with suppress(ChildProcessError):
        os.waitpid(pid, 0)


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


def _cfg(stub: Path, tmp_path: Path, *, timeout: float, max_stdout: int = 16 * 1024 * 1024) -> dict[str, Any]:
    return {
        "v": 1, "argv": [str(stub)], "env": {"PATH": os.defpath}, "cwd": str(tmp_path),
        "timeout": timeout, "max_stdout": max_stdout, "max_stderr": 256 * 1024,
    }


class _SpyPopen(subprocess.Popen):  # type: ignore[type-arg]
    instances: list[Any] = []

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        type(self).instances.append(self)


def _killpg_spy(monkeypatch: pytest.MonkeyPatch, *, eperm: bool) -> list[bool]:
    """Record, per `killpg`, whether the leader was still unreaped; optionally mimic XNU's EPERM."""
    _SpyPopen.instances = []
    monkeypatch.setattr(nix.subprocess, "Popen", _SpyPopen)
    real_killpg = os.killpg
    unreaped: list[bool] = []

    def spy(pgid: int, sig: int) -> None:
        unreaped.append(_SpyPopen.instances[-1].returncode is None)
        real_killpg(pgid, sig)
        if eperm:
            raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(nix.os, "killpg", spy)
    return unreaped


def test_supervisor_killpg_eperm_does_not_replace_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub, leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    unreaped = _killpg_spy(monkeypatch, eperm=True)
    try:
        header, out = nix._supervise(_cfg(stub, tmp_path, timeout=2.5), None, None)
        assert header["error"] == "timeout" and out == b""
        assert unreaped == [True], "killpg must run once, while the leader is unreaped"
        assert _wait_dead(int(leader_pid.read_text())) and _wait_dead(int(child_pid.read_text()))
    finally:
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))


def test_supervisor_killpg_eperm_does_not_replace_output_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub, leader_pid, child_pid = _sleeper_with_descendant(
        tmp_path, extra='sys.stdout.write("x" * 100000); sys.stdout.flush()'
    )
    unreaped = _killpg_spy(monkeypatch, eperm=True)
    try:
        header, out = nix._supervise(_cfg(stub, tmp_path, timeout=30, max_stdout=1024), None, None)
        assert header["error"] == "output_limit" and header["stream"] == "stdout" and out == b""
        assert unreaped == [True]
        assert _wait_dead(int(leader_pid.read_text())) and _wait_dead(int(child_pid.read_text()))
    finally:
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))


def test_supervisor_never_signals_a_group_after_a_clean_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _fake_nix(tmp_path, 'print("{}")\n')
    unreaped = _killpg_spy(monkeypatch, eperm=True)
    header, out = nix._supervise(_cfg(stub, tmp_path, timeout=30), None, None)
    assert header["error"] is None and header["rc"] == 0 and out.strip() == b"{}"
    assert unreaped == [], "a reaped leader must never be signalled"


@pytest.mark.parametrize("channel", ["control-eof", "wake"])
def test_supervisor_cancel_after_pipes_close_kills_group_before_reap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, channel: str
) -> None:
    """The wait/status boundary: pipes at EOF, leader still running, cancel arrives."""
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
    unreaped = _killpg_spy(monkeypatch, eperm=False)
    ctl_r, ctl_w = os.pipe()
    wake_r, wake_w = os.pipe()

    def cancel() -> None:
        _wait_for(started)
        time.sleep(0.3)  # let the supervisor reach the post-EOF wait
        if channel == "control-eof":
            os.close(ctl_w)
        else:
            os.write(wake_w, b"x")

    threading.Thread(target=cancel, daemon=True).start()
    try:
        header, out = nix._supervise(_cfg(stub, tmp_path, timeout=120), ctl_r, wake_r)
        assert header["error"] == "interrupted" and out == b""
        assert unreaped == [True]
        assert _wait_dead(int(pid_file.read_text()))
    finally:
        for fd in (ctl_r, wake_r, wake_w) + ((ctl_w,) if channel != "control-eof" else ()):
            with suppress(OSError):
                os.close(fd)
        if pid_file.exists():
            _reap_if_alive(int(pid_file.read_text()))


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
    """Signal after the timeout, while the supervisor is being drained: group still dies, signal reaches the caller."""
    site, entry = recipe
    stub, leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    seen: list[int] = []
    previous = signal.signal(signal.SIGTERM, lambda signum, _frame: seen.append(signum))
    real_finish = nix._finish_supervisor

    def finish_with_signal(*args: Any, **kwargs: Any) -> None:
        os.kill(os.getpid(), signal.SIGTERM)  # handler runs here and only records
        real_finish(*args, **kwargs)

    monkeypatch.setattr(nix, "_finish_supervisor", finish_with_signal)
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=3.0)
        assert err.value.code == "nix_eval_timeout", "the original error must survive"
        assert seen == [signal.SIGTERM], "a signal absorbed during cleanup must still reach the caller"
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


def _exit3_stub(tmp_path: Path, *, delay: float = 0.0) -> Path:
    stub = tmp_path / "exit3-nix"
    stub.write_text(
        f"#!{sys.executable}\nimport sys, time\ntime.sleep({delay})\nsys.exit(3)\n", encoding="utf-8"
    )
    stub.chmod(0o700)
    return stub


def _in_worker_thread(fn: Any) -> dict[str, Any]:
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    thread = threading.Thread(target=work)
    thread.start()
    thread.join(60)
    assert not thread.is_alive()
    return box


def _reaper(reaped: list[tuple[int, int]]) -> Any:
    def reaper(_signum: int, _frame: Any) -> None:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if pid == 0:
                return
            reaped.append((pid, status))

    return reaper


@pytest.mark.skipif(not _HAS_SIGCHLD, reason="needs SIGCHLD")
@pytest.mark.parametrize("where", ["main", "worker"])
def test_sigchld_ignored_by_caller_still_reports_the_real_exit_status(
    tmp_path: Path, recipe: tuple[Path, Path], where: str
) -> None:
    """With `SIGCHLD=SIG_IGN` the kernel would discard the status and `Popen` would report 0."""
    site, entry = recipe
    stub = _exit3_stub(tmp_path)

    def run() -> Any:
        return nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=30)

    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        if where == "main":
            with pytest.raises(nix.NixEvalError) as caught:
                run()
            error = caught.value
        else:
            box = _in_worker_thread(run)
            assert "value" not in box
            error = box["error"]
        assert isinstance(error, nix.NixEvalError)
        assert error.code == "nix_eval_failed" and error.returncode == 3
        assert signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGCHLD, previous)


@pytest.mark.skipif(not _HAS_SIGCHLD, reason="needs SIGCHLD")
@pytest.mark.parametrize("where", ["main", "worker"])
def test_caller_sigchld_reaper_cannot_steal_the_child_status(
    tmp_path: Path, recipe: tuple[Path, Path], where: str
) -> None:
    """A real `waitpid(-1)` reaper in the main thread, evaluation in the main or a worker thread."""
    site, entry = recipe
    stub = _exit3_stub(tmp_path, delay=0.3)
    reaped: list[tuple[int, int]] = []
    reaper = _reaper(reaped)

    def run() -> Any:
        return nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=30)

    previous = signal.signal(signal.SIGCHLD, reaper)
    try:
        if where == "main":
            with pytest.raises(nix.NixEvalError) as caught:
                run()
            error = caught.value
        else:
            box = _in_worker_thread(run)  # main thread sits in join(): the reaper runs there
            assert "value" not in box
            error = box["error"]
        assert isinstance(error, nix.NixEvalError)
        assert error.code == "nix_eval_failed"
        assert error.returncode == 3, "the caller's reaper stole the child's exit status"
        assert signal.getsignal(signal.SIGCHLD) is reaper, "the caller's SIGCHLD handler was disturbed"
    finally:
        signal.signal(signal.SIGCHLD, previous)


@pytest.mark.skipif(not _HAS_SIGCHLD, reason="needs SIGCHLD")
@pytest.mark.parametrize("where", ["main", "worker"])
def test_evaluator_never_touches_the_sigchld_disposition(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """Covers a native (`getsignal() is None`) handler: it is neither read-modified nor replaced."""
    site, entry = recipe
    stub = _fake_nix(tmp_path, 'print("{}")\n')
    set_calls: list[int] = []
    real_signal = signal.signal

    def spy_signal(signum: int, handler: Any) -> Any:
        set_calls.append(signum)
        return real_signal(signum, handler)

    monkeypatch.setattr(nix.signal, "signal", spy_signal)
    real_getsignal = signal.getsignal
    reads: list[int] = []

    def native_chld_getsignal(signum: int) -> Any:
        reads.append(signum)
        return None if signum == signal.SIGCHLD else real_getsignal(signum)  # None = native C handler

    monkeypatch.setattr(nix.signal, "getsignal", native_chld_getsignal)

    def run() -> Any:
        return nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=30)

    value = run() if where == "main" else _in_worker_thread(run).get("value")
    assert value == {}
    assert signal.SIGCHLD not in set_calls, "the evaluator changed SIGCHLD"


@pytest.mark.skipif(not _HAS_SIGCHLD, reason="needs SIGCHLD")
def test_output_limit_and_timeout_with_ignored_sigchld_kill_the_whole_group(
    tmp_path: Path, recipe: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real kernel reaping, no mocks: leader and descendant are dead after each cleanup."""
    site, entry = recipe
    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        for mode in ("output-limit", "timeout"):
            work = tmp_path / mode
            work.mkdir()
            extra = 'sys.stdout.write("x" * 100000); sys.stdout.flush()' if mode == "output-limit" else ""
            stub, leader_pid, child_pid = _sleeper_with_descendant(work, extra=extra)
            monkeypatch.setattr(nix, "MAX_STDOUT_BYTES", 1024 if mode == "output-limit" else 16 * 1024 * 1024)
            try:
                with pytest.raises(nix.NixEvalError) as err:
                    nix.eval_nix_file(entry, recipe_dir=site, nix_instantiate=stub, timeout=30 if mode == "output-limit" else 2.5)
                assert err.value.code == ("nix_eval_output_limit" if mode == "output-limit" else "nix_eval_timeout")
                assert _wait_dead(int(leader_pid.read_text())), mode
                assert _wait_dead(int(child_pid.read_text())), mode
            finally:
                if child_pid.exists():
                    _reap_if_alive(int(child_pid.read_text()))
    finally:
        signal.signal(signal.SIGCHLD, previous)


@pytest.mark.parametrize("sig", ["SIGKILL"])
def test_caller_death_cancels_the_supervisor_and_kills_the_group(
    tmp_path: Path, recipe: tuple[Path, Path], sig: str
) -> None:
    """Even `SIGKILL` of the caller (no handler can run) tears the evaluator down via control-pipe EOF."""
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
                              nix_instantiate={str(stub)!r}, timeout=300)
            """
        ),
        encoding="utf-8",
    )
    proc = subprocess.Popen([sys.executable, str(runner)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        leader, child = int(_wait_for(leader_pid)), int(_wait_for(child_pid))
        os.kill(proc.pid, getattr(signal, sig))
        proc.wait(timeout=30)
        assert _wait_dead(leader, 20), "fake nix leader survived the caller's death"
        assert _wait_dead(child, 20), "descendant survived the caller's death"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for stream in (proc.stdout, proc.stderr):
            if stream:
                stream.close()
        for pid_file in (child_pid, leader_pid):
            if pid_file.exists():
                _reap_if_alive(int(pid_file.read_text()))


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


# --- Round 6: parent liveness, non-blocking config upload, strict report validation ---


@pytest.mark.parametrize(
    "report",
    [
        b'{"v": 1, "error": ["bad"], "rc": null, "stream": null, "out_len": 0}\n',
        b'{"v": 1, "error": {"a": 1}, "rc": null, "out_len": 0}\n',
        b'{"v": 1}\n',
        b'{"v": 1, "rc": 0, "out_len": 0}\n',
        b"[]\n",
        b"null\n",
        b'"text"\n',
        b'{"v": 2, "error": null, "rc": 0, "out_len": 0}\n',
        b'{"v": true, "error": null, "rc": 0, "out_len": 0}\n',
        b'{"v": 1, "error": "unknown-reason", "rc": null, "out_len": 0}\n',
        b'{"v": 1, "error": null, "rc": "0", "out_len": 0}\n',
        b'{"v": 1, "error": null, "rc": true, "out_len": 0}\n',
        b'{"v": 1, "error": null, "rc": [0], "out_len": 0}\n',
        b'{"v": 1, "error": null, "rc": 0, "out_len": "0"}\n',
        b'{"v": 1, "error": null, "rc": 0, "out_len": false}\n',
        b'{"v": 1, "error": null, "rc": 0}\n',
        b'{"v": 1, "error": null, "rc": 0, "out_len": 5}\n',
        b'{"v": 1, "error": "output_limit", "rc": null, "stream": ["stdout"], "out_len": 0}\n',
        b'{"v": 1, "error": "output_limit", "rc": null, "stream": "elsewhere", "out_len": 0}\n',
        b'{"v": 1, "error": "bad_config", "rc": null, "out_len": 0}\n',
        b'{"v": 1, "error": null, "rc": null, "out_len": 0}\n',
        b"not json\n",
        b'{"v": 1, "error": null, "rc": 0, "out_len": 0}',  # no newline
        b"\xff\xfe\n",
        b"[" * 100000 + b"\n",
        b"",
    ],
)
def test_malformed_supervisor_reports_fail_closed_with_a_typed_error(report: bytes) -> None:
    with pytest.raises(nix.NixEvalError) as err:
        nix._decode_frame(report, 30.0)
    assert err.value.code == "nix_eval_failed"


def test_wellformed_supervisor_reports_still_decode() -> None:
    assert nix._decode_frame(b'{"v": 1, "error": null, "rc": 0, "stream": null, "out_len": 2}\n{}', 30.0) == b"{}"
    for body, code in (
        ('"error": "timeout", "rc": null', "nix_eval_timeout"),
        ('"error": "interrupted", "rc": null', "nix_eval_interrupted"),
        ('"error": "os_error", "rc": null', "nix_eval_failed"),
        ('"error": null, "rc": 3', "nix_eval_failed"),
        ('"error": "output_limit", "rc": null, "stream": "stderr"', "nix_eval_output_limit"),
    ):
        with pytest.raises(nix.NixEvalError) as err:
            nix._decode_frame(('{"v": 1, ' + body + ', "out_len": 0}\n').encode(), 30.0)
        assert err.value.code == code


def test_supervisor_cancels_when_its_parent_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once the evaluation is running, a changed parent pid (reparenting) cancels it."""
    stub, leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    real_parent = os.getppid()
    monkeypatch.setattr(nix.os, "getppid", lambda: real_parent + 1 if child_pid.exists() and leader_pid.exists() else real_parent)
    cfg = _cfg(stub, tmp_path, timeout=120)
    cfg["parent_pid"] = real_parent
    started = time.monotonic()
    try:
        header, out = nix._supervise(cfg, None, None)
        assert header["error"] == "interrupted" and out == b""
        assert time.monotonic() - started < 30
        assert _wait_dead(int(leader_pid.read_text())) and _wait_dead(int(child_pid.read_text()))
    finally:
        if child_pid.exists():
            _reap_if_alive(int(child_pid.read_text()))


@pytest.mark.parametrize("bad", [None, 0, -1, "1", True, 1.5])
def test_supervisor_requires_a_valid_parent_pid(bad: Any) -> None:
    cfg = {"v": 1, "argv": ["x"], "env": {}, "cwd": "/", "timeout": 1, "max_stdout": 1, "max_stderr": 1}
    if bad is not None:
        cfg["parent_pid"] = bad
    r, w = os.pipe()
    os.write(w, json.dumps(cfg).encode() + b"\n")
    try:
        with pytest.raises(ValueError, match="parent_pid"):
            nix._read_config_line(r, time.monotonic() + 5)
    finally:
        os.close(r)
        os.close(w)


def test_caller_death_with_a_forked_sibling_holding_the_control_pipe_still_cancels(
    tmp_path: Path, recipe: tuple[Path, Path]
) -> None:
    """A surviving fork child keeps the control pipe's write end open, so EOF never comes."""
    site, entry = recipe
    stub, leader_pid, child_pid = _sleeper_with_descendant(tmp_path)
    sibling_pid = tmp_path / "sibling.pid"
    runner = tmp_path / "runner.py"
    runner.write_text(
        textwrap.dedent(
            f"""
            import os, time
            from pathlib import Path
            from tendcf.plugins import load_plugin
            nix = load_plugin("frontend", "nix")
            real_popen = nix.subprocess.Popen

            class ForkingPopen(real_popen):
                def __init__(self, *a, **k):
                    super().__init__(*a, **k)
                    pid = os.fork()
                    if pid == 0:  # sibling: inherits proc.stdin's write end, never closes it
                        time.sleep(120)
                        os._exit(0)
                    Path({str(sibling_pid)!r}).write_text(str(pid))

            nix.subprocess.Popen = ForkingPopen
            nix.eval_nix_file(Path({str(entry)!r}), recipe_dir=Path({str(site)!r}),
                              nix_instantiate={str(stub)!r}, timeout=300)
            """
        ),
        encoding="utf-8",
    )
    proc = subprocess.Popen([sys.executable, str(runner)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sibling = 0
    try:
        leader, child = int(_wait_for(leader_pid)), int(_wait_for(child_pid))
        sibling = int(_wait_for(sibling_pid))
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=30)
        assert _alive(sibling), "the test needs the sibling to outlive the caller and hold the pipe"
        assert _wait_dead(leader, 10), "nix survived: EOF never arrived and no liveness check ran"
        assert _wait_dead(child, 10), "descendant survived the caller's death"
        assert _alive(sibling), "sibling must still be alive when nix is gone"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for pid in (sibling, *(int(f.read_text()) for f in (child_pid, leader_pid) if f.exists())):
            if pid:
                _reap_if_alive(pid)


_ECHO_THEN_STALL = (
    "import sys, time\n"
    "line = sys.stdin.buffer.readline()\n"
    "sys.stdout.buffer.write(line); sys.stdout.buffer.flush()\n"
    "time.sleep(12)\n"
)


def _stalled_supervisor(monkeypatch: pytest.MonkeyPatch, *, echo_hello: bool = True) -> None:
    """A supervisor that never reads its config and never reports (bounded sleep).

    With `echo_hello` it answers the identity handshake first (so the caller has proof
    of identity); without it the stall happens before any proof exists.
    """
    code = _ECHO_THEN_STALL if echo_hello else "import time; time.sleep(12)"
    monkeypatch.setattr(nix, "_supervisor_command", lambda: [sys.executable, "-c", code])
    monkeypatch.setattr(nix, "_SUPERVISOR_GRACE_SECONDS", 1.0)
    _SpyPopen.instances = []
    monkeypatch.setattr(nix.subprocess, "Popen", _SpyPopen)


def _assert_supervisor_gone() -> None:
    (supervisor,) = _SpyPopen.instances
    assert supervisor.returncode is not None, "the stalled supervisor was left alive"
    assert not _alive(supervisor.pid)


_PIDFD_ONLY = pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="Linux pidfd")


@_PIDFD_ONLY
def test_stalled_supervisor_cannot_hold_a_large_config_upload_past_the_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stalled_supervisor(monkeypatch)
    _spy_raw_kills(monkeypatch)
    guard = nix._CallerSignalGuard()
    big_argv = ["x" * (1024 * 1024)]  # far beyond the pipe capacity
    started = time.monotonic()
    with guard.installed():
        with pytest.raises(nix.NixEvalError) as err:
            nix._run_nix_guarded(big_argv, {}, str(tmp_path), 1.5, guard)
    assert err.value.code == "nix_eval_timeout"
    assert time.monotonic() - started < 10, "the blocked upload ignored the deadline"
    _assert_supervisor_gone()
    assert pidfd_sent == [signal.SIGKILL], "the verified pidfd must be what ended the stalled supervisor"


@_PIDFD_ONLY
def test_stalled_supervisor_large_upload_responds_to_a_caller_signal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stalled_supervisor(monkeypatch)
    seen: list[int] = []
    previous = signal.signal(signal.SIGTERM, lambda signum, _frame: seen.append(signum))
    big_argv = ["x" * (1024 * 1024)]
    threading.Timer(0.5, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    started = time.monotonic()
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix._run_nix(big_argv, {}, str(tmp_path), 120.0)
        assert err.value.code == "nix_eval_interrupted"
        assert seen == [signal.SIGTERM]
        assert time.monotonic() - started < 10, "the blocked upload ignored the caller signal"
        _assert_supervisor_gone()
    finally:
        signal.signal(signal.SIGTERM, previous)


pidfd_sent: list[int] = []  # signals sent through a pidfd by the spy below


def _spy_raw_kills(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Record every raw pid signal aimed at a supervisor (`Popen.kill`, `os.kill`, `send_signal`)."""
    sent: list[int] = []
    real_kill = os.kill

    def spy_os_kill(pid: int, sig: int) -> None:
        if sig != 0 and _SpyPopen.instances and pid == _SpyPopen.instances[-1].pid:
            sent.append(pid)
        real_kill(pid, sig)

    real_popen_kill = _SpyPopen.kill

    def spy_popen_kill(self: Any) -> None:
        sent.append(self.pid)
        real_popen_kill(self)

    monkeypatch.setattr(nix.os, "kill", spy_os_kill)
    monkeypatch.setattr(_SpyPopen, "kill", spy_popen_kill)
    if hasattr(signal, "pidfd_send_signal"):
        real_pidfd_send = signal.pidfd_send_signal
        pidfd_sent.clear()

        def spy_pidfd(fd: int, sig: int, *args: Any, **kwargs: Any) -> None:
            pidfd_sent.append(sig)
            real_pidfd_send(fd, sig, *args, **kwargs)

        monkeypatch.setattr(nix.signal, "pidfd_send_signal", spy_pidfd)
    return sent


def _no_pidfd(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any, **_k: Any) -> int:
        raise OSError(errno.ENOSYS, "pidfd_open unavailable")

    monkeypatch.setattr(nix.os, "pidfd_open", refuse, raising=False)


def _cleanup_stalled(supervisor: Any) -> None:
    """Retire a fixture supervisor through its own `Popen` handle, never by bare pid."""
    if supervisor.poll() is None:  # still ours and unreaped: the handle cannot target a recycled pid
        with suppress(OSError):
            supervisor.kill()
    with suppress(Exception):
        supervisor.wait(timeout=5)
    with suppress(Exception):
        supervisor.stdout.close()


@pytest.mark.parametrize("pidfd_absent", [True, False], ids=["no-pidfd-api", "pidfd_open-fails"])
@pytest.mark.parametrize("mode", ["main-sigdfl", "main-sigign", "worker-thread"])
def test_without_a_pidfd_no_pid_signal_of_any_kind_is_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, pidfd_absent: bool
) -> None:
    """No pidfd (macOS, or `pidfd_open` failing): close the control pipe and wait, never signal a pid."""
    _stalled_supervisor(monkeypatch)
    if pidfd_absent:
        monkeypatch.delattr(nix.os, "pidfd_open", raising=False)
    else:
        _no_pidfd(monkeypatch)
    sent = _spy_raw_kills(monkeypatch)
    outcome: list[BaseException | None] = []

    def run() -> None:
        guard = nix._CallerSignalGuard()
        try:
            with guard.installed():
                nix._run_nix_guarded(["x" * (1024 * 1024)], {}, str(tmp_path), 1.5, guard)
            outcome.append(None)
        except BaseException as exc:  # noqa: BLE001 - asserted below
            outcome.append(exc)

    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN) if mode == "main-sigign" else None
    try:
        if mode == "worker-thread":
            thread = threading.Thread(target=run)
            thread.start()
            thread.join(timeout=30)
            assert not thread.is_alive()
        else:
            run()
    finally:
        if previous is not None:
            signal.signal(signal.SIGCHLD, previous)
    try:
        assert isinstance(outcome[0], nix.NixEvalError) and outcome[0].code == "nix_eval_timeout"
        assert sent == [], "a raw pid signal was sent without a pidfd"
        (supervisor,) = _SpyPopen.instances
        assert supervisor.poll() is None, "the stub ignores stdin, so only a signal could have ended it"
    finally:
        for supervisor in _SpyPopen.instances:
            _cleanup_stalled(supervisor)


@pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="Linux pidfd")
def test_a_pidfd_kills_the_stalled_supervisor_even_with_sigchld_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The kernel-verified identity makes the kill safe where a raw pid signal would not be."""
    _stalled_supervisor(monkeypatch)
    sent = _spy_raw_kills(monkeypatch)
    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        guard = nix._CallerSignalGuard()
        with guard.installed():
            with pytest.raises(nix.NixEvalError) as err:
                nix._run_nix_guarded(["x" * (1024 * 1024)], {}, str(tmp_path), 1.5, guard)
        assert err.value.code == "nix_eval_timeout"
        (supervisor,) = _SpyPopen.instances
        assert _wait_dead(supervisor.pid, 5), "the pidfd kill did not take"
        assert sent == [], "a pidfd kill must not fall back to a raw pid signal"
    finally:
        signal.signal(signal.SIGCHLD, previous)
        for supervisor in _SpyPopen.instances:
            _cleanup_stalled(supervisor)


def test_real_supervisor_stdin_is_nonblocking_while_it_waits_for_the_config(tmp_path: Path) -> None:
    """The config read is a non-blocking selector loop: a partial config then silence still ends on EOF."""
    sup = subprocess.Popen(
        nix._supervisor_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, start_new_session=True,
    )
    try:
        sup.stdin.write(b"0123abcd\n" + b'{"v": 1')
        sup.stdin.flush()
        time.sleep(0.5)  # several 0.1 s poll slices pass with the config still incomplete
        assert sup.poll() is None
        sup.stdin.close()
        assert sup.wait(timeout=15) == 0
    finally:
        if sup.poll() is None:
            sup.kill()
            sup.wait()
        sup.stdout.close()


def test_config_reader_makes_the_supervisor_stdin_nonblocking() -> None:
    r, w = os.pipe()
    try:
        assert os.get_blocking(r)
        os.write(w, b'{"v": 1, "parent_pid": %d}\n' % os.getpid())
        nix._read_config_line(r, time.monotonic() + 5.0, os.getppid())
        assert not os.get_blocking(r), "the config pipe must be non-blocking"
    finally:
        os.close(r)
        os.close(w)


def test_real_supervisor_rejects_a_malformed_identity_nonce(tmp_path: Path) -> None:
    for bad in (b"\n", b"NOT-HEX\n", b"a" * 200 + b"\n"):
        sup = subprocess.Popen(
            nix._supervisor_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, start_new_session=True,
        )
        try:
            sup.stdin.write(bad)
            sup.stdin.flush()
            assert sup.wait(timeout=15) == 0
            assert json.loads(sup.stdout.read().split(b"\n", 1)[0])["error"] == "bad_config"
        finally:
            if sup.poll() is None:
                sup.kill()
                sup.wait()
            sup.stdout.close()
            sup.stdin.close()


def test_a_stall_before_the_identity_echo_sends_no_signal_and_honours_the_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No echo means identity is not proved: zero signals, but the deadline still ends the wait."""
    _stalled_supervisor(monkeypatch, echo_hello=False)
    sent = _spy_raw_kills(monkeypatch)
    guard = nix._CallerSignalGuard()
    started = time.monotonic()
    try:
        with guard.installed():
            with pytest.raises(nix.NixEvalError) as err:
                nix._run_nix_guarded(["x" * (1024 * 1024)], {}, str(tmp_path), 1.5, guard)
        assert err.value.code == "nix_eval_timeout"
        assert time.monotonic() - started < 10
        assert sent == [] and pidfd_sent == [], "a signal was sent without proof of identity"
        (supervisor,) = _SpyPopen.instances
        assert supervisor.poll() is None, "nothing may have signalled the stalled supervisor"
    finally:
        for supervisor in _SpyPopen.instances:
            _cleanup_stalled(supervisor)


def test_a_stall_before_the_identity_echo_still_honours_a_caller_signal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stalled_supervisor(monkeypatch, echo_hello=False)
    sent = _spy_raw_kills(monkeypatch)
    seen: list[int] = []
    previous = signal.signal(signal.SIGTERM, lambda signum, _frame: seen.append(signum))
    threading.Timer(0.5, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    started = time.monotonic()
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix._run_nix(["x" * (1024 * 1024)], {}, str(tmp_path), 120.0)
        assert err.value.code == "nix_eval_interrupted"
        assert seen == [signal.SIGTERM]
        assert time.monotonic() - started < 10
        assert sent == [] and pidfd_sent == [], "a signal was sent without proof of identity"
    finally:
        signal.signal(signal.SIGTERM, previous)
        for supervisor in _SpyPopen.instances:
            _cleanup_stalled(supervisor)


def _custom_supervisor(monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    """Replace the supervisor with `code`; the real (15 s) grace period stays in force."""
    monkeypatch.setattr(nix, "_supervisor_command", lambda: [sys.executable, "-c", code])
    _SpyPopen.instances = []
    monkeypatch.setattr(nix.subprocess, "Popen", _SpyPopen)


_FORGED_SUCCESS = (
    "import sys, time\n"
    "sys.stdout.write('{\"v\": 1, \"error\": null, \"rc\": 0, \"stream\": null, \"out_len\": 2}\\n{}')\n"
    "sys.stdout.flush()\n"
    "time.sleep(12)\n"
)
_MISMATCH_THEN_STALL = (
    "import sys, time\n"
    "sys.stdout.write('not-the-nonce\\n'); sys.stdout.flush()\n"
    "time.sleep(12)\n"
)


@pytest.mark.parametrize("code", [_FORGED_SUCCESS, _MISMATCH_THEN_STALL], ids=["forged-success", "mismatch-then-stall"])
def test_a_handshake_mismatch_fails_at_once_and_is_never_decoded_as_a_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    """The first line is not the nonce: no success frame, no signal, no wait for the 15 s grace."""
    _custom_supervisor(monkeypatch, code)
    sent = _spy_raw_kills(monkeypatch)
    started = time.monotonic()
    try:
        with pytest.raises(nix.NixEvalError) as err:
            nix._run_nix(["x"], {}, str(tmp_path), 60.0)
        assert err.value.code == "nix_eval_failed"
        assert "handshake mismatch" in str(err.value)
        assert time.monotonic() - started < 8, "a mismatch must not wait out the supervisor grace"
        assert sent == [] and pidfd_sent == [], "no identity, so no signal"
    finally:
        for supervisor in _SpyPopen.instances:
            _cleanup_stalled(supervisor)


def test_a_supervisor_that_closes_its_report_without_the_echo_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _custom_supervisor(monkeypatch, "import sys; sys.stdin.buffer.readline()")
    with pytest.raises(nix.NixEvalError) as err:
        nix._run_nix(["x"], {}, str(tmp_path), 30.0)
    assert err.value.code == "nix_eval_failed"


def test_a_delivered_config_never_gets_the_supervisor_killed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only an incomplete upload may be killed: a healthy supervisor is cancelled through the pipe."""
    kills: list[int] = []
    monkeypatch.setattr(nix, "_kill_stalled_supervisor", lambda proc, pidfd: kills.append(proc.pid))
    stub = _fake_nix(tmp_path, 'print("{}")\n')
    out = nix._run_nix([str(stub)], {"PATH": os.defpath}, str(tmp_path), 30.0)
    assert bytes(out).strip() == b"{}"
    assert kills == []


def test_real_supervisor_with_a_partial_config_exits_on_eof(tmp_path: Path) -> None:
    """A real supervisor never stalls on an unterminated config: closing stdin ends it."""
    sup = subprocess.Popen(
        nix._supervisor_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, start_new_session=True,
    )
    try:
        sup.stdin.write(b"0123abcd\n" + b'{"v": 1, "argv": ["x"')  # no terminator
        sup.stdin.flush()
        sup.stdin.close()
        assert sup.wait(timeout=15) == 0
        echo, header_line = sup.stdout.read().split(b"\n", 2)[:2]
        assert echo == b"0123abcd", "the supervisor must echo the identity nonce first"
        assert json.loads(header_line)["error"] == "bad_config"
    finally:
        if sup.poll() is None:
            sup.kill()
            sup.wait()
        sup.stdout.close()


@pytest.mark.skipif(sys.platform != "linux", reason="needs F_GETPIPE_SZ, FIONREAD and PR_SET_CHILD_SUBREAPER")
def test_supervisor_report_delivery_cannot_hang_when_the_caller_dies_with_a_sibling_on_the_pipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Big report, nobody reading, a forked sibling keeps the read end open, the caller dies."""
    stub = _fake_nix(tmp_path, 'import sys\nsys.stdout.write("x" * 1000000)\n')  # report > pipe capacity
    sup_pid_file = tmp_path / "supervisor.pid"
    sibling_pid_file = tmp_path / "sibling.pid"
    caller = tmp_path / "caller.py"
    caller.write_text(
        textwrap.dedent(
            f"""
            import fcntl, json, os, struct, subprocess, sys, termios, time
            from pathlib import Path
            from tendcf.plugins import load_plugin
            nix = load_plugin("frontend", "nix")
            cfg = {{"v": 1, "argv": [{str(stub)!r}], "env": {{"PATH": os.defpath}}, "cwd": {str(tmp_path)!r},
                   "timeout": 120, "max_stdout": 16 * 1024 * 1024, "max_stderr": 256 * 1024,
                   "parent_pid": os.getpid()}}
            sup = subprocess.Popen(nix._supervisor_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
            sup.stdin.write(b"feedface\\n" + json.dumps(cfg).encode() + b"\\n")
            sup.stdin.flush()
            pid = os.fork()
            if pid == 0:  # sibling: holds the report pipe's read end (and the control pipe's write end)
                time.sleep(120)
                os._exit(0)
            Path({str(sibling_pid_file)!r}).write_text(str(pid))
            # Readiness, not a sleep: the report pipe holds a full pipe's worth of the report,
            # so the supervisor has begun delivering and its next write cannot complete.
            fd = sup.stdout.fileno()
            if os.read(fd, 9) != b"feedface\\n":  # the identity echo; draining it leaves the pipe empty
                sys.exit(4)
            capacity = fcntl.fcntl(fd, 1032)  # F_GETPIPE_SZ
            end = time.monotonic() + 60
            while time.monotonic() < end:
                queued = struct.unpack("i", fcntl.ioctl(fd, termios.FIONREAD, bytes(4)))[0]
                if queued >= capacity:
                    break
                time.sleep(0.01)
            else:
                sys.exit(3)
            Path({str(sup_pid_file)!r}).write_text(str(sup.pid))
            time.sleep(120)  # never reads the report
            """
        ),
        encoding="utf-8",
    )
    # Become the subreaper so the orphaned supervisor reparents to this test: its real
    # exit status can then be collected (a plain `_wait_dead` would accept a crash).
    libc = ctypes.CDLL(None, use_errno=True)
    prior = ctypes.c_int(0)
    assert libc.prctl(37, ctypes.byref(prior), 0, 0, 0) == 0, "PR_GET_CHILD_SUBREAPER"
    try:  # outer: the prior subreaper setting is restored even if the inner cleanup raises
        assert libc.prctl(36, 1, 0, 0, 0) == 0, "PR_SET_CHILD_SUBREAPER"
        proc: subprocess.Popen[bytes] | None = None
        sibling = supervisor = 0
        try:
            proc = subprocess.Popen(
                [sys.executable, str(caller)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            sibling = int(_wait_for(sibling_pid_file))
            supervisor = int(_wait_for(sup_pid_file))  # written only once the report pipe is full
            assert _alive(supervisor), "the supervisor must still be waiting to deliver its report"
            proc.kill()
            proc.wait(timeout=30)
            status = _collect_exit_status(supervisor, 10)
            assert status is not None, "the supervisor hung writing a report nobody will read"
            supervisor = 0  # collected: its pid is retired and must never be signalled again
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"unclean supervisor exit: {status:#x}"
            assert _alive(sibling), "the sibling must outlive the caller and keep the pipe open"
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait()
            for pid in (supervisor, sibling):
                if pid:
                    _retire_child(pid)
    finally:
        restore_rc = libc.prctl(36, prior.value, 0, 0, 0)
        assert restore_rc == 0, "restoring PR_SET_CHILD_SUBREAPER failed"


def test_report_delivery_helper_exits_cleanly_when_the_reader_never_reads_and_the_parent_goes_away(
    tmp_path: Path,
) -> None:
    """Portable (Linux and macOS): a >pipe-capacity report, a reader that never reads, parent exit.

    The helper runs the supervisor's real `_write_report` with stdout on a pipe whose
    read end this test keeps open (standing in for the surviving sibling). Readiness is
    the pipe becoming readable; the parent's disappearance is then simulated through
    `os.getppid` and the helper's own exit status (owned `Popen`) must be 0.
    """
    flag = tmp_path / "parent-gone"
    helper = tmp_path / "helper.py"
    helper.write_text(
        textwrap.dedent(
            f"""
            import os, time
            from pathlib import Path
            from tendcf.plugins import load_plugin
            nix = load_plugin("frontend", "nix")
            real_parent = os.getppid()
            os.getppid = lambda: 1 if Path({str(flag)!r}).exists() else real_parent
            nix._write_report(1, b"x" * 1000000, real_parent, time.monotonic() + 120)
            """
        ),
        encoding="utf-8",
    )
    proc = subprocess.Popen([sys.executable, str(helper)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        ready, _, _ = select.select([proc.stdout], [], [], 15.0)
        assert ready, "the helper never began delivering its report"
        time.sleep(0.3)  # let it fill the pipe; correctness rests on the assertions below
        assert proc.poll() is None, "a report larger than the pipe cannot have been delivered to a non-reader"
        flag.write_text("gone")
        assert proc.wait(timeout=10) == 0, "the helper must exit cleanly once its parent is gone"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()
