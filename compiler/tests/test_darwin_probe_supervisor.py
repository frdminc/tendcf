"""The probe supervisor's ownership rules, driven by a synthetic operating-system layer.

Nothing here starts a process, reaps one or signals a process group: every exceptional
path (a wait status that is lost, an exit seen or not seen before the reap, a timeout, an
overflow) runs against `FakeHost`, which records what the supervisor asked of the OS and
answers from a script. A numeric group id in these tests is a made-up number that no call
ever reaches.
"""

from __future__ import annotations

import base64
import os
import time
from types import SimpleNamespace

import pytest

from tendcf import _probe_supervisor as sv

FAKE_PID = 424242
ARGV = ["/usr/bin/true"]


class FakeChild:
    def __init__(self, pid, out, err):
        self.pid = pid
        self.stdout, self.stderr = out, err
        self.returncode = None


class FakeHost:
    """Scripted answers; `events` is everything the supervisor asked of the (absent) OS."""

    def __init__(self, *, waitid=True, out=b"", err=b"", hold_open=False, states=(), nohang=(), wait=(), spawn_error=None):
        self.has_waitid = waitid
        self.out, self.err, self.hold_open = out, err, hold_open
        self.states, self.nohang, self.wait = list(states), list(nohang), list(wait)
        self.spawn_error = spawn_error
        self.events = []
        self._fds = []

    def spawn(self, argv, env):
        if self.spawn_error:
            raise self.spawn_error
        self.events.append("spawn")
        ends = []
        for payload in (self.out, self.err):
            r, w = os.pipe()
            os.write(w, payload)  # the tests keep payloads below the pipe buffer, except the overflow one
            if not self.hold_open:
                os.close(w)
            else:
                self._fds.append(w)
            ends.append(os.fdopen(r, "rb", buffering=0))
        return FakeChild(FAKE_PID, *ends)

    @staticmethod
    def _next(script, default):
        item = script.pop(0) if script else default
        if isinstance(item, BaseException):
            raise item
        return item

    def exited_unreaped(self, pid):
        assert pid == FAKE_PID
        return self._next(self.states, False)

    def reap_nohang(self, pid):
        assert pid == FAKE_PID
        status = self._next(self.nohang, None)
        if status is not None:
            self.events.append("reap")
        return status

    def reap_wait(self, pid):
        assert pid == FAKE_PID
        status = self._next(self.wait, 0)
        self.events.append("reap")
        return status

    def kill_group(self, pgid):
        self.events.append(("kill", pgid))  # recorded, never sent

    def close(self):
        for fd in self._fds:
            os.close(fd)


@pytest.fixture
def host_factory():
    made = []

    def make(**kw):
        h = FakeHost(**kw)
        made.append(h)
        return h

    yield make
    for h in made:
        h.close()


def cfg(timeout=0.4, **over):
    """A config whose absolute monotonic deadline is `timeout` seconds from now (negative: already past)."""
    base = {"argv": ARGV, "env": {"LC_ALL": "C"}, "deadline": time.monotonic() + timeout, "max_output": 1000}
    base.update(over)
    return base


def decode(rec):
    return base64.b64decode(rec["out"]), base64.b64decode(rec["err"])


# the normal paths

def test_exit_seen_unreaped_sweeps_the_group_then_reaps_and_reports_the_status(host_factory):
    h = host_factory(waitid=True, out=b"hello", err=b"warn", states=[True], wait=[7 << 8])
    rec = sv.run(cfg(), h)
    assert rec["error"] is None and rec["rc"] == 7 and decode(rec) == (b"hello", b"warn")
    assert h.events == ["spawn", ("kill", FAKE_PID), "reap"]  # swept while the exit is still unreaped


def test_without_waitid_an_exit_is_reaped_by_the_check_and_nothing_is_signalled(host_factory):
    h = host_factory(waitid=False, out=b"x", nohang=[0])
    rec = sv.run(cfg(), h)
    assert rec["error"] is None and rec["rc"] == 0 and decode(rec) == (b"x", b"")
    assert h.events == ["spawn", "reap"]  # no group number is signalled once the leader is reaped


def test_a_signal_death_is_a_negative_exit_code(host_factory):
    h = host_factory(waitid=False, nohang=[9])  # raw wait status: killed by SIGKILL
    assert sv.run(cfg(), h)["rc"] == -9


# a lost status: never exit 0, never a signal

@pytest.mark.parametrize("waitid", [True, False])
def test_a_lost_status_at_the_exit_check_is_reaped_elsewhere_and_nothing_is_signalled(host_factory, waitid):
    script = {"states": [ChildProcessError(10, "No child processes")]} if waitid else {"nohang": [ChildProcessError(10, "No child processes")]}
    h = host_factory(waitid=waitid, out=b"looks fine", **script)
    rec = sv.run(cfg(), h)
    assert rec["error"] == "reaped-elsewhere" and rec["rc"] is None and decode(rec) == (b"", b"")
    assert h.events == ["spawn"]  # no kill, no reap: the number may belong to an unrelated group now


def test_a_status_lost_between_the_sweep_and_the_reap_is_reaped_elsewhere(host_factory):
    h = host_factory(waitid=True, states=[True], wait=[ChildProcessError(10, "No child processes")])
    rec = sv.run(cfg(), h)
    assert rec["error"] == "reaped-elsewhere" and rec["rc"] is None
    assert h.events == ["spawn", ("kill", FAKE_PID)]  # the one signal was sent while the leader was provably unreaped


def test_a_lost_status_at_a_timeout_sends_no_signal_and_leaves_no_bytes(host_factory):
    # waitid peeks before it signals, so a loss is seen first; the fallback cannot peek, and its abort is
    # tested below (a loss it sees at the exit check is `test_a_lost_status_at_the_exit_check...`)
    h = host_factory(waitid=True, out=b"partial", hold_open=True, states=[ChildProcessError(10, "No child processes")])
    rec = sv.run(cfg(timeout=0.2), h)
    assert rec["error"] == "timeout" and rec["rc"] is None and decode(rec) == (b"", b"")
    assert h.events == ["spawn"]


# timeouts and caps, with the leader still ours to signal

def test_a_timeout_kills_the_group_while_it_is_unreaped_then_reaps(host_factory):
    h = host_factory(waitid=True, out=b"partial", hold_open=True, states=[False, False, False], wait=[9])
    rec = sv.run(cfg(timeout=0.2), h)
    assert rec["error"] == "timeout" and decode(rec) == (b"", b"")  # captured bytes are dropped
    assert h.events == ["spawn", ("kill", FAKE_PID), "reap"]


# the 3.11/3.12 fallback (no waitid): an abort must not poll first, because a poll would consume an
# exit that already happened and the helpers holding the pipes would escape the sweep

@pytest.mark.parametrize("why", ["timeout", "overflow"])
def test_a_fallback_abort_with_an_exited_unreaped_leader_still_sweeps_the_group(host_factory, why):
    # the leader has already exited (its wait status is waiting) but helpers keep both pipes open
    nohang = [5 << 8, 5 << 8]  # a poll WOULD report the exit; it must never be asked
    if why == "timeout":
        h = host_factory(waitid=False, out=b"partial", hold_open=True, nohang=nohang, wait=[5 << 8])
        rec = sv.run(cfg(timeout=0.2), h)
        assert rec["error"] == "timeout"
    else:
        h = host_factory(waitid=False, out=b"a" * 900, err=b"b" * 900, hold_open=True, nohang=nohang, wait=[5 << 8])
        rec = sv.run(cfg(max_output=500), h)
        assert rec["error"] == "output-too-large"
    assert decode(rec) == (b"", b"") and rec["rc"] is None
    assert h.events == ["spawn", ("kill", FAKE_PID), "reap"]  # signalled first, then the status is consumed
    assert h.nohang == nohang  # never polled, so never consumed before the signal


@pytest.mark.parametrize("why", ["timeout", "overflow"])
def test_a_fallback_abort_after_a_lost_status_was_observed_sends_no_signal(host_factory, why):
    # the status was observed lost (ECHILD) before the abort: the number may name an unrelated group
    h = host_factory(waitid=False, out=b"a" * 900, hold_open=True, nohang=[ChildProcessError(10, "No child processes")])
    probe = sv.Probe(h, FakeChild(FAKE_PID, None, None))
    assert probe.state() == "gone"
    assert probe.kill_group() is False and probe.reap() is False
    assert h.events == []


@pytest.mark.parametrize("why", ["timeout", "overflow"])
def test_a_fallback_abort_whose_wait_is_lost_after_the_signal_sends_nothing_further(host_factory, why):
    err = ChildProcessError(10, "No child processes")
    if why == "timeout":
        h = host_factory(waitid=False, out=b"partial", hold_open=True, wait=[err])
        rec = sv.run(cfg(timeout=0.2), h)
    else:
        h = host_factory(waitid=False, out=b"a" * 900, hold_open=True, wait=[err])
        rec = sv.run(cfg(max_output=500), h)
    assert rec["error"] in ("timeout", "output-too-large") and rec["rc"] is None
    assert h.events == ["spawn", ("kill", FAKE_PID)]  # one signal while it was provably unreaped; none after the loss


# one absolute deadline: a late start runs nothing; a late exit is killed at the same instant

def test_a_late_start_spawns_nothing_and_reports_a_timeout(host_factory):
    h = host_factory(out=b"never")
    rec = sv.run(cfg(timeout=-0.5), h)  # the instant already passed before the supervisor read its config
    assert rec["error"] == "timeout" and rec["rc"] is None and decode(rec) == (b"", b"")
    assert h.events == []  # not even a spawn


def test_a_late_exit_is_killed_at_the_deadline_that_was_fixed_before_the_start(host_factory):
    h = host_factory(waitid=True, out=b"partial", hold_open=True, states=[False] * 1000, wait=[9])
    t0 = time.monotonic()
    rec = sv.run(cfg(timeout=0.3), h)
    assert rec["error"] == "timeout" and h.events == ["spawn", ("kill", FAKE_PID), "reap"]
    assert time.monotonic() - t0 < 1.0  # no fresh clock was started after the spawn


def test_a_leader_that_never_exits_after_its_pipes_close_times_out(host_factory):
    h = host_factory(waitid=True, states=[False] * 1000, wait=[9])
    rec = sv.run(cfg(timeout=0.2), h)
    assert rec["error"] == "timeout"
    assert h.events == ["spawn", ("kill", FAKE_PID), "reap"]


@pytest.mark.parametrize("waitid", [True, False])
def test_an_exit_after_eof_and_the_deadline_times_out_without_consuming_status_first(host_factory, monkeypatch, waitid):
    now = 100.0

    def sleep(seconds):
        nonlocal now
        now += seconds

    # Both pipes start at EOF. The leader is initially running, and would report a successful
    # exit at the next poll, after 100.003. Its deadline is 100.002.
    host = host_factory(waitid=waitid, out=b"partial", states=[False, True], nohang=[None, 0])
    monkeypatch.setattr(sv, "time", SimpleNamespace(monotonic=lambda: now, sleep=sleep))
    rec = sv.run(cfg(deadline=100.002), host)
    assert now >= 100.003
    assert rec["error"] == "timeout" and rec["rc"] is None and decode(rec) == (b"", b"")
    assert host.events == ["spawn", ("kill", FAKE_PID), "reap"]
    if not waitid:
        assert host.nohang == [0]


@pytest.mark.parametrize("waitid", [True, False])
def test_an_exit_observation_that_crosses_the_deadline_cannot_return_success(host_factory, monkeypatch, waitid):
    now = 100.0
    host = host_factory(waitid=waitid, states=[True], nohang=[0])
    observe = host.exited_unreaped if waitid else host.reap_nohang

    def late_observation(pid):
        nonlocal now
        now = 100.003
        return observe(pid)

    monkeypatch.setattr(host, "exited_unreaped" if waitid else "reap_nohang", late_observation)
    monkeypatch.setattr(sv, "time", SimpleNamespace(monotonic=lambda: now))
    rec = sv.run(cfg(deadline=100.002), host)
    assert rec["error"] == "timeout" and rec["rc"] is None and decode(rec) == (b"", b"")
    expected = ["spawn", ("kill", FAKE_PID), "reap"] if waitid else ["spawn", "reap"]
    assert host.events == expected


def test_overflow_kills_and_drops_everything(host_factory):
    h = host_factory(waitid=True, out=b"a" * 900, err=b"b" * 900, hold_open=True, states=[False], wait=[9])
    rec = sv.run(cfg(max_output=500), h)
    assert rec["error"] == "output-too-large" and decode(rec) == (b"", b"")
    assert h.events == ["spawn", ("kill", FAKE_PID), "reap"]


# the Probe object itself

def test_nothing_is_signalled_after_the_status_is_in_hand(host_factory):
    h = host_factory(waitid=False, nohang=[0])
    probe = sv.Probe(h, FakeChild(FAKE_PID, None, None))
    assert probe.state() == "reaped" and probe.kill_group() is False and probe.reap() is True
    assert h.events == ["reap"]


def test_a_gone_leader_is_never_signalled_even_if_asked_again(host_factory):
    h = host_factory(waitid=True, states=[ChildProcessError(10, "x")])
    probe = sv.Probe(h, FakeChild(FAKE_PID, None, None))
    assert probe.state() == "gone"
    assert probe.kill_group() is False and probe.reap() is False and probe.state() == "gone"
    assert h.events == []


# configuration and startup

@pytest.mark.parametrize("bad", [
    None, [], {"argv": ARGV}, cfg(argv=[]), cfg(argv=["relative"]), cfg(argv=[1]), cfg(argv=["/x\x00"]),
    cfg(env=[]), cfg(env={"A=B": "x"}), cfg(env={"A": 1}), cfg(timeout=10_000), cfg(deadline=True),
    cfg(deadline="1"), cfg(deadline=float("nan")), cfg(deadline=float("inf")), cfg(deadline=float("-inf")),
    cfg(deadline=None), {k: v for k, v in cfg().items() if k != "deadline"},
    {**cfg(), "timeout": 1.0}, cfg(max_output=0), cfg(max_output=sv.MAX_OUTPUT_LIMIT + 1), cfg(max_output=True), {**cfg(), "extra": 1},
])
def test_a_bad_config_starts_nothing(host_factory, bad):
    h = host_factory()
    rec = sv.run(bad, h)
    assert rec["error"] == "bad-config" and rec["rc"] is None and h.events == []


@pytest.mark.parametrize("seconds", [60.0, 60.5, 61.0])
def test_the_supervisor_allows_at_most_sixty_seconds_remaining(host_factory, monkeypatch, seconds):
    start = 100.00001
    monkeypatch.setattr(sv, "time", SimpleNamespace(monotonic=lambda: start + 0.000001))
    host = host_factory(waitid=False, nohang=[0])
    rec = sv.run(cfg(deadline=start + seconds), host)
    if seconds == 60.0:
        assert rec["error"] is None and rec["rc"] == 0
    else:
        assert rec["error"] == "bad-config" and not host.events


def test_a_spawn_failure_is_os_error(host_factory):
    h = host_factory(spawn_error=FileNotFoundError("gone"))
    assert sv.run(cfg(), h)["error"] == "os-error"


def test_the_status_record_is_ascii_json_with_a_fixed_shape(host_factory):
    h = host_factory(waitid=False, out="é".encode(), nohang=[0])
    rec = sv.run(cfg(), h)
    assert set(rec) == {"v", "error", "rc", "out", "err"} and rec["v"] == sv.PROTOCOL_VERSION
    assert decode(rec)[0] == "é".encode()
