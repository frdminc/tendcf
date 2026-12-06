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


def cfg(**over):
    base = {"argv": ARGV, "env": {"LC_ALL": "C"}, "timeout": 0.4, "max_output": 1000}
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


@pytest.mark.parametrize("waitid", [True, False])
def test_a_lost_status_at_a_timeout_sends_no_signal_and_leaves_no_bytes(host_factory, waitid):
    script = {"states": [ChildProcessError(10, "No child processes")]} if waitid else {"nohang": [ChildProcessError(10, "No child processes")]}
    h = host_factory(waitid=waitid, out=b"partial", hold_open=True, **script)
    rec = sv.run(cfg(timeout=0.2), h)
    assert rec["error"] == "timeout" and rec["rc"] is None and decode(rec) == (b"", b"")
    assert h.events == ["spawn"]


# timeouts and caps, with the leader still ours to signal

def test_a_timeout_kills_the_group_while_it_is_unreaped_then_reaps(host_factory):
    h = host_factory(waitid=True, out=b"partial", hold_open=True, states=[False, False, False], wait=[9])
    rec = sv.run(cfg(timeout=0.2), h)
    assert rec["error"] == "timeout" and decode(rec) == (b"", b"")  # captured bytes are dropped
    assert h.events == ["spawn", ("kill", FAKE_PID), "reap"]


def test_a_timeout_without_waitid_checks_by_polling_and_kills_only_a_running_leader(host_factory):
    h = host_factory(waitid=False, hold_open=True, nohang=[None, None], wait=[9])
    rec = sv.run(cfg(timeout=0.2), h)
    assert rec["error"] == "timeout"
    assert h.events == ["spawn", ("kill", FAKE_PID), "reap"]


def test_a_leader_that_never_exits_after_its_pipes_close_times_out(host_factory):
    h = host_factory(waitid=True, states=[False] * 1000, wait=[9])
    rec = sv.run(cfg(timeout=0.2), h)
    assert rec["error"] == "timeout"
    assert h.events == ["spawn", ("kill", FAKE_PID), "reap"]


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
    cfg(env=[]), cfg(env={"A=B": "x"}), cfg(env={"A": 1}), cfg(timeout=0), cfg(timeout=61), cfg(timeout=True),
    cfg(timeout="1"), cfg(max_output=0), cfg(max_output=sv.MAX_OUTPUT_LIMIT + 1), cfg(max_output=True), {**cfg(), "extra": 1},
])
def test_a_bad_config_starts_nothing(host_factory, bad):
    h = host_factory()
    rec = sv.run(bad, h)
    assert rec["error"] == "bad-config" and rec["rc"] is None and h.events == []


def test_a_spawn_failure_is_os_error(host_factory):
    h = host_factory(spawn_error=FileNotFoundError("gone"))
    assert sv.run(cfg(), h)["error"] == "os-error"


def test_the_status_record_is_ascii_json_with_a_fixed_shape(host_factory):
    h = host_factory(waitid=False, out="é".encode(), nohang=[0])
    rec = sv.run(cfg(), h)
    assert set(rec) == {"v", "error", "rc", "out", "err"} and rec["v"] == sv.PROTOCOL_VERSION
    assert decode(rec)[0] == "é".encode()
