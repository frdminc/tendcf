#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["rfc8785"]
# ///
r"""Project a goal file into `host_specific.json` — the reference projector.

The mapping this implements was decided in
`docs/architecture/projector-reconciliation-2026-08-16.md`, whose P-1..P-7
are the specification and whose §8 golden is the oracle. Nothing here is a
design decision; where a choice looks arbitrary the reason is in that
document, cited by clause.

WHY THIS FILE EXISTS AT ALL. The projector runs device-side, after
approval. tendcf-agent is Android-only and written in Kotlin; on Linux and
macOS this file is promoted to `tendcf-validate`, the command a host runs
before cf-agent reads `host_specific.json` (architecture-DEFINITIVE-v3.md
D45, operator 2026-11-02). Neither exists yet and this repo is
contract-only, so §13's "CI invokes the agent's own projector" runs this
file. It is the normative implementation: on Linux and macOS it is the
device code itself, and the Android agent's Kotlin port must reproduce it
byte-for-byte (R22). That port is the second implementation site, a real
cost carried knowingly: two implementations can drift.
`examples/host_specific.json` is the shared oracle, and drift is exactly
what a byte comparison catches.

WHAT PROJECTS, AND WHY SO LITTLE. `supervision`'s `service` and `interlock`
entries, and nothing else — not `device-trust`, not `unit-writer`, not
`unit-package` (schema v5: detector data, who may write units, never actuated),
not `coverage`, not `host`, not `schema_version` (P-1). The filter is structural:
it keys on domain class and kind, positions whose vocabularies are closed and
disjoint in `goal-file.schema.json`, never on an entry's values. That
distinction is R21's tripwire, and N-1 makes it mechanical.

The exclusion of `device-trust` is not tidiness. On CFEngine 3.27.1 every
projected byte lands at `data:variables.<key>` (E-1), readable by every
bundle and dumped by `cf-promises --show-vars`; projecting the trust domain
would publish the advisor public key, the consent tier, the agent binary pin
and the policy-tree digest into the mutation engine's readable namespace,
creating a second read path for the one region
`goal-file.schema.json:232` reserves to the validator and agent.

WHY CONTAINERS AND NOT FLAT KEYS. Measurement, not taste (P-2). A dotted flat
key is parsed as a scope path — `com.tendcf.caddy.main` would install as
scope `com` (E-3) — and entry ids are reverse-DNS by construction, so this is
every service rather than a corner case. Booleans and integers also survive
typed only inside a container (E-4); flat, `keep_alive: true` and
`expect_exit: 0` would silently stringify. Ids are copied verbatim, never
canonified: the id is the promiser and the launchd label, and rewriting it
would be a second spelling of identity.

WHY TOMBSTONES STAY PUT. An entry with `state: "absent"` sits in its kind
container like any other entry, with its `state` copied (P-3, C-1). There
is no parallel absent-list and nothing is dropped for being absent: dropping
it would mean "stop managing" where the goal file says "converge to absent",
which in a comprehensive domain leaves a removal with no actuated path. The
`.cf` policy renders the negative promise from `state` at evaluation time;
the projector does not branch on it.

WHY THE BYTES ARE THE CONTRACT. Output is `rfc8785.dumps` — JCS, RFC 8785 —
with no trailing newline (P-6.1, P-6.2), matching `examples/goal-file.json`'s
§13 exemption from the newline-at-EOF convention. `json.dumps(sort_keys=True)`
is not a substitute: it agrees on member order and on nothing else. `project()`
is a pure function of the goal-file document — no clock, no environment, no
filesystem, no subprocess — so two runs over identical input are identical
bytes (N-11), which is the only reason a golden can be an oracle.

`validate_projection()` is the other half, and it is deliberately NOT a
checker for what this projector produces. It takes arbitrary projection bytes
and enforces the reconciliation's N-series against them, which is what makes
those negatives testable by hand-written bad projections that no projector
would ever emit. `project()` runs it over its own output before returning, so
a mapping bug becomes a refusal rather than a file on a device.

Two limits of that checker, stated here rather than discovered later:

  - N-5 is enforced as "no container but the two, and nothing spelled like a
    digest in either key or value position". Measured against the corpus's own
    five device-trust bodies, that catches three: `advisor-key` (digest in the
    key), `agent` and `policy-tree` (digest in the value). It does NOT catch
    `trust-policy`, whose body is `{"local_yes_required": true, "state":
    "present", "tier": "consented"}` — no digest anywhere, and nothing in
    those bytes distinguishes it from a legal service body without the schema,
    which a projection does not carry — nor `supervisor`, whose body
    `{"name": "launchd", "state": "present"}` carries no digest either. Three
    of five, stated as a number
    because the earlier wording said only "trust in a value is not caught" and
    that understated it to one of four (F7).
  - N-9 is enforced by id shape, and shape only catches what no goal file
    could spell. Interlock ids are kebab, so canonification (`_`) is visible;
    the service-id pattern admits `_`, so a canonified service id is NOT
    visible in projection bytes alone. The lint closes that half by checking
    the corpus goal file's ids round-trip through `project()`.

The id patterns below restate `goal-file.schema.json`'s, which is a second
spelling and is accepted as one: a projection carries no schema and no goal
file, and an on-device checker will not have either. The restatement is
narrow (two patterns and two lengths) and drift in it can only make the
checker weaker than the schema, never stricter than the goal file it came
from. That weakness was real and not hypothetical: the patterns were first
written with `$`, which in Python also matches before a trailing newline
while JSON Schema's ECMA-262 `$` does not, so an id ending in `\n` passed
(F5). Fixed to `\Z` and fixtured three times over, once per pattern, since
a revert of any one of them alone is otherwise invisible.

Run it:  tools/projector.py examples/goal-file.json
         tools/projector.py --check examples/host_specific.json
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import io
import json
import math
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any, Mapping, NamedTuple

try:
    import rfc8785 as _rfc8785
except ModuleNotFoundError:
    _rfc8785 = None  # type: ignore[assignment]


_V11_CONTRACT_CACHE: Any | None = None
V11_EMBEDDED_TRUST_LITERAL_RE = re.compile(r"(?:ed25519|sha256):[0-9a-f]{64}", re.IGNORECASE)


def _get_v11_contract() -> Any:
    """Lazily load sibling `v11_contract.py` ONLY when Schema v11 projection/checking is invoked.

    Standalone v9 installs (Linux tarball, Darwin `tendcf-install.sh`, State 1 VM)
    ship `projector.py` alone and MUST never fail at import time (PR #159 Astra H1 / Fable H1).
    """
    global _V11_CONTRACT_CACHE
    if _V11_CONTRACT_CACHE is not None:
        return _V11_CONTRACT_CACHE
    mod_name = "_tendcf_v11_contract"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        _V11_CONTRACT_CACHE = existing
        return existing
    v11_path = Path(__file__).resolve().with_name("v11_contract.py")
    if not v11_path.is_file():
        raise RuntimeError(f"v11_contract.py not found alongside projector.py at {v11_path}")
    spec = importlib.util.spec_from_file_location(mod_name, v11_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load v11_contract module at {v11_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(mod_name, None)
        raise
    _V11_CONTRACT_CACHE = mod
    return mod


# Pure-stdlib RFC 8785 (JCS) serializer fallback for bare target hosts that
# ship stdlib python3 without uv or third-party rfc8785 (issue #53).
# When `import rfc8785` succeeds (dev / CI / uv run), `_jcs_dumps` delegates
# directly to `rfc8785.dumps`. Both paths enforce identical RFC 8785 §3.2.2–
# §3.2.3 rules (IEEE-754 safe integer bounds, ES6 number serialization,
# lowercase \u00xx control escapes, lone-surrogate rejection, UTF-16BE key sort).
#
# Attribution: `_jcs_write_float` and `_JCS_ESCAPE_MAP` are adapted from the
# `rfc8785` Python package and Andrew Rundgren's `cyberphone/json-canonicalization`
# reference implementation (Apache License, Version 2.0).
_JCS_INT_MAX = 2**53 - 1
_JCS_INT_MIN = -(2**53) + 1
_JCS_ESCAPE_RE = re.compile(r'[\x00-\x1f\\"]')
_JCS_ESCAPE_MAP: dict[str, str] = {
    "\\": "\\\\",
    '"': '\\"',
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}
for _cp in range(0x20):
    _JCS_ESCAPE_MAP.setdefault(chr(_cp), f"\\u{_cp:04x}")


def _jcs_write_str(s: str, sink: io.BytesIO) -> None:
    """Serialize a JSON string per RFC 8785 §3.2.2.2."""
    sink.write(b'"')
    escaped = _JCS_ESCAPE_RE.sub(lambda m: _JCS_ESCAPE_MAP[m.group(0)], s)
    try:
        sink.write(escaped.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("input contains lone surrogate or non-UTF-8 codepoints") from exc
    sink.write(b'"')


def _jcs_write_float(f: float, sink: io.BytesIO) -> None:
    """Serialize a finite IEEE-754 float per ES6 / RFC 8785 §3.2.2.3."""
    if math.isnan(f) or math.isinf(f):
        raise ValueError(f"{f} is not representable in JCS")
    if f == 0:
        sink.write(b"0")
        return
    if f < 0:
        sink.write(b"-")
        _jcs_write_float(-f, sink)
        return

    stringified = str(f)
    exponent_str = ""
    exponent_value = 0
    q = stringified.find("e")
    if q > 0:
        exponent_str = stringified[q:]
        if exponent_str[2:3] == "0":
            exponent_str = exponent_str[:2] + exponent_str[3:]
        stringified = stringified[:q]
        exponent_value = int(exponent_str[1:])

    first = stringified
    dot = ""
    last = ""
    q = stringified.find(".")
    if q > 0:
        dot = "."
        first = stringified[:q]
        last = stringified[q + 1 :]

    if last == "0":
        dot = ""
        last = ""

    if 0 < exponent_value < 21:
        first += last
        last = ""
        dot = ""
        exponent_str = ""
        q = exponent_value - len(first)
        while q >= 0:
            q -= 1
            first += "0"
    elif -7 < exponent_value < 0:
        last = first + last
        first = "0"
        dot = "."
        exponent_str = ""
        q = exponent_value
        while q < -1:
            q += 1
            last = "0" + last

    sink.write(f"{first}{dot}{last}{exponent_str}".encode("ascii"))


def _jcs_write_value(obj: Any, sink: io.BytesIO) -> None:
    if obj is None:
        sink.write(b"null")
    elif isinstance(obj, bool):
        sink.write(b"true" if bool(obj) else b"false")
    elif isinstance(obj, int):
        n = int(obj)
        if n < _JCS_INT_MIN or n > _JCS_INT_MAX:
            raise ValueError(f"{n} exceeds safe integer domain for JSON floats")
        sink.write(str(n).encode("ascii"))
    elif isinstance(obj, str):
        _jcs_write_str(obj, sink)
    elif isinstance(obj, float):
        _jcs_write_float(float(obj), sink)
    elif isinstance(obj, (list, tuple)):
        if not obj:
            sink.write(b"[]")
            return
        sink.write(b"[")
        for idx, elem in enumerate(obj):
            if idx > 0:
                sink.write(b",")
            _jcs_write_value(elem, sink)
        sink.write(b"]")
    elif isinstance(obj, dict):
        if not obj:
            sink.write(b"{}")
            return
        keyed: list[tuple[bytes, str, Any]] = []
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("object keys must be strings")
            try:
                sort_key = k.encode("utf-16-be")
            except UnicodeEncodeError as exc:
                raise ValueError("object key contains lone surrogate or non-UTF-8 codepoints") from exc
            keyed.append((sort_key, k, v))
        keyed.sort(key=lambda item: item[0])
        sink.write(b"{")
        for idx, (_, key, value) in enumerate(keyed):
            if idx > 0:
                sink.write(b",")
            _jcs_write_str(key, sink)
            sink.write(b":")
            _jcs_write_value(value, sink)
        sink.write(b"}")
    else:
        raise ValueError(f"unsupported type for JCS: {type(obj).__name__}")


def _stdlib_jcs_dumps(obj: Any) -> bytes:
    """Pure-stdlib RFC 8785 JCS serializer returning canonical UTF-8 bytes."""
    sink = io.BytesIO()
    _jcs_write_value(obj, sink)
    return sink.getvalue()


def _jcs_dumps(obj: Any) -> bytes:
    """Serialize `obj` to RFC 8785 JCS bytes (prefer `rfc8785`, else stdlib fallback)."""
    if _rfc8785 is not None:
        return _rfc8785.dumps(obj)
    return _stdlib_jcs_dumps(obj)

# P-1: the one domain and the two kinds that project. A future kind decides
# whether it projects at schema-authoring time, in the open, by editing this
# tuple — that editorial surface is the accepted price of not shipping an
# interpreter (reconciliation §1).
PROJECTING_DOMAIN = "supervision"
PROJECTING_KINDS = ("service", "interlock")
V11_USER_PROJECTING_KINDS = ("file", "symlink")
V11_PROJECTING_KINDS = PROJECTING_KINDS + V11_USER_PROJECTING_KINDS
V11_SYMLINK_TARGET_KINDS = frozenset({"tree", "dev_path"})

# P-2: the only synthesised token in the output. The kind is lowercased with
# `-` -> `_` as convention ONLY: hyphens are legal in a `vars` key on 3.27.1
# and expand correctly (R23). The rule is vacuous today — neither projecting
# kind has a hyphen — and exists so a future hyphenated kind does not have to
# relitigate it. Do not re-derive a mechanical justification for it.
CONTAINER_PREFIX = "tendcf_"

# E-9: `HOST_SPECIFIC_DATA_MAX_SIZE` in libpromises/cmdb.c:38. A file past it
# is truncated on read and then fails to parse — a hard load failure, not a
# warning, and not per-key.
MAX_PROJECTION_BYTES = 5 * 1024 * 1024

# E-5: one of these anywhere in `vars` fails the ENTIRE CMDB load, not merely
# the key carrying it (var_expressions.h:90-97, cmdb.c:182). That is why N-3
# is a refusal and not a lint style rule.
EXPANSION_SEQUENCES = ("$(", "${", "@(", "@{")

# The two rule classes this module's checker can emit. `tools/schema_lint.py`
# imports them, so the vocabulary has one spelling: the byte class is what is
# measurable without understanding the mapping (canonical form, parse,
# size), the other is the mapping's own invariants.
RULE_PROJECTION = "projection"
RULE_PROJECTION_BYTES = "projection bytes"

# Restated from goal-file.schema.json — see the module docstring's last
# paragraph for why that is deliberate here and nowhere else.
#
# `\Z`, NOT `$`. JSON Schema `pattern` is ECMA-262, where `$` without the `m`
# flag matches end-of-input and nothing else; Python's `$` also matches just
# before a final `\n`. F5: that difference made N-9 evadable — an interlock id
# "caddy-config-valid\n", a promiser and launchd label no goal file can spell,
# was accepted. `\Z` is the faithful restatement of the schema's `$`.
ENTRY_ID_PATTERNS = {
    "service": re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]*\Z"),
    "interlock": re.compile(r"^[a-z0-9][a-z0-9-]*\Z"),
}
ENTRY_ID_MAX_LENGTH = {"service": 128, "interlock": 64}

# common.schema.json's env_map: key and value are both secretspec key NAMES.
# A value outside this class is a resolved secret, which is the whole of N-4.
# `\Z` for the same reason as above, and it matters more here: `$` admitted a
# value ending in a newline, which is a value and not a name.
SECRETSPEC_NAME = re.compile(r"^[A-Z][A-Z0-9_]*\Z")

# device-trust's ids and digests: an `ed25519:` advisor-key id, a `sha256:`
# digest. A key spelled this way in a projection is trust content that
# reached `vars` (N-5).
TRUST_SHAPED_KEY = re.compile(r"^(ed25519|sha256):")

# F7: key position alone caught ONE of the corpus's then four device-trust bodies
# (five since schema v4; still one: supervisor's body has no digest).
# Only `advisor-key` puts its digest in the key; `agent` and `policy-tree`
# use the key `"sha256"` with the digest in the VALUE, so the agent binary pin
# projected with zero findings. Values are held to the schema's own digest
# patterns (goal-file.schema.json host pattern and $defs/sha256) rather than to the key rule's bare
# prefix: a projection key is a variable name and nothing legitimate is named
# `sha256:…`, whereas a value is free text where a prefix alone is weak
# evidence. Restating the full pattern keeps this from being stricter than the
# goal file it came from — the same discipline as ENTRY_ID_PATTERNS.
TRUST_SHAPED_VALUE = re.compile(r"^(ed25519|sha256):[0-9a-f]{64}\Z")

# Issue #54 — Metacharacter & Control-Character Audit (verified against
# cfengine-core source, policy/tendcf_services.cf, and both Mustache templates):
#
# Why `;`, `|`, `&&`, backticks (`` ` ``), `<` and `>` are NOT globally blocked:
#   - `tendcf_interlock.<id>.pre_action.command[]`: `policy/tendcf_services.cf`
#     joins the argv with spaces and runs it under `useshell => "noshell"`
#     (`libpromises/exec_tools.c` ArgSplitCommand + execv(), never `/bin/sh`).
#     Because ArgSplitCommand splits on whitespace (` \f\n\r\t\v`) and treats a
#     leading `"`, `'` or `` ` `` as a quote delimiter, standalone
#     `check_projection()` enforces `common.schema.json#/$defs/interlock_argv`
#     below (rejecting spaces, quotes, backticks, `;`, `|`, `&`, `<`, `>` and
#     relative `command[0]` even when a projection bypassed the schema).
#   - `tendcf_service.<id>.command[]` and `working_dir` on `launchd`: rendered
#     through `policy/templates/launchd.plist.mustache` with double-brace tags
#     (`{{.}}`, `{{working_dir}}`), which call `RenderHTMLContent()`
#     (`libntech/libutils/mustache.c`: escapes `&`, `"`, `<`, `>` to XML
#     entities), and launchd executes `ProgramArguments` directly via
#     posix_spawn/execve with no shell. `;`, `|`, `&&`, `` ` ``, `<`, `>` are
#     therefore inert on launchd. XML 1.0 forbids ASCII control characters
#     (`\x00-\x08`, `\x0b`, `\x0c`, `\x0e-\x1f`) and noncharacters `U+FFFE`/
#     `U+FFFF`, which `RenderHTMLContent()` does not escape; `CONTROL_CHAR_RE`
#     below blocks `[\x00-\x1f\x7f\ufffe\uffff]` uniformly across launchd and
#     systemd, matching `schema/goal-file.schema.json` (operator ruling Q2,
#     Ref: ANTIGRAVITY-120).
#   - `tendcf_service.<id>.command[]` on `systemd`: rendered through
#     `policy/templates/systemd.service.mustache` as
#     `ExecStart={{#command}}"{{{.}}}" {{/command}}` (unescaped triple-brace
#     inside double quotes). Per systemd `src/core/load-fragment.c`
#     (`config_parse_exec()`), systemd unquotes `firstword` (`command[0]`) via
#     `EXTRACT_UNQUOTE` BEFORE checking `;` and executable prefixes (`-`, `@`,
#     `:`, `|`, `+`, `!`), so double quotes alone do NOT neutralize a leading
#     `+`/`!` (root escalation) or `|` on `command[0]`! Requiring a leading `/`
#     and non-trailing `/` on `command[0]` (`SYSTEMD_CMD0_RE`, also enforced by
#     `goal-file.schema.json` and on-device in `policy/tendcf_services.cf`) is
#     what neutralizes executable prefixes and lone `;`. For `command[1:]`,
#     `config_parse_exec()` checks raw `p[0] == ';'` BEFORE unquoting, so `;`,
#     `|`, `&&`, `` ` ``, `<`, `>` inside `"..."` are literal argv elements
#     (and `systemd.service(5)` never invokes `/bin/sh`). However, `"`, `\`,
#     `$`, `%` or control/non-characters would break quotes, inject unit
#     directives, or trigger systemd variable/specifier expansion, so
#     `SYSTEMD_CMD0_RE` and `SYSTEMD_CMD_ARG_RE` enforce `goal-file.schema.json`'s
#     systemd command alphabet below, alongside standalone checks on systemd's
#     `working_dir`, `run_as`, `restart`, `wanted_by` and `unit` shape.
#   - All other projected strings (`id`, `state`, `bundle`, `env`,
#     `defines_class`, `blocks`, `unit.launchd.domain`; `unit.runit` carries
#     only boolean `enabled`): either never reach a shell/template, are
#     `strcmp`/`canonify`-gated, or land in single-line unit/plist fields
#     protected by `CONTROL_CHAR_RE` against newline directive injection and
#     XML 1.0 control/noncharacter corruption.
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\ufffe\uffff]")
INTERLOCK_CMD0_RE = re.compile(r"^/[A-Za-z0-9._+@:=,/-]+\Z")
INTERLOCK_ARG_RE = re.compile(r"^[A-Za-z0-9._+@:=,/-]+\Z")
SYSTEMD_CMD0_RE = re.compile(
    r'^/[^"\\$%\x00-\x1f\x7f\ufffe\uffff]*[^/"\\$%\x00-\x1f\x7f\ufffe\uffff]\Z'
)
SYSTEMD_CMD_ARG_RE = re.compile(r'^[^"\\$%\x00-\x1f\x7f\ufffe\uffff]+\Z')
SYSTEMD_WORKDIR_RE = re.compile(r"^/$|^(/[A-Za-z0-9._+@:-]+)+\Z")
RUN_AS_RE = re.compile(r"^[a-z_][a-z0-9_-]*\Z")
SYSTEMD_RESTART_VALUES = frozenset({"no", "on-failure", "always"})
SYSTEMD_WANTED_BY_RE = re.compile(r"^[a-z][a-z0-9-]*[.]target\Z")
UNIT_FLAVOURS = frozenset({"launchd", "systemd", "runit"})


class ProjectionRefused(Exception):
    """`project()` will not emit these bytes, and says why.

    Refusal rather than normalisation is the rule the reconciliation states
    twice: a duplicate id across kinds is refused instead of resolved
    last-wins (P-6.7), and a non-conforming input is refused instead of
    laundered into a conforming one (P-6.6). Both would otherwise be an
    interpreter making a decision nobody wrote down.
    """


class ProjectionFinding(NamedTuple):
    rule: str
    msg: str


def container_name(kind: str) -> str:
    """The `vars` key a kind projects into (P-2)."""
    return CONTAINER_PREFIX + kind.lower().replace("-", "_")


# container name -> kind, the closed set P-2 fixes (v9) and v11 extension.
CONTAINERS = {container_name(kind): kind for kind in PROJECTING_KINDS}
V11_CONTAINERS = {container_name(kind): kind for kind in V11_PROJECTING_KINDS}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """`object_pairs_hook` refusing I-JSON's silent last-wins.

    Deliberately a copy of `tools/schema_lint.py`'s, not an import of it: this
    module is the thing `tendcf-validate` is promoted from and the Android
    agent reproduces, and it may not depend on the repo's linter to be
    correct.
    """
    seen: set[str] = set()
    for key, _ in pairs:
        if key in seen:
            raise ValueError(f"duplicate key {key!r}")
        seen.add(key)
    return dict(pairs)


def _walk(node: Any, path: str = "") -> Any:
    """Yield `(pointer, value)` for every node, keys included as values.

    Keys are yielded as their own nodes because three of the checks below —
    expansion sequences, NFC, trust-shaped keys — are about strings wherever
    they sit, and a key is where two of the three actually appear.

    True lazy iterator-stack pre-order traversal: each stack frame holds a
    single active iterator (`iter(dict.items())` or `enumerate(list)`), so
    child pointer strings are constructed one item at a time on demand and
    peak memory is O(depth), never O(width * prefix_len).
    """
    yield path or "<root>", node
    stack: list[tuple[str, bool, Any]] = []
    if isinstance(node, dict):
        stack.append((path, True, iter(node.items())))
    elif isinstance(node, list):
        stack.append((path, False, enumerate(node)))

    while stack:
        cur_path, is_dict, it = stack[-1]
        try:
            item = next(it)
        except StopIteration:
            stack.pop()
            continue
        if is_dict:
            key, value = item
            here = f"{cur_path}/{key}" if cur_path else str(key)
            yield f"{here} (key)", key
            yield here, value
        else:
            idx, value = item
            here = f"{cur_path}/{idx}" if cur_path else str(idx)
            yield here, value
        if isinstance(value, dict):
            stack.append((here, True, iter(value.items())))
        elif isinstance(value, list):
            stack.append((here, False, enumerate(value)))


def project(
    goal_file: dict,
    *,
    staged_blobs: Mapping[str, str] | None = None,
    staged_trees: Mapping[str, str] | None = None,
    staged_root: str | None = None,
    staged_generations_root: str | None = None,
) -> bytes:
    """Project a goal file into canonical `host_specific.json` bytes.

    For v9 (and non-v11) goal files: projects `supervision`'s `service` and
    `interlock` entries identically to P-1..P-7 without loading `v11_contract.py`.
    For Schema v11 goal files: additionally projects non-`device-trust` `file`
    and `symlink` entries into `vars.tendcf_file` and `vars.tendcf_symlink`,
    omitting `link-writer` and `artifact-tree`, resolving staged blob/tree paths
    from `staged_blobs`/`staged_trees` with exact `sha256-<hex>` basename
    binding and zero `sha256:`/`ed25519:` literals so N-5 stays completely intact.

    Pure: no clock, no environment, no filesystem, no subprocess. The result is
    checked against `check_projection()` before it is returned.
    """
    if not isinstance(goal_file, dict):
        raise ProjectionRefused("goal file is not a JSON object")

    sv = goal_file.get("schema_version")
    if isinstance(sv, int) and not isinstance(sv, bool) and (sv == 10 or sv > 11):
        raise ProjectionRefused(f"unsupported goal schema_version {sv!r}")
    is_v11 = isinstance(sv, int) and not isinstance(sv, bool) and sv >= 11
    v11c: Any = None
    exact_staged_root: str | None = None
    exact_generations_root: str | None = None
    if is_v11:
        try:
            v11c = _get_v11_contract()
        except Exception as exc:  # noqa: BLE001
            raise ProjectionRefused(f"cannot load v11 contract for Schema v11 projection: {exc}") from exc
        v11_errors = v11c.validate_v11_goal_structure(goal_file)
        if v11_errors:
            raise ProjectionRefused(
                "v11 goal file failed structural validation: "
                + "; ".join(f"{code}: {msg}" for code, msg in v11_errors)
            )
        if staged_root is not None:
            if (
                not v11c.is_valid_non_root_abs_path(staged_root)
                or v11c.is_darwin_unresolved_alias(staged_root)
                or V11_EMBEDDED_TRUST_LITERAL_RE.search(staged_root)
            ):
                raise ProjectionRefused(f"invalid staged_root {staged_root!r}")
            # PR #159 Astra M3: exact component containment (never case-fold for positive containment
            # decisions so distinct case-sensitive sibling directories are never conflated).
            exact_staged_root = staged_root.rstrip("/")
        if staged_generations_root is not None:
            if (
                not v11c.is_valid_non_root_abs_path(staged_generations_root)
                or v11c.is_darwin_unresolved_alias(staged_generations_root)
                or V11_EMBEDDED_TRUST_LITERAL_RE.search(staged_generations_root)
            ):
                raise ProjectionRefused(f"invalid staged_generations_root {staged_generations_root!r}")
            exact_generations_root = staged_generations_root.rstrip("/")
        else:
            exact_generations_root = exact_staged_root

    domains = goal_file.get("domains")
    if domains is not None and not isinstance(domains, dict):
        raise ProjectionRefused("domains is not an object")
    domain = (domains or {}).get(PROJECTING_DOMAIN)
    if domain is not None and not isinstance(domain, dict):
        raise ProjectionRefused(f"domains/{PROJECTING_DOMAIN} is not an object")
    entries = (domain or {}).get("entries")
    if entries is not None and not isinstance(entries, dict):
        raise ProjectionRefused(f"domains/{PROJECTING_DOMAIN}/entries is not an object")
    entries = entries or {}

    containers: dict[str, dict[str, Any]] = {}
    # P-6.7: an id in two projecting kinds is refused, never last-wins. The
    # two containers are one id space because CFEngine's addressing makes
    # them one: `getindices()` over either returns the same string.
    origin: dict[str, str] = {}

    for kind in PROJECTING_KINDS:
        bucket = entries.get(kind)
        if bucket is None:
            continue
        if not isinstance(bucket, dict):
            raise ProjectionRefused(
                f"domains/{PROJECTING_DOMAIN}/entries/{kind} is not an object"
            )
        if not bucket:
            # P-6.4: omission is the goal file's own spelling of "none"; an
            # empty container would be a second one.
            continue
        name = container_name(kind)
        container: dict[str, Any] = {}
        for entry_id, body in bucket.items():
            if not isinstance(body, dict):
                raise ProjectionRefused(
                    f"domains/{PROJECTING_DOMAIN}/entries/{kind}/{entry_id} "
                    "is not an object"
                )
            prior = origin.get(entry_id)
            if prior is not None:
                raise ProjectionRefused(
                    f"entry id {entry_id!r} appears in both {prior} and {kind} — "
                    "refused rather than resolved last-wins (P-6.7)"
                )
            origin[entry_id] = kind
            # P-2/P-6.5: the body verbatim, id not canonified, nothing
            # reordered or renumbered. Deep-copied so the returned bytes can
            # never depend on a later mutation of the caller's document.
            try:
                container[entry_id] = copy.deepcopy(body)
            except RecursionError as exc:
                raise ProjectionRefused(
                    f"the goal file exceeds maximum nesting depth: {exc}"
                ) from exc
        containers[name] = container

    if is_v11 and isinstance(domains, dict):
        file_container: dict[str, Any] = {}
        symlink_container: dict[str, Any] = {}
        for dom_name, dom_body in domains.items():
            if dom_name == "device-trust" or not isinstance(dom_body, dict):
                continue
            dom_entries = dom_body.get("entries")
            if not isinstance(dom_entries, dict):
                continue
            trees = dom_entries.get("artifact-tree") or {}
            files = dom_entries.get("file") or {}
            symlinks = dom_entries.get("symlink") or {}

            for dest_path, fbody in files.items():
                prior = origin.get(dest_path)
                if prior is not None:
                    raise ProjectionRefused(
                        f"entry id {dest_path!r} appears in both {prior} and file (P-6.7)"
                    )
                origin[dest_path] = "file"
                if fbody["state"] == "absent":
                    file_container[dest_path] = {"state": "absent"}
                else:
                    blob_sha = fbody["content"]["blob"]["sha256"]
                    blob_hex = blob_sha.split(":", 1)[1]
                    if staged_blobs is None or blob_sha not in staged_blobs:
                        raise ProjectionRefused(
                            f"v11 file {dest_path!r} requires staged blob path for {blob_sha}"
                        )
                    src_path = staged_blobs[blob_sha]
                    if (
                        not v11c.is_valid_non_root_abs_path(src_path)
                        or v11c.is_darwin_unresolved_alias(src_path)
                        or V11_EMBEDDED_TRUST_LITERAL_RE.search(src_path)
                    ):
                        raise ProjectionRefused(
                            f"v11 file {dest_path!r} staged blob path {src_path!r} is invalid"
                        )
                    if src_path.rsplit("/", 1)[-1] != f"sha256-{blob_hex}":
                        raise ProjectionRefused(
                            f"v11 file {dest_path!r} staged blob path {src_path!r} basename must equal sha256-{blob_hex}"
                        )
                    if exact_staged_root is None:
                        raise ProjectionRefused(
                            f"v11 file {dest_path!r} requires explicit staged_root for containment check"
                        )
                    if not src_path.startswith(exact_staged_root + "/"):
                        raise ProjectionRefused(
                            f"v11 file {dest_path!r} staged blob path {src_path!r} escapes staged_root"
                        )
                    file_container[dest_path] = {
                        "state": "present",
                        "bundle": fbody["bundle"],
                        "owner": fbody["owner"],
                        "group": fbody["group"],
                        "mode": fbody["mode"],
                        "source": src_path,
                        "conflict_policy": fbody["conflict_policy"],
                    }

            for dest_path, sbody in symlinks.items():
                prior = origin.get(dest_path)
                if prior is not None:
                    raise ProjectionRefused(
                        f"entry id {dest_path!r} appears in both {prior} and symlink (P-6.7)"
                    )
                origin[dest_path] = "symlink"
                if sbody["state"] == "absent":
                    symlink_container[dest_path] = {"state": "absent"}
                else:
                    target = sbody["target"]
                    if "tree" in target:
                        tid = target["tree"]
                        relpath = target["relpath"]
                        tree_sha = trees[tid]["sha256"]
                        tree_hex = tree_sha.split(":", 1)[1]
                        if staged_trees is None or tree_sha not in staged_trees:
                            raise ProjectionRefused(
                                f"v11 symlink {dest_path!r} requires staged generation dir for tree {tid!r} ({tree_sha})"
                            )
                        gen_dir = staged_trees[tree_sha]
                        if (
                            not v11c.is_valid_non_root_abs_path(gen_dir)
                            or v11c.is_darwin_unresolved_alias(gen_dir)
                            or V11_EMBEDDED_TRUST_LITERAL_RE.search(gen_dir)
                        ):
                            raise ProjectionRefused(
                                f"v11 symlink {dest_path!r} staged generation dir {gen_dir!r} is invalid"
                            )
                        if gen_dir.rstrip("/").rsplit("/", 1)[-1] != f"sha256-{tree_hex}":
                            raise ProjectionRefused(
                                f"v11 symlink {dest_path!r} staged generation dir {gen_dir!r} basename must equal sha256-{tree_hex}"
                            )
                        if exact_generations_root is None:
                            raise ProjectionRefused(
                                f"v11 symlink {dest_path!r} requires explicit staged_root for containment check"
                            )
                        if not gen_dir.startswith(exact_generations_root + "/"):
                            raise ProjectionRefused(
                                f"v11 symlink {dest_path!r} staged generation dir {gen_dir!r} escapes staged_root"
                            )
                        resolved_target = f"{gen_dir.rstrip('/')}/{relpath}"
                        target_kind = "tree"
                    else:
                        resolved_target = target["dev_path"]
                        target_kind = "dev_path"
                    symlink_container[dest_path] = {
                        "state": "present",
                        "bundle": sbody["bundle"],
                        "owner": sbody["owner"],
                        "group": sbody["group"],
                        "target": resolved_target,
                        "conflict_policy": sbody["conflict_policy"],
                        "target_kind": target_kind,
                    }

        if file_container:
            containers[container_name("file")] = file_container
        if symlink_container:
            containers[container_name("symlink")] = symlink_container

    # P-6.3: `vars` is always present, even with no container under it.
    # Same F1 hazard as in check_projection(): the goal file is copied
    # verbatim, so a value JCS cannot represent reaches here intact, and an
    # uncaught FloatDomainError device-side is not the refusal this
    # docstring promises.
    try:
        raw = _jcs_dumps({"vars": containers})
    except Exception as exc:  # noqa: BLE001 - rfc8785 / stdlib JCS raise several types
        raise ProjectionRefused(
            f"the goal file carries a value JCS cannot represent: "
            f"{type(exc).__name__}: {exc} (N-6, P-6.1)"
        ) from exc

    refusals = check_projection(raw, schema_version=11 if is_v11 else 9)
    if refusals:
        raise ProjectionRefused(
            "the projection this goal file produces violates the mapping: "
            + "; ".join(f"{f.rule}: {f.msg}" for f in refusals)
        )
    return raw


def check_projection(raw: bytes, *, schema_version: int = 9) -> list[ProjectionFinding]:
    """Every N-series violation in `raw`, each under the class that found it.

    Takes ARBITRARY bytes rather than a document this projector produced.
    That is the whole point: a negative is testable only if a hand-written
    bad projection — one no correct projector would emit — can be handed to
    the same checker CI runs over the real thing.
    """
    found: list[ProjectionFinding] = []

    def flag(rule: str, msg: str) -> None:
        found.append(ProjectionFinding(rule, msg))

    if not isinstance(schema_version, int) or isinstance(schema_version, bool) or schema_version not in (9, 11):
        flag(
            RULE_PROJECTION,
            f"unsupported projection schema_version {schema_version!r} (expected 9 or 11)",
        )
        return found
    allowed_containers = V11_CONTAINERS if schema_version == 11 else CONTAINERS
    v11c: Any = None
    if schema_version == 11:
        try:
            v11c = _get_v11_contract()
        except Exception as exc:  # noqa: BLE001
            flag(RULE_PROJECTION, f"cannot load v11_contract.py for v11 projection check: {exc}")
            return found

    # --- the byte layer, before the parse ---------------------------------
    if len(raw) > MAX_PROJECTION_BYTES:
        flag(
            RULE_PROJECTION_BYTES,
            f"{len(raw)} bytes exceeds the {MAX_PROJECTION_BYTES}-byte "
            "host_specific.json limit — CFEngine truncates the read and the "
            "whole CMDB load then fails (N-8, E-9)",
        )
        return found

    try:
        doc = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        flag(RULE_PROJECTION_BYTES, f"not JSON: {exc}")
        return found
    except (ValueError, RecursionError) as exc:  # _reject_duplicate_keys / excessive depth
        flag(RULE_PROJECTION_BYTES, f"not canonical JSON: {exc}")
        return found

    # F1: `json` accepts several things JCS cannot represent — NaN, Infinity,
    # 1e999, integers outside the IEEE-754 double domain, lone surrogates —
    # and rfc8785 raises on every one. Raising here would break two contracts
    # at once: this function is documented to RETURN findings, and
    # tools/schema_lint.py calls it in a loop, so one such fixture aborted the
    # whole lint before the coverage checks ran. Un-canonicalizable bytes are
    # a refusal like any other, not a crash.
    try:
        canonical = _jcs_dumps(doc)
    except Exception as exc:  # noqa: BLE001 - rfc8785 / stdlib JCS raise several types
        flag(
            RULE_PROJECTION_BYTES,
            f"not representable in JCS: {type(exc).__name__}: {exc}. "
            "`json` accepts NaN, Infinity, oversized integers and lone "
            "surrogates; JCS represents none of them, so bytes carrying one "
            "can never be a projection (N-6, P-6.1)",
        )
        return found
    if canonical != raw:
        why = (
            "leading or trailing whitespace, which JCS emits neither of"
            if raw.strip() != raw
            else "member order, insignificant whitespace, or a number "
            "spelling JCS collapses"
        )
        flag(
            RULE_PROJECTION_BYTES,
            f"bytes are not their own JCS canonical form — {why}. The bytes "
            "are the contract, so a projection that merely parses to the "
            "right document is still the wrong file (N-6, P-6.1)",
        )

    # --- the mapping ------------------------------------------------------
    if not isinstance(doc, dict):
        flag(RULE_PROJECTION, "top level is not an object — a projection is "
             "`{\"vars\": {…}}` and nothing else")
        return found

    for key in doc:
        if key == "vars":
            continue
        extra = ""
        if key in ("variables", "classes"):
            # E-6/E-7: these are LEGAL to CFEngine, which is exactly why the
            # negative exists — `variables` loads after `vars` and overwrites
            # the same name, so a checker that only asks "is `vars` right?"
            # never sees the document that replaced it. (The fork pinned in
            # overlay/fork.json instead refuses a file in which `variables`
            # names a variable `vars` already names; upstream replaces it.)
            extra = (
                " — legal to upstream CFEngine, which loads it after `vars` and "
                "lets it overwrite the same names, which is why envelope-shape "
                "checking misses it; the fork pinned in overlay/fork.json "
                "instead refuses a file in which `variables` or `classes` is "
                "invalid or names a variable `vars` already names"
            )
        flag(
            RULE_PROJECTION,
            f"top-level key {key!r} beside `vars`{extra} (N-2)",
        )

    if "vars" not in doc:
        flag(
            RULE_PROJECTION,
            "no top-level `vars` — it is always present, even with every "
            "container empty (P-6.3)",
        )
        return found

    containers = doc["vars"]
    if not isinstance(containers, dict):
        flag(RULE_PROJECTION, "vars is not an object")
        return found

    origin: dict[str, str] = {}
    v11_managed_norm: dict[str, tuple[str, str]] = {}  # darwin_norm_key -> (container_name, raw_path)
    for name, container in containers.items():
        if name not in allowed_containers:
            flag(
                RULE_PROJECTION,
                f"vars/{name} names no projecting kind — only "
                f"{', '.join(sorted(allowed_containers))} project. device-trust, "
                "unit-writer, unit-package, link-writer, artifact-tree, coverage, host and schema_version do not, and a "
                "verbatim copy of the goal file under `vars` is the shape that "
                "passes a naive `vars`-only check (N-5, N-12, P-1)",
            )
            continue
        kind = allowed_containers[name]
        if not isinstance(container, dict):
            flag(RULE_PROJECTION, f"vars/{name} is not an object")
            continue
        if not container:
            flag(
                RULE_PROJECTION,
                f"vars/{name} is empty — a kind container with no entries is "
                "omitted entirely, because omission is already the goal "
                "file's spelling of none (P-6.4)",
            )
            continue
        for entry_id, body in container.items():
            where = f"vars/{name}/{entry_id}"
            if kind in ENTRY_ID_PATTERNS:
                if not ENTRY_ID_PATTERNS[kind].match(entry_id) or len(
                    entry_id
                ) > ENTRY_ID_MAX_LENGTH[kind]:
                    flag(
                        RULE_PROJECTION,
                        f"{where}: no goal file can spell this {kind} id, so it has "
                        "been canonified, truncated or otherwise rewritten. The id "
                        "is the promiser and the launchd label; a second spelling "
                        "of it is a second identity (N-9)",
                    )
            else:
                if not v11c.is_valid_non_root_abs_path(entry_id):
                    flag(
                        RULE_PROJECTION,
                        f"{where}: invalid v11 {kind} destination path (must be canonical non-root absolute path)",
                    )
                elif v11c.is_darwin_unresolved_alias(entry_id):
                    flag(
                        RULE_PROJECTION,
                        f"{where}: v11 {kind} destination path uses unresolved Darwin alias prefix",
                    )
                else:
                    nk = v11c.darwin_norm_key(entry_id)
                    if nk in v11_managed_norm:
                        prev_container, prev_raw = v11_managed_norm[nk]
                        if prev_raw != entry_id:
                            flag(
                                RULE_PROJECTION,
                                f"{where}: Darwin-folded destination collision with {prev_container}/{prev_raw}",
                            )
                    else:
                        v11_managed_norm[nk] = (name, entry_id)
            prior = origin.get(entry_id)
            if prior is not None:
                flag(
                    RULE_PROJECTION,
                    f"{where}: entry id also appears in {prior} — one id space "
                    "across the projecting kinds, and a collision is refused "
                    "rather than resolved last-wins (N-10, P-6.7)",
                )
            else:
                origin[entry_id] = name
            if not isinstance(body, dict):
                flag(RULE_PROJECTION, f"{where}: entry body is not an object")
                continue
            env = body.get("env")
            # F2: this guard used to be the whole check, so an `env` that was
            # not a dict skipped N-4 entirely — and `project()` copies bodies
            # verbatim without schema-validating them, so
            # `env: ["TOKEN=<real secret>"]` reached the output bytes with
            # ZERO findings. The schema forbids that shape, but N-4 exists
            # precisely for the case where something upstream did not hold,
            # and a check that only runs on well-formed input is not a check.
            if env is not None and not isinstance(env, dict):
                flag(
                    RULE_PROJECTION,
                    f"{where}/env: {type(env).__name__}, not an object of "
                    "NAME -> secretspec-key-NAME. Any other shape is refused "
                    "rather than skipped: skipping it is how a resolved "
                    "secret reaches $(sys.workdir)/data/ unnoticed (N-4, P-4)",
                )
            if isinstance(env, dict):
                for env_key, env_value in env.items():
                    if SECRETSPEC_NAME.match(env_key) and isinstance(
                        env_value, str
                    ) and SECRETSPEC_NAME.match(env_value):
                        continue
                    flag(
                        RULE_PROJECTION,
                        f"{where}/env/{env_key}: {env_value!r} is not a "
                        "secretspec key NAME. env carries names, never values "
                        "and never a reference: the projector has no resolver "
                        "and no call site for one (N-4, P-4)",
                    )
            if kind == "file":
                st = body.get("state")
                if st == "absent":
                    if set(body) != {"state"}:
                        flag(RULE_PROJECTION, f"{where}: absent file tombstone carries unexpected keys")
                elif st == "present":
                    req_keys = {"state", "bundle", "owner", "group", "mode", "source", "conflict_policy"}
                    if set(body) != req_keys:
                        flag(
                            RULE_PROJECTION,
                            f"{where}: present file must have exact keys {sorted(req_keys)}, got {sorted(body)}",
                        )
                    else:
                        if not v11c.is_valid_identifier(body["bundle"]):
                            flag(RULE_PROJECTION, f"{where}/bundle: invalid identifier")
                        if not v11c.is_valid_unix_name(body["owner"]):
                            flag(RULE_PROJECTION, f"{where}/owner: invalid unix_name")
                        if not v11c.is_valid_unix_name(body["group"]):
                            flag(RULE_PROJECTION, f"{where}/group: invalid unix_name")
                        if not isinstance(body["mode"], str) or not v11c.FILE_MODE_RE.match(body["mode"]):
                            flag(RULE_PROJECTION, f"{where}/mode: must match ^0[0-7]{{3}}$ (G-3)")
                        if (
                            not v11c.is_valid_non_root_abs_path(body["source"])
                            or v11c.is_darwin_unresolved_alias(body["source"])
                        ):
                            flag(RULE_PROJECTION, f"{where}/source: invalid staged source path")
                        f_cp = body["conflict_policy"]
                        if not isinstance(f_cp, str) or f_cp not in v11c.V11_CONFLICT_POLICIES:
                            flag(RULE_PROJECTION, f"{where}/conflict_policy: invalid conflict_policy")
                else:
                    flag(RULE_PROJECTION, f"{where}/state: must be 'present' or 'absent'")
            elif kind == "symlink":
                st = body.get("state")
                if st == "absent":
                    if set(body) != {"state"}:
                        flag(RULE_PROJECTION, f"{where}: absent symlink tombstone carries unexpected keys")
                elif st == "present":
                    req_keys = {"state", "bundle", "owner", "group", "target", "conflict_policy", "target_kind"}
                    if set(body) != req_keys:
                        flag(
                            RULE_PROJECTION,
                            f"{where}: present symlink must have exact keys {sorted(req_keys)}, got {sorted(body)}",
                        )
                    else:
                        if not v11c.is_valid_identifier(body["bundle"]):
                            flag(RULE_PROJECTION, f"{where}/bundle: invalid identifier")
                        if not v11c.is_valid_unix_name(body["owner"]):
                            flag(RULE_PROJECTION, f"{where}/owner: invalid unix_name")
                        if not v11c.is_valid_unix_name(body["group"]):
                            flag(RULE_PROJECTION, f"{where}/group: invalid unix_name")
                        tk = body["target_kind"]
                        if not isinstance(tk, str) or tk not in V11_SYMLINK_TARGET_KINDS:
                            flag(RULE_PROJECTION, f"{where}/target_kind: must be 'tree' or 'dev_path'")
                        if not v11c.is_valid_non_root_abs_path(body["target"]):
                            flag(RULE_PROJECTION, f"{where}/target: invalid symlink target path")
                        elif tk == "tree" and v11c.is_darwin_unresolved_alias(body["target"]):
                            flag(RULE_PROJECTION, f"{where}/target: tree target uses unresolved Darwin alias")
                        s_cp = body["conflict_policy"]
                        if not isinstance(s_cp, str) or s_cp not in v11c.V11_CONFLICT_POLICIES:
                            flag(RULE_PROJECTION, f"{where}/conflict_policy: invalid conflict_policy")
                else:
                    flag(RULE_PROJECTION, f"{where}/state: must be 'present' or 'absent'")
            elif kind == "interlock":
                pre_action = body.get("pre_action")
                cmd = (
                    pre_action.get("command")
                    if isinstance(pre_action, dict) and "command" in pre_action
                    else None
                )
                bad_interlock_cmd = (
                    not isinstance(pre_action, dict)
                    or not isinstance(cmd, list)
                    or not cmd
                    or not isinstance(cmd[0], str)
                    or not INTERLOCK_CMD0_RE.match(cmd[0])
                    or any(
                        not isinstance(arg, str) or not INTERLOCK_ARG_RE.match(arg)
                        for arg in cmd[1:]
                    )
                )
                if bad_interlock_cmd:
                    flag(
                        RULE_PROJECTION,
                        f"{where}/pre_action/command: missing/malformed pre_action "
                        "or violates common.schema.json#/$defs/interlock_argv "
                        "(absolute command[0], [A-Za-z0-9._+@:=,/-]+ only). "
                        "policy/tendcf_services.cf passes command[1:] via "
                        "CFEngine arglist under useshell => noshell (while "
                        "command[0] still goes through ArgSplitCommand), and "
                        "schema v9 keeps this conservative argv alphabet "
                        "(issue #54 / #56)",
                    )
            elif kind == "service":
                unit = body.get("unit")
                if body.get("state") != "absent" or "unit" in body:
                    valid_unit = (
                        isinstance(unit, dict)
                        and len(unit) == 1
                        and set(unit) <= UNIT_FLAVOURS
                        and isinstance(next(iter(unit.values())), dict)
                    )
                    if not valid_unit:
                        flag(
                            RULE_PROJECTION,
                            f"{where}/unit: must be an object with exactly one "
                            f"flavour key in {sorted(UNIT_FLAVOURS)} mapping to "
                            "an object; skipping malformed unit shapes would "
                            "bypass supervisor-specific validation (issue #54)",
                        )
                    elif "systemd" in unit:
                        sd = unit["systemd"]
                        cmd = body.get("command")
                        if (
                            not isinstance(cmd, list)
                            or not cmd
                            or not isinstance(cmd[0], str)
                            or not SYSTEMD_CMD0_RE.match(cmd[0])
                        ):
                            flag(
                                RULE_PROJECTION,
                                f"{where}/command[0]: systemd ExecStart executable "
                                "must be an absolute non-directory path "
                                '(`^/...[^/]$`) without ", \\, $, %, control '
                                "characters, or U+FFFE/U+FFFF. systemd's "
                                "config_parse_exec() unquotes firstword before "
                                "checking ';' and executable prefixes "
                                "('@', '-', ':', '+', '!', '|') (issue #54)",
                            )
                        elif any(
                            not isinstance(arg, str)
                            or not SYSTEMD_CMD_ARG_RE.match(arg)
                            for arg in cmd[1:]
                        ):
                            flag(
                                RULE_PROJECTION,
                                f"{where}/command: systemd ExecStart argv contains "
                                '", \\, $, %, a control character, or '
                                "U+FFFE/U+FFFF. templates/systemd.service.mustache "
                                'emits ExecStart="{{{.}}}" unescaped, so those '
                                "characters break quoting, inject unit directives, "
                                "or trigger systemd variable/specifier expansion "
                                "(issue #54)",
                            )
                        wd = body.get("working_dir")
                        if not isinstance(wd, str) or not SYSTEMD_WORKDIR_RE.match(wd):
                            flag(
                                RULE_PROJECTION,
                                f"{where}/working_dir: systemd WorkingDirectory "
                                "must match ^/$|^(/[A-Za-z0-9._+@:-]+)+\\Z "
                                "(blocks trailing \\, % specifiers, and leading "
                                "-/~; issue #54)",
                            )
                        run_as = body.get("run_as")
                        if (
                            not isinstance(run_as, str)
                            or not RUN_AS_RE.match(run_as)
                            or len(run_as) > 32
                        ):
                            flag(
                                RULE_PROJECTION,
                                f"{where}/run_as: systemd User must match "
                                "^[a-z_][a-z0-9_-]*\\Z (<=32 chars; blocks "
                                "numeric UIDs like '0', % specifiers, and "
                                "trailing \\; issue #54)",
                            )
                        restart = sd.get("restart")
                        if (
                            not isinstance(restart, str)
                            or restart not in SYSTEMD_RESTART_VALUES
                        ):
                            flag(
                                RULE_PROJECTION,
                                f"{where}/unit/systemd/restart: must be one of "
                                f"{sorted(SYSTEMD_RESTART_VALUES)} (issue #54)",
                            )
                        wanted_by = sd.get("wanted_by")
                        if (
                            not isinstance(wanted_by, str)
                            or not SYSTEMD_WANTED_BY_RE.match(wanted_by)
                            or len(wanted_by) > 64
                        ):
                            flag(
                                RULE_PROJECTION,
                                f"{where}/unit/systemd/wanted_by: must match "
                                "^[a-z][a-z0-9-]*[.]target\\Z (<=64 chars; "
                                "blocks whitespace, multi-target lists, and % "
                                "specifiers; issue #54)",
                            )

    if schema_version == 11 and v11_managed_norm:
        for nk, (cname, raw_path) in v11_managed_norm.items():
            for anc in v11c.proper_ancestors(nk):
                if anc in v11_managed_norm:
                    acname, apath = v11_managed_norm[anc]
                    flag(
                        RULE_PROJECTION,
                        f"vars/{acname}/{apath}: managed path is a proper ancestor of vars/{cname}/{raw_path}",
                    )

    # --- string-shaped hazards, wherever they sit -------------------------
    for pointer, node in _walk(doc):
        if isinstance(node, bool):
            continue
        if isinstance(node, float):
            flag(
                RULE_PROJECTION,
                f"{pointer}: {node!r} is a float. The goal file admits none "
                "(its only numerics are integers), and CFEngine installs a "
                "float as a string — 3.5 arrives as \"3.50\" (N-7, E-8)",
            )
            continue
        if not isinstance(node, str):
            continue
        if schema_version == 11:
            bad_ch = v11c.find_unsafe_path_char(node)
            if bad_ch is not None:
                flag(
                    RULE_PROJECTION,
                    f"{pointer}: contains {bad_ch} (outside v11 Unicode 14.0 safe repertoire)",
                )
            if V11_EMBEDDED_TRUST_LITERAL_RE.search(node):
                flag(
                    RULE_PROJECTION,
                    f"{pointer}: contains embedded trust-shaped literal (sha256:/ed25519:) forbidden in v11 projections (N-5)",
                )
        if not unicodedata.is_normalized("NFC", node):
            flag(
                RULE_PROJECTION_BYTES,
                f"{pointer} is not NFC-normalized. JCS takes NFC as an input "
                "precondition and passes anything else straight through, so "
                "canonicalization cannot see this class at all (N-6)",
            )
        for sequence in EXPANSION_SEQUENCES:
            if sequence in node:
                flag(
                    RULE_PROJECTION,
                    f"{pointer}: contains {sequence!r}. One occurrence "
                    "anywhere in `vars` fails the ENTIRE CMDB load — not that "
                    "key, every projected variable on the host (N-3, E-5)",
                )
                break
        if CONTROL_CHAR_RE.search(node):
            flag(
                RULE_PROJECTION,
                f"{pointer}: contains a forbidden control character or XML 1.0 "
                "noncharacter (\\x00-\\x1f, \\x7f, U+FFFE, U+FFFF). Newlines/CR "
                "inject directives in templates/systemd.service.mustache, "
                "control/noncharacters corrupt XML 1.0 in "
                "templates/launchd.plist.mustache (RenderHTMLContent escapes "
                "only &, \", <, >), and whitespace controls split "
                "ArgSplitCommand (issue #54 Q2, Ref: ANTIGRAVITY-120)",
            )
        if pointer.endswith(" (key)"):
            trust_shaped = TRUST_SHAPED_KEY.match(node)
            where = "a device-trust digest or key id"
        else:
            trust_shaped = TRUST_SHAPED_VALUE.match(node)
            where = "a device-trust digest, in value position (F7)"
        if trust_shaped:
            flag(
                RULE_PROJECTION,
                f"{pointer}: {where}. Every projected byte is readable by "
                "every bundle and dumped by --show-vars, so trust content "
                "here is a second read path for the one region the validator "
                "and agent read alone (N-5, P-1, E-1)",
            )

    return found


def validate_projection(raw: bytes, *, schema_version: int = 9) -> list[str]:
    """The N-series findings against `raw`, as strings. Empty means OK.

    The string form is the public contract; `check_projection()` is the same
    check with the rule class kept, which is what the lint needs to hold a
    fixture to the rule it declares.
    """
    return [
        f"{finding.rule}: {finding.msg}"
        for finding in check_projection(raw, schema_version=schema_version)
    ]


def load_goal_file(path: Path) -> Any:
    return json.loads(path.read_bytes(), object_pairs_hook=_reject_duplicate_keys)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", help="a goal file, or a projection with --check")
    parser.add_argument(
        "--check",
        action="store_true",
        help="treat PATH as a projection and print the N-series findings "
        "against it instead of projecting a goal file",
    )
    parser.add_argument(
        "--schema-version",
        type=int,
        choices=(9, 11),
        default=9,
        help="projection schema version for --check (default: 9)",
    )
    args = parser.parse_args()

    path = Path(args.path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        print(f"projector: ERROR: cannot read {path}: {exc}", file=sys.stderr)
        return 2

    if args.check:
        findings = validate_projection(raw, schema_version=args.schema_version)
        for finding in findings:
            print(f"projector: FAIL: {finding}")
        if findings:
            print(f"projector: {len(findings)} finding(s)")
            return 1
        print(f"projector: OK ({len(raw)} bytes)")
        return 0

    try:
        goal_file = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except (ValueError, RecursionError) as exc:
        print(f"projector: ERROR: {path} is not canonical JSON: {exc}", file=sys.stderr)
        return 2
    try:
        # No trailing newline: the bytes are the contract (P-6.2), so a shell
        # redirect of this output is the file, not a file that needs trimming.
        sys.stdout.buffer.write(project(goal_file))
    except ProjectionRefused as exc:
        print(f"projector: REFUSED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
