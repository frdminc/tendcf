"""State-1 evidence: declaration order and conflicting writes (issue #137).

Evidence class: compiler fixture, one machine. Nothing here applies a goal file
or runs on a device.

The expected goal-file bytes and source locations do not come from the
compiler's output; the expected diagnostic and refusal wording necessarily
matches `compile.py` and the launchd renderer. Sources:

* guide §4 "Conflict check": two writers claiming one resource is a build
  failure, "not last-wins. The error names the resource, every writer that
  declared it and where, the conflicting values, and what a resolution would
  look like" (docs/paper/tendcf-architecture-guide.md; same list in
  docs/architecture/architecture-DEFINITIVE-v3.md §5);
* a hand-written goal file below, serialized by the standard `json` module
  (equal to RFC 8785 for this ASCII, float-free document), not by `rfc8785`;
* the committed golden `tests/golden/example-site_mac.goal-file.json`;
* line numbers counted while the fixture text is assembled here, not read back
  from the compiler's YAML loader.

Which order is free, and which is defined:

* free (no precedence is stated, so output must not depend on it): order of
  service records, unit-writer records, interlocks inside a bundle, mapping
  keys, the set-like lists `hosts` / `provides` / `requires` / `backups`,
  service records inside a foreign recipe, and `--override-input` flags;
* defined (a change MUST show): argv order of `command` and
  `pre_action.command`; private `domains` decide coverage over a foreign
  recipe's `domains`;
* deferred (D16, operator ruling 2026-11-14): no ordering edge is inferred.

`site.lock` is canonical JCS, so the order of its inputs is not a free axis.
The compiler's interlock-id versus service-label check is not exercised: a
launchd label needs a dot and an interlock id forbids one, so no schema-valid
Site Model reaches it.

Issue #140 closed the four conflict-report gaps previously pinned here and
added private `depends_on` validation (refusing unknown targets and cycles
while keeping D16 ordering inference deferred, emitting no goal-file edge).
"""

from __future__ import annotations

import itertools
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

import tendcf.compile as compile_module
from tendcf.compile import CompileError, CompileResult, HostSpec, compile_host
from tendcf.lockfile import SiteLock, load_site_lock
from tendcf.sitemodel import Schemas, SiteModel, load_document_bytes, validate_site_model

from test_compile import GOLDEN, HOST_KEY, SITE, _host, _tendcf, _trust
from test_site_lock_and_overrides import _alice_entry, _make_lock_dict, _write_lock

SERVICES_PATH = Path("/fixture/services.yml")
ROLES_PATH = Path("/fixture/roles.yml")
WRITERS_PATH = Path("/fixture/launchd-writers.yml")


@pytest.fixture(scope="module")
def schemas() -> Schemas:
    return Schemas(_tendcf() / "schema")


# --- fixture text, with independently counted line numbers ----------------------


@dataclass(frozen=True)
class Block:
    """One list item of a fixture file; `tag` names it in expectations."""

    tag: str
    text: str


def _assemble(*parts: str | Block) -> tuple[str, dict[str, int]]:
    """Concatenate parts; return the text and each Block's 1-based first line."""
    text = ""
    lines: dict[str, int] = {}
    for part in parts:
        if isinstance(part, Block):
            assert part.tag not in lines, f"fixture bug: tag {part.tag!r} used twice"
            lines[part.tag] = text.count("\n") + 1
            text += part.text
        else:
            text += part
    return text, lines


def _flow(values: tuple[str, ...]) -> str:
    return json.dumps(list(values))  # a JSON list is a YAML flow sequence


def _service(
    name: str,
    label: str,
    *,
    tag: str | None = None,
    bundle: str = "core",
    hosts: tuple[str, ...] = ("mac",),
    role: str | None = None,
    command: tuple[str, ...] | None = None,
    provides: tuple[str, ...] = (),
    requires: tuple[str, ...] = (),
    depends_on: tuple[str, ...] = (),
) -> Block:
    argv = command or (f"/usr/bin/{name}", "--first", "--second")
    text = (
        f"  - name: {name}\n"
        f"    description: {name}\n"
        "    domain: supervision\n"
        f"    bundle: {bundle}\n"
        "    platform: macos\n"
        + (f"    role: {role}\n" if role else f"    hosts: {_flow(hosts)}\n")
        + "    runs_as: _www\n"
        f"    command: {_flow(argv)}\n"
        "    managed_by: cfengine\n"
        "    launchd:\n"
        f"      label: {label}\n"
    )
    for key, values in (("provides", provides), ("requires", requires), ("depends_on", depends_on)):
        if values:
            text += f"    {key}: {_flow(values)}\n"
    return Block(tag or name, text)


def _interlock(
    iid: str,
    defines_class: str,
    *,
    tag: str | None = None,
    command: tuple[str, ...] | None = None,
) -> Block:
    argv = command or (f"/usr/bin/{iid}", "--first", "--second")
    return Block(
        tag or iid,
        f"      - id: {iid}\n"
        f"        description: {iid}\n"
        "        pre_action:\n"
        f"          command: {_flow(argv)}\n"
        f"        defines_class: {defines_class}\n"
        "        blocks: enclosing-bundle\n"
        "        report: true\n",
    )


def _writer(kind: str, key: str, writer: str = "cfengine", *, tag: str | None = None) -> Block:
    return Block(tag or key, f"  - {kind}: {key}\n    writer: {writer}\n    note: fixture\n")


def _base_services(rev: bool = False) -> list[Block]:
    """Four independent records: three render on `mac`, one is a role backup."""

    def seq(*values: str) -> tuple[str, ...]:
        return tuple(reversed(values)) if rev else values

    return [
        _service(
            "alpha",
            "org.example.a.alpha",
            hosts=seq("mac", "spare"),
            provides=seq("port:1001", "path:/var/alpha"),
            requires=seq("service:bravo", "network:absent"),
        ),
        _service(
            "bravo",
            "org.example.b.bravo",
            role="web",
            provides=("port:1002",),
            requires=seq("service:alpha", "path:/etc/bravo", "secret:BRAVO"),
            depends_on=("alpha",),
        ),
        _service("charlie", "org.example.exact.charlie", bundle="edge"),
        _service("delta", "org.example.a.delta", role="standby"),
    ]


def _base_interlocks() -> list[Block]:
    return [_interlock("net-ready", "net_ready"), _interlock("disk-ready", "disk_ready")]


def _base_writers() -> list[Block]:
    return [
        _writer("prefix", "org.example.a.*"),
        _writer("prefix", "org.example.b.*"),
        _writer("label", "org.example.exact.charlie"),
        _writer("prefix", "com.apple.*", "apple"),
    ]


@dataclass(frozen=True)
class Fixture:
    model: SiteModel
    text: tuple[str, str, str]
    lines: dict[str, int]  # block tag -> line (tags are unique across both files)
    paths: dict[str, Path]  # block tag -> file

    def origin(self, tag: str) -> str:
        return f"{self.paths[tag]}:{self.lines[tag]}"


def _fixture(
    services: list[Block] | None = None,
    core: list[Block] | None = None,
    writers: list[Block] | None = None,
    *,
    edge: list[Block] | None = None,
    extra_bundle: Block | None = None,
    rev: bool = False,
) -> Fixture:
    services = _base_services(rev) if services is None else services
    core = _base_interlocks() if core is None else core
    writers = _base_writers() if writers is None else writers

    core_bundle = ["  core:\n    description: core\n    domain: supervision\n    interlocks:\n", *core]
    edge_bundle: list[str | Block] = ["  edge:\n    description: edge\n    domain: supervision\n"]
    if edge:
        edge_bundle += ["    interlocks:\n", *edge]
    bundles = [*edge_bundle, *core_bundle] if rev else [*core_bundle, *edge_bundle]
    if extra_bundle:
        bundles.append(extra_bundle)
    services_text, services_lines = _assemble(
        "contract_version: 4\n"
        "domains:\n"
        "  supervision:\n"
        "    description: fixture\n"
        "bundles:\n",
        *bundles,
        "services:\n",
        *services,
    )
    backups = _flow(("vps-2", "mac") if rev else ("mac", "vps-2"))
    roles = [
        "  web:\n    description: web\n    main: mac\n    trust_tier_required: managed\n",
        "  standby:\n    description: standby\n    main: vps-1\n"
        f"    backups: {backups}\n    trust_tier_required: managed\n",
    ]
    if rev:
        roles.reverse()
    roles_text = "contract_version: 1\nroles:\n" + "".join(roles)
    writers_text, writers_lines = _assemble(
        "contract_version: 2\ndomain:\n  description: fixture\nwriters:\n", *writers
    )
    assert not set(services_lines) & set(writers_lines), "fixture bug: tag used in both files"
    model = SiteModel(
        services=load_document_bytes(SERVICES_PATH, services_text.encode()),
        roles=load_document_bytes(ROLES_PATH, roles_text.encode()),
        launchd_writers=load_document_bytes(WRITERS_PATH, writers_text.encode()),
    )
    paths = {tag: SERVICES_PATH for tag in services_lines}
    paths.update({tag: WRITERS_PATH for tag in writers_lines})
    return Fixture(
        model, (services_text, roles_text, writers_text), {**services_lines, **writers_lines}, paths
    )


def _normalized_diagnostics(result: CompileResult) -> list[str]:
    """Order-insensitive, with source line numbers (which must move) masked."""
    return sorted(re.sub(r"(\.yml):\d+", r"\1:<line>", d) for d in result.diagnostics)


def _refusal(model: SiteModel, schemas: Schemas, **kwargs: Any) -> list[str]:
    with pytest.raises(CompileError) as exc:
        compile_host(model, _host(SITE), schemas, **kwargs)
    return exc.value.findings


def _names(finding: str, origin: str) -> bool:
    """True if `finding` names `path:line` exactly (line 1 must not match line 12)."""
    return re.search(re.escape(origin) + r"(?!\d)", finding) is not None


# --- independent expected output ------------------------------------------------


def _expected_interlock(iid: str, defines_class: str) -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": "core",
        "pre_action": {
            "command": [f"/usr/bin/{iid}", "--first", "--second"],
            "expect_exit": 0,
            "timeout_seconds": 30,
        },
        "defines_class": defines_class,
        "blocks": "enclosing-bundle",
        "report": True,
    }


def _expected_service(name: str, bundle: str = "core") -> dict[str, Any]:
    return {
        "state": "present",
        "bundle": bundle,
        "run_as": "_www",
        "command": [f"/usr/bin/{name}", "--first", "--second"],
        "working_dir": "/",
        "unit": {"launchd": {"domain": "system", "run_at_load": False, "keep_alive": False}},
    }


def _expected_goal_file() -> dict[str, Any]:
    cfengine = {"state": "present", "writer": "cfengine"}
    return {
        "schema_version": 11,
        "host": HOST_KEY,
        "domains": {
            "device-trust": _trust(SITE),  # caller-supplied document, passed through
            "supervision": {
                "coverage": "comprehensive",
                "entries": {
                    "service": {
                        "org.example.a.alpha": _expected_service("alpha"),
                        "org.example.b.bravo": _expected_service("bravo"),
                        "org.example.exact.charlie": _expected_service("charlie", "edge"),
                    },
                    "interlock": {
                        "net-ready": _expected_interlock("net-ready", "net_ready"),
                        "disk-ready": _expected_interlock("disk-ready", "disk_ready"),
                    },
                    "unit-writer": {
                        "org.example.a.*": cfengine,
                        "org.example.b.*": cfengine,
                        "org.example.exact.charlie": cfengine,
                        "com.apple.*": {"state": "present", "writer": "apple"},
                    },
                },
            },
        },
    }


def _independent_bytes(document: dict[str, Any]) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


_UNCHECKED = "those tokens are provided by site registries the compiler is not wired to yet"
EXPECTED_DIAGNOSTICS = sorted(
    [
        f"1 `requires` of kind 'path' on host 'mac' not checked: {_UNCHECKED}",
        f"1 `requires` of kind 'secret' on host 'mac' not checked: {_UNCHECKED}",
        "/fixture/services.yml:<line>: service 'alpha' requires 'network:absent', "
        "which nothing on host 'mac' provides",
        "/fixture/services.yml:<line>: service 'delta': host 'mac' is a backup/peer of role "
        "'standby'; not rendered (only `main` receives a role-bound service in this version)",
    ]
)


# --- 1. free declaration order: independent writes -------------------------------


def test_free_declaration_order_gives_the_independently_expected_output(schemas: Schemas) -> None:
    """All 24 service x 24 writer x 2 interlock orders, each with both set-list orders."""
    assert validate_site_model(_fixture().model, schemas) == []
    assert validate_site_model(_fixture(rev=True).model, schemas) == []
    expected = _independent_bytes(_expected_goal_file())
    seen_inputs: set[tuple[str, str, str]] = set()
    for rev in (False, True):
        for services, core, writers in itertools.product(
            itertools.permutations(_base_services(rev)),
            itertools.permutations(_base_interlocks()),
            itertools.permutations(_base_writers()),
        ):
            fx = _fixture(list(services), list(core), list(writers), rev=rev)
            seen_inputs.add(fx.text)
            result = compile_host(fx.model, _host(SITE), schemas)
            assert result.canonical == expected, fx.text
            assert _normalized_diagnostics(result) == EXPECTED_DIAGNOSTICS, fx.text
    # every iteration compiled a textually different input: the permutations are real
    assert len(seen_inputs) == 2 * 24 * 2 * 24


def _reverse_keys(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: _reverse_keys(node[k]) for k in reversed(list(node))}
    if isinstance(node, list):
        return [_reverse_keys(v) for v in node]
    return node


def test_example_site_record_and_key_order_match_the_committed_golden(schemas: Schemas) -> None:
    """The existing example site: 6 service orders x 12 writer orders x 2 key orders."""
    raw = {
        name: yaml.safe_load((SITE / name).read_text(encoding="utf-8"))
        for name in ("services.yml", "roles.yml", "launchd-writers.yml")
    }
    golden = (GOLDEN / "example-site_mac.goal-file.json").read_bytes()
    writers = raw["launchd-writers.yml"]["writers"]
    rotations = [writers[i:] + writers[:i] for i in range(len(writers))]
    writer_orders = rotations + [list(reversed(r)) for r in rotations]
    seen: set[tuple[str, ...]] = set()
    for services, writer_order, reverse in itertools.product(
        itertools.permutations(raw["services.yml"]["services"]), writer_orders, (False, True)
    ):
        docs = {
            "services.yml": {**raw["services.yml"], "services": list(services)},
            "roles.yml": raw["roles.yml"],
            "launchd-writers.yml": {**raw["launchd-writers.yml"], "writers": writer_order},
        }
        if reverse:
            docs = {name: _reverse_keys(doc) for name, doc in docs.items()}
        text = {
            name: yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
            for name, doc in docs.items()
        }
        seen.add(tuple(text.values()))
        model = SiteModel(
            services=load_document_bytes(SERVICES_PATH, text["services.yml"].encode()),
            roles=load_document_bytes(ROLES_PATH, text["roles.yml"].encode()),
            launchd_writers=load_document_bytes(WRITERS_PATH, text["launchd-writers.yml"].encode()),
        )
        assert compile_host(model, _host(SITE), schemas).canonical == golden
    assert len(writers) == 6 and len(seen) == 6 * 12 * 2


# --- 2. defined order and precedence: controls that MUST change the output --------


@pytest.mark.parametrize("kind", ["service", "interlock"])
def test_control_argv_order_is_declared_order_and_changes_the_output(
    kind: str, schemas: Schemas
) -> None:
    name = "charlie" if kind == "service" else "net-ready"
    swapped = (f"/usr/bin/{name}", "--second", "--first")  # only the order differs
    services, core = _base_services(), _base_interlocks()
    if kind == "service":
        services[2] = _service(
            "charlie", "org.example.exact.charlie", bundle="edge", command=swapped
        )
        path = ("service", "org.example.exact.charlie", "command")
    else:
        core[0] = _interlock("net-ready", "net_ready", command=swapped)
        path = ("interlock", "net-ready", "pre_action", "command")
    result = compile_host(_fixture(services, core).model, _host(SITE), schemas)
    node: Any = result.goal_file["domains"]["supervision"]["entries"]
    for key in path:
        node = node[key]
    assert node == list(swapped)
    assert result.canonical != _independent_bytes(_expected_goal_file())


def test_control_without_the_conflict_check_order_would_decide_the_winner(
    schemas: Schemas, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Counterexample: the same byte comparison catches a last-wins compiler."""
    first = _service("alpha", "org.example.a.alpha")
    rival = _service("rival", "org.example.a.alpha", command=("/usr/bin/rival",))
    orders = ([first, rival], [rival, first])
    for order in orders:
        _refusal(_fixture(order).model, schemas)  # the real compiler refuses both

    monkeypatch.setattr(compile_module, "conflict_check", lambda *_a, **_k: ([], []))
    winners = []
    outputs = set()
    for order in orders:
        result = compile_host(_fixture(order).model, _host(SITE), schemas)
        outputs.add(result.canonical)
        entries = result.goal_file["domains"]["supervision"]["entries"]["service"]
        winners.append(entries["org.example.a.alpha"]["command"][0])
    assert winners == ["/usr/bin/rival", "/usr/bin/alpha"]  # last declaration wins
    assert len(outputs) == 2


# --- 3. conflicting writes: refusal and both origins ------------------------------


@dataclass(frozen=True)
class Conflict:
    resource: str  # text identifying the finding
    origins: tuple[str, str]  # block tags of the two writers
    services: tuple[Block, ...] = ()  # extra records added to the base fixture
    writers: tuple[Block, ...] = ()
    core: tuple[Block, ...] = ()
    edge: tuple[Block, ...] = ()


CONFLICTS = {
    "service-name": Conflict(
        "service name 'alpha' is declared twice",
        ("alpha", "rival"),
        services=(_service("alpha", "org.example.a.other", tag="rival"),),
    ),
    "launchd-label": Conflict(
        "entry id 'org.example.a.alpha' on host 'mac' is claimed",
        ("alpha", "rival"),
        services=(_service("rival", "org.example.a.alpha"),),
    ),
    "provided-port": Conflict(
        "token 'port:1001' on host 'mac' is provided by 2",
        ("alpha", "rival"),
        services=(_service("rival", "org.example.a.rival", provides=("port:1001",)),),
    ),
    "auto-service-token": Conflict(
        "token 'service:alpha' on host 'mac' is provided by 2",
        ("alpha", "rival"),
        services=(_service("rival", "org.example.a.rival", provides=("service:alpha",)),),
    ),
    "writer-key": Conflict(
        "launchd unit-writer 'org.example.a.*' is declared twice",
        ("org.example.a.*", "rival"),
        writers=(_writer("prefix", "org.example.a.*", "third-party", tag="rival"),),
    ),
    "writer-overlap": Conflict(
        " overlaps ",
        ("org.example.a.*", "rival"),
        writers=(_writer("label", "org.example.a.alpha", tag="rival"),),
    ),
    "interlock-class-one-bundle": Conflict(
        "defines_class 'net_ready' collides",
        ("net-ready", "rival"),
        core=(_interlock("rival", "net_ready"),),
    ),
    "interlock-class-two-bundles": Conflict(
        "defines_class 'net_ready' collides",
        ("net-ready", "rival"),
        edge=(_interlock("rival", "net_ready"),),
    ),
}


def _conflict_orders(case: Conflict):
    """Every order of whichever list(s) the two conflicting writers live in."""
    services = [*_base_services()[:3], *case.services]
    writers = [*_base_writers()[:3], *case.writers]
    core = [*_base_interlocks(), *case.core]
    for s in itertools.permutations(services):
        yield _fixture(list(s), core, writers, edge=list(case.edge))
    for w in itertools.permutations(writers):
        yield _fixture(services, core, list(w), edge=list(case.edge))
    for c in itertools.permutations(core):
        yield _fixture(services, list(c), writers, edge=list(case.edge))


@pytest.mark.parametrize("name", sorted(CONFLICTS))
def test_conflict_is_refused_in_every_order_and_names_both_origins(
    name: str, schemas: Schemas
) -> None:
    case = CONFLICTS[name]
    relative_orders: set[bool] = set()
    for fx in _conflict_orders(case):
        # a refusal must come from the compiler's checks, not from an invalid fixture
        assert validate_site_model(fx.model, schemas) == []
        findings = _refusal(fx.model, schemas)
        matching = [f for f in findings if case.resource in f]
        assert len(matching) == 1, findings
        for tag in case.origins:
            assert _names(matching[0], fx.origin(tag)), (fx.origin(tag), matching[0])
        a, b = case.origins
        if fx.paths[a] == fx.paths[b]:
            relative_orders.add(fx.lines[a] < fx.lines[b])
    if name != "interlock-class-two-bundles":  # bundle order is fixed in that fixture
        assert relative_orders == {True, False}, "both relative orders must be exercised"


def test_three_claimants_of_one_label_are_all_located_in_every_order(schemas: Schemas) -> None:
    claimants = [
        _service("alpha", "org.example.a.alpha"),
        _service("rival", "org.example.a.alpha"),
        _service("third", "org.example.a.alpha"),
    ]
    for order in itertools.permutations(claimants):
        fx = _fixture(list(order))
        findings = _refusal(fx.model, schemas)
        label = [f for f in findings if "entry id 'org.example.a.alpha'" in f]
        assert len(label) == 2  # pairwise against whichever was declared first
        for claimant in claimants:
            assert any(_names(f, fx.origin(claimant.tag)) for f in label), (claimant.tag, label)


# --- 4. foreign inputs: override order is free, private precedence is defined -----


def _foreign_recipe(directory: Path, services: list[Block]) -> tuple[Path, dict[str, int]]:
    directory.mkdir(parents=True, exist_ok=True)
    text, lines = _assemble(
        "contract_version: 4\n"
        "domains:\n"
        "  supervision:\n"
        "    description: a foreign opt-out that must not win\n"
        "    comprehensive: false\n"
        "    opt_out_reason: deliberately-unmanaged\n"
        "bundles:\n",
        Block(
            "foreign-core-bundle",
            "  core:\n    description: foreign core\n    domain: supervision\n",
        ),
        "services:\n",
        *services,
    )
    path = directory / "services.yml"
    path.write_text(text, encoding="utf-8")
    return path.resolve(), lines


def _foreign_services(ns: str) -> list[Block]:
    return [
        _service("one", f"org.example.a.{ns}-one", role="web"),
        _service("two", f"org.example.a.{ns}-two", role="web"),
    ]


def _two_input_lock(tmp_path: Path, schemas: Schemas) -> SiteLock:
    private = tmp_path / "private"
    private.mkdir()
    inputs = {"alice": _alice_entry("alice"), "bob": _alice_entry("bob")}
    path = _write_lock(private, _make_lock_dict(foreign=inputs))
    return load_site_lock(path, schemas=schemas, site_root=private)


def test_foreign_override_and_recipe_order_are_free_and_private_coverage_wins(
    tmp_path: Path, schemas: Schemas
) -> None:
    lock = _two_input_lock(tmp_path, schemas)
    outputs: set[bytes] = set()
    echoed: set[str] = set()
    diagnostics: set[tuple[str, ...]] = set()
    count = 0
    overrides: dict[str, Path] = {}
    for i, (alice, bob, flags) in enumerate(
        itertools.product(
            itertools.permutations(_foreign_services("alice")),
            itertools.permutations(_foreign_services("bob")),
            itertools.permutations(("alice", "bob")),
        )
    ):
        recipes = {"alice": list(alice), "bob": list(bob)}
        overrides = {}
        for ns in flags:
            overrides[ns] = tmp_path / f"run{i}" / ns
            _foreign_recipe(overrides[ns], recipes[ns])
        result = compile_host(
            _fixture().model, _host(SITE), schemas, overrides=overrides, site_lock=lock
        )
        count += 1
        outputs.add(result.canonical)
        assert result.substituted_inputs == ("alice", "bob")
        tainted = [d for d in result.diagnostics if d.startswith("TAINTED")]
        assert len(tainted) == 1
        echoed.add("alice,bob" if tainted[0].index("alice=") < tainted[0].index("bob=") else "bob,alice")
        diagnostics.add(
            tuple(d for d in _normalized_diagnostics(result) if not d.startswith("TAINTED"))
        )
    assert count == 8
    assert len(outputs) == 1
    assert len(diagnostics) == 1
    assert echoed == {"alice,bob", "bob,alice"}  # only the warning echoes flag order

    supervision = json.loads(outputs.pop())["domains"]["supervision"]
    assert sorted(supervision["entries"]["service"]) == [
        "org.example.a.alice-one",
        "org.example.a.alice-two",
        "org.example.a.alpha",
        "org.example.a.bob-one",
        "org.example.a.bob-two",
        "org.example.b.bravo",
        "org.example.exact.charlie",
    ]
    # defined precedence: both foreign files said "deliberately-unmanaged"
    assert supervision["coverage"] == "comprehensive"

    # ... and the private declaration is what moves it
    private = _fixture().model
    private.services.data["domains"]["supervision"].update(
        comprehensive=False, opt_out_reason="not-yet-migrated"
    )
    changed = compile_host(private, _host(SITE), schemas, overrides=overrides, site_lock=lock)
    assert changed.goal_file["domains"]["supervision"]["coverage"] == "not-yet-migrated"


@pytest.mark.parametrize("pair", ["private-foreign", "foreign-foreign"])
@pytest.mark.parametrize("resource", ["label", "port"])
def test_cross_file_conflict_names_both_origins_in_every_order(
    pair: str, resource: str, tmp_path: Path, schemas: Schemas
) -> None:
    lock = _two_input_lock(tmp_path, schemas)

    def claimant(ns: str) -> Block:
        label = "org.example.a.alpha" if pair == "private-foreign" else "org.example.a.shared"
        port = "port:1001" if pair == "private-foreign" else "port:2000"
        return _service(
            "clash",
            label if resource == "label" else f"org.example.a.{ns}-clash",
            role="web",
            provides=(port,) if resource == "port" else (),
        )

    claiming = ("alice",) if pair == "private-foreign" else ("alice", "bob")
    needle = {
        ("private-foreign", "label"): "entry id 'org.example.a.alpha'",
        ("private-foreign", "port"): "token 'port:1001'",
        ("foreign-foreign", "label"): "entry id 'org.example.a.shared'",
        ("foreign-foreign", "port"): "token 'port:2000'",
    }[(pair, resource)]
    for i, (flags, claim_last, private_order) in enumerate(
        itertools.product(
            itertools.permutations(("alice", "bob")),
            (False, True),
            (_base_services(), list(reversed(_base_services()))),
        )
    ):
        overrides, origins = {}, []
        private = _fixture(private_order)
        for ns in flags:
            records = _foreign_services(ns)
            if ns in claiming:
                records.insert(len(records) if claim_last else 0, claimant(ns))
            overrides[ns] = tmp_path / f"run{i}" / ns
            path, lines = _foreign_recipe(overrides[ns], records)
            if ns in claiming:
                origins.append(f"{path}:{lines['clash']}")
        if pair == "private-foreign":
            origins.append(private.origin("alpha"))
        findings = _refusal(private.model, schemas, overrides=overrides, site_lock=lock)
        matching = [f for f in findings if needle in f]
        assert len(matching) == 1, findings
        assert len(origins) == 2
        for origin in origins:
            assert _names(matching[0], origin), (origin, matching[0])


# --- 5. D16 stays deferred; private depends_on validates targets and cycles ------


@pytest.mark.parametrize("variant", ["no-ordering-fields", "valid-depends-on"])
def test_valid_ordering_fields_add_no_edge_and_do_not_reorder_output(
    variant: str, schemas: Schemas
) -> None:
    """D16 inference stays deferred: valid private `depends_on` adds no goal-file
    edge and produces the exact same canonical output and diagnostics."""
    services = [
        _service("alpha", "org.example.a.alpha"),
        _service(
            "bravo",
            "org.example.b.bravo",
            depends_on=("alpha",) if variant == "valid-depends-on" else (),
        ),
        _service(
            "charlie",
            "org.example.exact.charlie",
            bundle="edge",
            depends_on=("bravo",) if variant == "valid-depends-on" else (),
        ),
    ]
    fx = _fixture(services)
    assert validate_site_model(fx.model, schemas) == []
    result = compile_host(fx.model, _host(SITE), schemas)
    assert result.canonical == _independent_bytes(_expected_goal_file())
    assert result.diagnostics == []


def test_private_depends_on_unknown_target_refused_in_every_order(schemas: Schemas) -> None:
    """Issue #140 ruling: unknown private `depends_on` target is refused by `tendcf compile`."""
    base = [
        _service("alpha", "org.example.a.alpha", depends_on=("no-such-service",)),
        _service("bravo", "org.example.b.bravo"),
        _service("charlie", "org.example.exact.charlie", bundle="edge"),
    ]
    for order in itertools.permutations(base):
        fx = _fixture(list(order))
        assert validate_site_model(fx.model, schemas) == []
        findings = _refusal(fx.model, schemas)
        matching = [f for f in findings if "depends_on unknown service 'no-such-service'" in f]
        assert len(matching) == 1, findings
        assert _names(matching[0], fx.origin("alpha")), matching[0]
        assert "Resolution:" in matching[0]


@pytest.mark.parametrize("cycle_kind", ["self-loop", "two-node", "three-node", "overlapping-scc"])
def test_private_depends_on_cycle_refused_in_every_order(
    cycle_kind: str, schemas: Schemas
) -> None:
    """Issue #140 ruling: private `depends_on` cycles are refused in every declaration order."""
    if cycle_kind == "self-loop":
        base = [
            _service("alpha", "org.example.a.alpha", depends_on=("alpha",)),
            _service("bravo", "org.example.b.bravo"),
            _service("charlie", "org.example.exact.charlie", bundle="edge"),
        ]
        participants = ("alpha",)
    elif cycle_kind == "two-node":
        base = [
            _service("alpha", "org.example.a.alpha", depends_on=("bravo",)),
            _service("bravo", "org.example.b.bravo", depends_on=("alpha",)),
            _service("charlie", "org.example.exact.charlie", bundle="edge", depends_on=("alpha",)),
        ]
        participants = ("alpha", "bravo")
    elif cycle_kind == "three-node":
        base = [
            _service("alpha", "org.example.a.alpha", depends_on=("bravo",)),
            _service("bravo", "org.example.b.bravo", depends_on=("charlie",)),
            _service("charlie", "org.example.exact.charlie", bundle="edge", depends_on=("alpha",)),
        ]
        participants = ("alpha", "bravo", "charlie")
    else:
        # PR #146 R1 M2: overlapping cycles in one SCC (a->b, b->a, a->c, c->b) must name a, b, AND c!
        base = [
            _service("alpha", "org.example.a.alpha", depends_on=("bravo", "charlie")),
            _service("bravo", "org.example.b.bravo", depends_on=("alpha",)),
            _service("charlie", "org.example.exact.charlie", bundle="edge", depends_on=("bravo",)),
        ]
        participants = ("alpha", "bravo", "charlie")

    for order in itertools.permutations(base):
        fx = _fixture(list(order))
        assert validate_site_model(fx.model, schemas) == []
        findings = _refusal(fx.model, schemas)
        matching = [f for f in findings if "depends_on` cycle detected" in f]
        assert len(matching) == 1, findings
        for tag in participants:
            assert _names(matching[0], fx.origin(tag)), (tag, matching[0])
        assert "Resolution:" in matching[0]


def test_depends_on_omission_vs_explicit_null_at_api_boundary() -> None:
    """PR #146 R1 L1: omission is valid; explicit YAML null (`depends_on: null`) is refused."""
    from tendcf.compile import conflict_check
    from tendcf.sitemodel import Document

    omitted = SiteModel(
        services=Document(SERVICES_PATH, {"services": [{"name": "alpha"}]}, {}),
        roles=Document(ROLES_PATH, {"roles": {}}, {}),
        launchd_writers=Document(WRITERS_PATH, {"writers": []}, {}),
    )
    errs_ok, _ = conflict_check(omitted, _host(SITE), [])
    assert errs_ok == []

    explicit_null = SiteModel(
        services=Document(SERVICES_PATH, {"services": [{"name": "alpha", "depends_on": None}]}, {}),
        roles=Document(ROLES_PATH, {"roles": {}}, {}),
        launchd_writers=Document(WRITERS_PATH, {"writers": []}, {}),
    )
    errs_null, _ = conflict_check(explicit_null, _host(SITE), [])
    assert len(errs_null) == 1
    assert "`depends_on` must be a list" in errs_null[0]
    assert "Resolution:" in errs_null[0]


def test_deep_depends_on_chain_and_cycle_avoid_recursion_error() -> None:
    """Iterative traversal handles chains deeper than Python's recursion limit (PR #146 P2)."""
    from tendcf.compile import conflict_check
    from tendcf.sitemodel import Document

    depth = 1500
    acyclic_services = [
        {"name": f"svc-{i:04d}", **({"depends_on": [f"svc-{i + 1:04d}"]} if i + 1 < depth else {})}
        for i in range(depth)
    ]
    model = SiteModel(
        services=Document(SERVICES_PATH, {"services": acyclic_services}, {}),
        roles=Document(ROLES_PATH, {"roles": {}}, {}),
        launchd_writers=Document(WRITERS_PATH, {"writers": []}, {}),
    )
    errs, diags = conflict_check(model, _host(SITE), [])
    assert errs == []
    assert diags == []

    cyclic_services = [
        {"name": f"svc-{i:04d}", "depends_on": [f"svc-{(i + 1) % depth:04d}"]}
        for i in range(depth)
    ]
    cyclic_model = SiteModel(
        services=Document(SERVICES_PATH, {"services": cyclic_services}, {}),
        roles=Document(ROLES_PATH, {"roles": {}}, {}),
        launchd_writers=Document(WRITERS_PATH, {"writers": []}, {}),
    )
    cerrs, _ = conflict_check(cyclic_model, _host(SITE), [])
    assert len(cerrs) == 1
    assert "depends_on` cycle detected" in cerrs[0]
    assert "svc-0000 -> svc-0001" in cerrs[0]
    assert "Resolution:" in cerrs[0]


# --- 6. conflict-report contract checks (closed in issue #140) -------------------


def _duplicate_interlock_orders(schemas: Schemas):
    core = [_interlock("net-ready", "net_ready"), _interlock("net-ready", "other_ready", tag="rival")]
    for order in itertools.permutations(core):
        fx = _fixture(core=list(order))
        assert validate_site_model(fx.model, schemas) == []
        findings = _refusal(fx.model, schemas)
        assert len(findings) == 1 and "interlock id 'net-ready' is declared twice" in findings[0]
        named = {tag for tag in ("net-ready", "rival") if _names(findings[0], fx.origin(tag))}
        yield [t.tag for t in order], named, findings[0]


def test_contract_duplicate_interlock_id_names_both_origins_and_resolution(
    schemas: Schemas,
) -> None:
    for _, named, finding in _duplicate_interlock_orders(schemas):
        assert named == {"net-ready", "rival"}, finding
        assert "Resolution:" in finding

    # Three-way duplicate interlock id also names all three origins in every order.
    trio = [
        _interlock("net-ready", "net_ready"),
        _interlock("net-ready", "other_ready", tag="rival"),
        _interlock("net-ready", "third_ready", tag="third"),
    ]
    for order in itertools.permutations(trio):
        fx = _fixture(core=list(order))
        assert validate_site_model(fx.model, schemas) == []
        findings = _refusal(fx.model, schemas)
        assert len(findings) == 1 and "interlock id 'net-ready' is declared 3 times" in findings[0]
        for tag in ("net-ready", "rival", "third"):
            assert _names(findings[0], fx.origin(tag)), (tag, findings[0])
        assert "Resolution:" in findings[0]


HUB = "org.hub.*"
SPOKES = ("org.hub.x.*", "org.hub.y.*")


def test_contract_three_way_writer_overlap_names_every_writer(schemas: Schemas) -> None:
    """PR #146 R1 L2: require each expected (spoke, hub) pair, both origins, and remedy in the same finding."""
    trio = [_writer("prefix", key) for key in (HUB, *SPOKES)]
    orders_checked = 0
    for order in itertools.permutations(trio):
        orders_checked += 1
        fx = _fixture(writers=[*_base_writers(), *order])
        assert validate_site_model(fx.model, schemas) == []
        findings = _refusal(fx.model, schemas)
        for spoke in SPOKES:
            pair_findings = [
                f
                for f in findings
                if f"'{spoke}'" in f
                and f"'{HUB}'" in f
                and " overlaps " in f
                and _names(f, fx.origin(spoke))
                and _names(f, fx.origin(HUB))
                and "Resolution:" in f
            ]
            assert len(pair_findings) == 1, (order, spoke, findings)
    assert orders_checked == 6


def test_private_and_foreign_interlock_multi_claimant_id_and_class_reported_in_both_orders(
    tmp_path: Path, schemas: Schemas
) -> None:
    """PR #146 R1 M1: two private interlocks + one foreign interlock colliding on both id and defines_class."""
    lock = _two_input_lock(tmp_path, schemas)
    priv_a = _interlock("alice--net", "alice__ready", tag="priv-a")
    priv_b = _interlock("alice--net", "other_class", tag="priv-b")

    foreign_dir_a = tmp_path / "m1-alice"
    foreign_dir_b = tmp_path / "m1-bob"
    foreign_dir_a.mkdir()
    foreign_dir_b.mkdir()
    alice_text, alice_lines = _assemble(
        "contract_version: 4\n"
        "domains:\n"
        "  supervision:\n"
        "    description: foreign\n"
        "    comprehensive: false\n"
        "    opt_out_reason: deliberately-unmanaged\n"
        "bundles:\n"
        "  core:\n"
        "    description: foreign core\n"
        "    domain: supervision\n"
        "    interlocks:\n",
        _interlock("net", "ready", tag="foreign-net"),
        "services:\n",
        *_foreign_services("alice"),
    )
    alice_path = foreign_dir_a / "services.yml"
    alice_path.write_text(alice_text, encoding="utf-8")
    _foreign_recipe(foreign_dir_b, _foreign_services("bob"))
    foreign_origin = f"{alice_path}:{alice_lines['foreign-net']}"

    for priv_order in ((priv_a, priv_b), (priv_b, priv_a)):
        fx = _fixture(core=list(priv_order))
        assert validate_site_model(fx.model, schemas) == []
        findings = _refusal(
            fx.model,
            schemas,
            overrides={"alice": foreign_dir_a, "bob": foreign_dir_b},
            site_lock=lock,
        )
        id_findings = [f for f in findings if "namespaced interlock id 'alice--net' collides" in f]
        cls_findings = [f for f in findings if "namespaced defines_class 'alice__ready' collides" in f]
        assert len(id_findings) == 1, findings
        assert len(cls_findings) == 1, findings
        for origin in (fx.origin("priv-a"), fx.origin("priv-b"), foreign_origin):
            assert _names(id_findings[0], origin), (origin, id_findings[0])
        assert "Resolution:" in id_findings[0]
        for origin in (fx.origin("priv-a"), foreign_origin):
            assert _names(cls_findings[0], origin), (origin, cls_findings[0])
        assert "interlock 'alice--net'" in cls_findings[0]
        assert "Resolution:" in cls_findings[0]

    # PR #146 R2 M1: distinct interlock IDs colliding on a composed defines_class must each be
    # named alongside their own source origin.
    priv_one = _interlock("private-net", "alice__ready", tag="priv-one")
    priv_two = _interlock("another-net", "alice__ready", tag="priv-two")
    for priv_order in ((priv_one, priv_two), (priv_two, priv_one)):
        fx = _fixture(core=list(priv_order))
        assert validate_site_model(fx.model, schemas) == []
        findings = _refusal(
            fx.model,
            schemas,
            overrides={"alice": foreign_dir_a, "bob": foreign_dir_b},
            site_lock=lock,
        )
        cls_findings = [f for f in findings if "namespaced defines_class 'alice__ready' collides" in f]
        assert len(cls_findings) == 1, findings
        for expected_pair in (
            f"interlock 'private-net' ({fx.origin('priv-one')})",
            f"interlock 'another-net' ({fx.origin('priv-two')})",
            f"interlock 'alice--net' (override 'alice' ({foreign_origin}))",
        ):
            assert expected_pair in cls_findings[0], (expected_pair, cls_findings[0])
        assert "Resolution:" in cls_findings[0]


def _bundle_collision(
    tmp_path: Path, schemas: Schemas
) -> tuple[str, Fixture, tuple[Path, int]]:
    """The refusal, the private fixture, and the foreign `core` bundle (file, key line)."""
    lock = _two_input_lock(tmp_path, schemas)
    private = Block(
        "private-bundle",
        "  alice--core:\n    description: private\n    domain: supervision\n",
    )
    fx = _fixture(extra_bundle=private)
    overrides, foreign = {}, {}
    for ns in ("alice", "bob"):
        overrides[ns] = tmp_path / ns
        path, lines = _foreign_recipe(overrides[ns], _foreign_services(ns))
        foreign[ns] = (path, lines["foreign-core-bundle"])
    assert validate_site_model(fx.model, schemas) == []
    findings = _refusal(fx.model, schemas, overrides=overrides, site_lock=lock)
    matching = [f for f in findings if "'alice--core' collides with an existing bundle" in f]
    assert len(matching) == 1, findings
    return matching[0], fx, foreign["alice"]


def test_contract_private_foreign_bundle_collision_names_both_origins_and_resolution(
    tmp_path: Path, schemas: Schemas
) -> None:
    finding, fx, foreign = _bundle_collision(tmp_path, schemas)
    _assert_names_both_bundles(finding, (SERVICES_PATH, fx.lines["private-bundle"]), foreign)
    assert "Resolution:" in finding


def _assert_names_both_bundles(finding: str, *bundles: tuple[Path, int]) -> None:
    """Each bundle is located by its key line or the first line of its mapping
    (what `Document.where` records); no other line of that file counts."""
    for path, key_line in bundles:
        assert any(_names(finding, f"{path}:{n}") for n in (key_line, key_line + 1)), finding


def test_control_bundle_location_check_accepts_only_the_bundle_lines() -> None:
    """Control test built from a fixed neutral prefix (not live compiler output)."""
    private = (Path("/fixture/services.yml"), 14)
    foreign = (Path("/foreign/alice/services.yml"), 8)
    neutral = "override 'alice': namespaced bundle 'alice--core' collides with an existing bundle"

    def message(private_line: int, other_line: int) -> str:
        return f"{private[0]}:{private_line}: {neutral} (and {foreign[0]}:{other_line})"

    for p in (private[1], private[1] + 1):
        for f in (foreign[1], foreign[1] + 1):
            _assert_names_both_bundles(message(p, f), private, foreign)
    wrong = [
        message(private[1], line) for line in (1, foreign[1] - 1, foreign[1] + 2, 80, 999)
    ] + [message(line, foreign[1]) for line in (1, private[1] - 1, private[1] + 2, 999)]
    for finding in [neutral, *wrong]:
        with pytest.raises(AssertionError):
            _assert_names_both_bundles(finding, private, foreign)


def _class_collision(schemas: Schemas) -> tuple[str, Fixture]:
    fx = next(_conflict_orders(CONFLICTS["interlock-class-one-bundle"]))
    matching = [f for f in _refusal(fx.model, schemas) if "defines_class 'net_ready' collides" in f]
    assert len(matching) == 1
    return matching[0], fx


def test_contract_interlock_class_collision_offers_a_resolution(schemas: Schemas) -> None:
    finding, fx = _class_collision(schemas)
    for tag in ("net-ready", "rival"):
        assert _names(finding, fx.origin(tag)), (tag, finding)
    assert _offers_class_remedy(finding), finding


# An instruction at the start of a clause that would end a class collision. A
# listed set of wordings, not a reading of English: extend it if the compiler
# words its remedy another way.
_CLASS = r"\b(?:defines_class|class(?:es)?)\b"
_CLAUSE = r"(?:[^.;]|\.(?!\s))*?"  # a period inside a path does not end a clause
_CLASS_REMEDY = re.compile(
    r"(?:[.;:,]\s+|\s—\s+|\bor\s+)(?:please\s+)?(?:"
    # change/rename the class itself (renaming an interlock id does NOT end a class collision)
    rf"(?:rename|change)\s+(?:(?:one|each|a|the|its|their)\s+)?(?:of\s+the\s+)?(?:interlock(?:'s)?\s+)?`?{_CLASS}`?"
    rf"|(?:rename|change)\b(?!\s+of\b)(?:(?!\b(?:interlocks?|to\s+avoid|to\s+fix|to\s+resolve)\b)(?:[^.;]|\.(?!\s)))*?\bso\s+(?:its|their)\s+`?{_CLASS}`?\s+(?:differs|is\s+(?:distinct|unique|different))\b"
    # the compiler's other duplicate messages: "rename one; X must be unique"
    rf"|(?:rename|change)\s+one\s*;\s*`?{_CLASS}`?\s+must\s+be\s+unique"
    # or drop one of the two declarations
    rf"|(?:remove|delete|drop)\b{_CLAUSE}\b(?:one|interlocks?|declarations?|duplicate)\b"
    r"|keep\s+(?:only\s+)?one\b"
    # or ask for another value, naming the class in the same clause
    r"|(?:give|choose|pick|use|assign|set|make)\b"
    rf"(?={_CLAUSE}\b(?:another|other\s+than|different|distinct|unique|new)\b)"
    rf"(?={_CLAUSE}{_CLASS})"
    r")",
    re.IGNORECASE,
)


def _offers_class_remedy(finding: str) -> bool:
    return _CLASS_REMEDY.search(finding) is not None


_NEUTRAL_CLASS_COLLISION = (
    "/fixture/services.yml:10: interlock 'rival' defines_class 'net_ready' "
    "collides with interlock 'net-ready' (/fixture/services.yml:4)"
)


@pytest.mark.parametrize(
    "suffix",
    [
        ". Resolution: rename one defines_class",
        ". Rename one `defines_class`",
        "; give each interlock a distinct class",
        ". To fix, choose a different defines_class",
        ". Resolution: keep one declaration per class",
        ". Remove one of the two interlocks, or make their classes unique",
        ". Resolution: drop one of the two interlocks",
        ". Resolution: rename one; `defines_class` must be unique per bundle",
        ". Resolution: only one may define it \u2014 remove the duplicate `defines_class`",
        ". Resolution: give 'rival' a defines_class other than 'net_ready'",
        ". Change the entry in services.yml so its defines_class differs",
    ],
)
def test_control_class_remedy_check_accepts_equivalent_wording(suffix: str) -> None:
    assert _offers_class_remedy(_NEUTRAL_CLASS_COLLISION + suffix)


@pytest.mark.parametrize(
    "suffix",
    [
        "",
        ". Resolution:",
        ". Resolution: ",
        ". Resolution: see the guide",
        ". Rename",
        "; the class is already in use by interlock 'net-ready'",
        ". Both interlocks set the same class",
        ". Rename one of the interlocks",
        ". Rename one of the interlocks to avoid the class collision",
        ". Give the interlock a new id",
        ". Resolution: set defines_class 'net_ready'",  # no other value asked for
        ". Resolution: remove it",  # no object
        " which both interlocks use as a different class",  # not an instruction
        ". Keep in mind interlock 'net-ready' was declared first",
        ". Change of defines_class is not allowed",
    ],
)
def test_control_class_remedy_check_rejects_labels_and_restatements(suffix: str) -> None:
    assert not _offers_class_remedy(_NEUTRAL_CLASS_COLLISION + suffix)
