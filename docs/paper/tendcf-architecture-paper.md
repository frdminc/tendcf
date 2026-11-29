# tendcf: A Configuration Management Architecture for AI-Authored Configuration

Daniel Joseph Barnhart Clark (djbclark@mit.edu). Revised 29 November 2026.

Implementation and validation claims refer to the [source revision](https://github.com/frdminc/tendcf/tree/bb992d8d8d5c4af21aa41a02242e0d5ee9ac3d36). Historical
observations carry their own dates. The [architecture guide](tendcf-architecture-guide.md)
explains the design, and the [implementer map](../architecture/architecture-DEFINITIVE-v3.md)
records its decisions and rollout order.

---

## Abstract

Configuration written by AI agents still has to converge when a device
is offline, and its owner needs to know what a proposed change will do.
We describe tendcf, which compiles layered site declarations into a
canonical goal file for one device and projects it into CFEngine's
native JSON data layer. The design lets an author declare locally what
a service provides and requires. An owner-approved difference between
successive goal files defines what the device may adopt.

We evaluate the implemented compiler and policy separately from the
proposed release and consent path. At the study revision, hosted checks
covered 16 schemas and rejected 316 negative fixtures across three
validation layers. Linux virtual machines exercised a systemd service
lifecycle, and the project recorded one Linux host canary. Integration
work in August produced 23 proposed upstream defect fixes, 22 with
discriminating tests. These observations show where a typed configuration
can lose its intended meaning between compiler and execution engine.
They do not measure fleet reliability, operator effort or the effectiveness
of owner consent. The first planned deployment pairs a macOS server
with an Android client.

---

## 1. Motivation

The site is heterogeneous rather than uniform — Apple Silicon macOS, Linux
across at least two architectures, and Android devices reached through
Termux, a forked Shizuku, and a local agent — and it is held by more than one
trusted operator rather than administered by a single authority. The design's
stated goals are to extend software freedom to configuration glue — the
generic layer is publishable, and an adopter should be able to supply their
own facts and run it unmodified — and to give the eventual users of managed
devices the ability to *understand and refuse* a proposed change to their own
computer — using **their** AI, not ours. An adopter may work directly on configuration or use an AI to propose
and explain changes. The first intended adopters are administrators who
already share Nix configurations.

That framing produces the usual requirements (portability, no permanent
control node, a signed update path) and one unusual one.

**The unusual requirement is who writes the configuration.** Here the answer
is: AI agents, as the primary authorship model, with human authorship as the
exception. This is not a prediction about the industry; it is the operating
assumption this design is built under. The consequence we care about is that
the *cost structure of a configuration language changes* when its principal
author is a machine with a bounded context window, and several decisions that
are settled under human authorship become live again.

### 1.1 Scope, and where it stops applying

Every design choice below is scoped to a specific envelope: a fleet small
enough that no single role is dedicated to operating it, heterogeneous enough
that no OS-native tool covers it alone, and connected intermittently enough
that waiting on a reachable central server is not an option.

Two groups of limits follow. The first three bound the mechanisms borrowed
from Bcfg2: there is prior art, a reader can check them, and this fleet is
arguably already over two of them. Each names the point at which a different
architecture — not a variant of this one — is the better choice.

- **Local-first reporting (§2.4, §5.3) stops paying for itself once a
  fleet-wide query becomes routine rather than exceptional.** A JSONL record
  per device is free — CFEngine's local promise-outcome log must be captured
  regardless — for as long as "did host X converge" is the dominant question.
  Once "did the rollout land everywhere" (§9.6) needs an answer with bounded
  staleness often enough to matter, the honest fix is the central statistics
  spine Bcfg2 already builds, not a federation layer retrofitted onto a
  local-first design.
- **Derived dependency edges (§4.1, §5.1) stop being the cheaper mechanism
  once role interleaving is the common case rather than the exception.**
  §5.4's audit found no genuine cross-role DAG in the roles examined;
  inference earns its keep precisely where explicit edges would otherwise be
  rare, which is where roles are largely independent. A site where most
  roles genuinely depend on several others has an ordering problem that has
  become Puppet's catalog-compilation problem, and a design built to resolve
  one true DAG deterministically is then the better fit.
- **The signed-release-as-artifact model (§2.5, §5.2) stops being adequate
  once changes must land on a bounded clock across the whole fleet** — an
  active-incident patch under a compliance deadline, for instance.
  Ahead-of-time rendering optimizes for devices that are routinely
  unreachable at authoring time; a fleet whose devices are reliably reachable
  and whose changes carry real time pressure is better served by Bcfg2's
  render-on-request model (§5.2) or a push-capable policy server, where the
  server's live knowledge of what each client needs is exactly what this
  design gives up.

The second group concerns the trust and consent layer.

- **Device-local consent is a requirement with a test still outstanding.**
  Ordinary releases must be unable to replace the owner's trust root.
  Reference tests can check decisions against an existing root. They cannot
  show who controlled enrollment on an actual device. Standing approval
  delegates root-equivalent authority within the grant (§2.5).
- **Refusal is offered, not exercised.** Every mechanism converges toward one
  authored intent; the stated purpose is to let people diverge from it. There
  is no reconciliation path, no skew budget, and no re-entry of a personal
  branch into the conflict check. Once per-device divergence is normal rather
  than exceptional, the fleet needs a design where shared invariants are
  negotiated between sovereign devices rather than compiled from one source.
- **The signing model is sized for one operator, and §1 promises more than
  one.** The limit is the second operator who must author a release without
  the first's key: threshold signing, delegation, per-role scoping,
  co-operator revocation. That is a different trust architecture, triggered
  by a condition §1 states as *already true*.
- **A comparison of two documents bounds what is described, not what happens
  on the way there.** A package install runs the vendor's maintainer scripts
  as root; a `command:` is arbitrary code at launch. Where the threat is
  hostile effects rather than hostile declarations, the answer is OS-level
  confinement — a different enclosure, not a different plan format — and this
  design does not have one.
- **The threat model outgrows this design at the compromised authoring
  agent.** Most of the configuration is written by AI agents (§3). A
  prompt-injected authoring agent that produces a Site Model compiling to a
  valid, signed goal file, briefed to the reviewer's own model by a generated
  semantic layer, is inside every control described here. Past that point the
  answer is two-party authoring review, an independent party reproducing the
  release from the Site Model, or n-of-m sign-off — none of which is this.
- **Below some engineering budget, a much smaller system delivers most of
  this.** Every limit above assumes the system exists; §8 says most of it does
  not, and there is one builder. A signed tarball of rendered per-host state
  plus a convergent applier is a large fraction of the value at a fraction of
  the cost. A reader deciding whether to adopt needs that boundary more than
  any of the others.

None of these is a claim that the design fails outside its envelope — each is
a claim about where a *different* design starts winning on its own terms,
which is the comparison §5 and §9 return to throughout.

The rest of the paper: §2 describes the architecture in enough detail to
argue about (including composition layers, per-device trust, peer actions,
and token discovery); §3 the design rule we derive; §4 two places that
rule shows up in the Site Model; §5 where we depart from Bcfg2 and why;
§6 what we took from it; §7 what building on CFEngine actually cost, which
is the only empirical result here; §8 an honest account of validation
status, which is otherwise thin; §9 the open questions we would most like
attacked.

---

## 2. Architecture

### 2.1 The Site Model: facts in layers, behavior in tendcf

Git-repo count is not the composition mechanism. Layers are roles:

- **tendcf** (public) — engine, schemas/types, generic adapters, default
  advisor prompt, and the compiler with its plugins (§2.2).
- **site-shared** (optional, public) — reusable recipes, not live inventory.
- **foreign site-shared** — other people's recipes, listed as read-only inputs.
- **site-private** (never an input) — this site's facts: inventory,
  allocations, secret *names*, trust policy, extra advisor prompt. Holds the
  lockfile that pins everything else.
- **tool forks** (optional) — sudo-secretspec, Shizuku, only if patching
  them.

Site-private holds a lockfile (flake-style inputs) that pins tendcf,
site-shared, foreign shared sites, and optional tool forks. The compiler is
part of tendcf, so one tendcf pin covers schemas and compiler together
(decided and done 2026-11-13: the compiler is under `compiler/`, and the
separate `frdminc/nix2cf` repository is archived). The signed release is
the deploy
artifact. There is no lockstep of sibling checkouts
that must share one tag. Collision of the same identity from two peer inputs
is a **compile error**. Only site-private may bind a winner
(`caddy: from: alice`) or a short name. Never silent last-wins. Foreign
inputs are namespaced (`alice.caddy`) so auto-provided service tokens do not
collide.

Every fact about *this* site lives in schema-validated JSON/YAML files called
the Site Model. Behavior lives in generic code in tendcf that holds no facts
and is therefore publishable. Adapters translate. Every config tool —
CFEngine, the toolchain bootstrapper, Nix for builds — is a *consumer* of
that data and is individually replaceable. An adopter supplies their own Site
Model through the same schema.

**Inventory is private by default.** Site-shared may ship device *kinds*,
example inventories, and explicit exports (public endpoints, role
advertisements) only for fields the private site marked exportable. A host
identity in trust and ChangePlans is the **device public key**, not the
hostname.

Three record types matter for what follows. `services.yml` holds one record
per service (name, run-as user, argv command, environment as secret *names*
only, role binding, owning writer, supervisor); every systemd unit, launchd
plist, runit service, or Jobber job in the fleet is a rendering of one such
record. `roles.yml` maps a feature role to `{main, backups[], peers[]}` —
this is how "the control node" is dissolved into data, since any host may
hold any role. Unit-writer registries declare exactly one writer per
unit-name prefix for every supervisor, killing a two-writers hazard at the
source. launchd is one adapter, not the model.

Schemas and types belong in tendcf (`schema/`, `examples/`,
`tools/schema_lint.py`). The compiler (`tendcf compile`, §2.2) is a tool;
its code and the schemas now share a repository. A schema change affects
the interface available to every site. A hostname change is site data.

NixOS-style modules are the intended authoring interface, and the rendered
data can also be written directly as YAML or JSON. The shipped `nix2cf`
frontend supports restricted plain Nix expressions via `tendcf eval-nix`.
Options such as `mkOption` and `mkIf` and import of existing module
configurations with matching option names remain design work.

### 2.2 The compiler: a pure function into CFEngine's own data layer

A compiler, `tendcf compile`, reads the Site Model and renders a per-host
goal file, which the device projects, after approval, into the
`host_specific.json` half of CFEngine augments — `def.json` /
`host_specific.json` — CFEngine's native JSON data-injection layer (§2.5).
The compiler is a tool, not the home of schemas.

The compiler merges the site, role and host declarations, checks for
conflicts, and renders a canonical version-9 goal file for one named host.
It requires the host key, platform and supervisor. For macOS, the launchd
renderer accepts selected services. On Linux, the systemd and runit
renderers record the supervisor when no service is selected and refuse
selected services. A NixOS host can receive a deliberately unmanaged
supervision goal and must keep its services in its Nix configuration.
Android has no compiler target at this revision. Dependency inference is
deferred. The device policy and the compiler have different coverage:
the policy can run a systemd service from already-projected data.

In-tree plugins use a static import table. Out-of-tree plugins require
a site-private pin, verification against an offline OpenPGP trust policy,
and isolated wheel staging. The compiler can select one site from a
multi-site workspace and resolve pinned foreign inputs from a local
content-addressed cache. Release checks reject development overrides.
The build tools verify trust roots, digest-bound recipe verdicts,
ceremony markers and signed attestations. These checks establish properties
of the inputs they examine. They do not establish the provenance of a
deployed release. At the cutoff, the two-job pipeline and TUF signing
were under review in [Step 6e](https://github.com/frdminc/tendcf/pull/133). A plugin executes trusted code on the
builder and can misrepresent site intent even when its output validates.

Two details of that layer are load-bearing and neither is obvious from the
documentation; we state them because we got both wrong first. **The version
floor is 3.18, not 3.7.** 3.7.0 put augments into the Masterfiles Policy
Framework and 3.7.3 back-ported `def.json` parsing into the core agent, but
`$(sys.workdir)/data/host_specific.json` has only been parsed since 3.18.0,
so a design using both files inherits the later floor. **And YAML is not a
valid augments input** — the agent reads JSON only.
YAML remains an authoring format for the Site Model and never reaches a
device.

More consequential: **the two files are read by two different loaders into
two different variable scopes.** `def.json` goes through `LoadAugmentsData()`
and lands under `def.*`; `host_specific.json` goes through CFEngine's CMDB
loader (`LoadCMDBData`/`ReadCMDBVars` in `libpromises/cmdb.c`), and a bare,
unprefixed key there defaults to namespace `data`, scope `variables` — so a
policy reads it as `$(data:variables.<key>)`, not `$(def.<key>)`. Our first
draft of the generic bundle assumed the augments scope for both and was
silently wrong: the variables simply did not exist, with no error. That is
the §3.2-item-1 problem in its natural habitat, and it is why every
non-obvious claim in this section was confirmed against a running build
rather than read off a page.

The standard Masterfiles Policy Framework is already substantially
data-driven on top of that layer, so for the common case the compiler emits
*data*, not promise text: a generic bundle written once handles "this
package is present and pinned, these directories exist, this service is
loaded" for any entry in the data. Only promise types the stock library does
not cover need policy text, and that is templated from typed option values
rather than synthesized. The generic policy has launchd and systemd branches (§8).

Merging of the site → role → host layers happens once, in the compiler,
before render — we do not additionally use CFEngine's `mergedata()`, on the
same grounds we do not hand-maintain two type systems.

The intended pipeline has four stages: merge, conflict check, dependency
inference (deferred), and render. The conflict check is a separate stage over
already-merged declarations rather than logic fused into the type
definitions, so that adopting the Nix module system's priority algebra
(`mkDefault`/`mkForce`/`mkOverride`) later is a policy change at one stage
and not a schema redesign.

A reviewer can render one host's proposed goal offline and compare it
with the stored baseline. The compiler now implements merge, conflict
checking and rendering. This enables the self-checking workflow of §6.2.
A stronger reproducibility claim requires a fixed toolchain as well as pinned inputs.

**Where it runs:** operator machine or CI. Consented devices receive a
signed artifact. They do not run the compiler or any of its plugins; Nix
runs on a device only where it already is that host's configuration
system (NixOS, nix-darwin).

**This compile-to-native-format shape is not new.** A typed or module-based
authoring language compiling to an existing execution engine's native format
is an established pattern: NixOS's own module system compiles down to
`systemd` unit files [18], `nix-darwin` compiles Nix modules to `launchd`
agents and macOS `defaults` [19], and `cdk8s` synthesizes typed code into
Kubernetes YAML [20] (`cdktf` did the same into Terraform JSON before
HashiCorp deprecated it in December 2025 [21]). The pairing here is Site
Model data into CFEngine's existing execution environment. CFEngine is
an implementation choice motivated by offline convergence.

### 2.3 Deployment shape: no policy server, push and pull as one mechanism

In the proposed deployment each device converges locally. A service
provider can archive logs or relay updates without becoming a required
control node. Push and pull are delivery modes. A recipient must verify
the update handshake and enforce its own approval policy. The end-to-end
path remains to be demonstrated.

The proposed first handshake checks a trusted signature, freshness,
the intended device and owner approval. Transport authentication alone
cannot establish those properties. The first protocol is scoped to signed
goal bytes and a counter; the longer-term release design uses TUF metadata.

**Supervisors are adapters.** A service record is one fact. The host's
`supervisor` field (or a platform default) selects the renderer: systemd,
launchd (macOS example), runit via termux-services, Jobber, OpenRC / s6 /
dinit when a real host needs one. Packages on Linux come from CFEngine's
package modules. File and service idioms are taken from ncf / Rudder generic
methods as a vendored, stripped reference — not as a runtime.

This shape was scoped out of an earlier revision on the belief that CFEngine
required dedicated policy-server infrastructure and an SSH push model. Both
beliefs were wrong, and had entered the design as an analyst's unvalidated
assumptions rather than as checked constraints. We record it because it
changed the answer: once the practical objections dissolved, CFEngine was
the better fit on its own terms, not an acceptable substitute.

**The no-control-node property is CFEngine's own, not ours.** Promise
Theory was formalized as a model of autonomous agents specifically to rule
out client-server protocols that push data to a controller [6]; nothing
about "no control node" is this paper's invention, and it is the actual
reason §2 chooses CFEngine over the alternatives. What CFEngine's own
documentation prescribes as its standard deployment, though, is not this:
it is hub-and-spoke, one policy server, clients pulling from it [23]. What
makes "every host runs its own `cf-serverd`" a real option rather than a
misreading is a documented CFEngine primitive for exactly this — bootstrap
sets a host as its own policy hub when its declared server address is
itself [23] — applied here fleet-wide, off a shared git-synced source,
which is not CFEngine's textbook case either. The closest prior art for
that specific combination — an in-place agent pulling desired state from
git, no push, no reachable control plane holding credentials — is GitOps,
coined by Weaveworks and carried forward by Flux under the CNCF since 2019
[22], structurally the same shape applied here to CFEngine promises across
a heterogeneous OS/Android fleet instead of to Kubernetes manifests across
clusters. For the often-off-device half specifically, balenaCloud is the
closest working system solving the same problem — offline-tolerant
updates, connectivity-degradation tracking [24] — with one real
architectural difference: tendcf aims to let a device converge offline,
even when its archive and update peers cannot be reached.

### 2.4 The record of truth is local

Capture and index are different files. The durable capture is append-only
JSONL, one `write()` per event, filled from CFEngine's local promise-outcome
log. The queryable index is SQLite, rebuildable from JSONL; on Android it
is intended to live inside the thin Kotlin agent. Linux and macOS are
designed to run a small validate-and-project command. The reference
projector exists; on-device integration and index ownership remain open.

The grounds are narrower than the local-first literature's [25], and one of them
is an operational fact about this fleet rather than a principle. On CFEngine
Community the local capture must be built regardless, so local-as-record is
the null option and central-as-record is a second system to keep complete and
in sync. And devices in this fleet demonstrably go unreachable — flaky ADB
over wireless, Android boot-recovery failures, offline peers — so any central
copy fed by best-effort sync is incomplete during exactly the windows one
would want it.

The first Android deployment is designed to run CFEngine inside Termux.
A thin Kotlin agent owns the Android-side log and index. The two apps have
separate identities and private storage. This division of labor has been
chosen; the complete Android data path has yet to be demonstrated.
For security events, the repository includes a hash-chained log, offline
spool, root-owned shipper and append-only SSH sink. An archive on the Mac
is part of the first deployment milestone. The device remains the source
for its own convergence state, and an offline device can be ahead of the archive.

We keep the outcome vocabulary of `ncf` — Rudder's library of parameterized
CFEngine generic methods, which we vendor as a reference corpus rather than
depend on — verbatim: `success`/`repaired`/`error`/`n-a` in enforce mode,
`compliant`/`noncompliant`/`error`/`n-a` in audit mode. It is a well-tested
structured vocabulary and only the sink is changing.

### 2.5 Releases carry a goal file; the device applies only an approved diff

The release design distributes versioned, signed goals to devices. The
per-host payload of that release is the device's **complete canonical goal
file**: one fully resolved JSON document describing the whole managed state
of that host. The device computes the **diff** between the goal file it has
already approved and the one the release proposes — that diff *is* the
ChangePlan — and the on-device executor is a **validator** over it,
comparing two canonical documents against the approved diff and performing
no policy interpretation.

**CFEngine never reads the goal file.** The goal file is the object consent
binds to, and it is the wrong shape for the agent: augments consumes a
narrow `{"vars": {…}}` document and skips every other top-level key in
silence. So a **projection** step, running device-side and only after
approval, re-keys the approved state into that shape. The projection is
policy-free by construction — it copies each entry's declared `state`
verbatim and decides nothing — which is what keeps the decisions that
matter (present versus absent, whether an interlock's guard is met) inside
the reviewed policy rather than inside an unreviewed transform. The
projection is derived from the goal file, is not itself signed, and is not
the whole document. Getting this wrong in the obvious way — signing what
the agent reads instead of what the person approved — would put the
consent gate on the wrong artifact, so the split is deliberate. A reference
projector exists and CI gates it against golden bytes (§8).

An earlier design put a closed `capability` vocabulary and per-operation
`resources` in the plan and had the executor refuse any effect outside the
declared set. It is withdrawn. CFEngine has no runtime capability
confinement, so such an executor could only be a pre-flight *interpreter* of
the vocabulary plus a proof that the vocabulary describes what the rendered
policy actually does; neither artifact exists, and neither is in budget for
one unfunded builder. Coverage instead closes by construction: compiler and
validator share one schema and fail together.

The distinction we are drawing is between "apply this bundle because its
hash is signed" and "apply only this difference, because a person approved
exactly it." The first authenticates the author; only the
second constrains the effect. Signing itself is an unremarkable TUF [26]
subset sized for one operator, plus a durable per-client high-water mark so
replay, freeze, and downgrade are closed. The first trusted root is enrolled
out of band: install shows the fingerprint, and the person compares it to a
channel they already trust. TOFU is not used for consented devices. Later
root rotation is in-band (threshold of old **and** new keys). Threshold
compromise of root is again out of band. Revocation, freeze detection, and
high-water rejection tighten what may run.

The design lets an owner enroll standing approval, wait-for-user, or refusal. Enrollment
is optional. Under ruling R9 the owner knowingly delegates root-equivalent
authority within the grant. A reference engine checks the grant, its scope,
the current baseline and the replay state. Some changes require a fresh
owner decision. The repository tests the engine in isolation. An end-to-end
device validator and an owner-facing consent flow are still milestones.

The planned review interface shows the owner the affected entries and a
safety score on a 0–100 scale. Mechanical checks set a ceiling (initially
95), and an AI reviewer can lower it. The score is advisory. Measuring
false alarms and missed findings requires a labeled corpus.

Layered on the verifiable plan is a *semantic* layer — generated, cached,
and written for a language model to read: "this bumps a TLS library across a
CVE and restarts the public proxy." The semantic layer briefs a user and
their advisor; it never authorizes. Only the verifiable layer, checked by
the executor, authorizes. Where the prose can be filled in from the plan's
typed fields, it is. Where it has to be written freely, it must point at the
exact fields it is summarizing.

We never run their model, see their prompt, or see the conversation. We
offer a change and accept a signed yes/no, the same shape as a Kubernetes
admission webhook. At install they enroll an **advisor key** (or a local
app/socket) in site-private. tendcf ships a suggested default prompt as a
replaceable public file; they may append or replace it. Modes: auto-review,
or a conversation with them first. Return path: `accept | reject`, signed by
the enrolled key, bound to that plan's nonce. Timeout is deny. Advisor down
→ fail closed for *installs* (revocation still applies). Custom tools
(OpenPGP web of trust, a transparency log, a chain, gossip of signed
apply-attestations) are theirs. Consensus among "everyone waiting for
everyone else" is a separate project that consumes attestations. tendcf
owes: the ChangePlan, optional exportable apply-attestations, the
`accept | reject` slot. The proposing side and the consenting side are
different programs. The advisor never authorizes; the executor does, against
the signed grant. A personal branch is theirs, applied under their consent;
it never auto-merges into anyone else's trust domain.

### 2.6 Three worked examples: input to output

The rest of §2 describes the pipeline in the abstract. This section shows it
on two concrete Site Model records, chosen because they are the two
mechanisms §4 and §6 argue hardest for: an inferred dependency edge with
mandatory attribution, and an interlock. A third example follows the two,
showing the same interlock as running code rather than as intent.

**A note on provenance, because it matters for how to read these.** The
*inputs* below are verbatim excerpts from
[`examples/services.yml`](../../examples/services.yml)
— a real fixture, schema-validated by `tools/schema_lint.py` against
`schema/services.schema.json`, though still a fixture and not live site data
(§8). launchd here is one adapter; the same service record would render a
systemd unit or a runit service on another host. The *outputs* — the
CFEngine augments and the rendered promise text — are hand-authored by us
to show the target shape, as is the Nix rendering of the same input shown
partway through Example A. The compiler's inference stage, which Example A
needs, and the illustrated Nix module frontend are deferred (§6.5, §8), so
nothing in Example A except the YAML was produced mechanically.

**One further warning, and it is the kind of thing this paper exists to
surface.** The augments document shown in Example A is *pedagogically*
right and *mechanically* wrong: its two top-level keys, `data` and
`preview_edges`, are both keys the agent silently skips. As written it
injects nothing. We keep it because it shows the derivation legibly, which
is what the example is for, and we flag it because an illustration that
would not run is exactly the sort of claim a reader should be able to
catch us on. The shape the agent actually consumes is `{"vars": {…}}` and
nothing else, reached by the device-side projection of §2.5; that shape,
and a generic bundle that reads it, both exist and are shown at the end of
this section. The illustration's keys were `nix2cf_*` until 2026-11-13,
when they were renamed `preview_services` and `preview_edges`:
illustrative only, chosen so they cannot be mistaken for the
`tendcf_services` bundle or the projection's real keys `tendcf_service`
and `tendcf_interlock`. No schema change was involved, and the goal file
carries no edges.

**Example A — an edge nobody wrote.** `caddy` and `litellm-proxy` are two
records in the same `edge-http` bundle. `litellm-proxy` states only what it
needs; nothing in either record says "start after caddy."

```yaml
# examples/services.yml — excerpt from the real, schema-validated fixture;
# description/hosts/role/managed_by trimmed for space, values unchanged
  - name: caddy
    domain: macos-launchd-services
    bundle: edge-http
    platform: macos
    runs_as: djbclark
    command: ["/opt/homebrew/bin/caddy", "run", "--config", "/etc/caddy/Caddyfile"]
    launchd:
      label: com.djbclark.caddy
      run_at_load: true
      keep_alive: true
    provides:
      - service:caddy
      - port:443
      - port:80
    requires:
      - path:/etc/caddy/Caddyfile
      - service:tailscaled

  - name: litellm-proxy
    domain: macos-launchd-services
    bundle: edge-http
    platform: macos
    runs_as: djbclark
    command: ["/opt/homebrew/bin/litellm", "--config", "/etc/litellm/config.yaml"]
    env:
      LITELLM_MASTER_KEY: LITELLM_MASTER_KEY
      OPENAI_API_KEY: OPENAI_API_KEY
    launchd:
      label: com.djbclark.litellm
    provides:
      - service:litellm
      - port:4000
    requires:
      - service:caddy
      - secret:LITELLM_MASTER_KEY
```

§2.1 states that the Site Model may instead be authored through the Nix
module system and rendered to the same JSON. That frontend does not exist
yet either, so this is the same illustrative-output caveat as the augments
and plist below — but it shows what `caddy`'s record above would look like
as typed options rather than as YAML, `mkOption`/`types.*` and all:

```nix
# site/services/edge-http.nix — the same caddy record via the Nix authoring
# frontend §2.1 describes; would render to the identical YAML/JSON above.
# ILLUSTRATIVE — the NixOS-style module frontend is planned.
{ lib, ... }:
let
  inherit (lib) mkOption types;
in
{
  options.siteModel.services.caddy = {
    description = mkOption {
      type = types.str;
      default = "Site reverse proxy and HTTPS terminator";
    };
    domain = mkOption { type = types.str; default = "macos-launchd-services"; };
    bundle = mkOption { type = types.str; default = "edge-http"; };
    platform = mkOption {
      type = types.enum [ "macos" "android" "linux" "any" ];
      default = "macos";
    };
    runsAs = mkOption { type = types.str; default = "djbclark"; };
    command = mkOption {
      type = types.listOf types.str;
      default = [ "/opt/homebrew/bin/caddy" "run" "--config" "/etc/caddy/Caddyfile" ];
    };
    launchd = {
      label = mkOption { type = types.str; default = "com.djbclark.caddy"; };
      runAtLoad = mkOption { type = types.bool; default = true; };
      keepAlive = mkOption { type = types.bool; default = true; };
    };
    # provides/requires are typed the same way regardless of frontend (D16(b)):
    # local knowledge lives in the option, not in which language declared it.
    provides = mkOption {
      type = types.listOf types.str;
      default = [ "service:caddy" "port:443" "port:80" ];
    };
    requires = mkOption {
      type = types.listOf types.str;
      default = [ "path:/etc/caddy/Caddyfile" "service:tailscaled" ];
    };
  };
}
```

The module system buys `mkIf`/`mkDefault`/`mkMerge` for authors who want
them; nothing about §4's rule changes with the frontend, because the merge
still happens once, in the compiler, before render (§2.2) — the priority
algebra is a policy choice at that stage, not a second type system to keep
in sync with the schema.

`litellm-proxy`'s `requires: [service:caddy, ...]` matches `caddy`'s
`provides: [service:caddy, ...]` (and would also match auto-provide of
`service:caddy` from the name alone, §2.9). The compiler derives an ordering
edge from that match alone — no author declared it — and §4.1 requires the
edge to carry its own provenance rather than appear as a bare ordering fact:

```jsonc
// host_specific.json (host: mac) — ILLUSTRATIVE ONLY, hand-authored.
// Does NOT load as Augments: top-level `data` and `preview_edges` are both
// skipped by the agent. Shown for the derivation, not to be copied.
{
  "data": {
    "preview_services": {
      "caddy": {
        "service_policy": "start",
        "launchd_label": "com.djbclark.caddy",
        "command": ["/opt/homebrew/bin/caddy", "run", "--config", "/etc/caddy/Caddyfile"],
        "run_as": "djbclark"
      },
      "litellm-proxy": {
        "service_policy": "start",
        "launchd_label": "com.djbclark.litellm",
        "command": ["/opt/homebrew/bin/litellm", "--config", "/etc/litellm/config.yaml"],
        "run_as": "djbclark",
        "env": { "LITELLM_MASTER_KEY": "@{secrets.LITELLM_MASTER_KEY}" }
      }
    }
  },
  "preview_edges": [
    {
      "from": "litellm-proxy",
      "to": "caddy",
      "on": "service:caddy",
      "origin": "inferred",
      "rule": "requires-matches-provides",
      "source": { "file": "services.yml", "service": "litellm-proxy", "field": "requires[0]" }
    }
  ]
}
```

The generic bundle `tendcf_services`, which reads the projected
`tendcf_service` entries, is what materializes the actual on-device
artifact — for `caddy`, the launchd plist CFEngine keeps present and
loaded:

```xml
<!-- /Library/LaunchDaemons/com.djbclark.caddy.plist — rendered, not authored -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.djbclark.caddy</string>
    <key>ProgramArguments</key>
    <array>
        <string>/opt/homebrew/bin/caddy</string>
        <string>run</string>
        <string>--config</string>
        <string>/etc/caddy/Caddyfile</string>
    </array>
    <key>UserName</key>
    <string>djbclark</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
```

`preview_edges[0]` is what §4.1 means by mandatory attribution: `origin` says
this edge was never authored, `rule` names the mechanism that produced it,
and `source` points at the exact `requires` entry responsible. If this edge
turns out to be spurious, the question it presents is "does `rule` correctly
apply to this pair" — a lookup — rather than "where did this ordering
constraint come from" — a search.

**Example B — an interlock, from schema to guard.** The `fleet-vpn` bundle
carries the precondition §6.1 takes from Bcfg2 Actions: lockdown may not be
enforced before the VPN authenticates.

```yaml
# examples/services.yml — excerpt; launchd is one adapter
bundles:
  fleet-vpn:
    description: "VPN transport and the lockdown policy that depends on it"
    domain: macos-launchd-services
    interlocks:
      - id: tailscale-authenticated-before-lockdown
        description: >-
          The mesh VPN must be authenticated before always-on VPN lockdown
          may be enforced. Setting lockdown on a device whose VPN is
          unauthenticated severs every management path to it.
        pre_action:
          command: ["tailscale", "status", "--json"]
          expect_exit: 0
          timeout_seconds: 15
        defines_class: tailscale_authenticated
        blocks: enclosing-bundle
        report: true
```

`blocks` and `report` are `const` in the schema (§2.1's common definitions) —
an author cannot narrow the blast radius or silence the report, so there is
no branch in the render stage where it could either. The illustrative
rendering:

```cfengine
# ILLUSTRATIVE — hand-authored CFEngine promise sketch, not compiler output
bundle agent fleet_vpn
{
  classes:
      "tailscale_authenticated"
        expression => returnszero("/usr/local/bin/tailscale status --json", useshell);

  methods:
      "guard"
        usebundle => report_if_missing_class("tailscale_authenticated",
                       "fleet-vpn: blocked, VPN not authenticated");

  services:
      # every promise in this bundle carries the same guard —
      # blast radius is the whole bundle, not a per-promise choice,
      # because the schema fixed "blocks": "enclosing-bundle" as a const.
      "tailscaled"
        service_policy => "start",
        ifvarclass => "tailscale_authenticated";
}
```

The guard is attached once, at the bundle, and inherited by every promise in
it — mechanically, because the schema gave the render stage no field to read
a narrower scope from. That is the sense in which §6.1's claim ("an author
who could narrow either one could reintroduce the bug the mechanism exists
to close") is enforced by omission rather than by convention.

**Example C — the same interlock, this time for real.** Examples A and B
show intent. This one shows the two artifacts that were subsequently built
and run, so a reader can tell which parts of this paper are argument and
which are code. Neither existed when §2.6 was first written.

The projection of §2.5, applied to a goal file, produces
[`examples/host_specific.json`](../../examples/host_specific.json). It is
JCS-canonical bytes on disk — one line, sorted keys — shown pretty-printed
here and abbreviated to the interlock and one service:

```json
{
  "vars": {
    "tendcf_interlock": {
      "caddy-config-valid": {
        "blocks": "enclosing-bundle",
        "bundle": "caddy",
        "defines_class": "caddy_config_ok",
        "pre_action": {
          "command": ["/opt/homebrew/bin/caddy", "validate",
                      "--config", "/etc/caddy/Caddyfile"],
          "expect_exit": 0,
          "timeout_seconds": 30
        },
        "report": true,
        "state": "present"
      }
    },
    "tendcf_service": {
      "com.tendcf.caddy.main": {
        "bundle": "caddy",
        "command": ["/opt/homebrew/bin/caddy", "run",
                    "--config", "/etc/caddy/Caddyfile"],
        "env": { "CADDY_ADMIN_TOKEN": "CADDY_ADMIN_TOKEN" },
        "run_as": "caddy",
        "state": "present",
        "unit": { "launchd": { "keep_alive": true, "run_at_load": true } },
        "working_dir": "/"
      },
      "com.tendcf.caddy.retired": { "state": "absent" }
    }
  }
}
```

Two things in that document are the design's claims made concrete rather
than described. `com.tendcf.caddy.retired` carries `"state": "absent"` and
is still *present in the file* — the tombstone of §2.5, which is what makes
removal converge instead of evaporating when a device catches up across
several releases. And `env` maps a variable name to a secret *name*, never
a value; the projector treats a resolved secret in that position as a
load-breaking error rather than a warning.

The [generic policy](../../policy/tendcf_services.cf) computes the
interlock result before evaluating dependent services. With the passing
fixture the eligible service proceeds. With the failing fixture the bundle
records a refusal and skips actuation. The policy runs the absolute
executable with a separate argument list and shell execution disabled.
This example exercises the launchd branch. The independent systemd
lifecycle result and the dates of the hosted runs appear in §8.

### 2.7 Peer actions: help without a global lock

Some operations a host cannot perform locally. Example from our last system:
a device that cannot start its privileged helper itself; any healthy peer in
its allowlist may do it over ADB; if every helper is down, **only that
device waits**.

That is a **peer action**: the target declares an operation it cannot do
locally; any helper with the capability **and** on the **target's** peer
allowlist may do it. Helpers are fungible. Prefer **groups** ("household
helpers") plus allowed verbs, not only individual keys. Stall is local.
Idempotent. Not a distributed lock, and not Bcfg2's LISA '06 state machine
over *releases* — those stall the *fleet* when one box is unreachable.

Cross-machine "wait until the server is serving the new export" is a **local
probe** (or a wait for a signed apply-attestation from the host that holds
that role). Bcfg2's FSM is a **view** reconstructed from JSONL plus optional
attestations, never a coordinator. §6.5 records the Bcfg2 comparison.

### 2.8 Per-device trust

`trust_tier` (`operator` | `managed` | `consented`) is a **class**: which
consent gate applies. It is not who trusts whom. Full-mesh "every device has
operator root to every sibling" is **not** the product default. It is a
site-private policy some operator-tier labs may still choose.

Each device carries a **local trust policy** in its signed release (authored
in site-private). It does not phone home to ask.

| Axis | Question | Default |
| --- | --- | --- |
| **Release** | Whose signatures may change me? | Site TUF root enrolled at the first-run ceremony |
| **Consent** | How does the owner decide? | Per-change approval or the owner’s enrolled standing mode, including wait or refusal, on every tier |
| **Peer** | Who may act *on* me (ADB, SSH, peer-help)? | Nobody, unless listed. Prefer groups plus allowed verbs |
| **Attestation** | Whose "I applied this" counts for my advisor tools? | Only sets that person configured |
| **Secrets / cache** | Who may receive this secret or substitute this store path? | secretspec resolver; cache keys `operator` only |

Peer actions check the **target's** peer allowlist, not only "the helper has
a capability." Identity is the device public key. A label in inventory does
not enforce this. The executor does. Web-of-trust thresholds ("50% of people
I trust have installed this") live in the **advisor plug-in**, not in the
executor.

### 2.9 Token discovery

Inference removes "you must already know the *edge*." Naming the *thing* is
a catalog, not a graph.

1. Auto-provide `service:<name>` unless the service opts out.
2. Lookup CLI against registries and compiled provides (`who-provides`,
   `does-role exist`, `tokens kind=service`).
3. Unknown token, unmatched `requires`, or two providers of the same token
   → compile error listing near-misses and the catalog.

Token *kinds* are a closed enum in the schema (`service`, `port`, `path`,
`secret`, `class`, `network`, …). Token *values* are instance data, checked
at compile time — not a schema enum that changes with every new service. The
writing rule is "don't require the graph," not "don't require names." Token
discovery is a mechanism, not an open question; whether authors actually use
the lookup is untested.

---

## 3. The design rule

The requirement is that most configuration here is machine-authored. The
rule we derive from it — a rule we are adopting and testing, not one we
consider settled — is:

> **Prefer designs that require only local knowledge over designs that
> require global knowledge.** A design whose correctness follows from
> information present at the point of authorship is one an agent can satisfy
> reliably. A design whose correctness depends on the author already knowing
> what everyone else declared is one an agent will violate *confidently and
> plausibly* — which is worse than violating it obviously.

And a second rule that is really a corollary: **prefer machine-checkable to
conventional.** A convention an agent must remember is a convention it will
eventually break silently; a schema, a type, or a compile-time check catches
it and reports it in a form the next agent can act on. In practice this
means that when we catch ourselves writing "remember to…" in a comment, that
text belongs in a schema instead.

The first rule is the interesting one because **it cuts against the
human-authorship intuition.** For a human maintainer, "just write down the
constraint you know about" is cheap and explicit — it is good practice. For
an agent working from a bounded context, the same instruction is precisely
the expensive thing, because the agent's problem is not willingness to write
the constraint but knowledge that the constraint exists. An error message
matters more for the same reason: its reader is now usually an agent that
cannot go exploring for the missing half, so a message that says only
"conflict" pushes the work onto whoever runs the build. We require that a
conflict error carry the resource identity, every writer that declared it
with source location, the conflicting values, and a statement of what a
resolution would look like.

We are aware this rule can be used to justify almost anything, and §9.2 asks
directly whether it is an argument or a hypothesis.

### 3.1 This rule is not new; the reason for it is

Local reasoning about global properties is not a new idea in programming-language
theory. It is the organizing idea behind separation logic and, more directly,
Banerjee, Naumann, and Rosenberg's region logic [9], which derives global
heap invariants from purely local reasoning about mutation and separation.
What differs here is the cost function: those logics discharge a
bounded-context *verifier*. We are designing for a bounded-context *author*.
Tratt [10] makes a closely related argument from the language-design side,
independently and roughly concurrently with this draft: AI code generation is
reliably good at local (e.g., function-level) reasoning and unreliable at
global reasoning, so a language that lets a local author discharge a global
property — his example is Rust's ownership system enforcing data-race
freedom through local signatures — benefits AI-generated code the same way
it benefits human-verified code. We did not originate this framing; §10
returns to what we think our actual contribution is.

That the failure mode motivating this is real, not just plausible, has
empirical support in exactly this domain. Liu et al. [11] show LLM accuracy
degrades sharply once relevant information sits away from the start or end
of the context window — the bounded-context premise this paper assumes,
measured rather than asserted. Kon et al.'s IaC-Eval [12] found GPT-4
produces a correct Terraform configuration on the first try only 19.36% of
the time on real-world AWS scenarios; Nekrasov et al.'s error taxonomy of
LLM-generated infrastructure-as-code [13] isolates why, naming "Contextual
Reasoning Failure" — missing or incorrect cross-resource references, i.e.
exactly the global-knowledge dependency §4.1 discusses below — as a
distinct, substantial failure category separate from syntax or schema
errors. Grammar-constrained decoding [14] is a parallel response to the same
underlying problem at a different layer: instead of designing the language
so a local author cannot express an inconsistent global state, it constrains
the decoder so the model cannot emit tokens outside a formal grammar in the
first place. Both approaches assume the same premise — a machine author's
failure mode is disproportionately about consistency with information it
cannot see, not syntax it cannot produce.

### 3.2 Nine concrete instances

Grounding the rule in prior work (§3.1) answers whether the idea is
defensible. It does not show whether it pays for itself in a real design.
Extending the same search past this paper's own claims, into the
architecture document `tendcf` is built from
([`architecture-DEFINITIVE-v3.md`](../architecture/architecture-DEFINITIVE-v3.md)),
surfaced nine concrete
applications of §3's rule, each checked directly against its cited source
rather than a summary of it.

**1. A targeted lookup instead of a whole-file read.** An agent that needs
to know whether a given port is already claimed, or whether a named role
exists, has today exactly one option: open the registry file that holds
that fact and read the whole thing to find one line. That is a small
version of the same global-knowledge cost §3 argues against — the fact the
agent needs is local and small, but the file it has to open to get it is
neither. A single-purpose lookup — ask the one question, get the one
answer — is a smaller, more literal application of the rule than the
Site Model's schema design, and closely analogous work on generating
planning-language code found that retrieving just the relevant fragment of
documentation, instead of the whole specification, improves the generated
result directly, not merely the cost of producing it [15].

**2. Worked examples belong beside their schema, enforced, not customary.**
The same study finds worked examples consistently outperform prose
description as a way of telling a generator what correct output looks like
[15]. The project's schema set already pairs one
concrete, validated example file with every schema it defines — a
convention adopted before this literature search, for ordinary
documentation reasons, that turns out to be exactly the intervention the
literature motivates. The schema lint checks this pairing in the build,
with an explicit allowance for schemas containing only shared definitions.

**3. Review instructions need an enforcement mechanism.** An early version
of the architecture map asked authors to obtain approval before editing it.
The project later removed that restriction. The episode illustrates a limit
of prose controls: reading an instruction leaves no evidence of compliance.

**4. Guardrail investment should match the measured error distribution,
not intuition.** The error taxonomy already cited in §3.1 [13] does not
just show that cross-resource, global-knowledge errors are real (§3.1's
point); it ranks every error category by how often it actually occurs in
real machine-generated infrastructure code. Errors that reference
something invalid, outdated, or nonexistent are the largest category by a
wide margin, at roughly two-thirds of all technical errors; errors of
simple omission are the second-largest, at roughly a quarter; syntax and
structural errors — the category schema validation is best at catching —
are the smallest, at under two percent [13, Table 6]. This produces two findings, not
one. First, the mechanical checks worth adding next are the ones that
verify a referenced value actually exists and is current, since that is
where most real errors are, not additional structural strictness, since
that is where almost none of them are. Second, and unplanned: a design
decision made for an unrelated reason — detecting when two contributors
change the same device without coordinating — turns out to already be
close to the correct structural answer to the second-largest error
category, because an AI agent's accidental omission and a second writer's
uncoordinated drift produce the identical observable symptom: something
present on the device that nothing describes. That alignment was not
designed in; it was found by checking a decision already made against
data that did not exist when the decision was made.

**5. A generated summary that cannot authorize an action can still
mislead the person reading it.** Part of this design's sovereignty
feature (§2.5) works by generating, for the person receiving a proposed
change to their own device, a plain-language explanation of what the
change does — separate from, and strictly weaker than, the exact,
machine-checked description that actually governs what the change is
allowed to do. The explanation cannot authorize anything by itself. But a
wrong explanation can still talk a person into accepting a change they
would have refused, or into refusing one they would have wanted, even
though it never touches the authority to act — which is precisely the
harm the design's consent mechanism exists to prevent. This is the same
shape of problem addressed by a broader body of work on grounding
generated text in retrieved or cited source material, which finds that
requiring a generated claim to point at the specific fact it summarizes
measurably reduces unsupported claims relative to generating freely from
the same underlying facts. Filling the explanation in from the same exact
fields the machine-checked description already carries, wherever a fixed
phrasing can say it, and requiring any explanation written in free prose
to cite the exact field it is describing, gives a skeptical reader
something to check the explanation against — the same discipline a
citation gives a claim in a paper.

**6. Grammar-constrained decoding narrows the design's weakest-guarded
surface.** One part of this design still permits an agent to author a
small amount of raw, low-level configuration text by hand, for cases the
higher-level schema does not yet cover — and that surface is already
flagged elsewhere as the design's least-verified corner, precisely because
there is no schema there to check the output against, unlike everywhere
else machine authorship touches this system — the same gap the broader
LLM-for-IaC literature has at the field level, where verification is
generally thin, evaluated by textual similarity to a reference rather than
by semantic or idempotence correctness [28], which is exactly why we do
not trust an agent to freehand policy text here on the grounds that it
looks right. A recent line of work makes
it practical to constrain what a model can generate, token by token, to a
formal grammar, efficiently enough for production use rather than only as
a research demonstration [14] (§3.1). That line of work did not exist in
a mature form when this design's guardrail for that surface was first
specified as a lint check run after generation. If a grammar for that
low-level language were written once, incorrect output would become
impossible to produce rather than merely possible to catch afterward —
worth reopening now that the tooling exists to make it real, not just a
nice idea.

**7. Put what matters at the front or the back, never the middle — and
name it.** A model working with a long document reliably favors
information at the very start or the very end, and loses accuracy on
information placed in the middle, even when the entire document fits
comfortably inside its context window [11] (§3.1). Both this paper and
the internal document it describes already followed that instinct without
naming it: warnings and orientation material sit at the top of each, not
partway through a numbered list where a careful reader would still find
them but a skimming one might not. Naming the convention explicitly is
what makes it something the project can apply forward, deliberately,
rather than something it happens to have gotten right twice by habit — in
particular to things the system generates for another agent to read
later, where a rendered configuration file or the plan behind a proposed
change should place its highest-stakes fields, what it is allowed to
touch and when it expires, at a fixed, predictable position, rather than
wherever the code producing the file happens to emit them.

**8. No format shows a consistent generation-reliability advantage —
guard YAML's own ambiguities instead of switching formats.** A controlled
comparison of structured-output formats across several models and tasks
finds no format that wins consistently; in at least one tested case YAML
outperformed JSON [16]. That rules out a blanket format-preference
argument for the Site Model's fallback-authoring path — used as plain
YAML today, pending the Nix-based authoring frontend of §2.1 — but does
not remove a format-preference-independent reason for caution: YAML's
specification carries ambiguities that have nothing to do with who or
what is writing it. An unquoted `no` parses as the boolean value false
rather than the word; indentation carries meaning invisibly; a key can be
silently redefined through aliasing. A small mechanical check — parse the
file, re-serialize it, and diff against the original — catches exactly
that class of drift before it reaches the compiler, independent of any
comparative claim about model reliability.

**9. A standard agent-orientation file is worth adopting for
interoperability, not for a performance gain it does not have.** A short,
conventionally-named file at a repository's root that briefs an AI coding
agent before it starts work is now read natively by essentially every
major coding agent — a real, verifiable adoption fact. The dedicated study
of whether such files actually improve agent performance found they
generally do not: task success was not improved by either developer-
written or model-generated context files, inference cost rose by more
than a fifth on average, and model-generated files specifically performed
worse than supplying no context file at all [17]. Where such a file is
added, the interoperability benefit alone justifies it, and it should be
minimal and hand-written rather than generated — but it should not be
budgeted for, or defended, as a productivity intervention, because on
current evidence it is not one.

Together, these nine are the concrete shape §3's rule takes once applied
past the level of a general design principle. Most strengthen a mechanism
already in place; one (item 3) catches a place the rule was not yet
applied to itself; and one (item 9) is a caution against a plausible-
sounding practice that does not, on the evidence, do what it is commonly
assumed to do — worth stating alongside the other eight for the same
reason §5.4 records a negative result rather than only positive ones:
what a design rule rules out is as much a product of applying it
carefully as what it recommends.

---

## 4. Two places the rule shows up

### 4.1 Dependency inference

The ordering question decomposes into three levels: convergence fixpoint
alone; fixpoint plus explicit `depends_on` where a real constraint exists;
or an inference stage that derives ordering edges from what each declaration
*provides* and *consumes*. This design uses all three. Retry-until-stable is
the substrate. Explicit `depends_on` remains available and wins where it
exists. The primary authoring mechanism is `provides`/`requires`.

Explicit `depends_on` is a global-knowledge
mechanism — to write the edge, the author must already know that someone
else's resource exists and must run first. `provides`/`requires` is a
local-knowledge mechanism: each type states only what it supplies and what
it needs, answerable from inside one file by an agent that has never seen
the rest of the system. A service named `caddy` **auto-provides**
`service:caddy` unless it opts out (§2.9). So the compiler additionally
*derives* edges. §2.6, Example A works this through on a
real fixture pair, attribution and all.

We have one piece of evidence, and it is not hypothetical, though it is worth
being precise about what it evidences. The site's existing Android deploy
chain hand-orders app installation *after* privilege hardening, so an app
added to the install list goes unhardened for a full deploy cycle. The list
contradicts its own stated install-before-harden rule, humans wrote it, and
humans did not catch it. That evidences the broader, weaker claim that
global-knowledge ordering is error-prone for *any* author, machine or human —
not, on its own, that it is specifically worse for machine authors. The
narrower, AI-specific claim rests on §3's argument alone, not on this
instance.

Three constraints on the build follow from the second rule rather than from
taste. Types first, inference second, and inference does not start until real
type definitions exist on **two** platforms — rules invented ahead of the
types they range over encode guesses. **Edge attribution is mandatory:**
every edge in the compiled output carries its provenance, authored (with
source location) or inferred (with the rule that produced it). And where an
authored and an inferred edge cover the same pair, the authored one wins and
the coincidence is *reported*, not silently collapsed.

Attribution is not a debugging nicety, and the reason is asymmetric. The
failure mode inference introduces is a **spurious** edge, which presents as
"why is this waiting?" — strictly harder to diagnose than a missing edge's
"why did this fail?", because nothing failed. Provenance in the explain
output is what turns that from an investigation into a query.

§5.1 is the argument that we should not be doing this at all.

### 4.2 Comprehensiveness, default-on with a reasoned opt-out

Bcfg2's configuration goals are comprehensive by convention: the
specification describes every configuration entity on the client, so
anything present on the client and absent from the specification is
unintended by definition, and the client verifies in *both* directions —
no less than specified, and no more. Unspecified state surfaces as an
**extra entry**, a first-class reported category [1, §2.2].

We adopt this per *domain* rather than per client — the app list on a
device, `/etc/ssh`, the services under a given unit-name prefix — because
adopting it fleet-wide on day one is not survivable in an environment that
was never built under it.

A domain is comprehensive unless it opts out, and opting out requires a
reason. AI-authored drift is exactly what extra-entry detection catches,
so the safe default belongs on the detecting side. A bare opt-out boolean
would let an agent widen the unmanaged surface silently; requiring a reason
string makes every gap in coverage a visible, greppable decision rather than
an absence.

The reason is drawn from a closed set of two, and keeping them distinct is
what makes default-on survivable:

- **`not-yet-migrated`** — real device state nobody has described yet. This
  is the normal day-one condition for everything, it is a *backlog item*, and
  it is countable.
- **`deliberately-unmanaged`** — state that is genuinely not ours to
  describe: user data, another tool's territory, device-generated caches.
  Permanent, and should be rare.

Without the split, default-on either buries the operator in day-one noise or
pushes everyone to opt out broadly and never come back — which is the
failure mode that makes comprehensiveness worthless in practice. With it,
the managed/unmanaged ratio per device is a real progress metric and the
`not-yet-migrated` count *is* the remaining work. We took that framing
directly from the booklet's first client run reporting `Total managed
entries: 0 / Unmanaged entries: 2308` [4]; the whole deployment story there
is grinding the second number down, and we expect our own first
transcription pass to look the same.

The schema records the counters separately, per domain, alongside the
release stamp (§6.3). Conflating backlog with permanent exclusion is what
makes the number stop meaning anything.

---

## 5. Where this departs from Bcfg2

### 5.1 We build dependency inference; Bcfg2 deliberately built no dependency graph

This is the sharpest disagreement in the paper and we would rather state it
at full strength than defend it.

Bcfg2's answer to ordering is to not have one. The client's apply loop
repeats while the number of pending operations decreases; bundles are the
collective re-verification scope; there is no dependency graph to resolve
and no ordering to get wrong. That is a *deliberate* design position, it is
simpler than what we are proposing, and it has two decades of production
behind it. We are adding machinery its author chose not to build.

Our entire justification is §3's rule: inference converts ordering from
something an author must know globally into something each type states
locally, and machine authors are specifically bad at the former. That is the
whole argument. It is an argument about *who writes the configuration*, not
about the semantics of convergence, and if the rule is wrong the machinery is
unjustified.

Three ways we can see it being wrong, offered rather than rebutted:

1. **The fixpoint may already be the local-knowledge answer.** Retry-until-
   stable requires no author to know anything about ordering at all — which
   is *more* local than `provides`/`requires`, not less. If that is right,
   we have argued ourselves into building a graph in order to achieve a
   property the thing underneath it already had.
2. **`provides`/`requires` may only relocate the global knowledge.** Naming
   a token that another type must name identically is a shared
   vocabulary; agreeing on a vocabulary across files is a coordination
   problem wearing local clothing. The mitigation is auto-provide of
   `service:<name>`, a lookup CLI against the compiled catalog, and compile
   errors that list near-misses (§2.9). Token *kinds* stay a closed enum;
   token *values* stay instance data. That answers "how does an agent find
   the right name" as a mechanism. Whether authors actually use the lookup
   instead of guessing is untested.
3. **Spurious edges may be worse than we have priced in.** We claim
   provenance makes them a query. That claim is untested, and the failure
   mode is silent by construction: a spurious edge does not fail anything,
   it just makes something wait.

### 5.2 Render ahead of time into a release artifact, not on demand per client

The compile/apply split is Bcfg2's, and the reason we take it is Bcfg2's:
central processing keeps the complicated parts where they can be examined and
supervised, and the client does as little as possible — compare, decide, act,
report.

What we change is *when*. Bcfg2's server renders a client's goal on request;
our render happens ahead of time, into a signed release artifact, and the
client never needs a reachable server to obtain its goals at all. The split
transfers; the client/server topology does not. This follows from the fleet
being routinely unreachable and from wanting device-local autonomy, and it is
what makes the same mechanism serve both an operator push and a consented
pull.

The cost is that we lose the thing render-on-demand gives for free: the
server *knows*, at bind time, which clients exist and what each one asked
for. We are betting that the release stamp plus per-device local reporting
recovers enough of that. We are not certain it does.

### 5.3 Local-first record, where the papers centralized statistics

Bcfg2 collected client statistics at its server. In tendcf the device
retains the authoritative local event history. A Mac-side archive gives
operators a second record for investigating security events. During a
disconnection its completeness is necessarily bounded by the last
successful delivery. The architecture therefore distinguishes a missing
report from an observed failure. Measuring the delay after reconnection
is one evaluation the first deployment can support.

### 5.4 A negative result we have not earned

We evaluated compiling to a Puppet-style catalog — resolve into one
deterministic, provably ordered plan — for the subset of operations with
genuine sequencing constraints, and **rejected it.** The audit: all fourteen
service-owning roles across the site declare zero role dependencies and are
invoked as independent single-role plays; the one Android chain that looked
like a real dependency graph turned out to have every apparent intra-chain
prerequisite satisfied by an *earlier stage* rather than by an earlier role,
and five of its six steps share no execution context with each other at all.
Re-derived semantically, the real constraints sort into a strictly
sequential six-node transport bootstrap (which is a `bundlesequence`,
hand-authored), short independent per-app chains, and safety interlocks
(§6.1) that are not dependencies at all. Catalog compilation earns its keep
when chains interleave into a genuine DAG, and these do not.

**The methodological hole is large and we want it named.** Reading the
existing automation answers "what works on already-provisioned devices," not
"what a cold device requires." Convergent automation leaves no trace of a
constraint that fails on run 1 and succeeds on run 2 — and **no device in
this fleet has ever been provisioned from factory reset by this
automation.** The rejection therefore rests on reasoning about a cold path
that has never been executed. The three gaps we did find, we found by
reasoning rather than by running it, which is strong evidence the list is
incomplete.

---

## 6. What we took from Bcfg2, and where

### 6.1 Actions as the shape of an interlock

One class of constraint in this fleet is not a dependency: setting an
always-on VPN lockdown on a device whose VPN is *unauthenticated* severs
every management path to that device permanently. Without an interlock,
only a safe default and a comment would prevent it. We had characterized
this as inexpressible in a catalog, which is true, and had left it there.

Bcfg2 Actions are the shipped precedent for exactly this shape — the
load-bearing sentence [4, §A.2.1]: *unless exit status is ignored, a failing
pre-action prevents modification of entries in the enclosing bundle.*

That is a guard with a defined blast radius: not an edge in a graph, and not
a bare `if`. We make it a first-class Site Model field compiling to a
CFEngine guard class plus a bundle-scoped refusal, which turns "the VPN must
be authenticated before lockdown may be enforced" from a safe default plus a
comment into a stated precondition. The bundle is simultaneously the
grouping unit and the re-verification scope, also following Bcfg2 [4, §2.2.1].

Because the blast radius and the reporting are the whole point, the schema
encodes them as required constants rather than author-settable fields — an
author who could narrow either one could reintroduce the bug the mechanism
exists to close. §2.6, Example B renders this one end to end, from the
schema instance to the guard, and Example C is the same mechanism executing:
a real, non-dry-run `cf-agent` run refusing a gated service because its
precondition genuinely failed. Section 8 places this result beside the
compiler tests and the dated Linux canary.

### 6.2 `buildfile`, which turned out to earn its place three times

`bcfg2-info buildfile` renders exactly the artifact a named client would
receive, server-side, without touching the client; the `buildall` variant
diffs every client's output across server upgrades. That comparison is
also useful to a reviewer. The tendcf equivalent is `tendcf compile` (§2.2).
Three uses motivated its inclusion:

- It is the **agent self-check loop.** An agent that can ask "what does my
  change actually do to device X" verifies its own work locally instead of
  deploying to find out — the cheapest available form of catching mistakes
  automatically rather than by review.
- It is the **compiler's own regression test.** A compiler change that alters
  output for a device nobody touched is precisely the bug class this catches,
  and it needs no fleet to run against.
- It is **decision transparency**, which LISA '05 identifies as what actually
  buys administrator trust — directly applicable to any site where more than
  one administrator can act unilaterally on shared infrastructure.

### 6.3 Revision stamping

LISA '06's change is small and mechanical: stamp every generated client
configuration with the repository revision, keep a log of what was served
when, and carry that revision into every statistics upload. We already have
the identifier — the signed release and its manifest — so this is
one column in the row schema, not an integration. Every row records the
release that produced it and each device records which release it is
converged to.

What it buys, per the paper: the desired state of any device at any past time
becomes reconstructible, "did this break after the last release" becomes a
query rather than an argument, and "which hosts were exposed, over what
window, and when were they patched" becomes answerable. Given a fleet whose
devices are routinely unreachable, the reconstructibility is worth more here
than in the paper's always-on cluster.

### 6.4 Deploy reporting early, and dry-run as the default posture

LISA '05's central finding is not technical: deployment took about four
months of one person's time, and the binding constraint throughout was
administrator *trust*, not tool correctness — with the stated pivot being
that client-side functionality was not sufficient, and that nearly all
subsequent development went into information presentation.

Bcfg2 used nightly dry runs and mailed reports to operators. The tendcf roadmap similarly keeps the primary workstation in dry-run mode. It permits early enforcement on one canary in a macOS VM. Reporting is part of the first Mac–Android milestone.

### 6.5 What did not transfer

XML as the configuration language and the plugin taxonomy built around it;
the client/server render-on-demand topology (§5.2); and LISA '06's FSM change
orchestration over repository revisions *as a coordinator*. The last one is
the interesting rejection: expressing cross-machine sequencing as a state
machine over *releases* rather than as edges in a per-host catalog fits our
release train unusually well, but the paper is honest that administrators
must enumerate all contingencies as discrete states, that time in any state
is unbounded, and that one down client can stall a workflow. For a fleet
whose devices are routinely unreachable, that last property is disqualifying
as a coordinator. Cross-machine help is instead a **peer action**: the
target declares an operation it cannot do locally; any helper with the
capability and on the target's peer allowlist may do it; stall is local.
The FSM is a *view* reconstructed from JSONL plus optional attestations,
never a lock. "Wait until the server is serving the new export" is a local
probe or a wait for a signed apply-attestation, not a distributed lock.

One piece we expect to want verbatim is `altsrc` — binding an entry as if it
had a different name, so that two paths share one source. Termux's
`$PREFIX`-relative layout against Linux and macOS absolutes is the same
problem `/etc/hosts` versus `/etc/inet/hosts` was.

---

## 7. Building on CFEngine: what the substrate cost

This section reports the only measurement in this paper. It is not a
measurement of our design, and we did not set out to make it.

§2.2 commits this architecture to a single bet: that the right place to put
a compiler's output is CFEngine's own JSON data-injection layer, so that the
promise text stays generic and every site-specific fact arrives as data.
Making that bet concrete meant pushing more traffic through `def.json` and
`host_specific.json` than a textbook CFEngine deployment does, where a
policy server distributes policy *text* and augments carry a comparatively
thin slice of variables. Each time we leaned on the layer, it broke.

### 7.1 What we found

During 15–18 August 2026 we submitted 26 upstream pull requests.
Twenty-three proposed defect fixes, two proposed features and one added
coverage. For 22 of the fixes the project recorded a test that distinguished
the patched behavior from the original. Ten findings concerned the data
layer, including three that could prevent policy evaluation. These are
historical development observations, with no comparison group or defect
rate denominator. Upstream closed the original batch on 19 August.
A [resubmission](https://github.com/cfengine/core/pull/6507) from that batch merged on 24 November. A separate
[simulate-mode fix](https://github.com/cfengine/core/pull/6332) merged on 2 September. The latter is outside the August
count. The revision used here carries 13 overlay patches, four for core
and nine for libntech. The overlay and the August submission count
describe different sets.

The [upstream register](../architecture/upstream-register.md) records the historical submissions, their tests and the later dispositions.

### 7.2 Why the integration tests found them

A serializer can read its own output and still disagree with another
implementation. Independent reference data exercise a different property
from a round trip. Likewise, testing the configuration engine on ordinary
policy does not necessarily exercise its data-loading paths. Routing each
host goal through that interface gave the project a reason to check it
systematically. These mechanisms help explain the findings. The sample cannot
establish how often comparable defects arise in another engine.

### 7.3 What this does to the argument

We do not think this invalidates §2.3's choice. The properties that made
CFEngine the right substrate — autonomous agents, no required control node,
convergent semantics, a native data layer to compile into — are all still
there, and none of the defects above is architectural. But the choice now
carries a cost line it did not carry when §2.3 was written, and a reader
weighing the same decision deserves both halves:

- **Maintenance costs persist.** The pinned overlay permits repeatable
  policy tests but requires ongoing reconciliation with upstream. A merged
  resubmission reduces that burden only when the pinned build picks it up.
- **We cannot tell you whether twenty-three is a lot.** We have no base
  rate — no comparable count for what a similarly intense month against any
  other mature configuration engine would produce. Anyone reading this as
  "CFEngine is unusually buggy" is reading more than the data supports. The
  defensible claim is narrower and, we think, more interesting: *a
  compile-to-data architecture stresses a different surface than the tool's
  own deployment model does, and that surface was less exercised.*

### 7.4 Who wrote the fixes

This paper's premise is that machine authorship is the primary authorship
model (§3), and §7 is the largest body of work this project has produced. It
would be strange to report it without saying how it was made, so: the defects
were found by AI agents doing ordinary development work against the
substrate, and most of the fixes were drafted by them too.

What made them submittable was not the drafting. It was the gate placed after
it. Every fix had to carry a **discrimination proof** — revert it, watch the
test fail with the exact symptom the ticket describes, restore it, watch it
pass — and most went through an adversarial review panel of two to four
independent models working from a frozen brief, whose findings were binding
rather than advisory. Those panels changed real outcomes. They caught a fix
that sampled a flag before the call that sets it; a platform guard that would
have silently disabled `exec_timeout` on Cygwin, where no CI job would have
noticed; a test that could not have failed for the reason it claimed to
test; and — the category a reviewer should care most about — several of *our
own claims to upstream* that were overstated, including one that forced a
correcting follow-up to an external security team, and one severity
assessment we had to retract and rewrite after re-deriving it.

The bearing on §3 is direct, and it cuts both ways. Machine authors did
produce twenty-three reviewable patches to a mature C codebase, which is more
than we would have predicted. They also produced a steady stream of
confident, plausible, wrong assertions — about severity, about line numbers,
about what had been tested and what merely looked tested. That is precisely
the failure mode §3 names, showing up in prose as well as configuration.
AI agents also assisted with revising and checking this manuscript.
The historical counts describe the submission register. The artifact
counts in §8 are taken from the hosted check at the study revision.

### 7.5 The honest reading

Two of this paper's weaknesses got worse, not better, in light of the above.

The first is scheduling. Every hour spent on the substrate is an hour not
spent on completing the compiler, the executor, or the consent surface.
A single unfunded builder who responds to every defect
by fixing it upstream has chosen a research contribution over a working
system, and §9.10's worry about mechanisms that are "the first thing dropped
under pressure" applies with equal force to the schedule itself.

The second is §9.9, the question of whether the whole premise is the wrong
shape. It is worth noticing that none of the ten data-layer defects would
have been caught by any amount of schema design at our layer. They are
faults *below* the surface the schemas defend. If the argument of §3 is that
machine authors fail at global consistency and types are the answer, this
section is a reminder that the types only bind the layer they are written
for, and that everything underneath is still ordinary software with ordinary
bugs.

---

## 8. Status and validation

At the 29 November 2026 [source revision](https://github.com/frdminc/tendcf/tree/bb992d8d8d5c4af21aa41a02242e0d5ee9ac3d36), the [contract and compiler checks](https://github.com/frdminc/tendcf/actions/runs/46240523407) covered 16 schemas and
316 negative fixtures. Of these, 272 exercise schema and cross-file rules,
six exercise the serialized bytes, and 38 exercise the projection into
CFEngine data. A rejection at one layer says little about the others.
For example, parsing can erase a difference in byte representation before
the projector sees it. The counts describe the cases exercised in this run.

The [Linux CI](https://github.com/frdminc/tendcf/actions/runs/46240523384) run at the same revision exercised the pinned fork on Debian
and Ubuntu, including a real systemd service lifecycle and interlock
refusal. The [manual macOS run](https://github.com/frdminc/tendcf/actions/runs/45454885717) on 24 November predates this revision. Separately,
the project recorded one systemd canary on one Linux operator host on
31 October. That observation measures neither current uptime nor fleet
coverage. No provisioning-time, operator-effort or reliability comparison
is available.

Examples A and B illustrate proposed renderings. Example C exercises
actual policy against a fixture. The results above establish acceptance
and refusal on known cases. They leave the reliability of disconnected
updates, the effectiveness of owner review and the cost of machine
authorship unmeasured. A useful next measurement is the elapsed time
from an owner-approved change to confirmed service state on a Mac and
an Android client, including an interval with the client offline.

Ordering inference is deferred. The first deployment milestone pairs a macOS server with an Android
client. Both must converge from Nix-authored configuration, authenticate
updates and archive logs on the Mac. The platform order then proceeds to
macOS as a client, Linux as a server and Linux as a client. The Linux
canary is earlier experimental evidence. The sequencing and its exceptions
are recorded in [decision D48 and the state-1 stages](../architecture/architecture-DEFINITIVE-v3.md).
Later milestones cover the operator's fleet and independent adoption
from the public instructions. None of the three milestones is claimed here.

---

## 9. Open questions

These are the places we think the design is weakest, listed so a reader can
go at them directly rather than around them.

**9.1 Is inference justified, or are we rebuilding what Bcfg2 deliberately
declined?** §5.1 states our case and three ways it fails. The version of
this question we most want answered: is the convergence fixpoint *already*
the local-knowledge mechanism, making `provides`/`requires` a strictly worse
answer to a problem that was already solved?

**9.2 Is the writing rule an argument or a hypothesis?**
We have one confirming instance (§4.1's hand-ordered chain contradicting its
own rule) and no counter-instances, which is a suspiciously good record for a
rule this load-bearing. What would a counter-instance even look like — a
place where forcing an author to state a global constraint is what *caught* a
bug?

**9.3 Do `not-yet-migrated` counts actually get ground down, or accumulate?**
The Bcfg2 deployment ground 2308 unmanaged entries down over months with a
person whose job that was. A fleet within this design's envelope (§1.1) has
no such role by construction. If the count only ever rises, the metric is
decoration and default-on comprehensiveness is a permanent tax with no
payoff.

**9.4 Is per-domain the right granularity for comprehensiveness?** Bcfg2's is
per-client and by convention. We chose per-domain to make partial adoption
survivable, but a domain is a boundary someone has to draw, and a badly drawn
one hides drift inside itself just as effectively as opting out would.

**9.5 How complete is the archive?** §5.3. Compare timestamped device
records with the Mac's archived stream before, during and after disconnection.

**9.6 When a genuinely global question arrives, is querying reachable
devices and treating the rest as unknown enough?** The design already
chooses that path over trusting a stale aggregate (§2.4). The best-effort
Vector/OpenObserve/Grafana sync exists and is explicitly not authoritative.
The open question is whether the chosen answer is *sufficient* for a
question with a real yes/no, not whether a dashboard should be the record
of truth.

**9.7 Does spurious-edge provenance actually work?** We claim attribution
turns "why is this waiting?" into a query. Nobody has run it. If it does not
work, inference has a silent failure mode and §5.1's argument gets much
worse.

**9.8 Does the goal-file schema keep up with real operations?** There is no
capability list to outgrow, and coverage closes by construction — compiler
and validator share one schema and fail together — so the escape-hatch
pressure does not disappear, it relocates: the way to get a change out
without extending the schema is to declare a domain `not-yet-migrated`. That
is question 8.3 wearing a different hat.

**9.9 Is the whole premise the wrong shape?** The design optimizes for
machine authors on the assumption that they are the primary authors and that
their weakness is bounded context. If the real weakness turns out to be
something else — plausible-looking output that type systems do not catch,
say — then we have hardened the wrong surface, and the schemas are a
Maginot line. §7.4 is one reason to take this seriously: none of the ten
data-layer defects found under this design would have been caught by any
amount of schema work at our layer.

**9.10 Is a diff something a person can actually consent to?** "One service
installed, nothing else" is a sentence someone can hold in their head.
"Forty-one entries changed across your goal file" is not. Everything that
makes a large diff holdable — the on-demand provenance query, display
grouping, the briefing itself — is advisory machinery that never widens what
the validator accepts. That is what keeps it safe, and also what makes it the
first thing dropped under pressure. The test is countable once real diffs
exist: how many entries a typical release touches, and how often a person
reads past the first screen.

**9.11 Do the total-diff events stay rare?** First adoption is bounded by what
it may claim, and a schema migration is valid only if it changes nothing. But
a project with high schema churn still hands its reviewer a recurring
"everything moved, this one is fine" event, which is training for exactly the
rubber stamp the consent gate exists to prevent. Count migration releases per
year; if that number is not small, the ceremony is being spent.

**9.12 Does refusing actually cost the proposer anything?** A refusal buys a
re-render, not a stalemate — deliberately, since the alternative is a partial
apply of a state nobody checked. But nothing stops the same bundle being
offered again, and a patient proposer wins once. Our answer is that persistent
re-offers are visible in the record. Whether visibility is enough when the
proposer and the person are the same operator is untested.

**9.13 What protects the stored baseline?** The device's copy of the
currently-approved goal file is the root of the gate: everything is diffed
against it and every approval binds to it. Corrupt or swap it and the device
either refuses everything or — worse — presents a first-adoption-shaped total
diff and launders an arbitrary state through the ceremony meant for day one.
Integrity-protected storage is easy to write down and platform-specific to
build, and Android under Termux is the awkward case.

**9.14 What binds the executable policy to the approved goal?** Schema
version 9 requires the policy-tree digest. The remaining question is whether
the device verifies the actual policy tree it will load against the
approved bytes throughout the update lifecycle.

**9.15 Can the consent gate be demonstrated on a device?** The trust root
must be controlled by the device owner. The open experiment is whether
the implemented validator preserves that boundary during enrollment,
disconnection and subsequent updates.

**9.16 What confirms that a change took effect?** A device can compare
documents, and CFEngine can show what a run would change to files and
packages, but "the new unit is loaded and running" is not something the device
can confirm back to the person who approved it. That gap is permanent at this
layer, and every confirmation this design offers has to be read with it in
mind.

Token discovery (how an author finds the right name) is a mechanism
(§2.9), not an open question. Whether authors actually use the lookup and
the error catalog is still untested.

---

## 10. Conclusion

A configuration compiler can expose an error to an AI author before it
reaches a device. Whether that helps depends on what survives the trip
from the source declaration to the execution engine. Our compiler makes
the per-host goal inspectable, and the checks in §8 distinguish errors
in its schema, its byte representation and its projection. Exercising the
engine exposed a further class of faults below those checks. The August
upstream submissions document this integration cost.

The evidence is strongest for the artifact: the negative fixtures and
Linux service lifecycle have repeatable outcomes at a named revision.
One Linux canary does not establish deployment reliability. The next
milestone tests a different claim: that an owner can review a change,
have a disconnected Android client adopt only the approved goal, and later
reconcile its record with a Mac archive. Until that experiment is run,
the architecture offers a testable consent model and an implemented
compiler, with user effort and operational benefit still open.

---

## Acknowledgements

Thanks to Narayan Desai and his co-authors on the four Bcfg2 papers this
work draws from — Andrew Lusk, Rick Bradshaw, Rémy Evard, Scott Matott,
Sandra Bittner, Susan Coghlan, Cory Lueninghoener, Ti Leggett, John-Paul
Navarro, Gene Rackow, Craig Stacey, Tisha Stacey, and Joey Hagedorn — whose
work is the source of §6 in its entirety and much of the design vocabulary
used throughout.

## References

[1] N. Desai, A. Lusk, R. Bradshaw, and R. Evard. *BCFG: A Configuration
Management Tool for Heterogeneous Environments.* IEEE International
Conference on Cluster Computing (CLUSTER '03), 2003.

[2] N. Desai, R. Bradshaw, S. Matott, S. Bittner, S. Coghlan, R. Evard,
C. Lueninghoener, T. Leggett, J.-P. Navarro, G. Rackow, C. Stacey, and
T. Stacey. *A Case Study in Configuration Management Tool Deployment.*
19th Large Installation System Administration Conference (LISA '05), 2005.

[3] N. Desai, R. Bradshaw, J. Hagedorn, and C. Lueninghoener. *Directing
Change Using Bcfg2.* 20th Large Installation System Administration
Conference (LISA '06), 2006.

[4] N. Desai and C. Lueninghoener. *Configuration Management with Bcfg2.*
Short Topics in System Administration #19, USENIX Association, 2008.

[5] M. Burgess. *Cfengine: a site configuration engine.* USENIX Computing
Systems, 8(3), 1995.

[6] M. Burgess and J. A. Bergstra. *Promise Theory: Principles and
Applications.* 2014.

[7] A. Couch and Y. Sun. *On the Algebraic Structure of Convergence.*
DSOM 2003.

[8] W. Fu, R. Perera, P. Anderson, and J. Cheney. *µPuppet: A Declarative
Subset of the Puppet Configuration Language.* ECOOP 2017.

[9] A. Banerjee, D. A. Naumann, and S. Rosenberg. *Local Reasoning for Global
Invariants, Part I: Region Logic.* Journal of the ACM, 60(3), Article 18,
2013.

[10] L. Tratt. *Local Reasoning for Global Properties.* tratt.net blog, July
2026. https://tratt.net/laurie/blog/2026/local_reasoning_for_global_properties.html

[11] N. F. Liu, K. Lin, J. Hewitt, A. Paranjape, M. Bevilacqua, F. Petroni,
and P. Liang. *Lost in the Middle: How Language Models Use Long Contexts.*
Transactions of the Association for Computational Linguistics, 2023.
arXiv:2307.03172.

[12] P. T. J. Kon, J. Liu, Y. Qiu, W. Fan, T. He, L. Lin, H. Zhang, O. M.
Park, G. S. Elengikal, Y. Kang, A. Chen, M. Chowdhury, M. Lee, and X. Wang.
*IaC-Eval: A Code Generation Benchmark for Cloud Infrastructure-as-Code
Programs.* Advances in Neural Information Processing Systems 37 (NeurIPS
2024), Datasets and Benchmarks Track, pp. 134488–134506.

[13] R. Nekrasov, S. Fossati, I. Kumara, D. A. Tamburri, and W.-J. van den
Heuvel. *IaC Generation with LLMs: An Error Taxonomy and A Study on
Configuration Knowledge Injection.* arXiv:2512.14792, December 2025.

[14] K. Park, T. Zhou, and L. D'Antoni. *Flexible and Efficient
Grammar-Constrained Decoding.* arXiv:2502.05111, 2025.

[15] R. Wang and L. Zhang. *Documentation Retrieval Improves Planning
Language Generation.* arXiv:2509.19931, 2025.

[16] Z. R. Tam, C.-K. Wu, Y.-L. Tsai, C.-Y. Lin, H. Lee, and Y.-N. Chen.
*Let Me Speak Freely? A Study on the Impact of Format Restrictions on
Performance of Large Language Models.* arXiv:2408.02442, 2024.

[17] T. Gloaguen, N. Mündler, M. Müller, V. Raychev, and M. Vechev.
*Evaluating AGENTS.md: Are Repository-Level Context Files Helpful for
Coding Agents?* ETH Zürich, arXiv:2602.11988, 2026.

[18] NixOS project. Module system compiling to `systemd` unit files
(`nixos/modules/system/boot/systemd.nix`). https://github.com/NixOS/nixpkgs

[19] `nix-darwin` project. Nix module system compiling to `launchd` agents
and macOS `defaults`. https://github.com/nix-darwin/nix-darwin

[20] `cdk8s` project. Typed-language synthesis to Kubernetes YAML.
https://github.com/cdk8s-team/cdk8s

[21] HashiCorp. *CDK for Terraform (cdktf).*
https://github.com/hashicorp/terraform-cdk — deprecated December 10, 2025.

[22] Flux / GitOps Toolkit (Weaveworks; CNCF since 2019). Pull-based,
git-synced deployment with no push and no externally-reachable control
plane. https://github.com/fluxcd/flux2

[23] CFEngine documentation. "Client server communication" (standard
hub-and-spoke deployment) and installation/bootstrap documentation
(self-bootstrap to policy hub). https://docs.cfengine.com

[24] balena. *Offline Updates: Update balena Devices Without Internet.*
https://blog.balena.io/offline-updates-make-it-easier-to-update-balena-devices-without-the-internet/

[25] M. Kleppmann, A. Wiggins, P. van Hardenberg, and M. McGranaghan.
*Local-first software: you own your data, in spite of the cloud.* Onward!
2019.

[26] J. Samuel, N. Mathewson, J. Cappos, and R. Dingledine. *Survivable Key
Compromise in Software Update Systems.* ACM CCS 2010. (The Update Framework.)

[27] E. Dolstra. *The Purely Functional Software Deployment Model.* PhD
thesis, Utrecht University, 2006.

[28] K. G. Srivatsa, S. Mukhopadhyay, G. Katrapati, and M. Shrivastava.
*A Survey of using Large Language Models for Generating Infrastructure as
Code.* arXiv:2404.00227, 2024.

[29] The defects and contributions of §7, filed as CFE-4715–CFE-4740 in the
CFEngine Jira (https://northerntech.atlassian.net/browse/CFE-4715) and offered
as pull requests against https://github.com/cfengine/core and
https://github.com/NorthernTechHQ/libntech during August 2026. Measurements,
branches, review panels and the corrections our own claims required are in
[`docs/architecture/upstream-register.md`](../architecture/upstream-register.md).
