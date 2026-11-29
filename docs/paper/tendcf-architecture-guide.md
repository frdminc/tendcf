# How tendcf works

Daniel Joseph Barnhart Clark (djbclark@mit.edu). Revised 29 November 2026.

This guide describes the current design in plain language. Implementation
claims refer to a single [source revision](https://github.com/frdminc/tendcf/tree/bb992d8d8d5c4af21aa41a02242e0d5ee9ac3d36). The implementer map records the adopted
security parameters and rollout order. Dated reviews describe the design
as their authors saw it at the time.

The implementer map (decisions, build order, protection rules) is
[`architecture-DEFINITIVE-v3.md`](../architecture/architecture-DEFINITIVE-v3.md)
and must agree with this guide. The technical paper, with citations and
open questions in research form, is
[`tendcf-architecture-paper.md`](tendcf-architecture-paper.md).

The compiler can render a host goal, the policy can run services, and
the approval engine has reference tests. The one recorded field result
is a Linux systemd canary on 31 October 2026. The first Mac–Android
deployment and the owner-facing approval flow are still ahead (§18).

One thing that *was* built, and was not planned: §19 describes the defects
found underneath, in CFEngine itself, by leaning on the parts of it this
design depends on.

A previous configuration stack on this fleet is **legacy reference only**.
It is not a dependency, not an upstream, and not copied into this project.
Patterns taken from it are described in generic terms.

---

## 1. What this is

`tendcf` is a design for keeping a mixed set of computers in an agreed
state: Apple Silicon Macs, Linux machines (Intel and ARM), and Android
devices reached through [Termux](https://termux.dev/). The computers are
often offline. More than one trusted person can act. There is no dedicated
operations staff, and no always-on central server that every device must
reach.

Most of the configuration will be written by AI coding agents, not typed by
a person. People still decide what should happen. A person whose computer is
managed should be able to read a proposed change in ordinary language and
refuse it — using **their** AI, not ours.

People can work directly on the configuration or ask their own AI to write
and explain changes. The first intended adopters are administrators who
already share Nix configurations. The longer-term test is whether a person
without administrative experience can run their own site.

---

## 2. The picture

```
  tendcf                 engine: schemas/types, generic adapters,
  (public)               default advisor prompt, and the compiler
                         with its plugins (one repository, §4)

  site-shared            reusable recipes (a Caddy role, an apt pattern).
  (optional, public)     Not live inventory.

  foreign site-shared    other people's recipes, listed as inputs.
  (read-only)

  site-private           this site's facts: inventory, allocations,
  (never an input)       secret names, trust policy, extra advisor prompt.
                         Holds the lockfile that pins everything else.

  tool forks (optional)  sudo-secretspec, Shizuku, … only if
                         patching them.

          │  Site Model instances (private) + recipes (shared)
          ▼
  tendcf compile         compiler, in tendcf: frontend (YAML, or Nix
  (tool)                 via the nix2cf plugin) → merge → conflict
                         check → infer ordering → per-host goal file.
                         Schemas stay in `schema/`; holds no facts.

          ▼
  Signed release         manifest + per-host canonical goal file
                         (TUF-subset; the device validates the diff
                         from its own approved baseline)

          ▼
  CFEngine +             each device is its own policy hub.
  tendcf-validate        Supervisors are adapters: systemd, launchd,
  (Linux, macOS), or     runit, Jobber, … from one service record.
  tendcf-agent (Android) No daemon beside CFEngine off Android.

          ▼
  JSONL log (capture)    append-only; the durable record
  SQLite (index)         rebuildable from JSONL; tendcf-agent on
                         Android, owner open elsewhere
```

Git-repo count is not the composition mechanism. Layers are roles.
Site-private holds a lockfile (flake-style inputs) that pins tendcf,
site-shared, foreign shared sites, and optional tool forks. The compiler
is part of tendcf, so one tendcf pin covers schemas and compiler together
(decided 2026-11-13 and done the same day: the compiler is under
`compiler/`, and the separate `frdminc/nix2cf` repository is archived;
see [`plugin-layout.md`](../architecture/plugin-layout.md)). The
signed release is the deploy artifact. There is no lockstep of sibling
checkouts that must share one tag.

Collision of the same identity from two peer inputs is a **compile error**.
Only site-private may bind a winner (`caddy: from: alice`) or a short name.
Never silent last-wins.

Six ideas in this picture come from [Bcfg2](https://www.usenix.org/legacy/events/lisa05/tech/full_papers/desai/desai.pdf),
a configuration system built at Argonne and described in a series of papers
by Narayan Desai and colleagues — extra entries (§11), Actions as
bundle-scoped guards and the bundle as the re-verification scope (§12),
`buildfile` (§4), revision stamping (§6), and `altsrc` (§13). They are
credited in the sections that use them. [CFEngine](https://docs.cfengine.com) is the on-device engine; `tendcf`
does not replace it.

---

## 3. Facts live in layers

Every fact about *this* site lives in checked YAML/JSON files called the
**Site Model**. Behavior lives in generic code in tendcf that holds none of
those facts. Adapters translate. CFEngine, the toolchain bootstrapper, and
Nix-for-builds are *consumers*. Any one of them can be replaced without
moving the facts.

**Schemas and types live in tendcf's `schema/`**, not in the compiler's
code, although the compiler now lives in the same repository (`compiler/`,
since 2026-11-13, §4). A schema change is an interface change. A hostname
change is site data. They do not move together. The files are
[`schema/`](../../schema/) and [`examples/`](../../examples/) in this
repository.

**Inventory is private by default.** Site-shared may ship device *kinds*,
example inventories, and **explicit exports** (public endpoints, role
advertisements) for fields the private site marked exportable. USB serials,
RFC1918 addresses, and the full host list stay private. Two foreign sites
both shipping a host named `mac` is a compile error unless private binds.

A host identity in trust and ChangePlans is the **device public key**, not
the hostname.

Foreign inputs are namespaced (`alice.caddy`) so auto-provided service
tokens do not collide. Private may alias a short name.

Three record types do most of the work.

**Services.** One record per service: name, run-as user, command,
environment as *names* of secrets (never the secret values), which role it
binds to, who owns it, which supervisor that host uses. Every systemd unit,
launchd plist, runit service, or Jobber job in the fleet is meant to be a
rendering of one such record.

**Roles.** A feature role maps to `{main, backups[], peers[]}`. “The control
node” is not a machine. It is a row in this file. Any eligible host can
hold any role.

**Unit writers.** One writer per unit name in the goal file's name claims
(an exact name, a template key, or a prefix), for every supervisor
(launchd label, systemd instance, runit service, Jobber job). On Debian a
package claim covers the units a package ships, and a local drop-in or
mask on a vendor unit is admitted only under an exact non-cfengine claim
(schema v5, amended 2026-11-02; ~~exactly one writer per unit-name prefix~~).
Lint proves uniqueness among name claims and package ids; the device
detects the layered rest. Two tools writing the same unit is a class of
outage this file is meant to make visible, and where it can, impossible.
launchd is one adapter, not the model.

The planned authoring interface uses NixOS-style options, with YAML or JSON
available to people who want to write the underlying data directly. Today
the compiler reads YAML and JSON. Its optional `nix2cf` plugin evaluates
restricted plain Nix expressions through `tendcf eval-nix`. The module
system with `mkOption` and `mkIf`, and import of existing configurations
with matching option names, are later parts of the design.

Every schema is paired with a concrete example file, except schemas that
hold only shared definitions and describe no document of their own; those
are named in an explicit allowlist. The lint derives the pairing from the
filesystem, so it fails if a schema arrives without its example, if an
example arrives without its schema, or if a new schema is added to
neither list. A lookup
command is planned so an agent can ask “who provides port 443?” without
reading the whole registry.

---

## 4. A compiler turns facts into CFEngine data

The compiler reads the Site Model and, by way of the per-host goal file
and the device-side projection of §7, feeds the `host_specific.json` half
of [CFEngine Augments](https://docs.cfengine.com/docs/3.21/reference-language-concepts-augments.html)
— JSON files (`def.json`, `host_specific.json`) CFEngine reads natively as
a data-injection layer. The version history is on that page: 3.7.0 put
augments into the Masterfiles Policy Framework and 3.7.3 back-ported
`def.json` parsing into the core agent, but `$(sys.workdir)/data/host_specific.json`
has only been parsed **since 3.18.0**. Using both files therefore sets the
floor at CFEngine 3.18, not 3.7. **YAML is not a valid Augments input**
— CFEngine 3.27.1 reads JSON only. YAML remains an authoring format for
the Site Model (§7) and never reaches the agent. The compiler is a tool,
not the home of schemas.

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

For example, from the repository's `compiler/` directory, the following
command renders the public Mac fixture. The example key identifies the
fixture host:

```sh
uv run tendcf compile --site examples/site --host mac \
  --platform macos --supervisor launchd \
  --device-trust examples/site/device-trust.json \
  --host-key ed25519:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1
```

See the [compiler instructions](../../compiler/README.md) for a complete invocation from the example site.

**The two files are not read by the same code, and they do not land in the
same place.** `def.json` goes through the augments loader and its keys
become `def.<key>`. `host_specific.json` goes through CFEngine's CMDB
loader, where an unprefixed key defaults to namespace `data`, scope
`variables` — so policy reads it as `$(data:variables.<key>)`. The first
draft of the generic bundle below assumed the augments scope for both. It
was wrong, and it failed *silently*: the variables simply did not exist and
nothing said so. That is the kind of thing this project now confirms
against a running agent rather than reading off a documentation page, and
§19 is what happened when that habit was applied more widely.

CFEngine’s [Masterfiles Policy Framework](https://github.com/cfengine/masterfiles)
is already largely data-driven on top of that layer. For the common case
the compiler therefore emits *data*, not CFEngine source text. A generic
bundle written once handles “this package is present and pinned, these
directories exist, this service is loaded” for any entry in the data.

A first version of that bundle exists and runs:
[`policy/tendcf_services.cf`](../../policy/tendcf_services.cf). It handles
launchd and, since 2026-10-31, systemd
([`linux-targets.md`](../architecture/linux-targets.md) §3, step 5; a
systemd canary was recorded on a Linux host on 31 October). runit and Jobber are
unwritten, and the compiler still renders service units for launchd only
(§18), so “supervisors are adapters” (§5) holds in running code for two
supervisors on the device side and is still a design claim for the rest.
§16.C shows the launchd branch working, including an interlock that
genuinely refuses.

The pipeline has four stages:

1. **Merge** site, role, and host layers into one picture per device.
2. **Conflict check** over that already-merged picture. Two writers claiming
   the same port or path is a build failure, not last-wins. The error names
   the resource, every writer that declared it and where, the conflicting
   values, and what a resolution would look like.
3. **Dependency inference** — see §9.
4. **Render** the per-host goal file (§7). The device, not the compiler,
   projects it to Augments JSON after approval.

Merge happens once, in the compiler, before render. CFEngine’s own
`mergedata()` is not used for this.

Rendering the example site lets a reviewer inspect one host's proposed
goal without contacting it. The shipped command is `tendcf compile`.
Bcfg2's `buildfile` supplied this idea. Fixing the toolchain and all
external inputs remains a prerequisite for a reproducible release.

Compiling a typed description into an existing engine’s native format is a
known pattern. [NixOS](https://nixos.org/) does it into systemd units;
[nix-darwin](https://github.com/nix-darwin/nix-darwin) does it into
launchd agents; [cdk8s](https://cdk8s.io/) does it into Kubernetes YAML.
The pairing here is Site Model into CFEngine Augments, because of
[Promise Theory](https://markburgess.org/promises.html) and disconnected
multi-owner operation — not because the compiler mechanism is new.

**Where it runs:** operator machine or CI. Consented devices receive a
signed artifact. They do not run the compiler or any of its plugins; Nix
runs on a device only where it already is that host's configuration
system (NixOS, nix-darwin).

---

## 5. Every device runs its own agent

The target architecture lets each device converge while disconnected.
A peer can deliver an update after the cryptographic handshake. The
receiving device must apply its own approval policy. Push and pull are
delivery choices. A working fleet-wide release path is still ahead.

The proposed first handshake checks a trusted signature, freshness,
the intended device and owner approval. Transport authentication alone
cannot establish those properties. The first protocol is scoped to signed
goal bytes and a counter; the longer-term release design uses TUF metadata.

CFEngine’s usual textbook deployment is hub-and-spoke: one policy server,
clients pulling from it. The shape here is different and still supported:
a host may bootstrap as its own policy hub when its declared server
address is itself. Applied fleet-wide, off a shared git-synced source,
that is closer to [GitOps / Flux](https://fluxcd.io/) (an in-place agent
pulling desired state from git, no reachable control plane holding
credentials) than to CFEngine’s brochure diagram.

The “no control node” property is CFEngine’s own (Promise Theory: each
machine is an independent agent that keeps its own promises). What this
design adds is the fleet-wide self-hub plus git-synced source, the Site
Model that says who currently holds which role, and the consent gate.

**Supervisors are adapters.** A service record is one fact. The host’s
`supervisor` field (or a platform default) selects the renderer:
[systemd](https://systemd.io/), launchd (macOS example),
[runit](http://smarden.org/runit/) via [termux-services](https://github.com/termux/termux-services),
[Jobber](https://dshearer.github.io/jobber/), OpenRC / s6 / dinit when a
real host needs one. Packages on Linux come from CFEngine’s package
modules. File and service idioms are taken from
[ncf / Rudder generic methods](https://github.com/Normation/ncf) as a
vendored, stripped reference — not as a runtime.

---

## 6. Each device keeps its own record

Capture and index are different files.

1. **Capture:** append-only JSONL. One `write()`. If logging fails, a line
   is lost, not the history. [CFEngine Enterprise](https://docs.cfengine.com)
   already does this locally (`promise_log.jsonl`) before a hub copies it
   into SQL. Community needs the same glue.
2. **Index:** SQLite, for queries, extra-entry counts, “what release am
   I on.” Rebuildable from JSONL. If the database is corrupt, history
   still exists. On Android it lives inside **tendcf-agent**.

CFEngine never opens SQLite. On Android the agent tails (or receives)
the log.

Linux and macOS are designed to run CFEngine and a small validate-and-project
command. The reference projector exists. Its integration as the on-device
`tendcf-validate` command remains open, as does ownership of the SQLite index
on these platforms.

Two operational reasons the *device* is the record of truth:

- On CFEngine Community the local capture has to be built anyway, so
  local-as-record is the default and central-as-record is a second system.
- Devices in this fleet do go unreachable. A central copy fed by
  best-effort sync is incomplete during exactly the windows one would want
  it.

The first Android deployment is designed to run CFEngine inside Termux.
A thin Kotlin agent owns the Android-side log and index. The two apps have
separate identities and private storage. This division of labor has been
chosen; the complete Android data path has yet to be demonstrated.
For security events, the repository includes a hash-chained log, offline
spool, root-owned shipper and append-only SSH sink. An archive on the Mac
is part of the first deployment milestone. The device remains the source
for its own convergence state, and an offline device can be ahead of the archive.

The outcome words are borrowed from Rudder’s `ncf` library, used here as a
reference vocabulary rather than as a runtime dependency:
`success` / `repaired` / `error` / `n-a` in enforce mode,
`compliant` / `noncompliant` / `error` / `n-a` in audit mode.

An optional fleet dashboard would summarize reachable devices. A missing
report leaves the device's current state unknown.

Every report row carries the release that produced it. Each device records
which release it is converged to.

---

## 7. Changes arrive as signed plans

Configuration reaches devices only as a versioned, signed release. What a
release carries for each host is that host’s **goal file**: one JSON
document describing the device’s complete intended state — every service,
package, file, and domain the site claims to manage — fully resolved, with
nothing left to a default.

A **ChangePlan** is the difference between two goal files: the one the
device is currently converged to and the one the release proposes. The
device computes that difference itself, from its own stored, approved copy,
so a device seven releases behind is briefed on the one true delta from
where it actually is rather than on a delta from a baseline it never
reached. The compiler computes the same diff at release time, as a preview
for whoever is proposing the change and as a regression test for the
compiler. Where the baselines agree the two must agree, and a disagreement
is reported, not swallowed.

The diff is structural, not textual: entries added, removed, or replaced,
addressed by `(domain, kind, id)`, each carrying the whole old and new
entry. A text rendering of it is a display convenience and is never what
gets signed.

The on-device **validator** therefore compares; it does not interpret. It
checks that the received goal file is byte-identical to its own canonical
form of that file, that the difference from its stored baseline is exactly
the difference that was approved, and — where the device’s tier requires a
local yes (§14) — that the approval is signed by the enrolled advisor key,
bound to this device’s public key, to both document hashes, and to a nonce
this device issued. Then it lets CFEngine converge on the new state — by
way of a device-side **projection**, not by reading the goal file directly.
CFEngine’s Augments layer never sees the goal file; a policy-free
projection step, run only after approval, re-keys the approved state into
the narrow `{"vars": {…}}` shape Augments actually consumes (§16.A). The
goal file is the object consent binds to; the projection is derived from
it, not signed itself, and is not the whole document.
Nothing in that path has to decide what an operation *means*, because there
are no operations: there are two states and an approved difference between
them.

**One meaning, one file.** Serialization noise would be camouflage. If the
same state can be written two ways, a change can hide in the difference
between the two. So the goal file has a canonical form — JSON on the wire,
collections sorted by a declared key, every field present with an explicit
value, no empty collections, no timestamps or nonces inside the document —
and a file that is not already in that form is refused rather than
normalized. YAML stays an authoring format for the Site Model and never
reaches a device.

**Removals are actuated, not omitted — and a removal is a state, not an
event.** Under a convergent engine the absence of a promise is the absence
of enforcement, not reversal: drop an entry and the thing keeps running. So
a removed entry does not leave the goal file; it stays, marked absent, as a
**tombstone**, and the explicit negative promise — the file deleted, the
package absent, `service_policy => "stop"` — renders from the **file**, not
from the diff. That is what makes it idempotent: a crash mid-apply, a
re-run, or a device catching up across several releases at once all converge
to the same place, where a one-shot instruction carried only in a transient
diff would simply be lost. A briefing renders a removal as what it will do,
never as a blank space.

**Silence means two different things, and the file says which.** In a domain
the goal file declares comprehensive (§11), an entry that does not appear in
the diff is unchanged. In a domain still marked `not-yet-migrated`, it is
merely undescribed. The per-domain coverage declarations travel inside the
goal file so that the validator and the briefing can keep those apart.

**Unknown means refuse.** The goal file carries a schema version. A
validator that meets a version above its ceiling, or an entry kind it does
not recognize, refuses the whole file and keeps converging on the last state
it approved — a visible, reportable stall, not a brick. Ignoring the
unrecognized part instead would let an unreviewed change ride in on a
reviewed diff. Devices are not stranded by that rule, because goal files are
per-host: the compiler renders each host at the highest schema version that
host last reported it can read (§6 is where that report comes from), and a
schema change ships as two releases — the validator update first, as an
ordinary diff, and the migration behind it. Decided 2026-11-13: until the
first device that is not an operator host enrolls, the compiler renders
only the current schema version; the per-host render described here
returns then (map §9.6).

**Accept is all or nothing.** A refusal may name the entries that caused it;
it never applies the remainder. The proposer withdraws the corresponding
source changes, re-renders the complete goal file, re-runs the conflict
check (§4), and offers a new diff. No device applies a state the compiler
never rendered and never checked.

**Two events produce a total diff**, and both are their own consent class
rather than an ordinary review. The first is the goal file a device accepts
at first run, bounded by what it may claim: it manages only the domains
named aloud at that ceremony, and everything else enters as
`not-yet-migrated` — which turns one unreviewable everything-diff into a
sequence of ordinary ones, counted by the same backlog §11 already counts.
The second is a schema migration, which is valid only if it changes nothing:
migrating the old file and diffing it against the new one must come out
empty apart from the version bump. Migration and meaning never move in the
same release.

**Some regions of the file are privileged.** Trust policy, advisor keys, the
peer allowlist, the digest of the policy tree, the validator’s own version,
and the schema version itself are a short, enumerable list of paths — and a
diff that touches one of them needs a ceremony to match, not an ordinary
accept. The list is the validator’s and lives on the device, because a
privilege flag a proposer can set is a privilege flag a proposer can clear.

**Anything fetched is named by its bytes, not by its name.** Where an entry
points at content the device has to go and get, the goal file carries that
content’s digest, the digest is part of what the person accepted, and the
device re-checks it immediately before applying. A name can be repointed
after approval; a digest cannot. This is the general rule; the specific
inventory for the build cache is a later step (see the implementer map),
and until it exists the rule binds the fetches the design already makes.

**The stored baseline is the root of the gate.** Every diff is computed
against the device’s copy of the currently-approved goal file, and every
approval binds to it, so that document needs integrity-protected storage and
is verified before anything else is. Corrupt or swap it and the device
either refuses everything or — worse — presents a first-adoption-shaped
total diff and launders an arbitrary state through the ceremony meant for
day one.

What the validator bounds is the state that is *described*, not every effect
of reaching it. A package that installs runs its vendor’s scripts as root,
and no comparison of two JSON documents refuses that. §17 says where that
becomes the binding limit.

Signing is a small subset of [The Update Framework](https://theupdateframework.io/),
sized for one operator: an offline root with a 2-of-3 signing threshold,
release signatures, a snapshot that binds the metadata set together, and
an emergency role. Each client
that applies a signed artifact keeps a high-water mark so replay, freeze,
and downgrade are rejected.

**First-run root.** The [TUF spec](https://theupdateframework.github.io/specification/latest/)
assumes a good trusted `root.json` shipped with the updater, out of band.
TOFU (trust on first use) is not used for consented devices. Install shows
the root key IDs / fingerprint; the person compares that to a channel they
already trust (operator, printed card, published fingerprint). Later root
rotation is in-band (threshold of old **and** new keys). Threshold
compromise of root is again out of band.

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

On top of the verifiable diff sits a *semantic* layer — generated, cached,
written for a language model to read: “this bumps a TLS library across a
CVE and restarts the public proxy.” That layer briefs a person and their
advisor. **It never authorizes.** Where the prose can be filled in from the
entries the diff carries, it is. Where it has to be written freely, it must
point at the exact fields it is summarizing.

Provenance belongs to that layer too. “Which source change produced this
entry?” is answered on demand — re-render with the candidate change
reverted, diff the renders, subtract — rather than asserted as a field
inside the signed artifact, because a provenance claim carried in the
artifact is one the device cannot check. For the same reason the diff format
carries no grouping and no privilege flags: grouping may inform the display,
and privilege is derived by the validator from a list it holds locally, but
neither is something a proposer gets to assert.

CFEngine’s own `cf-agent --simulate` can additionally show a person what a
run would change on this device right now. It covers files and packages, not
whether a service ends up loaded and running, so it confirms a diff rather
than establishing one — which is also why it is not a substitute for the
comparison above. Making it usable for that confirmation is the origin of
two of the upstream contributions in §19: `--simulate-json`, so the change
set is machine-readable rather than prose, and an option to keep the
simulation chroot afterwards so it can be inspected. Both are offered and
neither has merged, so today this remains a manual check.

---

## 8. The person’s own AI

We never run their model, see their prompt, or see the conversation. We
offer a change and accept a signed yes/no. Same shape as a
[Kubernetes admission webhook](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/).

- At install they enroll an **advisor key** (or a local app/socket) in
  site-private.
- tendcf ships a **suggested default prompt** as a replaceable public file.
  They may append or replace it.
- Modes: auto-review, or a conversation with them first.
- Return path: `accept | reject`, signed by the enrolled key, bound to both
  goal-file hashes and to the nonce the device issued (§7). A `reject` may
  name the entries that drove it. Timeout is deny. Advisor down → fail
  closed for *installs* (revocation still applies, §7).
- Custom tools (OpenPGP web of trust, a transparency log, a chain, gossip
  of signed apply-attestations) are theirs. Consensus among “everyone
  waiting for everyone else” is a separate project that consumes
  attestations. tendcf owes: the ChangePlan, optional exportable
  apply-attestations, the `accept | reject` slot.

The proposing side and the consenting side are different programs. The
advisor never authorizes; the executor does, against the signed grant.

Personal branch: theirs, applied under their consent; never auto-merges
into anyone else’s trust domain. Upstream-heal is a suggestion their agent
evaluates.

None of this surface is built yet (§18).

---

## 9. The writing rule

Most of this system’s configuration will be written by AI agents. An
agent sees the file in front of it, not the invariants living in twelve
other files it never opened. From that, two working rules:

> **Prefer designs that require only local knowledge over designs that
> require global knowledge.** If correctness follows from information
> present at the point of authorship, an agent can satisfy it. If
> correctness depends on already knowing what everyone else declared, an
> agent will violate it *confidently and plausibly* — which is worse than
> violating it obviously.

> **Prefer machine-checkable to conventional.** A convention an agent must
> remember is a convention it will eventually break silently. A schema, a
> type, or a compile-time check catches it and reports it in a form the
> next agent can act on. If a comment says “remember to…”, that text
> belongs in a schema instead.

For a human maintainer, “just write down the constraint you know about”
is cheap and explicit. For an agent with a bounded context, that is
exactly the expensive thing. The agent’s problem is not willingness to
write the constraint. It is knowledge that the constraint exists.

The same pattern shows up outside this project. Programming-language
research has long asked how local reasoning can guarantee a global
property. Recent writing on AI-generated code makes the same move: models
are reliably better at local (function-level) reasoning than at global
reasoning, so a language that lets a local author discharge a global
property helps generated code the same way it helps verified code.
Empirical work on language models using long contexts shows accuracy
drops when the relevant fact sits in the middle of the window. Benchmarks
of AI-generated infrastructure-as-code find that first-try correctness on
real cloud scenarios is low, and that a distinct, substantial error
category is *contextual reasoning failure* — missing or wrong
cross-resource references. Schema and syntax errors, the category
ordinary validation is best at, are the smallest slice.

Those findings are why the Site Model asks each record to state what it
provides and what it needs (§10), why conflict errors carry a resolution,
why “show me device X” is first in the compiler, and why generated
explanations must point at the plan they summarize.

The rule is a working hypothesis, not a law. §20 asks what would count
against it.

---

## 10. Ordering without a shared to-do list

Services have to start in a workable order. There are three levels of
ambition:

- **Retry until stable.** Keep applying until the number of unfinished
  jobs stops shrinking. CFEngine already does this. No author has to know
  anything about ordering.
- **Plus explicit `depends_on`**, written by someone who already knows
  that someone else’s resource exists and must run first.
- **Plus inference.** Each type states only what it *provides* and what it
  *requires*. The compiler derives ordering edges from those matches.

This design uses all three. Retry-until-stable is the substrate. Explicit
`depends_on` remains available and wins where it exists. The primary
authoring mechanism is `provides` / `requires`, because each is answerable
from inside one file by an author that has never seen the rest of the
system.

A service named `caddy` **auto-provides** `service:caddy` unless it opts
out. Explicit `depends_on` still wins. See §15 for how an author finds
the name.

Three compiler rules follow:

- **Types first, inference second.** Inference does not start until real
  type definitions exist on two platforms.
- **Every edge carries its origin.** Authored (with source location) or
  inferred (with the rule that produced it). A bad inferred edge presents
  as “why is this waiting?” Origin information turns that from a search
  into a lookup.
- **Authored edges win.** If an authored edge and an inferred edge cover
  the same pair, the authored one is kept and the coincidence is
  *reported*, not silently collapsed.

Bcfg2 deliberately built no dependency graph. Its client repeats while
pending work decreases. That is simpler, and it has two decades of
production behind it. The extra machinery here is justified only if the
writing rule in §9 is right. Three ways it may not be:

1. Retry-until-stable may already *be* the local-knowledge answer — more
   local than `provides` / `requires`, not less.
2. `provides` / `requires` may only relocate the global knowledge. Naming
   a token that another type must name identically is a shared vocabulary.
   Auto-provide plus a lookup CLI (§15) is the mitigation. It is untested
   in use.
3. Spurious edges may be worse than priced in. Origin information is
   supposed to make them a query. That claim is untested.

This design does **not** compile everything into one fully ordered
Puppet-style catalog. The service-owning roles examined so far declare no
role-to-role dependencies and run as independent plays. Catalog
compilation earns its keep when chains interleave into a genuine web of
prerequisites. These, so far, do not.

That reading is of automation that already runs on provisioned devices. It
is not a reading of a cold device. Convergent automation leaves no trace
of a constraint that fails on run 1 and succeeds on run 2, and **no device
in this fleet has been provisioned from factory reset by this
automation.** The cold path is untested.

---

## 11. Extra entries: noticing what shouldn’t be there

Bcfg2’s configuration goals are comprehensive: the specification describes
every configuration entity on the client, so anything present on the
client and absent from the specification is unintended, and is reported as
an **extra entry**. The client verifies in both directions — no less than
specified, and no more.

This design adopts that **per domain**, not per client on day one.
Domains are slices such as “the app list on this device,” `/etc/ssh`, or
“services under this unit prefix.” Fleet-wide comprehensiveness on a
machine that was never built under it is not survivable.

A domain is comprehensive unless it opts out, and opting out requires a
reason from a closed set of two:

- **`not-yet-migrated`** — real device state nobody has described yet.
  Normal on day one. A backlog item, and countable. That count *is* the
  remaining work.
- **`deliberately-unmanaged`** — state that is genuinely not ours to
  describe: user data, another tool’s territory, device-generated caches.
  Permanent, and should be rare.

A bare on/off flag would let an agent widen the unmanaged surface
silently. The reason string makes every gap a visible, searchable
decision.

Keeping the two reasons distinct is what makes default-on livable. Bcfg2’s
booklet records a first client run of `Total managed entries: 0 /
Unmanaged entries: 2308`. The deployment story there is grinding the
second number down. The first transcription pass here is expected to look
the same.

This is also the only mechanism in the design that notices two writers
changing the same device without coordinating. CFEngine’s default posture
— promising only about what is mentioned — cannot detect that, by
construction.

---

## 12. Interlocks: “don’t do this until…”

Some constraints are not ordering. They are *preconditions*.

Setting always-on VPN lockdown on a device whose VPN is unauthenticated
severs every management path to that device. That is not “start B after
A.” It is “do not do B unless this probe still succeeds.”

[Bcfg2 Actions](https://www.usenix.org/legacy/events/lisa06/tech/full_papers/desai/desai.pdf)
are the shipped precedent: unless exit status is ignored, a failing
pre-action prevents modification of entries in the enclosing bundle. That
is a guard with a defined blast radius — not an edge in a graph, and not
a bare `if`.

This design makes that a first-class Site Model field. It compiles to a
CFEngine guard class plus a bundle-scoped refusal. The bundle is both the
grouping unit and the re-verification scope, also following Bcfg2.

Blast radius and reporting are required constants in the schema, not
author-settable fields. An author who could narrow either one could
reintroduce the bug the mechanism exists to close.

This is the one mechanism in this guide that has been demonstrated rather
than only described: §16.C shows a real `cf-agent` run refusing a gated
service because its precondition genuinely failed.

---

## 13. Peer actions: help without a global lock

Some operations a host cannot perform locally. Example from our last
system: a device that cannot start its privileged helper itself; any
healthy peer in its allowlist may do it over ADB; if every helper is
down, **only that device waits**.

That is a **peer action**: the target declares an operation it cannot do
locally; any helper with the capability **and** on the **target’s** peer
allowlist may do it. Helpers are fungible. Prefer **groups** (“household
helpers”) plus allowed verbs, not only individual keys. Stall is local.
Idempotent. Not a
[distributed lock](https://martin.kleppmann.com/2016/02/08/how-to-do-distributed-locking.html),
and not Bcfg2’s LISA ’06 state machine over *releases* — those stall the
*fleet* when one box is unreachable.

Cross-machine “wait until the server is serving the new export” is a
**local probe** (or a wait for a signed apply-attestation from the host
that holds that role). Bcfg2’s FSM is a **view** reconstructed from JSONL
plus optional attestations, never a coordinator.

[Bcfg2 `altsrc`](http://docs.bcfg2.org/) still transfers: Termux
`$PREFIX` versus Linux/macOS absolute paths sharing one source.

---

## 14. Per-device trust

`trust_tier` (`operator` | `managed` | `consented`) is a **class**: which
consent gate applies. It is not who trusts whom. Full-mesh “every device
has operator root to every sibling” is **not** the product default. It is
a site-private policy some operator-tier labs may still choose.

Each device carries a **local trust policy** in its signed release
(authored in site-private). It does not phone home to ask.

| Axis | Question | Default |
| --- | --- | --- |
| **Release** | Whose signatures may change me? | Site TUF root enrolled at the first-run ceremony |
| **Consent** | How does the owner decide? | Per-change approval or the owner’s enrolled standing mode, including wait or refusal, on every tier |
| **Peer** | Who may act *on* me (ADB, SSH, peer-help)? | Nobody, unless listed. Prefer groups plus allowed verbs |
| **Attestation** | Whose “I applied this” counts for my advisor tools? | Only sets that person configured |
| **Secrets / cache** | Who may receive this secret or substitute this store path? | secretspec resolver; cache keys `operator` only |

Peer actions check the **target’s** peer allowlist, not only “the helper
has a capability.” Identity is the device public key.

A label in inventory does not enforce this. The executor does.

Web-of-trust thresholds (“50% of people I trust have installed this”)
live in the **advisor plug-in**, not in the executor.

---

## 15. Token discovery

Inference removes “you must already know the *edge*.” Naming the *thing*
is a catalog, not a graph.

1. Auto-provide `service:<name>` unless the service opts out.
2. Lookup CLI against registries and compiled provides (`who-provides`,
   `does-role exist`, `tokens kind=service`).
3. Unknown token, unmatched `requires`, or two providers of the same
   token → compile error listing near-misses and the catalog.

Token *kinds* are a closed enum — `service`, `port`, `path`, `class`,
`package`, `device`, `network`, `secret` — defined once in
[`schema/common.schema.json`](../../schema/common.schema.json)
(`$defs.token`). That schema is the authority; if this list and
that pattern ever disagree, the schema is right. Token *values* are
instance data, checked at compile time — not a schema enum that changes
with every new service.

If an author has never heard of the thing they need, lookup and the error
are the discovery path. The writing rule is “don’t require the graph,”
not “don’t require names.”

---

## 16. Three walkthroughs

The inputs below are excerpts from
[`examples/services.yml`](../../examples/services.yml)
— a fixture, schema-validated, not live site data. In **A** and **B** the
outputs (CFEngine JSON, the launchd plist, the promise sketch) are
hand-authored to show the target shape: the compiler’s render stage does
not exist yet, so nothing in those two except the YAML was produced
mechanically. **C** is different — it is the part that was subsequently
built, and everything in it is real. launchd here is one adapter; the same
service record would render a systemd unit or a runit service on another
host.

### A. An ordering edge nobody wrote

`caddy` and `litellm-proxy` sit in the same `edge-http` bundle.
`litellm-proxy` states only what it needs. Nothing in either record says
“start after caddy.”

```yaml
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

`litellm-proxy`’s `requires: [service:caddy, …]` matches `caddy`’s
`provides: [service:caddy, …]` (and would also match auto-provide of
`service:caddy` from the name alone). The compiler derives an ordering
edge from that match:

This illustration is **preview-channel material and does not load as
Augments.** Both of its top-level keys — `data` and `preview_edges` — are
skipped by CFEngine 3.27.1, so as written this file injects nothing. The
shape the agent actually consumes is `{"vars": {…}}` and nothing else; the
projection onto it runs device-side, after approval. The nesting below is
kept because it shows the *derivation* legibly, which is what this
walkthrough is for — do not copy it onto a device and expect an effect.
Its keys were `nix2cf_*` until 2026-11-13, when they were renamed
`preview_services` and `preview_edges`: illustrative only, chosen so they
cannot be mistaken for the `tendcf_services` bundle or the projection's
real `vars` keys `tendcf_service` and `tendcf_interlock` (§16.C). No
schema change was involved, and the goal file carries no edges.

```jsonc
// host_specific.json — ILLUSTRATIVE ONLY. Preview channel; does NOT load
// as Augments (top-level `data` and `preview_edges` are both skipped).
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
        "env": {
          "LITELLM_MASTER_KEY": "@{secrets.LITELLM_MASTER_KEY}",
          "OPENAI_API_KEY": "@{secrets.OPENAI_API_KEY}"
        }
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
    },
    {
      "from": "caddy",
      "to": "tailscaled",
      "on": "service:tailscaled",
      "origin": "inferred",
      "rule": "requires-matches-provides",
      "source": { "file": "services.yml", "service": "caddy", "field": "requires[1]" }
    }
  ]
}
```

Two edges, not one. `caddy` states `requires: service:tailscaled`, and the
`tailscaled` record in the same fixture (§16.B's `fleet-vpn` bundle)
provides it — so the same rule fires across a bundle boundary without
anyone writing that down either.

`origin` says this edge was never authored. `rule` names the mechanism.
`source` points at the exact `requires` entry. If the edge is wrong, the
question is “does this rule apply to this pair?” — a lookup — not “where
did this ordering come from?” — a search.

The generic bundle `tendcf_services`, which reads the projected
`tendcf_service` entries, is what materializes the on-device artifact.
For `caddy` on macOS, that is a launchd plist
CFEngine keeps present and loaded:

```xml
<!-- /Library/LaunchDaemons/com.djbclark.caddy.plist — rendered, not authored -->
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
```

### B. An interlock, from schema to guard

The `fleet-vpn` bundle carries the precondition in §12: lockdown may not
be enforced before the VPN authenticates.

```yaml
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

`blocks` and `report` are constants in the schema. An author cannot narrow
the blast radius or silence the report.

```cfengine
# ILLUSTRATIVE — not compiler output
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
      "tailscaled"
        service_policy => "start",
        ifvarclass => "tailscale_authenticated";
}
```

The guard is attached once, at the bundle, and inherited by every promise
in it — because the schema gave the render stage no field to read a
narrower scope from.

### C. The same interlock, actually running

A and B show intent. This shows the two artifacts that were built
afterwards, so a reader can tell which parts of this guide are argument and
which are code.

The projection of §7, applied to a goal file, produces
[`examples/host_specific.json`](../../examples/host_specific.json) — the
only shape the agent actually reads. It is canonical bytes on disk (one
line, sorted keys); pretty-printed and trimmed to one service here:

```json
{
  "vars": {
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

Two design claims are visible as data rather than prose.
`com.tendcf.caddy.retired` says `"state": "absent"` and is *still in the
file* — the tombstone of §7, which is what makes a removal converge instead
of evaporating when a device catches up across several releases. And `env`
maps a variable name to a secret **name**, never a value; a resolved secret
in that position is a load-breaking error, not a warning.

The bundle that reads it is where every decision lives, because the
projection makes none. Two of its mechanics were forced by CFEngine rather
than chosen, and neither was guessed:

- Entry ids are launchd labels (`com.tendcf.caddy.main`) and bundle tags
  are kebab-case. **CFEngine class names accept neither dots nor hyphens** —
  a raw hyphenated class is rejected outright. So anything that becomes part
  of a class name is passed through `canonify()` first, while the raw id is
  kept for data lookups and for the plist `Label`, where the real value is
  required.
- The blast radius is keyed on the interlock’s **own bundle tag**, not on
  which service happens to reference it, so several interlocks sharing a tag
  combine without any join against the service list. That is §12’s
  “enclosing-bundle” constant, made mechanical.

**The first test covered refusal. A later test found that a passing check also refused.**
[`examples/policy/host_specific-interlock-blocked.json`](../../examples/policy/host_specific-interlock-blocked.json)
declares a service whose bundle carries an interlock whose check is
`/usr/bin/false` — a command that genuinely fails, not a mocked failure —
and a real, non-dry-run `cf-agent` run confirms the gated service’s
promises are skipped and the refusal reported. On 2026-10-29 the twin run,
`/usr/bin/true`, refused too: CFEngine evaluates every `classes:` section
of a bundle before any `commands:` in each pass and never undefines a
class, so a verdict computed in the same bundle as the check is fixed
before the check runs. The check now lives in its own bundle
(`tendcf_interlocks`, sequenced first, namespace-scoped outcome classes)
and `tendcf_services` reads a final verdict; dry-run stays fail-closed
because a check that never ran defines nothing.
The [policy tests](../../tests/policy/run.sh) exercise both outcomes of the
interlock. Its executable must be an absolute path and the policy passes
arguments as a list with shell execution disabled. The launchd example
above covers one branch. The Linux policy also has a systemd branch.
The launchd plist uses Mustache, so values requiring expansion must be
resolved before the template receives them.

---

## 17. Where a different design is a better fit

Every choice above is scoped to a specific envelope: a fleet small enough
that no single role is dedicated to operating it, mixed enough that no
OS-native tool covers it alone, and connected intermittently enough that
waiting on a reachable central server is not an option. This section names
the points at which a *different* architecture — not a variant of this one
— is the better choice.

The first three bound the mechanisms borrowed from Bcfg2. They are the
comfortable ones: there is prior art, a reader can check them, and this
fleet is arguably already over two of them. The rest bound the trust and
consent layer — the part the implementer map’s
§0 calls the point, and the part with the most to lose. Each limit is stated
with something the design could actually measure, because a limit nobody can
observe themselves crossing is a disclaimer rather than a ceiling.

**The mechanisms with prior art**

- **Local-first reporting stops paying for itself once a fleet-wide query
  becomes routine rather than exceptional.** A JSONL record per device is
  free for as long as “did host X converge” is the dominant question. Once
  “did the rollout land everywhere” needs an answer with bounded staleness
  often enough to matter, the honest fix is a central statistics spine
  (the shape Bcfg2 already builds), not a federation layer retrofitted
  onto a local-first design. Measure the ratio of fleet-scope to host-scope
  questions asked per month — and note that for a household fleet “are all
  my phones up right now” is already the ordinary question, so this limit
  may be behind us rather than ahead.
- **Derived dependency edges stop being the cheaper mechanism once role
  interleaving is the common case rather than the exception.** Inference
  earns its keep where explicit edges would otherwise be rare, which is
  where roles are largely independent. A site where most roles genuinely
  depend on several others has an ordering problem that has become
  Puppet’s catalog-compilation problem, and a design built to resolve one
  true graph deterministically is then the better fit. Measure inferred
  cross-role edges as a fraction of all edges — which cannot be measured
  until the compiler’s inference stage exists (§18, step 3).
- **The signed-release-as-artifact model stops being adequate once changes
  must land on a bounded clock across the whole fleet** — an
  active-incident patch under a compliance deadline, for instance.
  Ahead-of-time rendering optimizes for devices that are routinely
  unreachable at authoring time. A fleet whose devices are reliably
  reachable and whose changes carry real time pressure is better served by
  render-on-request (Bcfg2’s model) or a push-capable policy server. Measure
  p95 release-to-converged latency by trust tier, with the count of devices
  never reached — and note that patching the daily-driver Mac carries a
  bounded clock every single time.

**The trust and consent layer**

- **Who controls consent?** The adopted design places the trust root on
  the device, outside what an ordinary release can change. The reference
  engine exercises the approval rules. Implementation of this boundary
  on a real owner device is the outstanding test.
- **Refusal is offered, not exercised, and nothing here has had to reconcile
  a device that said no.** Every mechanism converges toward one authored
  intent; the stated purpose is to let people diverge from it. There is no
  reconciliation path, no protocol version, no skew budget, and no re-entry
  of a personal branch into §4’s conflict check. The refuse-and-re-render
  loop assumes refusal is the exception. Once per-device divergence is the
  normal state, the fleet needs a design where shared invariants are
  negotiated between sovereign devices rather than compiled from one source.
  Measure refusals per release, and how many releases a refused device stays
  behind.
- **The signing model is sized for one operator and §1 promises more than
  one.** The limit is the second operator who must author a release without
  the first’s key: threshold signing, delegation, per-role scoping,
  co-operator revocation. That is a different trust architecture, and it is
  triggered by a condition §1 states as already true.
- **A comparison of two documents bounds what is described, not what
  happens on the way there.** The validator can refuse a declaration; it
  cannot refuse an effect. A package install runs the vendor’s maintainer
  scripts as root, and a `command:` is arbitrary code at launch. Where the
  threat is hostile effects rather than hostile declarations, the answer is
  OS-level confinement — a different enclosure, not a different plan format
  — and this design does not have one.
- **The threat model outgrows this design at the compromised authoring
  agent.** Most of the configuration is written by AI agents (§9). A
  prompt-injected authoring agent that produces a Site Model compiling to a
  valid, signed goal file, briefed to the reviewer’s own model by a
  generated semantic layer, is inside every control described here. Past
  that point the answer is two-party authoring review, an independent party
  reproducing the release from the Site Model, or n-of-m sign-off — none of
  which is this design.
- **Below some engineering budget, a much smaller system delivers most of
  this.** Every limit above assumes the system exists; §18 says most of it
  does not, and there is one builder. A signed tarball of rendered per-host
  state plus a convergent applier is a large fraction of the value at a
  fraction of the cost. A reader deciding whether to adopt needs that
  boundary more than any of the others.
- **The AI-authorship premise bounds the design from both sides.** If agents
  become reliable over long contexts and tool-mediated lookup is cheap, the
  local-knowledge scaffolding is unnecessary and an ordinary catalog
  compiler wins. If agents are worse than assumed — fluent,
  schema-conformant, and semantically wrong — then types are the wrong
  defense, and what is needed is a review-and-test loop: property tests over
  rendered output, differential runs against the previous release. §20 asks
  this as a question; here it is the boundary.

---

## 18. What is built, and what is next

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

Ordering inference is deferred. The first deployment milestone pairs a macOS server with an Android
client. Both must converge from Nix-authored configuration, authenticate
updates and archive logs on the Mac. The platform order then proceeds to
macOS as a client, Linux as a server and Linux as a client. The Linux
canary is earlier experimental evidence. The sequencing and its exceptions
are recorded in [decision D48 and the state-1 stages](../architecture/architecture-DEFINITIVE-v3.md).
Later milestones cover the operator's fleet and independent adoption
from the public instructions. None of the three milestones is claimed here.

---

## 19. What we found underneath

This design bets everything on one thing: that the right place to put a
compiler’s output is CFEngine’s own JSON data layer, so the policy text
stays generic and every site-specific fact arrives as data (§4). Acting on
that bet meant pushing far more through `def.json` and `host_specific.json`
than an ordinary CFEngine deployment does, where a policy server ships
policy *text* and augments carry a thin slice of variables.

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

### What testing added

A successful round trip through one library checks that its reader and
writer agree with each other. Comparing the same data with another
implementation can uncover a disagreement that the round trip hides.
The site model also exercised parts of the engine that its ordinary
policy tests rarely reached. Both observations helped us choose where
to put the next integration test.

The project therefore has an ongoing maintenance cost for its pinned
substrate. Time spent checking and maintaining those changes competes
with work on the validator and consent interface.
We cannot infer from this sample that CFEngine is unusually prone to
defects. The test effort followed the parts of the engine our compiler used.

### Who wrote the fixes

§9 says most of this system’s configuration will be written by AI agents, and
this section is the largest body of work the project has produced, so it
would be odd to report it without saying how it was made. The defects were
found by AI agents doing ordinary development work against CFEngine, and most
of the fixes were drafted by them too.

What made them submittable was the gate placed afterwards, not the drafting.
Every fix had to carry a **discrimination proof** — revert it, watch the test
fail with the exact symptom, restore it, watch it pass — and most went through
an adversarial review panel of two to four independent models working from a
frozen brief, whose findings were binding. Those panels caught real problems:
a fix that read a flag before the call that sets it; a platform guard that
would have silently disabled `exec_timeout` on Cygwin where no CI job would
have noticed; a test that could not have failed for the reason it claimed. They
also caught several of **our own claims to upstream** that were overstated —
including one that forced a correcting follow-up to an external security team,
and one severity assessment we had to retract and rewrite.

That cuts both ways, and the second half matters more. Machine authors did
produce twenty-three reviewable patches to a mature C codebase. They also
produced a steady stream of confident, plausible, wrong statements — about
severity, about line numbers, about what had been tested rather than merely
looked tested. That is exactly the failure §9 describes, turning up in prose
instead of in configuration. What worked was not better authorship. It was
making each claim checkable and then running the check.

### One last thing, and it cuts against §9

None of these ten defects would have been caught by any amount of schema
design at our layer. They sit *below* the surface the schemas defend. If the
argument of §9 is that machine authors fail at global consistency and types
are the answer, this section is the reminder that types bind only the layer
they are written for, and that everything underneath is still ordinary
software with ordinary bugs.

---

## 20. Open questions

These are the places the current design is weakest.

1. **Is inference justified?** Retry-until-stable already requires no
   author to know anything about ordering. If that is already the
   local-knowledge mechanism, `provides` / `requires` is extra machinery
   for a problem that was already solved.
2. **Is the writing rule an argument or a hypothesis?** A counter-example
   would be a place where forcing an author to state a global constraint
   is what *caught* a bug.
3. **Do `not-yet-migrated` counts actually get ground down, or
   accumulate?** Bcfg2’s deployment had a person whose job that was. A
   fleet in this envelope has no such role. If the count only ever rises,
   default-on comprehensiveness is a permanent tax with no payoff.
4. **Is per-domain the right granularity?** A domain is a boundary someone
   has to draw. A badly drawn one hides drift inside itself as effectively
   as opting out would.
5. **How complete is the archive?** Measure how far the Mac's archive
   lags the device when a client disconnects and reconnects.
6. **When a genuinely global question arrives, is querying reachable
   devices and treating the rest as unknown enough?**
7. **Does edge origin information actually work?** Nobody has run it. If
   it does not, inference has a silent failure mode.
8. **Does the goal-file schema keep up with real operations?** What cannot
   be expressed in the goal file cannot be rendered *or* approved: the
   compiler and the validator fail together, so coverage closes by
   construction rather than by discipline. The pressure lands somewhere
   else instead — on declaring a domain `not-yet-migrated` to get a change
   out the door. That is question 3 above wearing a different hat, and it
   is the same failure: reclassification, not accumulation.
9. **Is the whole premise the wrong shape?** The design hardens the
   surface where a machine author lacks global context. If the real
   weakness is plausible-looking output that type systems do not catch,
   the schemas are defending the wrong wall.
10. **Is a diff something a person can actually consent to?** “One service
    installed, nothing else” is a sentence someone can hold in their head.
    “Forty-one entries changed across your goal file” is not. Everything
    that makes a large diff holdable — the on-demand provenance query,
    display grouping, the briefing itself — is advisory machinery that
    never widens what the validator accepts. That is what keeps it safe,
    and also what makes it the first thing dropped under pressure. The test
    is countable once real diffs exist: how many entries a typical release
    touches, and how often a person reads past the first screen.
11. **Do the total-diff events stay rare?** First adoption is bounded by
    what it may claim, and a migration is valid only if it changes nothing.
    A project with high schema churn still hands its reviewer a recurring
    “everything moved, this one is fine” event, which is training for
    exactly the rubber stamp the consent gate exists to prevent. Count
    migration releases per year; if that number is not small, the ceremony
    is being spent.
12. **Does refusing actually cost the proposer anything?** A refusal buys a
    re-render, not a stalemate — that is deliberate, since the alternative
    is a partial apply of a state nobody checked. But nothing in the
    mechanism stops the same bundle being offered again, and a proposer who
    is patient wins once. The design’s answer is that persistent re-offers
    of refused content are visible in the record. Whether visibility is
    enough when the proposer and the person are the same operator is
    untested.
13. **What protects the stored baseline?** The device’s copy of the
    currently-approved goal file is the root of the gate: everything is
    diffed against it, every approval binds to it. Integrity-protected
    storage is easy to write down and platform-specific to build, and
    Android under Termux is the awkward case — the same place §6 already
    has to solve ownership of the local record.
14. **What binds the executable policy to the approved goal?** Schema v9
    requires a policy-tree digest. Checking the actual loaded tree on each
    platform is an outstanding validator obligation.
15. **Can the device enforce the agreed consent boundary?** The device-local
    trust root is a requirement. The reference checks have yet to be
    integrated and exercised on an owner device.
16. **What confirms that a change took effect?** A device can compare
    documents, and CFEngine can show what a run would change to files and
    packages, but “the new unit is loaded and running” is not something the
    device can confirm back to the person who approved it. That gap is
    permanent at this layer, and every confirmation this design offers has
    to be read with it in mind.

The schemas most of the later questions turn on — goal file, diff, approval
record — **are now written** and have been through the independent
adversarial review the implementer map held them for at its §14.2. That
review changed them, and two of its findings were corrections to claims this
project had made about its own work rather than to the schemas: a
specification sentence that had been promoted out of an illustrative sketch
without its “illustrative” marking, and a set of counts asserted from memory
that a later audit re-measured and found wrong. Both are recorded rather
than quietly fixed, which is the same reason §19 exists. What is *not*
written is the code those schemas describe — the validator, the release
path, the consent surface — so the questions above are still open in the
way that matters.

Token discovery (how an author finds the right name) is a mechanism
(§15), not an open question. Whether authors actually use the lookup and
the error catalog is still untested.

---

## Acknowledgements

Thanks to Narayan Desai and his co-authors on the four Bcfg2 papers this
work draws from — Andrew Lusk, Rick Bradshaw, Rémy Evard, Scott Matott,
Sandra Bittner, Susan Coghlan, Cory Lueninghoener, Ti Leggett, John-Paul
Navarro, Gene Rackow, Craig Stacey, Tisha Stacey, and Joey Hagedorn.
§11–§12 and several of the practices in §6 and §18 come from that work.

## Further reading

The technical paper has a full reference list. Load-bearing sources, with
links where they help:

1. N. Desai, A. Lusk, R. Bradshaw, and R. Evard. *BCFG: A Configuration
   Management Tool for Heterogeneous Environments.* CLUSTER ’03.
2. N. Desai, R. Bradshaw, et al. *A Case Study in Configuration Management
   Tool Deployment.* [LISA ’05](https://www.usenix.org/legacy/events/lisa05/tech/full_papers/desai/desai.pdf).
3. N. Desai, R. Bradshaw, J. Hagedorn, and C. Lueninghoener. *Directing
   Change Using Bcfg2.* LISA ’06. (Revision stamping; FSM over releases —
   used here as a view, not a coordinator.)
4. N. Desai and C. Lueninghoener. *Configuration Management with Bcfg2.*
   USENIX Short Topics #19, 2008. (Extra entries; Actions as bundle-scoped
   guards; `buildfile`.)
5. M. Burgess and J. A. Bergstra. *[Promise Theory](https://markburgess.org/promises.html).* 2014.
6. L. Tratt. *[Local Reasoning for Global Properties](https://tratt.net/laurie/blog/2026/local_reasoning_for_global_properties.html).* 2026.
7. N. F. Liu et al. *Lost in the Middle: How Language Models Use Long
   Contexts.* TACL 2023.
8. P. T. J. Kon et al. *IaC-Eval.* NeurIPS 2024.
9. R. Nekrasov et al. *IaC Generation with LLMs: An Error Taxonomy.*
   arXiv:2512.14792, 2025.
10. J. Samuel, N. Mathewson, J. Cappos, and R. Dingledine. *Survivable Key
    Compromise in Software Update Systems.* CCS 2010. ([The Update
    Framework](https://theupdateframework.io/).)
11. [Flux / GitOps Toolkit](https://fluxcd.io/).
12. [CFEngine documentation](https://docs.cfengine.com), client-server
    communication and self-bootstrap.
13. [TUF specification](https://theupdateframework.github.io/specification/latest/),
    §5 (trusted root out of band).
14. [Termux RUN_COMMAND](https://github.com/termux/termux-app/wiki/RUN_COMMAND-Intent).
15. [Kubernetes admission webhooks](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/)
    (shape of the advisor slot).
