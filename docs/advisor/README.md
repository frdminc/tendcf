# Advisory Pre-Change Review & Replaceable Intent-Alignment Skill

This directory holds `tendcf`'s **public, replaceable default intent-alignment Skill** for the optional **Stage 8 advisory AI pre-change review gate** (Issue `#200`, Step A; see [architecture-DEFINITIVE-v3.md](../architecture/architecture-DEFINITIVE-v3.md), map §11 `D39` and map §9.12 `B8 sub 4`).

> **Step A Status (Public Default Template):** This Skill and [`prechange_review.py`](../../compiler/tendcf/prechange_review.py) implement **Step A** (Phase 2 / Stage 8 advisory and pause-only pre-change review). **Step B** (Phase 4 / Stages 15–16: adversarial red-teaming of the default Skill against prompt-injection and hostile diff payloads under map §14.3, plus full integration with the owner-enrolled advisor interface under map §11 `D39`) is explicitly deferred. Operators MAY edit, append to, or completely replace this Skill for their own advisor workflow.

## Contents

- [`tendcf-change-review/SKILL.md`](tendcf-change-review/SKILL.md) — replaceable default Agent Skill teaching an owner's reviewing AI how to compare a canonical `goal-diff` ([goal-diff.schema.json](../../schema/goal-diff.schema.json)) against expected site intent and emit a strict JSON verdict.

## Security & Non-Weakening Invariants

1. **Advisory and pause-only — NEVER authorizes or signs.** The pre-change review gate NEVER writes approval records, NEVER signs releases, NEVER mutates validator state or diff files, and NEVER weakens or bypasses owner consent or `E4` (no standing auto-accepts). Even `proceed-to-owner-consent` only hands off to normal Stage 4 / Stage 8 owner consent.
2. **Quoted hostile input only (`X-safety-06`, map §11).** The reviewer receives **only** the canonical RFC 8785 `goal-diff` JSON wrapped inside an explicit `untrusted_hostile_input: true` envelope. Free-form author prose (commit messages, PR bodies, rationale text) is refused and never forwarded.
3. **Cross-family model independence (`B8 sub 4`, map §11).** The reviewing model SHOULD NOT belong to the authoring model's family. By default, `prechange_review.py` runs in strict cross-family mode and fails closed (`pause-rollout`) if the author and reviewer belong to the same family or if either family is unknown. Passing `--allow-same-family` downgrades same-family enforcement to warning mode (`cross_family_verified: false` + `cross-family-warning`).
4. **Fail-closed on every error (`L6`).** Any provider timeout, network error, empty/oversized/malformed response, failed/refused/incomplete/multi-choice envelope, response model family mismatch, duplicate JSON key, non-standard JSON constant (`NaN`/`Infinity`), excessive nesting depth, unavailable schema registry, per-kind schema or allowlist violation, unknown field, digest echo mismatch, invalid hunk citation, substantive risk flag on `proceed-to-owner-consent`, or suspected secret/private-path leakage returns `pause-rollout` with a closed `L6` error code. `INCONCLUSIVE` never silently passes as `proceed-to-owner-consent`.
5. **Zero private data (`L6`).** Everything under `docs/advisor/` is public and free of hostnames, private paths, or secrets. Keep private site goals and credentials outside this public repository.

## Verdicts & Exit Codes

| Verdict | Meaning | CLI Exit Code |
| --- | --- | --- |
| `proceed-to-owner-consent` | No pre-change pause requested; continue to normal owner consent (`E4` unchanged). | `0` |
| `flag-hunks` | Specific hunks or coverage transitions require explicit operator attention; rollout paused. | `3` |
| `pause-rollout` | Rollout paused for operator decision (or fail-closed `INCONCLUSIVE` on any error). | `1` |
| *(CLI usage error)* | Invalid arguments; no review executed and rollout does not proceed. | `2` |

## Usage

Inspect the exact hostile-framed payload and cross-family status without calling any remote model (`--dry-run`):

```sh
cd compiler
uv run python -m tendcf.prechange_review \
  --diff-json ../examples/goal-diff.json \
  --author-model claude-opus-5.5 \
  --reviewer-model openai/gpt-6.2-astra \
  --dry-run
```

Run against a strict `https://` OpenAI-compatible advisor endpoint with an owner-only (`0600`/`0400`) bearer token file and an optional custom Skill replacement:

```sh
cd compiler
uv run python -m tendcf.prechange_review \
  --diff-json /path/to/goal-diff.json \
  --author-model claude-opus-5.5 \
  --reviewer-model openai/gpt-6.2-astra \
  --skill /path/to/custom/tendcf-change-review/SKILL.md \
  --endpoint-url https://advisor.example.invalid/v1/chat/completions \
  --token-file /path/to/owner-only-token
```

## Replacing or Customizing the Default Skill

Per map §11 (`D39`), the default prompt/Skill is replaceable:

- Pass `--skill /path/to/your/SKILL.md` to supply a local site-specific Skill (must be a non-symlink regular UTF-8 file `<= 64 KiB` containing no raw secrets or personal host paths).
- Pass `--no-default-skill` to rely solely on the module's hardened security preamble.
- Regardless of Skill customization, the module's non-overridable security preamble, hostile-input framing, strict JSON schema parser, digest echo check, and fail-closed `pause-rollout` guarantees remain enforced in code.
