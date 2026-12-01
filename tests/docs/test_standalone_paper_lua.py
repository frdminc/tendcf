"""Tests for docs/paper/standalone-paper.lua (issue #147)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PAPER_DIR = REPO / "docs" / "paper"
FILTER = PAPER_DIR / "standalone-paper.lua"
PAPER_MD = PAPER_DIR / "tendcf-architecture-paper.md"
REFS_MD = PAPER_DIR / "tendcf-references.md"
PANDOC = shutil.which("pandoc")
SAMPLE_SHA = "b98f4e09724ec7c2bc791fbc554dd26cfe368f47"


def _run_pandoc(
    md_path: Path,
    *,
    lua_filter: Path = FILTER,
    extra_args: list[str] | None = None,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    assert PANDOC is not None
    argv = [
        PANDOC,
        str(md_path),
        "--from=markdown-smart",
        f"--lua-filter={lua_filter}",
        "--to=json",
    ]
    if extra_args:
        argv.extend(extra_args)
    run_env = dict(os.environ)
    run_env.pop("PAPER_REV", None)
    if env:
        run_env.update(env)
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        cwd=str(cwd or REPO),
        env=run_env,
        timeout=60,
    )


def _extract_links(pandoc_json_text: str) -> list[str]:
    doc = json.loads(pandoc_json_text)
    found: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, dict):
            if node.get("t") == "Link":
                c = node.get("c")
                if isinstance(c, list) and len(c) == 3 and isinstance(c[2], list) and c[2]:
                    found.append(str(c[2][0]))
            for val in node.values():
                walk(val)

    walk(doc)
    return found


def _init_git_repo(root: Path, *, with_tendcf_remote: bool = False) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
    if with_tendcf_remote:
        subprocess.run(
            ["git", "-C", str(root), "remote", "add", "origin", "https://github.com/frdminc/tendcf.git"],
            check=True,
        )


def _commit_all(root: Path, msg: str = "init") -> str:
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", msg], check=True)
    return subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


@unittest.skipUnless(PANDOC is not None, "pandoc not installed")
class TestStandalonePaperLua(unittest.TestCase):
    def test_real_paper_renders_with_explicit_metadata_rev_and_preserves_fragments(self) -> None:
        r = _run_pandoc(PAPER_MD, extra_args=["-M", f"paper_rev={SAMPLE_SHA}"])
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        links = _extract_links(r.stdout)
        prefix = f"https://github.com/frdminc/tendcf/blob/{SAMPLE_SHA}/"
        self.assertIn(prefix + "policy/tendcf_services.cf", links)
        self.assertIn(prefix + "docs/architecture/upstream-register.md", links)
        self.assertIn(prefix + "docs/paper/tendcf-references.md#references", links)
        self.assertIn(prefix + "docs/paper/tendcf-introduction.md", links)
        for target in links:
            if not target.startswith("#"):
                self.assertTrue(
                    target.startswith(("http://", "https://", "mailto:")),
                    msg=f"unrewritten link target: {target}",
                )

    def test_detached_packet_outside_git_works_with_explicit_rev_and_refuses_without(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            shutil.copy2(FILTER, td / "standalone-paper.lua")
            shutil.copy2(REFS_MD, td / "tendcf-references.md")
            sample = td / "paper.md"
            sample.write_text(
                "See [policy](../../policy/tendcf_services.cf) and [1, §2.2] and [29].\n",
                encoding="utf-8",
            )

            r_no_rev = _run_pandoc(sample, lua_filter=td / "standalone-paper.lua", cwd=td)
            self.assertNotEqual(r_no_rev.returncode, 0)
            self.assertIn("paper_rev", r_no_rev.stderr)

            r_meta = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA.upper()}"],
                cwd=td,
            )
            self.assertEqual(r_meta.returncode, 0, msg=r_meta.stderr)
            self.assertIn(
                f"https://github.com/frdminc/tendcf/blob/{SAMPLE_SHA}/policy/tendcf_services.cf",
                _extract_links(r_meta.stdout),
            )

            r_env = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                env={"PAPER_REV": SAMPLE_SHA},
                cwd=td,
            )
            self.assertEqual(r_env.returncode, 0, msg=r_env.stderr)
            self.assertIn(
                f"https://github.com/frdminc/tendcf/blob/{SAMPLE_SHA}/policy/tendcf_services.cf",
                _extract_links(r_env.stdout),
            )

    def test_unrelated_git_repo_even_with_marker_file_does_not_inherit_head(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            _init_git_repo(td, with_tendcf_remote=False)
            # Even with an empty policy/tendcf_services.cf marker, no tendcf remote -> must refuse!
            (td / "policy").mkdir()
            (td / "policy" / "tendcf_services.cf").write_text("", encoding="utf-8")
            sub = td / "docs" / "paper"
            sub.mkdir(parents=True)
            shutil.copy2(FILTER, sub / "standalone-paper.lua")
            shutil.copy2(REFS_MD, sub / "tendcf-references.md")
            sample = sub / "paper.md"
            sample.write_text("See [intro](tendcf-introduction.md) [1].\n", encoding="utf-8")
            _commit_all(td, "unrelated repo with marker")

            r = _run_pandoc(sample, lua_filter=sub / "standalone-paper.lua", cwd=sub)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("paper_rev", r.stderr)

            # Lookalike remote URL (tendcfit) MUST ALSO be rejected (M3)!
            subprocess.run(
                ["git", "-C", str(td), "remote", "add", "origin", "https://github.com/frdminc/tendcfit"],
                check=True,
            )
            r_lookalike = _run_pandoc(sample, lua_filter=sub / "standalone-paper.lua", cwd=sub)
            self.assertNotEqual(r_lookalike.returncode, 0)
            self.assertIn("paper_rev", r_lookalike.stderr)

            # Space-suffixed remote URL MUST ALSO be rejected (no whitespace truncation or trimming)!
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(td),
                    "remote",
                    "set-url",
                    "origin",
                    "https://github.com/frdminc/tendcf backup",
                ],
                check=True,
            )
            r_space = _run_pandoc(sample, lua_filter=sub / "standalone-paper.lua", cwd=sub)
            self.assertNotEqual(r_space.returncode, 0)
            self.assertIn("paper_rev", r_space.stderr)

            subprocess.run(
                [
                    "git",
                    "-C",
                    str(td),
                    "remote",
                    "set-url",
                    "origin",
                    "https://github.com/frdminc/tendcf ",
                ],
                check=True,
            )
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(td),
                    "remote",
                    "set-url",
                    "--push",
                    "origin",
                    "https://example.invalid/mirror/other.git",
                ],
                check=True,
            )
            r_trailing_space = _run_pandoc(sample, lua_filter=sub / "standalone-paper.lua", cwd=sub)
            self.assertNotEqual(r_trailing_space.returncode, 0)
            self.assertIn("paper_rev", r_trailing_space.stderr)

            # Canonical HTTP remote URL is accepted (exact allowlist match).
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(td),
                    "remote",
                    "set-url",
                    "origin",
                    "http://github.com/frdminc/tendcf",
                ],
                check=True,
            )
            r_http = _run_pandoc(sample, lua_filter=sub / "standalone-paper.lua", cwd=sub)
            self.assertEqual(r_http.returncode, 0, msg=r_http.stderr)

            # Partial-clone fetch annotation ([blob:none]) with distinct unlisted push URL MUST still succeed!
            subprocess.run(["git", "-C", str(td), "config", "remote.origin.promisor", "true"], check=True)
            subprocess.run(["git", "-C", str(td), "config", "remote.origin.partialclonefilter", "blob:none"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(td),
                    "remote",
                    "set-url",
                    "--push",
                    "origin",
                    "https://example.invalid/mirror/other.git",
                ],
                check=True,
            )
            r_partial = _run_pandoc(sample, lua_filter=sub / "standalone-paper.lua", cwd=sub)
            self.assertEqual(r_partial.returncode, 0, msg=r_partial.stderr)

    def test_git_fallback_root_prefix_dirty_warning_and_strict_clean_including_untracked(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            _init_git_repo(td, with_tendcf_remote=True)
            (td / "policy").mkdir()
            (td / "policy" / "tendcf_services.cf").write_text("# sentinel\n", encoding="utf-8")
            # Place filter at repo root to verify empty git_prefix means repo root (L1)!
            shutil.copy2(FILTER, td / "standalone-paper.lua")
            (td / "tendcf-references.md").write_text(
                "# Refs\n\n## References\n\n[1] Root reference.\n",
                encoding="utf-8",
            )
            sample = td / "paper.md"
            sample.write_text("See [root file](foo.md) [1].\n", encoding="utf-8")
            sha = _commit_all(td, "clean tendcf root checkout")

            # Clean checkout with strict_clean=true succeeds and maps foo.md -> /blob/<sha>/foo.md!
            r_clean = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", "strict_clean=true"],
                cwd=td,
            )
            self.assertEqual(r_clean.returncode, 0, msg=r_clean.stderr)
            self.assertIn(
                f"https://github.com/frdminc/tendcf/blob/{sha}/foo.md",
                _extract_links(r_clean.stdout),
            )

            # Untracked file MUST fail under strict_clean=true even with status.showUntrackedFiles=no (M4)!
            subprocess.run(["git", "-C", str(td), "config", "status.showUntrackedFiles", "no"], check=True)
            untracked = td / "draft-untracked.md"
            untracked.write_text("See [root file](foo.md) [1].\n", encoding="utf-8")
            r_untracked = _run_pandoc(
                untracked,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", "strict_clean=true"],
                cwd=td,
            )
            self.assertNotEqual(r_untracked.returncode, 0)
            self.assertIn("dirty or untracked", r_untracked.stderr)

            # Without strict_clean, warns on stderr and succeeds.
            r_warn = _run_pandoc(untracked, lua_filter=td / "standalone-paper.lua", cwd=td)
            self.assertEqual(r_warn.returncode, 0, msg=r_warn.stderr)
            self.assertIn("warning:", r_warn.stderr)
            untracked.unlink()

            # Tracked dirty modification fails under strict_clean=true and warns without it.
            sample.write_text("Edited [root file](foo.md) [1].\n", encoding="utf-8")
            r_dirty_strict = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", "strict_clean=true"],
                cwd=td,
            )
            self.assertNotEqual(r_dirty_strict.returncode, 0)
            r_dirty_warn = _run_pandoc(sample, lua_filter=td / "standalone-paper.lua", cwd=td)
            self.assertEqual(r_dirty_warn.returncode, 0, msg=r_dirty_warn.stderr)
            self.assertIn("warning:", r_dirty_warn.stderr)

    def test_rejects_invalid_rev_base_dir_drive_paths_and_traversal_and_keeps_urls(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            shutil.copy2(FILTER, td / "standalone-paper.lua")
            shutil.copy2(REFS_MD, td / "tendcf-references.md")

            ok_md = td / "ok.md"
            ok_md.write_text(
                "See [https](https://example.com/a) and [proto](//cdn.example.com/x) and [intro](tendcf-introduction.md) [1].\n",
                encoding="utf-8",
            )
            r_ok = _run_pandoc(
                ok_md,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                cwd=td,
            )
            self.assertEqual(r_ok.returncode, 0, msg=r_ok.stderr)
            links = _extract_links(r_ok.stdout)
            self.assertIn("https://example.com/a", links)
            self.assertIn("//cdn.example.com/x", links)

            for bad_rev in ("deadbeef", "g" * 40, ""):
                r = _run_pandoc(
                    ok_md,
                    lua_filter=td / "standalone-paper.lua",
                    extra_args=["-M", f"paper_rev={bad_rev}"],
                    cwd=td,
                )
                self.assertNotEqual(r.returncode, 0, msg=f"bad rev accepted: {bad_rev!r}")

            # Non-scalar YAML list metadata for paper_rev or paper_base_dir MUST be rejected (L4).
            list_meta_md = td / "list_meta.md"
            list_meta_md.write_text(
                f"---\npaper_rev:\n  - {SAMPLE_SHA}\n---\nSee [intro](tendcf-introduction.md) [1].\n",
                encoding="utf-8",
            )
            r_list_rev = _run_pandoc(list_meta_md, lua_filter=td / "standalone-paper.lua", cwd=td)
            self.assertNotEqual(r_list_rev.returncode, 0)
            self.assertIn("scalar", r_list_rev.stderr)

            list_base_md = td / "list_base.md"
            list_base_md.write_text(
                "---\npaper_base_dir: []\n---\nSee [intro](tendcf-introduction.md) [1].\n",
                encoding="utf-8",
            )
            r_list_base = _run_pandoc(
                list_base_md,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                cwd=td,
            )
            self.assertNotEqual(r_list_base.returncode, 0)
            self.assertIn("scalar", r_list_base.stderr)

            # Boolean YAML metadata for paper_base_dir MUST be rejected (L4)!
            bool_base_md = td / "bool_base.md"
            bool_base_md.write_text(
                "---\npaper_base_dir: true\n---\nSee [intro](tendcf-introduction.md) [1].\n",
                encoding="utf-8",
            )
            r_bool_base = _run_pandoc(
                bool_base_md,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                cwd=td,
            )
            self.assertNotEqual(r_bool_base.returncode, 0)
            self.assertIn("scalar text", r_bool_base.stderr)

            # Malicious paper_base_dir overrides MUST be rejected (M2).
            for bad_base in ("%2e%2e/path", "docs/paper?x=1", "docs/paper#frag", "/", "/abs", "C:/docs"):
                r = _run_pandoc(
                    ok_md,
                    lua_filter=td / "standalone-paper.lua",
                    extra_args=["-M", f"paper_rev={SAMPLE_SHA}", "-M", f"paper_base_dir={bad_base}"],
                    cwd=td,
                )
                self.assertNotEqual(r.returncode, 0, msg=f"bad base_dir accepted: {bad_base!r}")

            # Traversal, absolute, encoded, and Windows drive-qualified targets MUST fail closed (L2).
            for bad_target in (
                "../../../../README.md",
                "../../../etc/passwd",
                "/etc/passwd",
                "..\\..\\README.md",
                "%2e%2e/%2e%2e/%2e%2e/README.md",
                "../../",
                "C:/draft.txt",
                "C:\\draft.txt",
            ):
                bad_md = td / "bad.md"
                bad_md.write_text(f"Bad [link]({bad_target}) [1].\n", encoding="utf-8")
                r = _run_pandoc(
                    bad_md,
                    lua_filter=td / "standalone-paper.lua",
                    extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                    cwd=td,
                )
                self.assertNotEqual(r.returncode, 0, msg=f"bad target accepted: {bad_target!r}")

    def test_custom_paper_base_dir_resolves_dynamically(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            shutil.copy2(FILTER, td / "standalone-paper.lua")
            shutil.copy2(REFS_MD, td / "tendcf-references.md")
            sample = td / "paper.md"
            sample.write_text("See [sibling](note.md) and [up](../guide.md) [1].\n", encoding="utf-8")
            r = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}", "-M", "paper_base_dir=docs/sub/paper"],
                cwd=td,
            )
            self.assertEqual(r.returncode, 0, msg=r.stderr)
            links = _extract_links(r.stdout)
            prefix = f"https://github.com/frdminc/tendcf/blob/{SAMPLE_SHA}/"
            self.assertIn(prefix + "docs/sub/paper/note.md", links)
            self.assertIn(prefix + "docs/sub/guide.md", links)

    def test_citations_en_dash_unmatched_bracket_code_exclusion_and_bibliography_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            shutil.copy2(FILTER, td / "standalone-paper.lua")

            # M5: two entries in one paragraph (no blank line) MUST fail closed.
            (td / "tendcf-references.md").write_text(
                "# Refs\n\n## References\n\n[1] First.\n[3] Third without blank line.\n",
                encoding="utf-8",
            )
            sample = td / "paper.md"
            sample.write_text("Cites [1].\n", encoding="utf-8")
            r_multi = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                cwd=td,
            )
            self.assertNotEqual(r_multi.returncode, 0)
            self.assertIn("Multiple bibliography entries", r_multi.stderr)

            # M5: container blocks (bullet list / blockquote) in References MUST fail closed!
            (td / "tendcf-references.md").write_text(
                "# Refs\n\n## References\n\n- [1] First.\n- [3] Third.\n",
                encoding="utf-8",
            )
            r_list_ref = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                cwd=td,
            )
            self.assertNotEqual(r_list_ref.returncode, 0)
            self.assertIn("top-level paragraph", r_list_ref.stderr)

            # Gapped bibliography ([1], [3]) must fail closed.
            (td / "tendcf-references.md").write_text(
                "# Refs\n\n## References\n\n[1] First.\n\n[3] Skipped two.\n",
                encoding="utf-8",
            )
            r_gap = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                cwd=td,
            )
            self.assertNotEqual(r_gap.returncode, 0)
            self.assertIn("gap or out-of-order", r_gap.stderr)

            # Valid wrapped multi-line entries [1]..[4].
            (td / "tendcf-references.md").write_text(
                "# Refs\n\n## References\n\n"
                "[1] First entry\nwith wrapped continuation.\n\n"
                "[2] Second entry.\n\n"
                "[3] Third entry.\n\n"
                "[4] Fourth entry.\n",
                encoding="utf-8",
            )

            # L5: inline code, fenced code, and blockquoted code with [0]/[999] MUST pass with valid prose & en-dash [1–4].
            code_ok = td / "code_ok.md"
            code_ok.write_text(
                "Valid prose [1–4] and `arr[0]` and `arr[999]`.\n\n"
                "```json\n{\"x\": \"[0]\", \"y\": \"[999]\"}\n```\n\n"
                "> Quoted `code[0]` and valid [2].\n",
                encoding="utf-8",
            )
            r_code_ok = _run_pandoc(
                code_ok,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                cwd=td,
            )
            self.assertEqual(r_code_ok.returncode, 0, msg=r_code_ok.stderr)

            # M1: UTF-8 en-dash out-of-range [1–999] and inverted [4–2] MUST fail closed!
            for text_body, expected_frag in (
                ("Out of range en-dash [1–999].\n", "[999]"),
                ("Inverted en-dash [4–2].\n", "Inverted citation range"),
                ("An unmatched [ before [999].\n", "[999]"),  # L3
                ("Out of range single [5].\n", "[5]"),  # L5 exact offending number
            ):
                bad_cite = td / "bad_cite.md"
                bad_cite.write_text(text_body, encoding="utf-8")
                r_bad = _run_pandoc(
                    bad_cite,
                    lua_filter=td / "standalone-paper.lua",
                    extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                    cwd=td,
                )
                self.assertNotEqual(r_bad.returncode, 0, msg=f"accepted bad citation: {text_body!r}")
                self.assertIn(expected_frag, r_bad.stderr)


if __name__ == "__main__":
    unittest.main()
