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
        # No relative non-fragment links should remain after rewriting.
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

            # Without paper_rev or PAPER_REV outside git: must fail closed.
            r_no_rev = _run_pandoc(sample, lua_filter=td / "standalone-paper.lua", cwd=td)
            self.assertNotEqual(r_no_rev.returncode, 0)
            self.assertIn("paper_rev", r_no_rev.stderr)

            # With -M paper_rev=<40-hex>: succeeds.
            r_meta = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA.upper()}"],
                cwd=td,
            )
            self.assertEqual(r_meta.returncode, 0, msg=r_meta.stderr)
            links = _extract_links(r_meta.stdout)
            self.assertIn(
                f"https://github.com/frdminc/tendcf/blob/{SAMPLE_SHA}/policy/tendcf_services.cf",
                links,
            )

            # With PAPER_REV env var: succeeds.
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

    def test_detached_packet_inside_unrelated_git_repo_does_not_inherit_head(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            subprocess.run(["git", "-C", str(td), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(td), "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", str(td), "config", "user.name", "Test"], check=True)
            sub = td / "packet"
            sub.mkdir()
            shutil.copy2(FILTER, sub / "standalone-paper.lua")
            shutil.copy2(REFS_MD, sub / "tendcf-references.md")
            sample = sub / "paper.md"
            sample.write_text("See [intro](tendcf-introduction.md) [1].\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(td), "add", "."], check=True)
            subprocess.run(["git", "-C", str(td), "commit", "-q", "-m", "unrelated"], check=True)

            # Must refuse to inherit the unrelated enclosing git repo's HEAD.
            r = _run_pandoc(sample, lua_filter=sub / "standalone-paper.lua", cwd=sub)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("paper_rev", r.stderr)

    def test_rejects_invalid_paper_rev_and_parent_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            shutil.copy2(FILTER, td / "standalone-paper.lua")
            shutil.copy2(REFS_MD, td / "tendcf-references.md")

            ok_md = td / "ok.md"
            ok_md.write_text("See [intro](tendcf-introduction.md) [1].\n", encoding="utf-8")
            for bad_rev in ("deadbeef", "g" * 40, ""):
                r = _run_pandoc(
                    ok_md,
                    lua_filter=td / "standalone-paper.lua",
                    extra_args=["-M", f"paper_rev={bad_rev}"],
                    cwd=td,
                )
                self.assertNotEqual(r.returncode, 0, msg=f"bad rev accepted: {bad_rev!r}")

            for bad_target in (
                "../../../../README.md",
                "../../../etc/passwd",
                "/etc/passwd",
                "..\\..\\README.md",
                "%2e%2e/%2e%2e/%2e%2e/README.md",
                "../../",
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

    def test_bibliography_gap_and_out_of_range_citation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            shutil.copy2(FILTER, td / "standalone-paper.lua")
            # Gapped bibliography ([1], [3]) must fail closed.
            (td / "tendcf-references.md").write_text(
                "# Refs\n\n## References\n\n[1] First.\n\n[3] Skipped two.\n",
                encoding="utf-8",
            )
            sample = td / "paper.md"
            sample.write_text("Cites [1].\n", encoding="utf-8")
            r_gap = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                cwd=td,
            )
            self.assertNotEqual(r_gap.returncode, 0)
            self.assertIn("gap or out-of-order", r_gap.stderr)

            # Contiguous bibliography [1]..[2], but paper cites [3]: must fail closed.
            (td / "tendcf-references.md").write_text(
                "# Refs\n\n## References\n\n[1] First.\n\n[2] Second.\n",
                encoding="utf-8",
            )
            sample.write_text("Cites [3] and `arr[0]`.\n", encoding="utf-8")
            r_oor = _run_pandoc(
                sample,
                lua_filter=td / "standalone-paper.lua",
                extra_args=["-M", f"paper_rev={SAMPLE_SHA}"],
                cwd=td,
            )
            self.assertNotEqual(r_oor.returncode, 0)
            self.assertIn("outside bibliography range", r_oor.stderr)


if __name__ == "__main__":
    unittest.main()
