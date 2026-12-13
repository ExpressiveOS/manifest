#!/usr/bin/env python3
"""Unit tests for scripts/lint_manifest.py."""

import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import lint_manifest  # noqa: E402


VALID_SAMPLE_XML = textwrap.dedent(
    """\
    <?xml version="1.0" encoding="UTF-8"?>
    <manifest>
      <remote name="aosp" fetch="https://android.googlesource.com" />
      <remote name="expressiveos" fetch="https://github.com/ExpressiveOS" revision="refs/heads/expressiveos-2.0" />
      <remote name="expressiveos-devices" fetch="https://github.com/ExpressiveOS-Devices" revision="refs/heads/expressiveos-2.0" />
      <default revision="refs/tags/android-17.0.0_r2" remote="aosp" sync-j="4" />
      <project path="art" name="platform/art" remote="aosp" revision="0123456789abcdef0123456789abcdef01234567" />
      <project path="vendor/expressiveos" name="vendor_expressiveos" remote="expressiveos" revision="89abcdef0123456789abcdef0123456789abcdef" upstream="expressiveos-2.0" dest-branch="expressiveos-2.0" />
    </manifest>
    """
)


class LintManifestTests(unittest.TestCase):
    def _write_xml(self, tmpdir: str, content: str, name: str = "default.xml") -> Path:
        p = Path(tmpdir) / name
        p.write_text(content, encoding="utf-8")
        return p

    def test_live_default_xml_passes(self) -> None:
        live_xml = REPO_ROOT / "default.xml"
        self.assertTrue(live_xml.is_file())
        self.assertEqual(lint_manifest.lint_manifest_data(live_xml), [])

    def test_valid_sample_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_xml(tmp, VALID_SAMPLE_XML)
            self.assertEqual(lint_manifest.lint_manifest_data(p), [])

    def test_rejects_non_40_hex_revision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = VALID_SAMPLE_XML.replace(
                "89abcdef0123456789abcdef0123456789abcdef",
                "expressiveos-2.0",
            )
            p = self._write_xml(tmp, bad)
            errs = lint_manifest.lint_manifest_data(p)
            self.assertTrue(any("not a 40-hex commit SHA" in e for e in errs), errs)

    def test_rejects_duplicate_project_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dup = VALID_SAMPLE_XML.replace(
                "</manifest>",
                '  <project path="art" name="platform/art2" remote="aosp" revision="fedcba9876543210fedcba9876543210fedcba98" />\n</manifest>',
            )
            p = self._write_xml(tmp, dup)
            errs = lint_manifest.lint_manifest_data(p)
            self.assertTrue(any("duplicate project path 'art'" in e for e in errs), errs)

    def test_rejects_forbidden_lineage_remote_or_branch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = VALID_SAMPLE_XML.replace(
                'upstream="expressiveos-2.0"',
                'upstream="lineage-24.0"',
            )
            p = self._write_xml(tmp, bad)
            errs = lint_manifest.lint_manifest_data(p)
            self.assertTrue(any("references LineageOS" in e for e in errs), errs)

    def test_rejects_forbidden_include_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = VALID_SAMPLE_XML.replace(
                "</manifest>",
                '  <include name="extra.xml" />\n</manifest>',
            )
            p = self._write_xml(tmp, bad)
            errs = lint_manifest.lint_manifest_data(p)
            self.assertTrue(any("forbidden manifest element <include>" in e for e in errs), errs)

    def test_diff_reachability_checks_local_git_remote(self) -> None:
        env = dict(
            os.environ,
            GIT_TERMINAL_PROMPT="0",
            GIT_AUTHOR_NAME="Test",
            GIT_AUTHOR_EMAIL="test@example.com",
            GIT_COMMITTER_NAME="Test",
            GIT_COMMITTER_EMAIL="test@example.com",
        )
        with tempfile.TemporaryDirectory() as tmp:
            remote_root = Path(tmp) / "org"
            repo_dir = remote_root / "vendor_expressiveos"
            repo_dir.mkdir(parents=True)
            subprocess.run(["git", "init", "--quiet"], cwd=repo_dir, check=True, timeout=10, env=env)
            (repo_dir / "README").write_text("ok\n", encoding="utf-8")
            subprocess.run(["git", "add", "README"], cwd=repo_dir, check=True, timeout=10, env=env)
            subprocess.run(
                ["git", "commit", "--quiet", "-m", "init"],
                cwd=repo_dir,
                check=True,
                timeout=10,
                env=env,
            )
            real_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=repo_dir,
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
                env=env,
            ).stdout.strip()

            base_xml = self._write_xml(
                tmp,
                VALID_SAMPLE_XML.replace("https://github.com/ExpressiveOS", str(remote_root)),
                name="base.xml",
            )
            good_xml = self._write_xml(
                tmp,
                VALID_SAMPLE_XML.replace("https://github.com/ExpressiveOS", str(remote_root)).replace(
                    "89abcdef0123456789abcdef0123456789abcdef", real_sha
                ),
                name="good.xml",
            )
            bad_xml = self._write_xml(
                tmp,
                VALID_SAMPLE_XML.replace("https://github.com/ExpressiveOS", str(remote_root)).replace(
                    "89abcdef0123456789abcdef0123456789abcdef",
                    "1111111111111111111111111111111111111111",
                ),
                name="bad.xml",
            )

            self.assertEqual(
                lint_manifest.verify_changed_eos_pins_reachable(good_xml, base_xml, timeout_sec=10),
                [],
            )
            bad_errs = lint_manifest.verify_changed_eos_pins_reachable(
                bad_xml, base_xml, timeout_sec=10
            )
            self.assertEqual(len(bad_errs), 1)
            self.assertIn("not reachable", bad_errs[0])


if __name__ == "__main__":
    unittest.main()
