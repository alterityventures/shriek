"""Repository cleanliness & negative-control gate tests (`scripts/verify_clean.py`)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.verify_clean import scan_repo


class TestRepositoryCleanliness(unittest.TestCase):
    def test_entire_shriek_repository_is_clean(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        violations = scan_repo(repo_root)
        self.assertEqual(
            violations,
            [],
            msg="Cleanliness violations detected in shriek repo:\n" + "\n".join(violations),
        )

    def test_scanner_catches_secrets_foreign_agents_and_host_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Foreign agent config file
            (root / "CLAUDE.md").write_text("instructions\n", encoding="utf-8")
            # 2. Secret token (assembled at runtime so this test file stays clean)
            tok = "GOC" + "SPX-" + ("Z" * 20)
            # 3. Hardcoded host user path (assembled at runtime)
            bad_path = "/" + "Users" + "/jdoe/secret.txt"
            # 4. Non-example email
            bad_mail = "analyst" + "@" + "corp-internal.io"
            (root / "sample.py").write_text(
                f"X = '{tok}'\nP = '{bad_path}'\nM = '{bad_mail}'\n",
                encoding="utf-8",
            )
            # 5. Seal directory inside repo
            seal_dir = root / "test.seal"
            seal_dir.mkdir()
            (seal_dir / "s.json").write_text("{}\n", encoding="utf-8")

            violations = scan_repo(root)
            joined = "\n".join(violations)
            self.assertIn("forbidden filename 'CLAUDE.md'", joined)
            self.assertIn("secret pattern match [google-oauth-secret]", joined)
            self.assertIn("hardcoded host user path", joined)
            self.assertIn("non-placeholder email domain", joined)
            self.assertIn("seal custody directory inside repo", joined)

    def test_scanner_catches_ds_store_in_nongit_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".DS_Store").write_text("finder\n", encoding="utf-8")
            violations = scan_repo(root)
            self.assertIn("forbidden filename '.DS_Store'", "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
