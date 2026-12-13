import hashlib
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_from_ci as rf


class SelectSuccessfulCiRunTest(unittest.TestCase):
    @staticmethod
    def run_row(run_id, sha, branch, event, status, conclusion, number=1, attempt=1):
        return {
            "id": run_id,
            "head_sha": sha,
            "head_branch": branch,
            "event": event,
            "status": status,
            "conclusion": conclusion,
            "run_number": number,
            "run_attempt": attempt,
        }

    def test_selects_only_matching_commit_on_main_push_success(self):
        sha = "a" * 40
        runs = [
            self.run_row(1, sha, "main", "push", "completed", "success", number=7),
            self.run_row(2, sha, "main", "push", "completed", "failure", number=8),
            self.run_row(3, sha, "feature", "push", "completed", "success", number=9),
            self.run_row(4, sha, "main", "pull_request", "completed", "success", number=10),
            self.run_row(5, sha, "main", "push", "in_progress", None, number=11),
            self.run_row(6, "b" * 40, "main", "push", "completed", "success", number=12),
        ]
        selected = rf.select_successful_ci_run(runs, sha)
        self.assertIsNotNone(selected)
        self.assertEqual(1, selected["id"])

    def test_returns_none_when_no_run_matches(self):
        sha = "a" * 40
        runs = [
            self.run_row(1, sha, "main", "push", "completed", "failure"),
            self.run_row(2, sha, "main", "push", "in_progress", None),
        ]
        self.assertIsNone(rf.select_successful_ci_run(runs, sha))

    def test_prefers_highest_run_number(self):
        sha = "a" * 40
        runs = [
            self.run_row(1, sha, "main", "push", "completed", "success", number=3),
            self.run_row(2, sha, "main", "push", "completed", "success", number=9, attempt=2),
            self.run_row(3, sha, "main", "push", "completed", "success", number=9, attempt=1),
        ]
        selected = rf.select_successful_ci_run(runs, sha)
        self.assertEqual(2, selected["id"])

    def test_active_ci_run_detection(self):
        sha = "a" * 40
        active = [self.run_row(1, sha, "main", "push", "in_progress", None)]
        queued = [self.run_row(2, sha, "main", "push", "queued", None)]
        finished = [self.run_row(3, sha, "main", "push", "completed", "failure")]
        self.assertTrue(rf.has_active_ci_run(active, sha))
        self.assertTrue(rf.has_active_ci_run(queued, sha))
        self.assertFalse(rf.has_active_ci_run(finished, sha))


class ParseApkVersionTest(unittest.TestCase):
    def write_gradle(self, version: str) -> Path:
        temporary = tempfile.NamedTemporaryFile("w", suffix=".kts", delete=False)
        temporary.write(f'versionName = "{version}"\n')
        temporary.close()
        self.addCleanup(Path(temporary.name).unlink)
        return Path(temporary.name)

    def test_tag_version_must_match_gradle_version(self):
        gradle = self.write_gradle("1.10.6")
        self.assertEqual("1.10.6", rf.parse_apk_version("v1.10.6", gradle))

    def test_mismatched_tag_is_rejected(self):
        gradle = self.write_gradle("1.10.6")
        with self.assertRaises(rf.ReleaseError):
            rf.parse_apk_version("v1.10.7", gradle)

    def test_non_tag_ref_is_rejected(self):
        gradle = self.write_gradle("1.10.6")
        with self.assertRaises(rf.ReleaseError):
            rf.parse_apk_version("main", gradle)


class VerifyAndStageArtifactTest(unittest.TestCase):
    APK_NAME = f"{rf.APK_PREFIX}1.10.6{rf.APK_SUFFIX}"

    def build_artifact(self, root: Path, cert_digest: str = "ab" * 32) -> None:
        apk_bytes = b"fake apk bytes"
        (root / self.APK_NAME).write_bytes(apk_bytes)
        digest = hashlib.sha256(apk_bytes).hexdigest()
        (root / f"{self.APK_NAME}.sha256").write_text(f"{digest}  {self.APK_NAME}\n")
        (root / "apk-cert.txt").write_text(
            "Signer #1 certificate SHA-256 digest: "
            + ":".join(cert_digest[i : i + 2] for i in range(0, len(cert_digest), 2))
            + "\n"
        )

    def test_verifies_and_stages_expected_artifact(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as target:
            source_dir, target_dir = Path(source), Path(target)
            self.build_artifact(source_dir)
            staged = rf.verify_and_stage_artifact(
                source_dir, target_dir, "1.10.6", "ab" * 32
            )
            apk, checksum, certificate = staged
            self.assertEqual(self.APK_NAME, apk.name)
            self.assertTrue(apk.is_file())
            self.assertTrue(checksum.is_file())
            self.assertTrue(certificate.is_file())

    def test_wrong_version_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as target:
            source_dir, target_dir = Path(source), Path(target)
            self.build_artifact(source_dir)
            (source_dir / self.APK_NAME).unlink()
            with self.assertRaises(rf.ReleaseError):
                rf.verify_and_stage_artifact(source_dir, target_dir, "1.10.7", "ab" * 32)

    def test_checksum_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as target:
            source_dir, target_dir = Path(source), Path(target)
            self.build_artifact(source_dir)
            apk = source_dir / self.APK_NAME
            apk.write_bytes(apk.read_bytes() + b"tampered")
            with self.assertRaises(rf.ReleaseError):
                rf.verify_and_stage_artifact(source_dir, target_dir, "1.10.6", "ab" * 32)

    def test_certificate_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as target:
            source_dir, target_dir = Path(source), Path(target)
            self.build_artifact(source_dir, cert_digest="cd" * 32)
            with self.assertRaises(rf.ReleaseError):
                rf.verify_and_stage_artifact(source_dir, target_dir, "1.10.6", "ab" * 32)

    def test_refuses_to_overwrite_existing_release_file(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as target:
            source_dir, target_dir = Path(source), Path(target)
            self.build_artifact(source_dir)
            (target_dir / self.APK_NAME).write_bytes(b"existing")
            with self.assertRaises(rf.ReleaseError):
                rf.verify_and_stage_artifact(source_dir, target_dir, "1.10.6", "ab" * 32)


if __name__ == "__main__":
    unittest.main()
