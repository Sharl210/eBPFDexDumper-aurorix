#!/usr/bin/env python3
"""Publish the already-verified APK artifact from this commit's main CI run."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_NAME = "eBPFDexDumper-aurorix-apk"
APK_PREFIX = "eBPFDexDumper-aurorix-"
APK_SUFFIX = "-arm64.apk"


class ReleaseError(RuntimeError):
    """A release cannot safely reuse a verified CI artifact."""


def select_successful_ci_run(runs: list[dict], source_sha: str) -> dict | None:
    """Select a successful main-branch push CI run for exactly this commit."""
    matches = [
        run
        for run in runs
        if run.get("head_sha") == source_sha
        and run.get("head_branch") == "main"
        and run.get("event") == "push"
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
    ]
    if not matches:
        return None
    return max(
        matches,
        key=lambda run: (int(run.get("run_number", 0)), int(run.get("run_attempt", 1))),
    )


def has_active_ci_run(runs: list[dict], source_sha: str) -> bool:
    return any(
        run.get("head_sha") == source_sha
        and run.get("head_branch") == "main"
        and run.get("event") == "push"
        and run.get("status") in {"queued", "in_progress", "waiting", "pending", "requested"}
        for run in runs
    )


def parse_apk_version(tag: str, gradle_file: Path) -> str:
    if not tag.startswith("v"):
        raise ReleaseError(f"release tag must start with v: {tag}")
    tag_version = tag[1:]
    content = gradle_file.read_text(encoding="utf-8")
    match = re.search(r'^\s*versionName\s*=\s*"([^"]+)"\s*$', content, re.MULTILINE)
    if not match:
        raise ReleaseError(f"cannot read versionName from {gradle_file}")
    if tag_version != match.group(1):
        raise ReleaseError(
            f"release tag version {tag_version} does not match APK versionName {match.group(1)}"
        )
    return tag_version


def _one_file(root: Path, filename: str) -> Path:
    matches = [path for path in root.rglob(filename) if path.is_file()]
    if len(matches) != 1:
        raise ReleaseError(f"expected exactly one {filename} in CI artifact; found {len(matches)}")
    return matches[0]


def verify_and_stage_artifact(
    artifact_dir: Path,
    destination_dir: Path,
    version: str,
    expected_cert_sha256: str,
) -> tuple[Path, Path, Path]:
    """Verify exact version, checksum and signer metadata, then stage release files."""
    apk_name = f"{APK_PREFIX}{version}{APK_SUFFIX}"
    apk_source = _one_file(artifact_dir, apk_name)
    checksum_source = _one_file(artifact_dir, f"{apk_name}.sha256")
    cert_source = _one_file(artifact_dir, "apk-cert.txt")

    checksum_text = checksum_source.read_text(encoding="utf-8").strip()
    match = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?([^\s]+)", checksum_text)
    if not match or Path(match.group(2)).name != apk_name:
        raise ReleaseError(f"invalid or mismatched checksum file for {apk_name}")
    actual_sha = hashlib.sha256(apk_source.read_bytes()).hexdigest()
    if actual_sha.lower() != match.group(1).lower():
        raise ReleaseError(f"APK checksum mismatch for {apk_name}")

    expected = re.sub(r"[^0-9a-fA-F]", "", expected_cert_sha256).lower()
    if len(expected) != 64:
        raise ReleaseError("EXPECTED_CERT_SHA256 must contain 64 hexadecimal digits")
    cert_text = cert_source.read_text(encoding="utf-8")
    cert_digests = {
        re.sub(r"[^0-9a-fA-F]", "", value).lower()
        for value in re.findall(
            r"Signer\s+#1\s+certificate\s+SHA-256\s+digest:\s*([0-9a-fA-F:]+)",
            cert_text,
            re.IGNORECASE,
        )
    }
    if expected not in cert_digests:
        raise ReleaseError("CI artifact certificate fingerprint does not match the expected signer")

    destination_dir.mkdir(parents=True, exist_ok=True)
    outputs = (
        destination_dir / apk_name,
        destination_dir / f"{apk_name}.sha256",
        destination_dir / "apk-cert.txt",
    )
    for destination in outputs:
        if destination.exists():
            raise ReleaseError(f"refusing to overwrite an existing release file: {destination}")
    for source, destination in zip((apk_source, checksum_source, cert_source), outputs):
        shutil.copy2(source, destination)
    return outputs


def _gh_json(args: list[str]) -> dict:
    result = subprocess.run(
        ["gh", "api", *args],
        cwd=REPOSITORY_ROOT,
        check=False,
        text=True,
        capture_output=True,
    )
    if result.returncode != 0:
        raise ReleaseError(f"GitHub API request failed: {result.stderr.strip()}")
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ReleaseError("GitHub Actions API returned invalid JSON") from error
    if not isinstance(value, dict):
        raise ReleaseError("GitHub Actions API returned an unexpected response")
    return value


def find_ci_run(repository: str, source_sha: str, wait_seconds: int, poll_interval: int) -> dict:
    query = urlencode(
        {"head_sha": source_sha, "branch": "main", "event": "push", "per_page": 100}
    )
    endpoint = f"repos/{repository}/actions/workflows/ci.yml/runs?{query}"
    deadline = time.monotonic() + max(0, wait_seconds)
    while True:
        response = _gh_json([endpoint])
        runs = response.get("workflow_runs")
        if not isinstance(runs, list):
            raise ReleaseError("CI workflow API response did not include workflow_runs")
        selected = select_successful_ci_run(runs, source_sha)
        if selected:
            return selected
        if not has_active_ci_run(runs, source_sha):
            raise ReleaseError(
                f"no successful main push CI run exists for tagged commit {source_sha}; refusing to rebuild"
            )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ReleaseError(
                f"CI is still running for {source_sha} after the release wait period; refusing to rebuild"
            )
        delay = min(max(1, poll_interval), remaining)
        print(f"CI is still running for {source_sha}; checking again in {int(delay)}s", flush=True)
        time.sleep(delay)


def _run_gh(args: list[str]) -> None:
    result = subprocess.run(["gh", *args], cwd=REPOSITORY_ROOT, check=False)
    if result.returncode != 0:
        raise ReleaseError(f"gh {' '.join(args[:3])} failed with exit code {result.returncode}")


def main() -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    tag = os.environ.get("GITHUB_REF_NAME", "")
    ref_type = os.environ.get("GITHUB_REF_TYPE", "")
    source_sha = os.environ.get("GITHUB_SHA", "")
    expected_cert = os.environ.get("EXPECTED_CERT_SHA256", "")
    if not repository or not tag or not source_sha:
        raise ReleaseError("GITHUB_REPOSITORY, GITHUB_REF_NAME and GITHUB_SHA are required")
    if ref_type != "tag":
        raise ReleaseError("Release workflow must run from a tag ref")
    version = parse_apk_version(
        tag, REPOSITORY_ROOT / "android-shell/app/build.gradle.kts"
    )
    wait_seconds = int(os.environ.get("CI_WAIT_SECONDS", "1800"))
    poll_interval = int(os.environ.get("CI_POLL_INTERVAL", "15"))
    run = find_ci_run(repository, source_sha, wait_seconds, poll_interval)
    run_id = str(run.get("id", ""))
    if not run_id.isdigit():
        raise ReleaseError("selected CI run has no valid run id")
    print(f"Reusing successful CI run {run_id} for {source_sha}", flush=True)

    with tempfile.TemporaryDirectory(prefix="aurorix-ci-apk-") as temporary:
        artifact_dir = Path(temporary)
        _run_gh(
            [
                "run",
                "download",
                run_id,
                "--repo",
                repository,
                "--name",
                ARTIFACT_NAME,
                "--dir",
                str(artifact_dir),
            ]
        )
        staged = verify_and_stage_artifact(
            artifact_dir,
            REPOSITORY_ROOT / "dist",
            version,
            expected_cert,
        )

    apk, checksum, certificate = staged
    release_view = subprocess.run(
        ["gh", "release", "view", tag, "--repo", repository],
        cwd=REPOSITORY_ROOT,
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if release_view.returncode != 0:
        _run_gh(
            [
                "release",
                "create",
                tag,
                "--repo",
                repository,
                "--verify-tag",
                "--title",
                f"eBPFDexDumper Aurorix {tag}",
                "--generate-notes",
            ]
        )
    _run_gh(
        [
            "release",
            "upload",
            tag,
            "--repo",
            repository,
            "--clobber",
            str(apk),
            str(checksum),
            str(certificate),
        ]
    )
    print(f"Published {apk.name} from CI run {run_id}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ReleaseError, OSError, ValueError) as error:
        print(f"release error: {error}", file=sys.stderr)
        raise SystemExit(1)
