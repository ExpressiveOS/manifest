#!/usr/bin/env python3
"""Standalone ExpressiveOS 2.0 manifest validator (`default.xml`).

Enforces the exact schema and pin invariants used by `sources/update-aosp.py lint`
so any maintainer or CI runner can validate `ExpressiveOS/manifest` PRs directly
inside this repository without needing a separate build-kit checkout.

Usage:
  python3 -B scripts/lint_manifest.py default.xml
  python3 -B scripts/lint_manifest.py default.xml --base /tmp/base-default.xml
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

EOS_REMOTES = {"expressiveos", "expressiveos-asb", "expressiveos-devices"}
ALLOWED_REMOTES = {"aosp"} | EOS_REMOTES
FORBIDDEN_REMOTE_NAMES = {"lineage", "lineageos", "github"}
ALLOWED_MANIFEST_TAGS = {"remote", "default", "project", "notice", "contactinfo"}
ALLOWED_PROJECT_CHILDREN = {"linkfile", "copyfile", "annotation"}
FORBIDDEN_PROJECT_PATHS = {"lineage-sdk", "vendor/lineage", "device/lineage/sepolicy"}
EXPECTED_EOS_BRANCH = "expressiveos-2.0"

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SPL_DATE_RE = re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])$")


def validate_spl_textproto(spl_path: Path) -> list[str]:
    if not spl_path.is_file():
        return [f"missing SPL file: {spl_path}"]
    text = spl_path.read_text(encoding="utf-8")
    if 'name: "RELEASE_PLATFORM_SECURITY_PATCH"' not in text:
        return [f"{spl_path} does not declare RELEASE_PLATFORM_SECURITY_PATCH"]
    m = re.search(r'string_value:\s*"([^"]+)"', text)
    if not m:
        return [f"{spl_path} missing string_value"]
    val = m.group(1)
    if not SPL_DATE_RE.fullmatch(val):
        return [f"{spl_path} has invalid SPL date '{val}' (expected YYYY-MM-DD)"]
    return []


def lint_manifest_data(manifest_path: Path, spl_file: Path | None = None) -> list[str]:
    """Return list of lint error strings (empty list means valid)."""
    errors: list[str] = []
    try:
        tree = ET.parse(str(manifest_path))
    except (ET.ParseError, OSError) as exc:
        return [f"XML parse error in {manifest_path}: {exc}"]

    root = tree.getroot()
    if root.tag != "manifest":
        return [f"root element is <{root.tag}>, expected <manifest>"]

    for child in root:
        if child.tag not in ALLOWED_MANIFEST_TAGS:
            errors.append(f"forbidden manifest element <{child.tag}>")

    remotes: dict[str, dict[str, str]] = {}
    for rem in root.findall("remote"):
        rname = rem.get("name", "")
        fetch = rem.get("fetch", "")
        rrev = rem.get("revision", "")
        if rname.lower() in FORBIDDEN_REMOTE_NAMES or "lineage" in rname.lower():
            errors.append(f"forbidden remote name '{rname}'")
        if rname not in ALLOWED_REMOTES:
            errors.append(f"unexpected remote '{rname}' (allowed: {sorted(ALLOWED_REMOTES)})")
        if "lineage" in fetch.lower() or "lineage" in rrev.lower():
            errors.append(f"remote '{rname}' references LineageOS ({fetch} / {rrev})")
        remotes[rname] = dict(rem.attrib)

    default_elem = root.find("default")
    if default_elem is None:
        errors.append("missing <default> element")
    else:
        drem = default_elem.get("remote", "")
        drev = default_elem.get("revision", "")
        if drem not in ALLOWED_REMOTES:
            errors.append(f"<default> remote '{drem}' not in {sorted(ALLOWED_REMOTES)}")
        if "lineage" in drev.lower():
            errors.append(f"<default> revision references LineageOS: '{drev}'")

    seen_paths: set[str] = set()
    proj_count = 0
    default_remote = default_elem.get("remote", "") if default_elem is not None else ""

    for proj in root.findall("project"):
        proj_count += 1
        name = proj.get("name", "")
        path = proj.get("path") or name
        rev = proj.get("revision", "")
        rem = proj.get("remote") or default_remote
        upstream = proj.get("upstream", "")
        dest_branch = proj.get("dest-branch", "")

        for sub in proj:
            if sub.tag not in ALLOWED_PROJECT_CHILDREN:
                errors.append(f"project '{path}' has forbidden child <{sub.tag}>")

        if not name:
            errors.append("project missing name attribute")
        if not path:
            errors.append(f"project '{name}' missing path")
        elif path in seen_paths:
            errors.append(f"duplicate project path '{path}'")
        else:
            seen_paths.add(path)

        if not SHA_RE.fullmatch(rev):
            errors.append(f"project '{path}' revision '{rev}' is not a 40-hex commit SHA")
        if rem not in ALLOWED_REMOTES:
            errors.append(f"project '{path}' remote '{rem}' not in {sorted(ALLOWED_REMOTES)}")
        elif rem not in remotes:
            errors.append(f"project '{path}' references undeclared remote '{rem}'")
        if (
            "lineageos/" in name.lower()
            or "lineage-" in upstream.lower()
            or "lineage-" in dest_branch.lower()
        ):
            errors.append(
                f"project '{path}' references LineageOS ({name} / {upstream} / {dest_branch})"
            )
        if path in FORBIDDEN_PROJECT_PATHS:
            errors.append(f"forbidden LineageOS project path '{path}'")
        if rem in EOS_REMOTES:
            if upstream != EXPECTED_EOS_BRANCH or dest_branch != EXPECTED_EOS_BRANCH:
                errors.append(
                    f"project '{path}' on remote '{rem}' must set "
                    f'upstream="{EXPECTED_EOS_BRANCH}" and dest-branch="{EXPECTED_EOS_BRANCH}" '
                    f"(got upstream={upstream!r}, dest-branch={dest_branch!r})"
                )

    if proj_count == 0:
        errors.append("manifest has zero <project> elements")

    if spl_file is not None:
        errors.extend(validate_spl_textproto(spl_file))

    return errors


def _extract_eos_pins(manifest_path: Path) -> tuple[dict[str, str], dict[str, tuple[str, str, str]]]:
    """Return (remote_fetch_urls, {path: (remote, name, revision)}) for EOS_REMOTES projects."""
    root = ET.parse(str(manifest_path)).getroot()
    remote_urls: dict[str, str] = {}
    for rem in root.findall("remote"):
        rname = rem.get("name", "")
        fetch = (rem.get("fetch") or "").rstrip("/")
        if rname and fetch:
            remote_urls[rname] = fetch
    default_elem = root.find("default")
    default_remote = default_elem.get("remote", "") if default_elem is not None else ""
    pins: dict[str, tuple[str, str, str]] = {}
    for proj in root.findall("project"):
        name = proj.get("name", "")
        path = proj.get("path") or name
        rem = proj.get("remote") or default_remote
        rev = proj.get("revision", "")
        if rem in EOS_REMOTES and path and name and SHA_RE.fullmatch(rev):
            pins[path] = (rem, name, rev)
    return remote_urls, pins


def verify_changed_eos_pins_reachable(
    manifest_path: Path, base_manifest_path: Path, timeout_sec: int = 30
) -> list[str]:
    """Verify every added/changed EOS remote project SHA is reachable on its remote URL."""
    errors: list[str] = []
    remote_urls, cur_pins = _extract_eos_pins(manifest_path)
    _, base_pins = _extract_eos_pins(base_manifest_path)

    changed: list[tuple[str, str, str, str]] = []
    for path, (rem, name, rev) in sorted(cur_pins.items()):
        if base_pins.get(path) != (rem, name, rev):
            base_url = remote_urls.get(rem, "")
            if not base_url:
                errors.append(f"project '{path}' remote '{rem}' has no fetch URL")
                continue
            repo_url = f"{base_url}/{name}"
            if not repo_url.endswith(".git") and not Path(repo_url).exists():
                repo_url = f"{repo_url}.git"
            changed.append((path, rem, repo_url, rev))

    if not changed:
        return errors

    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", LC_ALL="C")
    for path, rem, repo_url, rev in changed:
        with tempfile.TemporaryDirectory(prefix="eos-pin-chk-") as tmpdir:
            try:
                subprocess.run(
                    ["git", "init", "--bare", "--quiet", tmpdir],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    env=env,
                )
                # --filter=tree:0 fetches the commit object alone. Without it a
                # depth-1 fetch downloads every file of the commit, which is
                # about 1 GB for frameworks_base and exceeds the timeout.
                proc = subprocess.run(
                    [
                        "git", "--git-dir", tmpdir, "fetch", "--depth=1",
                        "--filter=tree:0", "--quiet", repo_url, rev,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=timeout_sec,
                    env=env,
                )
                if proc.returncode != 0:
                    detail = (proc.stderr or proc.stdout or "").strip().splitlines()
                    tail = detail[-1] if detail else f"exit {proc.returncode}"
                    errors.append(
                        f"project '{path}' ({rem}) revision {rev} is not reachable at {repo_url}: {tail}"
                    )
            except subprocess.TimeoutExpired:
                errors.append(
                    f"project '{path}' ({rem}) timed out after {timeout_sec}s checking {rev} at {repo_url}"
                )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate ExpressiveOS 2.0 default.xml manifest.")
    parser.add_argument(
        "manifest",
        nargs="?",
        default="default.xml",
        help="Path to manifest XML (default: default.xml)",
    )
    parser.add_argument(
        "--spl-file",
        help="Optional path to RELEASE_PLATFORM_SECURITY_PATCH.textproto",
    )
    parser.add_argument(
        "--base",
        help="Optional base default.xml to verify changed ExpressiveOS SHAs exist on GitHub",
    )
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    spl_path = Path(args.spl_file) if args.spl_file else None
    errs = lint_manifest_data(manifest_path, spl_file=spl_path)

    if not errs and args.base:
        base_path = Path(args.base)
        if not base_path.is_file():
            errs.append(f"missing --base manifest file: {base_path}")
        else:
            errs.extend(verify_changed_eos_pins_reachable(manifest_path, base_path))

    if errs:
        for err in errs:
            print(f"  LINT_ERR: {err}", file=sys.stderr)
        print(f"MANIFEST_LINT=FAIL (errors={len(errs)})")
        return 1

    print("MANIFEST_LINT=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
