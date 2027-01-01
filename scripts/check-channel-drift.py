#!/usr/bin/env python3
"""Report FDO-owned changes on VyOS Frontier channels that FDO has not reviewed.

SYNC_BASELINE records the last channel commits reviewed for FDO. Any later
commit that touches an FDO-owned path must be synced into this repository (or
reviewed and found not applicable) before the baseline moves past it. Files
vendored from the channels must also stay byte-identical to each channel tip.

Exit status: 0 = in sync, 1 = unreviewed commits, 2 = baseline or fetch error.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHANNELS = {"rolling": "ROLLING_SHA", "trixie": "TRIXIE_SHA"}

FMAN = "kernel/common/files/drivers/net/ethernet/freescale/fman"
DPAA = "kernel/common/files/drivers/net/ethernet/freescale/dpaa"
OWNED = [
    "kernel/fdo/",
    f":(glob){FMAN}/fman_pcd*",
    ":(glob)kernel/common/files/include/linux/fsl/fman_pcd*",
    f":(glob){DPAA}/dpaa_ceetm.*",
    f":(glob){DPAA}/dpaa_flavor.*",
    f":(glob){DPAA}/dpaa_fman_caps.*",
    "kernel/common/files/drivers/soc/fsl/qbman/qman_ceetm.c",
    "kernel/common/files/drivers/crypto/caam/esp_sa.c",
    "bin/kernel-fixups/",
    "board/scripts/fdo-check",
    "board/scripts/pcd-snapshot",
    "board/scripts/fdo-ipfix-exporter.py",
    ":(exclude,glob)**/AGENTS.md",
]

# Vendored byte-identical from the channels; VyOS owns the capability contract.
VENDORED = {
    "tools/fdo-check/frontier_capability.py": "data/vyos-1x-files/python/vyos/frontier_capability.py",
}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, text=True).stdout


def read_baseline(path: Path) -> dict[str, str]:
    values = {}
    for line in path.read_text().splitlines():
        match = re.fullmatch(r'([A-Z_]+)="([^"]*)"', line.strip())
        if match:
            values[match.group(1)] = match.group(2)
    return values


def fetch(url: str, into: Path) -> Path:
    # Not bare: hosts with safe.bareRepository=explicit refuse git -C on bare repos.
    repo = into / "source"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    refspecs = [f"+refs/heads/{c}:refs/remotes/origin/{c}" for c in CHANNELS]
    subprocess.run(["git", "-C", str(repo), "fetch", "-q", "--filter=blob:none",
                    url, *refspecs], check=True)
    return repo


def check_channel(repo: Path, channel: str, base: str) -> list[str] | None:
    tip = f"refs/remotes/origin/{channel}"
    try:
        git(repo, "cat-file", "-e", f"{base}^{{commit}}")
    except subprocess.CalledProcessError:
        print(f"ERROR: {channel}: baseline {base} is not in the source repository", file=sys.stderr)
        return None
    if subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", base, tip]).returncode:
        print(f"ERROR: {channel}: baseline {base} is not an ancestor of {channel}", file=sys.stderr)
        return None
    log = git(repo, "log", "--reverse", "--format=%h %s", f"{base}..{tip}", "--", *OWNED)
    return log.splitlines()


def vendored_drift(repo: Path, channel: str) -> list[str]:
    drift = []
    for ours, theirs in VENDORED.items():
        local = subprocess.run(["git", "hash-object", str(ROOT / ours)], check=True,
                               capture_output=True, text=True).stdout.strip()
        try:
            remote = git(repo, "rev-parse", f"refs/remotes/origin/{channel}:{theirs}").strip()
        except subprocess.CalledProcessError:
            remote = "missing"
        if local != remote:
            drift.append(f"{ours} differs from {channel}:{theirs}")
    return drift


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source-repo", type=Path,
                        help="local vyos-ls1046a-build clone (uses its origin/<channel> refs; fetch first)")
    parser.add_argument("--baseline", type=Path, default=ROOT / "SYNC_BASELINE")
    args = parser.parse_args()

    baseline = read_baseline(args.baseline)
    missing = [key for key in ("SOURCE_REPO", *CHANNELS.values()) if not baseline.get(key)]
    if missing:
        print(f"ERROR: {args.baseline} lacks {', '.join(missing)}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory() as tmp:
        try:
            repo = args.source_repo or fetch(baseline["SOURCE_REPO"], Path(tmp))
        except subprocess.CalledProcessError as exc:
            print(f"ERROR: cannot fetch {baseline['SOURCE_REPO']}: {exc}", file=sys.stderr)
            return 2

        status = 0
        for channel, key in CHANNELS.items():
            commits = check_channel(repo, channel, baseline[key])
            if commits is None:
                status = 2
            elif commits:
                status = max(status, 1)
                print(f"{channel}: {len(commits)} FDO-owned commit(s) after {baseline[key][:12]}:")
                for commit in commits:
                    print(f"  {commit}")
            else:
                print(f"{channel}: in sync with {baseline[key][:12]}")
            for drift in vendored_drift(repo, channel):
                status = max(status, 1)
                print(f"{channel}: {drift}")

    if status == 1:
        print("Sync or review each change, then move the channel SHA in SYNC_BASELINE.")
    return status


if __name__ == "__main__":
    sys.exit(main())
