#!/usr/bin/env python3
"""
Resolve live upstream Linux kernel versions from https://www.kernel.org/releases.json
and map each target lane to the matching linux/substrate/<major>.<minor>/ series.

Lanes:
  - lts-6.18      (hard gate): highest longterm matching ^6.18(.y)?$
  - lts-6.12      (hard gate): highest longterm matching ^6.12(.y)?$ (OpenWrt), only
                               while linux/substrate/6.12/series exists
  - latest-stable (hard gate): highest non-RC stable/mainline release (tracks 7.4 -> 7.4.y -> 7.5 automatically)
  - mainline-rc   (canary):    highest overall mainline/stable (tracks 7.5-rc1 the day it lands;
                               automatically deduplicated when identical to latest-stable)
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

RELEASES_URL = "https://www.kernel.org/releases.json"
RETRY_DELAYS = (5, 15, 30)
VER_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-rc(\d+))?$")


def parse_version(ver):
    m = VER_RE.match(ver)
    if not m:
        return None
    major, minor, patch, rc = m.groups()
    return (int(major), int(minor), int(patch or 0), rc is None, int(rc or 0))


def fetch_releases():
    last_err = None
    for attempt, delay in enumerate((0,) + RETRY_DELAYS):
        if delay:
            time.sleep(delay)
        try:
            req = urllib.request.Request(
                RELEASES_URL, headers={"User-Agent": "hw-offload-fdo-ci/1.0"}
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))["releases"]
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_err = exc
            print(
                f"WARNING: fetch {RELEASES_URL} attempt {attempt + 1} failed: {exc}",
                file=sys.stderr,
            )
    raise SystemExit(f"ERROR: failed to fetch {RELEASES_URL}: {last_err}")


def available_substrates(root_dir):
    sub_dir = os.path.join(root_dir, "linux", "substrate")
    found = []
    if not os.path.isdir(sub_dir):
        return found
    for name in os.listdir(sub_dir):
        m = re.match(r"^(\d+)\.(\d+)$", name)
        if m and os.path.isfile(os.path.join(sub_dir, name, "series")):
            found.append(((int(m.group(1)), int(m.group(2))), name))
    found.sort()
    return found


def pick_substrate(major_minor, substrates):
    if not substrates:
        raise SystemExit("ERROR: no linux/substrate/<major>.<minor>/series found")
    # Exact match first, else highest <= target, else highest available
    exact = [name for mm, name in substrates if mm == major_minor]
    if exact:
        return exact[0]
    le = [name for mm, name in substrates if mm <= major_minor]
    if le:
        return le[-1]
    return substrates[-1][1]


def resolve_lanes(releases, root_dir):
    substrates = available_substrates(root_dir)
    parsed = []
    for r in releases:
        moniker = r.get("moniker", "")
        ver = r.get("version", "")
        key = parse_version(ver)
        if key is None:
            continue
        parsed.append((key, moniker, ver, r.get("source") or ""))

    lanes = []

    # 1. lts-6.18 (VyOS rolling LTS)
    lts618 = [p for p in parsed if p[1] == "longterm" and p[0][:2] == (6, 18)]
    if lts618:
        best = max(lts618, key=lambda x: x[0])
        lanes.append({
            "lane": "lts-6.18",
            "version": best[2],
            "source_url": best[3],
            "substrate": pick_substrate(best[0][:2], substrates),
            "continue_on_error": False,
        })

    # 1b. lts-6.12 (OpenWrt LTS). Never borrow another series for this lane.
    if any(mm == (6, 12) for mm, _ in substrates):
        lts612 = [p for p in parsed if p[1] == "longterm" and p[0][:2] == (6, 12)]
        if lts612:
            best = max(lts612, key=lambda x: x[0])
            lanes.append({
                "lane": "lts-6.12",
                "version": best[2],
                "source_url": best[3],
                "substrate": "6.12",
                "continue_on_error": False,
            })

    # 2. latest-stable (highest non-RC across mainline/stable; survives 7.4 -> 7.5 EOL automatically)
    non_rc = [p for p in parsed if p[1] in ("mainline", "stable") and p[0][3] is True]
    stable_ver = None
    if non_rc:
        best = max(non_rc, key=lambda x: x[0])
        stable_ver = best[2]
        lanes.append({
            "lane": "latest-stable",
            "version": best[2],
            "source_url": best[3],
            "substrate": pick_substrate(best[0][:2], substrates),
            "continue_on_error": False,
        })

    # 3. mainline-rc canary (highest overall mainline/stable; deduplicated when equal to latest-stable)
    mainline = [p for p in parsed if p[1] in ("mainline", "stable")]
    if mainline:
        best = max(mainline, key=lambda x: x[0])
        if best[2] != stable_ver:
            lanes.append({
                "lane": "mainline-rc",
                "version": best[2],
                "source_url": best[3],
                "substrate": pick_substrate(best[0][:2], substrates),
                "continue_on_error": True,
            })

    if not lanes:
        raise SystemExit("ERROR: kernel.org returned no matching kernel lanes")
    return lanes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--root",
        default=os.path.abspath(os.path.join(os.path.dirname(__file__), "..")),
        help="Repository root directory",
    )
    ap.add_argument("--github-matrix", action="store_true", help="Emit GitHub Actions matrix JSON")
    ap.add_argument("--lane", default=None, help="Print JSON for one specific lane")
    args = ap.parse_args()

    releases = fetch_releases()
    lanes = resolve_lanes(releases, args.root)

    if args.lane:
        matched = [l for l in lanes if l["lane"] == args.lane]
        if not matched:
            raise SystemExit(f"ERROR: lane '{args.lane}' not active in current releases.json")
        print(json.dumps(matched[0]))
        return 0

    if args.github_matrix:
        print(json.dumps({"include": lanes}))
        return 0

    for l in lanes:
        gate = "canary" if l["continue_on_error"] else "gate"
        print(f"{l['lane']:15s} {l['version']:12s} substrate={l['substrate']:6s} [{gate}]  {l['source_url']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
