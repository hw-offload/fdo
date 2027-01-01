# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only FDO adapter for the shared Frontier capability contract."""

import glob
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path


def port_rows(reply):
    if isinstance(reply, dict):
        reply = [reply]
    if not isinstance(reply, list):
        return None
    return {row["ifname"]: row for row in reply
            if isinstance(row, dict) and isinstance(row.get("ifname"), str)
            and not row.get("is-oh-port")}


def build_document(fc, *, compatible, fdo_loaded, cfg="", devices=(),
                   info=None, hw=None, stats=None, version="?", killswitches=None,
                   caam_live=False, vpp_running=False, board_id="generic"):
    if b"fsl,ls1046a" not in compatible.split(b"\0") and not fdo_loaded:
        return fc.build_capability_document(
            board_id=board_id, backend_id="kernel-sw", driver="linux",
            version=platform.release(), firmware="none", backend_state="idle",
            ports=[],
        )

    if isinstance(info, dict) and isinstance(info.get("info"), dict):
        info = info["info"]
    if not isinstance(info, dict):
        info = None
    hw_ports = port_rows(hw)
    port_stats = port_rows(stats)
    ports = []
    for dev in sorted(set(devices) | set(hw_ports or {})):
        word = rf"""['"]?{re.escape(dev)}['"]?"""
        requested = [fam for fam in ("ipv4", "ipv6") if re.search(
            rf"""^set interfaces ethernet {word} offload ['"]?{fam}['"]?$""", cfg, re.M)]
        vpp_configured = bool(re.search(
            rf"^set vpp settings interface {word}(?:\s|$)", cfg, re.M))
        row = (hw_ports or {}).get(dev, {})
        st = (port_stats or {}).get(dev, {})
        counters = {
            "hw_packets": st.get("hw-rx-packets", 0) + st.get("hw-tx-packets", 0),
            "hw_bytes": st.get("hw-rx-bytes", 0) + st.get("hw-tx-bytes", 0),
        }
        # Do not transfer FDO counters to a port assigned to VPP.
        if vpp_configured and vpp_running:
            port = fc.build_vpp_port(dev, families=requested)
            port["state"] = "idle"
        else:
            mask = row.get("family-mask", 0)
            families = [fam for bit, fam in ((1, "ipv4"), (2, "ipv6"))
                        if fdo_loaded and row.get("engaged") == 1 and mask & bit]
            degraded = None
            if requested and not families and not vpp_configured:
                if not fdo_loaded:
                    degraded = "fdo-module-not-loaded"
                elif hw_ports is None:
                    degraded = "fdo-telemetry-unavailable"
                elif not row:
                    degraded = "port-not-registered-with-fdo"
                else:
                    degraded = "port-not-engaged-with-fdo"
            if families:
                degraded = ("fdo-telemetry-unavailable"
                            if port_stats is None or dev not in port_stats else None)
            elif vpp_configured:
                degraded = "vpp-not-running"
            port = fc.build_fdo_port(dev, families=families or requested,
                                     counters=counters, degraded_reason=degraded,
                                     killswitches=killswitches, caam_live=caam_live)
            if not families:
                port["owner"] = "kernel-sw"
            elif not degraded and not counters["hw_packets"]:
                port["state"] = "idle"

        # Aggregate port counters do not identify which feature handled traffic.
        port["features"] = {name: "idle" if state == "active" else state
                            for name, state in port["features"].items()}
        ports.append(port)

    firmware = "unknown"
    flows = raw_fallbacks = None
    if info:
        ucode = [info.get(f"ucode-{part}") for part in ("family", "major", "minor")]
        if all(part is not None for part in ucode):
            firmware = "fman-ucode-" + ".".join(map(str, ucode))
        if "num-flows" in info and "max-flows" in info:
            flows = {"active": info["num-flows"], "max": info["max-flows"]}
        if isinstance(info.get("fallback"), dict):
            raw_fallbacks = info["fallback"]
    degraded = ("fdo-telemetry-unavailable"
                if fdo_loaded and (not info or hw_ports is None or port_stats is None)
                else None)
    active = any(p["owner"] == "fdo-dpaa1" and p["state"] == "active" for p in ports)
    return fc.build_capability_document(
        board_id="ls1046a", backend_id="fdo-dpaa1", driver="fdo",
        version=version, firmware=firmware, ports=ports, flows=flows,
        backend_state="degraded" if degraded else "active" if active else "idle",
        degraded_reason=degraded, raw_fallbacks=raw_fallbacks,
    )


def read_bytes(path):
    try:
        return Path(path).read_bytes()
    except OSError:
        return b""


def command(*args, timeout=5):
    try:
        res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return res.stdout if res.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def ynl(*args):
    output = command("/usr/local/bin/ynl", "--family", "fdo", *args, "--output-json")
    try:
        return json.loads(output) if output is not None else None
    except ValueError:
        return None


def main():
    for path in ("/usr/lib/python3/dist-packages/vyos", str(Path(__file__).resolve().parent)):
        sys.path.append(path)
    import frontier_capability as fc

    compatible = read_bytes("/proc/device-tree/compatible")
    fdo_loaded = Path("/sys/module/fdo").is_dir()
    probes = {}
    if fdo_loaded or b"fsl,ls1046a" in compatible.split(b"\0"):
        params = Path("/sys/module/fdo/parameters")
        probes.update(
            cfg=command("/opt/vyatta/bin/vyatta-op-cmd-wrapper", "show",
                        "configuration", "commands", timeout=10) or "",
            devices=[f"eth{i}" for i in range(5) if Path(f"/sys/class/net/eth{i}").is_dir()],
            vpp_running=command("systemctl", "is-active", "--quiet", "vpp.service") is not None,
            caam_live=bool(glob.glob("/sys/bus/platform/drivers/caam_jr/*.jr"))
            and b"caam" in read_bytes("/proc/crypto"),
            killswitches={name: read_bytes(params / name).strip().lower() in (b"y", b"1", b"true")
                          for name in ("vlan_offload", "pppoe_offload", "nat44_offload",
                                       "nat66_offload", "bridge_offload", "ipsec")
                          if (params / name).is_file()},
        )
    if fdo_loaded:
        probes.update(info=ynl("--do", "get-info"), hw=ynl("--dump", "get-hw-ports"),
                      stats=ynl("--dump", "get-port-stats"),
                      version=read_bytes("/sys/module/fdo/version").decode().strip() or "?")
    doc = build_document(fc, compatible=compatible, fdo_loaded=fdo_loaded,
                         board_id=os.environ.get("FRONTIER_BOARD") or "generic", **probes)
    errors = fc.validate_capability_document(doc)
    if errors:
        for error in errors:
            print(f"fdo-check: capability schema error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
