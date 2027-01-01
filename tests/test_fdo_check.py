# SPDX-License-Identifier: GPL-2.0-or-later
"""Capability adapter fixtures independent of VyOS, netlink, and hardware."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/fdo-check"))
import fdo_check_capability as adapter
import frontier_capability as contract


class CapabilityTests(unittest.TestCase):
    def document(self, **overrides):
        inputs = {
            "compatible": b"vendor,board\0fsl,ls1046a\0",
            "devices": ["eth3"],
            "cfg": "set interfaces ethernet 'eth3' offload 'ipv4'\n",
            "fdo_loaded": False,
        } | overrides
        doc = adapter.build_document(contract, **inputs)
        self.assertEqual(contract.validate_capability_document(doc), [])
        return doc

    def test_missing_or_nonmatching_device_tree_reports_software(self):
        for compatible in (b"", b"fsl,ls1046a-other\0"):
            with self.subTest(compatible=compatible):
                doc = self.document(compatible=compatible)
                self.assertEqual(doc["board_id"], "generic")
                self.assertEqual(doc["backend"]["id"], "kernel-sw")
                self.assertEqual(doc["ports"], [])

    def test_configured_fdo_without_kernel_engagement_is_not_owner(self):
        for overrides, reason in (
            ({}, "fdo-module-not-loaded"),
            ({"fdo_loaded": True}, "fdo-telemetry-unavailable"),
            ({"fdo_loaded": True, "hw": []}, "port-not-registered-with-fdo"),
            ({"fdo_loaded": True, "hw": [{"ifname": "eth3", "engaged": 0,
                                         "family-mask": 1}]}, "port-not-engaged-with-fdo"),
        ):
            with self.subTest(reason=reason):
                port, = self.document(**overrides)["ports"]
                self.assertEqual(port["owner"], "kernel-sw")
                self.assertEqual(port["state"], "degraded")
                self.assertEqual(port["degraded_reason"], reason)

    def test_engaged_port_uses_runtime_family_mask_without_vyos(self):
        doc = self.document(cfg="", fdo_loaded=True,
                            hw=[{"ifname": "oh0x05", "is-oh-port": 1},
                                {"ifname": "eth3", "engaged": 1, "family-mask": 1}],
                            stats={"ifname": "eth3", "hw-rx-packets": 7},
                            info={"info": {"num-flows": 1, "max-flows": 16}},
                            caam_live=True)
        port, = doc["ports"]
        self.assertEqual(doc["backend"]["state"], "active")
        self.assertEqual(port["owner"], "fdo-dpaa1")
        self.assertEqual(port["families"], ["ipv4"])
        self.assertEqual(port["counters"]["hw_packets"], 7)
        self.assertNotIn("active", port["features"].values())

    def test_missing_counters_preserves_observed_owner_but_marks_degraded(self):
        port, = self.document(fdo_loaded=True,
                              hw=[{"ifname": "eth3", "engaged": 1, "family-mask": 1}])["ports"]
        self.assertEqual(port["owner"], "fdo-dpaa1")
        self.assertEqual(port["degraded_reason"], "fdo-telemetry-unavailable")

    def test_vpp_configuration_does_not_prove_acceleration(self):
        cfg = "set vpp settings interface 'eth3'\n"
        stopped, = self.document(cfg=cfg, vpp_running=False)["ports"]
        self.assertEqual(stopped["owner"], "kernel-sw")
        self.assertEqual(stopped["degraded_reason"], "vpp-not-running")
        running, = self.document(cfg=cfg, vpp_running=True,
                                 stats=[{"ifname": "eth3", "hw-rx-packets": 8}])["ports"]
        self.assertEqual(running["owner"], "vpp-afxdp")
        self.assertEqual(running["state"], "idle")
        self.assertNotIn("active", running["features"].values())
        self.assertEqual(running["counters"]["hw_packets"], 0)


if __name__ == "__main__":
    unittest.main()
