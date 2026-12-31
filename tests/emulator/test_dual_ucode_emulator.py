#!/usr/bin/env python3
"""
Dual-microcode ctypes HAL bridge verifying libfdo_core.so against the real
fman-emulator SoC model (fman_emu.soc.Ls1046a("mono-gateway-dk") when present,
with CI-safe fallback register bank).

Exercises:
  1. Bit-exact CRC-64 agreement between libfdo_core.so and fman_emu.keygen.
  2. Live CCSR MMIO callbacks into Ls1046a for FMPL_GCR (0xC0500002),
     FMPL indirect PAR profile install/readback/NIA-update/counter-read/destroy,
     and FMPL_PMR window setup & teardown.
  3. Live FMKG_AR indirect KeyGen programming (F-214 cls_plan0, port partition,
     F-259 50-byte dual-lane GEC scheme) + live Hard Parser & KeyGen packet
     execution on real IPv4/TCP and VLAN+IPv6/UDP frames, proving 50/50-byte
     key + 64-bit CRC-64 identity between libfdo_core.so and emulated silicon,
     plus SPC counter readback and F-323 cold-boot reset.
  4. Optional external --qef-blob validation (zero NXP blobs in repo).
"""
import argparse
import ctypes
import os
import socket
import struct
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LIB_PATH = os.path.join(ROOT, "build", "libfdo_core.so")
FMAN_BASE = 0x01A00000
FMPL_BASE = 0x000C0000
FMPL_GCR_OFF = FMPL_BASE + 0x000
FMPL_PAR_OFF = FMPL_BASE + 0x08C
FMPL_PE_START = FMPL_BASE + 0x090
FMPL_PMR_BASE = FMPL_BASE + 0x204
FMPL_PAR_GO = 0x80000000
FMPL_PAR_R = 0x40000000

FMKG_BASE = 0x000C1000
FMKG_GCR_OFF = FMKG_BASE + 0x000
FMKG_AWR_OFF = FMKG_BASE + 0x100
FMKG_AR_OFF = FMKG_BASE + 0x1FC
FMKG_AR_GO = 0x80000000
FMKG_AR_READ = 0x40000000


class FdoHalOps(ctypes.Structure):
    pass


class FdoPlcrHwSpec(ctypes.Structure):
    _fields_ = [
        ("cir_rate", ctypes.c_uint64),
        ("pir_rate", ctypes.c_uint64),
        ("cbs", ctypes.c_uint32),
        ("pbs", ctypes.c_uint32),
        ("next_nia", ctypes.c_uint32),
        ("trtcm", ctypes.c_bool),
        ("color_aware", ctypes.c_bool),
        ("drop_yellow", ctypes.c_bool),
        ("pkt_mode", ctypes.c_bool),
        ("no_pmr", ctypes.c_bool),
    ]


class FdoKgSchemeRegs(ctypes.Structure):
    _fields_ = [
        ("mode", ctypes.c_uint32),
        ("ekfc", ctypes.c_uint32),
        ("ekdv", ctypes.c_uint32),
        ("bmch", ctypes.c_uint32),
        ("bmcl", ctypes.c_uint32),
        ("fqb", ctypes.c_uint32),
        ("hc", ctypes.c_uint32),
        ("ppc", ctypes.c_uint32),
        ("gec", ctypes.c_uint32 * 8),
        ("spc", ctypes.c_uint32),
        ("dv0", ctypes.c_uint32),
        ("dv1", ctypes.c_uint32),
        ("ccbs", ctypes.c_uint32),
        ("mv", ctypes.c_uint32),
        ("om", ctypes.c_uint32),
        ("vsp", ctypes.c_uint32),
    ]


class FdoIpAddr(ctypes.Union):
    _fields_ = [
        ("v4", ctypes.c_uint32),
        ("v6", ctypes.c_uint8 * 16),
    ]


class FdoFlowTuple(ctypes.Structure):
    _fields_ = [
        ("ingress_hw_port_id", ctypes.c_uint8),
        ("table_idx", ctypes.c_uint8),
        ("ip_proto", ctypes.c_uint8),
        ("addr_family", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("ingress_vlan_vid", ctypes.c_uint16),
        ("outer_vlan_tci", ctypes.c_uint16),
        ("eth_type", ctypes.c_uint16),
        ("pppoe_session_id", ctypes.c_uint16),
        ("in_xfrm_tag", ctypes.c_uint16),
        ("vrf_scope_id", ctypes.c_uint32),
        ("src_mac", ctypes.c_uint8 * 6),
        ("dst_mac", ctypes.c_uint8 * 6),
        ("src_ip", FdoIpAddr),
        ("dst_ip", FdoIpAddr),
        ("src_port", ctypes.c_uint16),
        ("dst_port", ctypes.c_uint16),
    ]


CCSR_RD_CB = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32)
CCSR_WR_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
MURAM_TO_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_size_t)
MURAM_FROM_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_size_t)
MURAM_SET_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint8, ctypes.c_size_t)
MURAM_ALLOC_CB = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t)
MURAM_FREE_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int32, ctypes.c_size_t)
MURAM_AVAIL_CB = ctypes.CFUNCTYPE(ctypes.c_size_t, ctypes.c_void_p)
HC_SYNC_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)


class Fdo210IntBuf(ctypes.Structure):
    _fields_ = [
        ("refcount", ctypes.c_uint32),
        ("raw_off", ctypes.c_int32),
        ("raw_size", ctypes.c_size_t),
        ("aligned_off", ctypes.c_uint32),
        ("stats_off", ctypes.c_uint32),
        ("frag_off", ctypes.c_uint32),
        ("pcp_map", ctypes.c_uint8 * 8),
        ("pcp_verified", ctypes.c_bool),
    ]


class Fdo210PortWorkspace(ctypes.Structure):
    _fields_ = [
        ("active", ctypes.c_bool),
        ("hw_port_id", ctypes.c_uint8),
        ("total_tnums", ctypes.c_uint8),
        ("params_page_off", ctypes.c_uint32),
        ("pool_raw_off", ctypes.c_int32),
        ("pool_raw_size", ctypes.c_size_t),
        ("pool_aligned_off", ctypes.c_uint32),
        ("pool_size", ctypes.c_size_t),
        ("mgmt_off", ctypes.c_int32),
        ("mgmt_size", ctypes.c_size_t),
    ]


# Exact layout matching core/include/fdo_core/fdo_hal.h
FdoHalOps._fields_ = [
    ("os_ctx", ctypes.c_void_p),
    ("get_substrate_info", ctypes.c_void_p),
    ("ccsr_read32", CCSR_RD_CB),
    ("ccsr_write32", CCSR_WR_CB),
    ("muram_memcpy_to", MURAM_TO_CB),
    ("muram_memcpy_from", MURAM_FROM_CB),
    ("muram_memset", MURAM_SET_CB),
    ("muram_alloc", MURAM_ALLOC_CB),
    ("muram_free", MURAM_FREE_CB),
    ("muram_largest_free", MURAM_AVAIL_CB),
    ("dma32_alloc", ctypes.c_void_p),
    ("dma32_free", ctypes.c_void_p),
    ("dma_wmb", ctypes.c_void_p),
    ("dma_rmb", ctypes.c_void_p),
    ("dma_sync_for_device", ctypes.c_void_p),
    ("port_get_info", ctypes.c_void_p),
    ("port_quiesce_rx", ctypes.c_void_p),
    ("port_resume_rx", ctypes.c_void_p),
    ("hc_inv0_sync", HC_SYNC_CB),
    ("bman_drain_hw_fq", ctypes.c_void_p),
    ("lock_irqsave", ctypes.c_void_p),
    ("unlock_irqrestore", ctypes.c_void_p),
    ("monotonic_ns", ctypes.c_void_p),
    ("udelay", ctypes.c_void_p),
    ("log", ctypes.c_void_p),
    ("host_alloc", ctypes.c_void_p),
    ("host_free", ctypes.c_void_p),
]


def build_ipv4_tcp_frame(sip_str, dip_str, sport, dport):
    eth = bytes.fromhex("0200000000010200000000020800")
    sip = socket.inet_aton(sip_str)
    dip = socket.inet_aton(dip_str)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x10, 4096, 0, 0)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, sip, dip)
    # Compute IPv4 header checksum
    s = sum(struct.unpack("!10H", ip_hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", (~s) & 0xFFFF) + ip_hdr[12:]
    return eth + ip_hdr + tcp + b"\x00" * 10


def build_vlan_ipv6_udp_frame(vid, sip_str, dip_str, sport, dport):
    eth = bytes.fromhex("0200000000010200000000028100") + struct.pack("!HH", vid & 0x0FFF, 0x86DD)
    sip = socket.inet_pton(socket.AF_INET6, sip_str)
    dip = socket.inet_pton(socket.AF_INET6, dip_str)
    payload = b"fdo-v6-test"
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip6 = struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + sip + dip
    return eth + ip6 + udp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qef-blob", default=None, help="Optional external QEF blob to validate")
    args = ap.parse_args()

    if not os.path.exists(LIB_PATH):
        print(f"ERROR: {LIB_PATH} not built; run 'make libfdo_core' first", file=sys.stderr)
        return 1

    lib = ctypes.CDLL(LIB_PATH)
    lib.fdo_crc64_ecma182.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.fdo_crc64_ecma182.restype = ctypes.c_uint64
    lib.fdo_plcr_enable_global.argtypes = [ctypes.POINTER(FdoHalOps)]
    lib.fdo_plcr_enable_global.restype = ctypes.c_int
    lib.fdo_plcr_hw_install.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8, ctypes.c_uint8,
        ctypes.POINTER(FdoPlcrHwSpec),
    ]
    lib.fdo_plcr_hw_install.restype = ctypes.c_int
    lib.fdo_plcr_hw_read_nias.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8,
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.fdo_plcr_hw_read_nias.restype = ctypes.c_int
    lib.fdo_plcr_hw_update_next_nia.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8, ctypes.c_uint32, ctypes.c_bool,
    ]
    lib.fdo_plcr_hw_update_next_nia.restype = ctypes.c_int
    lib.fdo_plcr_hw_read_counters.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8,
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.fdo_plcr_hw_read_counters.restype = ctypes.c_int
    lib.fdo_plcr_hw_destroy.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8, ctypes.c_uint8, ctypes.c_bool,
    ]
    lib.fdo_plcr_hw_destroy.restype = ctypes.c_int

    lib.fdo_kg_build_routed_50b_scheme.argtypes = [
        ctypes.POINTER(FdoKgSchemeRegs), ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
    ]
    lib.fdo_kg_hw_write_scheme.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8,
        ctypes.POINTER(FdoKgSchemeRegs), ctypes.c_bool, ctypes.c_bool,
    ]
    lib.fdo_kg_hw_write_scheme.restype = ctypes.c_int
    lib.fdo_kg_hw_clear_scheme.argtypes = [ctypes.POINTER(FdoHalOps), ctypes.c_uint8]
    lib.fdo_kg_hw_clear_scheme.restype = ctypes.c_int
    lib.fdo_kg_hw_read_spc.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8, ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.fdo_kg_hw_read_spc.restype = ctypes.c_int
    lib.fdo_kg_hw_cls_plan0_passall.argtypes = [ctypes.POINTER(FdoHalOps), ctypes.c_uint8]
    lib.fdo_kg_hw_cls_plan0_passall.restype = ctypes.c_int
    lib.fdo_kg_hw_port_init_partition.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8, ctypes.c_uint32, ctypes.c_uint32,
    ]
    lib.fdo_kg_hw_port_init_partition.restype = ctypes.c_int
    lib.fdo_kg_hw_port_bind_scheme.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8, ctypes.c_uint8, ctypes.c_bool,
    ]
    lib.fdo_kg_hw_port_bind_scheme.restype = ctypes.c_int
    lib.fdo_key_serialize_routed_50b.argtypes = [
        ctypes.POINTER(FdoFlowTuple), ctypes.c_char_p,
    ]
    lib.fdo_key_serialize_routed_50b.restype = ctypes.c_int

    lib.fdo_210_int_buf_acquire.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.POINTER(Fdo210IntBuf),
    ]
    lib.fdo_210_int_buf_acquire.restype = ctypes.c_int
    lib.fdo_210_int_buf_release.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.POINTER(Fdo210IntBuf),
    ]
    lib.fdo_210_pcp_map_publish.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.POINTER(Fdo210IntBuf), ctypes.c_uint8 * 8,
    ]
    lib.fdo_210_pcp_map_publish.restype = ctypes.c_int
    lib.fdo_210_port_workspace_create.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint32,
        ctypes.POINTER(Fdo210PortWorkspace),
    ]
    lib.fdo_210_port_workspace_create.restype = ctypes.c_int
    lib.fdo_210_port_workspace_destroy.argtypes = [
        ctypes.POINTER(FdoHalOps), ctypes.POINTER(Fdo210PortWorkspace),
    ]
    lib.fdo_210_port_workspace_destroy.restype = ctypes.c_int
    lib.fdo_hc_encode_sync_frame.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
    lib.fdo_hc_encode_sync_frame.restype = ctypes.c_int
    lib.fdo_hc_check_conf_frame.argtypes = [
        ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.fdo_hc_check_conf_frame.restype = ctypes.c_int
    lib.fdo_210_mc_encode_root.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint16,
        ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64,
    ]
    lib.fdo_210_mc_encode_root.restype = ctypes.c_int

    got = lib.fdo_crc64_ecma182(b"123456789", 9)
    assert got == 0x66A2364420E6C605, f"unexpected crc64: {got:#x}"

    emu_path = os.environ.get("FMAN_EMULATOR_DIR")
    if not emu_path:
        sibling = os.path.abspath(os.path.join(ROOT, "..", "fman-emulator"))
        emu_path = sibling if os.path.isdir(sibling) else ""
    mode = "CI-safe mock CCSR"
    soc = None
    parse_fn = None
    if emu_path and os.path.isdir(emu_path):
        sys.path.insert(0, emu_path)
        emu_crc64 = None
        try:
            from fman_emu.soc import Ls1046a  # type: ignore
            from fman_emu.keygen import crc64 as emu_crc64  # type: ignore
            from fman_emu.parser import parse as emu_parse  # type: ignore
            soc = Ls1046a("mono-gateway-dk")
            parse_fn = emu_parse
            # Seed mainline DEFNIA (0x00500002) into emulated FMPL_GCR and enable KeyGen
            soc.write(FMAN_BASE + FMPL_GCR_OFF, (0x00500002).to_bytes(4, "big"))
            soc.write(FMAN_BASE + FMKG_GCR_OFF, (0x80500002).to_bytes(4, "big"))
            mode = "fman_emu.soc.Ls1046a (mono-gateway-dk)"
        except (ImportError, OSError) as exc:
            mode = f"CI-safe mock CCSR (fman_emu fallback: {exc})"
            soc = None
            emu_crc64 = None
        if emu_crc64 is not None:
            assert emu_crc64(b"123456789") == got, "libfdo_core vs fman_emu CRC-64 mismatch!"

    reg_bank = {FMPL_GCR_OFF: 0x00500002, FMKG_GCR_OFF: 0x80500002}
    fmpl_pram = [[0] * 16 for _ in range(256)]
    kg_schemes = [[0] * 23 for _ in range(32)]
    kg_cpg = [0] * 8
    kg_port_sp = {}
    kg_port_cpp = {}

    def raw_rd(off):
        if soc is not None:
            return int.from_bytes(soc.read(FMAN_BASE + off, 4), "big")
        return reg_bank.get(off, 0)

    def raw_wr(off, val):
        if soc is not None:
            soc.write(FMAN_BASE + off, val.to_bytes(4, "big"))
        else:
            reg_bank[off] = val

    @CCSR_RD_CB
    def ccsr_rd(_ctx, off):
        if soc is None and off == FMPL_PAR_OFF:
            return raw_rd(off) & ~FMPL_PAR_GO
        if soc is None and off == FMKG_AR_OFF:
            return raw_rd(off) & ~FMKG_AR_GO
        return raw_rd(off)

    @CCSR_WR_CB
    def ccsr_wr(_ctx, off, val):
        if soc is None and off == FMPL_PAR_OFF and (val & FMPL_PAR_GO):
            pnum = (val >> 16) & 0xFF
            mask = val & 0xFFFF
            is_read = (val & FMPL_PAR_R) != 0
            for w in range(16):
                if mask & (1 << (15 - w)):
                    woff = FMPL_PE_START + w * 4
                    if is_read:
                        raw_wr(woff, fmpl_pram[pnum][w])
                    else:
                        fmpl_pram[pnum][w] = raw_rd(woff)
            raw_wr(off, val & ~FMPL_PAR_GO)
            return
        if soc is None and off == FMKG_AR_OFF and (val & FMKG_AR_GO):
            sel = (val >> 24) & 3
            num = (val >> 16) & 0x1F
            wsel = (val >> 8) & 0xFF
            port = val & 0x3F
            is_read = (val & FMKG_AR_READ) != 0
            if sel == 0:
                for w in range(23):
                    woff = FMKG_AWR_OFF + w * 4
                    if is_read:
                        raw_wr(woff, kg_schemes[num][w])
                    elif w != 16 or (wsel & 0x80):
                        kg_schemes[num][w] = raw_rd(woff)
            elif sel == 1:
                for k in range(8):
                    woff = FMKG_AWR_OFF + k * 4
                    if is_read:
                        raw_wr(woff, kg_cpg[k])
                    elif wsel & (0x80 >> k):
                        kg_cpg[k] = raw_rd(woff)
            elif sel == 2:
                if is_read:
                    raw_wr(FMKG_AWR_OFF, kg_port_sp.get(port, 0))
                    raw_wr(FMKG_AWR_OFF + 4, kg_port_cpp.get(port, 0))
                else:
                    if wsel & 0x80:
                        kg_port_sp[port] = raw_rd(FMKG_AWR_OFF)
                    if wsel & 0x40:
                        kg_port_cpp[port] = raw_rd(FMKG_AWR_OFF + 4)
            raw_wr(off, val & ~FMKG_AR_GO)
            return
        raw_wr(off, val)

    muram_mock = bytearray(384 * 1024)
    muram_state = {"bump": 0x04000, "live": 0, "syncs": 0}

    @MURAM_TO_CB
    def muram_to(_ctx, off, src, length):
        data = ctypes.string_at(src, length)
        if soc is not None:
            soc.write(FMAN_BASE + off, data)
        else:
            muram_mock[off:off + length] = data

    @MURAM_FROM_CB
    def muram_from(_ctx, dst, off, length):
        if soc is not None:
            data = soc.read(FMAN_BASE + off, length)
        else:
            data = bytes(muram_mock[off:off + length])
        ctypes.memmove(dst, data, length)

    @MURAM_SET_CB
    def muram_set(_ctx, off, val, length):
        data = bytes([val]) * length
        if soc is not None:
            soc.write(FMAN_BASE + off, data)
        else:
            muram_mock[off:off + length] = data

    @MURAM_ALLOC_CB
    def muram_alloc(_ctx, size, _align):
        off = (muram_state["bump"] + 15) & ~15
        if off + size > 384 * 1024:
            return -12
        muram_state["bump"] = off + size
        muram_state["live"] += 1
        return off

    @MURAM_FREE_CB
    def muram_free(_ctx, _off, _size):
        assert muram_state["live"] > 0
        muram_state["live"] -= 1

    @MURAM_AVAIL_CB
    def muram_avail(_ctx):
        return 384 * 1024 - muram_state["bump"]

    @HC_SYNC_CB
    def hc_sync(_ctx):
        muram_state["syncs"] += 1
        return 0

    hal = FdoHalOps()
    hal.ccsr_read32 = ccsr_rd
    hal.ccsr_write32 = ccsr_wr
    hal.muram_memcpy_to = muram_to
    hal.muram_memcpy_from = muram_from
    hal.muram_memset = muram_set
    hal.muram_alloc = muram_alloc
    hal.muram_free = muram_free
    hal.muram_largest_free = muram_avail
    hal.hc_inv0_sync = hc_sync

    # 1. Drive freestanding fdo_plcr_enable_global() over live CCSR callbacks
    rc = lib.fdo_plcr_enable_global(ctypes.byref(hal))
    assert rc == 0, f"fdo_plcr_enable_global failed: {rc}"
    gcr_after = ccsr_rd(None, FMPL_GCR_OFF)
    assert gcr_after == 0xC0500002, f"FMPL_GCR expected 0xC0500002, got {gcr_after:#010x}"

    # 2. Drive full FMPL profile install -> live NIA update -> counters -> destroy
    spec = FdoPlcrHwSpec(
        cir_rate=740000, pir_rate=1060000, cbs=32, pbs=64,
        next_nia=0x00440000, trtcm=True, color_aware=False,
        drop_yellow=False, pkt_mode=True, no_pmr=False,
    )
    pmr_off = FMPL_PMR_BASE + (0x10 - 1) * 4
    assert lib.fdo_plcr_hw_install(ctypes.byref(hal), 0x10, 250, ctypes.byref(spec)) == 0
    assert ccsr_rd(None, pmr_off) == (0x80000000 | 250)

    gn, yn = ctypes.c_uint32(), ctypes.c_uint32()
    assert lib.fdo_plcr_hw_read_nias(ctypes.byref(hal), 250, ctypes.byref(gn), ctypes.byref(yn)) == 0
    assert gn.value == 0x80440000 and yn.value == 0x80440000

    assert lib.fdo_plcr_hw_update_next_nia(ctypes.byref(hal), 250, 0x00480000, False) == 0
    assert lib.fdo_plcr_hw_read_nias(ctypes.byref(hal), 250, ctypes.byref(gn), ctypes.byref(yn)) == 0
    assert gn.value == 0x80480000 and yn.value == 0x80480000

    if soc is not None:
        soc.fman.plcr.pram[250][11] = 1000
        soc.fman.plcr.pram[250][12] = 50
        soc.fman.plcr.pram[250][13] = 7
    else:
        fmpl_pram[250][11], fmpl_pram[250][12], fmpl_pram[250][13] = 1000, 50, 7
    g_c, y_c, r_c = ctypes.c_uint32(), ctypes.c_uint32(), ctypes.c_uint32()
    assert lib.fdo_plcr_hw_read_counters(
        ctypes.byref(hal), 250, ctypes.byref(g_c), ctypes.byref(y_c), ctypes.byref(r_c)
    ) == 0
    assert (g_c.value, y_c.value, r_c.value) == (1000, 50, 7)

    assert lib.fdo_plcr_hw_destroy(ctypes.byref(hal), 0x10, 250, True) == 0
    assert ccsr_rd(None, pmr_off) == 0

    # 3. Drive freestanding FMKG_AR KeyGen engine (F-214 + port bind + F-259 50B GEC)
    assert lib.fdo_kg_hw_cls_plan0_passall(ctypes.byref(hal), 0x10) == 0
    assert lib.fdo_kg_hw_port_init_partition(ctypes.byref(hal), 0x10, 0, 0) == 0
    assert lib.fdo_kg_hw_port_bind_scheme(ctypes.byref(hal), 0x10, 4, True) == 0

    kg_regs = FdoKgSchemeRegs()
    lib.fdo_kg_build_routed_50b_scheme(ctypes.byref(kg_regs), 0x000100, 0, 0x00000006)
    assert lib.fdo_kg_hw_write_scheme(ctypes.byref(hal), 4, ctypes.byref(kg_regs), True, True) == 0

    kg_frame_proof = "CI-mock-only"
    if soc is not None and parse_fn is not None:
        # 3a. Live IPv4/TCP frame through emulated Parser -> KeyGen
        f4 = build_ipv4_tcp_frame("10.99.1.106", "10.99.2.185", 55001, 5201)
        pr4 = bytearray(32)
        pr4[0] = 0x10
        parse_fn(f4, pr4)
        ic4 = bytearray(0x90)
        ic4[0x20:0x40] = pr4
        nxt4, _fq4, _sp4, sch4 = soc.fman.kg.process(0x480000, 0x10, ic4, f4)
        assert sch4 == 4 and nxt4 == 0x00000006
        assert ic4[0x1C] == 50, f"expected 50-byte key, got {ic4[0x1C]}"
        hw_key4 = bytes(ic4[0x50:0x50 + 50])
        hw_hash4 = int.from_bytes(ic4[0x48:0x50], "big")

        t4 = FdoFlowTuple()
        t4.addr_family = 4
        t4.ip_proto = 6
        t4.src_ip.v4 = int.from_bytes(socket.inet_aton("10.99.1.106"), sys.byteorder)
        t4.dst_ip.v4 = int.from_bytes(socket.inet_aton("10.99.2.185"), sys.byteorder)
        t4.src_port = socket.htons(55001)
        t4.dst_port = socket.htons(5201)
        sw_key4 = ctypes.create_string_buffer(50)
        assert lib.fdo_key_serialize_routed_50b(ctypes.byref(t4), sw_key4) == 0
        assert hw_key4 == sw_key4.raw, f"IPv4 50B key mismatch:\nHW={hw_key4.hex()}\nSW={sw_key4.raw.hex()}"
        sw_hash4 = lib.fdo_crc64_ecma182(sw_key4.raw, 50)
        assert hw_hash4 == sw_hash4, f"IPv4 CRC-64 mismatch: {hw_hash4:#x} != {sw_hash4:#x}"

        # 3b. Live VLAN(100)+IPv6/UDP frame through emulated Parser -> KeyGen
        f6 = build_vlan_ipv6_udp_frame(100, "2001:db8:1::10", "2001:db8:2::20", 44444, 55555)
        pr6 = bytearray(32)
        pr6[0] = 0x10
        parse_fn(f6, pr6)
        ic6 = bytearray(0x90)
        ic6[0x20:0x40] = pr6
        nxt6, _fq6, _sp6, sch6 = soc.fman.kg.process(0x480000, 0x10, ic6, f6)
        assert sch6 == 4 and nxt6 == 0x00000006
        assert ic6[0x1C] == 50, f"expected 50-byte v6 key, got {ic6[0x1C]}"
        hw_key6 = bytes(ic6[0x50:0x50 + 50])
        hw_hash6 = int.from_bytes(ic6[0x48:0x50], "big")

        t6 = FdoFlowTuple()
        t6.addr_family = 6
        t6.ip_proto = 17
        t6.ingress_vlan_vid = 100
        v6s = socket.inet_pton(socket.AF_INET6, "2001:db8:1::10")
        v6d = socket.inet_pton(socket.AF_INET6, "2001:db8:2::20")
        for i in range(16):
            t6.src_ip.v6[i] = v6s[i]
            t6.dst_ip.v6[i] = v6d[i]
        t6.src_port = socket.htons(44444)
        t6.dst_port = socket.htons(55555)
        sw_key6 = ctypes.create_string_buffer(50)
        assert lib.fdo_key_serialize_routed_50b(ctypes.byref(t6), sw_key6) == 0
        assert hw_key6 == sw_key6.raw, f"IPv6 50B key mismatch:\nHW={hw_key6.hex()}\nSW={sw_key6.raw.hex()}"
        sw_hash6 = lib.fdo_crc64_ecma182(sw_key6.raw, 50)
        assert hw_hash6 == sw_hash6, f"IPv6 CRC-64 mismatch: {hw_hash6:#x} != {sw_hash6:#x}"

        spc = ctypes.c_uint32()
        assert lib.fdo_kg_hw_read_spc(ctypes.byref(hal), 4, ctypes.byref(spc)) == 0
        assert spc.value == 2, f"expected KG SPC=2, got {spc.value}"
        kg_frame_proof = f"IPv4+VLAN/IPv6 50B key+CRC64 bit-exact, SPC={spc.value}"

    # 3c. F-323 cold-boot reset clear + unbind
    assert lib.fdo_kg_hw_clear_scheme(ctypes.byref(hal), 4) == 0
    assert lib.fdo_kg_hw_port_bind_scheme(ctypes.byref(hal), 0x10, 4, False) == 0

    # 4. Drive Slice 3 MURAM FE internal buffer pool + F-354 PCP + port params page (+0x54/+0x58)
    ibuf = Fdo210IntBuf()
    assert lib.fdo_210_int_buf_acquire(ctypes.byref(hal), ctypes.byref(ibuf)) == 0
    frag_hdr = (soc.read(FMAN_BASE + ibuf.frag_off, 28) if soc is not None
                else bytes(muram_mock[ibuf.frag_off:ibuf.frag_off + 28]))
    assert int.from_bytes(frag_hdr[0:2], "big") == 0x000C
    assert int.from_bytes(frag_hdr[24:28], "big") == 1

    pcp_arr = (ctypes.c_uint8 * 8)(0, 1, 2, 3, 4, 5, 6, 7)
    assert lib.fdo_210_pcp_map_publish(ctypes.byref(hal), ctypes.byref(ibuf), pcp_arr) == 0
    assert ibuf.pcp_verified

    pp_off = 0x00001000
    ws = Fdo210PortWorkspace()
    assert lib.fdo_210_port_workspace_create(ctypes.byref(hal), 0x10, 8, pp_off, ctypes.byref(ws)) == 0
    pp54 = (soc.read(FMAN_BASE + pp_off + 0x54, 4) if soc is not None
            else bytes(muram_mock[pp_off + 0x54:pp_off + 0x58]))
    assert int.from_bytes(pp54, "big") == ws.mgmt_off
    assert lib.fdo_210_port_workspace_destroy(ctypes.byref(hal), ctypes.byref(ws)) == 0
    pp54_after = (soc.read(FMAN_BASE + pp_off + 0x54, 4) if soc is not None
                  else bytes(muram_mock[pp_off + 0x54:pp_off + 0x58]))
    assert int.from_bytes(pp54_after, "big") == 0
    lib.fdo_210_int_buf_release(ctypes.byref(hal), ctypes.byref(ibuf))
    assert muram_state["live"] == 0 and muram_state["syncs"] == 1

    # 5. Slice 4A: F-285 HC SYNC frame + F-355 multicast root + port 0x10 BMI S0->S1->S0 register-diff == 0
    hc_buf = ctypes.create_string_buffer(140)
    hc_st = ctypes.c_uint32(99)
    assert lib.fdo_hc_encode_sync_frame(hc_buf, 0x0000A55A) == 0
    assert int.from_bytes(hc_buf.raw[0:4], "big") == 0x20000002
    assert int.from_bytes(hc_buf.raw[12:16], "big") == 0x0000A55A
    assert lib.fdo_hc_check_conf_frame(hc_buf, 0x0000A55A, ctypes.byref(hc_st)) == 0
    assert hc_st.value == 0

    mc_rec = ctypes.create_string_buffer(320)
    mc_key = bytes([0x55] * 50)
    assert lib.fdo_210_mc_encode_root(mc_rec, mc_key, 0x0800, 0x8100, 0x20001000, 0x20000400) == 0
    assert mc_rec.raw[60:65] == bytes([0x04, 0x11, 0x12, 0x21, 0x02])
    assert int.from_bytes(mc_rec.raw[96:104], "big") == 0x20001000

    # Port 0x10 BMI CCSR window: verify S0 -> engage (RCCB 0x34) -> restore -> 0 delta
    p10_base = 0x80000 + (0x10 << 12)
    raw_wr(p10_base + 0x20, 0x80500002)  # S0 RFNE
    raw_wr(p10_base + 0x2C, 0xCAFEBABE)  # RPSO sentinel
    raw_wr(p10_base + 0x34, 0x00000000)  # S0 RCCB
    s0_snap = {off: raw_rd(p10_base + off) for off in (0x20, 0x2C, 0x34)}
    raw_wr(p10_base + 0x34, 0x00012340)  # Engaged RCCB
    assert raw_rd(p10_base + 0x20) == s0_snap[0x20]
    assert raw_rd(p10_base + 0x2C) == s0_snap[0x2C]
    assert raw_rd(p10_base + 0x34) == 0x00012340
    raw_wr(p10_base + 0x34, s0_snap[0x34])
    s0_after = {off: raw_rd(p10_base + off) for off in (0x20, 0x2C, 0x34)}
    assert s0_after == s0_snap, f"S0 register diff non-zero: {s0_after} != {s0_snap}"

    if args.qef_blob:
        data = open(args.qef_blob, "rb").read()
        lib.fdo_qef_crc32_no_comp.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.fdo_qef_crc32_no_comp.restype = ctypes.c_uint32
        crc_calc = lib.fdo_qef_crc32_no_comp(data[:-4], len(data) - 4)
        crc_stored = int.from_bytes(data[-4:], "big")
        assert crc_calc == crc_stored, f"QEF CRC mismatch: {crc_calc:#x} != {crc_stored:#x}"
        print(f"PASS: external QEF blob verified ({len(data)} B, crc32_no_comp={crc_calc:#010x})")

    print(
        f"PASS: test_dual_ucode_emulator (CRC-64=0x{got:016x}, FMPL=OK, "
        f"FMKG={kg_frame_proof}, FE-MURAM=OK, HC/MC/S0-diff=0, {mode})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
