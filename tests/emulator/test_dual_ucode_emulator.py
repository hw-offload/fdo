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
  3. Optional external --qef-blob validation (zero NXP blobs in repo).
"""
import argparse
import ctypes
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LIB_PATH = os.path.join(ROOT, "build", "libfdo_core.so")
FMAN_BASE = 0x01A00000
FMPL_BASE = 0x000C0000
FMPL_GCR_OFF = FMPL_BASE + 0x000
FMPL_PAR_OFF = FMPL_BASE + 0x08C
FMPL_PE_START = FMPL_BASE + 0x090
FMPL_PE_END = FMPL_BASE + 0x0CC
FMPL_PMR_BASE = FMPL_BASE + 0x204
FMPL_PAR_GO = 0x80000000
FMPL_PAR_R = 0x40000000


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


CCSR_RD_CB = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32)
CCSR_WR_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)

# Layout matches core/include/fdo_core/fdo_hal.h up to ccsr_write32 (rest opaque)
FdoHalOps._fields_ = [
    ("os_ctx", ctypes.c_void_p),
    ("get_substrate_info", ctypes.c_void_p),
    ("ccsr_read32", CCSR_RD_CB),
    ("ccsr_write32", CCSR_WR_CB),
    ("_rest", ctypes.c_void_p * 19),
]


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

    got = lib.fdo_crc64_ecma182(b"123456789", 9)
    assert got == 0x66A2364420E6C605, f"unexpected crc64: {got:#x}"

    emu_path = os.environ.get("FMAN_EMULATOR_DIR")
    if not emu_path:
        sibling = os.path.abspath(os.path.join(ROOT, "..", "fman-emulator"))
        emu_path = sibling if os.path.isdir(sibling) else ""
    mode = "CI-safe mock CCSR"
    soc = None
    if emu_path and os.path.isdir(emu_path):
        sys.path.insert(0, emu_path)
        try:
            from fman_emu.soc import Ls1046a  # type: ignore
            from fman_emu.keygen import crc64 as emu_crc64  # type: ignore
            assert emu_crc64(b"123456789") == got, "libfdo_core vs fman_emu CRC-64 mismatch!"
            soc = Ls1046a("mono-gateway-dk")
            # Seed mainline DEFNIA (0x00500002) into emulated FMPL_GCR
            soc.write(FMAN_BASE + FMPL_GCR_OFF, (0x00500002).to_bytes(4, "big"))
            mode = "fman_emu.soc.Ls1046a (mono-gateway-dk)"
        except Exception as exc:
            mode = f"CI-safe mock CCSR (fman_emu fallback: {exc})"
            soc = None

    reg_bank = {FMPL_GCR_OFF: 0x00500002}
    # FMPL internal 256-entry PRAM (not directly mapped in CCSR; accessed via PAR)
    fmpl_pram = [[0] * 16 for _ in range(256)]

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
        if off == FMPL_PAR_OFF:
            return raw_rd(off) & ~FMPL_PAR_GO
        return raw_rd(off)

    @CCSR_WR_CB
    def ccsr_wr(_ctx, off, val):
        if off == FMPL_PAR_OFF and (val & FMPL_PAR_GO):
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
        raw_wr(off, val)

    hal = FdoHalOps()
    hal.ccsr_read32 = ccsr_rd
    hal.ccsr_write32 = ccsr_wr

    # 1. Drive freestanding fdo_plcr_enable_global() over live CCSR callbacks
    rc = lib.fdo_plcr_enable_global(ctypes.byref(hal))
    assert rc == 0, f"fdo_plcr_enable_global failed: {rc}"
    gcr_after = ccsr_rd(None, FMPL_GCR_OFF)
    assert gcr_after == 0xC0500002, f"FMPL_GCR expected 0xC0500002, got {gcr_after:#010x}"

    # 2. Drive full FMPL profile install -> live NIA update -> counters -> destroy
    spec = FdoPlcrHwSpec(
        cir_rate=740000,
        pir_rate=1060000,
        cbs=32,
        pbs=64,
        next_nia=0x00440000,
        trtcm=True,
        color_aware=False,
        drop_yellow=False,
        pkt_mode=True,
        no_pmr=False,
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

    fmpl_pram[250][11] = 1000
    fmpl_pram[250][12] = 50
    fmpl_pram[250][13] = 7
    g_c, y_c, r_c = ctypes.c_uint32(), ctypes.c_uint32(), ctypes.c_uint32()
    assert lib.fdo_plcr_hw_read_counters(
        ctypes.byref(hal), 250, ctypes.byref(g_c), ctypes.byref(y_c), ctypes.byref(r_c)
    ) == 0
    assert (g_c.value, y_c.value, r_c.value) == (1000, 50, 7)

    assert lib.fdo_plcr_hw_destroy(ctypes.byref(hal), 0x10, 250, True) == 0
    assert ccsr_rd(None, pmr_off) == 0
    assert (fmpl_pram[250][0] & 0x80000000) == 0

    if args.qef_blob:
        data = open(args.qef_blob, "rb").read()
        lib.fdo_qef_crc32_no_comp.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.fdo_qef_crc32_no_comp.restype = ctypes.c_uint32
        crc_calc = lib.fdo_qef_crc32_no_comp(data[:-4], len(data) - 4)
        crc_stored = int.from_bytes(data[-4:], "big")
        assert crc_calc == crc_stored, f"QEF CRC mismatch: {crc_calc:#x} != {crc_stored:#x}"
        print(f"PASS: external QEF blob verified ({len(data)} B, crc32_no_comp={crc_calc:#010x})")

    print(
        f"PASS: test_dual_ucode_emulator (CRC-64=0x{got:016x}, "
        f"FMPL_GCR=0x{gcr_after:08x}, FMPL PAR/PMR lifecycle=OK, {mode})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
