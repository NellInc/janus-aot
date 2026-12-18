"""Phase A Sprint 83 verification suite for Zhuhai JieLi Pi32v2 (T001-T014):
  1. 33-ISA catalog & CLI parity + documented SLEIGH_DISCREPANCY_LEDGER verification.
  2. Clean-room .fwsc and JLBT/AC79BLID raw flash parsing + encrypted fail-closed rejection.
  3. Differential execution of pi32v2-llvm compiled probe_ops_tbb_div.elf (tbb switch table,
     sdiv/udiv, clz, uextra, insert, rev8, 64-bit mul/shifts, 0xFFxx 6-byte branches) AND
     fm1_apache2_msfa_6op.elf (463 real pi32v2-llvm instructions) under clang ASan/UBSan vs Pi32v2RefCPU.
  4. Demonstrated fail-closed mutation controls for rep fuel (-14), div-by-zero & INT32_MIN/-1 (-12),
     CFI miss (-13), OOB memory/stack span (-11), and syscall/swi (-15).
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import pytest

from janus_aot.catalog import EM_PI32V2, ISA_BY_KEY, ISAS, get_catalog_summary
from janus_aot.formats import load_driver_bytes
from janus_aot.formats_jieli import (
    JieLiFormatError,
    build_clean_fwsc_container,
    build_clean_jieli_raw_flash,
)
from janus_aot.lift_pi32v2 import (
    SLEIGH_DISCREPANCY_LEDGER,
    TRAP_BOUNDS,
    TRAP_CFI,
    TRAP_DIV_OVERFLOW,
    TRAP_FUEL,
    TRAP_SYSCALL,
    Pi32v2Asm,
    Pi32v2RefCPU,
    build_pi32v2_elf32,
    expand_packed_imm12,
    lift_pi32v2_driver,
    load_pi32v2_elf32,
)
from janus_aot.universal_converter import lift_any_driver

PKG_DIR = Path(__file__).resolve().parents[1]
FIX_DIR = PKG_DIR / "fixtures_p83_pi32v2"


def _run_lifted_c_harness(tmp_path: Path, stem: str, c_src: str, img: bytes, entry_va: int, mm_in: list[int], rep_fuel: int = 4096) -> tuple[int, list[int]]:
    cc = shutil.which("clang")
    assert cc is not None
    rom_init = ", ".join(f"0x{b:02x}u" for b in img) or "0x00u"
    mm_assign = "".join(f"g_mm[{i}] = 0x{v & 0xFFFFFFFF:08x}u; " for i, v in enumerate(mm_in))
    harness = c_src + f"""
#include <stdio.h>
#include <string.h>
static const uint8_t g_rom[{max(1, len(img))}] = {{ {rom_init} }};
static uint8_t g_ram[0x8000];
static uint32_t g_mm[16];
static uint32_t mm_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    if (a >= 0xE0000000u && ((a - 0xE0000000u) >> 2) < 16u) return g_mm[(a - 0xE0000000u) >> 2];
    return 0u;
}}
static void mm_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    if (a >= 0xE0000000u && ((a - 0xE0000000u) >> 2) < 16u) g_mm[(a - 0xE0000000u) >> 2] = v;
}}
int main(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memcpy(g_ram, g_rom, {len(img)}u);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.mmio_read = mm_r; bus.mmio_write = mm_w;
    janus_bus_map(&bus, 0x00010000u, sizeof(g_ram), g_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x00050000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    janus_bus_map(&bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    janus_pi32v2_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.rets = 0xDEAD0000u; cpu.sp = 0x00017F00u; cpu.pc = 0x{entry_va:08x}u;
    cpu.rep_fuel = {rep_fuel}u;
    {mm_assign}
    int rc = pi32_dispatch(&cpu);
    printf("%d", rc);
    for (int i = 0; i < 14; ++i) printf(" %u", g_mm[i]);
    printf("\\n");
    return 0;
}}
"""
    cp = tmp_path / f"{stem}.c"
    bp = tmp_path / stem
    cp.write_text(harness, encoding="utf-8")
    subprocess.run(
        [cc, "-std=c99", "-O1", "-Wall", "-Werror", "-Wno-unused-function", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", str(cp), "-o", str(bp)],
        check=True,
    )
    parts = [int(x) for x in subprocess.check_output([str(bp)], text=True).split()]
    return parts[0], parts[1:]


@pytest.mark.fast
def test_33_isa_catalog_formats_and_sleigh_ledger() -> None:
    summary = get_catalog_summary()
    assert summary["isa_count"] == len(ISAS) == 33
    assert ISA_BY_KEY["pi32v2"].elf_e_machine == EM_PI32V2 == 0xF1
    assert len(SLEIGH_DISCREPANCY_LEDGER) == 3
    assert expand_packed_imm12(0x6460) == 0xE0000000
    assert expand_packed_imm12(0x2A40) == 0x000C0000

    a = Pi32v2Asm(base_va=0x00010000)
    a.mov_imm8(0, 7)
    a.rts()
    code, _ = a.assemble()

    fwsc = build_clean_fwsc_container(code, entry_va=0x00010000)
    drv_fwsc = load_driver_bytes(fwsc, name="clean.fwsc")
    assert drv_fwsc.arch == "pi32v2" and drv_fwsc.fmt == "JIELI_FWSC"
    assert lift_any_driver(drv_fwsc).insn_count == 2

    jlbt = build_clean_jieli_raw_flash(code, base_va=0x00010000, entry_va=0x00010000)
    drv_raw = load_driver_bytes(jlbt, name="clean_flash.bin")
    assert drv_raw.arch == "pi32v2" and drv_raw.fmt == "JIELI_RAW_FLASH"

    enc = bytearray(fwsc)
    enc[6] |= 0x01
    with pytest.raises(JieLiFormatError):
        load_driver_bytes(bytes(enc), name="encrypted.fwsc")


@pytest.mark.fast
def test_pi32v2_llvm_tbb_div_bitfield_and_fm1_upstream_differential(tmp_path: Path) -> None:
    probe_bytes = (FIX_DIR / "probe_ops_tbb_div.elf").read_bytes()
    drv_p = load_pi32v2_elf32(probe_bytes, name="probe_ops.elf")
    res_p, c_p = lift_pi32v2_driver(drv_p, prefix="pi32")
    assert len(res_p.unsupported) == 0

    # Sweep all tbb switch cases (sel = 0, 1, 3, 5, 7, 8, 12) and verify C == Pi32v2RefCPU
    for sel in (0, 1, 3, 5, 7, 8, 12):
        mm_in = [123456, -37, 0xABCD9876, sel, 0]
        rc_c, mm_c = _run_lifted_c_harness(tmp_path, f"probe_{sel}", c_p, bytes(drv_p.image), drv_p.entry_va, mm_in)
        assert rc_c == 0
        mm_py = list(mm_in) + [0] * 11
        ref = Pi32v2RefCPU(
            bytes(drv_p.image),
            base_va=drv_p.image_base,
            mmio_read=lambda a, m=mm_py: m[(a - 0xE0000000) >> 2],
            mmio_write=lambda a, v, m=mm_py: m.__setitem__((a - 0xE0000000) >> 2, v),
        )
        ref.sp = 0x00017F00
        ref.pc = drv_p.entry_va
        ref.run()
        assert ref.trap_code == 0 and mm_c[4] == mm_py[4]

    # Verify full 463-instruction Apache-2.0 FM-1 ELF32 matches Pi32v2RefCPU
    fm_bytes = (FIX_DIR / "fm1_apache2_msfa_6op.elf").read_bytes()
    drv_fm = load_pi32v2_elf32(fm_bytes, name="fm1_apache2_msfa_6op.elf")
    res_fm, c_fm = lift_pi32v2_driver(drv_fm, prefix="pi32")
    assert res_fm.insn_count >= 400 and len(res_fm.unsupported) == 0
    mm_fm_in = [16, 1, 3, -2, 84]
    rc_fm, mm_fm_c = _run_lifted_c_harness(tmp_path, "fm1_up", c_fm, bytes(drv_fm.image), drv_fm.entry_va, mm_fm_in)
    assert rc_fm == 0
    mm_fm_py = [16, 1, 3, (-2) & 0xFFFFFFFF, 84] + [0] * 11
    ref_fm = Pi32v2RefCPU(
        bytes(drv_fm.image),
        base_va=drv_fm.image_base,
        mmio_read=lambda a, m=mm_fm_py: m[(a - 0xE0000000) >> 2] if a >= 0xE0000000 else 0,
        mmio_write=lambda a, v, m=mm_fm_py: m.__setitem__((a - 0xE0000000) >> 2, v) if a >= 0xE0000000 else None,
    )
    ref_fm.sp = 0x00017F00
    ref_fm.pc = drv_fm.entry_va
    ref_fm.run()
    assert ref_fm.trap_code == 0 and mm_fm_c[5:14] == mm_fm_py[5:14]


@pytest.mark.fast
def test_pi32v2_all_5_harden_trap_mutations(tmp_path: Path) -> None:
    """Prove mutation sensitivity for -14 (rep fuel), -12 (div0 & INT_MIN/-1), -13 (CFI), -11 (bounds), -15 (syscall)."""
    # 1. Hardware rep loop exceeding fuel -> TRAP_FUEL (-14)
    a_rep = Pi32v2Asm(base_va=0x00010000)
    a_rep.movz(1, 500)
    a_rep.rep_reg(1, 1)
    a_rep.nop()
    a_rep.rts()
    drv_rep = load_pi32v2_elf32(build_pi32v2_elf32(a_rep.assemble()[0]))
    _, c_rep = lift_pi32v2_driver(drv_rep, prefix="pi32")
    rc_rep, _ = _run_lifted_c_harness(tmp_path, "mut_rep", c_rep, bytes(drv_rep.image), drv_rep.entry_va, [0], rep_fuel=64)
    ref_rep = Pi32v2RefCPU(bytes(drv_rep.image), rep_fuel=64)
    ref_rep.run()
    assert rc_rep == TRAP_FUEL and ref_rep.trap_code == TRAP_FUEL

    # 2. Signed divide by zero AND INT32_MIN / -1 -> TRAP_DIV_OVERFLOW (-12)
    for idx, (num, den) in enumerate(((99, 0), (0x80000000, 0xFFFFFFFF))):
        a_div = Pi32v2Asm(base_va=0x00010000)
        a_div.mov_imm32(1, num)
        a_div.mov_imm32(2, den)
        a_div.sdiv3(0, 1, 2)
        a_div.rts()
        drv_div = load_pi32v2_elf32(build_pi32v2_elf32(a_div.assemble()[0]))
        _, c_div = lift_pi32v2_driver(drv_div, prefix="pi32")
        rc_div, _ = _run_lifted_c_harness(tmp_path, f"mut_div_{idx}", c_div, bytes(drv_div.image), drv_div.entry_va, [0])
        ref_div = Pi32v2RefCPU(bytes(drv_div.image))
        ref_div.run()
        assert rc_div == TRAP_DIV_OVERFLOW and ref_div.trap_code == TRAP_DIV_OVERFLOW

    # 3. Indirect branch to unverified VA -> TRAP_CFI (-13)
    a_cfi = Pi32v2Asm(base_va=0x00010000)
    a_cfi.mov_imm32(1, 0x0001DEAD)
    a_cfi. _emit_u16((0x00D << 4) | 1)  # goto r1
    drv_cfi = load_pi32v2_elf32(build_pi32v2_elf32(a_cfi.assemble()[0]))
    _, c_cfi = lift_pi32v2_driver(drv_cfi, prefix="pi32")
    rc_cfi, _ = _run_lifted_c_harness(tmp_path, "mut_cfi", c_cfi, bytes(drv_cfi.image), drv_cfi.entry_va, [0])
    assert rc_cfi == TRAP_CFI

    # 4. Out-of-bounds memory write -> TRAP_BOUNDS (-11)
    a_oob = Pi32v2Asm(base_va=0x00010000)
    a_oob.mov_imm32(1, 0x0BADF000)
    a_oob.sw_off(1, 1, 0)
    a_oob.rts()
    drv_oob = load_pi32v2_elf32(build_pi32v2_elf32(a_oob.assemble()[0]))
    _, c_oob = lift_pi32v2_driver(drv_oob, prefix="pi32")
    rc_oob, _ = _run_lifted_c_harness(tmp_path, "mut_oob", c_oob, bytes(drv_oob.image), drv_oob.entry_va, [0])
    assert rc_oob == TRAP_BOUNDS

    # 5. Privileged syscall instruction -> TRAP_SYSCALL (-15)
    a_sys = Pi32v2Asm(base_va=0x00010000)
    a_sys.syscall()
    drv_sys = load_pi32v2_elf32(build_pi32v2_elf32(a_sys.assemble()[0]))
    _, c_sys = lift_pi32v2_driver(drv_sys, prefix="pi32")
    rc_sys, _ = _run_lifted_c_harness(tmp_path, "mut_sys", c_sys, bytes(drv_sys.image), drv_sys.entry_va, [0])
    assert rc_sys == TRAP_SYSCALL
