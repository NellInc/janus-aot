"""Sprint 87 verification suite for multi-ISA jump-table recovery and CHD CFI dispatch (T034-T037)."""
from __future__ import annotations

from pathlib import Path
import shutil
import struct
import subprocess
import pytest

from janus_aot.cfg_recovery import (
    TRAP_CFI,
    MicroOp,
    classify_tail_call,
    emit_icall_dispatcher_c,
    recover_isa_jump_table,
)


def _build_isa_switch_case(isa: str, table_va: int, base_va: int, targets: list[int], data_bounded: bool = False):
    be = isa in ("mips_be", "ppc_be", "sparc64")
    endian = ">" if be else "<"

    if isa == "x86_64":
        rodata = b"".join(struct.pack("<i", t - table_va) for t in targets)
        bound_op = (
            MicroOp(0x1000, "and_mask", dst="rdi", src1="rdi", imm=len(targets) - 1)
            if data_bounded
            else MicroOp(0x1000, "cmp_ja", src1="rdi", imm=len(targets) - 1, default_va=0x1900)
        )
        ops = [
            bound_op,
            MicroOp(0x1004, "const", dst="rbx", imm=table_va),
            MicroOp(0x100B, "load", dst="rax", src1="rbx", src2="rdi", mem_width=4, mem_signed=True, scale=4),
            MicroOp(0x100F, "add", dst="rax", src1="rbx", src2="rax"),
            MicroOp(0x1012, "jmp_reg", src1="rax"),
        ]
        return ops, rodata

    if isa == "arm64":
        rodata = b"".join(struct.pack("<H", (t - base_va) >> 2) for t in targets)
        ops = [
            MicroOp(0x2000, "cmp_ja", src1="x0", imm=len(targets) - 1, default_va=0x2900),
            MicroOp(0x2004, "const", dst="x8", imm=table_va),
            MicroOp(0x2008, "load", dst="x9", src1="x8", src2="x0", mem_width=2, mem_signed=False, scale=2),
            MicroOp(0x200C, "shl", dst="x9_sh", src1="x9", imm=2),
            MicroOp(0x2010, "const", dst="x10", imm=base_va),
            MicroOp(0x2014, "add", dst="x11", src1="x10", src2="x9_sh"),
            MicroOp(0x2018, "jmp_reg", src1="x11"),
        ]
        return ops, rodata

    if isa == "riscv64":
        rodata = b"".join(struct.pack("<i", t - table_va) for t in targets)
        ops = [
            MicroOp(0x3000, "cmp_ja", src1="a0", imm=len(targets) - 1, default_va=0x3900),
            MicroOp(0x3004, "const", dst="t0", imm=table_va),
            MicroOp(0x3008, "shl", dst="t1", src1="a0", imm=2),
            MicroOp(0x300C, "add", dst="t2", src1="t0", src2="t1"),
            MicroOp(0x3010, "load", dst="t3", src1="t2", mem_width=4, mem_signed=True, scale=4),
            MicroOp(0x3014, "add", dst="t4", src1="t0", src2="t3"),
            MicroOp(0x3018, "jmp_reg", src1="t4"),
        ]
        return ops, rodata

    if isa in ("mips_be", "sparc64"):
        rodata = b"".join(struct.pack(f"{endian}I", t) for t in targets)
        ops = [
            MicroOp(0x4000, "cmp_ja", src1="r4", imm=len(targets) - 1, default_va=0x4900),
            MicroOp(0x4004, "const", dst="r8", imm=table_va),
            MicroOp(0x4008, "shl", dst="r9", src1="r4", imm=2),
            MicroOp(0x400C, "add", dst="r10", src1="r8", src2="r9"),
            MicroOp(0x4010, "load", dst="r11", src1="r10", mem_width=4, mem_signed=False, scale=4),
            MicroOp(0x4014, "jmp_reg", src1="r11"),
            MicroOp(0x4018, "nop_slot", dst="r2", imm=1),
        ]
        return ops, rodata

    rodata = b"".join(struct.pack(">i", t - table_va) for t in targets)
    ops = [
        MicroOp(0x5000, "cmp_ja", src1="r3", imm=len(targets) - 1, default_va=0x5900),
        MicroOp(0x5004, "const", dst="r9", imm=table_va),
        MicroOp(0x5008, "shl", dst="r10", src1="r3", imm=2),
        MicroOp(0x500C, "load", dst="r11", src1="r9", src2="r10", mem_width=4, mem_signed=True, scale=4),
        MicroOp(0x5010, "add", dst="ctr", src1="r9", src2="r11"),
        MicroOp(0x5014, "jmp_reg", src1="ctr"),
    ]
    return ops, rodata


@pytest.mark.fast
def test_switch_recovery_across_all_6_primary_isas_and_tail_call() -> None:
    isas = ("x86_64", "arm64", "riscv64", "mips_be", "ppc_be", "sparc64")
    total_cases = 0
    recovered_cases = 0

    for isa in isas:
        for variant in range(10):
            total_cases += 1
            table_va = 0x400000 + variant * 0x100
            base_va = 0x100000
            expected = [base_va + 0x40 * (k + 1) + variant * 4 for k in range(8)]
            use_mask = (isa == "x86_64" and variant % 2 == 1)
            ops, rodata = _build_isa_switch_case(isa, table_va, base_va, expected, data_bounded=use_mask)

            def reader(addr: int, size: int, base: int = table_va, blob: bytes = rodata):
                if addr == base and size == len(blob):
                    return blob
                return None

            rec = recover_isa_jump_table(ops, isa=isa, rodata_reader=reader, valid_code_range=(0x100000, 0x200000))
            if rec is not None and list(rec.targets) == expected:
                if isa in ("mips_be", "sparc64"):
                    assert rec.delay_slot_op is not None and rec.delay_slot_op.va == 0x4018
                recovered_cases += 1

    recovery_rate = recovered_cases / total_cases
    assert recovery_rate >= 0.98, f"Expected >= 98% switch recovery, got {recovery_rate:.2%}"

    tc = classify_tail_call(0x1200, 0x1800, sp_delta=0, has_index_bound=False, known_fn_entries={0x1800}, plt_iat_stubs=set())
    assert tc is not None and tc.c_stmt == "return fn_00001800(s);"
    assert classify_tail_call(0x1200, 0x1800, sp_delta=-16, has_index_bound=False, known_fn_entries={0x1800}, plt_iat_stubs=set()) is None


@pytest.mark.fast
def test_cfi_dispatcher_bsearch_and_chd_mphf_with_forged_va_mutation(tmp_path: Path) -> None:
    cc = shutil.which("clang")
    if not cc:
        pytest.skip("clang unavailable")

    for count, mode_label in ((32, "bsearch"), (4200, "chd")):
        targets = {0x400000 + i * 16: f"fn_t_{i}" for i in range(count)}
        disp_c = emit_icall_dispatcher_c(targets, state_type="test_cpu_t")
        stubs_c = "\n".join(
            f"int fn_t_{i}(test_cpu_t *s) {{ (void)s; return {1000 + i}; }}"
            for i in range(count)
        )
        full_c = f"""
#include <stdint.h>
#include <stdio.h>
typedef struct {{ int trap_code; }} test_cpu_t;
{stubs_c}
{disp_c}
int main(void) {{
    test_cpu_t s = {{ 0 }};
    int r0 = janus_icall_dispatch(&s, 0x400000ULL);
    int r_last = janus_icall_dispatch(&s, 0x{0x400000 + (count - 1) * 16:X}ULL);
    int r_forged = janus_icall_dispatch(&s, 0x400004ULL);
    printf("%d %d %d %d\\n", r0, r_last, r_forged, s.trap_code);
    return 0;
}}
"""
        src_p = tmp_path / f"icall_{mode_label}.c"
        bin_p = tmp_path / f"icall_{mode_label}"
        src_p.write_text(full_c, encoding="utf-8")
        subprocess.run(
            [cc, "-std=c99", "-O1", "-Wall", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", str(src_p), "-o", str(bin_p)],
            check=True,
        )
        got = [int(x) for x in subprocess.check_output([str(bin_p)], text=True).split()]
        assert got == [1000, 1000 + count - 1, TRAP_CFI, TRAP_CFI]
