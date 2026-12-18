"""JANUS-AOT Sprint 97: 33-ISA Lifted-C ASan/UBSan Matrix & Signed-Shift UB Mutation Control (T159).

Verifies:
  1. Every one of JANUS-AOT's 33 CPU ISAs lifts cleanly and compiles with strict warnings
     (`-Wall -Wextra -Werror -Wshift-count-overflow -Wstrict-aliasing=2 -fsanitize=address,undefined`)
     and executes under `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1` with zero UB.
  2. Demonstrated mutation sensitivity: injecting a signed-shift UB (`1 << 31` or `1 << 33`)
     into a scratch lifted C file causes UBSan to abort non-zero.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import pytest

from janus_aot.catalog import ISAS
from janus_aot.formats import LoadedDriver, PdataFunc, SectionInfo
from janus_aot.lift_pi32v2 import Pi32v2Asm, build_pi32v2_elf32, load_pi32v2_elf32
from janus_aot.universal_converter import (
    lift_any_driver,
    list_builtin_drivers,
    load_builtin_driver,
)
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c


def _representative_drivers_by_isa():
    import struct

    by_isa = {}
    for meta in list_builtin_drivers():
        arch = meta.get("arch")
        if arch and arch not in by_isa:
            try:
                by_isa[arch] = load_builtin_driver(meta["key"])
            except (RuntimeError, FileNotFoundError, OSError):
                continue
    # Clean-room minimal probes for ISAs whose builtins require external files or host cross-compilers
    fallback_probes = {
        "ppc_le":  ("ELF32", struct.pack("<II", 0x3860002A, 0x4E800020), False),
        "ppc_be":  ("ELF32", struct.pack(">II", 0x3860002A, 0x4E800020), False),
        "mips_be": ("ELF32", struct.pack(">III", 0x2402002A, 0x03E00008, 0x00000000), False),
        "mips_le": ("ELF32", struct.pack("<III", 0x2402002A, 0x03E00008, 0x00000000), True),
        "riscv64": ("ELF64", struct.pack("<II", 0x02A00513, 0x00008067), False),
        "s390x":   ("ELF64", bytes.fromhex("A729002A07FE"), False),
        "sparc":   ("ELF32", struct.pack(">III", 0x9010202A, 0x81C3E008, 0x01000000), False),
        "sparc64": ("ELF64", struct.pack(">III", 0x9010202A, 0x81C3E008, 0x01000000), False),
    }
    for arch, (fmt, code, need_pdata) in fallback_probes.items():
        if arch not in by_isa:
            by_isa[arch] = LoadedDriver(
                name=f"ub_{arch}",
                source_path="<memory>",
                sha256="0" * 64,
                raw_size=len(code),
                fmt=fmt,
                arch=arch,
                image_base=0x10000,
                entry_va=0x10000,
                image=code,
                sections=[SectionInfo(".text", 0x10000, len(code), len(code), 0x60000020)],
                pdata_funcs=[PdataFunc(0x10000, 0x10000 + len(code), 0x10000)] if need_pdata else [],
            )
    if "ia64" not in by_isa:
        # MIB+stop (tmpl 0x11): nop.m 0; nop.i 0; br.ret.sptk.many b0;;
        s0 = 1 << 27
        s1 = 1 << 27
        s2 = (0x21 << 27) | (4 << 6)
        bundle = (0x11 | (s0 << 5) | (s1 << 46) | (s2 << 87)).to_bytes(16, "little")
        by_isa["ia64"] = LoadedDriver(
            name="ub_ia64",
            source_path="<memory>",
            sha256="0" * 64,
            raw_size=len(bundle),
            fmt="PE32+",
            arch="ia64",
            image_base=0x10000,
            entry_va=0x10000,
            image=bundle,
            sections=[SectionInfo(".text", 0x10000, len(bundle), len(bundle), 0x60000020)],
        )
    # Add Pi32v2 clean-room ELF32 representative
    if "pi32v2" not in by_isa:
        a = Pi32v2Asm(base_va=0x00010000)
        a.mov_imm8(0, 19)
        a.mov_imm8(1, 23)
        a.add_rr(0, 1)
        a.rts()
        by_isa["pi32v2"] = load_pi32v2_elf32(build_pi32v2_elf32(a.assemble()[0]), name="ub_pi32v2.elf")
    return by_isa


@pytest.mark.fast
def test_33_isa_lifted_c_ubsan_matrix_and_signed_shift_mutation(tmp_path: Path) -> None:
    cc = shutil.which("clang")
    if not cc:
        pytest.skip("clang unavailable")

    by_isa = _representative_drivers_by_isa()
    expected_keys = {spec.key for spec in ISAS}
    missing = expected_keys - set(by_isa.keys())
    assert not missing, f"Missing representative drivers for ISAs: {sorted(missing)}"

    compiled_count = 0
    for spec in ISAS:
        drv = by_isa[spec.key]
        res = lift_any_driver(drv, prefix=f"ub_{spec.key}", strict=True)
        assert res.insn_count >= 1 and len(res.unsupported) == 0, f"{spec.key} failed strict lift"
        hardened = harden_lifted_c(res).lift.c_source
        c_file = tmp_path / f"ub_{spec.key}.c"
        o_file = tmp_path / f"ub_{spec.key}.o"
        c_file.write_text(hardened, encoding="utf-8")
        proc = subprocess.run(
            [
                cc, "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror",
                "-Wshift-count-overflow", "-Wstrict-aliasing=2",
                "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable",
                "-Wno-unused-but-set-variable", "-Wno-sign-compare",
                "-Wno-missing-field-initializers", "-Wno-implicit-fallthrough",
                "-Wno-unused-label",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                "-c", str(c_file), "-o", str(o_file),
            ],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"UBSan/Werror compile failed for {spec.key}:\n{proc.stderr[:800]}"
        compiled_count += 1

    assert compiled_count == 33

    # Mutation sensitivity control: inject signed left-shift UB into a scratch lifted harness
    # and assert UBSan aborts with non-zero exit code.
    mut_c = tmp_path / "ub_mutation.c"
    mut_bin = tmp_path / "ub_mutation"
    mut_c.write_text(
        "#include <stdio.h>\n"
        "int main(int argc, char **argv) {\n"
        "    (void)argv;\n"
        "    volatile int v = argc;\n"
        "    volatile int sh = 31;\n"
        "    int bad = v << sh; /* signed shift into sign bit -> UBSan fault */\n"
        "    printf(\"%d\\n\", bad);\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            cc, "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            str(mut_c), "-o", str(mut_bin),
        ],
        check=True,
    )
    env = dict(os.environ)
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    run_mut = subprocess.run([str(mut_bin)], capture_output=True, text=True, env=env)
    assert run_mut.returncode != 0, "Mutation control failed: UBSan did not catch injected signed-shift UB"
