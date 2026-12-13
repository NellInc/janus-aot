"""Pass 35: Opt-In Hybrid Fallback Mini-Interpreter & Real Userland Throughput Benchmarks.

Proves two final general-binary recompilation capabilities:
  1. **Opt-in Hybrid Fallback Mini-Interpreter (`--fallback-interp`):**
     - A real compiled `x86_64` Mach-O binary writes a runtime-generated 11-byte x86-64
       machine-code stub (`mov eax, edi; imul eax, eax, 7; add eax, esi; xor eax, 0x5A; ret`)
       into a writable buffer and invokes it indirectly. Static AOT lifting cannot see those
       bytes on disk.
     - Under default strict mode (`fallback_interp=False`), the call fails closed (`rc=124`,
       `halted=1`, `traps>=1`).
     - Under opt-in `--fallback-interp`, the clean-room x86-64 mini-interpreter intercepts
       the unknown indirect target, executes the dynamic machine-code stub bit-exact (`198`),
       returns into statically lifted AOT code, and logs exact audit counters (`hits`, `insns`,
       `last_va`).
     - Budget control (`--loop`): writing `eb fe` (`jmp $-2`) into the dynamic buffer trips
       `janus_x64_fallback_budget` cleanly (`budget_exceeded=1`, `rc=124`) without hanging.
  2. **Real Userland Throughput & Sharded Compile Benchmarks:**
     - Measures live execution wall-clock timing on Apple Silicon ARM64 comparing native
       `clang -arch arm64 -O2`, JANUS-AOT recompiled ARM64 (plain), JANUS-AOT `--harden`,
       and monolithic vs parallel-sharded C compilation time on the real LZ77/CRC-32 codec.

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import time
from typing import Any, Dict

from .userland_recompiler import recompile_userland_binary
from .userland_scale_and_depth import CODEC_WORKLOAD_C
from .wild_binary_stress_and_gap_closure import _find_host_arm64_clang


DYNAMIC_STUB_WORKLOAD_C = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t (*dyn_fn_t)(uint32_t a, uint32_t b);

/* Runtime-assembled x86-64 machine code written dynamically at runtime (invisible to static CFG!):
 *   89 f8          mov eax, edi
 *   6b c0 07       imul eax, eax, 7
 *   01 f0          add eax, esi
 *   83 f0 5a       xor eax, 0x5a
 *   c3             ret
 */
static const uint8_t k_dyn_stub[11] = {
    0x89u, 0xf8u, 0x6bu, 0xc0u, 0x07u, 0x01u, 0xf0u, 0x83u, 0xf0u, 0x5au, 0xc3u
};

/* Infinite loop stub for fallback budget tripwire: eb fe (jmp $-2) */
static const uint8_t k_loop_stub[2] = { 0xebu, 0xfeu };

int main(int argc, char **argv) {
    int mode_loop = (argc >= 2 && strcmp(argv[1], "--loop") == 0);
    uint8_t *buf = (uint8_t *)malloc(64u);
    if (!buf) return 2;
    if (mode_loop) {
        memcpy(buf, k_loop_stub, sizeof(k_loop_stub));
    } else {
        memcpy(buf, k_dyn_stub, sizeof(k_dyn_stub));
    }
    dyn_fn_t fn = (dyn_fn_t)(uintptr_t)buf;
    uint32_t r = fn(19u, 23u);
    /* Expected: ((19 * 7) + 23) ^ 0x5A = (133 + 23) ^ 90 = 156 ^ 90 = 198 */
    printf("JANUS_FALLBACK_OK VAL=%u\n", r);
    free(buf);
    return (r == 198u) ? 0 : 3;
}
'''


def verify_pass35_fallback_and_benchmarks() -> Dict[str, Any]:
    """Verify Pass 35: strict fail-closed vs opt-in fallback interpreter + budget control + userland benchmarks."""
    host_cc = _find_host_arm64_clang()
    with tempfile.TemporaryDirectory(prefix="janus_pass35_") as td_str:
        td = Path(td_str)

        # ---- Part 1: Dynamic Runtime-Generated Stub (Strict Fail-Closed vs Fallback Interpreter) ----
        dyn_c = td / "dyn_stub.c"
        dyn_c.write_text(DYNAMIC_STUB_WORKLOAD_C, encoding="utf-8")
        x64_dyn = td / "dyn_stub_x64"
        subprocess.run([host_cc, "-arch", "x86_64", "-O2", str(dyn_c), "-o", str(x64_dyn)], check=True, timeout=60)
        x64_dyn_bytes = x64_dyn.read_bytes()

        env_stats = dict(os.environ)
        env_stats["JANUS_PRINT_FALLBACK_STATS"] = "1"

        # 1a) Default strict mode (fallback_interp=False) MUST fail closed
        strict_res = recompile_userland_binary(
            x64_dyn_bytes, name="dyn_strict", target_os="macos_arm64", out_dir=td / "dyn_strict",
            harden=False, fallback_interp=False,
        )
        strict_run = subprocess.run([strict_res.output_binary], capture_output=True, text=True, env=env_stats, timeout=15)
        strict_fail_closed = (
            strict_run.returncode == 124
            and "halted=1" in strict_run.stderr
            and "traps=1" in strict_run.stderr
        )

        # 1b) Opt-in fallback interpreter mode MUST execute runtime stub bit-exact (VAL=198)
        fb_res = recompile_userland_binary(
            x64_dyn_bytes, name="dyn_fb", target_os="macos_arm64", out_dir=td / "dyn_fb",
            harden=False, fallback_interp=True,
        )
        fb_run = subprocess.run([fb_res.output_binary], capture_output=True, text=True, env=env_stats, timeout=15)
        fb_ok = (
            fb_run.returncode == 0
            and fb_run.stdout.strip() == "JANUS_FALLBACK_OK VAL=198"
            and "hits=1" in fb_run.stderr
            and "budget_exceeded=0" in fb_run.stderr
            and "halted=0" in fb_run.stderr
        )

        # 1c) Infinite-loop budget tripwire inside fallback interpreter MUST halt cleanly
        loop_run = subprocess.run(
            [fb_res.output_binary, "--loop"], capture_output=True, text=True, env=env_stats, timeout=15,
        )
        budget_caught = (
            loop_run.returncode == 124
            and "budget_exceeded=1" in loop_run.stderr
            and "halted=1" in loop_run.stderr
        )

        # 1d) Sharded + fallback-interp MUST link cleanly and execute bit-exact
        fb_sh_res = recompile_userland_binary(
            x64_dyn_bytes, name="dyn_fb_sh", target_os="macos_arm64", out_dir=td / "dyn_fb_sh",
            harden=False, sharded=True, blocks_per_shard=8, fallback_interp=True,
        )
        fb_sh_run = subprocess.run([fb_sh_res.output_binary], capture_output=True, text=True, env=env_stats, timeout=15)
        sharded_fb_ok = (
            fb_sh_run.returncode == 0
            and fb_sh_run.stdout.strip() == "JANUS_FALLBACK_OK VAL=198"
            and "hits=1" in fb_sh_run.stderr
        )

        # 1e) Combining harden=True and fallback_interp=True MUST fail closed with ValueError
        harden_fb_rejected = False
        try:
            recompile_userland_binary(
                x64_dyn_bytes, name="dyn_bad", target_os="macos_arm64", out_dir=td / "dyn_bad",
                harden=True, fallback_interp=True,
            )
        except ValueError:
            harden_fb_rejected = True

        # ---- Part 2: Live Userland Throughput & Sharded Compile Benchmarks ----
        codec_c = td / "codec_bench.c"
        codec_c.write_text(CODEC_WORKLOAD_C, encoding="utf-8")
        native_bin = td / "codec_native_arm64"
        subprocess.run([host_cc, "-arch", "arm64", "-O2", str(codec_c), "-o", str(native_bin)], check=True, timeout=60)
        x64_bin = td / "codec_x64"
        subprocess.run([host_cc, "-arch", "x86_64", "-O2", str(codec_c), "-o", str(x64_bin)], check=True, timeout=60)
        x64_bytes = x64_bin.read_bytes()

        recomp_plain = recompile_userland_binary(
            x64_bytes, name="bench_plain", target_os="macos_arm64", out_dir=td / "bench_plain",
            harden=False, sharded=False,
        )
        recomp_sharded = recompile_userland_binary(
            x64_bytes, name="bench_sharded", target_os="macos_arm64", out_dir=td / "bench_sharded",
            harden=False, sharded=True, blocks_per_shard=24,
        )
        recomp_harden = recompile_userland_binary(
            x64_bytes, name="bench_harden", target_os="macos_arm64", out_dir=td / "bench_harden",
            harden=True, sharded=False,
        )

        iters = "25"

        def _time_run(exe: str) -> tuple[float, str]:
            t0 = time.monotonic()
            p = subprocess.run([exe, iters], capture_output=True, text=True, check=True, timeout=30)
            return round((time.monotonic() - t0) * 1000.0, 2), p.stdout.strip()

        native_ms, native_out = _time_run(str(native_bin))
        plain_ms, plain_out = _time_run(recomp_plain.output_binary)
        sharded_ms, sharded_out = _time_run(recomp_sharded.output_binary)
        harden_ms, harden_out = _time_run(recomp_harden.output_binary)

        bench_bit_exact = (plain_out == native_out and sharded_out == native_out and harden_out == native_out)

    return {
        "fallback_interpreter": {
            "passed": bool(strict_fail_closed and fb_ok and budget_caught and sharded_fb_ok and harden_fb_rejected),
            "strict_mode_failed_closed": strict_fail_closed,
            "fallback_dynamic_stub_passed": fb_ok,
            "sharded_fallback_passed": sharded_fb_ok,
            "harden_fallback_conflict_rejected": harden_fb_rejected,
            "budget_tripwire_caught": budget_caught,
            "strict_stderr": strict_run.stderr.strip(),
            "fallback_stdout": fb_run.stdout.strip(),
            "fallback_stderr": fb_run.stderr.strip(),
            "loop_stderr": loop_run.stderr.strip(),
        },
        "userland_throughput_benchmark": {
            "passed": bool(bench_bit_exact and recomp_sharded.shard_count >= 3),
            "workload": f"LZ77+CRC32+Adler32 ({iters}x 2 KiB frames)",
            "block_count": recomp_sharded.block_count,
            "insn_count": recomp_sharded.insn_count,
            "shard_count": recomp_sharded.shard_count,
            "native_arm64_ms": native_ms,
            "recomp_plain_ms": plain_ms,
            "recomp_sharded_ms": sharded_ms,
            "recomp_harden_ms": harden_ms,
            "monolithic_compile_s": recomp_plain.compile_seconds,
            "sharded_compile_s": recomp_sharded.compile_seconds,
            "bit_exact": bench_bit_exact,
        },
        "passed": bool(strict_fail_closed and fb_ok and budget_caught and sharded_fb_ok and harden_fb_rejected and bench_bit_exact and recomp_sharded.shard_count >= 3),
    }
