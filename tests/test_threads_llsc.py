"""Sprint 88 verification suite for 4-thread pthreads/futex, ABA-free --strict-llsc, and signals (T044-T047)."""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import pytest

from janus_aot.llsc_lower import (
    emit_strict_sc_status_c,
    lower_direct_rmw_c,
    try_fuse_intrablock_llsc,
)

PKG_DIR = Path(__file__).resolve().parents[1]


@pytest.mark.fast
def test_tier1_intrablock_llsc_fusion_and_isa_sc_status() -> None:
    loop = [
        (0x1000, "ldxr", ("x8", "x0")),
        (0x1004, "add", ("x9", "x8", "1")),
        (0x1008, "stxr", ("w10", "x9", "x0")),
        (0x100C, "cbnz", ("w10", "0x1000")),
    ]
    fused = try_fuse_intrablock_llsc(loop, isa="arm64", strict_llsc=False)
    assert fused is not None and fused.width_bytes == 8 and fused.alu_op == "add"
    assert try_fuse_intrablock_llsc(loop, isa="arm64", strict_llsc=True) is None
    assert "janus_atomic_fetch_add64" in lower_direct_rmw_c("add", 8, "mem", "addr", "1ULL", order="acq_rel")
    assert emit_strict_sc_status_c("arm64", "ok") == "((ok) ? 0u : 1u)"
    assert emit_strict_sc_status_c("ppc_be", "ok") == "((ok) ? 1u : 0u)"


@pytest.mark.fast
def test_4thread_1m_llsc_futex_torture_tsan_aba_mutation_and_signals(tmp_path: Path) -> None:
    cc = shutil.which("clang")
    if not cc:
        pytest.skip("clang unavailable")

    c_src = """
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "runtime_threads.h"
#include "runtime_atomics_llsc.h"
#include "runtime_signals.h"

#define N_THREADS 4
#define ITERS_PER_THREAD 250000ULL

static _Alignas(64) uint8_t g_shared_mem[65536];
static janus_sig_proc_table_t g_sig_proc;

static uint64_t worker_entry(janus_thread_cpu_t *self, uint64_t tid) {
    janus_guest_tls_t *tls = janus_current_thread_tls();
    if (!tls || tls->guest_tid != (uint32_t)tid || tls->tpidr_el0 != (0x700000ULL + tid * 0x1000ULL)) {
        return 999ULL;
    }
    while (__atomic_load_n((uint32_t *)(void *)&self->shared_mem[0x2000], __ATOMIC_ACQUIRE) == 0u) {
        janus_futex_sys(self->shared_mem, self->shared_mem_len, 0x2000ULL, JANUS_FUTEX_WAIT | JANUS_FUTEX_PRIVATE, 0u, 5000000ULL, 0ULL, 0u);
    }
    janus_llsc_reservation_t res;
    memset(&res, 0, sizeof(res));

    for (uint64_t i = 0; i < ITERS_PER_THREAD; ++i) {
        for (;;) {
            uint64_t old_v = janus_ll64(&res, self->shared_mem, 0x2040ULL);
            if (janus_sc64(&res, self->shared_mem, 0x2040ULL, old_v + 1ULL, 1)) break;
        }
        if ((i & 63ULL) == 0ULL) {
            for (;;) {
                uint64_t lo = 0, hi = 0;
                janus_ll128(&res, self->shared_mem, 0x2080ULL, &lo, &hi);
                if (janus_sc128(&res, self->shared_mem, 0x2080ULL, lo + 1ULL, hi + 2ULL, 1)) break;
            }
            janus_atomic_fetch_add32(self->shared_mem, 0x20C0ULL, 1u, memory_order_acq_rel);
        }
    }
    return 0ULL;
}

static int valid_sig_cfi(uint64_t va) {
    return (va == 0x405000ULL || va == 0x406000ULL || va == 0x407000ULL) ? 1 : 0;
}

static int verify_aba_and_mutation(void) {
    janus_llsc_reservation_t res_t1;
    memset(&res_t1, 0, sizeof(res_t1));
    uint64_t aba_va = 0x3000ULL;

    janus_atomic_store64(g_shared_mem, aba_va, 0xAAAAULL, memory_order_seq_cst);
    uint64_t v = janus_ll64(&res_t1, g_shared_mem, aba_va);
    if (v != 0xAAAAULL) return -1;
    janus_atomic_store64(g_shared_mem, aba_va, 0xBBBBULL, memory_order_seq_cst);
    janus_atomic_store64(g_shared_mem, aba_va, 0xAAAAULL, memory_order_seq_cst);
    if (janus_sc64(&res_t1, g_shared_mem, aba_va, 0xCCCCULL, 1) != 0) return -2;

    (void)janus_ll64(&res_t1, g_shared_mem, aba_va);
    janus_atomic_store64(g_shared_mem, aba_va, 0xBBBBULL, memory_order_seq_cst);
    janus_atomic_store64(g_shared_mem, aba_va, 0xAAAAULL, memory_order_seq_cst);
    if (janus_sc64(&res_t1, g_shared_mem, aba_va, 0xDDDDULL, 0) != 1) return -3;
    return 1;
}

static int verify_signals_setjmp_and_fibers(void) {
    janus_sig_thread_ctx_t thr;
    memset(&thr, 0, sizeof(thr));
    memset(&g_sig_proc, 0, sizeof(g_sig_proc));
    thr.mem = g_shared_mem;
    thr.mem_len = sizeof(g_shared_mem);
    thr.pc = 0x401000ULL;
    thr.sp = 0x8000ULL;
    thr.eh_depth = 3u;
    thr.cfi_is_valid = valid_sig_cfi;

    janus_guest_stack_t ss = { 0xA000ULL, 0x1000ULL, 0u };
    if (janus_guest_sigaltstack(&thr, &ss, NULL) != 0) return -10;
    janus_guest_sigaction_t act = { 0x405000ULL, 0ULL, JANUS_SA_ONSTACK | JANUS_SA_SIGINFO };
    if (janus_guest_sigaction(&g_sig_proc, 10u, &act, NULL) != 0) return -11;

    janus_sig_raise(&g_sig_proc, 10u);
    int delivered = janus_sig_poll_checkpoint(&g_sig_proc, &thr);
    if (delivered != 10 || thr.pc != 0x405000ULL || thr.sp < 0xA000ULL || thr.sp >= 0xB000ULL) return -12;
    if (janus_guest_sigreturn(&thr) != 0 || thr.pc != 0x401000ULL || thr.sp != 0x8000ULL) return -13;

    if (janus_guest_setjmp(&thr, 0x6000ULL, 0x406000ULL) != 0) return -14;
    thr.eh_depth = 9u;
    thr.sp = 0x7200ULL;
    if (janus_guest_longjmp(&thr, 0x6000ULL, 42) != 0) return -15;
    if (thr.pc != 0x406000ULL || thr.eh_depth != 3u || thr.regs[0] != 42ULL) return -16;

    janus_ConvertThreadToFiber(&thr, 0ULL);
    int fid = janus_CreateFiber(&thr, 0xC000ULL, 0x407000ULL, 0xBEEFULL);
    if (fid <= 0) return -17;
    if (janus_SwitchToFiber(&thr, (uint32_t)fid) != 0 || thr.pc != 0x407000ULL || thr.regs[0] != 0xBEEFULL) return -18;
    if (janus_SwitchToFiber(&thr, 0u) != 0 || thr.pc != 0x406000ULL) return -19;
    return 1;
}

int main(void) {
    memset(g_shared_mem, 0, sizeof(g_shared_mem));
    if (verify_aba_and_mutation() != 1 || verify_signals_setjmp_and_fibers() != 1) return 1;

    janus_thread_cpu_t cpus[N_THREADS];
    janus_host_thread_t thrs[N_THREADS];
    memset(cpus, 0, sizeof(cpus));

    for (uint32_t t = 0; t < N_THREADS; ++t) {
        cpus[t].shared_mem = g_shared_mem;
        cpus[t].shared_mem_len = sizeof(g_shared_mem);
        cpus[t].tls.guest_tid = t + 1u;
        cpus[t].tls.tpidr_el0 = 0x700000ULL + (uint64_t)(t + 1u) * 0x1000ULL;
        if (janus_pthread_create(&thrs[t], &cpus[t], worker_entry, t + 1u) != 0) return 2;
    }

    __atomic_store_n((uint32_t *)(void *)&g_shared_mem[0x2000], 1u, __ATOMIC_RELEASE);
    janus_WakeByAddressAll(g_shared_mem, sizeof(g_shared_mem), 0x2000ULL);

    for (uint32_t t = 0; t < N_THREADS; ++t) {
        uint64_t ret = 1ULL;
        if (janus_pthread_join(&thrs[t], &ret) != 0 || ret != 0ULL) return 3;
    }

    uint64_t c64 = *(uint64_t *)(void *)&g_shared_mem[0x2040];
    uint64_t p128_lo = *(uint64_t *)(void *)&g_shared_mem[0x2080];
    uint64_t p128_hi = *(uint64_t *)(void *)&g_shared_mem[0x2088];
    uint32_t crmw = *(uint32_t *)(void *)&g_shared_mem[0x20C0];
    uint64_t expected_sub = ((ITERS_PER_THREAD + 63ULL) / 64ULL) * N_THREADS;

    printf("%llu %llu %llu %u\\n",
           (unsigned long long)c64, (unsigned long long)p128_lo, (unsigned long long)p128_hi, crmw);
    return (c64 == N_THREADS * ITERS_PER_THREAD &&
            p128_lo == expected_sub &&
            p128_hi == expected_sub * 2ULL &&
            crmw == (uint32_t)expected_sub) ? 0 : 4;
}
"""
    src_p = tmp_path / "threads_llsc_torture.c"
    bin_p = tmp_path / "threads_llsc_torture"
    src_p.write_text(c_src, encoding="utf-8")

    subprocess.run(
        [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", "-I", str(PKG_DIR), str(src_p), "-o", str(bin_p)],
        check=True,
    )
    out_vals = [int(x) for x in subprocess.check_output([str(bin_p)], text=True).split()]
    expected_sub = ((250_000 + 63) // 64) * 4
    assert out_vals == [1_000_000, expected_sub, expected_sub * 2, expected_sub]

    bin_tsan = tmp_path / "threads_llsc_tsan"
    tsan_compile = subprocess.run(
        [cc, "-std=c11", "-O1", "-g", "-Wall", "-Werror", "-pthread", "-fsanitize=thread", "-I", str(PKG_DIR), str(src_p), "-o", str(bin_tsan)],
        capture_output=True, text=True,
    )
    if tsan_compile.returncode == 0:
        tsan_run = subprocess.run([str(bin_tsan)], capture_output=True, text=True)
        assert tsan_run.returncode == 0 and "WARNING: ThreadSanitizer" not in tsan_run.stderr

    llvm_clang = "/opt/homebrew/opt/llvm/bin/clang"
    wasm_ld = "/opt/homebrew/bin/wasm-ld"
    if Path(llvm_clang).is_file() and Path(wasm_ld).is_file() and shutil.which("node"):
        w_c = tmp_path / "thr_wasm.c"
        w_o = tmp_path / "thr_wasm.o"
        w_wasm = tmp_path / "thr_wasm.wasm"
        w_c.write_text(
            '#include "runtime_threads.h"\n'
            'static uint64_t dummy(janus_thread_cpu_t *c, uint64_t a) { (void)c; return a; }\n'
            '__attribute__((visibility("default"))) int probe_wasm_pthread(void) {\n'
            '  janus_host_thread_t h; janus_thread_cpu_t c;\n'
            '  return janus_pthread_create(&h, &c, dummy, 0ULL);\n'
            '}\n',
            encoding="utf-8",
        )
        subprocess.run(
            [llvm_clang, "--target=wasm32", "-Oz", "-ffreestanding", "-fno-builtin", "-Wall", "-Werror", "-I", str(PKG_DIR), "-c", str(w_c), "-o", str(w_o)],
            check=True,
        )
        subprocess.run([wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "-o", str(w_wasm), str(w_o)], check=True)
        js = """
const fs = require("fs");
(async () => {
  const mod = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  if (WebAssembly.Module.imports(mod).length !== 0) throw new Error("WASM imports != 0");
  const ex = (await WebAssembly.instantiate(mod, {})).exports;
  console.log(ex.probe_wasm_pthread());
})();
"""
        rc_wasm = int(subprocess.check_output(["node", "-e", js, str(w_wasm)], text=True).strip())
        assert rc_wasm == -38
