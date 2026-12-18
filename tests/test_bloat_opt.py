"""Sprint 85 verification suite for pre-emission IR optimization and WASM bloat slashing (T022-T028)."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import pytest

from janus_aot.opt_passes import (
    FLAG_CF,
    FLAG_OF,
    FLAG_SF,
    FLAG_ZF,
    FunctionCFG,
    IrBlock,
    IrInsn,
    TRAP_CFI_VIOLATION,
    TRAP_DIV_OVERFLOW,
    TRAP_FUEL_EXHAUSTED,
    TRAP_MEM_BOUNDS,
    TRAP_PRIV_OR_ILLEGAL,
    emit_optimized_function_c,
    emit_outlined_harden_helpers_c,
    pass_dead_flag_elimination,
    pass_hot_register_ssa_promotion,
    partition_cfg_functions,
)
from janus_aot.recomp_wasm import (
    WasmSafetyFlagError,
    assert_no_forbidden_wasm_opt_flags,
    compile_lifted_c_to_wasm,
    find_wasm_opt,
)

PKG_DIR = Path(__file__).resolve().parents[1]


@pytest.mark.fast
def test_dead_flag_elimination_ssa_promotion_and_cfg_partitioning() -> None:
    # Build a 2-block x86_64 loop where 3 consecutive ALU ops clobber flags before final cmp+jne
    b0 = IrBlock(
        va=0x401000,
        insns=[
            IrInsn(
                0x401000, "add", reads=("rax", "rbx"), writes=("rax",),
                flags_def=FLAG_CF | FLAG_ZF | FLAG_SF | FLAG_OF,
                c_body="s->rax = s->rax + s->rbx;",
                flag_c_stmts={FLAG_ZF: "s->zf = (s->rax == 0);", FLAG_CF: "s->cf = (s->rax < s->rbx);"},
            ),
            IrInsn(
                0x401003, "xor", reads=("rax", "rcx"), writes=("rax",),
                flags_def=FLAG_CF | FLAG_ZF | FLAG_SF | FLAG_OF,
                c_body="s->rax = s->rax ^ s->rcx;",
                flag_c_stmts={FLAG_ZF: "s->zf = (s->rax == 0);"},
            ),
            IrInsn(
                0x401006, "sub", reads=("rdx",), writes=("rdx",),
                flags_def=FLAG_CF | FLAG_ZF | FLAG_SF | FLAG_OF,
                c_body="s->rdx = s->rdx - 1ULL;",
                flag_c_stmts={FLAG_ZF: "s->zf = (s->rdx == 0);", FLAG_CF: "s->cf = 0;"},
            ),
            IrInsn(
                0x401009, "jne", reads=(), writes=(),
                flags_used=FLAG_ZF,
                c_body="if (!s->zf) goto bb_00401000;",
            ),
        ],
        succs=(0x401000, 0x401010),
        term_kind="branch",
    )
    b1 = IrBlock(
        va=0x401010,
        insns=[
            IrInsn(0x401010, "ret", reads=("rax",), writes=(), is_trap_or_ret=True, c_body=""),
        ],
        succs=(),
        term_kind="ret",
    )
    cfg = FunctionCFG(entry_va=0x401000, name="fn_loop", isa="x86_64", blocks=[b0, b1])
    df = pass_dead_flag_elimination(cfg)
    assert df["total_flag_defs"] == 3
    assert df["eliminated_flag_defs"] == 2  # add and xor flags completely dead
    assert df["retained_flag_defs"] == 1
    assert b0.insns[2].emit_flags == FLAG_ZF  # only ZF retained, CF dropped!

    ssa = pass_hot_register_ssa_promotion(cfg, max_locals=12)
    assert "rax" in ssa["promoted_regs"] and "rdx" in ssa["promoted_regs"]
    c_out = emit_optimized_function_c(cfg, state_type="dummy_cpu_t")
    assert "uint64_t _r_rax = s->rax;" in c_out
    assert "s->cf = " not in c_out
    assert "s->zf = (_r_rdx == 0);" in c_out

    # Flagless ISA (riscv64) skips all flag emissions
    rv_cfg = FunctionCFG(entry_va=0x1000, name="fn_rv", isa="riscv64", blocks=[IrBlock(0x1000, [IrInsn(0x1000, "add", flags_def=FLAG_ZF)])])
    rv_df = pass_dead_flag_elimination(rv_cfg)
    assert rv_df["total_flag_defs"] == 0 and rv_cfg.blocks[0].insns[0].emit_flags == 0

    # Pass (d): 1,000 basic blocks partitioned into symbols + <=256 fallback shards
    vas = [0x400000 + i * 16 for i in range(1000)]
    parts = partition_cfg_functions(vas, symbol_entries=[0x400000, 0x400800], call_targets=[0x401000], max_fallback_blocks=256)
    assert sum(len(p.block_vas) for p in parts) == 1000
    assert all(len(p.block_vas) <= 256 for p in parts)


@pytest.mark.fast
def test_no_forbidden_tnh_flag_in_repo_and_mutation_rejection() -> None:
    forbidden_long = "--" + "traps-never-happen"
    forbidden_short = "-" + "tnh"
    for pyf in PKG_DIR.rglob("*.py"):
        if pyf.name == Path(__file__).name:
            continue
        txt = pyf.read_text(encoding="utf-8", errors="ignore")
        assert forbidden_long not in txt, f"Forbidden Binaryen flag in {pyf}"
        # Match standalone flag token in strings/args
        assert f'"{forbidden_short}"' not in txt and f"'{forbidden_short}'" not in txt, f"Forbidden short flag in {pyf}"

    # Mutation sensitivity: supplying forbidden flag must fail closed
    with pytest.raises(WasmSafetyFlagError):
        assert_no_forbidden_wasm_opt_flags(["wasm-opt", "-Oz", forbidden_long])
    with pytest.raises(WasmSafetyFlagError):
        assert_no_forbidden_wasm_opt_flags(["wasm-opt", "-Oz", forbidden_short])


@pytest.mark.fast
def test_wasm_size_opt_and_all_10_harden_fault_classes(tmp_path: Path) -> None:
    if not shutil.which("node"):
        pytest.skip("node unavailable")
    from janus_aot.recomp_wasm import find_wasm_clang, find_wasm_ld
    try:
        find_wasm_clang()
        find_wasm_ld()
    except FileNotFoundError as exc:
        pytest.skip(f"wasm32 toolchain unavailable on runner: {exc}")

    # Build a multi-function hardened module exercising repeated memory/ALU accesses (for ICF + outlining)
    # plus all 10 deterministic --harden fault classes (-11..-15).
    helpers_opt = emit_outlined_harden_helpers_c(size_opt=True, null_guard_bytes=4096)
    helpers_inline = emit_outlined_harden_helpers_c(size_opt=False, null_guard_bytes=4096)

    # Emit 40 structurally similar lifted functions to verify --icf=all + --merge-similar-functions + outlining
    repeated_fns = []
    for k in range(40):
        repeated_fns.append(f"""
static uint64_t lifted_fn_{k}(janus_harden_cpu_t *s, uint64_t base) {{
    uint64_t a = j_r64(s, base + 0ULL, 0x401000ULL);
    uint64_t b = j_r64(s, base + 8ULL, 0x401008ULL);
    uint64_t c = j_r32(s, base + 16ULL, 0x401010ULL);
    j_w64(s, base + 24ULL, a + b + c + {k % 4}ULL, 0x401018ULL);
    return j_r64(s, base + 24ULL, 0x401020ULL);
}}
""")

    workload_c = "\n".join(repeated_fns) + """
static uint8_t g_mem[65536];
static uint8_t g_perms[16];
static const uint64_t g_cfi_vas[3] = { 0x401000ULL, 0x402000ULL, 0x403000ULL };
static const uint32_t g_mmio_ports[2] = { 0x3F8u, 0x300u };

static void init_cpu(janus_harden_cpu_t *s) {
    for (size_t i = 0; i < sizeof(*s); ++i) ((uint8_t *)s)[i] = 0u;
    for (size_t i = 0; i < sizeof(g_perms); ++i) g_perms[i] = JANUS_PERM_RW;
    g_perms[0] = JANUS_PERM_NONE;  /* [0, 4096): unmapped null guard */
    g_perms[1] = JANUS_PERM_R;     /* [4096, 8192): read-only guest code/rodata (strict W^X) */
    s->mem = g_mem;
    s->mem_len = sizeof(g_mem);
    s->page_perms = g_perms;
    s->page_count = 16ULL;
    s->sp = 0xE000ULL;
    s->sp_limit = 0xC000ULL;
    s->stack_canary = 0xCAFEBABE12345678ULL;
    s->expected_canary = 0xCAFEBABE12345678ULL;
    s->fuel_max = 100ULL;
    s->cfi_sorted_vas = g_cfi_vas;
    s->cfi_count = 3u;
    s->mmio_allow_ports = g_mmio_ports;
    s->mmio_allow_count = 2u;
}

__attribute__((visibility("default"))) uint32_t run_valid_workload(void) {
    janus_harden_cpu_t s;
    init_cpu(&s);
    j_w64(&s, 0x2000ULL, 100ULL, 0x401000ULL);
    j_w64(&s, 0x2008ULL, 200ULL, 0x401004ULL);
    j_w32(&s, 0x2010ULL, 50u, 0x401008ULL);
    uint64_t acc = 0ULL;
""" + "".join(f"    acc += lifted_fn_{k}(&s, 0x2000ULL);\n" for k in range(40)) + """
    if (s.trap_code != 0) return 0xFFFFFFFFu;
    return (uint32_t)acc;
}

/* Exercises all 10 --harden fault classes (1..10) and returns deterministic trap_code (-11..-15). */
__attribute__((visibility("default"))) int32_t run_fault_class(int32_t fault_id) {
    janus_harden_cpu_t s;
    init_cpu(&s);
    switch (fault_id) {
        case 1: /* Null-page dereference (<4096) */
            (void)j_r32(&s, 0x100ULL, 0x401000ULL);
            break;
        case 2: /* Upper spatial OOB */
            (void)j_r64(&s, 65532ULL, 0x401000ULL);
            break;
        case 3: /* 64-bit address wraparound */
            (void)j_r32(&s, 0xFFFFFFFFFFFFFFFEULL, 0x401000ULL);
            break;
        case 4: /* W^X write to read-only page 1 */
            j_w32(&s, 0x1000ULL, 0xDEADBEEFu, 0x401000ULL);
            break;
        case 5: /* Stack canary corruption */
            s.stack_canary ^= 1ULL;
            (void)j_check_stack(&s, 0x401000ULL);
            break;
        case 6: /* Integer divide by zero */
            (void)j_sdiv64(&s, 42LL, 0LL, 0x401000ULL);
            break;
        case 7: /* Signed INT64_MIN / -1 overflow */
            (void)j_sdiv64(&s, (-9223372036854775807LL - 1LL), -1LL, 0x401000ULL);
            break;
        case 8: /* Indirect CFI target violation */
            (void)j_check_cfi(&s, 0x401004ULL, 0x401000ULL);
            break;
        case 9: /* Loop / instruction fuel exhaustion */
            (void)j_step_fuel(&s, 101ULL, 0x401000ULL);
            break;
        case 10: /* Disallowed MMIO port & illegal opcode */
            (void)j_check_mmio_port(&s, 0x999u, 0x401000ULL);
            break;
        default:
            (void)j_trap_illegal_or_syscall(&s, 0x401000ULL, 0xFFULL);
            break;
    }
    return s.trap_code;
}
"""

    base_wasm = tmp_path / "baseline_o2.wasm"
    opt_wasm = tmp_path / "optimized_oz.wasm"
    r_base = compile_lifted_c_to_wasm(helpers_inline + workload_c, base_wasm, size_opt=False, run_wasm_opt=False, use_lto=False)
    r_opt = compile_lifted_c_to_wasm(helpers_opt + workload_c, opt_wasm, size_opt=True, run_wasm_opt=True, use_lto=True)

    assert r_opt.raw_bytes < r_base.raw_bytes * 0.60, (
        f"Expected >=40% raw size cut under --wasm-size-opt (got {r_opt.raw_bytes} vs {r_base.raw_bytes})"
    )
    if find_wasm_opt():
        assert r_opt.used_wasm_opt and r_opt.raw_bytes <= r_opt.pre_opt_bytes

    js = r"""
const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) throw new Error("Expected 0 imports, got " + imports.length);
  const ex = (await WebAssembly.instantiate(mod, {})).exports;
  const ok = ex.run_valid_workload();
  const traps = [];
  for (let i = 1; i <= 11; i++) traps.push(ex.run_fault_class(i));
  console.log(JSON.stringify({ ok, traps }));
})();
"""
    base_res = json.loads(subprocess.check_output(["node", "-e", js, str(base_wasm)], text=True))
    opt_res = json.loads(subprocess.check_output(["node", "-e", js, str(opt_wasm)], text=True))

    expected_traps = [
        TRAP_MEM_BOUNDS, TRAP_MEM_BOUNDS, TRAP_MEM_BOUNDS, TRAP_MEM_BOUNDS, TRAP_MEM_BOUNDS,
        TRAP_DIV_OVERFLOW, TRAP_DIV_OVERFLOW,
        TRAP_CFI_VIOLATION,
        TRAP_FUEL_EXHAUSTED,
        TRAP_PRIV_OR_ILLEGAL, TRAP_PRIV_OR_ILLEGAL,
    ]
    assert opt_res["ok"] == base_res["ok"] and opt_res["ok"] > 0
    assert opt_res["traps"] == expected_traps
