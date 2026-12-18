"""Sprint 88 verification suite for C++ EH / Win64 SEH unwinding in Native C & Zero-Import WASM (T041-T043)."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import struct
import subprocess
import pytest

from janus_aot.eh_lift import (
    DW_EH_PE_OMIT,
    DW_EH_PE_UDATA4,
    EhActionRecord,
    EhCallSiteRecord,
    EhCfiOp,
    EhFdeRecord,
    EhRttiBaseEdge,
    EhRttiType,
    JANUS_CFI_CFA_REG_OFFSET,
    JANUS_CFI_RESTORE_REG_CFA,
    JANUS_RTTI_CLASS,
    JANUS_RTTI_SI_CLASS,
    JANUS_RTTI_VMI_CLASS,
    UnifiedEhTables,
    parse_elf_macho_eh,
    parse_win64_pdata_xdata,
    serialize_eh_tables_c,
)

PKG_DIR = Path(__file__).resolve().parents[1]


def _uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _sleb(v: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            more = False
        else:
            b |= 0x80
        out.append(b)
    return bytes(out)


@pytest.mark.fast
def test_binary_dwarf_eh_frame_lsda_and_win64_pdata_xdata_parsing() -> None:
    cie_body = (
        struct.pack("<IB", 0, 1)
        + b"zLR\x00"
        + _uleb(1)
        + _sleb(-8)
        + _uleb(16)
        + _uleb(2)
        + bytes([DW_EH_PE_UDATA4, DW_EH_PE_UDATA4])
        + bytes([0x0C, 7, 8])
    )
    cie_rec = struct.pack("<I", len(cie_body)) + cie_body

    lsda_va = 0x500000
    cs_entries = _uleb(0x10) + _uleb(0x20) + _uleb(0x48) + _uleb(1)
    action_bytes = _sleb(1) + _sleb(0)
    ttype_table = struct.pack("<I", 0x600100)
    tt_disp = 1 + len(_uleb(len(cs_entries))) + len(cs_entries) + len(action_bytes) + len(ttype_table)
    lsda_blob = (
        bytes([DW_EH_PE_OMIT, DW_EH_PE_UDATA4])
        + _uleb(tt_disp)
        + bytes([0x01])
        + _uleb(len(cs_entries))
        + cs_entries
        + action_bytes
        + ttype_table
    )

    fde_body = (
        struct.pack("<III", len(cie_rec) + 4, 0x401000, 0x80)
        + _uleb(4)
        + struct.pack("<I", lsda_va)
        + bytes([0x80 | 3, 2])
    )
    fde_rec = struct.pack("<I", len(fde_body)) + fde_body + struct.pack("<I", 0)

    rtti = [EhRttiType(type_id=7, type_va=0x600100, name="MyError")]
    tables = parse_elf_macho_eh(cie_rec + fde_rec, 0x4F0000, lsda_blob, lsda_va, rtti_types=rtti)
    assert len(tables.fdes) == 1 and tables.fdes[0].pc_begin == 0x401000
    assert len(tables.callsites) == 1 and tables.callsites[0].landing_pad == 0x401048
    assert tables.actions[0].type_filter == 7

    xdata = bytearray(0x60)
    struct.pack_into("<BBBBBBH", xdata, 0x00, 0x09, 4, 1, 0, 4, (3 << 4) | 2, 0)
    struct.pack_into("<II", xdata, 0x08, 0x1500, 0x2010)
    struct.pack_into("<IIIIIII", xdata, 0x10, 0x19930522, 2, 0, 1, 0x2030, 0, 0)
    struct.pack_into("<IIIII", xdata, 0x30, 0x1010, 0x1050, 0x1060, 1, 0x2048)
    struct.pack_into("<IIII", xdata, 0x48, 0, 0x3100, 0, 0x1070)
    pdata = struct.pack("<III", 0x1000, 0x1090, 0x2000)

    w_tables = parse_win64_pdata_xdata(pdata, bytes(xdata), image_base=0x140000000, xdata_rva=0x2000, rtti_rva_to_type_id={0x3100: 9})
    assert len(w_tables.fdes) == 1 and w_tables.fdes[0].personality_kind == 1
    assert w_tables.callsites[0].landing_pad == 0x140001070
    assert w_tables.actions[0].type_filter == 9


def _build_cross_frame_eh_harness_c(include_catch_action: bool = True, for_wasm: bool = False) -> str:
    tables = UnifiedEhTables(
        rtti_types=[
            EhRttiType(1, 0x700010, "BaseError", JANUS_RTTI_CLASS, ()),
            EhRttiType(2, 0x700020, "SecondaryMixin", JANUS_RTTI_CLASS, ()),
            EhRttiType(
                3, 0x700030, "VmiDerivedError", JANUS_RTTI_VMI_CLASS,
                (EhRttiBaseEdge(2, 0, True), EhRttiBaseEdge(1, 16, True)),
            ),
            EhRttiType(4, 0x700040, "LeafDerivedError", JANUS_RTTI_SI_CLASS, (EhRttiBaseEdge(3, 0, True),)),
        ],
        fdes=[
            EhFdeRecord(0x401000, 0x401100, 0, 1 if include_catch_action else 0, 0, 1, 0),
            EhFdeRecord(0x402000, 0x402100, (1 if include_catch_action else 0), 1, 1, 2, 0),
            EhFdeRecord(0x403000, 0x403100, 0, 0, 3, 1, 0),
        ],
        callsites=(
            ([EhCallSiteRecord(0x401020, 0x40, 0x4010A0, 0)] if include_catch_action else [])
            + [EhCallSiteRecord(0x402010, 0x40, 0x402080, -1)]
        ),
        actions=([EhActionRecord(1, -1)] if include_catch_action else []),
        cfi_ops=[
            EhCfiOp(JANUS_CFI_CFA_REG_OFFSET, 7, 16),
            EhCfiOp(JANUS_CFI_CFA_REG_OFFSET, 7, 32),
            EhCfiOp(JANUS_CFI_RESTORE_REG_CFA, 3, -16),
            EhCfiOp(JANUS_CFI_CFA_REG_OFFSET, 7, 16),
        ],
    )
    tables_c = serialize_eh_tables_c(tables, symbol_prefix="test_eh")
    main_tail = "" if for_wasm else """
#include <stdio.h>
int main(void) {
    printf("%d %d %d\\n", run_eh_scenario(0), run_eh_scenario(1), run_veh_scenario());
    return 0;
}
"""
    return tables_c + f"""
static uint8_t g_guest_mem[65536];
static int g_raii_dtor_runs = 0;

static const janus_eh_catalog_t g_cat = {{
    test_eh_fdes, test_eh_fde_count,
    test_eh_callsites, test_eh_callsite_count,
    test_eh_actions, test_eh_action_count,
    test_eh_cfi_ops, test_eh_cfi_op_count,
    test_eh_rtti_types, test_eh_rtti_type_count,
    test_eh_rtti_bases
}};

static int on_cleanup(janus_eh_cpu_state_t *s, uint64_t lpad) {{
    (void)s;
    if (lpad == 0x402080ULL) g_raii_dtor_runs += 10;
    return 0;
}}

static int on_veh(janus_eh_cpu_state_t *s, uint32_t code, uint64_t va) {{
    (void)va;
    if (code == 0x80000003u) {{
        s->regs[0] = 777ULL;
        return JANUS_EXCEPTION_CONTINUE_EXECUTION;
    }}
    return JANUS_EXCEPTION_CONTINUE_SEARCH;
}}

static int inner_thrower(janus_eh_cpu_state_t *s) {{
    janus_eh_push_frame(s, 2u, 0x8040ULL, 0x403010ULL);
    int rc = janus_cxa_throw(s, &g_cat, 0x9000ULL, 4);
    janus_eh_pop_frame(s);
    return rc;
}}

static int middle_raii_frame(janus_eh_cpu_state_t *s) {{
    uint64_t saved_rbx = 0x123456789ABCDEF0ULL;
    __builtin_memcpy(&g_guest_mem[0x8070], &saved_rbx, 8);
    s->regs[3] = 0xBAD0BAD0ULL;
    janus_eh_push_frame(s, 1u, 0x8060ULL, 0x402020ULL);
    int rc = inner_thrower(s);
    if (rc != JANUS_RC_OK) return rc;
    janus_eh_pop_frame(s);
    return JANUS_RC_OK;
}}

__attribute__((visibility("default"))) int run_eh_scenario(int use_longjmp_mode) {{
    janus_eh_cpu_state_t s;
    __builtin_memset(&s, 0, sizeof(s));
    s.mem = g_guest_mem;
    s.mem_len = sizeof(g_guest_mem);
    s.cleanup_hook = on_cleanup;
    g_raii_dtor_runs = 0;

    int slot = janus_eh_push_frame(&s, 0u, 0x8080ULL, 0x401030ULL);
    int rc = JANUS_RC_OK;
#if JANUS_EH_HAS_LONGJMP
    if (use_longjmp_mode) {{
        s.use_host_longjmp = 1;
        s.eh_stack[slot].flags = 1u;
        if (setjmp(s.host_jmp_bufs[slot]) != 0) {{
            rc = JANUS_RC_UNWIND;
        }} else {{
            rc = middle_raii_frame(&s);
        }}
    }} else
#endif
    {{
        (void)use_longjmp_mode;
        (void)slot;
        rc = middle_raii_frame(&s);
    }}

    if (rc == JANUS_EH_UNHANDLED) return JANUS_EH_UNHANDLED;
    if (rc == JANUS_RC_UNWIND && s.pc == 0x4010A0ULL) {{
        uint64_t caught_ptr = janus_cxa_begin_catch(&s);
        janus_cxa_end_catch(&s);
        janus_eh_pop_frame(&s);
        if (caught_ptr == 0x9010ULL && g_raii_dtor_runs == 10 && s.regs[3] == 0x123456789ABCDEF0ULL && s.eh_depth == 0u) {{
            return 200;
        }}
        return -50;
    }}
    return -99;
}}

__attribute__((visibility("default"))) int run_veh_scenario(void) {{
    janus_eh_cpu_state_t s;
    __builtin_memset(&s, 0, sizeof(s));
    s.mem = g_guest_mem;
    s.mem_len = sizeof(g_guest_mem);
    janus_AddVectoredExceptionHandler(&s, 1u, 0x409000ULL, on_veh);
    int rc = janus_eh_raise_exception(&s, &g_cat, 0ULL, 0, 0x80000003u);
    return (rc == JANUS_RC_OK && s.regs[0] == 777ULL) ? 300 : -60;
}}
""" + main_tail


@pytest.mark.fast
def test_cross_frame_cpp_eh_native_c_wasm_and_lsda_deletion_mutation(tmp_path: Path) -> None:
    cc = shutil.which("clang")
    if not cc:
        pytest.skip("clang unavailable")

    c_ok = tmp_path / "eh_ok.c"
    b_ok = tmp_path / "eh_ok"
    c_ok.write_text(_build_cross_frame_eh_harness_c(include_catch_action=True, for_wasm=False), encoding="utf-8")
    subprocess.run(
        [cc, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", str(PKG_DIR), str(c_ok), "-o", str(b_ok)],
        check=True,
    )
    vals = [int(x) for x in subprocess.check_output([str(b_ok)], text=True).split()]
    assert vals == [200, 200, 300]

    c_mut = tmp_path / "eh_mut.c"
    b_mut = tmp_path / "eh_mut"
    c_mut.write_text(_build_cross_frame_eh_harness_c(include_catch_action=False, for_wasm=False), encoding="utf-8")
    subprocess.run(
        [cc, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", str(PKG_DIR), str(c_mut), "-o", str(b_mut)],
        check=True,
    )
    mut_vals = [int(x) for x in subprocess.check_output([str(b_mut)], text=True).split()]
    assert mut_vals[0] == -78 and mut_vals[1] == -78

    llvm_clang = "/opt/homebrew/opt/llvm/bin/clang"
    wasm_ld = "/opt/homebrew/bin/wasm-ld"
    if Path(llvm_clang).is_file() and Path(wasm_ld).is_file() and shutil.which("node"):
        w_c = tmp_path / "eh_wasm.c"
        w_o = tmp_path / "eh_wasm.o"
        w_wasm = tmp_path / "eh_wasm.wasm"
        w_c.write_text(_build_cross_frame_eh_harness_c(include_catch_action=True, for_wasm=True), encoding="utf-8")
        subprocess.run(
            [llvm_clang, "--target=wasm32", "-Oz", "-ffreestanding", "-fno-builtin", "-Wall", "-Wextra", "-Werror", "-I", str(PKG_DIR), "-c", str(w_c), "-o", str(w_o)],
            check=True,
        )
        subprocess.run([wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "-o", str(w_wasm), str(w_o)], check=True)
        js = """
const fs = require("fs");
(async () => {
  const mod = await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  if (WebAssembly.Module.imports(mod).length !== 0) throw new Error("WASM imports != 0");
  const ex = (await WebAssembly.instantiate(mod, {})).exports;
  console.log(JSON.stringify([ex.run_eh_scenario(0), ex.run_veh_scenario()]));
})();
"""
        w_out = json.loads(subprocess.check_output(["node", "-e", js, str(w_wasm)], text=True).strip())
        assert w_out == [200, 300]
