"""Three-stage Indirect Jump-Table Recovery, Tail-Call Classifier, and CHD CFI Dispatcher (T034-T036).

Clean-room Apache-2.0 implementation; zero external dependencies; zero em/en dashes.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

TRAP_CFI = -13
CHD_UPGRADE_THRESHOLD = 4096


@dataclass(frozen=True)
class MicroOp:
    """Normalized intra-block operation used by the Stage 1 backward slicer."""
    va: int
    op: str  # const | add | shl | and_mask | load | cmp_ja | jmp_reg | nop_slot
    dst: Optional[str] = None
    src1: Optional[str] = None
    src2: Optional[str] = None
    imm: int = 0
    mem_width: int = 0       # 1, 2, 4, or 8 bytes
    mem_signed: bool = False
    scale: int = 1
    default_va: Optional[int] = None
    isa_tag: str = ""


@dataclass(frozen=True)
class JumpTableSlice:
    """Recovered symbolic expression target = base_va + (Ext(Mem[table_va + idx * elem_size]) << shift)."""
    jump_va: int
    isa: str
    base_va: int
    table_va: int
    index_reg: str
    elem_size: int
    signed_elem: bool
    shift: int
    max_index: int           # inclusive upper bound [0 .. max_index]
    bound_kind: str          # "control" (cmp+ja) or "data" (and mask)
    default_va: Optional[int] = None
    delay_slot_va: Optional[int] = None


@dataclass(frozen=True)
class RecoveredJumpTable:
    slice_info: JumpTableSlice
    targets: Tuple[int, ...]
    delay_slot_op: Optional[MicroOp] = None


@dataclass(frozen=True)
class TailCallSite:
    jump_va: int
    target_va: int
    c_stmt: str


def _u64(val: int) -> int:
    return val & 0xFFFFFFFFFFFFFFFF


def slice_indirect_jump(ops: Sequence[MicroOp], isa: str) -> Optional[JumpTableSlice]:
    """Stage 1 (T034): Backward-slice an indirect jump block (handling in-place GPR reuse)."""
    if not ops:
        return None

    jmp_idx = -1
    for idx in range(len(ops) - 1, -1, -1):
        if ops[idx].op == "jmp_reg":
            jmp_idx = idx
            break
    if jmp_idx < 0:
        return None

    jmp_op = ops[jmp_idx]
    delay_va: Optional[int] = None
    if isa in ("mips", "mips_le", "mips_be", "sparc", "sparc64"):
        if jmp_idx + 1 >= len(ops):
            return None
        delay_va = ops[jmp_idx + 1].va

    ctrl_bounds: Dict[str, Tuple[int, Optional[int]]] = {}
    for op in ops[:jmp_idx]:
        if op.op == "cmp_ja" and op.src1 is not None:
            ctrl_bounds[op.src1] = (op.imm, op.default_va)

    def find_def(reg: Optional[str], before_idx: int) -> Optional[Tuple[int, MicroOp]]:
        if reg is None:
            return None
        for k in range(before_idx - 1, -1, -1):
            if ops[k].dst == reg and ops[k].op != "cmp_ja":
                return k, ops[k]
        return None

    def eval_const(reg: Optional[str], before_idx: int, depth: int = 0) -> Optional[int]:
        if depth > 8:
            return None
        hit = find_def(reg, before_idx)
        if hit is None:
            return None
        d_idx, d = hit
        if d.op == "const":
            return d.imm
        if d.op == "add":
            c1 = eval_const(d.src1, d_idx, depth + 1)
            if c1 is not None and d.src2 is None:
                return _u64(c1 + d.imm)
            c2 = eval_const(d.src2, d_idx, depth + 1)
            if c1 is not None and c2 is not None:
                return _u64(c1 + c2)
        return None

    hit0 = find_def(jmp_op.src1, jmp_idx)
    if hit0 is None:
        return None
    cur_idx, cur_op = hit0
    base_va = 0
    shift = 0

    if cur_op.op == "add":
        c_left = eval_const(cur_op.src1, cur_idx)
        c_right = eval_const(cur_op.src2, cur_idx) if cur_op.src2 else cur_op.imm
        h_right = find_def(cur_op.src2, cur_idx)
        h_left = find_def(cur_op.src1, cur_idx)
        if c_left is not None and h_right is not None:
            base_va = c_left
            cur_idx, cur_op = h_right
        elif cur_op.src2 is not None and c_right is not None and h_left is not None:
            base_va = c_right
            cur_idx, cur_op = h_left
        elif cur_op.src2 is None and h_left is not None:
            base_va = cur_op.imm
            cur_idx, cur_op = h_left

    if cur_op.op == "shl":
        h_sh = find_def(cur_op.src1, cur_idx)
        if h_sh is not None:
            shift = cur_op.imm
            cur_idx, cur_op = h_sh

    if cur_op.op != "load":
        return None

    elem_size = cur_op.mem_width
    signed_elem = cur_op.mem_signed
    scale = cur_op.scale

    table_va = eval_const(cur_op.src1, cur_idx)
    idx_expr_reg = cur_op.src2
    idx_before = cur_idx
    if table_va is None:
        h_addr = find_def(cur_op.src1, cur_idx)
        if h_addr is not None and h_addr[1].op == "add":
            a_idx, addr_op = h_addr
            c1 = eval_const(addr_op.src1, a_idx)
            c2 = eval_const(addr_op.src2, a_idx)
            if c1 is not None:
                table_va = c1
                idx_expr_reg = addr_op.src2
                idx_before = a_idx
            elif c2 is not None:
                table_va = c2
                idx_expr_reg = addr_op.src1
                idx_before = a_idx

    if table_va is None or idx_expr_reg is None:
        return None

    h_idx = find_def(idx_expr_reg, idx_before)
    if h_idx is not None and h_idx[1].op == "shl":
        scale = 1 << h_idx[1].imm
        idx_expr_reg = h_idx[1].src1
        idx_before = h_idx[0]

    if idx_expr_reg is None or scale != elem_size:
        return None

    root_idx = idx_expr_reg
    bound_kind = ""
    max_idx = -1
    default_va: Optional[int] = None

    h_mask = find_def(root_idx, idx_before)
    if h_mask is not None and h_mask[1].op == "and_mask" and h_mask[1].imm >= 0:
        bound_kind = "data"
        max_idx = h_mask[1].imm
        if h_mask[1].src1:
            root_idx = h_mask[1].src1
    elif root_idx in ctrl_bounds:
        bound_kind = "control"
        max_idx, default_va = ctrl_bounds[root_idx]
    else:
        return None

    if max_idx < 0 or max_idx > 65535:
        return None

    return JumpTableSlice(
        jump_va=jmp_op.va,
        isa=isa,
        base_va=base_va,
        table_va=table_va,
        index_reg=root_idx,
        elem_size=elem_size,
        signed_elem=signed_elem,
        shift=shift,
        max_index=max_idx,
        bound_kind=bound_kind,
        default_va=default_va,
        delay_slot_va=delay_va,
    )


def materialize_jump_table_targets(
    jts: JumpTableSlice,
    rodata_reader: Callable[[int, int], Optional[bytes]],
    valid_code_range: Tuple[int, int],
    big_endian: bool = False,
) -> Optional[Tuple[int, ...]]:
    """Stage 2 (T035): Read and validate .rodata switch entries across all 6 primary ISAs."""
    count = jts.max_index + 1
    byte_len = count * jts.elem_size
    raw = rodata_reader(jts.table_va, byte_len)
    if raw is None or len(raw) != byte_len:
        return None

    endian = ">" if big_endian else "<"
    fmt_map = {
        (1, False): "B",
        (1, True): "b",
        (2, False): f"{endian}H",
        (2, True): f"{endian}h",
        (4, False): f"{endian}I",
        (4, True): f"{endian}i",
        (8, False): f"{endian}Q",
        (8, True): f"{endian}q",
    }
    fmt = fmt_map.get((jts.elem_size, jts.signed_elem))
    if fmt is None:
        return None

    lo_va, hi_va = valid_code_range
    targets: List[int] = []
    for i in range(count):
        val = struct.unpack_from(fmt, raw, i * jts.elem_size)[0]
        tgt = _u64(jts.base_va + (val << jts.shift))
        if not (lo_va <= tgt < hi_va):
            return None
        targets.append(tgt)
    return tuple(targets)


def recover_isa_jump_table(
    ops: Sequence[MicroOp],
    isa: str,
    rodata_reader: Callable[[int, int], Optional[bytes]],
    valid_code_range: Tuple[int, int],
) -> Optional[RecoveredJumpTable]:
    """Run Stage 1 + Stage 2 recovery for x86_64, arm64, riscv64, mips, ppc, and sparc."""
    jts = slice_indirect_jump(ops, isa=isa)
    if jts is None:
        return None
    be = isa in ("mips_be", "ppc_be", "sparc", "sparc64")
    targets = materialize_jump_table_targets(jts, rodata_reader, valid_code_range, big_endian=be)
    if targets is None:
        return None
    delay_op: Optional[MicroOp] = None
    if jts.delay_slot_va is not None:
        delay_op = next((o for o in ops if o.va == jts.delay_slot_va), None)
    return RecoveredJumpTable(slice_info=jts, targets=targets, delay_slot_op=delay_op)


def classify_tail_call(
    jump_va: int,
    target_va: Optional[int],
    sp_delta: int,
    has_index_bound: bool,
    known_fn_entries: Set[int],
    plt_iat_stubs: Set[int],
    fn_prefix: str = "fn",
) -> Optional[TailCallSite]:
    """T035: Classify an unbounded SP-restored jump to a function/PLT entry as a tail-call."""
    if has_index_bound or sp_delta != 0 or target_va is None:
        return None
    if target_va not in known_fn_entries and target_va not in plt_iat_stubs:
        return None
    return TailCallSite(
        jump_va=jump_va,
        target_va=target_va,
        c_stmt=f"return {fn_prefix}_{target_va:08x}(s);",
    )


@dataclass(frozen=True)
class ChdPerfectHash:
    bucket_count: int
    table_size: int
    displacements: Tuple[int, ...]
    slot_vas: Tuple[int, ...]
    slot_fn_indices: Tuple[int, ...]


def _chd_h1(va: int, num_buckets: int) -> int:
    x = _u64(va * 0x9E3779B97F4A7C15)
    return int((x ^ (x >> 32)) % num_buckets)


def _chd_slot(va: int, disp: int, table_size: int) -> int:
    x = _u64((va ^ _u64(disp * 0xBF58476D1CE4E5B9)) * 0x94D049BB133111EB)
    return int(((x ^ (x >> 29)) & 0xFFFFFFFFFFFFFFFF) % table_size)


def build_chd_mphf(target_to_fn_idx: Dict[int, int]) -> ChdPerfectHash:
    """Build deterministic Compress-Hash-and-Displace O(1) lookup table."""
    items = sorted(target_to_fn_idx.items())
    n = len(items)
    if n == 0:
        return ChdPerfectHash(1, 1, (0,), (0,), (0,))

    table_size = int(n * 1.25) | 1
    while table_size % 3 == 0 or table_size % 5 == 0:
        table_size += 2
    bucket_count = max(1, (n + 3) // 4)

    buckets: List[List[Tuple[int, int]]] = [[] for _ in range(bucket_count)]
    for va, fn_idx in items:
        buckets[_chd_h1(va, bucket_count)].append((va, fn_idx))

    order = sorted(range(bucket_count), key=lambda b: (-len(buckets[b]), b))
    disps = [0] * bucket_count
    slot_vas = [0xFFFFFFFFFFFFFFFF] * table_size
    slot_fns = [0] * table_size
    occupied = [False] * table_size

    for b in order:
        grp = buckets[b]
        if not grp:
            continue
        disp = 0
        while True:
            cand_slots: List[int] = []
            collision = False
            seen_local: Set[int] = set()
            for va, _ in grp:
                sl = _chd_slot(va, disp, table_size)
                if occupied[sl] or sl in seen_local:
                    collision = True
                    break
                seen_local.add(sl)
                cand_slots.append(sl)
            if not collision:
                disps[b] = disp
                for (va, fn_idx), sl in zip(grp, cand_slots):
                    occupied[sl] = True
                    slot_vas[sl] = va
                    slot_fns[sl] = fn_idx
                break
            disp += 1
            if disp > table_size * 16:
                raise RuntimeError("CHD displacement search exceeded bound")

    return ChdPerfectHash(
        bucket_count=bucket_count,
        table_size=table_size,
        displacements=tuple(disps),
        slot_vas=tuple(slot_vas),
        slot_fn_indices=tuple(slot_fns),
    )


def emit_icall_dispatcher_c(
    verified_targets: Dict[int, str],
    state_type: str = "janus_cpu_state_t",
    threshold: int = CHD_UPGRADE_THRESHOLD,
) -> str:
    """Stage 3 (T036): Emit fail-closed janus_icall_dispatch C trampoline (-13 on miss)."""
    sorted_items = sorted(verified_targets.items())
    n = len(sorted_items)
    fn_decls = "\n".join(f"int {fn_name}({state_type} *s);" for _, fn_name in sorted_items)
    fn_ptrs = ", ".join(fn_name for _, fn_name in sorted_items) or "NULL"

    if n <= threshold:
        entries = ",\n    ".join(f"{{ 0x{va:016X}ULL, {idx}u }}" for idx, (va, _) in enumerate(sorted_items))
        return f"""/* Stage 3 CFI Indirect Trampoline: Sorted Binary Search ({n} verified targets) */
#include <stdint.h>
#include <stddef.h>

{fn_decls}

typedef int (*janus_lifted_fn_t)({state_type} *s);
static const janus_lifted_fn_t g_janus_fn_table[{max(1, n)}] = {{ {fn_ptrs} }};

typedef struct {{
    uint64_t va;
    uint32_t fn_idx;
}} janus_icall_entry_t;

static const janus_icall_entry_t g_janus_icall_map[{max(1, n)}] = {{
    {entries if entries else "{ 0xFFFFFFFFFFFFFFFFULL, 0u }"}
}};

int janus_icall_dispatch({state_type} *s, uint64_t target_va) {{
    int32_t lo = 0;
    int32_t hi = {n} - 1;
    while (lo <= hi) {{
        int32_t mid = lo + ((hi - lo) >> 1);
        uint64_t mva = g_janus_icall_map[mid].va;
        if (mva == target_va) {{
            return g_janus_fn_table[g_janus_icall_map[mid].fn_idx](s);
        }}
        if (mva < target_va) lo = mid + 1;
        else hi = mid - 1;
    }}
    s->trap_code = {TRAP_CFI};
    return {TRAP_CFI};
}}
"""

    idx_map = {va: idx for idx, (va, _) in enumerate(sorted_items)}
    chd = build_chd_mphf(idx_map)
    disp_init = ", ".join(f"{d}u" for d in chd.displacements)
    slots_init = ",\n    ".join(
        f"{{ 0x{va:016X}ULL, {fidx}u }}"
        for va, fidx in zip(chd.slot_vas, chd.slot_fn_indices)
    )
    return f"""/* Stage 3 CFI Indirect Trampoline: CHD O(1) Perfect Hash ({n} verified targets) */
#include <stdint.h>
#include <stddef.h>

{fn_decls}

typedef int (*janus_lifted_fn_t)({state_type} *s);
static const janus_lifted_fn_t g_janus_fn_table[{n}] = {{ {fn_ptrs} }};

typedef struct {{
    uint64_t va;
    uint32_t fn_idx;
}} janus_chd_slot_t;

static const uint32_t g_janus_chd_disp[{chd.bucket_count}] = {{ {disp_init} }};
static const janus_chd_slot_t g_janus_chd_slots[{chd.table_size}] = {{
    {slots_init}
}};

int janus_icall_dispatch({state_type} *s, uint64_t target_va) {{
    if (target_va == 0xFFFFFFFFFFFFFFFFULL) {{
        s->trap_code = {TRAP_CFI};
        return {TRAP_CFI};
    }}
    uint64_t h1 = target_va * 0x9E3779B97F4A7C15ULL;
    uint32_t b = (uint32_t)((h1 ^ (h1 >> 32)) % {chd.bucket_count}ULL);
    uint64_t d = (uint64_t)g_janus_chd_disp[b] * 0xBF58476D1CE4E5B9ULL;
    uint64_t h2 = (target_va ^ d) * 0x94D049BB133111EBULL;
    uint32_t slot = (uint32_t)((h2 ^ (h2 >> 29)) % {chd.table_size}ULL);
    if (g_janus_chd_slots[slot].va == target_va) {{
        return g_janus_fn_table[g_janus_chd_slots[slot].fn_idx](s);
    }}
    s->trap_code = {TRAP_CFI};
    return {TRAP_CFI};
}}
"""
