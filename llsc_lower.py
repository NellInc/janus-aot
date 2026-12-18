"""Two-Tier LL/SC & Direct RMW Atomic Lowering Helper for JANUS-AOT Lifters (T045).

Clean-room Apache-2.0 module; zero em/en dashes.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

_C11_ORDER_MAP = {
    "relaxed": "memory_order_relaxed",
    "acquire": "memory_order_acquire",
    "release": "memory_order_release",
    "acq_rel": "memory_order_acq_rel",
    "seq_cst": "memory_order_seq_cst",
}


@dataclass(frozen=True)
class LlscLoopCandidate:
    loop_va: int
    isa: str
    width_bytes: int
    addr_expr: str
    dst_reg: str
    alu_op: str
    rhs_expr: str
    order: str = "acq_rel"


def c11_memory_order(order_tag: str) -> str:
    if order_tag not in _C11_ORDER_MAP:
        raise ValueError(f"Unsupported memory order tag: {order_tag!r}")
    return _C11_ORDER_MAP[order_tag]


def lower_direct_rmw_c(
    op: str, width_bytes: int, mem_expr: str, addr_expr: str,
    arg_expr: str, expected_expr: str = "0", order: str = "seq_cst",
) -> str:
    c_ord = c11_memory_order(order)
    bits = width_bytes * 8
    if bits not in (32, 64):
        raise ValueError(f"Unsupported RMW width: {width_bytes} bytes")
    if op == "add":
        return f"janus_atomic_fetch_add{bits}({mem_expr}, {addr_expr}, {arg_expr}, {c_ord})"
    if op == "cas":
        fail_ord = "memory_order_acquire" if order in ("acquire", "acq_rel", "seq_cst") else "memory_order_relaxed"
        return f"janus_atomic_cas{bits}({mem_expr}, {addr_expr}, {expected_expr}, {arg_expr}, {c_ord}, {fail_ord}, NULL)"
    raise ValueError(f"Unsupported direct RMW op: {op!r}")


def try_fuse_intrablock_llsc(
    insns: Sequence[tuple[int, str, tuple[str, ...]]],
    isa: str,
    strict_llsc: bool = False,
) -> Optional[LlscLoopCandidate]:
    if strict_llsc or len(insns) != 4:
        return None
    (va0, m0, a0), (_va1, m1, a1), (_va2, m2, a2), (_va3, m3, a3) = insns
    if m0 not in ("ldxr", "ldrex", "lr.w", "lr.d", "ll", "lld", "lwarx", "ldarx", "ldl_l", "ldq_l"):
        return None
    if m2 not in ("stxr", "strex", "sc.w", "sc.d", "sc", "scd", "stwcx.", "stdcx.", "stl_c", "stq_c"):
        return None
    if m1 not in ("add", "sub") or m3 not in ("cbnz", "bnez", "beq", "beqz"):
        return None
    if len(a0) < 2 or len(a1) < 3 or len(a2) < 3 or len(a3) < 2:
        return None
    old_reg, addr_reg = a0[0], a0[1]
    new_reg, alu_lhs, alu_rhs = a1[0], a1[1], a1[2]
    status_reg, sc_val_reg, sc_addr_reg = a2[0], a2[1], a2[2]
    br_reg, br_target = a3[0], a3[1]
    if alu_lhs != old_reg or sc_val_reg != new_reg or sc_addr_reg != addr_reg:
        return None
    if br_reg != status_reg or int(br_target, 0) != va0:
        return None
    width = 8 if m0 in ("ldxr", "lr.d", "lld", "ldarx", "ldq_l") else 4
    return LlscLoopCandidate(va0, isa, width, addr_reg, old_reg, m1, alu_rhs)


def emit_strict_sc_status_c(isa: str, sc_bool_expr: str) -> str:
    if isa in ("arm32", "arm64", "riscv32", "riscv64"):
        return f"(({sc_bool_expr}) ? 0u : 1u)"
    return f"(({sc_bool_expr}) ? 1u : 0u)"
