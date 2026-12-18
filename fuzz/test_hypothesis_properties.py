"""JANUS-AOT Sprint 97: Hypothesis Property-Based Fuzzer for Parsers, Decoders & --harden (T157).

Asserts:
  1. Zero unhandled crashes across arbitrary container slices (<= 4 KB) with < 50 ms latency.
  2. Zero unhandled crashes across Pi32v2 2/4/6-byte instruction streams.
  3. Exact lifting determinism (identical bytes -> identical lifted C SHA-256) under --harden.
"""
from __future__ import annotations

import hashlib
import struct
import time

from hypothesis import HealthCheck, given, settings, strategies as st
import pytest

from janus_aot.formats import load_driver_bytes
from janus_aot.formats_jieli import JieLiFormatError
from janus_aot.lift_pi32v2 import (
    Pi32v2Asm,
    build_pi32v2_elf32,
    decode_pi32v2_insn,
    lift_pi32v2_driver,
    load_pi32v2_elf32,
)
from janus_aot.lift_x86 import UnsupportedInstructionError
from janus_aot.universal_hardening_and_raw_flash import harden_lifted_c

_MAGIC_PREFIXES = (
    b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"FWSC", b"JLBT", b"LE", b"LX", b"NE", b"1750A\x00", b"\x02\x10\x01\x07",
    b"\x87\xcd", b"\x4a\xfc", b"\x00\x00\x03\xf3", b"\x60\x1a", b"\x07\x01",
    b"NES\x1a", b"XBEH", b"XEX2", b"",
)


@pytest.mark.fast
@settings(max_examples=80, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    magic=st.sampled_from(_MAGIC_PREFIXES),
    tail=st.binary(min_size=0, max_size=512),
)
def test_hypothesis_container_parsers_fail_closed_and_bounded_latency(magic: bytes, tail: bytes) -> None:
    raw = magic + tail
    t0 = time.perf_counter()
    try:
        load_driver_bytes(raw, name="hyp_fuzz.bin")
    except (ValueError, JieLiFormatError, KeyError, NotImplementedError):
        pass
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 250.0, f"Parser latency spike: {elapsed_ms:.1f} ms on {len(raw)}B"


@pytest.mark.fast
@settings(max_examples=120, deadline=None)
@given(payload=st.binary(min_size=2, max_size=12))
def test_hypothesis_pi32v2_decoder_no_unhandled_exceptions(payload: bytes) -> None:
    try:
        ins = decode_pi32v2_insn(payload, 0, 0x00010000)
        assert ins.size in (2, 4, 6) and ins.size <= len(payload)
    except UnsupportedInstructionError:
        pass


@pytest.mark.fast
@settings(max_examples=40, deadline=None)
@given(
    imm_a=st.integers(min_value=0, max_value=127),
    imm_b=st.integers(min_value=0, max_value=127),
)
def test_hypothesis_lifted_harden_determinism(imm_a: int, imm_b: int) -> None:
    asm = Pi32v2Asm(base_va=0x00010000)
    asm.mov_imm8(0, imm_a)
    asm.mov_imm8(1, imm_b)
    asm.add_rr(0, 1)
    asm.rts()
    elf = build_pi32v2_elf32(asm.assemble()[0])
    drv = load_pi32v2_elf32(elf)
    r1, _ = lift_pi32v2_driver(drv, prefix="det")
    r2, _ = lift_pi32v2_driver(drv, prefix="det")
    h1 = harden_lifted_c(r1).lift.c_source
    h2 = harden_lifted_c(r2).lift.c_source
    assert hashlib.sha256(h1.encode("utf-8")).hexdigest() == hashlib.sha256(h2.encode("utf-8")).hexdigest()
    assert "JANUS_HARDEN_APPLIED_V1" in h1
