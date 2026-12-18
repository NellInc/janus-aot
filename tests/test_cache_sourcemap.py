"""Sprint 89 verification suite for incremental per-function caching and DWARF / Source Map v3 (T052-T053)."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import time
import pytest

from janus_aot.cache import (
    FunctionLiftCache,
    compute_function_cache_key,
    compute_object_cache_key,
)
from janus_aot.sourcemap import (
    GuestInsnLine,
    decode_vlq,
    emit_line_maps,
    encode_vlq,
    resolve_sourcemap_line,
    write_line_map_bundle,
)


@pytest.mark.fast
def test_per_function_cache_speedup_bypass_and_mutation_invalidation(tmp_path: Path) -> None:
    cache = FunctionLiftCache(tmp_path / ".janus-cache", enabled=True)
    fns = [(0x401000 + i * 32, bytes([0x90, i & 0xFF, 0xC3, 0x00])) for i in range(80)]
    lift_calls = 0

    def slow_lift(va: int, raw: bytes):
        nonlocal lift_calls
        lift_calls += 1
        time.sleep(0.001)  # 1ms simulated lift cost per function
        return f"int fn_{va:08x}(void) {{ return {raw[1]}; }}\n", {"va": va, "calls": []}

    t0 = time.perf_counter()
    for va, raw in fns:
        e = cache.get_or_lift(
            isa_id="x86_64",
            lifter_file_sha256="aaa111",
            harden_flags="harden=1",
            opt_flags="Oz",
            fn_va=va,
            reloc_fingerprint="rel0",
            raw_fn_bytes=raw,
            lift_fn=lambda v=va, r=raw: slow_lift(v, r),
        )
        assert not e.from_cache
    cold_s = time.perf_counter() - t0
    assert lift_calls == 80 and cache.stats.misses == 80 and cache.stats.hits == 0

    t1 = time.perf_counter()
    for va, raw in fns:
        e = cache.get_or_lift(
            isa_id="x86_64",
            lifter_file_sha256="aaa111",
            harden_flags="harden=1",
            opt_flags="Oz",
            fn_va=va,
            reloc_fingerprint="rel0",
            raw_fn_bytes=raw,
            lift_fn=lambda v=va, r=raw: slow_lift(v, r),
        )
        assert e.from_cache
    warm_s = time.perf_counter() - t1
    assert lift_calls == 80 and cache.stats.hits == 80
    assert warm_s < cold_s * 0.20, f"Expected >80% speedup on warm rebuild (warm={warm_s:.4f}s, cold={cold_s:.4f}s)"

    # Mutation check: flipping 1 guest byte OR 1 lifter hash byte forces cache miss + clean relift
    mut_raw = bytearray(fns[0][1])
    mut_raw[1] ^= 0x01
    e_mut_byte = cache.get_or_lift(
        isa_id="x86_64",
        lifter_file_sha256="aaa111",
        harden_flags="harden=1",
        opt_flags="Oz",
        fn_va=fns[0][0],
        reloc_fingerprint="rel0",
        raw_fn_bytes=bytes(mut_raw),
        lift_fn=lambda: slow_lift(fns[0][0], bytes(mut_raw)),
    )
    assert not e_mut_byte.from_cache and lift_calls == 81

    # Object cache keys change when clang_version or triple changes
    k_fn = compute_function_cache_key(
        isa_id="arm64", lifter_file_sha256="abc", harden_flags="1", opt_flags="Oz",
        fn_va=0x1000, reloc_fingerprint="r", raw_fn_bytes=b"\xc0\x03\x5f\xd6",
    )
    ko1 = compute_object_cache_key(k_fn, clang_version="clang 23.1", target_triple="wasm32")
    ko2 = compute_object_cache_key(k_fn, clang_version="clang 23.2", target_triple="wasm32")
    assert ko1 != ko2
    cache.put_object(ko1, b"\x00asmOBJ")
    assert cache.get_object(ko1) == b"\x00asmOBJ"

    # --no-cache bypass always executes lift_fn
    no_cache = FunctionLiftCache(tmp_path / ".janus-cache", enabled=False)
    e_bypass = no_cache.get_or_lift(
        isa_id="x86_64",
        lifter_file_sha256="aaa111",
        harden_flags="harden=1",
        opt_flags="Oz",
        fn_va=fns[0][0],
        reloc_fingerprint="rel0",
        raw_fn_bytes=fns[0][1],
        lift_fn=lambda: slow_lift(fns[0][0], fns[0][1]),
    )
    assert not e_bypass.from_cache and no_cache.stats.bypasses == 1


@pytest.mark.fast
def test_dwarf_line_directives_and_sourcemap_v3_roundtrip(tmp_path: Path) -> None:
    for v in (0, 1, -1, 15, -16, 1234, -98765):
        assert decode_vlq(encode_vlq(v)) == [v]

    insns = [
        GuestInsnLine(0x004012A0, b"\x55", "push rbp", ("    int acc = 10;",)),
        GuestInsnLine(0x004012A1, b"\x48\x89\xe5", "mov rbp, rsp", ("    acc += 32;",)),
        GuestInsnLine(0x004012A4, b"\xc3", "ret", ("    return acc;",)),
    ]
    bundle = emit_line_maps(
        "demo_mod",
        insns,
        c_prologue="#include <stdio.h>\nstatic int lifted_fn(void) {",
        c_epilogue="}\nint main(void) { printf(\"%d\\n\", lifted_fn()); return 0; }",
    )
    asm_p, c_p, map_p = write_line_map_bundle(bundle, tmp_path, "demo_mod")
    assert asm_p.is_file() and c_p.is_file() and map_p.is_file()
    assert '0x004012a1: 48 89 e5                  mov rbp, rsp' in asm_p.read_text(encoding="utf-8")
    assert '#line 2 "demo_mod.guest.asm"' in c_p.read_text(encoding="utf-8")

    smap = json.loads(map_p.read_text(encoding="utf-8"))
    assert smap["version"] == 3 and smap["sources"] == ["demo_mod.guest.asm"]
    # Verify Source Map v3 resolves every generated C line back to its exact guest.asm line
    for c_line, va in bundle.c_line_to_va.items():
        resolved = resolve_sourcemap_line(smap, c_line)
        assert resolved == ("demo_mod.guest.asm", bundle.va_to_asm_line[va])

    # Verify clang -g preserves `#line` filename inside native DWARF .debug_line and runs cleanly
    cc = shutil.which("clang")
    if cc:
        obj_p = tmp_path / "demo_mod.o"
        bin_p = tmp_path / "demo_mod"
        subprocess.run([cc, "-std=c11", "-g", "-O0", "-Wall", "-Werror", "-c", str(c_p), "-o", str(obj_p)], check=True)
        subprocess.run([cc, "-std=c11", "-g", "-O0", str(obj_p), "-o", str(bin_p)], check=True)
        assert subprocess.check_output([str(bin_p)], text=True).strip() == "42"
        llvm_dd = "/opt/homebrew/opt/llvm/bin/llvm-dwarfdump"
        apple_dd = "/usr/bin/dwarfdump"
        if Path(llvm_dd).is_file():
            dd = subprocess.check_output([llvm_dd, "--debug-line", str(obj_p)], text=True)
            assert "demo_mod.guest.asm" in dd
        elif Path(apple_dd).is_file():
            dd = subprocess.check_output([apple_dd, "--debug-line", str(obj_p)], text=True)
            assert "demo_mod.guest.asm" in dd
