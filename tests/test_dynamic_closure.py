"""Sprint 87 verification suite for transitive multi-module dynamic linking & GNU versioning (T038-T040)."""
from __future__ import annotations

from pathlib import Path
import shutil
import struct
import subprocess
import pytest

from janus_aot.linker_closure import (
    ExportedSymbol,
    ImportedSymbol,
    ModuleDescriptor,
    RelocationRecord,
    SymbolVersionError,
    build_dynamic_closure,
    decode_elf_relr_offsets,
    emit_static_module_registry_c,
    parse_macho_load_dependencies,
)


@pytest.mark.fast
def test_elf_relr_bitmap_and_macho_load_command_parsing() -> None:
    offsets = decode_elf_relr_offsets([0x2000, (0b1011 << 1) | 1], word_size=8)
    assert offsets == [0x2000, 0x2008, 0x2010, 0x2020]

    def lc_str(cmd: int, text: str) -> bytes:
        raw = text.encode("utf-8") + b"\x00"
        sz = (16 + len(raw) + 7) & ~7
        return struct.pack("<IIII", cmd, sz, 16, 0) + raw.ljust(sz - 16, b"\x00")

    cmds = lc_str(0x8000001C, "/opt/app/lib") + lc_str(0x0C, "@rpath/libplug.dylib")
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 2, len(cmds), 0, 0)
    needed, rpaths, reexp = parse_macho_load_dependencies(hdr + cmds)
    assert needed == ["@rpath/libplug.dylib"] and rpaths == ["/opt/app/lib"] and reexp == []


@pytest.mark.fast
def test_transitive_closure_weak_interposition_registry_and_version_mutation(tmp_path: Path) -> None:
    app_img = bytearray(64)
    foo_img = bytearray(64)
    bar_img = bytearray(64)
    struct.pack_into("<Q", bar_img, 0x20, 0xCAFEBABE12345678)

    root = ModuleDescriptor(
        name="app.elf",
        fmt="ELF",
        image_size=0x4000,
        raw_image=app_img,
        needed=["libfoo.so", "libc.so.6", "api-ms-win-crt-stdio-l1-1-0.dll"],
        exports=[ExportedSymbol("main", 0x100)],
        imports=[
            ImportedSymbol("foo_compute", slot_offset=0x08, required_version="FOO_1.0"),
            ImportedSymbol("bar_helper", slot_offset=0x10, required_version="BAR_2.0"),
        ],
        relocations=[RelocationRecord("COPY", offset=0x18, symbol="bar_global_const", size=8)],
    )
    libfoo = ModuleDescriptor(
        name="libfoo.so",
        fmt="ELF",
        image_size=0x4000,
        raw_image=foo_img,
        needed=["libbar.so"],
        exports=[
            ExportedSymbol("foo_compute", 0x240, version="FOO_1.0", is_default_ver=True),
            ExportedSymbol("hook_fn", 0x280, is_weak=False),
        ],
        relocations=[RelocationRecord("RELATIVE", offset=0x00, addend=0x240)],
    )
    libbar = ModuleDescriptor(
        name="libbar.so",
        fmt="ELF",
        image_size=0x4000,
        raw_image=bar_img,
        exports=[
            ExportedSymbol("bar_helper", 0x310, version="BAR_2.0", is_default_ver=True),
            ExportedSymbol("bar_global_const", 0x20, is_default_ver=True),
            ExportedSymbol("hook_fn", 0x390, is_weak=True),
        ],
    )
    repo = {"libfoo.so": libfoo, "libbar.so": libbar}
    plan = build_dynamic_closure(root, lambda name, _rpaths: repo.get(name))

    assert [m.base_va for m in plan.userland_modules] == [0x10000000, 0x20000000, 0x30000000]
    assert set(plan.host_bridged_libs) == {"libc.so.6", "ucrtbase.dll"}
    assert plan.global_symbol_vas["hook_fn"] == 0x20000280
    assert plan.userland_modules[0].resolved_plt_calls["foo_compute"] == ("fn_libfoo_foo_compute", 0x20000240)
    assert struct.unpack_from("<Q", plan.userland_modules[0].relocated_image, 0x18)[0] == 0xCAFEBABE12345678

    cc = shutil.which("clang")
    if cc:
        reg_c = emit_static_module_registry_c(plan) + """
#include <stdio.h>
int main(void) {
    uint64_t h = janus_dlopen_handle("libfoo.so");
    uint64_t sym = janus_dlsym_lookup(h, "foo_compute");
    uint64_t miss = janus_dlsym_lookup(h, "forged_nonexistent");
    printf("%llx %llx %llx\\n", (unsigned long long)h, (unsigned long long)sym, (unsigned long long)miss);
    return 0;
}
"""
        c_p = tmp_path / "dlreg.c"
        b_p = tmp_path / "dlreg"
        c_p.write_text(reg_c, encoding="utf-8")
        subprocess.run([cc, "-std=c99", "-Wall", "-Werror", "-fsanitize=address,undefined", str(c_p), "-o", str(b_p)], check=True)
        h_hex, s_hex, m_hex = subprocess.check_output([str(b_p)], text=True).split()
        assert (int(h_hex, 16), int(s_hex, 16), int(m_hex, 16)) == (0x20000000, 0x20000240, 0)

    mutated_root = ModuleDescriptor(
        name="app_bad_ver.elf",
        fmt="ELF",
        image_size=0x4000,
        raw_image=bytearray(64),
        needed=["libfoo.so"],
        imports=[ImportedSymbol("foo_compute", slot_offset=0x08, required_version="FOO_9.9")],
    )
    with pytest.raises(SymbolVersionError):
        build_dynamic_closure(mutated_root, lambda name, _rpaths: repo.get(name))
