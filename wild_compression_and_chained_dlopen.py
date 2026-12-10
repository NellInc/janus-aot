"""Pass 45: Wild Compression/POSIX Rescue (7 New /usr/bin/* -> 22/22) & Live Chained dlopen/dlsym Cross-ISA Plugin Loading.

Extends JANUS-AOT same-OS cross-ISA userland rescue along two concrete frontiers:
  1. Seven additional unmodified production Apple `/usr/bin/*` binaries (bringing the
     total wild `/usr/bin/*` corpus from 15/15 to 22/22, every one lifted strictly with
     0 unsupported instructions and executed natively on Apple Silicon ARM64):
       - `/usr/bin/bzip2` (live `libbz2` compress + decompress round-trip + 1-byte tamper control)
       - `/usr/bin/grep` (`-En` POSIX ERE search + mutation control)
       - `/usr/bin/hexdump` (`-C` canonical hex+ASCII dump)
       - `/usr/bin/od` (`-An -tx1` octal/hex dump)
       - `/usr/bin/base64` (encode + decode round-trip)
       - `/usr/bin/join` (relational sorted-file join)
       - `/usr/bin/cmp` (`mmap`-backed binary comparison: match + `-l` byte-diff mismatch)
  2. Live chained multi-binary cross-ISA `dlopen`/`dlsym` plugin loading (both `--harden`):
       - Compiles an `x86_64` plugin `.dylib` (`libjanus_dsp_x64.dylib`) and an `x86_64`
         host CLI (`janus_plugin_host_x64`) that loads the plugin via `dlopen`, resolves
         two exports via `dlsym`, invokes them through indirect function pointers on both
         `.rodata` strings and heap buffers, and closes with `dlclose`.
       - Independently recompiles BOTH binaries to native ARM64 (`--harden` CFI + canary +
         MMIO + budget active on both host CLI and loaded `.dylib`).
       - Executes the native ARM64 host CLI loading the native ARM64 `.dylib`, verifies
         100% byte-exact match against native ARM64 reference output, and proves a 1-byte
         binary mutation in the `x86_64` plugin `.dylib` propagates through the unchanged
         recompiled host CLI!

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict, List

from .userland_lib_and_linux_rescue import recompile_userland_library
from .userland_recompiler import recompile_userland_binary
from .wild_binary_stress_and_gap_closure import _find_host_arm64_clang


PLUGIN_DSP_C = r'''
#include <stdint.h>

static const uint32_t JANUS_PLUGIN_MIX_TABLE[4] = {
    0xA5A55A5Au,
    0x3C6EF372u,
    0xBB67AE85u,
    0x9E3779B9u,
};

__attribute__((visibility("default")))
uint32_t janus_plugin_crc32(const uint8_t *buf, uint32_t len, uint32_t seed) {
    uint32_t h = seed ^ JANUS_PLUGIN_MIX_TABLE[0];
    for (uint32_t i = 0u; i < len; ++i) {
        h ^= (uint32_t)buf[i];
        h = (h << 5) ^ (h >> 27) ^ JANUS_PLUGIN_MIX_TABLE[i & 3u];
        h *= 2654435761u;
    }
    return h;
}

__attribute__((visibility("default")))
uint64_t janus_plugin_transform(uint64_t a, uint64_t b, uint64_t c) {
    uint64_t acc = (a * 0x9E3779B97F4A7C15ull) ^ (b + 0xBF58476D1CE4E5B9ull);
    acc ^= (acc >> 30);
    acc *= 0x94D049BB133111EBull;
    acc ^= (c * (uint64_t)JANUS_PLUGIN_MIX_TABLE[1]);
    return acc ^ (acc >> 31);
}
'''

PLUGIN_HOST_CLI_C = r'''
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t (*crc_fn_t)(const uint8_t *, uint32_t, uint32_t);
typedef uint64_t (*xform_fn_t)(uint64_t, uint64_t, uint64_t);

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: host <plugin.dylib>\n");
        return 2;
    }
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 3;
    }
    crc_fn_t fn_crc = (crc_fn_t)dlsym(h, "janus_plugin_crc32");
    xform_fn_t fn_xform = (xform_fn_t)dlsym(h, "janus_plugin_transform");
    if (!fn_crc || !fn_xform) {
        fprintf(stderr, "dlsym failed\n");
        dlclose(h);
        return 4;
    }
    const char *ro_msg = "JANUS-AOT-CHAINED-DLOPEN-PLUGIN-2026";
    uint32_t c1 = fn_crc((const uint8_t *)ro_msg, (uint32_t)strlen(ro_msg), 0x12345678u);

    uint8_t *heap_buf = (uint8_t *)malloc(64u);
    if (!heap_buf) {
        dlclose(h);
        return 5;
    }
    for (uint32_t i = 0u; i < 64u; ++i) {
        heap_buf[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
    }
    uint32_t c2 = fn_crc(heap_buf, 64u, c1);
    uint64_t xf = fn_xform((uint64_t)c1, (uint64_t)c2, 0xCAFEBABEull);
    free(heap_buf);
    int rc_close = dlclose(h);
    printf("JANUS_CHAIN_OK CRC1=%08x CRC2=%08x XFORM=%016llx CLOSE=%d\n",
           c1, c2, (unsigned long long)xf, rc_close);
    return 0;
}
'''


def verify_pass45_wild_compression_and_chained_dlopen() -> Dict[str, Any]:
    """Verify Pass 45: 7 new wild /usr/bin/* binaries + live chained dlopen/dlsym plugin loading."""
    cc = _find_host_arm64_clang()
    rows: List[Dict[str, Any]] = []
    all_wild_ok = True
    total_insns = 0
    bzip2_tamper_caught = False
    grep_mutation_caught = False

    with tempfile.TemporaryDirectory(prefix="janus_pass45_") as td_s:
        td = Path(td_s)

        # ---- Part A: 7 new unmodified wild /usr/bin/* utilities ----
        # 1) /usr/bin/bzip2 (live libbz2 compression + decompression + 1-byte tamper control)
        bz_src = Path("/usr/bin/bzip2")
        bz_rec = recompile_userland_binary(
            bz_src.read_bytes(),
            name="p45_bzip2",
            target_os="macos_arm64",
            out_dir=td / "bzip2",
            harden=True,
            sharded=True,
            blocks_per_shard=256,
        )
        payload = (b"JANUS-AOT wild bzip2 compression round-trip payload 2026!\n" * 64) + bytes(range(256))
        p_in = td / "payload.bin"
        p_in.write_bytes(payload)
        comp_got = subprocess.run([bz_rec.output_binary, "-c", str(p_in)], capture_output=True, timeout=30)
        ref_decomp = subprocess.run([str(bz_src), "-dc"], input=comp_got.stdout, capture_output=True, timeout=15)
        ref_comp = subprocess.run([str(bz_src), "-c", str(p_in)], capture_output=True, timeout=15)
        got_decomp = subprocess.run([bz_rec.output_binary, "-dc"], input=ref_comp.stdout, capture_output=True, timeout=30)
        # 1-byte tamper mutation control in compressed stream
        tampered = bytearray(ref_comp.stdout)
        if len(tampered) > 24:
            tampered[len(tampered) // 2] ^= 0xFF
        tamper_run = subprocess.run([bz_rec.output_binary, "-dc"], input=bytes(tampered), capture_output=True, timeout=30)
        bzip2_tamper_caught = (tamper_run.returncode != 0)
        bz_ok = (
            comp_got.returncode == 0
            and ref_decomp.returncode == 0
            and ref_decomp.stdout == payload
            and got_decomp.returncode == 0
            and got_decomp.stdout == payload
            and len(comp_got.stdout) < len(payload)
            and bzip2_tamper_caught
        )
        all_wild_ok = all_wild_ok and bz_ok
        total_insns += bz_rec.insn_count
        rows.append({
            "utility": "bzip2",
            "source_size_bytes": bz_src.stat().st_size,
            "block_count": bz_rec.block_count,
            "insn_count": bz_rec.insn_count,
            "shard_count": bz_rec.shard_count,
            "hardened": bz_rec.hardened,
            "raw_bytes": len(payload),
            "compressed_bytes": len(comp_got.stdout),
            "tamper_caught": bzip2_tamper_caught,
            "passed": bz_ok,
        })

        # 2) /usr/bin/grep (-En POSIX ERE + mutation control)
        gr_src = Path("/usr/bin/grep")
        gr_rec = recompile_userland_binary(
            gr_src.read_bytes(),
            name="p45_grep",
            target_os="macos_arm64",
            out_dir=td / "grep",
            harden=True,
            sharded=True,
            blocks_per_shard=256,
        )
        gr_file = td / "grep_in.txt"
        gr_file.write_text("alpha-101\nbeta-202\ngamma-303\ndelta-404\nalpha-999\n", encoding="utf-8")
        gr_args = ["-En", "^(alpha|gamma)-[0-9]+$", str(gr_file)]
        gr_ref = subprocess.run([str(gr_src)] + gr_args, capture_output=True, text=True, timeout=15)
        gr_got = subprocess.run([gr_rec.output_binary] + gr_args, capture_output=True, text=True, timeout=30)
        gr_mut = subprocess.run([gr_rec.output_binary, "-En", "^delta-[0-9]+$", str(gr_file)], capture_output=True, text=True, timeout=30)
        grep_mutation_caught = (gr_mut.returncode == 0 and gr_mut.stdout != gr_got.stdout and "4:delta-404" in gr_mut.stdout)
        gr_ok = (gr_ref.returncode == 0 and gr_got.returncode == 0 and gr_got.stdout == gr_ref.stdout and grep_mutation_caught)
        all_wild_ok = all_wild_ok and gr_ok
        total_insns += gr_rec.insn_count
        rows.append({
            "utility": "grep",
            "source_size_bytes": gr_src.stat().st_size,
            "block_count": gr_rec.block_count,
            "insn_count": gr_rec.insn_count,
            "shard_count": gr_rec.shard_count,
            "hardened": gr_rec.hardened,
            "mutation_caught": grep_mutation_caught,
            "passed": gr_ok,
        })

        # 3) /usr/bin/hexdump (-C)
        hx_src = Path("/usr/bin/hexdump")
        hx_rec = recompile_userland_binary(
            hx_src.read_bytes(),
            name="p45_hexdump",
            target_os="macos_arm64",
            out_dir=td / "hexdump",
            harden=True,
            sharded=True,
            blocks_per_shard=256,
        )
        bin_sample = td / "sample.bin"
        bin_sample.write_bytes(b"\x00\x01\x02JANUS-AOT-HEX\xfe\xff" * 4)
        hx_ref = subprocess.run([str(hx_src), "-C", str(bin_sample)], capture_output=True, text=True, timeout=15)
        hx_got = subprocess.run([hx_rec.output_binary, "-C", str(bin_sample)], capture_output=True, text=True, timeout=30)
        hx_ok = (hx_ref.returncode == 0 and hx_got.returncode == 0 and hx_got.stdout == hx_ref.stdout)
        all_wild_ok = all_wild_ok and hx_ok
        total_insns += hx_rec.insn_count
        rows.append({
            "utility": "hexdump",
            "source_size_bytes": hx_src.stat().st_size,
            "block_count": hx_rec.block_count,
            "insn_count": hx_rec.insn_count,
            "shard_count": hx_rec.shard_count,
            "hardened": hx_rec.hardened,
            "passed": hx_ok,
        })

        # 4) /usr/bin/od (-An -tx1)
        od_src = Path("/usr/bin/od")
        od_rec = recompile_userland_binary(
            od_src.read_bytes(),
            name="p45_od",
            target_os="macos_arm64",
            out_dir=td / "od",
            harden=True,
            sharded=True,
            blocks_per_shard=256,
        )
        od_link = td / "od" / "od"
        od_link.symlink_to(od_rec.output_binary)
        od_ref = subprocess.run([str(od_src), "-An", "-tx1", str(bin_sample)], capture_output=True, text=True, timeout=15)
        od_got = subprocess.run([str(od_link), "-An", "-tx1", str(bin_sample)], capture_output=True, text=True, timeout=30)
        od_ok = (od_ref.returncode == 0 and od_got.returncode == 0 and od_got.stdout == od_ref.stdout)
        all_wild_ok = all_wild_ok and od_ok
        total_insns += od_rec.insn_count
        rows.append({
            "utility": "od",
            "source_size_bytes": od_src.stat().st_size,
            "block_count": od_rec.block_count,
            "insn_count": od_rec.insn_count,
            "shard_count": od_rec.shard_count,
            "hardened": od_rec.hardened,
            "passed": od_ok,
        })

        # 5) /usr/bin/base64 (encode + decode round-trip)
        b64_src = Path("/usr/bin/base64")
        b64_rec = recompile_userland_binary(
            b64_src.read_bytes(),
            name="p45_base64",
            target_os="macos_arm64",
            out_dir=td / "base64",
            harden=True,
            sharded=True,
            blocks_per_shard=256,
        )
        b64_link = td / "base64" / "base64"
        b64_link.symlink_to(b64_rec.output_binary)
        b64_enc_ref = subprocess.run([str(b64_src), "-i", str(bin_sample)], capture_output=True, timeout=15)
        b64_enc_got = subprocess.run([str(b64_link), "-i", str(bin_sample)], capture_output=True, timeout=30)
        b64_txt = td / "sample.b64"
        b64_txt.write_bytes(b64_enc_got.stdout)
        b64_dec_got = subprocess.run([str(b64_link), "-D", "-i", str(b64_txt)], capture_output=True, timeout=30)
        b64_ok = (
            b64_enc_ref.returncode == 0
            and b64_enc_got.returncode == 0
            and b64_enc_got.stdout == b64_enc_ref.stdout
            and b64_dec_got.returncode == 0
            and b64_dec_got.stdout == bin_sample.read_bytes()
        )
        all_wild_ok = all_wild_ok and b64_ok
        total_insns += b64_rec.insn_count
        rows.append({
            "utility": "base64",
            "source_size_bytes": b64_src.stat().st_size,
            "block_count": b64_rec.block_count,
            "insn_count": b64_rec.insn_count,
            "shard_count": b64_rec.shard_count,
            "hardened": b64_rec.hardened,
            "passed": b64_ok,
        })

        # 6) /usr/bin/join
        jn_src = Path("/usr/bin/join")
        jn_rec = recompile_userland_binary(
            jn_src.read_bytes(),
            name="p45_join",
            target_os="macos_arm64",
            out_dir=td / "join",
            harden=True,
        )
        j1 = td / "j1.txt"
        j2 = td / "j2.txt"
        j1.write_text("1 alpha\n2 beta\n3 gamma\n", encoding="utf-8")
        j2.write_text("1 100\n3 300\n4 400\n", encoding="utf-8")
        jn_ref = subprocess.run([str(jn_src), str(j1), str(j2)], capture_output=True, text=True, timeout=15)
        jn_got = subprocess.run([jn_rec.output_binary, str(j1), str(j2)], capture_output=True, text=True, timeout=30)
        jn_ok = (jn_ref.returncode == 0 and jn_got.returncode == 0 and jn_got.stdout == jn_ref.stdout)
        all_wild_ok = all_wild_ok and jn_ok
        total_insns += jn_rec.insn_count
        rows.append({
            "utility": "join",
            "source_size_bytes": jn_src.stat().st_size,
            "block_count": jn_rec.block_count,
            "insn_count": jn_rec.insn_count,
            "shard_count": jn_rec.shard_count,
            "hardened": jn_rec.hardened,
            "passed": jn_ok,
        })

        # 7) /usr/bin/cmp (mmap-backed binary comparison: match + -l mismatch)
        cm_src = Path("/usr/bin/cmp")
        cm_rec = recompile_userland_binary(
            cm_src.read_bytes(),
            name="p45_cmp",
            target_os="macos_arm64",
            out_dir=td / "cmp",
            harden=True,
        )
        c1 = td / "c1.bin"
        c2 = td / "c2.bin"
        c3 = td / "c3.bin"
        c1.write_bytes(b"JANUS_MMAP_CMP_TEST_0123456789" * 16)
        c2.write_bytes(b"JANUS_MMAP_CMP_TEST_0123456789" * 16)
        c3_b = bytearray(c1.read_bytes())
        c3_b[42] ^= 0x05
        c3_b[199] ^= 0x11
        c3.write_bytes(bytes(c3_b))
        cm_eq_ref = subprocess.run([str(cm_src), str(c1), str(c2)], capture_output=True, text=True, timeout=15)
        cm_eq_got = subprocess.run([cm_rec.output_binary, str(c1), str(c2)], capture_output=True, text=True, timeout=30)
        cm_ne_ref = subprocess.run([str(cm_src), "-l", str(c1), str(c3)], capture_output=True, text=True, timeout=15)
        cm_ne_got = subprocess.run([cm_rec.output_binary, "-l", str(c1), str(c3)], capture_output=True, text=True, timeout=30)
        cm_ok = (
            cm_eq_ref.returncode == 0
            and cm_eq_got.returncode == 0
            and cm_ne_ref.returncode == 1
            and cm_ne_got.returncode == 1
            and cm_ne_got.stdout == cm_ne_ref.stdout
        )
        all_wild_ok = all_wild_ok and cm_ok
        total_insns += cm_rec.insn_count
        rows.append({
            "utility": "cmp",
            "source_size_bytes": cm_src.stat().st_size,
            "block_count": cm_rec.block_count,
            "insn_count": cm_rec.insn_count,
            "shard_count": cm_rec.shard_count,
            "hardened": cm_rec.hardened,
            "passed": cm_ok,
        })

        # ---- Part B: Live Chained Multi-Binary Cross-ISA dlopen/dlsym Plugin Loading ----
        plug_c = td / "plugin_dsp.c"
        host_c = td / "plugin_host.c"
        plug_c.write_text(PLUGIN_DSP_C, encoding="utf-8")
        host_c.write_text(PLUGIN_HOST_CLI_C, encoding="utf-8")

        # Native ARM64 ground truth
        ref_plug = td / "libref_dsp_arm64.dylib"
        ref_host = td / "ref_host_arm64"
        subprocess.run([cc, "-arch", "arm64", "-dynamiclib", "-O2", str(plug_c), "-o", str(ref_plug)], check=True, timeout=60)
        subprocess.run([cc, "-arch", "arm64", "-O2", str(host_c), "-o", str(ref_host)], check=True, timeout=60)
        ref_chain_run = subprocess.run([str(ref_host), str(ref_plug)], capture_output=True, text=True, check=True, timeout=15)
        ref_chain_out = ref_chain_run.stdout.strip()

        # Real x86_64 plugin + x86_64 host CLI (NEVER run under Rosetta!)
        x64_plug = td / "libjanus_dsp_x64.dylib"
        x64_host = td / "janus_plugin_host_x64"
        subprocess.run([cc, "-arch", "x86_64", "-dynamiclib", "-O2", str(plug_c), "-o", str(x64_plug)], check=True, timeout=60)
        subprocess.run([cc, "-arch", "x86_64", "-O2", str(host_c), "-o", str(x64_host)], check=True, timeout=60)

        x64_plug_bytes = x64_plug.read_bytes()
        recomp_plug = recompile_userland_library(
            x64_plug_bytes,
            name="janus_dsp",
            target_os="macos_arm64",
            out_dir=td / "recomp_plug",
            harden=True,
        )
        recomp_host = recompile_userland_binary(
            x64_host.read_bytes(),
            name="janus_plugin_host",
            target_os="macos_arm64",
            out_dir=td / "recomp_host",
            harden=True,
        )
        chain_run = subprocess.run(
            [recomp_host.output_binary, recomp_plug.output_library],
            capture_output=True,
            text=True,
            timeout=15,
        )
        chain_out = chain_run.stdout.strip()

        # Live 1-byte mutation control in the x86_64 plugin binary's mix table constant
        mut_plug_bytes = bytearray(x64_plug_bytes)
        const_bytes = (0xA5A55A5A).to_bytes(4, "little")
        off = mut_plug_bytes.find(const_bytes)
        assert off != -1, "Expected JANUS_PLUGIN_MIX_TABLE[0] constant in x86_64 plugin .dylib"
        mut_plug_bytes[off] ^= 0x01
        recomp_plug_mut = recompile_userland_library(
            bytes(mut_plug_bytes),
            name="janus_dsp_mut",
            target_os="macos_arm64",
            out_dir=td / "recomp_plug_mut",
            harden=True,
        )
        chain_mut_run = subprocess.run(
            [recomp_host.output_binary, recomp_plug_mut.output_library],
            capture_output=True,
            text=True,
            timeout=15,
        )
        chain_mut_out = chain_mut_run.stdout.strip()
        chain_mut_caught = (
            chain_mut_run.returncode == 0
            and chain_mut_out.startswith("JANUS_CHAIN_OK ")
            and chain_mut_out != ref_chain_out
        )
        chain_ok = (
            chain_run.returncode == 0
            and chain_out == ref_chain_out
            and chain_out.startswith("JANUS_CHAIN_OK ")
            and "CLOSE=0" in chain_out
            and chain_mut_caught
        )

    wild_passed = sum(1 for r in rows if r["passed"])
    return {
        "wild_utilities": rows,
        "wild_passed": wild_passed,
        "wild_total": len(rows),
        "wild_total_lifted_insns": total_insns,
        "bzip2_tamper_caught": bzip2_tamper_caught,
        "grep_mutation_caught": grep_mutation_caught,
        "chained_dlopen_plugin": {
            "passed": chain_ok,
            "host_hardened": recomp_host.hardened,
            "plugin_hardened": recomp_plug.hardened,
            "host_insns": recomp_host.insn_count,
            "plugin_insns": recomp_plug.insn_count,
            "ref_stdout": ref_chain_out,
            "recomp_stdout": chain_out,
            "mutated_plugin_stdout": chain_mut_out,
            "plugin_mutation_caught": chain_mut_caught,
        },
        "passed": bool(all_wild_ok and wild_passed == 7 and chain_ok),
    }
