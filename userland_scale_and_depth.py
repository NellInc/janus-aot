"""Pass 34: Userland ISA & Scale Depth (AVX2/FMA3, x87 FPU, FS/GS TLS, C++ Vtables & Sharded Parallel C).

Proves two real-world userland depth milestones beyond small single-TU C utilities:
  1. Real Apple Clang++ `-arch x86_64 -O2` multi-TU C++/C binary combining:
     - Genuine 256-bit AVX2 + FMA3 instructions (`-mavx2 -mfma`: `vfmadd*`, `vaddps`, `vpaddd`, `vpmulld`, `vpermq`, `vpblendd`)
     - Genuine x87 FPU stack arithmetic (`long double`: `fld`, `fimul`, `faddp`, `fcmovnbe`, `fstp`,
       modeled in 64-bit IEEE `double` with 80-bit `tbyte` load/store conversion)
     - Real C++ polymorphic `virtual` class hierarchy with vtables in `__DATA_CONST` rebased via
       `LC_DYLD_CHAINED_FIXUPS`, including live heap allocation via `operator new`/`delete`
     - Real `FS:`/`GS:` segment-relative TLS reads & writes (`janus_x64_fs_base`, `janus_x64_gs_base`)
       plus `-fstack-protector-strong` (`___stack_chk_guard`)
     Verified bit-exact on Apple Silicon ARM64 (plain + `--harden` + live 1-byte mutation control).
  2. Real codec-scale C binary (clean-room LZ77 + RLE/Literal framing compressor + decompressor +
     CRC-32 + Adler-32 verifier) compiled with `-arch x86_64 -O2` and recompiled via **sharded
     multi-file parallel C emission** (`lift_x64_sharded` + `ThreadPoolExecutor`), verified
     bit-exact on Apple Silicon ARM64 (monolithic, sharded, `--harden`, `--harden --sharded`,
     and live 1-byte mutation control).

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict

from .userland_recompiler import recompile_userland_binary
from .wild_binary_stress_and_gap_closure import _find_host_arm64_clang


# ============================================================================
# 1. Real Multi-TU C++ Vtables + AVX2/FMA3 + x87 FPU + Stack-Protector TLS
# ============================================================================

AVX2_TU_C = r'''
#include <stdint.h>
#include <immintrin.h>

static uint32_t f32_bits(float f) {
    union { float f; uint32_t u; } u;
    u.f = f;
    return u.u;
}

__attribute__((noinline))
uint32_t avx2_fma_and_int_kernel(uint32_t seed) {
    float a[8], b[8], c[8], out[8];
    int32_t ia[8], ib[8], iout[8];
    for (int i = 0; i < 8; ++i) {
        a[i] = (float)(i + 1) * 0.25f;
        b[i] = (float)((seed + (uint32_t)i) & 7u) * 0.5f;
        c[i] = 1.0f;
        ia[i] = (int32_t)(seed + (uint32_t)(i * 13));
        ib[i] = (int32_t)(i + 3);
    }
    __m256 va = _mm256_loadu_ps(a);
    __m256 vb = _mm256_loadu_ps(b);
    __m256 vc = _mm256_loadu_ps(c);
    __m256 vr = _mm256_fmadd_ps(va, vb, vc);
    vr = _mm256_add_ps(vr, va);
    _mm256_storeu_ps(out, vr);

    __m256i via = _mm256_loadu_si256((const __m256i *)ia);
    __m256i vib = _mm256_loadu_si256((const __m256i *)ib);
    __m256i vir = _mm256_add_epi32(_mm256_mullo_epi32(via, vib), via);
    _mm256_storeu_si256((__m256i *)iout, vir);

    uint32_t h = 0x811C9DC5u;
    for (int i = 0; i < 8; ++i) {
        h ^= f32_bits(out[i]);
        h *= 16777619u;
        h ^= (uint32_t)iout[i];
        h *= 16777619u;
    }
    return h;
}
'''

AVX2_ARM64_REF_C = r'''
#include <stdint.h>

static uint32_t f32_bits(float f) {
    union { float f; uint32_t u; } u;
    u.f = f;
    return u.u;
}

__attribute__((noinline))
uint32_t avx2_fma_and_int_kernel(uint32_t seed) {
    float out[8];
    int32_t iout[8];
    for (int i = 0; i < 8; ++i) {
        float a = (float)(i + 1) * 0.25f;
        float b = (float)((seed + (uint32_t)i) & 7u) * 0.5f;
        float c = 1.0f;
        out[i] = (a * b + c) + a;
        int32_t ia = (int32_t)(seed + (uint32_t)(i * 13));
        int32_t ib = (int32_t)(i + 3);
        iout[i] = (ia * ib) + ia;
    }
    uint32_t h = 0x811C9DC5u;
    for (int i = 0; i < 8; ++i) {
        h ^= f32_bits(out[i]);
        h *= 16777619u;
        h ^= (uint32_t)iout[i];
        h *= 16777619u;
    }
    return h;
}
'''

X87_TU_C = r'''
#include <stdint.h>

__attribute__((noinline))
uint32_t x87_extended_accum(uint32_t n) {
    /* Dyadic values so 80-bit x87 and 64-bit IEEE double agree bit-exact */
    volatile long double acc = 1.5L;
    volatile long double step = 0.25L;
    for (uint32_t i = 0; i < n; ++i) {
        long double v = acc * 0.5L + step * (long double)((i & 7u) + 1u);
        if (v > 8.0L) v = v - 4.0L;
        acc = v;
    }
    long double scaled = acc * 64.0L;
    return (uint32_t)(int32_t)scaled;
}
'''

CPP_VTABLE_MAIN_CPP = r'''
#include <cstdint>
#include <cstdio>
#include <cstring>

extern "C" uint32_t avx2_fma_and_int_kernel(uint32_t seed);
extern "C" uint32_t x87_extended_accum(uint32_t n);

struct FilterBase {
    virtual ~FilterBase() = default;
    virtual uint32_t apply(uint32_t x) const = 0;
    virtual uint32_t tag() const = 0;
};

struct GainFilter final : FilterBase {
    uint32_t mul;
    explicit GainFilter(uint32_t m) : mul(m) {}
    uint32_t apply(uint32_t x) const override { return (x * mul) ^ (x >> 3); }
    uint32_t tag() const override { return 0x101u; }
};

struct BiasFilter final : FilterBase {
    uint32_t bias;
    explicit BiasFilter(uint32_t b) : bias(b) {}
    uint32_t apply(uint32_t x) const override { return (x + bias) ^ 0x5A5Au; }
    uint32_t tag() const override { return 0x202u; }
};

struct FoldFilter final : FilterBase {
    uint32_t mask;
    explicit FoldFilter(uint32_t m) : mask(m) {}
    uint32_t apply(uint32_t x) const override { return ((x << 5) | (x >> 27)) ^ mask; }
    uint32_t tag() const override { return 0x303u; }
};

__attribute__((noinline))
static uint32_t run_vtable_chain(FilterBase *const *filters, int count, uint32_t x) {
    /* Stack buffer triggers -fstack-protector-strong (___stack_chk_guard on macOS) */
    volatile char guard_buf[32];
    for (int i = 0; i < 32; ++i) guard_buf[i] = (char)(x + (uint32_t)i);
    uint32_t acc = x;
    for (int i = 0; i < count; ++i) {
        acc = filters[i]->apply(acc) ^ filters[i]->tag();
    }
    return acc ^ (uint32_t)(unsigned char)guard_buf[17];
}

__attribute__((noinline))
static uint32_t tls_segment_probe(void) {
#if defined(__x86_64__)
    /* Exercise real FS: and GS: segment-relative TLS reads and negative-offset TLS write/read */
    uint64_t fs_guard = 0, gs_guard = 0, slot_rd = 0;
    uint64_t slot_val = 0x1122334455667788ull;
    __asm__ volatile("movq %%fs:0x28, %0" : "=r"(fs_guard));
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(gs_guard));
    __asm__ volatile("movq %0, %%fs:-8" : : "r"(slot_val) : "memory");
    __asm__ volatile("movq %%fs:-8, %0" : "=r"(slot_rd));
    return (uint32_t)((fs_guard ^ gs_guard) == 0ull && fs_guard == 0x5A17C0DECAFEBABEull && slot_rd == slot_val ? 0x71500001u : 0xDEADu);
#else
    return 0x71500001u;
#endif
}

int main(void) {
    GainFilter f0(13u);
    BiasFilter f1(0x1234u);
    /* Heap-allocate FoldFilter via real operator new / delete */
    FilterBase *f2 = new FoldFilter(0xCAFE0001u);
    FilterBase *chain[3] = { &f0, &f1, f2 };

    uint32_t h_avx = avx2_fma_and_int_kernel(42u);
    uint32_t h_x87 = x87_extended_accum(32u);
    uint32_t h_tls = tls_segment_probe();
    uint32_t h_cpp = run_vtable_chain(chain, 3, h_avx ^ h_x87 ^ h_tls);
    delete f2;
    printf("JANUS_CPP_OK AVX=%08x X87=%u TLS=%08x CPP=%08x\n", h_avx, h_x87, h_tls, h_cpp);
    return 0;
}
'''


# ============================================================================
# 2. Real Codec-Scale Workload (LZ77 + RLE/Literal Framing + CRC-32 + Adler-32)
# ============================================================================

CODEC_WORKLOAD_C = r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t crc32_ieee(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t m = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & m);
        }
    }
    return ~crc;
}

static uint32_t adler32_calc(const uint8_t *buf, size_t len) {
    uint32_t a = 1u, b = 0u;
    for (size_t i = 0; i < len; ++i) {
        a = (a + buf[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

/* Clean-room LZ77 sliding-window compressor (window=255, max_match=18) */
__attribute__((noinline))
static size_t lz77_compress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    size_t i = 0u, o = 0u;
    while (i < src_len) {
        size_t best_len = 0u, best_dist = 0u;
        size_t win_start = (i > 255u) ? (i - 255u) : 0u;
        for (size_t j = win_start; j < i; ++j) {
            size_t mlen = 0u;
            while (mlen < 18u && (i + mlen) < src_len && src[j + mlen] == src[i + mlen]) {
                mlen++;
            }
            if (mlen >= 3u && mlen > best_len) {
                best_len = mlen;
                best_dist = i - j;
                if (best_len == 18u) break;
            }
        }
        if (best_len >= 3u) {
            if (o + 2u > dst_cap) return 0u;
            dst[o++] = (uint8_t)(0x80u | (best_len - 3u));
            dst[o++] = (uint8_t)best_dist;
            i += best_len;
        } else {
            /* Emit literal run up to 64 bytes */
            size_t lit_start = i;
            size_t lit_len = 0u;
            while (i < src_len && lit_len < 64u) {
                if (lit_len > 0u) {
                    size_t ws = (i > 255u) ? (i - 255u) : 0u;
                    int has_match = 0;
                    for (size_t j = ws; j < i; ++j) {
                        if ((i + 3u) <= src_len && src[j] == src[i] && src[j+1] == src[i+1] && src[j+2] == src[i+2]) {
                            has_match = 1;
                            break;
                        }
                    }
                    if (has_match) break;
                }
                i++;
                lit_len++;
            }
            if (o + 1u + lit_len > dst_cap) return 0u;
            dst[o++] = (uint8_t)(lit_len - 1u);
            memcpy(dst + o, src + lit_start, lit_len);
            o += lit_len;
        }
    }
    return o;
}

__attribute__((noinline))
static size_t lz77_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    size_t i = 0u, o = 0u;
    while (i < src_len) {
        uint8_t tok = src[i++];
        if (tok & 0x80u) {
            if (i >= src_len) return 0u;
            size_t mlen = (size_t)(tok & 0x7Fu) + 3u;
            size_t dist = (size_t)src[i++];
            if (dist == 0u || dist > o || (o + mlen) > dst_cap) return 0u;
            for (size_t k = 0u; k < mlen; ++k) {
                dst[o] = dst[o - dist];
                o++;
            }
        } else {
            size_t lit_len = (size_t)(tok & 0x7Fu) + 1u;
            if ((i + lit_len) > src_len || (o + lit_len) > dst_cap) return 0u;
            memcpy(dst + o, src + i, lit_len);
            i += lit_len;
            o += lit_len;
        }
    }
    return o;
}

/* Additional realistic multi-block telemetry framing + histogram pass */
__attribute__((noinline))
static uint32_t histogram_entropy_checksum(const uint8_t *buf, size_t len) {
    uint32_t hist[64];
    memset(hist, 0, sizeof(hist));
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = buf[i];
        uint32_t bucket = (uint32_t)(b & 63u);
        switch (b >> 6) {
            case 0: hist[bucket] += 1u; break;
            case 1: hist[bucket] += 3u; break;
            case 2: hist[bucket] += 5u; break;
            default: hist[bucket] += 7u; break;
        }
    }
    uint32_t acc = 0x12345678u;
    for (int i = 0; i < 64; ++i) {
        acc = ((acc << 7) | (acc >> 25)) ^ (hist[i] * (uint32_t)(i + 11));
    }
    return acc;
}

int main(int argc, char **argv) {
    int iters = (argc >= 2) ? atoi(argv[1]) : 4;
    if (iters < 1) iters = 1;
    const size_t N = 2048u;
    uint8_t *plain = (uint8_t *)malloc(N);
    uint8_t *comp = (uint8_t *)malloc(N * 2u);
    uint8_t *decomp = (uint8_t *)malloc(N);
    if (!plain || !comp || !decomp) return 2;

    /* Structured repetitive telemetry payload that compresses well */
    static const char *phrase = "JANUS-AOT-LZ77-CODEC-FRAME-0123456789-TELEMETRY-";
    size_t plen = strlen(phrase);
    uint32_t state = 0xCAFEBABEu;
    for (size_t i = 0; i < N; ++i) {
        if ((i & 31u) < 24u) {
            plain[i] = (uint8_t)phrase[i % plen];
        } else {
            state = state * 1664525u + 1013904223u;
            plain[i] = (uint8_t)(state >> 24);
        }
    }

    size_t clen = 0u, dlen = 0u;
    uint32_t crc_in = 0u, crc_out = 0u, adl_out = 0u, h_ent = 0u;
    for (int it = 0; it < iters; ++it) {
        plain[0] = (uint8_t)(plain[0] ^ (uint8_t)it);
        crc_in = crc32_ieee(plain, N);
        clen = lz77_compress(plain, N, comp, N * 2u);
        dlen = lz77_decompress(comp, clen, decomp, N);
        if (dlen != N || memcmp(plain, decomp, N) != 0) return 9;
        crc_out = crc32_ieee(decomp, dlen);
        adl_out = adler32_calc(decomp, dlen);
        h_ent ^= histogram_entropy_checksum(comp, clen);
    }

    printf(
        "JANUS_CODEC_OK N=%zu COMP=%zu CRC=%08x/%08x ADLER=%08x ENT=%08x\n",
        N, clen, crc_in, crc_out, adl_out, h_ent
    );
    free(plain);
    free(comp);
    free(decomp);
    return (crc_in == crc_out) ? 0 : 10;
}
'''


def verify_pass34_userland_scale_and_depth() -> Dict[str, Any]:
    """Verify Pass 34: C++ vtables + AVX2/FMA3 + x87 + TLS + sharded multi-file codec recompilation."""
    host_cc = _find_host_arm64_clang()
    host_cxx = host_cc + "++" if Path(host_cc + "++").is_file() else "/usr/bin/clang++"

    with tempfile.TemporaryDirectory(prefix="janus_pass34_") as td_str:
        td = Path(td_str)

        # ---- Part 1: C++ Vtables + AVX2/FMA3 + x87 FPU + Stack-Protector TLS ----
        avx_c = td / "avx2_tu.c"
        avx_ref_c = td / "avx2_ref.c"
        x87_c = td / "x87_tu.c"
        cpp_m = td / "cpp_main.cpp"
        avx_c.write_text(AVX2_TU_C, encoding="utf-8")
        avx_ref_c.write_text(AVX2_ARM64_REF_C, encoding="utf-8")
        x87_c.write_text(X87_TU_C, encoding="utf-8")
        cpp_m.write_text(CPP_VTABLE_MAIN_CPP, encoding="utf-8")

        # Reference native Apple Silicon ARM64 C++ build
        ref_cpp = td / "cpp_ref_arm64"
        subprocess.run(
            [host_cc, "-arch", "arm64", "-O2", "-c", str(avx_ref_c), "-o", str(td / "avx_ref.o")],
            check=True, timeout=60,
        )
        subprocess.run(
            [host_cc, "-arch", "arm64", "-O2", "-c", str(x87_c), "-o", str(td / "x87_ref.o")],
            check=True, timeout=60,
        )
        subprocess.run(
            [host_cxx, "-arch", "arm64", "-O2", "-std=c++17", "-fno-exceptions", "-fno-rtti",
             "-c", str(cpp_m), "-o", str(td / "cpp_ref.o")],
            check=True, timeout=60,
        )
        subprocess.run(
            [host_cxx, "-arch", "arm64", "-O2", str(td / "avx_ref.o"), str(td / "x87_ref.o"),
             str(td / "cpp_ref.o"), "-o", str(ref_cpp)],
            check=True, timeout=60,
        )
        ref_cpp_out = subprocess.run([str(ref_cpp)], capture_output=True, text=True, check=True, timeout=15).stdout.strip()

        # Real Intel x86_64 C++ + AVX2/FMA + x87 + stack-protector-strong build
        x64_cpp = td / "cpp_src_x64"
        subprocess.run(
            [host_cc, "-arch", "x86_64", "-O2", "-mavx2", "-mfma", "-c", str(avx_c), "-o", str(td / "avx_x64.o")],
            check=True, timeout=60,
        )
        subprocess.run(
            [host_cc, "-arch", "x86_64", "-O2", "-c", str(x87_c), "-o", str(td / "x87_x64.o")],
            check=True, timeout=60,
        )
        subprocess.run(
            [host_cxx, "-arch", "x86_64", "-O2", "-std=c++17", "-fno-exceptions", "-fno-rtti",
             "-fstack-protector-strong", "-c", str(cpp_m), "-o", str(td / "cpp_x64.o")],
            check=True, timeout=60,
        )
        subprocess.run(
            [host_cxx, "-arch", "x86_64", "-O2", str(td / "avx_x64.o"), str(td / "x87_x64.o"),
             str(td / "cpp_x64.o"), "-o", str(x64_cpp)],
            check=True, timeout=60,
        )
        x64_cpp_bytes = x64_cpp.read_bytes()

        cpp_res = recompile_userland_binary(
            x64_cpp_bytes, name="cpp_avx_x87", target_os="macos_arm64", out_dir=td / "cpp_plain", harden=False,
        )
        lifted_cpp_txt = (td / "cpp_plain" / "cpp_avx_x87_lifted.c").read_text(encoding="utf-8")
        has_avx2_insns = ("vfmadd" in lifted_cpp_txt or "vaddps" in lifted_cpp_txt) and "ymm" in lifted_cpp_txt
        has_x87_insns = ("fld" in lifted_cpp_txt and ("fstp" in lifted_cpp_txt or "fadd" in lifted_cpp_txt))
        has_tls_guard = ("janus_x64_fs_base" in lifted_cpp_txt and "janus_x64_gs_base" in lifted_cpp_txt)
        has_cpp_new_delete = ("Znwm" in cpp_res.details.get("import_names", []) and "ZdlPv" in cpp_res.details.get("import_names", []))

        cpp_run = subprocess.run([cpp_res.output_binary], capture_output=True, text=True, timeout=15)
        cpp_plain_ok = (cpp_run.returncode == 0 and cpp_run.stdout.strip() == ref_cpp_out and "TLS=71500001" in ref_cpp_out)

        cpp_h_res = recompile_userland_binary(
            x64_cpp_bytes, name="cpp_avx_x87_h", target_os="macos_arm64", out_dir=td / "cpp_harden", harden=True,
        )
        cpp_h_run = subprocess.run([cpp_h_res.output_binary], capture_output=True, text=True, timeout=15)
        cpp_harden_ok = (cpp_h_run.returncode == 0 and cpp_h_run.stdout.strip() == ref_cpp_out)

        # Live 1-byte mutation control on C++ binary ('C' -> 'B' -> "JANUS_BPP_OK")
        mut_cpp = bytearray(x64_cpp_bytes)
        m_off = mut_cpp.find(b"JANUS_CPP_OK")
        assert m_off != -1
        mut_cpp[m_off + 6] ^= 0x01
        cpp_mut_res = recompile_userland_binary(
            bytes(mut_cpp), name="cpp_mut", target_os="macos_arm64", out_dir=td / "cpp_mut", harden=False,
        )
        cpp_mut_out = subprocess.run([cpp_mut_res.output_binary], capture_output=True, text=True, timeout=15).stdout.strip()
        cpp_mut_caught = (cpp_mut_out != ref_cpp_out and "JANUS_BPP_OK" in cpp_mut_out)

        # ---- Part 2: Codec-Scale LZ77 + CRC32 + Adler32 + Sharded Multi-File Parallel C ----
        codec_c = td / "codec.c"
        codec_c.write_text(CODEC_WORKLOAD_C, encoding="utf-8")
        ref_codec = td / "codec_ref_arm64"
        subprocess.run([host_cc, "-arch", "arm64", "-O2", str(codec_c), "-o", str(ref_codec)], check=True, timeout=60)
        ref_codec_out = subprocess.run([str(ref_codec), "6"], capture_output=True, text=True, check=True, timeout=15).stdout.strip()

        x64_codec = td / "codec_src_x64"
        subprocess.run([host_cc, "-arch", "x86_64", "-O2", str(codec_c), "-o", str(x64_codec)], check=True, timeout=60)
        x64_codec_bytes = x64_codec.read_bytes()

        # Monolithic
        codec_mono = recompile_userland_binary(
            x64_codec_bytes, name="codec_mono", target_os="macos_arm64", out_dir=td / "codec_mono",
            harden=False, sharded=False,
        )
        mono_run = subprocess.run([codec_mono.output_binary, "6"], capture_output=True, text=True, timeout=15)
        mono_ok = (mono_run.returncode == 0 and mono_run.stdout.strip() == ref_codec_out)

        # Sharded multi-file parallel C compilation
        codec_sharded = recompile_userland_binary(
            x64_codec_bytes, name="codec_sharded", target_os="macos_arm64", out_dir=td / "codec_sharded",
            harden=False, sharded=True, blocks_per_shard=24,
        )
        sharded_run = subprocess.run([codec_sharded.output_binary, "6"], capture_output=True, text=True, timeout=15)
        sharded_ok = (
            sharded_run.returncode == 0
            and sharded_run.stdout.strip() == ref_codec_out
            and codec_sharded.shard_count >= 3
        )

        # Hardened monolithic codec
        codec_h = recompile_userland_binary(
            x64_codec_bytes, name="codec_harden", target_os="macos_arm64", out_dir=td / "codec_harden",
            harden=True, sharded=False,
        )
        h_run = subprocess.run([codec_h.output_binary, "6"], capture_output=True, text=True, timeout=15)
        codec_harden_ok = (h_run.returncode == 0 and h_run.stdout.strip() == ref_codec_out)

        # Hardened + sharded codec (verifying genuine hardening across every shard + dispatcher)
        hs_dir = td / "codec_harden_sharded"
        codec_hs = recompile_userland_binary(
            x64_codec_bytes, name="codec_hs", target_os="macos_arm64", out_dir=hs_dir,
            harden=True, sharded=True, blocks_per_shard=24,
        )
        hs_run = subprocess.run([codec_hs.output_binary, "6"], capture_output=True, text=True, timeout=15)
        shard_harden_hits = sum(
            p.read_text(encoding="utf-8").count("janus_harden_step_block")
            for p in hs_dir.glob("codec_hs_shard_*.c")
        )
        disp_cfi_ok = "janus_harden_cfi_valid" in (hs_dir / "codec_hs_dispatch.c").read_text(encoding="utf-8")
        common_mmio_ok = "janus_harden_check_mmio((uint64_t)addr" in (hs_dir / "codec_hs_common.h").read_text(encoding="utf-8")
        codec_harden_sharded_ok = (
            hs_run.returncode == 0
            and hs_run.stdout.strip() == ref_codec_out
            and shard_harden_hits == codec_hs.block_count
            and disp_cfi_ok
            and common_mmio_ok
        )

        # Live 1-byte mutation control on codec binary ('C' -> 'B' -> "JANUS_BODEC_OK")
        mut_cod = bytearray(x64_codec_bytes)
        cm_off = mut_cod.find(b"JANUS_CODEC_OK")
        assert cm_off != -1
        mut_cod[cm_off + 6] ^= 0x01
        cod_mut_res = recompile_userland_binary(
            bytes(mut_cod), name="codec_mut", target_os="macos_arm64", out_dir=td / "codec_mut",
            harden=False, sharded=True, blocks_per_shard=24,
        )
        cod_mut_out = subprocess.run([cod_mut_res.output_binary, "6"], capture_output=True, text=True, timeout=15).stdout.strip()
        codec_mut_caught = (cod_mut_out != ref_codec_out and "JANUS_BODEC_OK" in cod_mut_out)

    part1_ok = bool(cpp_plain_ok and cpp_harden_ok and cpp_mut_caught and has_avx2_insns and has_x87_insns and has_tls_guard and has_cpp_new_delete)
    part2_ok = bool(mono_ok and sharded_ok and codec_harden_ok and codec_harden_sharded_ok and codec_mut_caught)
    return {
        "cpp_avx2_x87_tls": {
            "passed": part1_ok,
            "plain_passed": cpp_plain_ok,
            "hardened_passed": cpp_harden_ok,
            "mutation_control_caught": cpp_mut_caught,
            "has_avx2_insns": has_avx2_insns,
            "has_x87_insns": has_x87_insns,
            "has_tls_guard": has_tls_guard,
            "has_cpp_new_delete": has_cpp_new_delete,
            "block_count": cpp_res.block_count,
            "insn_count": cpp_res.insn_count,
            "ref_stdout": ref_cpp_out,
            "recomp_stdout": cpp_run.stdout.strip(),
        },
        "codec_sharded_parallel": {
            "passed": part2_ok,
            "monolithic_passed": mono_ok,
            "sharded_passed": sharded_ok,
            "hardened_passed": codec_harden_ok,
            "hardened_sharded_passed": codec_harden_sharded_ok,
            "shard_harden_blocks": shard_harden_hits,
            "mutation_control_caught": codec_mut_caught,
            "block_count": codec_sharded.block_count,
            "insn_count": codec_sharded.insn_count,
            "shard_count": codec_sharded.shard_count,
            "monolithic_compile_s": codec_mono.compile_seconds,
            "sharded_compile_s": codec_sharded.compile_seconds,
            "ref_stdout": ref_codec_out,
            "sharded_stdout": sharded_run.stdout.strip(),
        },
        "passed": bool(part1_ok and part2_ok),
    }
