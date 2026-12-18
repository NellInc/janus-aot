"""Sprint 89 verification suite for AVX-512, SVE2, RVV 1.0, VSX, MSA, and --strict-fp (T048-T051)."""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import pytest

from janus_aot.simd_lower import emit_simd_runtime_c, emit_strict_fp_runtime_c


@pytest.mark.fast
def test_5_modern_simd_isas_and_strict_fp_ubsan(tmp_path: Path) -> None:
    cc = shutil.which("clang")
    if not cc:
        pytest.skip("clang unavailable")

    c_code = emit_simd_runtime_c() + "\n" + emit_strict_fp_runtime_c() + r"""
#include <stdio.h>
#include <string.h>

static int test_avx512(void) {
    janus_avx512_state_t st;
    avx512_init(&st);
    /* k0 immutability */
    avx512_kwrite(&st, 0u, 0ULL);
    if (avx512_kread(&st, 0u) != ~0ULL) return -1;
    avx512_kwrite(&st, 1u, 0x00000000000000AAULL);
    avx512_kwrite(&st, 2u, 0x0000000000000055ULL);
    avx512_korq(&st, 3u, 1u, 2u);
    if (avx512_kread(&st, 3u) != 0xFFULL) return -2;

    /* vpternlogd 0xCA = (d ? a : b) with merge vs zero masking */
    uint32_t d[16], a[16], b[16];
    for (uint32_t i = 0; i < 16; ++i) { d[i] = 0xFFFF0000u; a[i] = 0x11112222u; b[i] = 0x33334444u; }
    __builtin_memcpy(st.zmm[0], d, 64u);
    __builtin_memcpy(st.zmm[1], a, 64u);
    __builtin_memcpy(st.zmm[2], b, 64u);
    avx512_kwrite(&st, 4u, 0x0005ULL); /* lanes 0 and 2 active */
    avx512_vpternlogd(&st, 0u, 1u, 2u, 0xCAu, 4u, 1); /* zero-mask */
    uint32_t out[16];
    __builtin_memcpy(out, st.zmm[0], 64u);
    if (out[0] != 0x11114444u || out[1] != 0u || out[2] != 0x11114444u) return -3;

    /* UTF-16LE ASCII -> UTF-8 transcoding via vpcompressb */
    uint8_t utf16[64] = {0};
    const char *msg = "JANUS512";
    for (uint32_t i = 0; i < 8u; ++i) utf16[2u * i] = (uint8_t)msg[i];
    __builtin_memcpy(st.zmm[5], utf16, 64u);
    avx512_kwrite(&st, 5u, 0x0000000000005555ULL); /* even bytes 0,2,4..14 */
    avx512_vpcompressb(&st, 6u, 5u, 5u, 1);
    uint8_t utf8[64];
    __builtin_memcpy(utf8, st.zmm[6], 64u);
    if (memcmp(utf8, "JANUS512", 8u) != 0 || utf8[8] != 0u) return -4;
    return 1;
}

static uint32_t run_sve_vla_sum(uint32_t vl_bytes, const uint32_t *arr, uint32_t n) {
    janus_sve_state_t st;
    sve_init(&st, vl_bytes);
    uint32_t acc = 0u;
    for (uint32_t i = 0u; i < n; i += sve_cntw(&st)) {
        uint32_t act = sve_whilelt_s32(&st, 0u, (int64_t)i, (int64_t)n);
        if (act == 0u) break;
        for (uint32_t l = 0u; l < act; ++l) {
            uint32_t v1 = arr[i + l];
            uint32_t v2 = 10u;
            __builtin_memcpy(st.z[1] + l * 4u, &v1, 4u);
            __builtin_memcpy(st.z[2] + l * 4u, &v2, 4u);
        }
        sve_add_u32(&st, 3u, 0u, 1u, 2u, 1);
        for (uint32_t l = 0u; l < act; ++l) {
            uint32_t v = 0u;
            __builtin_memcpy(&v, st.z[3] + l * 4u, 4u);
            acc += v;
        }
    }
    return acc;
}

static int test_sve2(void) {
    uint32_t data[23];
    for (uint32_t i = 0; i < 23; ++i) data[i] = i + 1u;
    uint32_t s16 = run_sve_vla_sum(16u, data, 23u);
    uint32_t s32 = run_sve_vla_sum(32u, data, 23u);
    uint32_t s64 = run_sve_vla_sum(64u, data, 23u);
    if (s16 != 506u || s32 != 506u || s64 != 506u) return -10;

    /* First-faulting ldff1w: lane > 0 OOB clears FFR without trapping; lane 0 OOB traps -11 */
    static uint8_t mem[8192];
    uint32_t sentinel = 0xAABBCCDDu;
    __builtin_memcpy(mem + 8184, &sentinel, 4u);
    janus_sve_state_t st;
    sve_init(&st, 16u);
    sve_whilelt_s32(&st, 0u, 0, 4);
    int rc_tail = sve_ldff1w(&st, 4u, 0u, mem, sizeof(mem), 8184ULL);
    if (rc_tail != 0 || !sve_pbit(st.ffr, 0u) || !sve_pbit(st.ffr, 4u) || sve_pbit(st.ffr, 8u)) return -11;
    int rc_lane0 = sve_ldff1w(&st, 4u, 0u, mem, sizeof(mem), 8192ULL);
    if (rc_lane0 != -11 || st.trap_code != -11) return -12;
    return 1;
}

static int test_rvv(void) {
    janus_rvv_state_t st;
    rvv_init(&st, 16u); /* VLEN = 128b */
    uint32_t vl = rvv_vsetvli(&st, 12u, 16u, 2, 1, 0u, 0u); /* LMUL=2 -> vlmax=16 */
    if (vl != 12u) return -20;
    for (uint32_t i = 0; i < 12u; ++i) {
        uint16_t a = (uint16_t)(50000u + i);
        uint16_t b = 20000u;
        uint32_t r2 = 2u + (i / 8u), r1 = 4u + (i / 8u);
        __builtin_memcpy(st.v[r2] + (i % 8u) * 2u, &a, 2u);
        __builtin_memcpy(st.v[r1] + (i % 8u) * 2u, &b, 2u);
    }
    st.v[0][0] = 0xFFu; st.v[0][1] = 0x0Fu;
    st.vstart = 2u; /* resume mid-vector */
    rvv_vwaddu_vv_16_to_32(&st, 8u, 2u, 4u, 0);
    uint32_t lane0 = 0u, lane2 = 0u, lane11 = 0u;
    __builtin_memcpy(&lane0, st.v[8] + 0u, 4u);
    __builtin_memcpy(&lane2, st.v[8] + 8u, 4u);
    __builtin_memcpy(&lane11, st.v[10] + 12u, 4u);
    if (lane0 != 0u || lane2 != 70002u || lane11 != 70011u || st.vstart != 0u) return -21;

    rvv_vsaddu_vv_u16(&st, 12u, 2u, 4u, 1);
    uint16_t sat0 = 0u;
    __builtin_memcpy(&sat0, st.v[12], 2u);
    if (sat0 != 0xFFFFu || st.vxsat != 1u) return -22;
    return 1;
}

static int test_vsx_and_msa(void) {
    for (int be = 0; be <= 1; ++be) {
        janus_vsx_state_t st;
        memset(&st, 0, sizeof(st));
        st.big_endian = be;
        for (uint32_t i = 0; i < 4u; ++i) {
            st.vsr[33].w[vsx_lane_w(&st, i)] = janus_f32_to_u32((float)(i + 1u));
            st.vsr[34].w[vsx_lane_w(&st, i)] = janus_f32_to_u32(2.0f);
            st.vsr[35].w[vsx_lane_w(&st, i)] = janus_f32_to_u32(10.0f);
        }
        vsx_vmaddfp(&st, 36u, 1u, 2u, 3u);
        if (janus_u32_to_f32(st.vsr[36].w[vsx_lane_w(&st, 3u)]) != 18.0f) return -30;
        vsx_xxsldwi(&st, 37u, 33u, 34u, 2u);
        if (janus_u32_to_f32(st.vsr[37].w[vsx_lane_w(&st, 0u)]) != 3.0f) return -31;
    }

    janus_msa_state_t msa;
    memset(&msa, 0, sizeof(msa));
    for (uint32_t i = 0; i < 16u; ++i) msa.w[1].b[i] = (uint8_t)(0xA0u + i);
    msa.w[0].b[0] = 3u;
    msa.w[0].b[1] = 0xC0u; /* out-of-range -> 0 */
    msa_vshf_b(&msa, 0u, 1u, 2u);
    if (msa.w[0].b[0] != 0xA3u || msa.w[0].b[1] != 0u) return -32;

    msa.w[3].h[0] = 3; msa.w[3].h[1] = -4;
    msa.w[4].h[0] = 10; msa.w[4].h[1] = 5;
    msa_dotp_s_w(&msa, 5u, 3u, 4u);
    if (msa.w[5].w[0] != 10) return -33;
    return 1;
}

static int test_strict_fp(void) {
    janus_fp_ctx_t ctx;
    janus_fp_ctx_init(&ctx);

    /* 1. Exact x87 FLDPI -> double */
    double pi64 = janus_ext80_to_f64(&ctx, janus_ext80_fldpi());
    if (janus_f64_to_u64(pi64) != 0x400921FB54442D18ULL) return -40;

    /* 2. 80-bit (PC=64) preserves 2^-60 added to 1.0, while PC=53 drops it */
    janus_ext80_t one = janus_ext80_from_f64(1.0);
    janus_ext80_t eps = janus_ext80_make(0, (uint16_t)(16383 - 60), 1ULL << 63); /* 2^-60 */
    ctx.precision_bits = JANUS_PC_64;
    janus_ext80_t s80 = janus_ext80_sub(&ctx, janus_ext80_add(&ctx, one, eps), one);
    if (s80.signExp != eps.signExp || s80.sig != eps.sig) return -41;

    ctx.precision_bits = JANUS_PC_53;
    janus_ext80_t s53 = janus_ext80_sub(&ctx, janus_ext80_add(&ctx, one, eps), one);
    if (!janus_ext80_is_zero(s53)) return -42;

    /* 3. Rounding-mode mutation check: 1.0 + 2^-60 under PC=53 RUP rounds UP to 1 + 2^-52 */
    ctx.rounding_mode = JANUS_RM_RUP;
    janus_ext80_t rup = janus_ext80_add(&ctx, one, eps);
    if (rup.sig == one.sig) return -43;

    /* 4. Signed zeros under RNE vs RDN */
    janus_ext80_t pz = janus_ext80_make(0, 0u, 0ULL);
    janus_ext80_t nz = janus_ext80_make(1, 0u, 0ULL);
    ctx.rounding_mode = JANUS_RM_RNE;
    if ((janus_ext80_add(&ctx, pz, nz).signExp >> 15) != 0u) return -44;
    ctx.rounding_mode = JANUS_RM_RDN;
    if ((janus_ext80_add(&ctx, pz, nz).signExp >> 15) != 1u) return -45;

    /* 5. sNaN quieting preserves payload and raises INVALID */
    ctx.exception_flags = 0u;
    janus_ext80_t snan = janus_ext80_make(0, 0x7FFFu, (1ULL << 63) | 0x123456ULL);
    janus_ext80_t qnan = janus_ext80_add(&ctx, snan, one);
    if ((ctx.exception_flags & JANUS_FP_EX_INVALID) == 0u) return -46;
    if ((qnan.sig & (1ULL << 62)) == 0u || (qnan.sig & 0xFFFFFFULL) != 0x123456ULL) return -47;
    return 1;
}

int main(void) {
    printf("%d %d %d %d %d\n", test_avx512(), test_sve2(), test_rvv(), test_vsx_and_msa(), test_strict_fp());
    return 0;
}
"""
    c_p = tmp_path / "simd_strictfp.c"
    b_p = tmp_path / "simd_strictfp"
    c_p.write_text(c_code, encoding="utf-8")
    subprocess.run(
        [
            cc, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            str(c_p), "-o", str(b_p),
        ],
        check=True,
    )
    vals = [int(x) for x in subprocess.check_output([str(b_p)], text=True).split()]
    assert vals == [1, 1, 1, 1, 1]
