"""JANUS-AOT Sprint 97: Atheris Coverage-Guided Fuzzer Across All 33 ISA Decoders (T157).

Selects target ISA via `data[0] % 33` across `janus_aot.catalog.ISAS` (including
2/4/6-byte Zhuhai JieLi `Pi32v2`), failing immediately on any unhandled `IndexError`,
`struct.error`, `KeyError`, or `RecursionError`.
"""
from __future__ import annotations

import sys

try:
    import atheris  # type: ignore[import-not-found]
except ImportError:
    atheris = None


def fuzz_one_decoder(data: bytes) -> None:
    if len(data) < 6:
        return
    from janus_aot.catalog import ISAS
    from janus_aot.formats import LoadedDriver, SectionSlice
    from janus_aot.lift_x86 import UnsupportedInstructionError
    from janus_aot.universal_converter import lift_any_driver

    isa = ISAS[data[0] % len(ISAS)]
    code = data[1:65]
    base_va = 0x00010000
    drv = LoadedDriver(
        name=f"fuzz_{isa.key}.bin",
        source_path="<fuzz>",
        sha256="0" * 64,
        raw_size=len(code),
        fmt="RAW_FUZZ",
        arch=isa.key,
        image_base=base_va,
        entry_va=base_va,
        image=bytearray(code),
        sections=[SectionSlice(".text", base_va, len(code), len(code), 0x60000020)],
        imports={},
        exports={},
    )
    try:
        lift_any_driver(drv, prefix="fz", strict=True)
    except (UnsupportedInstructionError, ValueError):
        return


def main() -> None:
    if atheris is None:
        raise SystemExit("atheris is not installed; run pytest fuzz/test_hypothesis_properties.py instead")
    with atheris.instrument_imports():
        from janus_aot import catalog, lift_pi32v2, universal_converter  # noqa: F401
    atheris.Setup(sys.argv, fuzz_one_decoder)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
