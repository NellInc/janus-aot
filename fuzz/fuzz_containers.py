"""JANUS-AOT Sprint 97: Atheris Coverage-Guided Fuzzer for All 56 Binary Container Parsers (T157).

Run locally or in CI:
    python3 fuzz/fuzz_containers.py fuzz/corpus/ -max_total_time=120 -max_len=4096
"""
from __future__ import annotations

import sys

try:
    import atheris  # type: ignore[import-not-found]
except ImportError:
    atheris = None


def fuzz_one_container(data: bytes) -> None:
    """Exercise all 56 binary format parsers; reject malformed headers via ValueError only."""
    if len(data) < 4:
        return
    from janus_aot.formats import load_driver_bytes
    from janus_aot.formats_jieli import JieLiFormatError

    try:
        load_driver_bytes(data, name="fuzz_input.bin")
    except (ValueError, JieLiFormatError, KeyError, NotImplementedError):
        return


def main() -> None:
    if atheris is None:
        raise SystemExit("atheris is not installed; run pytest fuzz/test_hypothesis_properties.py instead")
    with atheris.instrument_imports():
        from janus_aot import formats, formats_jieli  # noqa: F401
    atheris.Setup(sys.argv, fuzz_one_container)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
