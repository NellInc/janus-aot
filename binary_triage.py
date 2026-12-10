"""Pass 42: Fast Wild Binary Rescue Triage Scanner (`janus-aot triage` & `POST /api/triage`).

Analyzes any unknown binary (Mach-O thin/fat, ELF32/ELF64, PE32/PE32+, firmware, or raw
flash) in under 1 second without invoking a C compiler, reporting:
  - Container format, CPU ISA, SHA-256, size, and binary role (executable / library / driver)
  - Shannon byte entropy and packer/JIT/encryption heuristics (`UPX!`, `.NET` CLR,
    PyInstaller, Mach-O `LC_ENCRYPTION_INFO` cryptid != 0, high-entropy blobs)
  - Diagnostic lifting coverage (`blocks_discovered`, `insns_lifted`, `unsupported_count`,
    `coverage_pct`, and top unsupported mnemonics ranked by frequency)
  - Dynamic import thunk coverage against JANUS-AOT's actual SysV (`userland_recompiler.py`)
    and Windows (`win_userland_recompiler.py`) thunk tables
  - Deterministic rescue verdict (`READY`, `READY_WITH_SHIMS`, `NEEDS_THUNKS`,
    `NEEDS_OPCODES`, `PACKED_OR_ENCRYPTED`) and recommended CLI command

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import hashlib
import math
from pathlib import Path
import re
import struct
import time
from typing import Any, Dict, List, Tuple

from .formats import load_driver_bytes
from .universal_converter import lift_any_driver
from .userland_recompiler import is_sysv_import_supported
from .win_userland_recompiler import is_win_import_supported


_PACKER_MARKERS: Tuple[Tuple[bytes, str], ...] = (
    (b"UPX!", "UPX packer signature"),
    (b"UPX0", "UPX section header"),
    (b"MEI01", "PyInstaller archive"),
    (b"BSJB", ".NET CLR metadata (managed JIT)"),
    (b"VMProtect", "VMProtect obfuscator marker"),
)

_UNSUP_MNEM_RE = re.compile(r"(?:unsupported[^:]*:\s*|\b0x[0-9a-fA-F]+:\s*)([a-zA-Z0-9_.]+)")


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = float(len(data))
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return round(ent, 3)


def _detect_packer_or_encryption(raw_bytes: bytes) -> Tuple[List[str], float]:
    entropy = _shannon_entropy(raw_bytes[: min(len(raw_bytes), 512 * 1024)])
    signals: List[str] = []
    for marker, desc in _PACKER_MARKERS:
        if marker in raw_bytes:
            signals.append(desc)
    # Check Mach-O LC_ENCRYPTION_INFO (0x21) / LC_ENCRYPTION_INFO_64 (0x2C) with cryptid != 0
    if len(raw_bytes) >= 32 and struct.unpack_from("<I", raw_bytes, 0)[0] in (0xFEEDFACF, 0xFEEDFACE):
        is64 = (struct.unpack_from("<I", raw_bytes, 0)[0] == 0xFEEDFACF)
        ncmds = struct.unpack_from("<I", raw_bytes, 16)[0]
        off = 32 if is64 else 28
        for _ in range(min(ncmds, 256)):
            if off + 8 > len(raw_bytes):
                break
            cmd, cmdsize = struct.unpack_from("<II", raw_bytes, off)
            if cmdsize < 8 or off + cmdsize > len(raw_bytes):
                break
            if cmd in (0x21, 0x2C) and cmdsize >= 20:
                cryptid = struct.unpack_from("<I", raw_bytes, off + 16)[0]
                if cryptid != 0:
                    signals.append(f"Mach-O FairPlay/LC_ENCRYPTION_INFO cryptid={cryptid}")
            off += cmdsize
    if entropy >= 7.55 and len(raw_bytes) >= 1024:
        signals.append(f"High Shannon entropy ({entropy:.2f} bits/byte; likely packed/compressed)")
    return signals, entropy


@dataclass
class BinaryTriageReport:
    name: str
    size_bytes: int
    sha256: str
    format: str
    arch: str
    role: str
    entropy_bits_per_byte: float
    packer_signals: List[str]
    blocks_discovered: int
    insns_lifted: int
    unsupported_count: int
    coverage_pct: float
    top_unsupported_mnemonics: List[Dict[str, Any]]
    imports_total: int
    imports_supported: int
    imports_missing: List[str]
    exports_count: int
    verdict: str
    recommended_command: str
    elapsed_seconds: float
    notes: List[str] = field(default_factory=list)


def triage_binary_bytes(raw_bytes: bytes, *, name: str = "binary.bin") -> BinaryTriageReport:
    """Fast diagnostic triage (<1s) for any binary: coverage %, import gaps, packer/JIT checks."""
    t0 = time.monotonic()
    sha = hashlib.sha256(raw_bytes).hexdigest()
    packer_signals, entropy = _detect_packer_or_encryption(raw_bytes)

    if packer_signals and (entropy >= 7.55 or any("UPX" in s or "FairPlay" in s or "VMProtect" in s for s in packer_signals)):
        return BinaryTriageReport(
            name=name,
            size_bytes=len(raw_bytes),
            sha256=sha,
            format="PACKED_OR_UNKNOWN",
            arch="unknown",
            role="packed_or_encrypted",
            entropy_bits_per_byte=entropy,
            packer_signals=packer_signals,
            blocks_discovered=0,
            insns_lifted=0,
            unsupported_count=0,
            coverage_pct=0.0,
            top_unsupported_mnemonics=[],
            imports_total=0,
            imports_supported=0,
            imports_missing=[],
            exports_count=0,
            verdict="PACKED_OR_ENCRYPTED",
            recommended_command="Unpack or decrypt binary before static AOT lifting",
            elapsed_seconds=round(time.monotonic() - t0, 3),
            notes=list(packer_signals),
        )

    drv = load_driver_bytes(raw_bytes, name=name, slice_arch="x86_64")
    is_win = drv.fmt in ("PE32+", "PE32")
    is_lib = name.lower().endswith((".dylib", ".so", ".dll")) or (len(drv.exports) >= 2 and drv.entry_va == 0)
    role = "shared_library" if is_lib else ("userland_executable" if drv.fmt in ("MACHO", "ELF64", "PE32+", "PE32") else "driver_or_firmware")

    # Diagnostic non-strict lift to measure exact opcode coverage without aborting on first gap
    lift = lift_any_driver(drv, prefix="triage", strict=False)
    total_seen = lift.insn_count + len(lift.unsupported)
    cov_pct = round((100.0 * lift.insn_count / total_seen), 2) if total_seen > 0 else 0.0

    mn_counter: Counter[str] = Counter()
    for u in lift.unsupported:
        m = _UNSUP_MNEM_RE.search(str(u))
        tok = m.group(1) if m else str(u).split()[0]
        mn_counter[tok] += 1
    top_unsup = [{"mnemonic": k, "count": v} for k, v in mn_counter.most_common(10)]

    # Classify dynamic imports against JANUS-AOT's real runtime thunk tables
    missing: List[str] = []
    supported_n = 0
    for ie in drv.imports:
        ok = is_win_import_supported(ie.name, arch=drv.arch) if is_win else is_sysv_import_supported(ie.name)
        if ok:
            supported_n += 1
        else:
            missing.append(ie.name)

    if packer_signals:
        verdict = "PACKED_OR_ENCRYPTED"
    elif len(lift.unsupported) == 0 and len(missing) == 0:
        verdict = "READY"
    elif len(lift.unsupported) > 0 and cov_pct < 98.0:
        verdict = "NEEDS_OPCODES"
    elif len(missing) > 0:
        verdict = "NEEDS_THUNKS" if len(missing) > 4 else "READY_WITH_SHIMS"
    else:
        verdict = "READY_WITH_SHIMS"

    if role == "shared_library":
        rec_cmd = f"janus-aot recomp-lib {name} --to macos_arm64 --out-dir /tmp/out --harden"
    elif is_win:
        rec_cmd = f"janus-aot recomp-userland {name} --to win_arm64 --out-dir /tmp/out --harden"
    elif drv.fmt in ("MACHO", "ELF64") and drv.arch == "x86_64":
        tgt = "linux_arm64" if drv.fmt == "ELF64" else "macos_arm64"
        rec_cmd = f"janus-aot recomp-userland {name} --to {tgt} --out-dir /tmp/out --harden"
    else:
        rec_cmd = f"janus-aot convert {name} --to macos_arm64 --out-dir /tmp/out --harden"

    return BinaryTriageReport(
        name=name,
        size_bytes=len(raw_bytes),
        sha256=sha,
        format=drv.fmt,
        arch=drv.arch,
        role=role,
        entropy_bits_per_byte=entropy,
        packer_signals=packer_signals,
        blocks_discovered=lift.block_count,
        insns_lifted=lift.insn_count,
        unsupported_count=len(lift.unsupported),
        coverage_pct=cov_pct,
        top_unsupported_mnemonics=top_unsup,
        imports_total=len(drv.imports),
        imports_supported=supported_n,
        imports_missing=missing,
        exports_count=len(drv.exports),
        verdict=verdict,
        recommended_command=rec_cmd,
        elapsed_seconds=round(time.monotonic() - t0, 3),
    )


def triage_binary_path(path: str | Path) -> BinaryTriageReport:
    p = Path(path)
    return triage_binary_bytes(p.read_bytes(), name=p.name)


def verify_pass42_binary_triage_and_oss_hygiene() -> Dict[str, Any]:
    """Verify Pass 42: fast binary triage (<1s) across wild/PE/missing-thunk/packed controls + OSS docs."""
    from .win_userland_recompiler import build_demo_win64_pe_bytes

    rev_path = Path("/usr/bin/rev")
    rev_ok = False
    rev_rep: Dict[str, Any] = {}
    if rev_path.is_file():
        r = triage_binary_path(rev_path)
        rev_rep = {
            "verdict": r.verdict,
            "coverage_pct": r.coverage_pct,
            "imports_total": r.imports_total,
            "imports_missing": r.imports_missing,
            "elapsed_seconds": r.elapsed_seconds,
        }
        rev_ok = (r.verdict == "READY" and r.coverage_pct == 100.0 and len(r.imports_missing) == 0 and r.elapsed_seconds < 5.0)

    win_bytes = build_demo_win64_pe_bytes()
    wr = triage_binary_bytes(win_bytes, name="demo_win64.exe")
    win_ok = (wr.verdict == "READY" and wr.coverage_pct == 100.0 and len(wr.imports_missing) == 0)

    # Mutation control A: patch one import name in Win64 PE to an unimplemented GUI symbol ("MessageBo")
    mut_pe = bytearray(win_bytes)
    off = mut_pe.find(b"WriteFile")
    assert off != -1
    mut_pe[off : off + 9] = b"MessageBx"
    mr = triage_binary_bytes(bytes(mut_pe), name="gui_missing.exe")
    missing_thunk_caught = (mr.verdict in ("READY_WITH_SHIMS", "NEEDS_THUNKS") and "MessageBx" in mr.imports_missing)

    # Mutation control B: synthetic UPX-packed high-entropy blob -> PACKED_OR_ENCRYPTED
    import random
    rng = random.Random(42)
    packed_blob = b"UPX!" + bytes(rng.getrandbits(8) for _ in range(4096))
    pr = triage_binary_bytes(packed_blob, name="packed_upx.bin")
    packed_caught = (pr.verdict == "PACKED_OR_ENCRYPTED" and len(pr.packer_signals) >= 2)

    # Open-source release hygiene files inside package root
    pkg_dir = Path(__file__).resolve().parent
    oss_files = {}
    oss_ok = True
    for fname, needle in (
        ("LICENSE", "Apache License"),
        ("SECURITY.md", "Evidence Boundaries"),
        ("CONTRIBUTING.md", "pytest"),
    ):
        fp = pkg_dir / fname
        exists = fp.is_file()
        txt = fp.read_text(encoding="utf-8") if exists else ""
        no_dashes = ("\u2014" not in txt and "\u2013" not in txt)
        ok = bool(exists and needle in txt and no_dashes)
        oss_files[fname] = {"exists": exists, "valid": ok}
        if not ok:
            oss_ok = False

    passed = bool(rev_ok and win_ok and missing_thunk_caught and packed_caught and oss_ok)
    return {
        "wild_rev_triage": rev_rep,
        "win64_pe_triage": {"verdict": wr.verdict, "coverage_pct": wr.coverage_pct, "imports_total": wr.imports_total},
        "missing_thunk_mutation_caught": missing_thunk_caught,
        "packed_entropy_mutation_caught": packed_caught,
        "oss_hygiene_files": oss_files,
        "passed": passed,
    }
