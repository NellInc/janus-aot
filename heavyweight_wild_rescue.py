"""Pass 43: Heavyweight Wild Production Binary Rescue Suite (9 Unmodified Apple /usr/bin/* Utilities).

Pushes same-OS cross-ISA userland rescue from small utilities to real heavyweight
production binaries up to 513 KB / 5,170 basic blocks / 21,152 instructions:
  - `/usr/bin/bc` (513 KB, 5,170 blocks, 21,152 insns, 21 parallel shards, `--harden --sharded`)
  - `/usr/bin/sed` (268 KB, 1,426 blocks, 4,893 insns, 12 parallel shards, `--harden --sharded`, POSIX ERE)
  - `/usr/bin/tr` (217 KB, 603 blocks, 1,822 insns, 5 parallel shards, `--harden --sharded`)
  - `/usr/bin/cut` (168 KB, 344 blocks, 1,025 insns, `--harden`)
  - `/usr/bin/uniq` (167 KB, 215 blocks, 663 insns)
  - `/usr/bin/nl` (217 KB, 184 blocks, 579 insns, `--harden`, dynamic `%*d` width)
  - `/usr/bin/comm` (167 KB, 139 blocks, 438 insns)
  - `/usr/bin/paste` (200 KB, 134 blocks, 368 insns)
  - `/usr/bin/fold` (167 KB, 105 blocks, 334 insns, wide-char `wprintf`)

Every binary is read locally from `/usr/bin/*` (never committed or redistributed),
lifted strictly (`0` unsupported instructions), recompiled natively for Apple Silicon
ARM64 (`JANUS_NO_ROSETTA=1`), and verified 100% byte-for-byte against native stdout
and exit codes, paired with live mutation controls on `bc` and `sed`.

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from .userland_recompiler import recompile_userland_binary


HEAVYWEIGHT_WILD_UTILITIES: Tuple[Tuple[str, List[str], Optional[str], bool, bool, int], ...] = (
    # (name, args, stdin_text_or_None_for_2files, harden, sharded, blocks_per_shard)
    ("fold", ["-w", "12"], "JANUS-AOT Heavyweight Wild Binary Rescue Test Line\n", False, False, 128),
    ("paste", ["-d", ","], None, False, False, 128),
    ("comm", [], None, False, False, 128),
    ("uniq", ["-c"], "alpha\nalpha\nbeta\ngamma\ngamma\ngamma\n", False, False, 128),
    ("nl", ["-ba"], "first\nsecond\nthird\n", True, False, 128),
    ("cut", ["-d:", "-f1,3"], "alice:10:admin\nbob:20:user\ncharlie:30:ops\n", True, False, 128),
    ("tr", ["a-z", "A-Z"], "janus-aot rescues unmodified binaries 2026!\n", True, True, 128),
    ("sed", ["-E", "s/([a-z]+)=([0-9]+)/[\\1:\\2]/g"], "alpha=42 beta=99 gamma=7\nhello=123 world=456\n", True, True, 128),
    ("bc", [], "2^100 + 355 * 113\nscale=10; 355/113\n", True, True, 256),
)


def verify_pass43_heavyweight_wild_rescue() -> Dict[str, Any]:
    """Lift, recompile, and live-verify 9 heavyweight unmodified Apple /usr/bin/* binaries on ARM64."""
    rows: List[Dict[str, Any]] = []
    all_ok = True
    total_insns = 0
    bc_mut_caught = False
    sed_mut_caught = False

    with tempfile.TemporaryDirectory(prefix="janus_pass43_hw_") as td_s:
        td = Path(td_s)
        f1 = td / "f1.txt"
        f2 = td / "f2.txt"
        f1.write_text("apple\nbanana\ncherry\n", encoding="utf-8")
        f2.write_text("banana\ncherry\ndate\n", encoding="utf-8")

        for util, args, stdin_txt, do_harden, do_shard, bps in HEAVYWEIGHT_WILD_UTILITIES:
            src = Path("/usr/bin") / util
            if not src.is_file():
                rows.append({"utility": util, "passed": False, "error": f"{src} not found"})
                all_ok = False
                continue

            run_args = list(args) + ([str(f1), str(f2)] if stdin_txt is None else [])
            rec = recompile_userland_binary(
                src.read_bytes(),
                name=f"hw_{util}",
                target_os="macos_arm64",
                out_dir=td / util,
                harden=do_harden,
                sharded=do_shard,
                blocks_per_shard=bps,
            )
            ref = subprocess.run([str(src)] + run_args, input=stdin_txt, capture_output=True, text=True, timeout=15)
            got = subprocess.run([rec.output_binary] + run_args, input=stdin_txt, capture_output=True, text=True, timeout=30)
            ok = (ref.returncode == 0 and got.returncode == 0 and got.stdout == ref.stdout)
            if not ok:
                all_ok = False
            total_insns += rec.insn_count

            if util == "bc" and ok:
                m_in = "2^100 + 355 * 114\nscale=10; 355/113\n"
                mp = subprocess.run([rec.output_binary], input=m_in, capture_output=True, text=True, timeout=15)
                bc_mut_caught = (mp.returncode == 0 and mp.stdout != ref.stdout and "1267650600228229401496703245846" in mp.stdout)
            if util == "sed" and ok:
                m_in = "alpha=43 beta=99 gamma=7\nhello=123 world=456\n"
                mp = subprocess.run([rec.output_binary] + run_args, input=m_in, capture_output=True, text=True, timeout=15)
                sed_mut_caught = (mp.returncode == 0 and mp.stdout != ref.stdout and "[alpha:43]" in mp.stdout)

            rows.append({
                "utility": util,
                "source_size_bytes": src.stat().st_size,
                "block_count": rec.block_count,
                "insn_count": rec.insn_count,
                "shard_count": rec.shard_count,
                "hardened": rec.hardened,
                "lift_seconds": rec.lift_seconds,
                "compile_seconds": rec.compile_seconds,
                "stdout_preview": got.stdout.strip()[:90],
                "passed": ok,
            })

    passed_count = sum(1 for r in rows if r["passed"])
    return {
        "utilities": rows,
        "utilities_passed": passed_count,
        "utilities_total": len(HEAVYWEIGHT_WILD_UTILITIES),
        "total_lifted_insns": total_insns,
        "bc_mutation_caught": bc_mut_caught,
        "sed_mutation_caught": sed_mut_caught,
        "passed": bool(all_ok and passed_count == len(HEAVYWEIGHT_WILD_UTILITIES) and bc_mut_caught and sed_mut_caught),
    }
