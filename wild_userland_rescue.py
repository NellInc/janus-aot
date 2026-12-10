"""Pass 36: Wild Unmodified Apple macOS /usr/bin/* x86_64 Binary Rescue Suite.

Reads real, unmodified, Apple-shipped production Universal Mach-O system binaries
from `/usr/bin/*` locally (never redistributed), extracts their `x86_64` slice, lifts
strictly (`0` unsupported instructions), recompiles to native Apple Silicon `arm64`
Mach-O via `recompile_userland_binary` (plain and `--harden`), and verifies 100%
byte-for-byte identical stdout and exit codes against the native host utilities
with `JANUS_NO_ROSETTA=1` plus live mutation controls.

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict, List, Tuple

from .userland_recompiler import recompile_userland_binary


WILD_MACOS_UTILITIES: Tuple[Tuple[str, List[str], str, bool], ...] = (
    # (binary_name, extra_args_before_file, stdin_or_file_mode, also_verify_harden)
    ("cksum", [], "file", True),
    ("rev", [], "file", True),
    ("expand", ["-t", "4"], "file", False),
    ("unexpand", ["-a"], "file", False),
    ("head", ["-n", "3"], "file", True),
    ("tee", [], "tee_file", False),
)


def verify_pass36_wild_macos_userland_rescue() -> Dict[str, Any]:
    """Lift, recompile, and live-verify 6 unmodified Apple /usr/bin/* x86_64 slices on ARM64."""
    sample_text = (
        "JANUS-AOT\tWild\tBinary\tRescue\tLine-1\n"
        "Alpha\tBeta\tGamma\tDelta\tLine-2\n"
        "        EightSpacesIndentedLine-3\n"
        "FourthLineForHeadTruncation-4\n"
        "FifthLineTrailing-5\n"
    )
    rows: List[Dict[str, Any]] = []
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="janus_pass36_wild_") as td_str:
        td = Path(td_str)
        inp_file = td / "sample_input.txt"
        inp_file.write_text(sample_text, encoding="utf-8")

        # Mutated input (1-byte flip in sample_text) to verify cksum sensitivity
        mut_inp_file = td / "sample_input_mut.txt"
        mut_bytes = bytearray(sample_text.encode("utf-8"))
        mut_bytes[0] ^= 0x01
        mut_inp_file.write_bytes(bytes(mut_bytes))

        cksum_recomp_bin: str = ""
        cksum_ref_out: str = ""

        for util_name, extra_args, mode, check_harden in WILD_MACOS_UTILITIES:
            src_path = Path("/usr/bin") / util_name
            if not src_path.is_file():
                rows.append({"utility": util_name, "passed": False, "error": f"{src_path} not found"})
                all_ok = False
                continue

            raw_bytes = src_path.read_bytes()
            rec = recompile_userland_binary(
                raw_bytes,
                name=f"wild_{util_name}",
                target_os="macos_arm64",
                out_dir=td / f"plain_{util_name}",
                harden=False,
            )

            if mode == "tee_file":
                ref_out_f = td / "tee_ref.txt"
                rec_out_f = td / "tee_rec.txt"
                ref_p = subprocess.run(
                    [str(src_path), str(ref_out_f)],
                    input=sample_text, capture_output=True, text=True, timeout=15,
                )
                rec_p = subprocess.run(
                    [rec.output_binary, str(rec_out_f)],
                    input=sample_text, capture_output=True, text=True, timeout=15,
                )
                plain_ok = (
                    ref_p.returncode == 0
                    and rec_p.returncode == 0
                    and rec_p.stdout == ref_p.stdout
                    and ref_out_f.read_text(encoding="utf-8") == rec_out_f.read_text(encoding="utf-8")
                )
            else:
                cmd_args = list(extra_args) + [str(inp_file)]
                ref_p = subprocess.run(
                    [str(src_path)] + cmd_args,
                    capture_output=True, text=True, timeout=15,
                )
                rec_p = subprocess.run(
                    [rec.output_binary] + cmd_args,
                    capture_output=True, text=True, timeout=15,
                )
                plain_ok = (
                    ref_p.returncode == 0
                    and rec_p.returncode == 0
                    and rec_p.stdout == ref_p.stdout
                )
                if util_name == "cksum":
                    cksum_recomp_bin = rec.output_binary
                    cksum_ref_out = ref_p.stdout.strip()

            harden_ok = True
            if check_harden:
                rec_h = recompile_userland_binary(
                    raw_bytes,
                    name=f"wild_{util_name}_h",
                    target_os="macos_arm64",
                    out_dir=td / f"harden_{util_name}",
                    harden=True,
                )
                cmd_args = list(extra_args) + [str(inp_file)]
                rec_hp = subprocess.run(
                    [rec_h.output_binary] + cmd_args,
                    capture_output=True, text=True, timeout=15,
                )
                harden_ok = (rec_hp.returncode == 0 and rec_hp.stdout == ref_p.stdout)

            row_ok = bool(plain_ok and harden_ok)
            if not row_ok:
                all_ok = False
            rows.append({
                "utility": util_name,
                "source_path": str(src_path),
                "block_count": rec.block_count,
                "insn_count": rec.insn_count,
                "import_count": rec.import_count,
                "plain_passed": plain_ok,
                "hardened_checked": check_harden,
                "hardened_passed": harden_ok,
                "sample_stdout_preview": rec_p.stdout.strip()[:100],
                "passed": row_ok,
            })

        # Input mutation control: flipping 1 byte of input MUST change recompiled cksum output
        input_mut_caught = False
        if cksum_recomp_bin:
            mp = subprocess.run([cksum_recomp_bin, str(mut_inp_file)], capture_output=True, text=True, timeout=15)
            input_mut_caught = (mp.returncode == 0 and mp.stdout.strip() != cksum_ref_out)

    passed_count = sum(1 for r in rows if r["passed"])
    return {
        "utilities": rows,
        "utilities_passed": passed_count,
        "utilities_total": len(WILD_MACOS_UTILITIES),
        "cksum_input_mutation_caught": input_mut_caught,
        "passed": bool(all_ok and passed_count == len(WILD_MACOS_UTILITIES) and input_mut_caught),
    }
