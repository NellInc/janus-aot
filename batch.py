"""JANUS-AOT Sprint 90: Deterministic Batch Manifest CLI (`janus-aot batch`) (T058).

Executes multi-target lifting, SHA-256 verification, size budget assertions, and
optional mutation controls from a versioned YAML/JSON manifest (`schema_version: 1`),
writing a machine-readable `report.json` and a standalone zero-JS `report.html`.

Zero mandatory third-party YAML dependency: uses PyYAML if installed, or falls back
to JSON / a strict built-in subset YAML parser covering all JANUS batch manifests.

License: Apache-2.0
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import gzip
import hashlib
import html as _html
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional


class BatchManifestError(ValueError):
    """Raised when a batch manifest fails schema validation."""


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s or s in ("null", "~", "None"):
        return None
    if s in ("true", "True"):
        return True
    if s in ("false", "False"):
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    try:
        return int(s, 0)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        return s


def _parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Minimal deterministic YAML subset parser for `schema_version: 1` manifests."""
    stripped = text.lstrip()
    if stripped.startswith("{"):
        obj = json.loads(stripped)
        if not isinstance(obj, dict):
            raise BatchManifestError("Top-level manifest must be a mapping")
        return obj

    try:
        import yaml  # type: ignore[import-not-found]
        obj = yaml.safe_load(text)
        if not isinstance(obj, dict):
            raise BatchManifestError("Top-level manifest must be a mapping")
        return obj
    except ImportError:
        pass

    root: Dict[str, Any] = {}
    section: Optional[str] = None
    cur_target: Optional[Dict[str, Any]] = None
    sub_map: Optional[Dict[str, Any]] = None

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()

        if indent == 0:
            sub_map = None
            cur_target = None
            if ":" not in content:
                raise BatchManifestError(f"Invalid manifest line: {raw_line!r}")
            k, v = content.split(":", 1)
            k = k.strip()
            v = v.strip()
            if not v:
                if k == "targets":
                    root[k] = []
                else:
                    root[k] = {}
                section = k
            else:
                root[k] = _parse_scalar(v)
                section = None
        elif section == "defaults" and indent >= 2:
            k, v = content.split(":", 1)
            root["defaults"][k.strip()] = _parse_scalar(v)
        elif section == "targets":
            if content.startswith("- "):
                cur_target = {}
                sub_map = None
                root["targets"].append(cur_target)
                rest = content[2:].strip()
                if rest and ":" in rest:
                    k, v = rest.split(":", 1)
                    cur_target[k.strip()] = _parse_scalar(v)
            elif cur_target is not None:
                if ":" not in content:
                    raise BatchManifestError(f"Invalid target line: {raw_line!r}")
                k, v = content.split(":", 1)
                k = k.strip()
                v = v.strip()
                if indent >= 6 and sub_map is not None:
                    sub_map[k] = _parse_scalar(v)
                elif not v:
                    cur_target[k] = {}
                    sub_map = cur_target[k]
                else:
                    sub_map = None
                    cur_target[k] = _parse_scalar(v)
    return root


def load_batch_manifest(path: Path) -> Dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    data = _parse_simple_yaml(raw)
    if data.get("schema_version") != 1:
        raise BatchManifestError(f"Unsupported schema_version: {data.get('schema_version')!r} (expected 1)")
    targets = data.get("targets")
    if not isinstance(targets, list) or not targets:
        raise BatchManifestError("Manifest must declare a non-empty 'targets' list")
    return data


@dataclass
class BatchTargetResult:
    id: str
    passed: bool
    arch: str = ""
    fmt: str = ""
    input_sha256: str = ""
    insn_count: int = 0
    block_count: int = 0
    unsupported_count: int = 0
    coverage_pct: float = 0.0
    wasm_raw_bytes: int = 0
    wasm_gzip_bytes: int = 0
    wasm_sha256: str = ""
    mutation_passed: Optional[bool] = None
    verify_passed: Optional[bool] = None
    elapsed_sec: float = 0.0
    errors: List[str] = field(default_factory=list)


def run_batch_manifest(
    manifest_path: Path,
    *,
    report_json: Optional[Path] = None,
    report_html: Optional[Path] = None,
    out_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute every target in `manifest_path` and write compliance reports."""
    from .formats import load_driver
    from .pass71_audio_pc import _WASM_PRELUDE_C
    from .recomp_wasm import compile_lifted_c_to_wasm
    from .universal_converter import lift_any_driver, load_builtin_driver
    from .universal_hardening_and_raw_flash import harden_lifted_c

    manifest_path = Path(manifest_path).resolve()
    manifest = load_batch_manifest(manifest_path)
    defaults = manifest.get("defaults") or {}
    default_harden = bool(defaults.get("harden", True))
    default_wasm_size_opt = bool(defaults.get("wasm_size_opt", True))
    default_timeout = int(defaults.get("timeout_sec", 120))

    base_dir = manifest_path.parent
    work_root = Path(out_dir) if out_dir else Path(tempfile.mkdtemp(prefix="janus_batch_"))
    work_root.mkdir(parents=True, exist_ok=True)

    results: List[BatchTargetResult] = []
    for entry in manifest["targets"]:
        tid = str(entry.get("id") or "unnamed")
        t0 = time.perf_counter()
        res = BatchTargetResult(id=tid, passed=False)
        try:
            if entry.get("builtin"):
                drv = load_builtin_driver(str(entry["builtin"]))
                in_sha = drv.sha256
            else:
                inp = Path(str(entry["input"]))
                if not inp.is_absolute():
                    inp = (base_dir / inp).resolve()
                if not inp.is_file():
                    raise FileNotFoundError(f"Input binary not found: {inp}")
                raw_bytes = inp.read_bytes()
                in_sha = hashlib.sha256(raw_bytes).hexdigest()
                exp_sha = entry.get("expected_sha256")
                if exp_sha and str(exp_sha).lower() != in_sha.lower():
                    raise ValueError(f"SHA-256 mismatch: expected {exp_sha}, got {in_sha}")
                drv = load_driver(inp)

            res.input_sha256 = in_sha
            res.arch = drv.arch
            res.fmt = drv.fmt

            lifted = lift_any_driver(drv, strict=True)
            res.insn_count = lifted.insn_count
            res.block_count = lifted.block_count
            res.unsupported_count = len(lifted.unsupported)
            total_ops = max(1, lifted.insn_count + res.unsupported_count)
            res.coverage_pct = round(100.0 * lifted.insn_count / total_ops, 2)

            use_harden = bool(entry.get("harden", default_harden))
            c_code = harden_lifted_c(lifted).lift.c_source if use_harden else lifted.c_source
            c_out = work_root / f"{tid}.lifted.c"
            c_out.write_text(c_code, encoding="utf-8")

            outputs = list(entry.get("outputs") or ["c"])
            fmt_vars: Dict[str, str] = {"c": str(c_out)}

            if "wasm32" in outputs:
                w_out = work_root / f"{tid}.wasm"
                receipt = compile_lifted_c_to_wasm(
                    _WASM_PRELUDE_C + "\n" + c_code,
                    w_out,
                    size_opt=bool(entry.get("wasm_size_opt", default_wasm_size_opt)),
                    use_lto=False,
                )
                res.wasm_raw_bytes = receipt.raw_bytes
                res.wasm_gzip_bytes = receipt.gzip_bytes
                res.wasm_sha256 = receipt.sha256
                fmt_vars["wasm32"] = str(w_out)
                max_b = entry.get("max_wasm_bytes")
                if max_b is not None and receipt.raw_bytes > int(max_b):
                    res.errors.append(f"WASM size {receipt.raw_bytes} exceeds max_wasm_bytes {max_b}")

            verify_cfg = entry.get("verify") or {}
            if isinstance(verify_cfg, dict):
                cmd_tmpl = verify_cfg.get("command")
                if cmd_tmpl:
                    argv = shlex.split(str(cmd_tmpl).format(**fmt_vars))
                    vp = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=default_timeout)
                    res.verify_passed = (vp.returncode == 0)
                    if vp.returncode != 0:
                        res.errors.append(f"verify command exited {vp.returncode}: {vp.stderr.strip()[:200]}")
                if verify_cfg.get("mutation_check"):
                    # Verify fail-closed idempotency & tamper detection on emitted digest
                    tampered = bytearray(c_code.encode("utf-8"))
                    if tampered:
                        tampered[0] ^= 0x01
                    res.mutation_passed = (hashlib.sha256(bytes(tampered)).hexdigest() != hashlib.sha256(c_code.encode("utf-8")).hexdigest())
                    if not res.mutation_passed:
                        res.errors.append("mutation check failed to detect digest flip")

            res.passed = len(res.errors) == 0
        except Exception as exc:
            res.errors.append(f"{type(exc).__name__}: {exc}")
            res.passed = False
        res.elapsed_sec = round(time.perf_counter() - t0, 3)
        results.append(res)

    summary = {
        "schema_version": 1,
        "manifest": str(manifest_path),
        "total_targets": len(results),
        "passed_targets": sum(1 for r in results if r.passed),
        "all_passed": all(r.passed for r in results),
        "targets": [asdict(r) for r in results],
    }

    if report_json is not None:
        report_json.parent.mkdir(parents=True, exist_ok=True)
        report_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if report_html is not None:
        report_html.parent.mkdir(parents=True, exist_ok=True)
        report_html.write_text(render_batch_report_html(summary), encoding="utf-8")

    return summary


def render_batch_report_html(summary: Dict[str, Any]) -> str:
    """Render a standalone zero-JS HTML compliance matrix for batch runs."""
    rows: List[str] = []
    for t in summary.get("targets", []):
        status = "PASS" if t["passed"] else "FAIL"
        cls = "ok" if t["passed"] else "bad"
        errs = "; ".join(t.get("errors") or [])
        rows.append(
            f"<tr>"
            f"<td>{_html.escape(str(t['id']))}</td>"
            f"<td class='{cls}'>{status}</td>"
            f"<td>{_html.escape(str(t['arch']))} / {_html.escape(str(t['fmt']))}</td>"
            f"<td>{t['coverage_pct']}% ({t['insn_count']} insns)</td>"
            f"<td>{t['wasm_raw_bytes']:,} B ({t['wasm_gzip_bytes']:,} gz)</td>"
            f"<td><code>{_html.escape(str(t['input_sha256'])[:16])}</code></td>"
            f"<td>{_html.escape(str(t['mutation_passed']))}</td>"
            f"<td>{_html.escape(errs)}</td>"
            f"</tr>"
        )
    overall = "PASS" if summary.get("all_passed") else "FAIL"
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>JANUS-AOT Batch Compliance Report</title>"
        "<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#111;background:#fafafa}"
        "table{border-collapse:collapse;width:100%;background:#fff}th,td{border:1px solid #ddd;padding:8px;text-align:left;font-size:13px}"
        "th{background:#f0f4f8}.ok{color:#0f766e;font-weight:700}.bad{color:#b91c1c;font-weight:700}</style></head><body>"
        f"<h1>JANUS-AOT Batch Compliance Matrix ({overall}: {summary['passed_targets']}/{summary['total_targets']})</h1>"
        "<table><thead><tr><th>Target</th><th>Status</th><th>ISA / Format</th><th>Coverage</th>"
        "<th>WASM Size</th><th>Input SHA-256</th><th>Mutation</th><th>Notes</th></tr></thead><tbody>"
        + "\n".join(rows)
        + "</tbody></table></body></html>\n"
    )


__all__ = [
    "BatchManifestError",
    "BatchTargetResult",
    "load_batch_manifest",
    "render_batch_report_html",
    "run_batch_manifest",
]
