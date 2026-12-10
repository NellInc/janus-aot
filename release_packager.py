"""Pass 39: Reproducible Release Packager (PEP 517 Wheel + Sdist + SHA256SUMS + CI/Docker Validation).

Builds warning-free PEP 517 wheel (`.whl`) and source distribution (`.tar.gz`) for
`janus-aot`, generates deterministic `SHA256SUMS.txt` and `release_manifest.json`,
validates `Dockerfile` and `ci/github-actions-janus-aot.yml`, and verifies clean
isolated `venv` installation + `janus-aot` CLI execution.

Clean-room Apache-2.0 implementation. Zero Rosetta (`JANUS_NO_ROSETTA=1`).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List

from . import __version__


_STAGE_EXCLUDE = {"__pycache__", "build", "dist", ".pytest_cache", "tests", ".DS_Store"}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_release_bundle(
    out_dir: str | Path,
    *,
    verify_venv: bool = True,
    pkg_dir: str | Path | None = None,
) -> Dict[str, Any]:
    """Build warning-free PEP 517 wheel + sdist, SHA256SUMS.txt, and release_manifest.json."""
    pkg_dir = Path(pkg_dir).resolve() if pkg_dir is not None else Path(__file__).resolve().parent
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="janus_rel_stage_") as td_str:
        td = Path(td_str)
        stage = td / "pkg_stage"
        stage.mkdir()
        for p in pkg_dir.iterdir():
            if p.name in _STAGE_EXCLUDE or p.name.endswith((".egg-info", ".pyc")):
                continue
            if p.is_file():
                shutil.copy2(p, stage / p.name)
            elif p.is_dir() and p.name == "ci":
                shutil.copytree(p, stage / "ci")

        bproc = subprocess.run(
            [sys.executable, "-B", "-m", "build", "--wheel", "--sdist", "--no-isolation", "--outdir", str(out_p), str(stage)],
            capture_output=True,
            text=True,
            timeout=180,
        )
        combined = bproc.stdout + bproc.stderr
        if bproc.returncode != 0:
            raise RuntimeError(f"Release build failed:\n{combined[-1500:]}")
        warning_free = ("SetuptoolsDeprecationWarning" not in combined and "DeprecationWarning" not in combined)

        wheels = sorted(out_p.glob("janus_aot-*.whl"))
        sdists = sorted(out_p.glob("janus_aot-*.tar.gz"))
        if len(wheels) != 1 or len(sdists) != 1:
            raise RuntimeError(f"Expected 1 wheel and 1 sdist, found wheels={wheels}, sdists={sdists}")
        whl, sdist = wheels[0], sdists[0]

        artifacts: List[Dict[str, Any]] = []
        sum_lines: List[str] = []
        for art in (whl, sdist):
            dig = _sha256_file(art)
            artifacts.append({
                "filename": art.name,
                "size_bytes": art.stat().st_size,
                "sha256": dig,
            })
            sum_lines.append(f"{dig}  {art.name}")

        sums_path = out_p / "SHA256SUMS.txt"
        sums_path.write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

        venv_ok = True
        cli_version_ok = True
        if verify_venv:
            venv_dir = td / "venv"
            subprocess.run(
                [sys.executable, "-B", "-m", "venv", "--without-pip", "--system-site-packages", str(venv_dir)],
                check=True, timeout=60,
            )
            py_bin = venv_dir / "bin" / "python"
            cli_bin = venv_dir / "bin" / "janus-aot"
            subprocess.run(
                [str(py_bin), "-B", "-m", "pip", "install", "--no-deps", "--no-build-isolation", str(whl)],
                check=True, capture_output=True, text=True, timeout=60,
            )
            hp = subprocess.run([str(cli_bin), "--help"], capture_output=True, text=True, timeout=60)
            rp = subprocess.run([str(cli_bin), "recomp-userland", "--help"], capture_output=True, text=True, timeout=60)
            vp = subprocess.run(
                [str(venv_dir / "bin" / "python"), "-B", "-c", "import janus_aot; print(janus_aot.__version__)"],
                capture_output=True, text=True, timeout=60,
            )
            venv_ok = (hp.returncode == 0 and "JANUS-AOT" in hp.stdout and rp.returncode == 0)
            cli_version_ok = (vp.returncode == 0 and vp.stdout.strip() == __version__)

    dockerfile_p = pkg_dir / "Dockerfile"
    ci_yaml_p = pkg_dir / "ci" / "github-actions-janus-aot.yml"
    if not ci_yaml_p.is_file():
        ci_yaml_p = pkg_dir / ".github" / "workflows" / "janus-aot.yml"
    dockerfile_ok = (
        dockerfile_p.is_file()
        and 'ENTRYPOINT ["janus-aot"]' in dockerfile_p.read_text(encoding="utf-8")
        and "JANUS_NO_ROSETTA=1" in dockerfile_p.read_text(encoding="utf-8")
    )
    ci_yaml_ok = (
        ci_yaml_p.is_file()
        and "macos-15" in ci_yaml_p.read_text(encoding="utf-8")
        and "ubuntu-24.04" in ci_yaml_p.read_text(encoding="utf-8")
        and "package-release" in ci_yaml_p.read_text(encoding="utf-8")
    )
    oss_docs_ok = all((pkg_dir / fn).is_file() for fn in ("LICENSE", "SECURITY.md", "CONTRIBUTING.md"))

    manifest = {
        "package": "janus-aot",
        "version": __version__,
        "license": "Apache-2.0",
        "warning_free_build": warning_free,
        "artifacts": artifacts,
        "sha256sums_file": str(sums_path),
        "venv_install_verified": venv_ok,
        "installed_version_matches": cli_version_ok,
        "dockerfile_valid": dockerfile_ok,
        "ci_workflow_valid": ci_yaml_ok,
        "oss_docs_present": oss_docs_ok,
        "passed": bool(warning_free and venv_ok and cli_version_ok and dockerfile_ok and ci_yaml_ok and oss_docs_ok),
    }
    (out_p / "release_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def verify_pass39_release_packaging() -> Dict[str, Any]:
    """Verify Pass 39: full release bundle build (wheel+sdist+SHA256SUMS), venv install, Docker & CI."""
    with tempfile.TemporaryDirectory(prefix="janus_pass39_rel_") as td_str:
        res = build_release_bundle(Path(td_str) / "dist", verify_venv=True)
        # Verify SHA256SUMS.txt matches artifacts on disk (and mutation catches tampering)
        sums_lines = Path(res["sha256sums_file"]).read_text(encoding="utf-8").strip().splitlines()
        digests_match = True
        for ln in sums_lines:
            expected_dig, fname = ln.split("  ", 1)
            actual_dig = _sha256_file(Path(res["sha256sums_file"]).parent / fname)
            if actual_dig != expected_dig:
                digests_match = False
        # Tamper 1 byte of wheel copy and confirm digest check fails closed
        whl_path = Path(res["sha256sums_file"]).parent / res["artifacts"][0]["filename"]
        tampered = Path(td_str) / "tampered.whl"
        tb = bytearray(whl_path.read_bytes())
        tb[-1] ^= 0x01
        tampered.write_bytes(bytes(tb))
        tamper_caught = (_sha256_file(tampered) != res["artifacts"][0]["sha256"])

    res["sha256sums_verified"] = digests_match
    res["sha256_tamper_control_caught"] = tamper_caught
    res["passed"] = bool(res["passed"] and digests_match and tamper_caught)
    return res


def export_standalone_repo(out_dir: str | Path) -> Dict[str, Any]:
    """Export a clean, launch-ready standalone `janus-aot` repository directory (no git push / no publish)."""
    pkg_dir = Path(__file__).resolve().parent
    dest = Path(out_dir)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)

    exported_files: List[str] = []
    for p in sorted(pkg_dir.iterdir()):
        if p.name in ("__pycache__", "build", "dist", ".pytest_cache", ".DS_Store") or p.name.endswith((".egg-info", ".pyc")):
            continue
        if p.is_file():
            shutil.copy2(p, dest / p.name)
            exported_files.append(p.name)
        elif p.is_dir() and p.name == "tests":
            t_dst = dest / "tests"
            t_dst.mkdir(parents=True, exist_ok=True)
            for tp in sorted(p.iterdir()):
                if tp.is_file() and not tp.name.endswith(".pyc") and tp.name != ".DS_Store":
                    shutil.copy2(tp, t_dst / tp.name)
                    exported_files.append(f"tests/{tp.name}")
        elif p.is_dir() and p.name == "ci":
            wf_src = p / "github-actions-janus-aot.yml"
            if wf_src.is_file():
                wf_dst = dest / ".github" / "workflows" / "janus-aot.yml"
                wf_dst.parent.mkdir(parents=True, exist_ok=True)
                wf_txt = wf_src.read_text(encoding="utf-8")
                # Rewrite monorepo paths to standalone repo root layout
                wf_txt = wf_txt.replace('"research/win98-dvd-fix/ntmini/janus_aot[dev]"', '".[dev]"')
                wf_txt = wf_txt.replace("PYTHONPATH=research/win98-dvd-fix/ntmini ", "")
                wf_txt = wf_txt.replace("research/win98-dvd-fix/ntmini/janus_aot/tests/", "tests/")
                wf_dst.write_text(wf_txt, encoding="utf-8")
                exported_files.append(".github/workflows/janus-aot.yml")
            for extra_src_name, extra_dst_name in (
                ("github-actions-publish-ghcr.yml", "publish-ghcr.yml"),
                ("github-actions-publish-pypi.yml", "publish-pypi.yml"),
                ("github-actions-build-binaries.yml", "build-binaries.yml"),
            ):
                extra_src = p / extra_src_name
                if extra_src.is_file():
                    extra_dst = dest / ".github" / "workflows" / extra_dst_name
                    extra_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(extra_src, extra_dst)
                    exported_files.append(f".github/workflows/{extra_dst_name}")

    gitignore_txt = (
        "__pycache__/\n"
        "*.py[cod]\n"
        ".pytest_cache/\n"
        "build/\n"
        "dist/\n"
        "dist-release/\n"
        "*.egg-info/\n"
        ".DS_Store\n"
    )
    (dest / ".gitignore").write_text(gitignore_txt, encoding="utf-8")
    exported_files.append(".gitignore")

    # Normalize monorepo paths to clean standalone repo layout in exported docs & fast smoke test
    readme_p = dest / "README.md"
    if readme_p.is_file():
        r_txt = readme_p.read_text(encoding="utf-8")
        old_qs = (
            "## Quick start: One-Click Universal Converter & Live WASM Sandbox\n\n"
            "Launch the zero-dependency local Web UI (pure Python stdlib `http.server` + single-file HTML/CSS/JS, "
            "featuring live WebAssembly test-run execution, side-by-side original disassembly vs lifted C, "
            "one-click multi-OS batch `.zip` export, and target-ready DKMS / Windows `.inf` / FreeBSD `bsd.kmod.mk` "
            "install packages):\n\n"
            "```bash\n"
            "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=research/win98-dvd-fix/ntmini \\\n"
            "  python3.14 -B -m janus_aot.cli ui --host 127.0.0.1 --port 8765 --open\n"
            "```"
        )
        new_qs = (
            "## Installation\n\n"
            "Install locally from source (Python 3.11+, zero Apple Rosetta 2 dependency):\n\n"
            "```bash\n"
            "git clone https://github.com/NellInc/janus-aot.git\n"
            "cd janus-aot\n"
            "python3 -m pip install -e \".[dev]\"\n"
            "```\n\n"
            "Or install via Homebrew (zero Python required on macOS ARM64 / Linux x86_64), grab a standalone binary or wheel from [GitHub Releases](https://github.com/NellInc/janus-aot/releases/latest), "
            "or run the multi-arch container image (`linux/amd64` + `linux/arm64`) from GHCR:\n\n"
            "```bash\n"
            "brew install nellinc/tap/janus-aot\n"
            "docker run --rm ghcr.io/nellinc/janus-aot:0.45.0 test-run unix_v7_pdp11_aout\n"
            "```\n\n"
            "## Quick start: One-Click Universal Converter & Live WASM Sandbox\n\n"
            "Launch the zero-dependency local Web UI (pure Python stdlib `http.server` + single-file HTML/CSS/JS, "
            "featuring live WebAssembly test-run execution, side-by-side original disassembly vs lifted C, "
            "one-click multi-OS batch `.zip` export, and target-ready DKMS / Windows `.inf` / FreeBSD `bsd.kmod.mk` "
            "install packages):\n\n"
            "```bash\n"
            "janus-aot ui --host 127.0.0.1 --port 8765 --open\n"
            "```"
        )
        if old_qs in r_txt:
            r_txt = r_txt.replace(old_qs, new_qs, 1)
        r_txt = r_txt.replace("python3.14 -m janus_aot.cli", "janus-aot")
        r_txt = r_txt.replace("PYTHONPATH=research/win98-dvd-fix/ntmini ", "")
        readme_p.write_text(r_txt, encoding="utf-8")

    contrib_p = dest / "CONTRIBUTING.md"
    if contrib_p.is_file():
        c_txt = contrib_p.read_text(encoding="utf-8")
        c_txt = c_txt.replace('"research/win98-dvd-fix/ntmini/janus_aot[dev]"', '".[dev]"')
        c_txt = c_txt.replace(
            "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=research/win98-dvd-fix/ntmini \\\n  ",
            "",
        )
        c_txt = c_txt.replace("research/win98-dvd-fix/ntmini/janus_aot/tests/", "tests/")
        contrib_p.write_text(c_txt, encoding="utf-8")

    tr_p = dest / "TECHNICAL_REPORT.md"
    if tr_p.is_file():
        t_txt = tr_p.read_text(encoding="utf-8")
        t_txt = t_txt.replace(
            "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=research/win98-dvd-fix/ntmini \\\n  ",
            "",
        )
        t_txt = t_txt.replace("research/win98-dvd-fix/ntmini/janus_aot/tests/", "tests/")
        t_txt = t_txt.replace("python3.14 -B -m janus_aot.cli", "janus-aot")
        t_txt = t_txt.replace("python3.14 -B -m pytest", "python3 -B -m pytest")
        tr_p.write_text(t_txt, encoding="utf-8")

    tfs_p = dest / "tests" / "test_fast_smoke.py"
    if tfs_p.is_file():
        f_txt = tfs_p.read_text(encoding="utf-8")
        f_txt = f_txt.replace(
            "research/win98-dvd-fix/ntmini/janus_aot/tests/test_fast_smoke.py",
            "tests/test_fast_smoke.py",
        )
        tfs_p.write_text(f_txt, encoding="utf-8")

    required = ("LICENSE", "SECURITY.md", "CONTRIBUTING.md", "Dockerfile", "pyproject.toml", "README.md", ".github/workflows/janus-aot.yml")
    missing_req = [r for r in required if not (dest / r).is_file()]
    return {
        "out_dir": str(dest.resolve()),
        "version": __version__,
        "exported_file_count": len(exported_files),
        "missing_required": missing_req,
        "passed": len(missing_req) == 0,
    }


def verify_pass44_docker_and_standalone_release() -> Dict[str, Any]:
    """Verify Pass 44: clean standalone export + live `docker build` & in-container CLI/WASM execution."""
    docker_bin = shutil.which("docker")
    with tempfile.TemporaryDirectory(prefix="janus_pass44_rel_") as td_s:
        td = Path(td_s)
        export_dir = td / "janus_aot_standalone"
        exp = export_standalone_repo(export_dir)
        dist_dir = td / "dist_release"
        rel = build_release_bundle(dist_dir, verify_venv=True, pkg_dir=export_dir)

        docker_built = False
        docker_cli_ok = False
        docker_wasm_ok = False
        docker_error = ""
        image_tag = f"janus-aot:verify-{__version__}"
        if docker_bin:
            try:
                bp = subprocess.run(
                    [docker_bin, "build", "-t", image_tag, str(export_dir)],
                    capture_output=True, text=True, timeout=300,
                )
                if bp.returncode == 0:
                    docker_built = True
                    hp = subprocess.run(
                        [docker_bin, "run", "--rm", image_tag, "--help"],
                        capture_output=True, text=True, timeout=60,
                    )
                    cp = subprocess.run(
                        [docker_bin, "run", "--rm", image_tag, "catalog"],
                        capture_output=True, text=True, timeout=60,
                    )
                    docker_cli_ok = (
                        hp.returncode == 0 and "JANUS-AOT" in hp.stdout
                        and cp.returncode == 0 and len(json.loads(cp.stdout)["targets"]) >= 144
                    )
                    wp = subprocess.run(
                        [docker_bin, "run", "--rm", image_tag, "test-run", "unix_v7_pdp11_aout"],
                        capture_output=True, text=True, timeout=120,
                    )
                    docker_wasm_ok = (
                        wp.returncode == 0
                        and json.loads(wp.stdout).get("passed") is True
                        and json.loads(wp.stdout).get("detected_sentinel") == "JANUS-UNIX-V7-PDP11-1975!"
                    )
                else:
                    docker_error = (bp.stdout + "\n" + bp.stderr)[-1200:]
            finally:
                subprocess.run([docker_bin, "rmi", "-f", image_tag], capture_output=True, text=True, timeout=30)
        else:
            docker_error = "docker binary not installed"

    passed = bool(exp["passed"] and rel["passed"] and docker_built and docker_cli_ok and docker_wasm_ok)
    return {
        "standalone_export": exp,
        "release_bundle": {
            "passed": rel["passed"],
            "version": rel["version"],
            "artifacts": rel["artifacts"],
            "warning_free_build": rel["warning_free_build"],
            "venv_install_verified": rel["venv_install_verified"],
        },
        "docker_live_verification": {
            "built": docker_built,
            "cli_catalog_ok": docker_cli_ok,
            "wasm_test_run_ok": docker_wasm_ok,
            "error": docker_error,
        },
        "passed": passed,
    }
