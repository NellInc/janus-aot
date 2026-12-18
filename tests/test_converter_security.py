"""Sprint 90 verification suite: converter_app hardening, seccomp worker, 3-pane inspector, batch CLI, and plugins (T054-T060)."""
from __future__ import annotations

import ast
import base64
from importlib.metadata import EntryPoint
import json
import os
from pathlib import Path
import stat
import threading
import urllib.error
import urllib.request
import pytest

from janus_aot.batch import run_batch_manifest
from janus_aot.cli import main as cli_main
from janus_aot.converter_app import create_converter_server, run_sandboxed_tool
from janus_aot.plugins import (
    LIFTER_ENTRY_POINT_GROUP,
    PLUGIN_ABI_VERSION,
    Pi32v2LifterPlugin,
    discover_plugins,
)

PKG_DIR = Path(__file__).resolve().parents[1]


def _http_call(url: str, *, method: str = "GET", headers: dict | None = None, body: bytes | None = None):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


@pytest.mark.fast
def test_converter_app_all_5_security_threats_and_3pane_inspector(tmp_path: Path) -> None:
    # 1. Static AST audit: zero `shell=True` calls anywhere in converter_app.py
    tree = ast.parse((PKG_DIR / "converter_app.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    raise AssertionError("Forbidden shell=True found in converter_app.py")

    # 2. Refuses non-loopback bind without allow_lan=True or without strong bearer token
    with pytest.raises(ValueError):
        create_converter_server(host="0.0.0.0", port=0, work_dir=tmp_path / "bad_lan")
    with pytest.raises(ValueError):
        create_converter_server(host="0.0.0.0", port=0, work_dir=tmp_path / "bad_tok", allow_lan=True, bearer_token="short")

    # 3. Start strict CSRF + 1 MiB cap server on loopback
    srv = create_converter_server(
        host="127.0.0.1",
        port=0,
        work_dir=tmp_path / "srv_work",
        require_csrf=True,
        max_upload_bytes=1 * 1024 * 1024,
    )
    port = srv.server_address[1]
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        # Threat 1a: DNS rebinding via forged Host: evil.com -> 403
        st, _, _ = _http_call(f"http://127.0.0.1:{port}/api/catalog", headers={"Host": "evil.com"})
        assert st == 403

        # Threat 1b: Missing X-JANUS-CSRF on POST -> 403
        payload = json.dumps({"protocol": "scada_modbus", "os": "linux"}).encode("utf-8")
        st, _, _ = _http_call(
            f"http://127.0.0.1:{port}/api/proxy_service",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=payload,
        )
        assert st == 403

        # Threat 1c: Cross-site Origin / Sec-Fetch-Site -> 403 even with CSRF header
        st, _, _ = _http_call(
            f"http://127.0.0.1:{port}/api/proxy_service",
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-JANUS-CSRF": srv.csrf_token,
                "Origin": "https://attacker.example",
                "Sec-Fetch-Site": "cross-site",
            },
            body=payload,
        )
        assert st == 403

        # Threat 2a: Oversized upload (>1 MiB test cap) -> 413
        big_b64 = base64.b64encode(b"\x7fELF" + b"\x00" * (1_100_000)).decode("ascii")
        st, _, _ = _http_call(
            f"http://127.0.0.1:{port}/api/v1/jobs",
            method="POST",
            headers={"Content-Type": "application/json", "X-JANUS-CSRF": srv.csrf_token},
            body=json.dumps({"data_b64": big_b64, "filename": "huge.elf"}).encode("utf-8"),
        )
        assert st == 413

        # Threat 2b: SVG/HTML polyglot XSS payload -> 400
        svg_b64 = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>").decode("ascii")
        st, _, _ = _http_call(
            f"http://127.0.0.1:{port}/api/v1/jobs",
            method="POST",
            headers={"Content-Type": "application/json", "X-JANUS-CSRF": srv.csrf_token},
            body=json.dumps({"data_b64": svg_b64, "filename": "../../etc/cron.d/pwn.svg"}).encode("utf-8"),
        )
        assert st == 400

        # Threat 3: Isolated 0o700 job directory + safe download headers (application/octet-stream + nosniff)
        job_dir = srv.create_job_dir()
        assert stat.S_IMODE(os.stat(job_dir).st_mode) == 0o700
        st, hdrs, body = _http_call(
            f"http://127.0.0.1:{port}/api/proxy_service",
            method="POST",
            headers={"Content-Type": "application/json", "X-JANUS-CSRF": srv.csrf_token},
            body=payload,
        )
        assert st == 200
        dl_url = json.loads(body)["download_url"]
        st_dl, dl_hdrs, _ = _http_call(f"http://127.0.0.1:{port}{dl_url}")
        assert st_dl == 200
        lower_hdrs = {k.lower(): v for k, v in dl_hdrs.items()}
        assert lower_hdrs["content-type"] == "application/octet-stream"
        assert lower_hdrs["x-content-type-options"] == "nosniff"
        assert "attachment;" in lower_hdrs["content-disposition"]

        # 3-Pane Binary Inspector API (/api/v1/jobs -> /api/v1/jobs/{id}/inspect?fn=...)
        st_j, _, body_j = _http_call(
            f"http://127.0.0.1:{port}/api/v1/jobs",
            method="POST",
            headers={"Content-Type": "application/json", "X-JANUS-CSRF": srv.csrf_token},
            body=json.dumps({"builtin": "unix_v7_pdp11_aout"}).encode("utf-8"),
        )
        assert st_j == 200
        job_resp = json.loads(body_j)
        assert job_resp["ok"] is True
        st_i, _, body_i = _http_call(f"http://127.0.0.1:{port}{job_resp['inspect_url']}?fn=0x0")
        assert st_i == 200
        insp = json.loads(body_i)
        assert insp["isa"] == "pdp11"
        assert len(insp["selected_fn"]["guest_asm"]) >= 1
        assert len(insp["selected_fn"]["lifted_c"]) >= 5
        assert len(insp["minimal_reproducer_hex"]) >= 8

        # Threat 4: Sandboxed tool invocation with shell=False and rlimits
        proc = run_sandboxed_tool(["/bin/echo", "janus_rlimit_ok"], cwd=job_dir, timeout=10)
        assert proc.returncode == 0 and proc.stdout.strip() == "janus_rlimit_ok"
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=2)


@pytest.mark.fast
def test_seccomp_profile_batch_cli_and_plugin_discovery(tmp_path: Path) -> None:
    # 1. Verify rootless worker Dockerfile & seccomp allowlist block dangerous syscalls
    dockerfile = (PKG_DIR / "packaging" / "docker" / "Dockerfile.worker").read_text(encoding="utf-8")
    assert "USER 65532:65532" in dockerfile and "chmod a-s" in dockerfile
    seccomp = json.loads((PKG_DIR / "packaging" / "docker" / "seccomp-janus.json").read_text(encoding="utf-8"))
    assert seccomp["defaultAction"] == "SCMP_ACT_ERRNO"
    allowed = set(seccomp["syscalls"][0]["names"])
    for blocked in ("socket", "connect", "io_uring_setup", "ptrace", "mount", "bpf", "userfaultfd", "keyctl", "unshare", "setns"):
        assert blocked not in allowed, f"Dangerous syscall {blocked} must be blocked in seccomp-janus.json"

    # 2. Verify janus-aot batch YAML manifest execution + zero-JS HTML & JSON compliance reports
    manifest = tmp_path / "sample_batch.yaml"
    manifest.write_text(
        "schema_version: 1\n"
        "defaults:\n"
        "  harden: true\n"
        "  wasm_size_opt: false\n"
        "targets:\n"
        "  - id: pdp11_builtin\n"
        "    builtin: unix_v7_pdp11_aout\n"
        "    outputs: [c]\n"
        "    verify:\n"
        "      mutation_check: true\n",
        encoding="utf-8",
    )
    rep_json = tmp_path / "report.json"
    rep_html = tmp_path / "report.html"
    rc = cli_main(["batch", str(manifest), "--report-json", str(rep_json), "--report-html", str(rep_html), "--out-dir", str(tmp_path / "out")])
    assert rc == 0
    summary = json.loads(rep_json.read_text(encoding="utf-8"))
    assert summary["all_passed"] is True and summary["targets"][0]["arch"] == "pdp11"
    html_txt = rep_html.read_text(encoding="utf-8")
    assert "<script" not in html_txt.lower() and "pdp11_builtin" in html_txt

    # 3. Verify fault-isolated plugin discovery with good + broken entry points
    good_ep = EntryPoint(name="pi32v2", value="janus_aot.plugins:Pi32v2LifterPlugin", group=LIFTER_ENTRY_POINT_GROUP)
    bad_ep = EntryPoint(name="broken_ext", value="janus_aot.nonexistent_mod:BrokenPlugin", group=LIFTER_ENTRY_POINT_GROUP)
    rep = discover_plugins(lifter_entry_points=[good_ep, bad_ep], shim_entry_points=[])
    assert "pi32v2" in rep.lifters and rep.lifters["pi32v2"].abi_version == PLUGIN_ABI_VERSION
    assert isinstance(rep.lifters["pi32v2"].plugin, Pi32v2LifterPlugin)
    assert len(rep.warnings) == 1 and "broken_ext" in rep.warnings[0]
