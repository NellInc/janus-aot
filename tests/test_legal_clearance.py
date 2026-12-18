"""Sprint 97 verification suite for automated legal clearance, SBOM emission, and forbidden-blob mutations (T160-T161)."""
from __future__ import annotations

import json
from pathlib import Path
import importlib.util
import pytest

PKG_DIR = Path(__file__).resolve().parents[1]
AUDIT_SCRIPT = PKG_DIR / "scripts" / "audit_legal_clearance.py"


def _load_audit_mod():
    spec = importlib.util.spec_from_file_location("audit_legal_clearance", AUDIT_SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.fast
def test_legal_clearance_sbom_security_md_and_mutations(tmp_path: Path) -> None:
    audit = _load_audit_mod()

    # 1. Clean scan of janus_aot package + THIRD_PARTY_NOTICES.md + SECURITY.md
    rep = audit.audit_tree(PKG_DIR, notices_path=PKG_DIR / "THIRD_PARTY_NOTICES.md")
    assert rep["passed"] is True, f"Unexpected legal clearance violations: {rep['violations']}"
    assert rep["scanned_files"] >= 40

    sec_txt = (PKG_DIR / "SECURITY.md").read_text(encoding="utf-8")
    assert "48 hours" in sec_txt and "5 business days" in sec_txt and "90 days" in sec_txt
    assert "\u2014" not in sec_txt and "\u2013" not in sec_txt

    # 2. Emit SPDX 2.3 + CycloneDX 1.6 JSON SBOMs and validate schema keys
    sbom_dir = tmp_path / "sbom"
    audit.emit_minimal_sboms(sbom_dir, version="0.46.0")
    spdx = json.loads((sbom_dir / "janus-aot.spdx.json").read_text(encoding="utf-8"))
    cdx = json.loads((sbom_dir / "janus-aot.cdx.json").read_text(encoding="utf-8"))
    assert spdx["spdxVersion"] == "SPDX-2.3" and spdx["packages"][0]["licenseDeclared"] == "Apache-2.0"
    assert cdx["bomFormat"] == "CycloneDX" and cdx["specVersion"] == "1.6"

    # 3. Demonstrated mutation sensitivity: staging forbidden blobs/licenses fails closed immediately
    for bad_name, bad_bytes in (
        ("empty32.fwsc", b"FWSC"),
        ("libogc_wrapper.c", b"// links libogc"),
        ("ngdevkit-examples_sample.c", b"// GNU GENERAL PUBLIC LICENSE Version 3"),
    ):
        scratch = tmp_path / f"mut_{bad_name}"
        scratch.mkdir()
        (scratch / bad_name).write_bytes(bad_bytes)
        bad_rep = audit.audit_tree(scratch)
        assert bad_rep["passed"] is False and len(bad_rep["violations"]) >= 1
