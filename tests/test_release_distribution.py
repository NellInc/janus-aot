"""Exercise native publication and the payload contract without a network or compiler."""
import io
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from janus_aot import release_packager as release


def test_publish_once(tmp_path, monkeypatch):
    def stage(_src, directory):
        (directory / "README.md").write_bytes(b"complete")
        return {"passed": True}

    monkeypatch.setattr(release, "_export_files", stage)
    dest = tmp_path / "nested" / "JANUS ü"
    assert release.export_standalone_repo(dest)["passed"]
    assert (dest / "README.md").read_bytes() == b"complete"
    (dest / "README.md").write_bytes(b"local changes")
    with pytest.raises(FileExistsError):
        release.export_standalone_repo(dest)
    assert (dest / "README.md").read_bytes() == b"local changes"
    assert not list(dest.parent.glob(".janus-export-*"))


@pytest.mark.parametrize("broken", ["wheel", "sdist", "warning", None])
def test_archive_payloads(tmp_path, monkeypatch, broken):
    source, output = tmp_path / "package", tmp_path / "dist"
    files = {"__init__.py": b"# version", "fixtures_test/sub/input.bin": b"abc"}
    for name, data in files.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def build(argv, **kwargs):
        dest = Path(argv[argv.index("--outdir") + 1])
        base = f"janus_aot-{release.__version__}"
        with zipfile.ZipFile(dest / f"{base}-py3-none-any.whl", "w") as wheel:
            for name, data in files.items():
                if broken == "wheel" and name == "__init__.py":
                    data = b"# changed"
                wheel.writestr(f"janus_aot/{name}", data)
        with tarfile.open(dest / f"{base}.tar.gz", "w:gz") as sdist:
            for name, data in files.items():
                if broken == "sdist" and name.endswith(".bin"):
                    data = b"xyz"
                member = tarfile.TarInfo(f"{base}/{name}")
                member.size = len(data)
                sdist.addfile(member, io.BytesIO(data))
        warning = "_Warning: unlisted package" if broken == "warning" else ""
        return subprocess.CompletedProcess(argv, 0, "", warning)

    monkeypatch.setattr(release.subprocess, "run", build)
    if broken in ("wheel", "sdist"):
        with pytest.raises(RuntimeError, match=broken):
            release.build_release_bundle(output, verify_venv=False, pkg_dir=source)
        assert not (output / "release_manifest.json").exists()
    else:
        result = release.build_release_bundle(output, verify_venv=False, pkg_dir=source)
        assert result["warning_free_build"] is (broken != "warning")
        assert result["install_check"] == "skipped"
        assert not result["passed"]
