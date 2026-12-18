"""The release manifest commits a complete, exclusively owned bundle."""
import io
import os
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from janus_aot import release_packager as release


pytestmark = pytest.mark.fast
WHEEL = f"janus_aot-{release.__version__}-py3-none-any.whl"
SDIST = f"janus_aot-{release.__version__}.tar.gz"


@pytest.fixture
def package(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "__init__.py").write_bytes(b"example")
    for name in ("LICENSE", "SECURITY.md", "CONTRIBUTING.md"):
        (src / name).write_text("present")
    (src / "Dockerfile").write_text('ENV JANUS_NO_ROSETTA=1\nENTRYPOINT ["janus-aot"]')
    (src / "ci").mkdir()
    (src / "ci" / "github-actions-janus-aot.yml").write_text("macos-15 ubuntu-24.04 package-release")
    dest = tmp_path / "release"

    def build(argv, **kwargs):
        out = Path(argv[argv.index("--outdir") + 1])
        with zipfile.ZipFile(out / WHEEL, "w") as wheel:
            wheel.writestr("janus_aot/__init__.py", b"example")
        with tarfile.open(out / SDIST, "w:gz") as source:
            member = tarfile.TarInfo(f"janus_aot-{release.__version__}/__init__.py")
            member.size = 7
            source.addfile(member, io.BytesIO(b"example"))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(release.subprocess, "run", build)

    def bundle(verify=False):
        return release.build_release_bundle(dest, pkg_dir=src, verify_venv=verify)

    return dest, bundle


@pytest.mark.parametrize("existing", [False, True])
def test_simultaneous_builder_cannot_enter(package, monkeypatch, existing):
    dest, bundle = package
    if existing:
        dest.mkdir()
        (dest / "notes").write_bytes(b"keep")
    build = release.subprocess.run
    started = False

    def overlap(argv, **kwargs):
        nonlocal started
        if not started:
            started = True
            with pytest.raises(FileExistsError):
                bundle()
            assert not (dest / WHEEL).exists()
        return build(argv, **kwargs)

    monkeypatch.setattr(release.subprocess, "run", overlap)
    result = bundle()
    assert started
    assert Path(result["sha256sums_file"]) == dest / "SHA256SUMS.txt"
    expected = {WHEEL, SDIST, "SHA256SUMS.txt", "release_manifest.json"}
    if existing:
        assert (dest / "notes").read_bytes() == b"keep"
        expected.add("notes")
    assert {p.name for p in dest.iterdir()} == expected
    with pytest.raises(FileExistsError):
        bundle()


@pytest.mark.parametrize("failure", ["timeout", "verify", "claimed"])
def test_no_partial_release_on_failure(package, monkeypatch, failure):
    dest, bundle = package
    dest.mkdir()
    (dest / "notes").write_bytes(b"keep")
    build = release.subprocess.run

    def interrupted(argv, **kwargs):
        assert 0 < kwargs["timeout"] <= 180
        result = build(argv, **kwargs)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(argv, 180)
        return result

    def verify(*args):
        if failure == "verify":
            raise RuntimeError("installation failed")
        (dest / "release_manifest.json").write_bytes(b"competing writer")
        return True, True, True

    monkeypatch.setattr(release.subprocess, "run", interrupted)
    monkeypatch.setattr(release, "_verify_installs", verify)
    errors = {"timeout": (RuntimeError, subprocess.TimeoutExpired), "verify": RuntimeError, "claimed": FileExistsError}
    with pytest.raises(errors[failure]):
        bundle(verify=True)
    expected = {"notes": b"keep"}
    if failure == "claimed":
        expected["release_manifest.json"] = b"competing writer"
    assert {p.name: p.read_bytes() for p in dest.iterdir()} == expected


def test_exclusive_late_conflict_rolls_back_own_files(package, monkeypatch):
    dest, bundle = package
    dest.mkdir()
    link = os.link

    def compete(src, dst, **kwargs):
        if Path(dst) == dest / "release_manifest.json":
            (dest / WHEEL).unlink()
            (dest / WHEEL).write_bytes(b"foreign wheel")
            Path(dst).write_bytes(b"foreign manifest")
        return link(src, dst, **kwargs)

    monkeypatch.setattr(release.os, "link", compete)
    with pytest.raises(FileExistsError):
        bundle()
    assert {p.name: p.read_bytes() for p in dest.iterdir()} == {
        WHEEL: b"foreign wheel", "release_manifest.json": b"foreign manifest",
    }


def test_build_hooks_share_one_deadline(package, monkeypatch):
    dest, bundle = package
    build = release.subprocess.run
    seen = []
    now = iter([100, 100, 240])
    from types import SimpleNamespace

    monkeypatch.setattr(release, "time", SimpleNamespace(monotonic=lambda: next(now)))

    def timed(argv, **kwargs):
        seen.append(kwargs["timeout"])
        return build(argv, **kwargs)

    monkeypatch.setattr(release.subprocess, "run", timed)
    bundle()
    # Both hooks use the same deadline; either can reach run() first.
    assert sorted(seen) == [40, 180]
    assert (dest / "release_manifest.json").is_file()


def test_failed_pass39_returns_original_result(monkeypatch):
    def declined(path, *, verify_venv):
        assert verify_venv
        return {"passed": False, "install_check": "failed",
                "sha256sums_file": str(path / "SHA256SUMS.txt")}

    monkeypatch.setattr(release, "build_release_bundle", declined)
    result = release.verify_pass39_release_packaging()
    assert result["install_check"] == "failed" and not result["passed"]
    assert result["sha256sums_verified"] is False
    assert result["sha256_tamper_control_caught"] is False


def test_skip_install_does_not_promote_warnings(tmp_path, monkeypatch):
    def warning(pkg, stage, final, verify_venv):
        assert not verify_venv
        (stage / "release_manifest.json").write_text("{}")
        return {"passed": False, "warning_free_build": False, "install_check": "skipped"}

    monkeypatch.setattr(release, "_build_bundle", warning)
    dest = tmp_path / "bundle"
    result = release.build_release_bundle(dest, verify_venv=False)
    assert not result["warning_free_build"]
    assert not dest.exists()
