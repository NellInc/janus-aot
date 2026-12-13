"""Standalone exports must publish once without replacing another writer's path."""
import ctypes
import errno
import sys

import pytest

from janus_aot import release_packager as release


def _stage_sample(_source, staged):
    (staged / "README.md").write_text("ours")
    return {"passed": True}


def test_directory_claimed_at_rename_is_preserved(tmp_path, monkeypatch):
    """Create the competing empty directory after the final preflight check."""
    dest = tmp_path / "export ü"
    monkeypatch.setattr(release, "_export_files", _stage_sample)
    rename = release.Path.rename
    claimed = []

    def race(staged, target):
        assert target == dest
        dest.mkdir()
        claimed.append(dest.stat())
        return rename(staged, target)

    monkeypatch.setattr(release.Path, "rename", race)
    with pytest.raises(FileExistsError):
        release.export_standalone_repo(dest)
    assert len(claimed) == 1
    assert dest.stat().st_ino == claimed[0].st_ino
    assert list(dest.iterdir()) == []
    assert not list(tmp_path.glob(".janus-export-*"))


@pytest.mark.skipif(sys.platform not in ("darwin", "linux"), reason="libc rename primitives")
def test_no_unsafe_rename_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(release, "_export_files", _stage_sample)
    monkeypatch.setattr(ctypes, "CDLL", lambda *args, **kwargs: object())
    dest = tmp_path / "fresh"
    with pytest.raises(OSError) as exc:
        release.export_standalone_repo(dest)
    assert exc.value.errno == errno.ENOTSUP
    assert not dest.exists()
    assert not list(tmp_path.glob(".janus-export-*"))

