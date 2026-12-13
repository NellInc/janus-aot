"""Regression cases for certification and release gates."""
from subprocess import CompletedProcess, TimeoutExpired
from unittest.mock import patch

import pytest
from janus_aot import certifier as c


@pytest.mark.parametrize("rc,out", [
    (17, ""), (0, ""), (0, "PASS:a\n"), (0, "PASS:a\nPASS:a\nDONE\n"),
    (1, "PASS:a\nPASS:b\nDONE\n"), (0, "FAIL:a\nPASS:b\nDONE\n"),
    (1, "FAIL:a\nFAIL:b\nDONE\nextra\n"),
])
def test_broken_runner_never_gets_credit(rc, out):
    with pytest.raises(RuntimeError):
        c._checked_cases(CompletedProcess([], rc, out, ""), ["a", "b"])


def test_semantic_mismatch_requires_intended_case():
    failures = c._checked_cases(CompletedProcess([], 1, "PASS:a\nFAIL:b\nDONE\n", ""), ["a", "b"])
    ref = c.RiscCertReport("riscv64", 8, 8, 0, [], False)
    mutant = c.RiscCertReport("riscv64", 8, 7, 1, failures, False)
    assert not c.mutation_detected(ref, mutant)
    mutant.failures = ["shifts_sra"]
    assert not c.mutation_detected(ref, mutant)
    assert ref.case_control_caught
    ref.observed_values = c._CLEAN_VALUES["riscv64"]
    mutant.observed_values = c._EXPECTED_VALUES["riscv64"]
    assert c.mutation_detected(ref, mutant)


@pytest.mark.parametrize("error", [TimeoutExpired([], 10), CompletedProcess([], 17, "", "")])
def test_mips_transport_failure(error):
    with patch.object(c.subprocess, "run", side_effect=[CompletedProcess([], 0, "", ""), error]):
        with pytest.raises((TimeoutExpired, RuntimeError)):
            c.certify_mips_semantics()


@pytest.mark.parametrize("arch", sorted(c._EXPECTED_VALUES))
def test_same_case_wrong_result_rejected(arch):
    n = c._CASE_COUNTS[arch]
    names = c._MUTATION_FAILURES[arch]
    ref = c.RiscCertReport(arch, n, n, 0, [], False, c._CLEAN_VALUES[arch])
    mut = c.RiscCertReport(arch, n, n-len(names), len(names), names, False, c._EXPECTED_VALUES[arch])
    assert c.mutation_detected(ref, mut)
    mut.observed_values = tuple(value ^ 1 for value in mut.observed_values)
    assert not c.mutation_detected(ref, mut)
    assert ref.case_control_caught


def test_full_risc_coverage_required():
    reps = {k: c.RiscCertReport(k, n, n, 0, [], True, c._CLEAN_VALUES[k],
                               c._EXPECTED_VALUES[k], True)
            for k, n in c._RISC_COUNTS.items()}
    assert c.risc_suite_passed(reps)
    assert not c.risc_suite_passed({})
    assert not c.risc_suite_passed(dict(reps, unknown=reps["ia64"]))
    reps.pop("ia64")
    assert not c.risc_suite_passed(reps)


@pytest.mark.parametrize("arch", ["pdp11", "z80"])
def test_case_control_is_not_value_evidence(arch):
    names = c._MUTATION_FAILURES[arch]
    ref = c.RiscCertReport(arch, 8, 8, 0, [], False)
    mut = c.RiscCertReport(arch, 8, 8-len(names), len(names), names, False)
    assert c.case_control_detected(ref, mut)
    assert not c.mutation_detected(ref, mut)
    mut.failures = names[:-1] + ["unrelated"]
    assert not c.case_control_detected(ref, mut)


@pytest.mark.parametrize("bad", [((1,), 0, 9), ((1,), 65, 9), ((2,), 1, 9), ((1,), 1, 8)])
def test_cf_must_be_only_delta_on_every_vector(bad):
    from janus_aot.rosetta_free_oracle import _exact_cf_mutation
    form = c.build_form_catalog()[0]
    ref = [((1,), 0, 9)] * 2
    flipped = ((1,), 1, 9)

    def caught(mut):
        return _exact_cf_mutation([form], 2, mut, ref, ref, "add_r32_r32")

    assert caught([flipped, flipped])
    assert not caught([flipped])
    assert not caught([flipped, bad])


def test_raw_failure_without_register_value_is_not_evidence():
    name = c._MUTATION_FAILURES["mips_le"][0]
    run = CompletedProcess([], 1, f"FAIL:{name}\nDONE\n", "")
    with pytest.raises(RuntimeError, match="witness"):
        c._semantic_report("mips_le", run, [name])


@pytest.mark.parametrize("target", ["add_r32_r32", "add_r64_r64", "adds_x_reg"])
def test_differential_report_requires_complete_validated_control(target):
    clean = c.CertReport(2, 2, 4, 2, 0, [], False)
    diff = target + (
        ":state=0:nz_nat=0x0:nz_lif=0x20000000:x0_nat=0x1:x0_lif=0x1"
        if target == "adds_x_reg" else
        "[s=0]: regs_arm=['0x1'] regs_x86=['0x1'] fl_arm=0x1 fl_x86=0x0 mem_eq=True"
    )
    mut = c.CertReport(1, 2, 2, 0, 1, [diff], False)
    assert not c._carry_control_passed(clean, mut, 2, 2, target)
    mut.mutation_caught = True
    assert c._carry_control_passed(clean, mut, 2, 2, target)
    mut.diffs[0] = diff.replace("0x20000000", "0x60000000").replace("fl_arm=0x1", "fl_arm=0x41")
    assert not c._carry_control_passed(clean, mut, 2, 2, target)
    mut.diffs[0] = diff
    mut.diffs.append("unexpected")
    assert not c._carry_control_passed(clean, mut, 2, 2, target)
    mut.diffs.pop()
    clean.total_runs -= 1
    assert not c._carry_control_passed(clean, mut, 2, 2, target)


def test_every_semantic_family_has_a_distinct_machine_control():
    assert set(c._CLEAN_VALUES) == set(c._EXPECTED_VALUES) == set(c._MUTATION_FAILURES)
    assert len(c._CLEAN_VALUES) == 16
    for arch, names in c._MUTATION_FAILURES.items():
        clean, mutant = c._CLEAN_VALUES[arch], c._EXPECTED_VALUES[arch]
        assert len(clean) == len(mutant) == len(names)
        assert all(left != right for left, right in zip(clean, mutant))


def test_delegated_sparc_rejects_same_case_wrong_sign_extension():
    names = ["alu_cc", "reg_windows", "shifts_sra", "mul_div", "branch_ds",
             "be_mem_loop", "sext_loads", "nested_calls"]
    rows = ["PASS:" + name for name in names]
    rows[2] = "VALUE:shifts_sra:1fdb8000\nFAIL:shifts_sra"
    rows[6] = "VALUE:sext_loads:0\nFAIL:sext_loads"
    run = CompletedProcess([], 1, "\n".join(rows + ["DONE"]), "")
    with pytest.raises(RuntimeError, match="Unexpected sparc outputs"):
        c._delegated_report("sparc", run, names, True)


def test_6502_mutation_rejects_extra_register_or_memory_delta(tmp_path):
    import shutil
    import subprocess

    cc = shutil.which("cc")
    if not cc:
        pytest.skip("Requires C compiler for the generated snapshot guard")
    guard = c._machine_guard("mos6502", "jsr_rts_php_plp", {"a": 0x42, "x": 0, "y": 0},
                             bytes(21) + b"\x42" + bytes(10), 32, True)
    source = tmp_path / "probe.c"
    binary = tmp_path / "probe"
    source.write_text(f"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {{
    struct {{ unsigned a, x, y; }} cpu = {{0x43, argc == 2, 0}};
    uint8_t ram[64] = {{0}};
    ram[53] = 0x43;
    ram[62] = argc == 3;
    {guard}
    return 0;
}}
""")
    subprocess.run([cc, str(source), "-o", str(binary)], check=True)
    assert subprocess.run([str(binary)], capture_output=True).returncode == 0
    for args in (["x"], ["x", "y"]):
        assert subprocess.run([str(binary), *args], capture_output=True).returncode == 2


def test_refuse_existing_export_and_source_overlap(tmp_path, monkeypatch):
    from janus_aot import release_packager as release
    src = tmp_path / "src"
    src.mkdir()
    src_sentinel = src / "keep_src"
    src_sentinel.write_bytes(b"src-keep")
    parent_sentinel = tmp_path / "keep_parent"
    parent_sentinel.write_bytes(b"parent-keep")
    monkeypatch.setattr(release, "__file__", str(src / "release_packager.py"))

    # 1. Existing nonempty dir -> FileExistsError, sentinel preserved
    user = tmp_path / "user"
    user.mkdir()
    marker = user / "keep"
    marker.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        release.export_standalone_repo(user)
    assert marker.read_bytes() == b"keep"

    # 2. Existing empty dir -> FileExistsError (never silently replaced by POSIX rename)
    empty = tmp_path / "empty_dir"
    empty.mkdir()
    with pytest.raises(FileExistsError):
        release.export_standalone_repo(empty)
    assert list(empty.iterdir()) == []

    # 3. Parent dir of package & package source dir itself & nested child inside source
    with pytest.raises((FileExistsError, ValueError)):
        release.export_standalone_repo(tmp_path)
    assert parent_sentinel.read_bytes() == b"parent-keep"
    with pytest.raises((FileExistsError, ValueError)):
        release.export_standalone_repo(src)
    assert src_sentinel.read_bytes() == b"src-keep"
    with pytest.raises(ValueError):
        release.export_standalone_repo(src / "nested")
    assert not (src / "nested").exists()

    # 4. Symlink / alias destinations (live link, dangling link, symlink alias into source)
    link_to_user = tmp_path / "link_to_user"
    link_to_user.symlink_to(user)
    with pytest.raises(FileExistsError):
        release.export_standalone_repo(link_to_user)
    assert link_to_user.is_symlink() and marker.read_bytes() == b"keep"

    dangling = tmp_path / "dangling_dest"
    dangling.symlink_to(tmp_path / "nonexistent_target")
    with pytest.raises(FileExistsError):
        release.export_standalone_repo(dangling)
    assert dangling.is_symlink() and not (tmp_path / "nonexistent_target").exists()

    alias_to_src = tmp_path / "alias_to_src"
    alias_to_src.symlink_to(src)
    with pytest.raises(ValueError):
        release.export_standalone_repo(alias_to_src / "via_alias")
    assert not (src / "via_alias").exists()

    # 5. Missing required files -> RuntimeError, zero leftover destination or staging dirs
    fresh = tmp_path / "fresh"
    with pytest.raises(RuntimeError):
        release.export_standalone_repo(fresh)
    assert not fresh.exists()
    assert list(tmp_path.glob(".janus-export-*")) == []

    # 6. Interrupted export mid-_export_files -> zero partial dest, zero staging leftovers, sentinels intact
    interrupted = tmp_path / "interrupted_dest"

    def partial_then_fail(_pkg_dir, staged_dir):
        (staged_dir / "README.md").write_bytes(b"partial")
        raise RuntimeError("interrupted mid-export")

    with monkeypatch.context() as m:
        m.setattr(release, "_export_files", partial_then_fail)
        with pytest.raises(RuntimeError, match="interrupted mid-export"):
            release.export_standalone_repo(interrupted)
    assert not interrupted.exists()
    assert list(tmp_path.glob(".janus-export-*")) == []
    assert marker.read_bytes() == b"keep"
    assert parent_sentinel.read_bytes() == b"parent-keep"
    assert src_sentinel.read_bytes() == b"src-keep"

    # 7. Valid export succeeds via single atomic directory rename (no per-child rename, no leftovers)
    for rel in ["LICENSE", "SECURITY.md", "CONTRIBUTING.md", "Dockerfile", "pyproject.toml",
                "README.md", ".github/workflows/janus-aot.yml", "fixtures_p63/Luminary099.bin"]:
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_bytes(b"synthetic")
    renames = []
    real_rename = release.Path.rename

    def tracked_rename(self, target):
        renames.append((self, target))
        return real_rename(self, target)

    with monkeypatch.context() as m:
        m.setattr(release.Path, "rename", tracked_rename)
        assert release.export_standalone_repo(fresh)["passed"]
    assert len(renames) == 1
    assert renames[0][0].name.startswith(".janus-export-")
    assert renames[0][1] == fresh
    assert list(tmp_path.glob(".janus-export-*")) == []
    assert (fresh / "fixtures_p63/Luminary099.bin").read_bytes() == b"synthetic"



@pytest.mark.parametrize("mode", ["absent", "failed", "retagged", "owned"])
def test_standalone_docker_cleanup(tmp_path, monkeypatch, mode):
    from janus_aot import release_packager as release

    monkeypatch.setattr(release.shutil, "which", lambda name: None if mode == "absent" else "docker")
    monkeypatch.setattr(release, "export_standalone_repo", lambda path: dict(passed=True))
    metadata = dict(passed=True, version="1", artifacts=[], warning_free_build=True,
                    install_check="passed", venv_install_verified=True)
    monkeypatch.setattr(release, "build_release_bundle", lambda *args, **kwargs: metadata)
    calls = []
    image = "sha256:" + "a" * 64

    def run(argv, **kwargs):
        import json
        from pathlib import Path
        calls.append(argv)
        if argv[1] == "build":
            if mode == "failed":
                return CompletedProcess(argv, 1, "", "build failed")
            Path(argv[argv.index("--iidfile") + 1]).write_text(image)
        if argv[1:3] == ["image", "inspect"]:
            return CompletedProcess(argv, 0, "other" if mode == "retagged" else image, "")
        if argv[1] == "run":
            assert argv[3] == image
            result = {"targets": list(range(144)), "passed": True,
                      "detected_sentinel": "JANUS-UNIX-V7-PDP11-1975!"}
            return CompletedProcess(argv, 0, "JANUS-AOT" if "--help" in argv else json.dumps(result), "")
        return CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(release.subprocess, "run", run)
    report = release.verify_pass44_docker_and_standalone_release()
    assert report["release_bundle"]["install_check"] == "passed"
    assert report["passed"] == (mode == "owned")
    assert all("-f" not in argv and "rmi" not in argv for argv in calls)
    deletes = [argv for argv in calls if argv[1:3] == ["image", "rm"]]
    assert len(deletes) == int(mode == "owned")
    if deletes:
        assert deletes[0][-1] == calls[0][calls[0].index("-t") + 1]
