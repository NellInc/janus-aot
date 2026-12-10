# Contributing to JANUS-AOT

JANUS-AOT is a clean-room Apache-2.0 universal ahead-of-time (AOT) binary lifter, hardener, protocol interposer, and cross-ISA recompiler.

## Clean-Room & Redistribution Rules

- Submit only original clean-room code and synthetic test fixtures.
- Never commit proprietary vendor drivers, OS system binaries, ROM dumps, or copyrighted firmware into the repository. Wild-binary verification tests read locally installed binaries at runtime without redistributing them.
- Keep core lifting, hardening, userland recompilation, and verification suites independent of Apple Rosetta 2 (`JANUS_NO_ROSETTA=1`).

## Local Development Setup

```bash
python3 -m pip install -e ".[dev]"
```

Run the fast smoke suite (`<60s`) before pushing:

```bash
python3 -B -m pytest -p no:cacheprovider -m fast -v tests/test_fast_smoke.py
```

Run the full verification gate before opening a release PR:

```bash
python3 -B -m pytest -p no:cacheprovider -v tests/
```

## Verification Expectations

- Every new ISA lifter, format parser, hardening guard, or userland ABI path must include a live mutation control demonstrating that injecting a real defect makes the check fail closed.
- Run `janus-aot package-release --out-dir /tmp/janus_dist --verify` to confirm warning-free PEP 517 wheel and sdist builds.
