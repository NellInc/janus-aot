# Security Policy

## Supported Versions

Security fixes apply to the latest `0.x` release line of `janus-aot`.

## Reporting a Vulnerability

Please report security vulnerabilities privately via the repository security advisory channel or directly to the maintainers before public disclosure. Include:

- Affected module and format/ISA (`formats.py`, `lift_*.py`, `converter_app.py`, `userland_recompiler.py`, `parser_fuzzer_and_host_proxies.py`, or `bt_hid_pqc_firewall.py`).
- Minimal reproducing binary or command.
- Observed impact (parser crash, OOM, path traversal, CFI bypass, or proxy fail-open).

## Security Invariants & Honest Evidence Boundaries

- **Bounded parsing:** `formats.py` enforces a 64 MiB image allocation cap (`_MAX_IMAGE_ALLOC_BYTES`), fuzz-tested across 56 format families (`806` adversarial inputs, `0` raw crashes, `0` OOMs).
- **Web UI boundaries (`converter_app.py`):** Binds to loopback (`127.0.0.1`) by default, rejects raw filesystem path parameters (`_FORBIDDEN_PATH_KEYS`), enforces a 32 MiB upload cap, serves downloads via opaque random tokens without path traversal, and skips auto-execution on untrusted uploaded userland binaries.
- **`--harden` vs `--fallback-interp`:** Strict fail-closed basic-block CFI is the default. `--harden` enforces deterministic stack canaries (`-11`), CFI allowlists (`-13`), MMIO bounds (`-14`), and loop-budget tripwires (`-15`). Opt-in `--fallback-interp` is strictly mutually exclusive with `--harden`.
- **Evidence Boundaries:** Clean-room lifted execution, differential certification, QEMU boots, and host interposer tests verify software behavior; they do not replace target-OS code signing, OEM Secure Boot keys, hardware qualification, or regulatory safety certification (`FDA`, `IEC 62304`, `IEC 61508`, `ISO 26262`, `EN 50128/50129`, `DO-178C`, `FCC/CE/ETSI`).

## Responsible Use & Dual-Use Scope

- **Local-only tool:** JANUS-AOT is intended to run locally on binaries the operator lawfully owns or is authorized to interoperate with, repair, preserve, or audit. Do not expose `converter_app.py` directly to the public internet as an unauthenticated upload service.
- **No signing or Secure Boot circumvention:** Emitted drivers and firmware artifacts are unsigned; target-OS activation requires legitimate user or OEM code-signing keys and entitlements.
- **Authorized defensive use:** Use for legacy hardware continuity, interoperability, defensive hardening (`--harden`, host protocol interposers), and authorized security research.
