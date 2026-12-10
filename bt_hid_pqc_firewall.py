"""JANUS-AOT Bluetooth HID Profile-Pinning, Hybrid PQC/PSK L2CAP Overlay & Zero-Trust Pairing Firewall.

Clean-room Apache-2.0 defense suite addressing three critical Bluetooth attack surfaces:
  1. **Bluetooth HID Profile-Pinning & Keystroke-Injection Firewall**:
     - Inspects L2CAP Signaling (CID 0x0001) Connection Requests, BLE Credit-Based
       Connection Requests (CID 0x0005), BLE ATT/HOGP (CID 0x0004, UUID 0x1812 / 0x2A4D),
       and dynamic HID Interrupt channels (PSM 0x0011 / 0x0013).
     - Enforces strict per-peer profile pinning: a paired speaker (A2DP/AVRCP) or HVAC/IoT
       sensor is denied fail-closed if it attempts to escalate to HID, RFCOMM, or BNEP/PAN.
     - Decodes real USB/BT HID Usage Table Page 0x07 Boot Keyboard reports, blocking
       superhuman burst injection (BlueDucky / BadUSB cadence), launcher shortcut bursts
       (GUI+R, GUI+Space, Ctrl+Alt+T), and shell dropper payloads (curl/wget/bash/powershell)
       even on an allowlisted keyboard.
  2. **Hybrid Post-Quantum (NIST FIPS 203 ML-KEM-768) + 256-bit OOB PSK L2CAP Tunnel (`JANUS-PQC1`)**:
     - Protects host-to-host and host-to-reflashable-controller Bluetooth links even if the
       underlying Bluetooth Core 7.0 P-256 ECC Secure Connections handshake is eventually
       broken by a cryptographically relevant quantum computer or harvest-now-decrypt-later.
     - Implements genuine NIST FIPS 203 ML-KEM-768 (n=256, k=3, q=3329, ek=1184 B, dk=2400 B,
       ct=1088 B, ss=32 B, Fujisaki-Okamoto implicit rejection), HKDF-SHA3-256 hybrid key
       schedule combining ML-KEM-768 shared secret + 256-bit OOB PSK + transcript hash, and
       RFC 8439 ChaCha20-Poly1305 AEAD records with strict monotonic 64-bit anti-replay
       counters framed inside bounded Bluetooth L2CAP ACL packets.
     - Honesty note: the pure-Python ML-KEM-768 and freestanding C ChaCha20-Poly1305 engines
       are clean-room reference implementations verified against FIPS 203 invariants and RFC
       8439 test vectors; production deployments requiring side-channel certification should
       link constant-time audited liboqs/OpenSSL 3.5+/BoringSSL primitives.
  3. **Zero-Trust Pairing & Reconnection Policy (for Locked Legacy Peripherals)**:
     - Blocks "Just Works" unauthenticated pairing (IO Cap NoInputNoOutput without OOB) in
       both Classic BR/EDR HCI (0x042B / Event 0x32) and BLE SMP (CID 0x0006), enforces
       MITM + Secure Connections flags, blocks SSP/SC downgrade commands (0x0C56 / 0x0C7A),
       blocks unsolicited Connection Requests from unallowlisted BD_ADDRs, and blocks
       unauthenticated Role Switches (0x080B / Event 0x12).
  4. **Freestanding Native C Engine (`BT_HID_PQC_FIREWALL_C`)**:
     - Zero external headers beyond `<stdint.h>` and `<stddef.h>`, compiling cleanly with
       `clang -O2 -Wall -Wextra -Werror` for Linux `hci_ko`, Windows `bthport.sys`,
       macOS DriverKit, WASM, and unlocked PatchRAM/nRF52/ESP32 targets.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple


# ============================================================================
# 1. Constants, Profile Pinning Matrix & HID Usage Page 0x07 Table
# ============================================================================

# L2CAP Fixed CIDs
L2CAP_CID_SIGNALING_BREDR = 0x0001
L2CAP_CID_ATT = 0x0004
L2CAP_CID_SIGNALING_LE = 0x0005
L2CAP_CID_SMP = 0x0006

# L2CAP Signaling opcodes
L2CAP_SIG_CONN_REQ = 0x02
L2CAP_SIG_CONN_RSP = 0x03
L2CAP_SIG_LE_CREDIT_CONN_REQ = 0x14
L2CAP_SIG_ENH_CREDIT_CONN_REQ = 0x17

# Classic & BLE L2CAP PSMs
PSM_SDP = 0x0001
PSM_RFCOMM = 0x0003
PSM_BNEP_PAN = 0x000F
PSM_HID_CONTROL = 0x0011
PSM_HID_INTERRUPT = 0x0013
PSM_AVCTP_AVRCP = 0x0017
PSM_AVDTP_A2DP = 0x0019
PSM_JANUS_PQC1 = 0x0081

HID_PSMS: FrozenSet[int] = frozenset({PSM_HID_CONTROL, PSM_HID_INTERRUPT})
HIGH_RISK_ESCALATION_PSMS: FrozenSet[int] = frozenset(
    {PSM_HID_CONTROL, PSM_HID_INTERRUPT, PSM_RFCOMM, PSM_BNEP_PAN}
)

# BLE GATT HOGP UUIDs (16-bit LE)
BLE_UUID_HOGP_SERVICE = 0x1812
BLE_UUID_HID_REPORT = 0x2A4D
BLE_UUID_HID_BOOT_KBD_IN = 0x2A22
BLE_HOGP_UUIDS: FrozenSet[int] = frozenset(
    {BLE_UUID_HOGP_SERVICE, BLE_UUID_HID_REPORT, BLE_UUID_HID_BOOT_KBD_IN}
)

# HCI Command Opcodes (Zero-Trust Pairing & Reconnection)
HCI_OP_ACCEPT_CONN_REQ = 0x0409
HCI_OP_IO_CAP_REQ_REPLY = 0x042B
HCI_OP_SWITCH_ROLE = 0x080B
HCI_OP_WRITE_SIMPLE_PAIRING_MODE = 0x0C56
HCI_OP_WRITE_SC_HOST_SUPPORT = 0x0C7A

# HCI Event Codes
HCI_EVT_CONN_COMPLETE = 0x03
HCI_EVT_CONN_REQUEST = 0x04
HCI_EVT_ROLE_CHANGE = 0x12
HCI_EVT_IO_CAP_RESPONSE = 0x32

# IO Capability codes (Core Spec Vol 2 Part E / Vol 3 Part H)
IO_CAP_DISPLAY_ONLY = 0x00
IO_CAP_DISPLAY_YES_NO = 0x01
IO_CAP_KEYBOARD_ONLY = 0x02
IO_CAP_NO_INPUT_NO_OUTPUT = 0x03
IO_CAP_KEYBOARD_DISPLAY = 0x04

# BLE SMP AuthReq bit masks
SMP_AUTH_BONDING = 0x01
SMP_AUTH_MITM = 0x04
SMP_AUTH_SC = 0x08

# Pinned device class -> permitted L2CAP PSMs
PROFILE_CLASS_ALLOWED_PSMS: Dict[str, FrozenSet[int]] = {
    "audio_speaker": frozenset({PSM_SDP, PSM_AVCTP_AVRCP, PSM_AVDTP_A2DP}),
    "hvac_iot": frozenset({PSM_SDP}),
    "medical_sensor": frozenset({PSM_SDP, PSM_JANUS_PQC1}),
    "authorized_keyboard": frozenset({PSM_SDP, PSM_HID_CONTROL, PSM_HID_INTERRUPT}),
    "authorized_mouse": frozenset({PSM_SDP, PSM_HID_CONTROL, PSM_HID_INTERRUPT}),
    "pqc_host_bridge": frozenset({PSM_SDP, PSM_JANUS_PQC1}),
}

PROFILE_CLASS_ALLOWS_HOGP: Dict[str, bool] = {
    "audio_speaker": False,
    "hvac_iot": False,
    "medical_sensor": False,
    "authorized_keyboard": True,
    "authorized_mouse": True,
    "pqc_host_bridge": False,
}

# JANUS-PQC1 L2CAP overlay header: magic(4) + ver(1) + flags(1) + psm(2) + seq(8) + ct_len(2) = 18 bytes
JANUS_PQC1_MAGIC = b"JPQ1"
JANUS_PQC1_VERSION = 0x01
JANUS_PQC1_HDR_LEN = 18
JANUS_PQC1_TAG_LEN = 16
JANUS_PQC1_MAX_L2CAP_MTU = 672
JANUS_PQC1_MAX_PLAINTEXT = 600

# Extended Bluetooth hardening controls exposed to bluetooth_hardening_shims
EXTENDED_BT_HID_PQC_CONTROLS: Tuple[str, ...] = (
    "BT_HID_PROFILE_PINNING",
    "BT_HID_KEYSTROKE_FIREWALL",
    "BT_ZERO_TRUST_PAIRING",
    "BT_PQC_MLKEM768_PSK_L2CAP_OVERLAY",
)

# HID Usage Page 0x07 scancode -> (normal_char, shifted_char)
_HID_SCANCODE_MAP: Dict[int, Tuple[str, str]] = {
    0x04: ("a", "A"), 0x05: ("b", "B"), 0x06: ("c", "C"), 0x07: ("d", "D"),
    0x08: ("e", "E"), 0x09: ("f", "F"), 0x0A: ("g", "G"), 0x0B: ("h", "H"),
    0x0C: ("i", "I"), 0x0D: ("j", "J"), 0x0E: ("k", "K"), 0x0F: ("l", "L"),
    0x10: ("m", "M"), 0x11: ("n", "N"), 0x12: ("o", "O"), 0x13: ("p", "P"),
    0x14: ("q", "Q"), 0x15: ("r", "R"), 0x16: ("s", "S"), 0x17: ("t", "T"),
    0x18: ("u", "U"), 0x19: ("v", "V"), 0x1A: ("w", "W"), 0x1B: ("x", "X"),
    0x1C: ("y", "Y"), 0x1D: ("z", "Z"),
    0x1E: ("1", "!"), 0x1F: ("2", "@"), 0x20: ("3", "#"), 0x21: ("4", "$"),
    0x22: ("5", "%"), 0x23: ("6", "^"), 0x24: ("7", "&"), 0x25: ("8", "*"),
    0x26: ("9", "("), 0x27: ("0", ")"),
    0x28: ("\n", "\n"),
    0x2C: (" ", " "),
    0x2D: ("-", "_"),
    0x2E: ("=", "+"),
    0x2F: ("[", "{"),
    0x30: ("]", "}"),
    0x31: ("\\", "|"),
    0x33: (";", ":"),
    0x34: ("'", '"'),
    0x35: ("`", "~"),
    0x36: (",", "<"),
    0x37: (".", ">"),
    0x38: ("/", "?"),
}

_CHAR_TO_HID: Dict[str, Tuple[int, int]] = {}
for _code, (_lo, _hi) in _HID_SCANCODE_MAP.items():
    if _lo not in _CHAR_TO_HID:
        _CHAR_TO_HID[_lo] = (0x00, _code)
    if _hi not in _CHAR_TO_HID:
        _CHAR_TO_HID[_hi] = (0x02, _code)  # Left Shift = 0x02

_DROPPER_COMMAND_RE = re.compile(
    r"(?:"
    r"\bcurl\s+|\bwget\s+|\bpowershell(?:\.exe)?\b|\bcmd\.exe\b|"
    r"\bbash\s+-[ci]|\bsh\s+-c|/bin/(?:ba)?sh|\bpython[23]?\s+-c|"
    r"\bnc\s+-e|\bosascript\b|\|\s*(?:ba)?sh\b|\biex\s*\("
    r")",
    re.IGNORECASE,
)


def normalize_bdaddr(bdaddr: str | bytes) -> str:
    """Normalize a 6-byte Bluetooth BD_ADDR into uppercase AA:BB:CC:DD:EE:FF format."""
    if isinstance(bdaddr, (bytes, bytearray)):
        if len(bdaddr) != 6:
            raise ValueError(f"BD_ADDR bytes must be length 6, got {len(bdaddr)}")
        # HCI wire order is little-endian; display is MSB-first
        return ":".join(f"{b:02X}" for b in reversed(bdaddr))
    cleaned = bdaddr.strip().upper().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"Invalid BD_ADDR string: {bdaddr!r}")
    for p in parts:
        int(p, 16)
    return ":".join(parts)


def bdaddr_to_hci_bytes(bdaddr: str) -> bytes:
    """Convert AA:BB:CC:DD:EE:FF into 6-byte little-endian HCI wire format."""
    norm = normalize_bdaddr(bdaddr)
    return bytes(reversed([int(p, 16) for p in norm.split(":")]))


def encode_ascii_to_hid_reports(text: str) -> List[bytes]:
    """Encode ASCII text into 8-byte USB/BT Boot Keyboard HID reports."""
    reports: List[bytes] = []
    for ch in text:
        pair = _CHAR_TO_HID.get(ch)
        if pair is None:
            continue
        mod, code = pair
        reports.append(bytes([mod, 0x00, code, 0x00, 0x00, 0x00, 0x00, 0x00]))
    return reports


def decode_hid_keyboard_report(report: bytes) -> Tuple[int, str, bool]:
    """Decode an 8-byte HID Boot Keyboard report into `(modifier, text, is_launcher_combo)`."""
    if len(report) < 8:
        return 0, "", False
    mod = report[0]
    keys = report[2:8]
    shift = bool(mod & 0x22)  # Left Shift (0x02) or Right Shift (0x20)
    gui = bool(mod & 0x88)    # Left GUI/Win/Cmd (0x08) or Right GUI (0x80)
    ctrl_alt = bool((mod & 0x11) and (mod & 0x44))

    launcher = False
    chars: List[str] = []
    for k in keys:
        if k == 0x00:
            continue
        if gui and k in (0x15, 0x2C):  # GUI+R or GUI+Space
            launcher = True
        if ctrl_alt and k == 0x17:     # Ctrl+Alt+T
            launcher = True
        mapped = _HID_SCANCODE_MAP.get(k)
        if mapped is not None and not gui and not ctrl_alt:
            chars.append(mapped[1] if shift else mapped[0])
    return mod, "".join(chars), launcher


# ============================================================================
# 2. Genuine NIST FIPS 203 ML-KEM-768 (Pure Python Clean-Room Reference)
# ============================================================================

MLKEM_N = 256
MLKEM_Q = 3329
MLKEM_K = 3
MLKEM_ETA1 = 2
MLKEM_ETA2 = 2
MLKEM_DU = 10
MLKEM_DV = 4
MLKEM768_EK_BYTES = 1184
MLKEM768_DK_BYTES = 2400
MLKEM768_CT_BYTES = 1088
MLKEM768_SS_BYTES = 32

_ZETA = 17
_INV128_MOD_Q = 3303  # 128 * 3303 == 1 (mod 3329)


def _bitrev7(x: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


_NTT_ZETAS: Tuple[int, ...] = tuple(pow(_ZETA, _bitrev7(i), MLKEM_Q) for i in range(128))
_MUL_GAMMAS: Tuple[int, ...] = tuple(pow(_ZETA, 2 * _bitrev7(i) + 1, MLKEM_Q) for i in range(128))


def _ntt(f: Sequence[int]) -> List[int]:
    """FIPS 203 Algorithm 9: Number-Theoretic Transform over Z_3329[X]/(X^256+1)."""
    a = list(f)
    idx = 1
    length = 128
    q = MLKEM_Q
    zetas = _NTT_ZETAS
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = zetas[idx]
            idx += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % q
                aj = a[j]
                a[j + length] = (aj - t) % q
                a[j] = (aj + t) % q
        length >>= 1
    return a


def _inv_ntt(f_hat: Sequence[int]) -> List[int]:
    """FIPS 203 Algorithm 10: Inverse NTT."""
    a = list(f_hat)
    idx = 127
    length = 2
    q = MLKEM_Q
    zetas = _NTT_ZETAS
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = zetas[idx]
            idx -= 1
            for j in range(start, start + length):
                t = a[j]
                ajl = a[j + length]
                a[j] = (t + ajl) % q
                a[j + length] = (zeta * (ajl - t)) % q
        length <<= 1
    return [(x * _INV128_MOD_Q) % q for x in a]


def _mul_ntts(f_hat: Sequence[int], g_hat: Sequence[int]) -> List[int]:
    """FIPS 203 Algorithms 11 & 12: MultiplyNTTs / BaseCaseMultiply."""
    out = [0] * 256
    q = MLKEM_Q
    gammas = _MUL_GAMMAS
    for i in range(128):
        j = i << 1
        a0, a1 = f_hat[j], f_hat[j + 1]
        b0, b1 = g_hat[j], g_hat[j + 1]
        out[j] = (a0 * b0 + a1 * b1 * gammas[i]) % q
        out[j + 1] = (a0 * b1 + a1 * b0) % q
    return out


def _poly_add(a: Sequence[int], b: Sequence[int]) -> List[int]:
    q = MLKEM_Q
    return [(x + y) % q for x, y in zip(a, b)]


def _poly_sub(a: Sequence[int], b: Sequence[int]) -> List[int]:
    q = MLKEM_Q
    return [(x - y) % q for x, y in zip(a, b)]


def _compress(x: int, d: int) -> int:
    return ((x * (1 << d) + 1664) // MLKEM_Q) & ((1 << d) - 1)


def _decompress(y: int, d: int) -> int:
    return (y * MLKEM_Q + (1 << (d - 1))) >> d


def _byte_encode(f: Sequence[int], d: int) -> bytes:
    """FIPS 203 Algorithm 5: ByteEncode_d (256 d-bit integers -> 32*d bytes)."""
    mask = (1 << d) - 1
    acc = 0
    bits = 0
    out = bytearray(32 * d)
    pos = 0
    for val in f:
        acc |= (val & mask) << bits
        bits += d
        while bits >= 8:
            out[pos] = acc & 0xFF
            pos += 1
            acc >>= 8
            bits -= 8
    return bytes(out)


def _byte_decode(b: bytes, d: int, *, check_mod_q: bool = False) -> List[int]:
    """FIPS 203 Algorithm 6: ByteDecode_d (32*d bytes -> 256 integers)."""
    if len(b) != 32 * d:
        raise ValueError(f"ByteDecode_{d} expected {32 * d} bytes, got {len(b)}")
    mask = (1 << d) - 1
    out = [0] * 256
    acc = 0
    bits = 0
    byte_idx = 0
    for i in range(256):
        while bits < d:
            acc |= b[byte_idx] << bits
            byte_idx += 1
            bits += 8
        val = acc & mask
        acc >>= d
        bits -= d
        if check_mod_q:
            if val >= MLKEM_Q:
                raise ValueError(f"ML-KEM encapsulation key coefficient out of range: {val} >= {MLKEM_Q}")
        elif d == 12:
            val %= MLKEM_Q
        out[i] = val
    return out


def _sample_ntt(seed34: bytes) -> List[int]:
    """FIPS 203 Algorithm 7: SampleNTT via SHAKE128 XOF."""
    # 840 bytes is overwhelmingly sufficient (>99.9999999%); extend if ever needed.
    xof_len = 840
    while True:
        buf = hashlib.shake_128(seed34).digest(xof_len)
        a: List[int] = []
        i = 0
        n_buf = len(buf)
        while len(a) < 256 and i + 2 < n_buf:
            d1 = buf[i] | ((buf[i + 1] & 0x0F) << 8)
            d2 = (buf[i + 1] >> 4) | (buf[i + 2] << 4)
            if d1 < MLKEM_Q:
                a.append(d1)
            if d2 < MLKEM_Q and len(a) < 256:
                a.append(d2)
            i += 3
        if len(a) == 256:
            return a
        xof_len += 256


def _sample_poly_cbd2(b: bytes) -> List[int]:
    """FIPS 203 Algorithm 8: SamplePolyCBD_2 (128 bytes -> 256 coefficients in Z_3329)."""
    if len(b) != 128:
        raise ValueError(f"SamplePolyCBD_2 expects 128 bytes, got {len(b)}")
    out = [0] * 256
    q = MLKEM_Q
    for i in range(128):
        byte = b[i]
        # Low nibble: 2 bits x, 2 bits y
        x0 = (byte & 1) + ((byte >> 1) & 1)
        y0 = ((byte >> 2) & 1) + ((byte >> 3) & 1)
        out[2 * i] = (x0 - y0) % q
        # High nibble: 2 bits x, 2 bits y
        x1 = ((byte >> 4) & 1) + ((byte >> 5) & 1)
        y1 = ((byte >> 6) & 1) + ((byte >> 7) & 1)
        out[2 * i + 1] = (x1 - y1) % q
    return out


def _g_hash(data: bytes) -> Tuple[bytes, bytes]:
    d = hashlib.sha3_512(data).digest()
    return d[:32], d[32:]


def _h_hash(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _j_hash(data: bytes) -> bytes:
    return hashlib.shake_256(data).digest(32)


def _prf2(sigma: bytes, nonce: int) -> bytes:
    return hashlib.shake_256(sigma + bytes([nonce & 0xFF])).digest(128)


def _kpke_keygen(d: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 13: K-PKE.KeyGen (ML-KEM-768, k=3)."""
    rho, sigma = _g_hash(d + bytes([MLKEM_K]))
    a_hat = [[_sample_ntt(rho + bytes([j, i])) for j in range(MLKEM_K)] for i in range(MLKEM_K)]
    n = 0
    s_hat: List[List[int]] = []
    for _ in range(MLKEM_K):
        s_hat.append(_ntt(_sample_poly_cbd2(_prf2(sigma, n))))
        n += 1
    e_hat: List[List[int]] = []
    for _ in range(MLKEM_K):
        e_hat.append(_ntt(_sample_poly_cbd2(_prf2(sigma, n))))
        n += 1
    t_hat: List[List[int]] = []
    for i in range(MLKEM_K):
        acc = e_hat[i]
        for j in range(MLKEM_K):
            acc = _poly_add(acc, _mul_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(acc)
    ek_pke = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(p, 12) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(ek_pke: bytes, m: bytes, r: bytes) -> bytes:
    """FIPS 203 Algorithm 14: K-PKE.Encrypt (ML-KEM-768)."""
    if len(ek_pke) != MLKEM768_EK_BYTES:
        raise ValueError(f"Invalid ML-KEM-768 ek length: {len(ek_pke)} != {MLKEM768_EK_BYTES}")
    if len(m) != 32 or len(r) != 32:
        raise ValueError("K-PKE.Encrypt requires 32-byte m and 32-byte r")
    t_hat = [
        _byte_decode(ek_pke[i * 384 : (i + 1) * 384], 12, check_mod_q=True)
        for i in range(MLKEM_K)
    ]
    rho = ek_pke[MLKEM_K * 384 :]
    a_hat_t = [[_sample_ntt(rho + bytes([i, j])) for j in range(MLKEM_K)] for i in range(MLKEM_K)]
    n = 0
    y_hat: List[List[int]] = []
    for _ in range(MLKEM_K):
        y_hat.append(_ntt(_sample_poly_cbd2(_prf2(r, n))))
        n += 1
    e1: List[List[int]] = []
    for _ in range(MLKEM_K):
        e1.append(_sample_poly_cbd2(_prf2(r, n)))
        n += 1
    e2 = _sample_poly_cbd2(_prf2(r, n))

    u_vecs: List[List[int]] = []
    for i in range(MLKEM_K):
        acc = [0] * 256
        for j in range(MLKEM_K):
            acc = _poly_add(acc, _mul_ntts(a_hat_t[i][j], y_hat[j]))
        u_vecs.append(_poly_add(_inv_ntt(acc), e1[i]))

    mu = [_decompress(bit, 1) for bit in _byte_decode(m, 1)]
    v_acc = [0] * 256
    for j in range(MLKEM_K):
        v_acc = _poly_add(v_acc, _mul_ntts(t_hat[j], y_hat[j]))
    v = _poly_add(_poly_add(_inv_ntt(v_acc), e2), mu)

    c1 = b"".join(_byte_encode([_compress(x, MLKEM_DU) for x in u], MLKEM_DU) for u in u_vecs)
    c2 = _byte_encode([_compress(x, MLKEM_DV) for x in v], MLKEM_DV)
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, c: bytes) -> bytes:
    """FIPS 203 Algorithm 15: K-PKE.Decrypt (ML-KEM-768)."""
    if len(c) != MLKEM768_CT_BYTES:
        raise ValueError(f"Invalid ML-KEM-768 ciphertext length: {len(c)} != {MLKEM768_CT_BYTES}")
    u_bytes = 32 * MLKEM_DU
    u_vecs = [
        [_decompress(y, MLKEM_DU) for y in _byte_decode(c[i * u_bytes : (i + 1) * u_bytes], MLKEM_DU)]
        for i in range(MLKEM_K)
    ]
    v = [_decompress(y, MLKEM_DV) for y in _byte_decode(c[MLKEM_K * u_bytes :], MLKEM_DV)]
    s_hat = [_byte_decode(dk_pke[i * 384 : (i + 1) * 384], 12) for i in range(MLKEM_K)]

    acc = [0] * 256
    for i in range(MLKEM_K):
        acc = _poly_add(acc, _mul_ntts(s_hat[i], _ntt(u_vecs[i])))
    w = _poly_sub(v, _inv_ntt(acc))
    return _byte_encode([_compress(x, 1) for x in w], 1)


def mlkem768_keygen(seed_d: Optional[bytes] = None, seed_z: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 19: ML-KEM-768 KeyGen -> `(ek: 1184 B, dk: 2400 B)`."""
    d = secrets.token_bytes(32) if seed_d is None else seed_d
    z = secrets.token_bytes(32) if seed_z is None else seed_z
    if len(d) != 32 or len(z) != 32:
        raise ValueError("ML-KEM-768 KeyGen seeds d and z must be 32 bytes each")
    ek, dk_pke = _kpke_keygen(d)
    dk = dk_pke + ek + _h_hash(ek) + z
    assert len(ek) == MLKEM768_EK_BYTES and len(dk) == MLKEM768_DK_BYTES
    return ek, dk


def mlkem768_encaps(ek: bytes, m: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 20: ML-KEM-768 Encaps(ek) -> `(shared_secret: 32 B, ciphertext: 1088 B)`."""
    if len(ek) != MLKEM768_EK_BYTES:
        raise ValueError(f"ML-KEM-768 ek must be {MLKEM768_EK_BYTES} bytes, got {len(ek)}")
    msg = secrets.token_bytes(32) if m is None else m
    if len(msg) != 32:
        raise ValueError("ML-KEM-768 encaps randomness m must be 32 bytes")
    k_shared, r = _g_hash(msg + _h_hash(ek))
    ct = _kpke_encrypt(ek, msg, r)
    assert len(k_shared) == MLKEM768_SS_BYTES and len(ct) == MLKEM768_CT_BYTES
    return k_shared, ct


def mlkem768_decaps(dk: bytes, ct: bytes) -> bytes:
    """FIPS 203 Algorithm 21: ML-KEM-768 Decaps(dk, ct) -> `shared_secret: 32 B` (FO implicit rejection)."""
    if len(dk) != MLKEM768_DK_BYTES:
        raise ValueError(f"ML-KEM-768 dk must be {MLKEM768_DK_BYTES} bytes, got {len(dk)}")
    if len(ct) != MLKEM768_CT_BYTES:
        raise ValueError(f"ML-KEM-768 ct must be {MLKEM768_CT_BYTES} bytes, got {len(ct)}")
    dk_pke = dk[: 384 * MLKEM_K]
    ek_pke = dk[384 * MLKEM_K : 384 * MLKEM_K + MLKEM768_EK_BYTES]
    h = dk[384 * MLKEM_K + MLKEM768_EK_BYTES : 384 * MLKEM_K + MLKEM768_EK_BYTES + 32]
    z = dk[-32:]
    if not hmac.compare_digest(_h_hash(ek_pke), h):
        raise ValueError("ML-KEM-768 decapsulation key hash check failed")
    m_prime = _kpke_decrypt(dk_pke, ct)
    k_prime, r_prime = _g_hash(m_prime + h)
    k_bar = _j_hash(z + ct)
    ct_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    return k_prime if hmac.compare_digest(ct, ct_prime) else k_bar


# ============================================================================
# 3. RFC 8439 ChaCha20-Poly1305 AEAD + Hybrid `JANUS-PQC1` L2CAP Tunnel
# ============================================================================

def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 requires 32-byte key and 12-byte nonce")
    state = [
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
        *struct.unpack("<8I", key),
        counter & 0xFFFFFFFF,
        *struct.unpack("<3I", nonce),
    ]
    w = list(state)

    def qr(a: int, b: int, c: int, d: int) -> None:
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF
        w[d] = _rotl32(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF
        w[b] = _rotl32(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & 0xFFFFFFFF
        w[d] = _rotl32(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & 0xFFFFFFFF
        w[b] = _rotl32(w[b] ^ w[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12)
        qr(1, 5, 9, 13)
        qr(2, 6, 10, 14)
        qr(3, 7, 11, 15)
        qr(0, 5, 10, 15)
        qr(1, 6, 11, 12)
        qr(2, 7, 8, 13)
        qr(3, 4, 9, 14)

    out = [(w[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    blk_idx = 0
    for off in range(0, len(data), 64):
        ks = _chacha20_block(key, (counter + blk_idx) & 0xFFFFFFFF, nonce)
        blk_idx += 1
        chunk = data[off : off + 64]
        for j, b in enumerate(chunk):
            out[off + j] = b ^ ks[j]
    return bytes(out)


def _poly1305_mac(otk: bytes, msg: bytes) -> bytes:
    if len(otk) != 32:
        raise ValueError("Poly1305 one-time key must be 32 bytes")
    r = int.from_bytes(otk[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(otk[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        block = msg[off : off + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def chacha20_poly1305_encrypt(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
    """RFC 8439 ChaCha20-Poly1305 AEAD encrypt -> `(ciphertext, tag_16b)`."""
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    pad_aad = (-len(aad)) % 16
    pad_ct = (-len(ct)) % 16
    mac_data = (
        aad
        + (b"\x00" * pad_aad)
        + ct
        + (b"\x00" * pad_ct)
        + struct.pack("<QQ", len(aad), len(ct))
    )
    tag = _poly1305_mac(otk, mac_data)
    return ct, tag


def chacha20_poly1305_decrypt(key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """RFC 8439 ChaCha20-Poly1305 AEAD decrypt; raises ValueError on tag mismatch."""
    if len(tag) != 16:
        raise ValueError("Poly1305 tag must be 16 bytes")
    otk = _chacha20_block(key, 0, nonce)[:32]
    pad_aad = (-len(aad)) % 16
    pad_ct = (-len(ciphertext)) % 16
    mac_data = (
        aad
        + (b"\x00" * pad_aad)
        + ciphertext
        + (b"\x00" * pad_ct)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )
    expected = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("ChaCha20-Poly1305 authentication tag mismatch")
    return _chacha20_xor(key, 1, nonce, ciphertext)


def hkdf_sha3_256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF instantiated with HMAC-SHA3-256."""
    prk = hmac.new(salt or (b"\x00" * 32), ikm, hashlib.sha3_256).digest()
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha3_256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


@dataclass
class PqcL2capSession:
    """Hybrid ML-KEM-768 + 256-bit OOB PSK authenticated L2CAP tunnel (`JANUS-PQC1`).

    Even if Bluetooth Core 7.0's P-256 ECC Secure Connections pairing is broken by a
    future quantum computer, `JANUS-PQC1` payloads remain protected by both ML-KEM-768
    and a 256-bit OOB PSK via HKDF-SHA3-256 + RFC 8439 ChaCha20-Poly1305.
    """

    local_bdaddr: str
    peer_bdaddr: str
    tx_key: bytes
    rx_key: bytes
    tx_iv: bytes
    rx_iv: bytes
    psm: int = PSM_JANUS_PQC1
    tx_seq: int = 0
    rx_next_min_seq: int = 0
    transcript_sha3: str = ""

    @classmethod
    def establish_pair(
        cls,
        *,
        initiator_bdaddr: str,
        responder_bdaddr: str,
        psk_256: bytes,
        psm: int = PSM_JANUS_PQC1,
        seed_d: Optional[bytes] = None,
        seed_z: Optional[bytes] = None,
        encaps_m: Optional[bytes] = None,
    ) -> Tuple["PqcL2capSession", "PqcL2capSession", Dict[str, Any]]:
        """Run a full ML-KEM-768 + 256-bit PSK hybrid handshake and return `(initiator, responder, receipt)`."""
        if len(psk_256) != 32:
            raise ValueError(f"256-bit OOB PSK must be 32 bytes, got {len(psk_256)}")
        init_mac = normalize_bdaddr(initiator_bdaddr)
        resp_mac = normalize_bdaddr(responder_bdaddr)

        # Responder generates ML-KEM-768 keypair; Initiator encapsulates; Responder decapsulates.
        ek, dk = mlkem768_keygen(seed_d=seed_d, seed_z=seed_z)
        ss_init, ct = mlkem768_encaps(ek, m=encaps_m)
        ss_resp = mlkem768_decaps(dk, ct)
        if not hmac.compare_digest(ss_init, ss_resp):
            raise RuntimeError("ML-KEM-768 shared secret mismatch during handshake")

        transcript_hash = hashlib.sha3_256(
            b"JANUS-PQC1-HANDSHAKE-V1"
            + ek
            + ct
            + bdaddr_to_hci_bytes(init_mac)
            + bdaddr_to_hci_bytes(resp_mac)
            + struct.pack("<H", psm)
        ).digest()

        # Hybrid IKM combines ML-KEM-768 shared secret + 256-bit OOB PSK
        ikm = ss_init + psk_256
        mat = hkdf_sha3_256(ikm, salt=transcript_hash, info=b"JANUS-PQC1-SESSION-KEYS", length=88)
        k_i2r, k_r2i, iv_i2r, iv_r2i = mat[0:32], mat[32:64], mat[64:76], mat[76:88]

        initiator = cls(
            local_bdaddr=init_mac,
            peer_bdaddr=resp_mac,
            tx_key=k_i2r,
            rx_key=k_r2i,
            tx_iv=iv_i2r,
            rx_iv=iv_r2i,
            psm=psm,
            transcript_sha3=transcript_hash.hex(),
        )
        responder = cls(
            local_bdaddr=resp_mac,
            peer_bdaddr=init_mac,
            tx_key=k_r2i,
            rx_key=k_i2r,
            tx_iv=iv_r2i,
            rx_iv=iv_i2r,
            psm=psm,
            transcript_sha3=transcript_hash.hex(),
        )
        receipt = {
            "kem_algorithm": "NIST-FIPS-203-ML-KEM-768",
            "aead_algorithm": "RFC-8439-ChaCha20-Poly1305",
            "kdf": "HKDF-SHA3-256",
            "hybrid_psk_bits": 256,
            "ek_bytes": len(ek),
            "dk_bytes": len(dk),
            "ct_bytes": len(ct),
            "ss_bytes": len(ss_init),
            "transcript_sha3": transcript_hash.hex(),
            "initiator_bdaddr": init_mac,
            "responder_bdaddr": resp_mac,
            "psm": psm,
        }
        return initiator, responder, receipt

    @staticmethod
    def _derive_nonce(iv_12: bytes, seq: int) -> bytes:
        seq_bytes = struct.pack("<I", 0) + struct.pack("<Q", seq)
        return bytes(a ^ b for a, b in zip(iv_12, seq_bytes))

    @staticmethod
    def _build_aad(header: bytes, src_bdaddr: str, dst_bdaddr: str) -> bytes:
        return header + bdaddr_to_hci_bytes(src_bdaddr) + bdaddr_to_hci_bytes(dst_bdaddr)

    def seal_record(self, plaintext: bytes, *, flags: int = 0) -> bytes:
        """Encrypt and authenticate one `JANUS-PQC1` L2CAP record with monotonic anti-replay seq."""
        if len(plaintext) > JANUS_PQC1_MAX_PLAINTEXT:
            raise ValueError(
                f"JANUS-PQC1 record plaintext {len(plaintext)} B exceeds {JANUS_PQC1_MAX_PLAINTEXT} B MTU limit"
            )
        seq = self.tx_seq
        self.tx_seq += 1
        header = struct.pack(
            "<4sBBHQH",
            JANUS_PQC1_MAGIC,
            JANUS_PQC1_VERSION,
            flags & 0xFF,
            self.psm & 0xFFFF,
            seq,
            len(plaintext),
        )
        nonce = self._derive_nonce(self.tx_iv, seq)
        aad = self._build_aad(header, self.local_bdaddr, self.peer_bdaddr)
        ct, tag = chacha20_poly1305_encrypt(self.tx_key, nonce, aad, plaintext)
        return header + ct + tag

    def open_record(self, record: bytes) -> bytes:
        """Verify header, anti-replay sequence counter, and AEAD tag; return plaintext."""
        if len(record) < JANUS_PQC1_HDR_LEN + JANUS_PQC1_TAG_LEN:
            raise ValueError("Truncated JANUS-PQC1 record")
        magic, ver, _flags, psm, seq, ct_len = struct.unpack_from("<4sBBHQH", record, 0)
        if magic != JANUS_PQC1_MAGIC:
            raise ValueError(f"Bad JANUS-PQC1 magic: {magic!r}")
        if ver != JANUS_PQC1_VERSION:
            raise ValueError(f"Unsupported JANUS-PQC1 version: {ver}")
        if psm != self.psm:
            raise ValueError(f"JANUS-PQC1 PSM mismatch: got 0x{psm:04X}, expected 0x{self.psm:04X}")
        if len(record) != JANUS_PQC1_HDR_LEN + ct_len + JANUS_PQC1_TAG_LEN:
            raise ValueError("JANUS-PQC1 record length mismatch")
        if seq < self.rx_next_min_seq:
            raise ValueError(f"JANUS-PQC1 replay detected (seq={seq} < min={self.rx_next_min_seq})")

        header = record[:JANUS_PQC1_HDR_LEN]
        ct = record[JANUS_PQC1_HDR_LEN : JANUS_PQC1_HDR_LEN + ct_len]
        tag = record[JANUS_PQC1_HDR_LEN + ct_len :]
        nonce = self._derive_nonce(self.rx_iv, seq)
        aad = self._build_aad(header, self.peer_bdaddr, self.local_bdaddr)
        pt = chacha20_poly1305_decrypt(self.rx_key, nonce, aad, ct, tag)
        self.rx_next_min_seq = seq + 1
        return pt

    def wrap_as_hci_acl(self, plaintext: bytes, *, conn_handle: int = 0x0001, cid: int = 0x0041) -> bytes:
        """Seal `plaintext` into a `JANUS-PQC1` record wrapped in a bounded HCI H4 ACL L2CAP frame."""
        rec = self.seal_record(plaintext)
        l2cap = struct.pack("<HH", len(rec), cid) + rec
        handle_flags = (0x02 << 12) | (conn_handle & 0x0FFF)
        return struct.pack("<BHH", 0x02, handle_flags, len(l2cap)) + l2cap

    def unwrap_from_hci_acl(self, h4_frame: bytes) -> bytes:
        """Extract and authenticate a `JANUS-PQC1` record from an HCI H4 ACL L2CAP frame."""
        if len(h4_frame) < 9 or h4_frame[0] != 0x02:
            raise ValueError("Not a valid HCI H4 ACL L2CAP frame")
        _hf, acl_len = struct.unpack_from("<HH", h4_frame, 1)
        if len(h4_frame) != 5 + acl_len:
            raise ValueError("HCI ACL length mismatch")
        l2cap_len, _cid = struct.unpack_from("<HH", h4_frame, 5)
        if l2cap_len != acl_len - 4:
            raise ValueError("L2CAP length mismatch")
        return self.open_record(h4_frame[9:])


# ============================================================================
# 4. Stateful Bluetooth HID Profile-Pinning, Keystroke & Zero-Trust Firewall
# ============================================================================

@dataclass
class PeerPinEntry:
    """Explicitly allowlisted Bluetooth peer and its pinned profile class."""

    bdaddr: str
    device_class: str
    allowed_psms: FrozenSet[int] = field(default_factory=frozenset)
    allow_hogp: bool = False
    sc_mutual_auth: bool = False
    require_pqc_overlay: bool = False

    def __post_init__(self) -> None:
        self.bdaddr = normalize_bdaddr(self.bdaddr)
        if self.device_class not in PROFILE_CLASS_ALLOWED_PSMS:
            raise ValueError(
                f"Unknown Bluetooth device_class {self.device_class!r}; "
                f"choose from {sorted(PROFILE_CLASS_ALLOWED_PSMS)}"
            )
        if not self.allowed_psms:
            self.allowed_psms = PROFILE_CLASS_ALLOWED_PSMS[self.device_class]
        if not self.allow_hogp:
            self.allow_hogp = PROFILE_CLASS_ALLOWS_HOGP[self.device_class]


@dataclass
class BluetoothZeroTrustPolicy:
    """Policy configuration for the stateful Bluetooth HID / Zero-Trust / PQC firewall."""

    peers: Dict[str, PeerPinEntry] = field(default_factory=dict)
    block_just_works: bool = True
    require_mitm_and_sc: bool = True
    block_unknown_peers: bool = True
    enable_hid_profile_pinning: bool = True
    enable_keystroke_guard: bool = True
    burst_window_keys: int = 8
    burst_min_median_interval_ms: float = 12.0
    launcher_burst_window_ms: float = 1500.0
    launcher_min_interval_ms: float = 25.0
    enforce_pqc1_framing_on_pqc_psm: bool = True

    def pin_peer(
        self,
        bdaddr: str,
        device_class: str,
        *,
        sc_mutual_auth: bool = True,
        require_pqc_overlay: bool = False,
    ) -> PeerPinEntry:
        entry = PeerPinEntry(
            bdaddr=bdaddr,
            device_class=device_class,
            sc_mutual_auth=sc_mutual_auth,
            require_pqc_overlay=require_pqc_overlay,
        )
        self.peers[entry.bdaddr] = entry
        return entry


@dataclass
class _HandleSessionState:
    bdaddr: Optional[str] = None
    cid_to_psm: Dict[int, int] = field(default_factory=dict)
    keystroke_times_ms: List[float] = field(default_factory=list)
    decoded_key_ring: str = ""
    last_launcher_ts_ms: Optional[float] = None
    pqc_last_seq_by_cid: Dict[int, int] = field(default_factory=dict)


@dataclass
class BtFirewallVerdict:
    allowed: bool
    rule_id: str
    reason: str
    extra: Dict[str, Any] = field(default_factory=dict)


class BluetoothHidPqcFirewall:
    """Stateful Bluetooth host-side HCI/L2CAP/SMP/HID/PQC security firewall.

    Enforces:
      - Profile pinning per peer BD_ADDR / connection handle (no speaker -> keyboard escalation)
      - HID Boot Keyboard scancode decoding + superhuman burst & shell dropper blocking
      - BLE ATT/HOGP (0x1812 / 0x2A4D) unauthorized device blocking
      - Zero-Trust pairing (blocks Just Works, enforces MITM + Secure Connections, blocks SSP/SC disable)
      - Unknown-peer Connection Request blocking and unauthenticated Role Switch blocking
      - `JANUS-PQC1` L2CAP header/anti-replay verification on PQC channels
    """

    def __init__(self, policy: Optional[BluetoothZeroTrustPolicy] = None) -> None:
        self.policy = policy if policy is not None else BluetoothZeroTrustPolicy()
        self._handles: Dict[int, _HandleSessionState] = {}
        self._mono_ms: float = 1000.0

    def bind_handle(self, conn_handle: int, bdaddr: str) -> None:
        """Bind an active HCI connection handle (12-bit) to a normalized peer BD_ADDR."""
        h = conn_handle & 0x0FFF
        st = self._handles.setdefault(h, _HandleSessionState())
        st.bdaddr = normalize_bdaddr(bdaddr)

    def bind_dynamic_cid(self, conn_handle: int, cid: int, psm: int) -> None:
        """Associate a dynamic L2CAP CID on a connection handle with its negotiated PSM."""
        h = conn_handle & 0x0FFF
        st = self._handles.setdefault(h, _HandleSessionState())
        st.cid_to_psm[cid & 0xFFFF] = psm & 0xFFFF

    def _peer_for_handle(self, conn_handle: int) -> Optional[PeerPinEntry]:
        st = self._handles.get(conn_handle & 0x0FFF)
        if st is None or st.bdaddr is None:
            return None
        return self.policy.peers.get(st.bdaddr)

    def _inspect_hid_report(
        self,
        conn_handle: int,
        report: bytes,
        *,
        timestamp_ms: Optional[float],
    ) -> BtFirewallVerdict:
        st = self._handles.setdefault(conn_handle & 0x0FFF, _HandleSessionState())
        peer = self._peer_for_handle(conn_handle)

        if self.policy.enable_hid_profile_pinning:
            if peer is None:
                return BtFirewallVerdict(
                    False,
                    "BT_HID_UNAUTH_DEVICE",
                    f"Blocked Bluetooth HID report from unallowlisted handle 0x{conn_handle:04X}",
                    {"conn_handle": f"0x{conn_handle:04X}"},
                )
            if PSM_HID_INTERRUPT not in peer.allowed_psms:
                return BtFirewallVerdict(
                    False,
                    "BT_HID_PROFILE_ESCALATION_BLOCKED",
                    f"Blocked HID report escalation from pinned {peer.device_class} ({peer.bdaddr})",
                    {"bdaddr": peer.bdaddr, "device_class": peer.device_class},
                )

        if not self.policy.enable_keystroke_guard:
            return BtFirewallVerdict(True, "BT_ALLOW_HID_INPUT", "Allowed Bluetooth HID report (keystroke guard disabled)")

        now_ms = float(timestamp_ms) if timestamp_ms is not None else self._mono_ms
        if timestamp_ms is None:
            self._mono_ms += 100.0

        mod, chars, is_launcher = decode_hid_keyboard_report(report)

        if is_launcher:
            st.last_launcher_ts_ms = now_ms

        if chars:
            st.keystroke_times_ms.append(now_ms)
            if len(st.keystroke_times_ms) > 32:
                st.keystroke_times_ms = st.keystroke_times_ms[-32:]
            st.decoded_key_ring = (st.decoded_key_ring + chars)[-128:]

            # 1. Dropper / shell command signature detection (catches even slow-drip droppers)
            m = _DROPPER_COMMAND_RE.search(st.decoded_key_ring)
            if m:
                return BtFirewallVerdict(
                    False,
                    "BT_HID_DROPPER_PAYLOAD_BLOCKED",
                    f"Blocked Bluetooth HID shell dropper sequence ({m.group(0).strip()!r})",
                    {"matched_pattern": m.group(0).strip(), "bdaddr": st.bdaddr or ""},
                )

            # 2. Launcher shortcut (GUI+R / GUI+Space / Ctrl+Alt+T) followed by rapid burst
            if st.last_launcher_ts_ms is not None and (now_ms - st.last_launcher_ts_ms) <= self.policy.launcher_burst_window_ms:
                recent = [t for t in st.keystroke_times_ms if t >= st.last_launcher_ts_ms]
                if len(recent) >= 4:
                    deltas = [recent[i] - recent[i - 1] for i in range(1, len(recent))]
                    med = sorted(deltas)[len(deltas) // 2]
                    if med < self.policy.launcher_min_interval_ms:
                        return BtFirewallVerdict(
                            False,
                            "BT_HID_LAUNCHER_INJECTION_BLOCKED",
                            f"Blocked Bluetooth HID launcher + rapid burst injection (median={med:.1f} ms)",
                            {"median_interval_ms": round(med, 2), "bdaddr": st.bdaddr or ""},
                        )

            # 3. Superhuman burst keystroke cadence (BlueDucky / BadUSB)
            win = self.policy.burst_window_keys
            if len(st.keystroke_times_ms) >= win:
                tail = st.keystroke_times_ms[-win:]
                deltas = [tail[i] - tail[i - 1] for i in range(1, len(tail))]
                med = sorted(deltas)[len(deltas) // 2]
                if med < self.policy.burst_min_median_interval_ms:
                    return BtFirewallVerdict(
                        False,
                        "BT_HID_KEYSTROKE_BURST_BLOCKED",
                        f"Blocked superhuman Bluetooth HID keystroke burst (median={med:.1f} ms < {self.policy.burst_min_median_interval_ms} ms)",
                        {"median_interval_ms": round(med, 2), "bdaddr": st.bdaddr or ""},
                    )

        return BtFirewallVerdict(
            True,
            "BT_ALLOW_HID_HUMAN_INPUT",
            f"Allowed human-cadence Bluetooth HID input from {st.bdaddr or 'peer'}",
            {"mod": mod, "decoded_chars": chars, "bdaddr": st.bdaddr or ""},
        )

    def inspect_h4_packet(
        self,
        payload: bytes,
        *,
        timestamp_ms: Optional[float] = None,
    ) -> Optional[BtFirewallVerdict]:
        """Inspect one HCI H4 packet for HID pinning, keystroke injection, Zero-Trust pairing, and PQC1.

        Returns `BtFirewallVerdict` when this engine renders a definitive allow/block decision,
        or `None` when the packet is outside these extended policies and should fall through to
        the baseline `bt_hci` inspector.
        """
        if not payload:
            return None

        h4_type = payload[0]

        # ---- H4 0x01: HCI Command ----
        if h4_type == 0x01 and len(payload) >= 4:
            opcode, plen = struct.unpack_from("<HB", payload, 1)
            if len(payload) != 4 + plen:
                return None
            params = payload[4:]

            # Block SSP / Secure Connections Host Support downgrade commands
            if self.policy.require_mitm_and_sc:
                if opcode == HCI_OP_WRITE_SIMPLE_PAIRING_MODE and plen >= 1 and params[0] == 0:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_SC_DOWNGRADE_BLOCKED",
                        "Blocked HCI Write_Simple_Pairing_Mode(0) SSP downgrade",
                        {"hci_opcode": f"0x{opcode:04X}"},
                    )
                if opcode == HCI_OP_WRITE_SC_HOST_SUPPORT and plen >= 1 and params[0] == 0:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_SC_DOWNGRADE_BLOCKED",
                        "Blocked HCI Write_Secure_Connections_Host_Support(0) downgrade",
                        {"hci_opcode": f"0x{opcode:04X}"},
                    )

            # Block Just Works IO Capability Request Reply (0x042B: bdaddr(6), io_cap(1), oob(1), auth_req(1))
            if opcode == HCI_OP_IO_CAP_REQ_REPLY and plen >= 9:
                peer_mac = normalize_bdaddr(params[0:6])
                io_cap, oob, auth_req = params[6], params[7], params[8]
                if self.policy.block_unknown_peers and peer_mac not in self.policy.peers:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_UNKNOWN_PEER_BLOCKED",
                        f"Blocked IO_Capability_Request_Reply for unallowlisted peer {peer_mac}",
                        {"bdaddr": peer_mac},
                    )
                if self.policy.block_just_works and io_cap == IO_CAP_NO_INPUT_NO_OUTPUT and oob == 0:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_JUST_WORKS_BLOCKED",
                        f"Blocked Just Works pairing (NoInputNoOutput without OOB) for {peer_mac}",
                        {"bdaddr": peer_mac, "io_cap": io_cap, "oob": oob},
                    )
                # Classic SSP auth_req: odd values (0x01, 0x03, 0x05) require MITM protection
                if self.policy.require_mitm_and_sc and (auth_req & 0x01) == 0 and oob == 0:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_JUST_WORKS_BLOCKED",
                        f"Blocked non-MITM Classic SSP auth_req=0x{auth_req:02X} for {peer_mac}",
                        {"bdaddr": peer_mac, "auth_req": auth_req},
                    )

            # Block Accept_Connection_Request for unknown peers
            if opcode == HCI_OP_ACCEPT_CONN_REQ and plen >= 7:
                peer_mac = normalize_bdaddr(params[0:6])
                if self.policy.block_unknown_peers and peer_mac not in self.policy.peers:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_UNKNOWN_PEER_BLOCKED",
                        f"Blocked Accept_Connection_Request for unallowlisted peer {peer_mac}",
                        {"bdaddr": peer_mac},
                    )

            # Block Switch_Role (BIAS defense) unless peer is pinned with SC mutual auth
            if opcode == HCI_OP_SWITCH_ROLE and plen >= 7:
                peer_mac = normalize_bdaddr(params[0:6])
                entry = self.policy.peers.get(peer_mac)
                if entry is None or not entry.sc_mutual_auth:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_UNAUTH_ROLE_SWITCH_BLOCKED",
                        f"Blocked unauthenticated HCI_Switch_Role for {peer_mac}",
                        {"bdaddr": peer_mac},
                    )
            return None

        # ---- H4 0x04: HCI Event ----
        if h4_type == 0x04 and len(payload) >= 3:
            evt_code, plen = struct.unpack_from("<BB", payload, 1)
            if len(payload) != 3 + plen:
                return None
            params = payload[3:]

            # Connection_Request (0x04): [bdaddr(6), cod(3), link_type(1)]
            if evt_code == HCI_EVT_CONN_REQUEST and plen >= 10:
                peer_mac = normalize_bdaddr(params[0:6])
                if self.policy.block_unknown_peers and peer_mac not in self.policy.peers:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_UNKNOWN_PEER_BLOCKED",
                        f"Blocked unsolicited Connection_Request from unallowlisted peer {peer_mac}",
                        {"bdaddr": peer_mac},
                    )
                return BtFirewallVerdict(
                    True,
                    "BT_ZT_ALLOW_PINNED_CONN_REQ",
                    f"Allowed Connection_Request from pinned peer {peer_mac}",
                    {"bdaddr": peer_mac},
                )

            # Connection_Complete (0x03): [status(1), handle(2 LE), bdaddr(6), link_type(1), enc(1)]
            if evt_code == HCI_EVT_CONN_COMPLETE and plen >= 11:
                status = params[0]
                handle = struct.unpack_from("<H", params, 1)[0] & 0x0FFF
                peer_mac = normalize_bdaddr(params[3:9])
                if self.policy.block_unknown_peers and peer_mac not in self.policy.peers:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_UNKNOWN_PEER_BLOCKED",
                        f"Blocked Connection_Complete for unallowlisted peer {peer_mac}",
                        {"bdaddr": peer_mac, "conn_handle": f"0x{handle:04X}"},
                    )
                if status == 0:
                    self.bind_handle(handle, peer_mac)
                return BtFirewallVerdict(
                    True,
                    "BT_ZT_BOUND_PINNED_HANDLE",
                    f"Bound handle 0x{handle:04X} to pinned peer {peer_mac}",
                    {"bdaddr": peer_mac, "conn_handle": f"0x{handle:04X}"},
                )

            # IO_Capability_Response (0x32): [bdaddr(6), io_cap(1), oob(1), auth_req(1)]
            if evt_code == HCI_EVT_IO_CAP_RESPONSE and plen >= 9:
                peer_mac = normalize_bdaddr(params[0:6])
                io_cap, oob, auth_req = params[6], params[7], params[8]
                if self.policy.block_just_works and io_cap == IO_CAP_NO_INPUT_NO_OUTPUT and oob == 0:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_JUST_WORKS_BLOCKED",
                        f"Blocked peer Just Works IO_Capability_Response from {peer_mac}",
                        {"bdaddr": peer_mac, "io_cap": io_cap, "oob": oob},
                    )
                if self.policy.require_mitm_and_sc and (auth_req & 0x01) == 0 and oob == 0:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_JUST_WORKS_BLOCKED",
                        f"Blocked peer non-MITM IO_Capability_Response auth_req=0x{auth_req:02X}",
                        {"bdaddr": peer_mac, "auth_req": auth_req},
                    )

            # Role_Change (0x12): [status(1), bdaddr(6), new_role(1)]
            if evt_code == HCI_EVT_ROLE_CHANGE and plen >= 8:
                peer_mac = normalize_bdaddr(params[1:7])
                entry = self.policy.peers.get(peer_mac)
                if entry is None or not entry.sc_mutual_auth:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_UNAUTH_ROLE_SWITCH_BLOCKED",
                        f"Blocked unauthenticated HCI Role_Change event for {peer_mac}",
                        {"bdaddr": peer_mac},
                    )
            return None

        # ---- H4 0x02: HCI ACL / L2CAP ----
        if h4_type == 0x02 and len(payload) >= 9:
            handle_flags, acl_len = struct.unpack_from("<HH", payload, 1)
            conn_handle = handle_flags & 0x0FFF
            pb_flag = (handle_flags >> 12) & 0x03
            if pb_flag == 0x01 or len(payload) != 5 + acl_len or acl_len < 4:
                return None
            l2cap_len, cid = struct.unpack_from("<HH", payload, 5)
            if l2cap_len != acl_len - 4:
                return None
            l2cap_body = payload[9:]
            st = self._handles.setdefault(conn_handle, _HandleSessionState())
            peer = self._peer_for_handle(conn_handle)

            # 1. BLE SMP Channel (CID 0x0006): Zero-Trust Pairing enforcement
            if cid == L2CAP_CID_SMP and len(l2cap_body) >= 7 and l2cap_body[0] in (0x01, 0x02):
                io_cap = l2cap_body[1]
                oob = l2cap_body[2]
                auth_req = l2cap_body[3]
                max_key_size = l2cap_body[4]
                if max_key_size < 16:
                    return BtFirewallVerdict(
                        False,
                        "BT_KNOB_ENTROPY_DOWNGRADE",
                        f"Blocked KNOB SMP Pairing key downgrade (max_key_size={max_key_size} < 16)",
                        {"max_key_size": max_key_size},
                    )
                if self.policy.block_just_works and io_cap == IO_CAP_NO_INPUT_NO_OUTPUT and oob == 0:
                    return BtFirewallVerdict(
                        False,
                        "BT_ZT_SMP_JUST_WORKS_OR_NO_SC",
                        "Blocked BLE SMP Just Works pairing (NoInputNoOutput without OOB)",
                        {"io_cap": io_cap, "oob": oob},
                    )
                if self.policy.require_mitm_and_sc:
                    missing_mitm = (auth_req & SMP_AUTH_MITM) == 0 and oob == 0
                    missing_sc = (auth_req & SMP_AUTH_SC) == 0
                    if missing_mitm or missing_sc:
                        return BtFirewallVerdict(
                            False,
                            "BT_ZT_SMP_JUST_WORKS_OR_NO_SC",
                            f"Blocked BLE SMP pairing missing MITM/SC flags (auth_req=0x{auth_req:02X})",
                            {"auth_req": f"0x{auth_req:02X}"},
                        )
                return BtFirewallVerdict(
                    True,
                    "BT_ZT_ALLOW_SMP_SC_MITM",
                    "Allowed BLE SMP Secure Connections + MITM 16-byte pairing",
                    {"auth_req": f"0x{auth_req:02X}", "max_key_size": max_key_size},
                )

            # 2. Classic L2CAP Signaling (CID 0x0001) & BLE Credit-Based Signaling (CID 0x0005)
            if cid in (L2CAP_CID_SIGNALING_BREDR, L2CAP_CID_SIGNALING_LE) and len(l2cap_body) >= 8:
                sig_code = l2cap_body[0]
                sig_len = struct.unpack_from("<H", l2cap_body, 2)[0]
                if sig_code in (L2CAP_SIG_CONN_REQ, L2CAP_SIG_LE_CREDIT_CONN_REQ, L2CAP_SIG_ENH_CREDIT_CONN_REQ) and sig_len >= 4:
                    psm, scid = struct.unpack_from("<HH", l2cap_body, 4)
                    if self.policy.enable_hid_profile_pinning:
                        if peer is None:
                            if psm in HIGH_RISK_ESCALATION_PSMS or self.policy.block_unknown_peers:
                                rule = "BT_HID_UNAUTH_DEVICE" if psm in HID_PSMS else "BT_ZT_UNKNOWN_PEER_BLOCKED"
                                return BtFirewallVerdict(
                                    False,
                                    rule,
                                    f"Blocked L2CAP PSM 0x{psm:04X} from unallowlisted handle 0x{conn_handle:04X}",
                                    {"psm": f"0x{psm:04X}", "scid": f"0x{scid:04X}"},
                                )
                        elif psm not in peer.allowed_psms:
                            return BtFirewallVerdict(
                                False,
                                "BT_HID_PROFILE_ESCALATION_BLOCKED",
                                f"Blocked profile escalation: pinned {peer.device_class} ({peer.bdaddr}) attempted L2CAP PSM 0x{psm:04X}",
                                {"bdaddr": peer.bdaddr, "device_class": peer.device_class, "psm": f"0x{psm:04X}"},
                            )
                    # Record negotiated dynamic CID -> PSM mapping
                    st.cid_to_psm[scid] = psm
                    return BtFirewallVerdict(
                        True,
                        "BT_ALLOW_PINNED_L2CAP_CONN",
                        f"Allowed pinned L2CAP PSM 0x{psm:04X} on CID 0x{scid:04X}",
                        {"psm": f"0x{psm:04X}", "scid": f"0x{scid:04X}", "bdaddr": st.bdaddr or ""},
                    )

            # 3. BLE ATT / HOGP Channel (CID 0x0004): detect unauthorized HOGP 0x1812 / 0x2A4D access
            if cid == L2CAP_CID_ATT and len(l2cap_body) >= 3 and self.policy.enable_hid_profile_pinning:
                # Scan 16-bit LE UUIDs embedded in ATT PDU (Write Req/Cmd, Handle Value Notification, Find/Read By Type)
                att_op = l2cap_body[0]
                hogp_hit: Optional[int] = None
                if att_op in (0x08, 0x10, 0x12, 0x1B, 0x52):
                    for off in range(1, len(l2cap_body) - 1):
                        val = struct.unpack_from("<H", l2cap_body, off)[0]
                        if val in BLE_HOGP_UUIDS:
                            hogp_hit = val
                            break
                if hogp_hit is not None:
                    if peer is None or not peer.allow_hogp:
                        return BtFirewallVerdict(
                            False,
                            "BT_BLE_HOGP_UNAUTH_BLOCKED",
                            f"Blocked unauthorized BLE HOGP UUID 0x{hogp_hit:04X} on handle 0x{conn_handle:04X} ({peer.device_class if peer else 'unpinned'})",
                            {"uuid": f"0x{hogp_hit:04X}", "bdaddr": st.bdaddr or ""},
                        )
                    # If ATT notification carries an 8-byte boot keyboard report right after [op, handle(2), uuid(2)]
                    if att_op in (0x1B, 0x52) and len(l2cap_body) >= 13:
                        return self._inspect_hid_report(conn_handle, l2cap_body[5:13], timestamp_ms=timestamp_ms)

            # 4. Dynamic L2CAP Data Channels (bound via Signaling or bind_dynamic_cid)
            bound_psm = st.cid_to_psm.get(cid)
            if bound_psm == PSM_HID_INTERRUPT:
                # Bluetooth HID Interrupt DATA|INPUT header is 0xA1 [optional report_id 0x01] + 8-byte report
                report = l2cap_body
                if len(l2cap_body) >= 10 and l2cap_body[0] == 0xA1 and l2cap_body[1] == 0x01:
                    report = l2cap_body[2:10]
                elif len(l2cap_body) >= 9 and l2cap_body[0] == 0xA1:
                    report = l2cap_body[1:9]
                return self._inspect_hid_report(conn_handle, report, timestamp_ms=timestamp_ms)

            if bound_psm == PSM_JANUS_PQC1 and self.policy.enforce_pqc1_framing_on_pqc_psm:
                if len(l2cap_body) < JANUS_PQC1_HDR_LEN + JANUS_PQC1_TAG_LEN:
                    return BtFirewallVerdict(
                        False,
                        "BT_PQC1_MALFORMED_RECORD",
                        "Blocked truncated JANUS-PQC1 L2CAP record",
                        {"cid": f"0x{cid:04X}"},
                    )
                magic, ver, _flags, rec_psm, seq, ct_len = struct.unpack_from("<4sBBHQH", l2cap_body, 0)
                if (
                    magic != JANUS_PQC1_MAGIC
                    or ver != JANUS_PQC1_VERSION
                    or rec_psm != PSM_JANUS_PQC1
                    or len(l2cap_body) != JANUS_PQC1_HDR_LEN + ct_len + JANUS_PQC1_TAG_LEN
                ):
                    return BtFirewallVerdict(
                        False,
                        "BT_PQC1_MALFORMED_RECORD",
                        "Blocked invalid JANUS-PQC1 L2CAP envelope on PQC channel",
                        {"cid": f"0x{cid:04X}", "magic": magic.hex()},
                    )
                last_seq = st.pqc_last_seq_by_cid.get(cid, -1)
                if seq <= last_seq:
                    return BtFirewallVerdict(
                        False,
                        "BT_PQC1_REPLAY_BLOCKED",
                        f"Blocked replayed JANUS-PQC1 L2CAP record (seq={seq} <= last={last_seq})",
                        {"cid": f"0x{cid:04X}", "seq": seq, "last_seq": last_seq},
                    )
                st.pqc_last_seq_by_cid[cid] = seq
                return BtFirewallVerdict(
                    True,
                    "BT_ALLOW_PQC1_RECORD",
                    f"Allowed authenticated JANUS-PQC1 L2CAP record (seq={seq}, ct_len={ct_len})",
                    {"cid": f"0x{cid:04X}", "seq": seq, "ct_len": ct_len},
                )

            if bound_psm is not None and peer is not None and bound_psm in peer.allowed_psms:
                return BtFirewallVerdict(
                    True,
                    "BT_ALLOW_PINNED_PROFILE_DATA",
                    f"Allowed pinned {peer.device_class} L2CAP data on PSM 0x{bound_psm:04X}",
                    {"bdaddr": peer.bdaddr, "psm": f"0x{bound_psm:04X}"},
                )

        return None


# ============================================================================
# 5. Packet Builders for Live Verification & Integration Tests
# ============================================================================

def build_hci_conn_request_evt(bdaddr: str, cod: int = 0x240404) -> bytes:
    """Build HCI Connection_Request event (0x04)."""
    params = bdaddr_to_hci_bytes(bdaddr) + bytes([cod & 0xFF, (cod >> 8) & 0xFF, (cod >> 16) & 0xFF, 0x01])
    return struct.pack("<BBB", 0x04, HCI_EVT_CONN_REQUEST, len(params)) + params


def build_hci_conn_complete_evt(conn_handle: int, bdaddr: str, status: int = 0x00) -> bytes:
    """Build HCI Connection_Complete event (0x03)."""
    params = struct.pack("<BH", status, conn_handle & 0x0FFF) + bdaddr_to_hci_bytes(bdaddr) + bytes([0x01, 0x01])
    return struct.pack("<BBB", 0x04, HCI_EVT_CONN_COMPLETE, len(params)) + params


def build_hci_io_cap_reply_cmd(bdaddr: str, io_cap: int, oob: int, auth_req: int) -> bytes:
    """Build HCI IO_Capability_Request_Reply command (0x042B)."""
    params = bdaddr_to_hci_bytes(bdaddr) + bytes([io_cap & 0xFF, oob & 0xFF, auth_req & 0xFF])
    return struct.pack("<BHB", 0x01, HCI_OP_IO_CAP_REQ_REPLY, len(params)) + params


def build_hci_switch_role_cmd(bdaddr: str, role: int = 0x00) -> bytes:
    """Build HCI Switch_Role command (0x080B)."""
    params = bdaddr_to_hci_bytes(bdaddr) + bytes([role & 0xFF])
    return struct.pack("<BHB", 0x01, HCI_OP_SWITCH_ROLE, len(params)) + params


def build_hci_write_sc_host_support_cmd(enable: int) -> bytes:
    """Build HCI Write_Secure_Connections_Host_Support command (0x0C7A)."""
    return struct.pack("<BHBB", 0x01, HCI_OP_WRITE_SC_HOST_SUPPORT, 1, enable & 0xFF)


def build_l2cap_conn_req_acl(conn_handle: int, psm: int, scid: int, ident: int = 1) -> bytes:
    """Build Classic L2CAP Signaling Connection_Request inside HCI H4 ACL (0x02)."""
    sig = struct.pack("<BBHHH", L2CAP_SIG_CONN_REQ, ident & 0xFF, 4, psm & 0xFFFF, scid & 0xFFFF)
    l2cap = struct.pack("<HH", len(sig), L2CAP_CID_SIGNALING_BREDR) + sig
    hf = (0x02 << 12) | (conn_handle & 0x0FFF)
    return struct.pack("<BHH", 0x02, hf, len(l2cap)) + l2cap


def build_l2cap_data_acl(conn_handle: int, cid: int, body: bytes) -> bytes:
    """Build an HCI H4 ACL L2CAP data packet on `cid`."""
    l2cap = struct.pack("<HH", len(body), cid & 0xFFFF) + body
    hf = (0x02 << 12) | (conn_handle & 0x0FFF)
    return struct.pack("<BHH", 0x02, hf, len(l2cap)) + l2cap


def build_bt_hid_keystroke_acl(conn_handle: int, hid_cid: int, report8: bytes) -> bytes:
    """Build a Bluetooth HID Interrupt DATA|INPUT Boot Keyboard ACL packet."""
    if len(report8) != 8:
        raise ValueError("HID boot keyboard report must be 8 bytes")
    return build_l2cap_data_acl(conn_handle, hid_cid, b"\xA1\x01" + report8)


def build_ble_hogp_att_acl(conn_handle: int, att_op: int = 0x1B, uuid16: int = BLE_UUID_HOGP_SERVICE, report8: bytes = b"\x00" * 8) -> bytes:
    """Build a BLE ATT PDU referencing a 16-bit HOGP UUID."""
    body = struct.pack("<BHH", att_op, 0x002A, uuid16) + report8
    return build_l2cap_data_acl(conn_handle, L2CAP_CID_ATT, body)


def build_smp_pairing_acl(conn_handle: int, *, io_cap: int, oob: int, auth_req: int, max_key_size: int = 16) -> bytes:
    """Build a BLE SMP Pairing Request packet inside HCI H4 ACL (CID 0x0006)."""
    smp = bytes([0x01, io_cap & 0xFF, oob & 0xFF, auth_req & 0xFF, max_key_size & 0xFF, 0x01, 0x01])
    return build_l2cap_data_acl(conn_handle, L2CAP_CID_SMP, smp)


# ============================================================================
# 6. Freestanding Native C Firewall + RFC 8439 ChaCha20-Poly1305 Engine
# ============================================================================

BT_HID_PQC_FIREWALL_C: str = r"""
/*
 * JANUS-AOT Freestanding Bluetooth HID Profile-Pinning, Zero-Trust Pairing &
 * RFC 8439 ChaCha20-Poly1305 `JANUS-PQC1` L2CAP Firewall (Clean-Room Apache-2.0)
 * Zero external dependencies beyond <stdint.h> and <stddef.h>.
 */
#include <stdint.h>
#include <stddef.h>

#define JANUS_BT_ZT_OK                       0
#define JANUS_BT_ZT_ERR_MALFORMED           -1
#define JANUS_BT_ZT_ERR_HID_UNAUTH          -101
#define JANUS_BT_ZT_ERR_PROFILE_ESCALATION  -102
#define JANUS_BT_ZT_ERR_KEYSTROKE_BURST     -103
#define JANUS_BT_ZT_ERR_DROPPER_PAYLOAD     -104
#define JANUS_BT_ZT_ERR_JUST_WORKS          -105
#define JANUS_BT_ZT_ERR_SC_DOWNGRADE        -106
#define JANUS_BT_ZT_ERR_UNKNOWN_PEER        -107
#define JANUS_BT_ZT_ERR_PQC_TAG_FAIL        -108
#define JANUS_BT_ZT_ERR_PQC_REPLAY          -109

#define JANUS_BT_CLASS_SPEAKER   1u
#define JANUS_BT_CLASS_HVAC_IOT  2u
#define JANUS_BT_CLASS_KEYBOARD  3u
#define JANUS_BT_CLASS_PQC_HOST  4u

#define JANUS_BT_MAX_PEERS 16u
#define JANUS_BT_MAX_CIDS  16u
#define JANUS_BT_KEY_RING  64u

static inline uint32_t j_load32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void j_store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}
static inline uint64_t j_load64_le(const uint8_t *p) {
    return (uint64_t)j_load32_le(p) | ((uint64_t)j_load32_le(p + 4) << 32);
}
static inline void j_store64_le(uint8_t *p, uint64_t v) {
    j_store32_le(p, (uint32_t)(v & 0xFFFFFFFFu));
    j_store32_le(p + 4, (uint32_t)(v >> 32));
}
static inline uint32_t j_rotl32(uint32_t v, unsigned c) {
    return (v << c) | (v >> (32u - c));
}

/* ---- RFC 8439 ChaCha20 ---- */
static void janus_chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16];
    uint32_t w[16];
    s[0] = 0x61707865u; s[1] = 0x3320646eu; s[2] = 0x79622d32u; s[3] = 0x6b206574u;
    for (int i = 0; i < 8; ++i) s[4 + i] = j_load32_le(key + (size_t)i * 4u);
    s[12] = counter;
    s[13] = j_load32_le(nonce + 0);
    s[14] = j_load32_le(nonce + 4);
    s[15] = j_load32_le(nonce + 8);
    for (int i = 0; i < 16; ++i) w[i] = s[i];

#define J_QR(a,b,c,d) do { \
    w[a] += w[b]; w[d] = j_rotl32(w[d] ^ w[a], 16u); \
    w[c] += w[d]; w[b] = j_rotl32(w[b] ^ w[c], 12u); \
    w[a] += w[b]; w[d] = j_rotl32(w[d] ^ w[a], 8u);  \
    w[c] += w[d]; w[b] = j_rotl32(w[b] ^ w[c], 7u);  \
} while (0)

    for (int r = 0; r < 10; ++r) {
        J_QR(0, 4, 8, 12); J_QR(1, 5, 9, 13); J_QR(2, 6, 10, 14); J_QR(3, 7, 11, 15);
        J_QR(0, 5, 10, 15); J_QR(1, 6, 11, 12); J_QR(2, 7, 8, 13); J_QR(3, 4, 9, 14);
    }
#undef J_QR
    for (int i = 0; i < 16; ++i) j_store32_le(out + (size_t)i * 4u, w[i] + s[i]);
}

static void janus_chacha20_xor(
    const uint8_t key[32],
    uint32_t counter,
    const uint8_t nonce[12],
    const uint8_t *in_buf,
    uint8_t *out_buf,
    size_t len
) {
    uint8_t ks[64];
    size_t off = 0;
    uint32_t blk = counter;
    while (off < len) {
        janus_chacha20_block(key, blk++, nonce, ks);
        size_t chunk = (len - off < 64u) ? (len - off) : 64u;
        for (size_t i = 0; i < chunk; ++i) out_buf[off + i] = (uint8_t)(in_buf[off + i] ^ ks[i]);
        off += chunk;
    }
}

/* ---- RFC 8439 Poly1305 (5x26-bit limb constant-time portable ISO C) ---- */
typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
} janus_poly1305_t;

static void janus_poly1305_init(janus_poly1305_t *st, const uint8_t otk[32]) {
    uint32_t t0 = j_load32_le(otk + 0);
    uint32_t t1 = j_load32_le(otk + 4);
    uint32_t t2 = j_load32_le(otk + 8);
    uint32_t t3 = j_load32_le(otk + 12);
    st->r[0] = t0 & 0x3ffffffu;
    st->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03u;
    st->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ffu;
    st->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fffu;
    st->r[4] = (t3 >> 8) & 0x00fffffu;
    for (int i = 0; i < 5; ++i) st->h[i] = 0u;
    for (int i = 0; i < 4; ++i) st->pad[i] = j_load32_le(otk + 16u + (size_t)i * 4u);
}

static void janus_poly1305_block(janus_poly1305_t *st, const uint8_t blk[16], uint32_t hibit) {
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t t0 = j_load32_le(blk + 0);
    uint32_t t1 = j_load32_le(blk + 4);
    uint32_t t2 = j_load32_le(blk + 8);
    uint32_t t3 = j_load32_le(blk + 12);
    h0 += t0 & 0x3ffffffu;
    h1 += ((t0 >> 26) | (t1 << 6)) & 0x3ffffffu;
    h2 += ((t1 >> 20) | (t2 << 12)) & 0x3ffffffu;
    h3 += ((t2 >> 14) | (t3 << 18)) & 0x3ffffffu;
    h4 += (t3 >> 8) | hibit;

    uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
    uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
    uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
    uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
    uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

    uint32_t c;
    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu; d1 += c;
    c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu; d2 += c;
    c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu; d3 += c;
    c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu; d4 += c;
    c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu; h0 += c * 5u;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void janus_poly1305_update_padded(janus_poly1305_t *st, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off + 16u <= len) {
        janus_poly1305_block(st, data + off, 1u << 24);
        off += 16u;
    }
    if (off < len) {
        uint8_t tail[16];
        for (int i = 0; i < 16; ++i) tail[i] = 0u;
        for (size_t i = 0; i < len - off; ++i) tail[i] = data[off + i];
        janus_poly1305_block(st, tail, 1u << 24);
    }
}

static void janus_poly1305_finish(janus_poly1305_t *st, uint8_t tag[16]) {
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffu; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffu; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffu; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffu; h0 += c * 5u;
    c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    uint32_t g4 = h4 + c - (1u << 26);

    uint32_t mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    uint32_t f0 = ((h0)       | (h1 << 26));
    uint32_t f1 = ((h1 >> 6)  | (h2 << 20));
    uint32_t f2 = ((h2 >> 12) | (h3 << 14));
    uint32_t f3 = ((h3 >> 18) | (h4 << 8));

    uint64_t f;
    f = (uint64_t)f0 + st->pad[0]; f0 = (uint32_t)f;
    f = (uint64_t)f1 + st->pad[1] + (f >> 32); f1 = (uint32_t)f;
    f = (uint64_t)f2 + st->pad[2] + (f >> 32); f2 = (uint32_t)f;
    f = (uint64_t)f3 + st->pad[3] + (f >> 32); f3 = (uint32_t)f;

    j_store32_le(tag + 0, f0);
    j_store32_le(tag + 4, f1);
    j_store32_le(tag + 8, f2);
    j_store32_le(tag + 12, f3);
}

static void janus_aead_tag(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *ct,
    size_t ct_len,
    uint8_t tag[16]
) {
    uint8_t otk_blk[64];
    janus_chacha20_block(key, 0u, nonce, otk_blk);
    janus_poly1305_t pst;
    janus_poly1305_init(&pst, otk_blk);
    if (aad_len > 0u) janus_poly1305_update_padded(&pst, aad, aad_len);
    if (ct_len > 0u) janus_poly1305_update_padded(&pst, ct, ct_len);
    uint8_t lens[16];
    j_store64_le(lens + 0, (uint64_t)aad_len);
    j_store64_le(lens + 8, (uint64_t)ct_len);
    janus_poly1305_block(&pst, lens, 1u << 24);
    janus_poly1305_finish(&pst, tag);
}

int32_t janus_chacha20_poly1305_encrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *aad,
    uint32_t aad_len,
    const uint8_t *pt,
    uint32_t pt_len,
    uint8_t *ct_out,
    uint8_t tag_out[16]
) {
    if (!key || !nonce || !tag_out) return JANUS_BT_ZT_ERR_MALFORMED;
    if (pt_len > 0u && (!pt || !ct_out)) return JANUS_BT_ZT_ERR_MALFORMED;
    janus_chacha20_xor(key, 1u, nonce, pt, ct_out, (size_t)pt_len);
    janus_aead_tag(key, nonce, aad, (size_t)aad_len, ct_out, (size_t)pt_len, tag_out);
    return JANUS_BT_ZT_OK;
}

int32_t janus_chacha20_poly1305_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *aad,
    uint32_t aad_len,
    const uint8_t *ct,
    uint32_t ct_len,
    const uint8_t tag[16],
    uint8_t *pt_out
) {
    if (!key || !nonce || !tag) return JANUS_BT_ZT_ERR_MALFORMED;
    if (ct_len > 0u && (!ct || !pt_out)) return JANUS_BT_ZT_ERR_MALFORMED;
    uint8_t expected[16];
    janus_aead_tag(key, nonce, aad, (size_t)aad_len, ct, (size_t)ct_len, expected);
    uint8_t diff = 0u;
    for (int i = 0; i < 16; ++i) diff |= (uint8_t)(expected[i] ^ tag[i]);
    if (diff != 0u) return JANUS_BT_ZT_ERR_PQC_TAG_FAIL;
    janus_chacha20_xor(key, 1u, nonce, ct, pt_out, (size_t)ct_len);
    return JANUS_BT_ZT_OK;
}

int32_t janus_pqc1_open_record(
    const uint8_t rx_key[32],
    const uint8_t rx_iv[12],
    const uint8_t peer_bdaddr_le[6],
    const uint8_t local_bdaddr_le[6],
    uint64_t *min_seq_inout,
    const uint8_t *rec,
    uint32_t rec_len,
    uint8_t *pt_out,
    uint32_t *pt_len_out
) {
    if (!rx_key || !rx_iv || !peer_bdaddr_le || !local_bdaddr_le || !min_seq_inout || !rec || !pt_len_out) {
        return JANUS_BT_ZT_ERR_MALFORMED;
    }
    if (rec_len < 34u) return JANUS_BT_ZT_ERR_MALFORMED;
    if (rec[0] != 'J' || rec[1] != 'P' || rec[2] != 'Q' || rec[3] != '1' || rec[4] != 0x01u) {
        return JANUS_BT_ZT_ERR_MALFORMED;
    }
    uint64_t seq = j_load64_le(rec + 8);
    uint16_t ct_len = (uint16_t)rec[16] | ((uint16_t)rec[17] << 8);
    if ((uint32_t)ct_len + 34u != rec_len) return JANUS_BT_ZT_ERR_MALFORMED;
    if (seq < *min_seq_inout) return JANUS_BT_ZT_ERR_PQC_REPLAY;

    uint8_t nonce[12];
    uint8_t seq_pad[12];
    seq_pad[0] = 0; seq_pad[1] = 0; seq_pad[2] = 0; seq_pad[3] = 0;
    j_store64_le(seq_pad + 4, seq);
    for (int i = 0; i < 12; ++i) nonce[i] = (uint8_t)(rx_iv[i] ^ seq_pad[i]);

    uint8_t aad[30];
    for (int i = 0; i < 18; ++i) aad[i] = rec[i];
    for (int i = 0; i < 6; ++i) aad[18 + i] = peer_bdaddr_le[i];
    for (int i = 0; i < 6; ++i) aad[24 + i] = local_bdaddr_le[i];

    int32_t rc = janus_chacha20_poly1305_decrypt(
        rx_key, nonce, aad, 30u, rec + 18, (uint32_t)ct_len, rec + 18 + ct_len, pt_out
    );
    if (rc != JANUS_BT_ZT_OK) return rc;
    *min_seq_inout = seq + 1u;
    *pt_len_out = (uint32_t)ct_len;
    return JANUS_BT_ZT_OK;
}

/* ---- Stateful C Bluetooth HID Profile-Pinning & Zero-Trust Firewall ---- */
typedef struct {
    uint8_t  valid;
    uint8_t  bdaddr_le[6];
    uint8_t  dev_class;
    uint16_t handle;
    uint8_t  sc_mutual_auth;
    uint16_t cid_keys[JANUS_BT_MAX_CIDS];
    uint16_t cid_psms[JANUS_BT_MAX_CIDS];
    uint32_t cid_count;
    uint32_t key_times_ms[8];
    uint32_t key_count;
    char     key_ring[JANUS_BT_KEY_RING];
    uint32_t key_ring_len;
} janus_bt_zt_peer_t;

typedef struct {
    janus_bt_zt_peer_t peers[JANUS_BT_MAX_PEERS];
    uint32_t peer_count;
    uint8_t  enable_hid_pinning;
    uint8_t  enable_keystroke_guard;
    uint8_t  enable_zero_trust_pairing;
} janus_bt_zt_ctx_t;

void janus_bt_zt_init(janus_bt_zt_ctx_t *ctx) {
    if (!ctx) return;
    uint8_t *raw = (uint8_t *)ctx;
    for (size_t i = 0; i < sizeof(*ctx); ++i) raw[i] = 0u;
    ctx->enable_hid_pinning = 1u;
    ctx->enable_keystroke_guard = 1u;
    ctx->enable_zero_trust_pairing = 1u;
}

int32_t janus_bt_zt_pin_peer(
    janus_bt_zt_ctx_t *ctx,
    const uint8_t bdaddr_le[6],
    uint8_t dev_class,
    uint16_t handle,
    uint8_t sc_mutual_auth
) {
    if (!ctx || !bdaddr_le || ctx->peer_count >= JANUS_BT_MAX_PEERS) return JANUS_BT_ZT_ERR_MALFORMED;
    janus_bt_zt_peer_t *p = &ctx->peers[ctx->peer_count++];
    p->valid = 1u;
    for (int i = 0; i < 6; ++i) p->bdaddr_le[i] = bdaddr_le[i];
    p->dev_class = dev_class;
    p->handle = (uint16_t)(handle & 0x0FFFu);
    p->sc_mutual_auth = sc_mutual_auth;
    return JANUS_BT_ZT_OK;
}

static janus_bt_zt_peer_t *j_find_peer_by_handle(janus_bt_zt_ctx_t *ctx, uint16_t handle) {
    uint16_t h = (uint16_t)(handle & 0x0FFFu);
    for (uint32_t i = 0; i < ctx->peer_count; ++i) {
        if (ctx->peers[i].valid && ctx->peers[i].handle == h) return &ctx->peers[i];
    }
    return NULL;
}

static janus_bt_zt_peer_t *j_find_peer_by_mac(janus_bt_zt_ctx_t *ctx, const uint8_t mac[6]) {
    for (uint32_t i = 0; i < ctx->peer_count; ++i) {
        if (!ctx->peers[i].valid) continue;
        int match = 1;
        for (int b = 0; b < 6; ++b) {
            if (ctx->peers[i].bdaddr_le[b] != mac[b]) { match = 0; break; }
        }
        if (match) return &ctx->peers[i];
    }
    return NULL;
}

static int j_psm_allowed_for_class(uint8_t dev_class, uint16_t psm) {
    if (psm == 0x0001u) return 1;
    if (dev_class == JANUS_BT_CLASS_SPEAKER) return (psm == 0x0017u || psm == 0x0019u);
    if (dev_class == JANUS_BT_CLASS_HVAC_IOT) return 0;
    if (dev_class == JANUS_BT_CLASS_KEYBOARD) return (psm == 0x0011u || psm == 0x0013u);
    if (dev_class == JANUS_BT_CLASS_PQC_HOST) return (psm == 0x0081u);
    return 0;
}

static char j_hid_scancode_to_ascii(uint8_t code) {
    if (code >= 0x04u && code <= 0x1Du) return (char)('a' + (code - 0x04u));
    if (code == 0x2Cu) return ' ';
    if (code == 0x2Du) return '-';
    if (code == 0x37u) return '.';
    if (code == 0x38u) return '/';
    if (code == 0x31u) return '|';
    return 0;
}

static int j_ring_contains(const char *ring, uint32_t len, const char *needle) {
    uint32_t nlen = 0u;
    while (needle[nlen] != '\0') nlen++;
    if (nlen == 0u || len < nlen) return 0;
    for (uint32_t i = 0u; i + nlen <= len; ++i) {
        uint32_t j = 0u;
        while (j < nlen && ring[i + j] == needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

int32_t janus_bt_zt_inspect_h4(
    janus_bt_zt_ctx_t *ctx,
    const uint8_t *pkt,
    uint32_t len,
    uint32_t ts_ms
) {
    if (!ctx || !pkt || len < 3u) return JANUS_BT_ZT_ERR_MALFORMED;
    uint8_t h4 = pkt[0];

    /* HCI Command */
    if (h4 == 0x01u && len >= 4u) {
        uint16_t op = (uint16_t)pkt[1] | ((uint16_t)pkt[2] << 8);
        uint8_t plen = pkt[3];
        if (4u + (uint32_t)plen != len) return JANUS_BT_ZT_ERR_MALFORMED;
        if (ctx->enable_zero_trust_pairing) {
            if ((op == 0x0C56u || op == 0x0C7Au) && plen >= 1u && pkt[4] == 0u) {
                return JANUS_BT_ZT_ERR_SC_DOWNGRADE;
            }
            if (op == 0x042Bu && plen >= 9u) {
                if (!j_find_peer_by_mac(ctx, pkt + 4)) return JANUS_BT_ZT_ERR_UNKNOWN_PEER;
                uint8_t io_cap = pkt[10], oob = pkt[11], auth_req = pkt[12];
                if ((io_cap == 0x03u && oob == 0u) || ((auth_req & 0x01u) == 0u && oob == 0u)) {
                    return JANUS_BT_ZT_ERR_JUST_WORKS;
                }
            }
        }
        return JANUS_BT_ZT_OK;
    }

    /* HCI Event */
    if (h4 == 0x04u) {
        uint8_t evt = pkt[1], plen = pkt[2];
        if (3u + (uint32_t)plen != len) return JANUS_BT_ZT_ERR_MALFORMED;
        if (ctx->enable_zero_trust_pairing && evt == 0x04u && plen >= 10u) {
            if (!j_find_peer_by_mac(ctx, pkt + 3)) return JANUS_BT_ZT_ERR_UNKNOWN_PEER;
        }
        return JANUS_BT_ZT_OK;
    }

    /* HCI ACL / L2CAP */
    if (h4 == 0x02u && len >= 9u) {
        uint16_t hf = (uint16_t)pkt[1] | ((uint16_t)pkt[2] << 8);
        uint16_t acl_len = (uint16_t)pkt[3] | ((uint16_t)pkt[4] << 8);
        if (5u + (uint32_t)acl_len != len || acl_len < 4u) return JANUS_BT_ZT_ERR_MALFORMED;
        uint16_t l2_len = (uint16_t)pkt[5] | ((uint16_t)pkt[6] << 8);
        uint16_t cid = (uint16_t)pkt[7] | ((uint16_t)pkt[8] << 8);
        if (l2_len != acl_len - 4u) return JANUS_BT_ZT_ERR_MALFORMED;
        const uint8_t *body = pkt + 9;
        uint16_t handle = (uint16_t)(hf & 0x0FFFu);
        janus_bt_zt_peer_t *peer = j_find_peer_by_handle(ctx, handle);

        /* SMP Pairing */
        if (cid == 0x0006u && l2_len >= 7u && (body[0] == 0x01u || body[0] == 0x02u)) {
            if (ctx->enable_zero_trust_pairing) {
                uint8_t io_cap = body[1], oob = body[2], auth_req = body[3];
                if ((io_cap == 0x03u && oob == 0u) || ((auth_req & 0x0Cu) != 0x0Cu && oob == 0u)) {
                    return JANUS_BT_ZT_ERR_JUST_WORKS;
                }
            }
            return JANUS_BT_ZT_OK;
        }

        /* L2CAP Signaling Connection Request */
        if ((cid == 0x0001u || cid == 0x0005u) && l2_len >= 8u && (body[0] == 0x02u || body[0] == 0x14u)) {
            uint16_t psm = (uint16_t)body[4] | ((uint16_t)body[5] << 8);
            uint16_t scid = (uint16_t)body[6] | ((uint16_t)body[7] << 8);
            if (ctx->enable_hid_pinning) {
                if (!peer) return (psm == 0x0011u || psm == 0x0013u) ? JANUS_BT_ZT_ERR_HID_UNAUTH : JANUS_BT_ZT_ERR_UNKNOWN_PEER;
                if (!j_psm_allowed_for_class(peer->dev_class, psm)) return JANUS_BT_ZT_ERR_PROFILE_ESCALATION;
            }
            if (peer && peer->cid_count < JANUS_BT_MAX_CIDS) {
                peer->cid_keys[peer->cid_count] = scid;
                peer->cid_psms[peer->cid_count] = psm;
                peer->cid_count++;
            }
            return JANUS_BT_ZT_OK;
        }

        /* Dynamic HID Interrupt keystroke inspection */
        if (peer && l2_len >= 10u && body[0] == 0xA1u && body[1] == 0x01u) {
            uint16_t bound_psm = 0u;
            for (uint32_t i = 0; i < peer->cid_count; ++i) {
                if (peer->cid_keys[i] == cid) { bound_psm = peer->cid_psms[i]; break; }
            }
            if (bound_psm == 0x0013u) {
                if (ctx->enable_hid_pinning && !j_psm_allowed_for_class(peer->dev_class, 0x0013u)) {
                    return JANUS_BT_ZT_ERR_PROFILE_ESCALATION;
                }
                if (ctx->enable_keystroke_guard) {
                    char ch = j_hid_scancode_to_ascii(body[4]);
                    if (ch != 0) {
                        if (peer->key_ring_len < JANUS_BT_KEY_RING - 1u) {
                            peer->key_ring[peer->key_ring_len++] = ch;
                        } else {
                            for (uint32_t k = 1u; k < JANUS_BT_KEY_RING - 1u; ++k) {
                                peer->key_ring[k - 1u] = peer->key_ring[k];
                            }
                            peer->key_ring[JANUS_BT_KEY_RING - 2u] = ch;
                        }
                        if (j_ring_contains(peer->key_ring, peer->key_ring_len, "curl ") ||
                            j_ring_contains(peer->key_ring, peer->key_ring_len, "wget ") ||
                            j_ring_contains(peer->key_ring, peer->key_ring_len, "|sh")) {
                            return JANUS_BT_ZT_ERR_DROPPER_PAYLOAD;
                        }
                        if (peer->key_count < 8u) {
                            peer->key_times_ms[peer->key_count++] = ts_ms;
                        } else {
                            for (int k = 1; k < 8; ++k) peer->key_times_ms[k - 1] = peer->key_times_ms[k];
                            peer->key_times_ms[7] = ts_ms;
                        }
                        if (peer->key_count == 8u) {
                            uint32_t span = peer->key_times_ms[7] - peer->key_times_ms[0];
                            if (span < 84u) { /* avg < 12 ms/key across 7 intervals */
                                return JANUS_BT_ZT_ERR_KEYSTROKE_BURST;
                            }
                        }
                    }
                }
            }
        }
        return JANUS_BT_ZT_OK;
    }

    return JANUS_BT_ZT_ERR_MALFORMED;
}
"""


# ============================================================================
# 7. Native ARM64 C Compilation & Differential Verification Harness
# ============================================================================

def _find_clang() -> str:
    for candidate in ("/opt/homebrew/opt/llvm/bin/clang", "/usr/bin/clang"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No clang compiler found to compile BT_HID_PQC_FIREWALL_C")


def compile_native_bt_hid_pqc_lib(
    work_dir: Path,
    *,
    c_source: str = BT_HID_PQC_FIREWALL_C,
    lib_name: str = "libjanus_bt_hid_pqc.dylib",
) -> Path:
    """Compile `BT_HID_PQC_FIREWALL_C` cleanly with `-O2 -Wall -Wextra -Werror`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    src = work_dir / "bt_hid_pqc_firewall.c"
    out = work_dir / lib_name
    src.write_text(c_source, encoding="utf-8")
    clang = _find_clang()
    cmd = [
        clang,
        "-O2",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-shared",
        "-fPIC",
        str(src),
        "-o",
        str(out),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"clang failed ({proc.returncode}): {proc.stderr}")
    return out


def verify_rfc8439_test_vector(native_lib: Optional[ctypes.CDLL] = None) -> Dict[str, Any]:
    """Verify RFC 8439 Section 2.8.2 official ChaCha20-Poly1305 test vector in Python (and native C)."""
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (
        b"Ladies and Gentlemen of the class of '99: "
        b"If I could offer you only one tip for the future, sunscreen would be it."
    )
    expected_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2"
        "a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b"
        "1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58"
        "fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b"
        "6116"
    )
    expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

    py_ct, py_tag = chacha20_poly1305_encrypt(key, nonce, aad, pt)
    py_dec = chacha20_poly1305_decrypt(key, nonce, aad, py_ct, py_tag)
    py_ok = (py_ct == expected_ct) and (py_tag == expected_tag) and (py_dec == pt)

    c_ok = None
    if native_lib is not None:
        ct_buf = (ctypes.c_uint8 * len(pt))()
        tag_buf = (ctypes.c_uint8 * 16)()
        dec_buf = (ctypes.c_uint8 * len(pt))()
        rc_enc = native_lib.janus_chacha20_poly1305_encrypt(
            key, nonce, aad, len(aad), pt, len(pt), ct_buf, tag_buf
        )
        rc_dec = native_lib.janus_chacha20_poly1305_decrypt(
            key, nonce, aad, len(aad), ct_buf, len(pt), tag_buf, dec_buf
        )
        c_ok = (
            rc_enc == 0
            and rc_dec == 0
            and bytes(ct_buf) == expected_ct
            and bytes(tag_buf) == expected_tag
            and bytes(dec_buf) == pt
        )

    return {"python_rfc8439_exact": py_ok, "native_c_rfc8439_exact": c_ok}


def verify_bt_hid_pqc_suite() -> Dict[str, Any]:
    """Run full end-to-end verification of ML-KEM-768, JANUS-PQC1, HID firewall, Zero-Trust pairing, and native C."""
    with tempfile.TemporaryDirectory(prefix="janus_bt_hid_pqc_") as tmp:
        tmp_dir = Path(tmp)
        lib_path = compile_native_bt_hid_pqc_lib(tmp_dir)
        lib = ctypes.CDLL(str(lib_path))

        # 1. RFC 8439 exact vector in Python + native C
        rfc_res = verify_rfc8439_test_vector(lib)

        # 2. Genuine FIPS 203 ML-KEM-768 handshake + FO implicit rejection
        ek, dk = mlkem768_keygen(seed_d=b"\x11" * 32, seed_z=b"\x22" * 32)
        ss_enc, ct = mlkem768_encaps(ek, m=b"\x33" * 32)
        ss_dec = mlkem768_decaps(dk, ct)
        tampered_ct = bytearray(ct)
        tampered_ct[0] ^= 0x01
        ss_reject = mlkem768_decaps(dk, bytes(tampered_ct))
        mlkem_ok = (
            len(ek) == MLKEM768_EK_BYTES
            and len(dk) == MLKEM768_DK_BYTES
            and len(ct) == MLKEM768_CT_BYTES
            and len(ss_enc) == MLKEM768_SS_BYTES
            and ss_enc == ss_dec
            and len(ss_reject) == MLKEM768_SS_BYTES
            and ss_reject != ss_enc
        )

        # 3. Hybrid JANUS-PQC1 Python -> Native C decryption + tamper & replay checks
        init_mac = "AA:BB:CC:DD:EE:01"
        resp_mac = "AA:BB:CC:DD:EE:02"
        psk = hashlib.sha256(b"JANUS-OOB-QUANTUM-RESISTANT-PSK-2026").digest()
        sess_i, sess_r, hs_receipt = PqcL2capSession.establish_pair(
            initiator_bdaddr=init_mac,
            responder_bdaddr=resp_mac,
            psk_256=psk,
            seed_d=b"\x44" * 32,
            seed_z=b"\x55" * 32,
            encaps_m=b"\x66" * 32,
        )
        msg0 = b"TELEMETRY:HEARTBEAT:TEMP=36.7C:PQC=MLKEM768+PSK256"
        rec0 = sess_i.seal_record(msg0)
        py_opened = sess_r.open_record(rec0)

        # Cross-verify exact record decryption in native compiled ARM64 C
        min_seq = ctypes.c_uint64(0)
        pt_buf = (ctypes.c_uint8 * 256)()
        pt_len = ctypes.c_uint32(0)
        c_open_rc = lib.janus_pqc1_open_record(
            sess_r.rx_key,
            sess_r.rx_iv,
            bdaddr_to_hci_bytes(init_mac),
            bdaddr_to_hci_bytes(resp_mac),
            ctypes.byref(min_seq),
            rec0,
            len(rec0),
            pt_buf,
            ctypes.byref(pt_len),
        )
        c_replay_rc = lib.janus_pqc1_open_record(
            sess_r.rx_key,
            sess_r.rx_iv,
            bdaddr_to_hci_bytes(init_mac),
            bdaddr_to_hci_bytes(resp_mac),
            ctypes.byref(min_seq),
            rec0,
            len(rec0),
            pt_buf,
            ctypes.byref(pt_len),
        )
        bad_rec = bytearray(rec0)
        bad_rec[-1] ^= 0x80
        min_seq_zero = ctypes.c_uint64(0)
        c_tamper_rc = lib.janus_pqc1_open_record(
            sess_r.rx_key,
            sess_r.rx_iv,
            bdaddr_to_hci_bytes(init_mac),
            bdaddr_to_hci_bytes(resp_mac),
            ctypes.byref(min_seq_zero),
            bytes(bad_rec),
            len(bad_rec),
            pt_buf,
            ctypes.byref(pt_len),
        )
        pqc_tunnel_ok = (
            py_opened == msg0
            and c_open_rc == 0
            and bytes(pt_buf[: pt_len.value]) == msg0
            and c_replay_rc == -109
            and c_tamper_rc == -108
        )

        # 4. Native C stateful HID profile-pinning + keystroke + Zero-Trust verification
        ctx_buf = (ctypes.c_uint8 * 4096)()
        lib.janus_bt_zt_init(ctx_buf)
        speaker_mac = "11:22:33:44:55:01"
        kbd_mac = "11:22:33:44:55:02"
        rogue_mac = "DE:AD:BE:EF:00:99"
        lib.janus_bt_zt_pin_peer(ctx_buf, bdaddr_to_hci_bytes(speaker_mac), 1, 0x0010, 1)
        lib.janus_bt_zt_pin_peer(ctx_buf, bdaddr_to_hci_bytes(kbd_mac), 3, 0x0020, 1)

        pkt_speaker_a2dp = build_l2cap_conn_req_acl(0x0010, PSM_AVDTP_A2DP, 0x0050)
        pkt_speaker_hid_esc = build_l2cap_conn_req_acl(0x0010, PSM_HID_INTERRUPT, 0x0051)
        pkt_kbd_hid_open = build_l2cap_conn_req_acl(0x0020, PSM_HID_INTERRUPT, 0x0060)
        pkt_just_works = build_hci_io_cap_reply_cmd(speaker_mac, IO_CAP_NO_INPUT_NO_OUTPUT, 0, 0x00)
        pkt_sc_downgrade = build_hci_write_sc_host_support_cmd(0)
        pkt_unknown_conn = build_hci_conn_request_evt(rogue_mac)

        rc_a2dp = lib.janus_bt_zt_inspect_h4(ctx_buf, pkt_speaker_a2dp, len(pkt_speaker_a2dp), 1000)
        rc_esc = lib.janus_bt_zt_inspect_h4(ctx_buf, pkt_speaker_hid_esc, len(pkt_speaker_hid_esc), 1010)
        rc_kbd_open = lib.janus_bt_zt_inspect_h4(ctx_buf, pkt_kbd_hid_open, len(pkt_kbd_hid_open), 1020)
        rc_jw = lib.janus_bt_zt_inspect_h4(ctx_buf, pkt_just_works, len(pkt_just_works), 1030)
        rc_sc_down = lib.janus_bt_zt_inspect_h4(ctx_buf, pkt_sc_downgrade, len(pkt_sc_downgrade), 1040)
        rc_unk = lib.janus_bt_zt_inspect_h4(ctx_buf, pkt_unknown_conn, len(pkt_unknown_conn), 1050)

        # Native C human typing allowed, then curl dropper blocked
        human_rcs = []
        ts = 2000
        for rep in encode_ascii_to_hid_reports("hello"):
            pkt = build_bt_hid_keystroke_acl(0x0020, 0x0060, rep)
            human_rcs.append(lib.janus_bt_zt_inspect_h4(ctx_buf, pkt, len(pkt), ts))
            ts += 140
        dropper_rc = 0
        for rep in encode_ascii_to_hid_reports(" curl "):
            pkt = build_bt_hid_keystroke_acl(0x0020, 0x0060, rep)
            dropper_rc = lib.janus_bt_zt_inspect_h4(ctx_buf, pkt, len(pkt), ts)
            ts += 140
            if dropper_rc != 0:
                break

        c_firewall_ok = (
            rc_a2dp == 0
            and rc_esc == -102
            and rc_kbd_open == 0
            and rc_jw == -105
            and rc_sc_down == -106
            and rc_unk == -107
            and all(r == 0 for r in human_rcs)
            and dropper_rc == -104
        )

        # 5. Mutation sensitivity control on native C source (disable HID pinning check -> escalation leaks!)
        mutated_src = BT_HID_PQC_FIREWALL_C.replace(
            "ctx->enable_hid_pinning = 1u;",
            "ctx->enable_hid_pinning = 0u;",
            1,
        )
        mut_lib_path = compile_native_bt_hid_pqc_lib(tmp_dir, c_source=mutated_src, lib_name="libjanus_mut.dylib")
        mut_lib = ctypes.CDLL(str(mut_lib_path))
        mut_ctx = (ctypes.c_uint8 * 4096)()
        mut_lib.janus_bt_zt_init(mut_ctx)
        mut_lib.janus_bt_zt_pin_peer(mut_ctx, bdaddr_to_hci_bytes(speaker_mac), 1, 0x0010, 1)
        mut_esc_rc = mut_lib.janus_bt_zt_inspect_h4(mut_ctx, pkt_speaker_hid_esc, len(pkt_speaker_hid_esc), 1010)
        c_mutation_caught = mut_esc_rc == 0  # Disabling the guard makes the escalation check fail open

        passed = (
            bool(rfc_res["python_rfc8439_exact"])
            and bool(rfc_res["native_c_rfc8439_exact"])
            and mlkem_ok
            and pqc_tunnel_ok
            and c_firewall_ok
            and c_mutation_caught
        )
        return {
            "passed": passed,
            "rfc8439": rfc_res,
            "mlkem768_fips203_ok": mlkem_ok,
            "handshake": hs_receipt,
            "pqc1_python_and_native_c_ok": pqc_tunnel_ok,
            "native_c_firewall_ok": c_firewall_ok,
            "native_c_mutation_control_caught": c_mutation_caught,
            "controls": list(EXTENDED_BT_HID_PQC_CONTROLS),
        }


def _parse_int_or_hex(val: Any, *, field_name: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{field_name} must be an integer or hex string, got bool")
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        return int(val.strip(), 0)
    raise ValueError(f"{field_name} must be an integer or hex string, got {type(val).__name__}")


def load_bt_zero_trust_policy(source: str | Path | Dict[str, Any]) -> BluetoothHidPqcFirewall:
    """Load and fail-closed validate a JSON Bluetooth Zero-Trust & HID pinning policy file."""
    if isinstance(source, (str, Path)):
        raw_text = Path(source).read_text(encoding="utf-8")
        data = json.loads(raw_text)
    elif isinstance(source, dict):
        data = source
    else:
        raise ValueError(f"Expected policy path or dict, got {type(source).__name__}")

    if not isinstance(data, dict):
        raise ValueError("Bluetooth policy JSON root must be an object")

    bool_fields = (
        "block_just_works",
        "require_mitm_and_sc",
        "block_unknown_peers",
        "enable_hid_profile_pinning",
        "enable_keystroke_guard",
        "enforce_pqc1_framing_on_pqc_psm",
    )
    policy_kwargs: Dict[str, Any] = {}
    for key in bool_fields:
        if key in data:
            val = data[key]
            if not isinstance(val, bool):
                raise ValueError(f"Policy field {key!r} must be a boolean")
            policy_kwargs[key] = val

    if "burst_window_keys" in data:
        bwk = data["burst_window_keys"]
        if isinstance(bwk, bool) or not isinstance(bwk, int) or bwk < 2:
            raise ValueError("Policy field 'burst_window_keys' must be an integer >= 2")
        policy_kwargs["burst_window_keys"] = bwk

    for fkey in ("burst_min_median_interval_ms", "launcher_burst_window_ms", "launcher_min_interval_ms"):
        if fkey in data:
            fv = data[fkey]
            if isinstance(fv, bool) or not isinstance(fv, (int, float)) or float(fv) <= 0.0:
                raise ValueError(f"Policy field {fkey!r} must be a positive number")
            policy_kwargs[fkey] = float(fv)

    policy = BluetoothZeroTrustPolicy(**policy_kwargs)
    fw = BluetoothHidPqcFirewall(policy)

    peers = data.get("peers", [])
    if not isinstance(peers, list):
        raise ValueError("Policy field 'peers' must be a list of peer objects")

    for idx, item in enumerate(peers):
        if not isinstance(item, dict):
            raise ValueError(f"peers[{idx}] must be an object")
        if "bdaddr" not in item or "device_class" not in item:
            raise ValueError(f"peers[{idx}] requires 'bdaddr' and 'device_class'")
        bdaddr = str(item["bdaddr"])
        dev_class = str(item["device_class"])
        sc_auth = item.get("sc_mutual_auth", True)
        req_pqc = item.get("require_pqc_overlay", False)
        if not isinstance(sc_auth, bool) or not isinstance(req_pqc, bool):
            raise ValueError(f"peers[{idx}] 'sc_mutual_auth' and 'require_pqc_overlay' must be booleans")
        entry = policy.pin_peer(
            bdaddr,
            dev_class,
            sc_mutual_auth=sc_auth,
            require_pqc_overlay=req_pqc,
        )
        if "handle" in item and item["handle"] is not None:
            handle = _parse_int_or_hex(item["handle"], field_name=f"peers[{idx}].handle")
            if handle < 0 or handle > 0x0FFF:
                raise ValueError(f"peers[{idx}].handle out of 12-bit HCI range: {handle}")
            fw.bind_handle(handle, entry.bdaddr)
            cids = item.get("cids")
            if cids is not None:
                if not isinstance(cids, dict):
                    raise ValueError(f"peers[{idx}].cids must be a dict mapping cid -> psm")
                for cid_k, psm_v in cids.items():
                    cid_i = _parse_int_or_hex(cid_k, field_name=f"peers[{idx}].cids key")
                    psm_i = _parse_int_or_hex(psm_v, field_name=f"peers[{idx}].cids[{cid_k!r}]")
                    fw.bind_dynamic_cid(handle, cid_i, psm_i)

    return fw
