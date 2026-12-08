#!/usr/bin/env python3
"""Sealed protector-config envelope (ALVSIA-CFG-11).

The XopProtector packer writes ``assets/protector/config.json`` as plaintext
JSON (P1: config protector masih teks polos). The sealed form is::

    MAGIC (8 bytes: b"ALVCFG1\\x00")
    || AES-128-GCM nonce (12 bytes)
    || ciphertext || GCM tag (16 bytes)

with an empty-AAD AES-128-GCM package, exactly the layout the packer's
``CryptoUtils.aesGcmEncrypt`` and the native shell's ``aes128_gcm_decrypt``
already use for code.bin method bodies, so every side speaks the same
wire format with no new primitive.

Key derivation (no new secret to distribute)::

    key = SHA-256(b"ALV-CFG-v1" || cert_sha256_raw_32_bytes
                  || package_name_utf8)[0:16]

The key is bound to the release signing certificate + package name, so it
is derivable by every legitimate reader (packer, native shell, DexGuardian,
CI gate, this module) from values already in the build. It is
obfuscation-grade by design: anyone holding the APK can derive it from the
public certificate. Tamper evidence still comes from the K_master-derived
``_hmac`` inside the plaintext JSON, which this envelope does not touch;
a re-sealed modified config still fails the shell's HMAC check.

Must match PackerMain.sealProtectorConfig(), native engine.cpp
alvsia_config_open() and DexGuardian ProtectorConfigCrypto.kt byte for byte.

``cryptography`` is imported lazily (inside the functions that need it) so
importing this module never fails on a host without it; the seal/open
functions fail closed with a clear message instead.
"""
from __future__ import annotations

import hashlib
import struct

CONFIG_MAGIC = b"ALVCFG1\x00"
DOMAIN = b"ALV-CFG-v1"
PACKAGE = "com.alvsia.pro"
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 16

# APK Signature Scheme v2 / v3 / v3.1 block IDs.
_SIG_V2 = 0x7109871A
_SIG_V3 = 0xF05368C0
_SIG_V31 = 0x1B93AD61
_SIG_MAGIC = b"APK Sig Block 42"


def config_key(cert_sha256_hex: str, package: str = PACKAGE) -> bytes:
    """Derive the 16-byte AES-128-GCM config key from cert hex + package."""
    cert_hex = (cert_sha256_hex or "").strip().lower()
    if len(cert_hex) != 64 or any(ch not in "0123456789abcdef" for ch in cert_hex):
        raise ValueError("cert SHA-256 must be 64 lowercase hex chars")
    if not package:
        raise ValueError("package name required")
    digest = hashlib.sha256(
        DOMAIN + bytes.fromhex(cert_hex) + package.encode("utf-8")
    ).digest()
    return digest[:KEY_LEN]


def _aesgcm(key: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise RuntimeError(
            "cryptography is required to open/seal the protector config "
            "(pip install cryptography)"
        ) from exc
    return AESGCM(key)


def seal_config(plain: bytes, cert_sha256_hex: str, package: str = PACKAGE) -> bytes:
    """Seal plaintext config JSON as MAGIC || nonce || ciphertext || tag."""
    import secrets

    if not plain:
        raise ValueError("refusing to seal an empty config")
    key = config_key(cert_sha256_hex, package)
    nonce = secrets.token_bytes(NONCE_LEN)
    return CONFIG_MAGIC + nonce + _aesgcm(key).encrypt(nonce, plain, None)


def open_config(raw: bytes, cert_sha256_hex: str, package: str = PACKAGE) -> bytes:
    """Open a sealed config envelope; plaintext JSON passes through (old packs).

    Raises ValueError on a truncated envelope and RuntimeError (via the
    AES-GCM backend) on authentication failure. Never returns ciphertext
    as if it were plaintext: a sealed envelope that fails authentication
    fails closed here.
    """
    if not raw:
        raise ValueError("config bytes missing")
    if len(raw) >= len(CONFIG_MAGIC) and raw[: len(CONFIG_MAGIC)] == CONFIG_MAGIC:
        rest = raw[len(CONFIG_MAGIC):]
        if len(rest) < NONCE_LEN + TAG_LEN + 1:
            raise ValueError("sealed config envelope too short")
        key = config_key(cert_sha256_hex, package)
        nonce, ciphertext = rest[:NONCE_LEN], rest[NONCE_LEN:]
        return _aesgcm(key).decrypt(nonce, ciphertext, None)
    return bytes(raw)


def _read_u32(buf: bytes, pos: int) -> int:
    if pos + 4 > len(buf):
        raise ValueError("truncated length field")
    return struct.unpack_from("<I", buf, pos)[0]


def _read_len_prefixed(buf: bytes, pos: int) -> tuple[bytes, int]:
    size = _read_u32(buf, pos)
    start = pos + 4
    if start + size > len(buf):
        raise ValueError("truncated length-prefixed field")
    return buf[start:start + size], start + size


def _first_cert_from_signed_data(signed_data: bytes) -> bytes:
    """First certificate inside signed_data (digests | certificates | ...)."""
    pos = 0
    _, pos = _read_len_prefixed(signed_data, pos)  # digests
    certs, _ = _read_len_prefixed(signed_data, pos)  # certificates
    cert, _ = _read_len_prefixed(certs, 0)
    if not cert:
        raise ValueError("empty certificate in signed_data")
    return cert


def _signed_data_of_first_signer(value: bytes) -> bytes:
    """signed_data of the first signer.

    Framing (both v2 and v3): value = [u32 seq_len][signers...]; each signer
    = [u32 signer_len][signed_data | ...]; signed_data is the first
    length-prefixed field of the signer.
    """
    seq, _ = _read_len_prefixed(value, 0)
    signer, _ = _read_len_prefixed(seq, 0)
    signed_data, _ = _read_len_prefixed(signer, 0)
    return signed_data


def _first_cert_from_v2_signers(value: bytes) -> bytes:
    """First certificate of the first signer (APK Signature Scheme v2)."""
    return _first_cert_from_signed_data(_signed_data_of_first_signer(value))


def _first_cert_from_v3_signers(value: bytes) -> bytes:
    """First certificate of the first signer (APK Signature Scheme v3/v3.1)."""
    return _first_cert_from_signed_data(_signed_data_of_first_signer(value))


def cert_sha256_hex_from_apk(apk_path: str) -> str:
    """SHA-256 (hex) of the first signer's certificate from the APK signing block.

    Stdlib only. Matches the native shell's ``apk_first_signer_cert_sha256``
    (v2/v3 first-signer digest) and the packer's ``computeApkCertSha256``.
    Raises ValueError when no v2/v3/v3.1 signing block is present.
    """
    with open(apk_path, "rb") as fh:
        data = fh.read()
    if len(data) < 22:
        raise ValueError("file too small to be an APK")
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 22 > len(data):
        raise ValueError("APK end-of-central-directory record not found")
    # Signing block sits directly before the central directory: footer is
    # size (8 LE) + magic "APK Sig Block 42" (16) at cd_offset - 24, and
    # the leading size field is at cd_offset - 8 - block_size.
    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    footer = cd_offset - 24
    if footer < 8:
        raise ValueError("no room for an APK signing block")
    block_size = struct.unpack_from("<Q", data, footer)[0]
    if data[footer + 8:footer + 24] != _SIG_MAGIC:
        raise ValueError("APK signing block magic not found (unsigned APK?)")
    block_start = cd_offset - 8 - block_size
    if block_start < 0 or struct.unpack_from("<Q", data, block_start)[0] != block_size:
        raise ValueError("APK signing block size mismatch")
    block = data[block_start + 8:footer]
    pos = 0
    entries: dict[int, bytes] = {}
    while pos < len(block):
        pair_len = struct.unpack_from("<Q", block, pos)[0]
        if pair_len < 4 or pos + 8 + pair_len > len(block):
            raise ValueError("malformed APK signing block entry")
        entry_id = struct.unpack_from("<I", block, pos + 8)[0]
        entries[entry_id] = block[pos + 12:pos + 8 + pair_len]
        pos += 8 + pair_len
    for block_id, extract in (
        (_SIG_V2, _first_cert_from_v2_signers),
        (_SIG_V3, _first_cert_from_v3_signers),
        (_SIG_V31, _first_cert_from_v3_signers),
    ):
        value = entries.get(block_id)
        if value is None:
            continue
        try:
            cert = extract(value)
        except ValueError:
            continue
        return hashlib.sha256(cert).hexdigest()
    raise ValueError("no v2/v3/v3.1 signing block found in APK")
