#!/usr/bin/env python3
"""P0 pre-release gate for ALVSIA Smart Premium (CI).

Stdlib only (runnable in CI and in Termux, like cek_build.py), except for
the sealed protector config, which needs ``cryptography`` (already a CI
dependency: the seal step pip-installs it before this gate runs).
Reads the FINAL signed APK and fails (exit 1) on any P0 regression:
  * versionCode < 104
  * assets/protector/config.json missing, still plaintext JSON (the
    ALVSIA-CFG-11 seal step did not run), unopenable, or its
    app_sign_sha256 != ALVSIA_EXPECTED_SIGNER_SHA256
  * vmp_lru missing or == 32 (VMP off)
  * assets/protector/code.bin missing, <= 4 bytes (cek_build floor), or
    below ALVSIA_P0_CODE_BIN_MIN_BYTES (default 1_000_000)

The signer expectation is NOT defaulted: the release identity is
currently unresolved (circulating build f15f8e20... vs source-baked
99b33815...). Set the repo variable ALVSIA_EXPECTED_SIGNER_SHA256
explicitly to the decided identity; an unset/malformed value fails
the gate instead of silently picking one.

Threshold provenance: versionCode/signer/vmp_lru/code.bin>4 reuse
cek_build.py (P0 gate, 2026-12-07). The 1 MB code.bin floor is an
addition, not a weakening: cek_build's >4-byte check passes the
observed 272-byte regression, while the last good build (v103)
shipped 4,030,221 bytes.
"""
import hashlib
import json
import os
import re
import struct
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from protector_config_crypto import CONFIG_MAGIC, open_config

MIN_VERSION_CODE = 104
DEFAULT_CODE_BIN_MIN_BYTES = 1_000_000
SHA256_RE = re.compile(r"[0-9a-f]{64}")


def _strings(pool):
    # String pool AXML: utf8 or utf16 (same parser as cek_build.py).
    _type, _hsize, _size = struct.unpack_from("<HHI", pool, 0)
    count, _styles, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", pool, 8)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from("<%dI" % count, pool, 28)
    out = []
    for off in offsets:
        pos = strings_start + off
        if utf8:
            n = pool[pos]
            pos += 2 if n & 0x80 else 1
            m = pool[pos]
            if m & 0x80:
                m = ((m & 0x7F) << 8) | pool[pos + 1]
                pos += 1
            pos += 1
            out.append(pool[pos:pos + m].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", pool, pos)[0]
            pos += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", pool, pos)[0]
                pos += 2
            out.append(pool[pos:pos + n * 2].decode("utf-16-le", "replace"))
    return out


def manifest_version(data):
    strings = []
    pos = 8
    version_code = None
    version_name = None
    while pos + 8 <= len(data):
        ctype, _hsize, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8:
            break
        chunk = data[pos:pos + csize]
        if ctype == 0x0001:  # string pool
            strings = _strings(chunk)
        elif ctype == 0x0102:  # start element
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", chunk, 24)
            base = 16 + attr_start
            for i in range(attr_count):
                a = base + i * attr_size
                _ns, name_idx, raw_idx = struct.unpack_from("<III", chunk, a)
                _vsize, _res0, dtype, value = struct.unpack_from("<HBBI", chunk, a + 12)
                name = strings[name_idx] if name_idx < len(strings) else ""
                if name == "versionCode" and dtype == 0x10:
                    version_code = value
                elif name == "versionName":
                    if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
                        version_name = strings[raw_idx]
                    elif dtype == 0x03 and value < len(strings):
                        version_name = strings[value]
        pos += csize
    return version_code, version_name


def main():
    if len(sys.argv) != 2:
        print("usage: p0_release_gate.py <final-signed.apk>", file=sys.stderr)
        return 2
    expected_signer = os.environ.get("ALVSIA_EXPECTED_SIGNER_SHA256", "").strip().lower()
    if not SHA256_RE.fullmatch(expected_signer or ""):
        print("ERROR: ALVSIA_EXPECTED_SIGNER_SHA256 must be set explicitly to a 64-char "
              "lowercase-hex SHA-256 (release signer identity is unresolved; refusing to guess)",
              file=sys.stderr)
        return 1
    try:
        code_bin_min = int(os.environ.get("ALVSIA_P0_CODE_BIN_MIN_BYTES",
                                    str(DEFAULT_CODE_BIN_MIN_BYTES)))
    except ValueError:
        print("ERROR: ALVSIA_P0_CODE_BIN_MIN_BYTES is not an integer", file=sys.stderr)
        return 1
    path = sys.argv[1]
    z = zipfile.ZipFile(path)
    names = set(z.namelist())
    fails = []

    code, name = manifest_version(z.read("AndroidManifest.xml"))
    print("versionName : %s" % name)
    print("versionCode : %s" % code)
    if code is None or code < MIN_VERSION_CODE:
        fails.append("P0 versionCode must be >= %d (got %s)" % (MIN_VERSION_CODE, code))

    cfg_name = "assets/protector/config.json"
    if cfg_name not in names:
        fails.append("P0 assets/protector/config.json missing from final APK (XOP packaging incomplete?)")
    else:
        cfg = None
        raw = z.read(cfg_name)
        # ALVSIA-CFG-11: the protector config ships sealed (ALVCFG1
        # envelope, AES-128-GCM, cert/package-bound key). Plaintext JSON in
        # a final build means the seal step did not run: fail the gate
        # instead of silently passing an unsealed config. Thresholds are
        # unchanged: signer must equal the expected release identity,
        # vmp_lru must not be 32.
        if raw[: len(CONFIG_MAGIC)] == CONFIG_MAGIC:
            try:
                plain = open_config(raw, expected_signer)
            except Exception as exc:
                fails.append("P0 protector config.json sealed envelope cannot be opened (%s)" % exc)
            else:
                try:
                    cfg = json.loads(plain)
                except ValueError:
                    fails.append("P0 protector config.json is not parseable JSON after opening the sealed envelope")
        else:
            fails.append("P0 protector config.json is still plaintext JSON (seal step did not run?)")
        if isinstance(cfg, dict):
            signer = cfg.get("app_sign_sha256", "")
            print("signer      : %s" % str(signer)[:16])
            if signer != expected_signer:
                fails.append("P0 signer %s... != expected release signer %s..."
                             % (str(signer)[:16], expected_signer[:16]))
            print("vmp_lru     : %s" % cfg.get("vmp_lru"))
            if cfg.get("vmp_lru") is None:
                fails.append("P0 vmp_lru missing from protector config; VMP state unverifiable")
            elif cfg.get("vmp_lru") == 32:
                fails.append("P0 vmp_lru=32, VMP appears off")

    code_bin = "assets/protector/code.bin"
    if code_bin not in names:
        fails.append("P0 assets/protector/code.bin missing from final APK (VMP payload absent)")
    else:
        size = z.getinfo(code_bin).file_size
        print("code.bin    : %d byte" % size)
        if size <= 4:
            fails.append("P0 code.bin %d byte, VMP off" % size)
        elif size < code_bin_min:
            fails.append("P0 code.bin %d byte < %d byte floor (last good v103: 4,030,221 byte)"
                         % (size, code_bin_min))

    # Phase 9: post-pack DEX attestation. CI writes
    # assets/protector/dex_attestation.json after the XOP pack (final
    # shell-DEX hashes); an XOP build without it means the workflow step
    # did not run. A pre-XOP build has no protector config either, and
    # skips this check.
    att_name = "assets/protector/dex_attestation.json"
    if att_name not in names:
        if "assets/protector/config.json" in names:
            fails.append("P0 dex_attestation.json missing from XOP build (post-pack attestation step did not run?)")
        else:
            print("dex_attest  : absent (non-XOP build; skipped)")
    else:
        try:
            att = json.loads(z.read(att_name))
        except ValueError:
            fails.append("P0 dex_attestation.json is not parseable JSON")
            att = None
        if isinstance(att, dict):
            if att.get("dex_count") != 2:
                fails.append("P0 dex_attestation.json dex_count != 2 (got %r)" % (att.get("dex_count"),))
            for dex in ("classes.dex", "classes2.dex"):
                want = att.get(dex, "")
                if dex not in names:
                    fails.append("P0 %s missing from final APK, attestation cannot be verified" % dex)
                    continue
                got = hashlib.sha256(z.read(dex)).hexdigest()
                print("dex_attest  : %s %s... (attested %s...)" % (dex, got[:16], str(want)[:16]))
                if got != want:
                    fails.append("P0 dex_attestation.json %s mismatch: APK %s... != attested %s..."
                                 % (dex, got[:16], str(want)[:16]))

    print()
    if fails:
        for f in fails:
            print("[FAIL] " + f)
        print("\nRESULT: P0 GATE FAILED - do not release.")
        return 1
    print("RESULT: P0 GATE PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
