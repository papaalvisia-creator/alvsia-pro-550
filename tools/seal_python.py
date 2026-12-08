#!/usr/bin/env python3
"""Seal protected ALVISIA Python modules for release packaging; restore source after build.

Phase 9: the bootstrap itself is sealed too. ``alvsia_bridge.py`` and
``sealed_loader.py`` are sealed into ``sealed/*.alv`` with the same ALVSEAL2
envelope as the 28 protected modules, and ``sealed/__init__.py`` is moved out
of the tree, so Chaquopy cannot package any of the three as plaintext .pyc
into ``assets/chaquopy/app.imy``. At runtime Kotlin decrypts the two bootstrap
blobs through NativeGuard and execs them into ``sys.modules`` (see
``PythonBridgeRunner.ensureSealedBootstrap``); the loader then fetches the 28
payload blobs through ``SealedPayloadStore`` instead of ``pkgutil.get_data``,
so the ``sealed`` Python package is no longer needed at all.

Phase 11: the remaining 23 plain modules are sealed too (``EXTRA_MODULES``).
After Phase 10 the APK still carried 23 plaintext .pyc files outside
``sealed/`` -- every other Python source in the tree -- so the release audit
flagged a P1. The 23 are sealed with the same ALVSEAL2 envelope and served
through the same ``sealed_loader`` meta-path finder as the 28 protected
modules (unlike the bootstrap, which Kotlin loads). The two package anchors
(``lua_engine/__init__.py``, ``lua_intelligence/__init__.py``) need package
specs from the finder; see ``sealed_loader._PACKAGES``. After sealing, no
``.py`` source remains anywhere under ``app/src/main/python``.
"""
from __future__ import annotations
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

AESGCM = None

def _aesgcm_class():
    # Restoring source after a failed CI step must not require the optional
    # sealing dependency. Import AES-GCM only for the --seal path.
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
        return _AESGCM
    except ImportError as exc:
        raise SystemExit("Missing dependency: install cryptography before sealing.") from exc

ROOT = Path(__file__).resolve().parents[1]
PY_ROOT = ROOT / "app/src/main/python"
OUT = PY_ROOT / "sealed"
BACKUP = Path(os.environ.get("ALVSIA_PY_BACKUP_DIR", str(Path(tempfile.gettempdir()) / "alvsia-python-source-backup")))
BUILD_ID = "ALVISIA-20261010-MAIN-SEAL1"
CERT_HEX = "99b33815c88a17abbcfe22be15250363f6dfc79c11ffc980e71b62b74b1f295c"
# Generated per build by CI/CodeMagic; this is obfuscation material, not a server secret.
SEED_ENV = "ALVSIA_SEAL_SEED_HEX"
MAGIC = b"ALVSEAL2"
MODULES = (
    "alvsia_bridge_impl.py",
    "alvsia_metadata.py",
    "alvsia_private.py",
    "alvsia_vm_protect.py",
    "lua_engine/pattern_registry.py",
    "alvsia_core.py",
    "alvsia_ultimate.py",
    "alvsia_ultimate_compat.py",
    "alvsia_features.py",
    "sm4_secret_registry.py",
    "pinned_http.py",
    "lua_output_validator.py",
    "lua_engine/lua_decompiler_final.py",
    "lua_engine/lua_protector.py",
    "lua_string_recover.py",
    "lua_engine/engine.py",
    "lua_engine/decompiler53.py",
    "lua_engine/bgmi.py",
    "lua_engine/t24.py",
    "lua_engine/luajit_decompiler.py",
    "lua_engine/container.py",
    "lua_engine/detector.py",
    "lua_engine/multi_format.py",
    "lua_engine/streaming_decompiler.py",
    "lua_engine/orchestrator.py",
    "lua_engine/protection.py",
    "lua_engine/protection_pipeline.py",
    "lua_engine/vm_deobfuscator.py",
)
# Phase 9 bootstrap modules. Kept in a SEPARATE tuple on purpose:
# tools/security_release_check.py parses the MODULES tuple above and requires
# it to equal exactly the 28 reviewed modules, and tests assert len(MODULES)
# == 28. The bootstrap blobs are loaded by Kotlin (SealedPayloadStore +
# NativeGuard), never through the sealed_loader meta-path finder, so they must
# NOT appear in MODULES or in sealed_loader._MAP.
BOOTSTRAP_MODULES = (
    "alvsia_bridge.py",
    "sealed_loader.py",
)
# The sealed package anchor. It carries no logic (one docstring), but it is
# still a plaintext .pyc in the APK while it exists, and the Kotlin blob store
# removes the only reason to keep the package. Sealed away with the sources.
SEALED_PACKAGE_INIT = "sealed/__init__.py"
# Phase 11 extra modules: every remaining Python source in the tree that
# Phase 9/10 left as a plaintext .pyc in app.imy (23 files). Kept in a
# SEPARATE tuple on purpose, like BOOTSTRAP_MODULES:
# tools/security_release_check.py parses the MODULES tuple above and requires
# it to equal exactly the 28 reviewed modules, and tests assert len(MODULES)
# == 28. These 23 ARE served through the sealed_loader meta-path finder
# (unlike the bootstrap), so they must appear in sealed_loader._MAP -- the
# two package anchors (lua_engine, lua_intelligence) as package specs.
EXTRA_MODULES = (
    "alvsia_reference_tools.py",
    "archive_engine.py",
    "lua_engine/__init__.py",
    "lua_engine/protector_registry.py",
    "lua_intelligence/__init__.py",
    "lua_intelligence/candidates.py",
    "lua_intelligence/core.py",
    "lua_intelligence/fingerprint.py",
    "lua_intelligence/fusion.py",
    "lua_intelligence/ir.py",
    "lua_intelligence/knowledge.py",
    "lua_intelligence/layers.py",
    "lua_intelligence/model.py",
    "lua_intelligence/oracle.py",
    "lua_intelligence/structure.py",
    "lua_recovery_proof.py",
    "module_adapters.py",
    "smart_archive_engine.py",
    "smart_archive_lua_engine.py",
    "smart_data_engine.py",
    "smart_lua_engine.py",
    "smart_pak_lua_engine.py",
    "smart_premium_source_fusion.py",
)

def _seed() -> bytes:
    value = os.environ.get(SEED_ENV, "").strip()
    if len(value) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in value):
        raise SystemExit(f"{SEED_ENV} must be a per-build 64-character hexadecimal value.")
    return bytes.fromhex(value)

def _key() -> bytes:
    return hashlib.sha256(_seed() + bytes.fromhex(CERT_HEX) + BUILD_ID.encode()).digest()

def seal_payload(source: bytes, seed: bytes, cert_digest: bytes, build_id: str) -> bytes:
    """Create the exact ALVSEAL2 envelope consumed by NativeGuard.decryptSealedPayload."""
    if len(seed) != 32 or len(cert_digest) != 32 or not build_id or len(build_id) > 128:
        raise ValueError("invalid seal key material")
    key = hashlib.sha256(seed + cert_digest + build_id.encode("utf-8")).digest()
    nonce = os.urandom(12)
    encrypted = _aesgcm_class()(key).encrypt(nonce, source, MAGIC)
    return MAGIC + nonce + encrypted

def restore() -> None:
    manifest = BACKUP / "manifest.json"
    if not manifest.is_file():
        if BACKUP.exists():
            shutil.rmtree(BACKUP, ignore_errors=True)
        print("No protected Python backup to restore.")
        return
    for rel in json.loads(manifest.read_text(encoding="utf-8")):
        saved = BACKUP / rel
        target = PY_ROOT / rel
        if saved.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(saved), str(target))
    if OUT.exists():
        for item in OUT.glob("*.alv"):
            item.unlink()
        try:
            OUT.rmdir()
        except OSError:
            pass
    shutil.rmtree(BACKUP, ignore_errors=True)
    print("Protected Python source restored; generated sealed blobs removed.")

def seal() -> None:
    if BACKUP.exists():
        raise SystemExit(f"Backup already exists at {BACKUP}; restore it before sealing again.")
    sources = [PY_ROOT / rel for rel in MODULES]
    bootstrap_sources = [PY_ROOT / rel for rel in BOOTSTRAP_MODULES]
    extra_sources = [PY_ROOT / rel for rel in EXTRA_MODULES]
    missing = [str(p.relative_to(ROOT)) for p in sources + bootstrap_sources + extra_sources if not p.is_file()]
    if missing:
        raise SystemExit("Missing protected Python source(s): " + ", ".join(missing))
    # Validate the per-build secret before creating backups or touching source files.
    seed = _seed()
    cert_digest = bytes.fromhex(CERT_HEX)
    for cache in PY_ROOT.rglob("__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)
    BACKUP.mkdir(parents=True)
    manifest = list(MODULES) + list(BOOTSTRAP_MODULES) + [SEALED_PACKAGE_INIT] + list(EXTRA_MODULES)
    (BACKUP / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    OUT.mkdir(parents=True, exist_ok=True)
    for stale_blob in OUT.glob("*.alv"):
        stale_blob.unlink()
    # Phase 9: the sealed package anchor leaves the tree. The runtime blob
    # store (SealedPayloadStore) reads *.alv straight out of app.imy, so no
    # importable `sealed` package is needed, and no sealed/__init__.pyc ships.
    # NOTE: if a future Chaquopy version stops packaging data files from a
    # directory without __init__.py, the post-build APK audit fails closed
    # (missing .alv payloads) instead of shipping; the fallback is to move the
    # blobs to app/src/main/assets/sealed/ and read them as Android assets.
    init_py = PY_ROOT / SEALED_PACKAGE_INIT
    if init_py.is_file():
        saved_init = BACKUP / SEALED_PACKAGE_INIT
        saved_init.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(init_py), str(saved_init))
    try:
        for rel, source in zip(MODULES, sources):
            name = rel.replace("/", "_")[:-3] + ".alv"
            (OUT / name).write_bytes(seal_payload(source.read_bytes(), seed, cert_digest, BUILD_ID))
        for rel, source in zip(BOOTSTRAP_MODULES, bootstrap_sources):
            name = rel.replace("/", "_")[:-3] + ".alv"
            (OUT / name).write_bytes(seal_payload(source.read_bytes(), seed, cert_digest, BUILD_ID))
        for rel, source in zip(EXTRA_MODULES, extra_sources):
            name = rel.replace("/", "_")[:-3] + ".alv"
            (OUT / name).write_bytes(seal_payload(source.read_bytes(), seed, cert_digest, BUILD_ID))
        for rel, source in zip(MODULES + BOOTSTRAP_MODULES + EXTRA_MODULES, sources + bootstrap_sources + extra_sources):
            saved = BACKUP / rel
            saved.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(source), str(saved))
        # Fail closed: no sealed plaintext may survive into the Chaquopy tree.
        leftovers = [str(p.relative_to(ROOT)) for p in
                     sources + bootstrap_sources + extra_sources + [init_py]
                     if p.is_file()]
        if leftovers:
            raise SystemExit("Sealed plaintext still in tree after seal: " + ", ".join(leftovers))
        print(f"Sealed {len(MODULES)} protected Python modules + {len(BOOTSTRAP_MODULES)} bootstrap modules + {len(EXTRA_MODULES)} extra modules; plaintext sources moved outside Chaquopy source tree.")
    except Exception:
        restore()
        raise

def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"--seal", "--restore"}:
        print("usage: seal_python.py --seal|--restore", file=sys.stderr)
        return 2
    if sys.argv[1] == "--seal":
        seal()
    else:
        restore()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
