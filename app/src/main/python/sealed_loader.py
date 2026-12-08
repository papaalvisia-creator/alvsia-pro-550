# ALVISIA PRO sealed Python bootstrap; payloads are generated during release build.
# Phase 9: this file itself ships sealed (sealed_loader.alv). Kotlin decrypts
# it through NativeGuard and execs it into sys.modules before the first tool
# run (PythonBridgeRunner.ensureSealedBootstrap), so no sealed_loader.pyc is
# packaged. Payload blobs are fetched through SealedPayloadStore, which reads
# them straight out of assets/chaquopy/app.imy -- the `sealed` Python package
# (and its old resource-data anchor) no longer exists.
# Phase 11: the same finder now also serves the remaining 23 plain modules,
# including the lua_engine / lua_intelligence package anchors as package
# specs (see _PACKAGES), so no plaintext .py/.pyc of any app module ships.
from __future__ import annotations
import importlib.abc
import importlib.util
import os
import re
import sys

_MAGIC = b"ALVSEAL2"
_MAP = {
    "alvsia_bridge_impl": "alvsia_bridge_impl.alv",
    "alvsia_metadata": "alvsia_metadata.alv",
    "alvsia_private": "alvsia_private.alv",
    "alvsia_vm_protect": "alvsia_vm_protect.alv",
    "lua_engine.pattern_registry": "lua_engine_pattern_registry.alv",
    "alvsia_core": "alvsia_core.alv",
    "alvsia_ultimate": "alvsia_ultimate.alv",
    "alvsia_ultimate_compat": "alvsia_ultimate_compat.alv",
    "alvsia_features": "alvsia_features.alv",
    "sm4_secret_registry": "sm4_secret_registry.alv",
    "pinned_http": "pinned_http.alv",
    "lua_engine.lua_decompiler_final": "lua_engine_lua_decompiler_final.alv",
    "lua_engine.lua_protector": "lua_engine_lua_protector.alv",
    "lua_output_validator": "lua_output_validator.alv",
    "lua_string_recover": "lua_string_recover.alv",
    "lua_engine.engine": "lua_engine_engine.alv",
    "lua_engine.decompiler53": "lua_engine_decompiler53.alv",
    "lua_engine.bgmi": "lua_engine_bgmi.alv",
    "lua_engine.t24": "lua_engine_t24.alv",
    "lua_engine.luajit_decompiler": "lua_engine_luajit_decompiler.alv",
    "lua_engine.container": "lua_engine_container.alv",
    "lua_engine.detector": "lua_engine_detector.alv",
    "lua_engine.multi_format": "lua_engine_multi_format.alv",
    "lua_engine.streaming_decompiler": "lua_engine_streaming_decompiler.alv",
    "lua_engine.orchestrator": "lua_engine_orchestrator.alv",
    "lua_engine.protection": "lua_engine_protection.alv",
    "lua_engine.protection_pipeline": "lua_engine_protection_pipeline.alv",
    "lua_engine.vm_deobfuscator": "lua_engine_vm_deobfuscator.alv",
    # Phase 11: the remaining 23 plain modules. The two package anchors
    # (lua_engine, lua_intelligence) are served as package specs (see
    # _PACKAGES below); everything else is a plain submodule. The two
    # modules with no in-tree importer (lua_engine.protector_registry,
    # smart_premium_source_fusion) are sealed anyway: they shipped as
    # plaintext .pyc, and the finder serves them on demand if ever imported.
    "alvsia_reference_tools": "alvsia_reference_tools.alv",
    "archive_engine": "archive_engine.alv",
    "lua_engine": "lua_engine___init__.alv",
    "lua_engine.protector_registry": "lua_engine_protector_registry.alv",
    "lua_intelligence": "lua_intelligence___init__.alv",
    "lua_intelligence.candidates": "lua_intelligence_candidates.alv",
    "lua_intelligence.core": "lua_intelligence_core.alv",
    "lua_intelligence.fingerprint": "lua_intelligence_fingerprint.alv",
    "lua_intelligence.fusion": "lua_intelligence_fusion.alv",
    "lua_intelligence.ir": "lua_intelligence_ir.alv",
    "lua_intelligence.knowledge": "lua_intelligence_knowledge.alv",
    "lua_intelligence.layers": "lua_intelligence_layers.alv",
    "lua_intelligence.model": "lua_intelligence_model.alv",
    "lua_intelligence.oracle": "lua_intelligence_oracle.alv",
    "lua_intelligence.structure": "lua_intelligence_structure.alv",
    "lua_recovery_proof": "lua_recovery_proof.alv",
    "module_adapters": "module_adapters.alv",
    "smart_archive_engine": "smart_archive_engine.alv",
    "smart_archive_lua_engine": "smart_archive_lua_engine.alv",
    "smart_data_engine": "smart_data_engine.alv",
    "smart_lua_engine": "smart_lua_engine.alv",
    "smart_pak_lua_engine": "smart_pak_lua_engine.alv",
    "smart_premium_source_fusion": "smart_premium_source_fusion.alv",
}

# Phase 11: sealed package anchors. ``lua_engine`` and ``lua_intelligence``
# ship sealed as ``lua_engine___init__.alv`` / ``lua_intelligence___init__.alv``
# (their __init__.py sources leave the tree with the other 21 extra modules),
# so the finder must return package specs for them: without is_package the
# import system refuses submodule imports, and without __package__ == the
# package name their top-level relative imports (``from .core import ...``)
# fail. Every other sealed module is a plain submodule.
_PACKAGES = frozenset({"lua_engine", "lua_intelligence"})

def _valid_session() -> bool:
    try:
        from com.alvsia.pro.sec import SessionGate
        return bool(SessionGate.isSessionAuthorized())
    except Exception:
        return False

class _SealedLoader(importlib.abc.Loader):
    def __init__(self, fullname: str, blob: str):
        self.fullname = fullname
        self.blob = blob

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        if not _valid_session():
            raise ImportError("sealed runtime authorization missing")
        try:
            # Keep the seed, certificate-derived key, and AES key derivation out
            # of Python. The Kotlin/JNI bridge performs authenticated decryption.
            from com.alvsia.pro.sec import NativeGuard
            # Phase 9: blobs no longer live in an importable `sealed` package
            # (sealed/__init__.py is sealed away with the sources), so
            # the old package resource lookup cannot work. The Kotlin blob
            # store reads sealed/*.alv straight out of assets/chaquopy/app.imy.
            from com.alvsia.pro.sec import SealedPayloadStore
            store = getattr(SealedPayloadStore, "INSTANCE", None)
            if store is not None:
                raw = store.readBlob(self.blob)
            else:
                raw = SealedPayloadStore.readBlob(self.blob)
            if raw is None:
                raise FileNotFoundError("sealed payload resource missing")
            # Kotlin object methods may be exposed as instance methods by Chaquopy;
            # call the singleton explicitly so the payload is never mistaken for `self`.
            guard = getattr(NativeGuard, "INSTANCE", None)
            if guard is not None:
                build_id = guard.sealBuildId()
                decrypted = guard.decryptSealedPayload(raw, build_id) if build_id else None
            else:
                build_id = NativeGuard.sealBuildId()
                decrypted = NativeGuard.decryptSealedPayload(raw, build_id) if build_id else None
            if decrypted is None:
                raise ValueError("native sealed payload decryption returned null")
            source = bytes(decrypted)
        except Exception as exc:
            raise ImportError("sealed payload authentication/decryption failed") from exc
        module.__file__ = "<ALVISIA-SEALED:%s>" % self.fullname
        # Packages keep their own name as __package__ so relative imports
        # (``from .detector import ...``) resolve; plain submodules use the
        # parent package. __path__ comes from the package spec (empty: sealed
        # submodules never resolve through the filesystem).
        module.__package__ = self.fullname if self.fullname in _PACKAGES else self.fullname.rpartition(".")[0]
        if self.fullname in _PACKAGES:
            module.__path__ = []
        code = compile(source, module.__file__, "exec")
        del source
        exec(code, module.__dict__)

class _SealedFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        blob = _MAP.get(fullname)
        if blob is None:
            return None
        return importlib.util.spec_from_loader(
            fullname, _SealedLoader(fullname, blob),
            is_package=fullname in _PACKAGES)

_installed = False

def install() -> None:
    global _installed
    if _installed:
        return
    if os.environ.get("ALVSIA_SEALED_RUNTIME") != "1":
        raise RuntimeError("sealed runtime is not enabled for this build")
    if not _valid_session():
        raise RuntimeError("sealed runtime requires a valid APK session")
    sys.meta_path.insert(0, _SealedFinder())
    _installed = True
