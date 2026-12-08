package com.alvsia.pro.sec

import android.content.Context
import java.util.zip.ZipInputStream

/**
 * Phase 9: read sealed ALVSEAL2 payload blobs straight out of Chaquopy's
 * `assets/chaquopy/app.imy` without an importable Python package.
 *
 * Why this exists: the 28 protected modules used to be fetched from Python
 * with `pkgutil.get_data("sealed", blob)`, which needs an importable `sealed`
 * package -- and that package anchor (`sealed/__init__.py`) shipped as a
 * plaintext `sealed/__init__.pyc` in the APK, just like the bridge and the
 * loader themselves. Sealing the bootstrap means the `sealed` package is
 * gone, so the loader fetches blobs here instead.
 *
 * The blobs stay inside app.imy on purpose: the release pipeline's Xop asset
 * encryption explicitly excludes `chaquopy/` (see
 * `.github/workflows/alvsia-final-release.yml`), so app.imy remains a plain
 * ZIP the runtime can open. If that exclusion is ever removed, every
 * readBlob call returns null and sealed imports fail closed.
 *
 * The whole set of sealed .alv blobs is small (~2 MB in 6.0.4), so the first call
 * loads it once into memory and later calls are map lookups.
 */
object SealedPayloadStore {
    private const val IMY_ASSET_PATH = "chaquopy/app.imy"
    private const val BLOB_DIR = "sealed/"

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var blobCache: Map<String, ByteArray>? = null

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun hasBlob(name: String): Boolean = readBlob(name) != null

    /**
     * Return the raw ALVSEAL2 bytes for `sealed/<name>.alv`, or null when the
     * blob is absent, the name is not a bare file name, or the store is not
     * initialized. Called from Kotlin (bootstrap) and from Python
     * (sealed_loader), so it is @JvmStatic and never throws.
     */
    @JvmStatic
    fun readBlob(name: String): ByteArray? {
        if (name.isBlank() || name.contains("/") || name.contains("\\") ||
            name.contains("..") || !name.endsWith(".alv")
        ) {
            return null
        }
        blobCache?.let { return it[name] }
        val context = appContext ?: return null
        return try {
            val loaded = HashMap<String, ByteArray>()
            context.assets.open(IMY_ASSET_PATH).use { raw ->
                ZipInputStream(raw).use { zip ->
                    var entry = zip.nextEntry
                    while (entry != null) {
                        if (!entry.isDirectory && entry.name.startsWith(BLOB_DIR) &&
                            entry.name.endsWith(".alv")
                        ) {
                            loaded[entry.name.removePrefix(BLOB_DIR)] = zip.readBytes()
                        }
                        entry = zip.nextEntry
                    }
                }
            }
            blobCache = loaded
            loaded[name]
        } catch (_: Throwable) {
            null
        }
    }
}
