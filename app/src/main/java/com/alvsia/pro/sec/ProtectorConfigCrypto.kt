package com.alvsia.pro.sec

import android.content.Context
import android.content.pm.PackageManager
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * ALVSIA-CFG-11: sealed protector-config envelope.
 *
 * The XopProtector packer used to write `assets/protector/config.json` as
 * plaintext JSON (P1: config protector masih teks polos). The sealed form is:
 *
 *     MAGIC (8 bytes: 'A' 'L' 'V' 'C' 'F' 'G' '1' 0x00)
 *     || AES-128-GCM nonce (12 bytes) || ciphertext || GCM tag (16 bytes)
 *
 * with an empty-AAD AES-128-GCM package, the same layout the packer's
 * `CryptoUtils.aesGcmEncrypt` and the native shell's `aes128_gcm_decrypt`
 * already use, so every side speaks the same wire format.
 *
 * Key derivation (no new secret to distribute):
 *
 *     key = SHA-256("ALV-CFG-v1" || cert_sha256_raw_32_bytes
 *                   || package_name_utf8)[0:16]
 *
 * The key is bound to the release signing certificate + package name, so it
 * is derivable by every legitimate reader from values already in the build.
 * It is obfuscation-grade by design: anyone holding the APK can derive it
 * from the public certificate. Tamper evidence still comes from the
 * K_master-derived `_hmac` inside the plaintext JSON, which this envelope
 * does not touch. Must match PackerMain.sealProtectorConfig(), native
 * engine.cpp alvsia_config_open() and tools/protector_config_crypto.py
 * byte for byte.
 */
object ProtectorConfigCrypto {

    private val MAGIC = byteArrayOf(
        'A'.code.toByte(), 'L'.code.toByte(), 'V'.code.toByte(),
        'C'.code.toByte(), 'F'.code.toByte(), 'G'.code.toByte(),
        '1'.code.toByte(), 0
    )
    private val DOMAIN = "ALV-CFG-v1".toByteArray(Charsets.UTF_8)

    private const val NONCE_LEN = 12
    private const val TAG_LEN = 16

    fun configKey(certSha256Hex: String, packageName: String): ByteArray? {
        val cert = hexToBytes(certSha256Hex) ?: return null
        if (packageName.isEmpty()) return null
        val md = MessageDigest.getInstance("SHA-256")
        md.update(DOMAIN)
        md.update(cert)
        md.update(packageName.toByteArray(Charsets.UTF_8))
        return md.digest().copyOf(16)
    }

    /**
     * Read this app's own signing-certificate SHA-256 (lowercase hex) via
     * PackageManager — the same certificate the native shell and the packer
     * read from the APK signing block. API 28+ uses signingInfo, older
     * releases fall back to GET_SIGNATURES. Returns null when unreadable;
     * [open] then refuses a sealed envelope instead of guessing a key.
     */
    fun signingCertSha256(ctx: Context): String? {
        return try {
            val pm = ctx.packageManager
            val pkg = ctx.packageName
            val sigs = if (android.os.Build.VERSION.SDK_INT >= 28) {
                val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
                info.signingInfo?.apkContentsSigners
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures
            }
            val first = sigs?.firstOrNull() ?: return null
            val md = MessageDigest.getInstance("SHA-256")
            md.digest(first.toByteArray()).joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Open a sealed config envelope and return the plaintext JSON string.
     * Plaintext JSON (old packs) passes through unchanged. Returns null when
     * the envelope is sealed but authentication fails, the certificate is
     * unreadable, or the bytes are empty — never returns ciphertext as if
     * it were plaintext.
     */
    fun open(raw: ByteArray, certSha256Hex: String?, packageName: String): String? {
        if (raw.isEmpty()) return null
        if (raw.size < MAGIC.size || !raw.copyOf(MAGIC.size).contentEquals(MAGIC)) {
            // Not sealed: plaintext JSON path (old packs).
            return String(raw, Charsets.UTF_8)
        }
        if (certSha256Hex == null) return null
        val key = configKey(certSha256Hex, packageName) ?: return null
        if (raw.size < MAGIC.size + NONCE_LEN + TAG_LEN + 1) return null
        val nonce = raw.copyOfRange(MAGIC.size, MAGIC.size + NONCE_LEN)
        val ctAndTag = raw.copyOfRange(MAGIC.size + NONCE_LEN, raw.size)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_LEN * 8, nonce)
            )
            String(cipher.doFinal(ctAndTag), Charsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    private fun hexToBytes(hex: String): ByteArray? {
        val clean = hex.trim().lowercase()
        if (clean.length != 64 || !clean.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return ByteArray(32) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
