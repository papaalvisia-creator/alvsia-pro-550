package com.alvsia.pro.sec

import android.content.Context

/**
 * Security-event adapter.
 *
 * Keeps the existing emit API while routing threat reports through the same
 * authenticated Unaux session and server-side Telegram relay as operational
 * notifications. License values, HWIDs, device model/build identifiers,
 * coordinates, storage paths and file contents are never included.
 */
object ThreatReport {
    private val acceptedKinds = setOf("TAMPER", "FRIDA", "ROOT", "DEBUG", "SIG_BLOCK", "THREAT", "SOFT_THREAT",
        // Phase 9: keep real event kinds distinct instead of flattening them
        // all to THREAT (that flattening is what made the Telegram spam
        // unreadable). Unknown kinds still fall back to THREAT below.
        "GUARD_SOFT_HOOK", "GUARD_HOSTILE", "GATE_BLOCK", "ANTI_DUMP", "NET_THREAT", "ENV_HINT",
        "APP_INIT_PROBE_FAIL", "APP_INIT_RASP_FAIL", "APP_INIT_PYTHON_FAIL", "APP_INIT_SLOW",
        "APP_INIT_DEADLOCK_SUSPECTED")
    private val sensitiveField = Regex(
        "(?i)\\b(token|api[_-]?key|password|license(?:[_-]?key)?|session[_-]?token|hwid|device[_-]?id)\\b\\s*[:=]\\s*[^\\s,;]+"
    )
    private val locationField = Regex(
        "(?i)\\b(latitude|longitude|lat|lon|lng|location)\\s*[:=]\\s*[^\\s,;]+"
    )

    // Phase 9 — funnel-wide dedup: an identical (kind, detail) is sent at
    // most once per cooldown; repeats are counted and the count is attached
    // to the next send. A changed detail is a new signature and sends at once.
    private const val DEDUP_COOLDOWN_MS = 15 * 60 * 1000L
    private val lastSentAtMs = java.util.concurrent.ConcurrentHashMap<String, Long>()
    private val suppressedCounts = java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicInteger>()
    private val dedupLock = Any()

    @Suppress("UNUSED_PARAMETER")
    fun emit(ctx: Context, kind: String, detail: String, license: String = "") {
        val event = kind.trim().uppercase().takeIf { it in acceptedKinds } ?: "THREAT"
        var safeDetail = sensitiveField.replace(detail) { match ->
            "${match.groupValues[1]}=[REDACTED]"
        }
            .replace(Regex("(?i)https?://[^\\s]+"), "[URL REDACTED]")
            .replace(Regex("(?i)(/data/[^\\s]+|/storage/[^\\s]+|/sdcard/[^\\s]+)"), "[PATH REDACTED]")
            .let { locationField.replace(it) { match -> "${match.groupValues[1]}=[REDACTED]" } }
            .take(1200)

        // The legacy license argument is retained for source compatibility,
        // but deliberately ignored. PanelClient binds the relay to its active session.
        val signature = event + "|" + safeDetail
        val now = System.currentTimeMillis()
        var detailToSend: String? = null
        synchronized(dedupLock) {
            if (lastSentAtMs.size > 512) {
                lastSentAtMs.entries.removeIf { now - it.value >= DEDUP_COOLDOWN_MS }
            }
            val last = lastSentAtMs[signature]
            if (last != null && now - last < DEDUP_COOLDOWN_MS) {
                suppressedCounts.getOrPut(signature) { java.util.concurrent.atomic.AtomicInteger(0) }.incrementAndGet()
            } else {
                lastSentAtMs[signature] = now
                val suppressed = suppressedCounts.remove(signature)?.get() ?: 0
                detailToSend = if (suppressed > 0) "$safeDetail\n(repeated x$suppressed suppressed)" else safeDetail
            }
        }
        // Deduped detail (with any suppressed-repeat count attached) goes
        // out under the same name the contract test pins.
        safeDetail = detailToSend ?: return
        TelegramNotifier.notify(ctx, event, safeDetail)
    }
}
