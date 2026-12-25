package com.enki.netrix.vpn

/** Domain matching helper for bypass allowlists.
 *
 * A whitelist entry matches only the exact host or a real subdomain. Avoid using
 * substring matching because `evilgoogle.com` must not match `google.com`.
 */
object DomainMatcher {
    const val MAX_WHITELIST_ENTRY_BYTES = 255
    const val MAX_WHITELIST_ENTRIES = 4096

    enum class WhitelistValidationError {
        EMPTY,
        TOO_LONG,
        TOO_MANY_ENTRIES,
        INVALID_CHARS
    }

    fun sanitizeWhitelistEntry(raw: String): String {
        var cleaned = raw.trim()
        cleaned = when {
            cleaned.startsWith("https://", ignoreCase = true) -> cleaned.substring(8)
            cleaned.startsWith("http://", ignoreCase = true) -> cleaned.substring(7)
            else -> cleaned
        }
        val slashIndex = cleaned.indexOf('/')
        if (slashIndex >= 0) {
            cleaned = cleaned.substring(0, slashIndex)
        }
        if (cleaned.startsWith("www.", ignoreCase = true)) {
            cleaned = cleaned.substring(4)
        }
        return cleaned.trim().trimEnd('.')
    }

    fun validateWhitelistEntry(
        entry: String,
        existingCount: Int,
        isEditingExisting: Boolean = false
    ): WhitelistValidationError? {
        if (entry.isEmpty()) return WhitelistValidationError.EMPTY
        if (entry.any { it.isWhitespace() || it < ' ' }) return WhitelistValidationError.INVALID_CHARS
        if (entry.toByteArray(Charsets.UTF_8).size > MAX_WHITELIST_ENTRY_BYTES) {
            return WhitelistValidationError.TOO_LONG
        }
        if (!isEditingExisting && existingCount >= MAX_WHITELIST_ENTRIES) {
            return WhitelistValidationError.TOO_MANY_ENTRIES
        }
        return null
    }

    fun sanitizeWhitelistSet(entries: Set<String>): Set<String> {
        val sanitized = LinkedHashSet<String>()
        for (raw in entries) {
            if (sanitized.size >= MAX_WHITELIST_ENTRIES) break
            val entry = sanitizeWhitelistEntry(raw)
            if (entry.isEmpty()) continue
            if (entry.any { it.isWhitespace() || it < ' ' }) continue
            if (entry.toByteArray(Charsets.UTF_8).size > MAX_WHITELIST_ENTRY_BYTES) continue
            sanitized.add(entry)
        }
        return sanitized
    }

    fun isWhitelisted(host: String?, whitelist: Set<String>): Boolean {
        val normalizedHost = host
            ?.trim()
            ?.trimEnd('.')
            ?.lowercase()
            ?: return false
        if (normalizedHost.isEmpty()) return false

        return whitelist.any { domain ->
            val normalizedDomain = domain.trim().trimEnd('.').lowercase()
            normalizedDomain.isNotEmpty() &&
                (normalizedHost == normalizedDomain || normalizedHost.endsWith(".$normalizedDomain"))
        }
    }
}
