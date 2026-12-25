package com.enki.netrix.vpn

/** Domain matching helper for bypass allowlists.
 *
 * A whitelist entry matches only the exact host or a real subdomain. Avoid using
 * substring matching because `evilgoogle.com` must not match `google.com`.
 */
object DomainMatcher {
    const val MAX_WHITELIST_ENTRY_BYTES = 255
    const val MAX_WHITELIST_ENTRIES = 4096
    // Leave >5.5 KB headroom for JSON command wrapper under daemon CMD_BUFFER_SIZE (65536).
    const val MAX_WHITELIST_SERIALIZED_BYTES = 60_000

    enum class WhitelistValidationError {
        EMPTY,
        TOO_LONG,
        TOO_MANY_ENTRIES,
        PAYLOAD_TOO_LARGE,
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

    /**
     * Computes exact UTF-8 byte length of the serialized whitelist JSON array
     * matching `NfqueueSettings.toJson()` escaping and trimming rules.
     */
    fun serializedWhitelistBytes(entries: Collection<String>): Int {
        var bytes = 2 // "[" and "]"
        var count = 0
        for (raw in entries) {
            val cleaned = raw.trim().trimEnd('.')
            if (cleaned.isEmpty()) continue
            if (count > 0) bytes += 1 // ","
            bytes += 2 // opening and closing quotes
            for (ch in cleaned) {
                when (ch) {
                    '\\', '"' -> bytes += 2
                    '\n', '\r', '\t' -> bytes += 2
                    else -> if (ch >= ' ') {
                        bytes += when {
                            ch.code <= 0x7F -> 1
                            ch.code <= 0x7FF -> 2
                            ch.isHighSurrogate() -> 4
                            ch.isLowSurrogate() -> 0
                            else -> 3
                        }
                    }
                }
            }
            count++
        }
        return bytes
    }

    fun validateWhitelistChange(
        entry: String,
        currentEntries: Set<String>,
        editingDomain: String? = null
    ): WhitelistValidationError? {
        val baseError = validateWhitelistEntry(
            entry = entry,
            existingCount = currentEntries.size,
            isEditingExisting = editingDomain != null || currentEntries.contains(entry)
        )
        if (baseError != null) return baseError

        val candidate = currentEntries.toMutableSet()
        if (editingDomain != null) candidate.remove(editingDomain)
        candidate.add(entry)
        if (serializedWhitelistBytes(candidate) > MAX_WHITELIST_SERIALIZED_BYTES) {
            return WhitelistValidationError.PAYLOAD_TOO_LARGE
        }
        return null
    }

    data class WhitelistLoadValidation(
        val tooManyEntries: Boolean = false,
        val payloadTooLarge: Boolean = false,
        val invalidEntryCount: Int = 0
    ) {
        val isValid: Boolean get() = !tooManyEntries && !payloadTooLarge && invalidEntryCount == 0
    }

    /**
     * Validates an already-persisted whitelist entry without stripping URL prefixes
     * or `www.`, preserving the exact match scope saved by the user.
     */
    fun isValidStoredWhitelistEntry(raw: String): Boolean {
        val normalized = raw.trim().trimEnd('.')
        if (normalized.isEmpty()) return false
        if (normalized.any { it.isWhitespace() || it < ' ' }) return false
        return normalized.toByteArray(Charsets.UTF_8).size <= MAX_WHITELIST_ENTRY_BYTES
    }

    fun validateStoredWhitelist(entries: Set<String>): WhitelistLoadValidation {
        val invalidCount = entries.count { !isValidStoredWhitelistEntry(it) }
        return WhitelistLoadValidation(
            tooManyEntries = entries.size > MAX_WHITELIST_ENTRIES,
            payloadTooLarge = serializedWhitelistBytes(entries) > MAX_WHITELIST_SERIALIZED_BYTES,
            invalidEntryCount = invalidCount
        )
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
