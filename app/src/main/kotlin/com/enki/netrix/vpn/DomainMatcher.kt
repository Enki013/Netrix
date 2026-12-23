package com.enki.netrix.vpn

/** Domain matching helper for bypass allowlists.
 *
 * A whitelist entry matches only the exact host or a real subdomain. Avoid using
 * substring matching because `evilgoogle.com` must not match `google.com`.
 */
object DomainMatcher {
    const val MAX_ENTRY_BYTES = 255
    const val MAX_ENTRIES = 4096

    fun normalizeEntry(raw: String): String {
        return raw.trim()
            .replace("https://", "")
            .replace("http://", "")
            .replace("www.", "")
            .trimStart('/')
            .trimEnd { it == '/' || it == '.' }
    }

    fun isValidEntry(entry: String): Boolean {
        if (entry.isEmpty()) return false
        return entry.toByteArray(Charsets.UTF_8).size <= MAX_ENTRY_BYTES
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
