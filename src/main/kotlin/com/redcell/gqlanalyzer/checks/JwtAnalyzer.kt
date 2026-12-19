package com.redcell.gqlanalyzer.checks

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Pure, offline JWT inspection — no signature verification (we don't hold the key), just a
 * structural read of the header and payload to flag weaknesses a pentester cares about:
 * `alg:none`, symmetric signing, missing/expired/very-long `exp`, and authorization claims
 * that become a tampering target when the signature is weak. Unit-testable without Montoya.
 */
object JwtAnalyzer {

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private val b64 = java.util.Base64.getUrlDecoder()

    /** Authorization-bearing claim names worth calling out. */
    private val AUTHZ_CLAIMS = setOf(
        "role", "roles", "admin", "is_admin", "isadmin", "scope", "scopes",
        "permissions", "perms", "groups", "authorities", "tenant", "tenant_id", "org", "aud",
    )

    data class Analysis(val alg: String?, val issues: List<String>, val claims: List<String>) {
        val hasIssues get() = issues.isNotEmpty()
    }

    /** Pull a JWT out of a header value: bare `x.y.z`, or after `Bearer `. Null if none. */
    fun extractToken(headerValue: String): String? {
        val v = headerValue.trim()
        val candidate = if (v.regionMatches(0, "Bearer ", 0, 7, ignoreCase = true)) v.substring(7).trim() else v
        return if (isJwt(candidate)) candidate else null
    }

    fun isJwt(s: String): Boolean {
        val parts = s.split(".")
        if (parts.size != 3) return false
        return parts.take(2).all { it.isNotEmpty() && decode(it) != null }
    }

    private fun decode(seg: String): JsonObject? = runCatching {
        json.parseToJsonElement(String(b64.decode(seg), Charsets.UTF_8)).jsonObject
    }.getOrNull()

    /** Inspect [token]; returns null when it is not a JWT. [nowEpoch] is injectable for tests. */
    fun analyze(token: String, nowEpoch: Long = System.currentTimeMillis() / 1000): Analysis? {
        val parts = token.split(".")
        if (parts.size != 3) return null
        val header = decode(parts[0]) ?: return null
        val payload = decode(parts[1]) ?: return null

        val alg = (header["alg"] as? JsonPrimitive)?.contentOrNullSafe()
        val issues = mutableListOf<String>()

        when {
            alg == null -> issues += "malformed header: no `alg`"
            alg.equals("none", ignoreCase = true) ->
                issues += "alg:none — unsigned token; critical if the server accepts it (signature-stripping)"
            alg.uppercase().startsWith("HS") ->
                issues += "symmetric signing ($alg) — weak-secret / RS256→HS256 key-confusion risk"
        }

        val exp = (payload["exp"] as? JsonPrimitive)?.longOrNullSafe()
        when {
            exp == null -> issues += "no `exp` claim — token does not expire"
            exp < nowEpoch -> issues += "expired at epoch $exp (still structurally analyzable)"
            exp - nowEpoch > 31_536_000L -> issues += "very long-lived: `exp` is more than a year out"
        }

        val authz = payload.keys.filter { it.lowercase() in AUTHZ_CLAIMS }
        if (authz.isNotEmpty()) {
            issues += "carries authorization claims (${authz.joinToString(", ")}) — tampering target if the signature is weak"
        }

        return Analysis(alg, issues, payload.keys.toList())
    }

    private fun JsonPrimitive.contentOrNullSafe(): String? = runCatching { content }.getOrNull()
    private fun JsonPrimitive.longOrNullSafe(): Long? = runCatching { jsonPrimitive.content.toLong() }.getOrNull()
}
