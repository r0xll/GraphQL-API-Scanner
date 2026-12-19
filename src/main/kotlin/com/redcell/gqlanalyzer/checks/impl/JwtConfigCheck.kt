package com.redcell.gqlanalyzer.checks.impl

import com.redcell.gqlanalyzer.checks.GraphQLCheck
import com.redcell.gqlanalyzer.checks.JwtAnalyzer
import com.redcell.gqlanalyzer.model.CheckContext
import com.redcell.gqlanalyzer.model.Confidence
import com.redcell.gqlanalyzer.model.Finding
import com.redcell.gqlanalyzer.model.Severity

/**
 * API2:2023 — static inspection of the JWTs the tester is already carrying: the configured
 * identity headers (A/B) and the base request's own `Authorization`/`Cookie`. Decodes each
 * token offline (no signature check) and reports structural weaknesses via [JwtAnalyzer].
 * Sends nothing; a token with no issues produces no finding.
 */
class JwtConfigCheck : GraphQLCheck {
    override val id = "jwt-inspection"
    override val owaspId = "API2:2023"

    override fun run(ctx: CheckContext): List<Finding> {
        val sources = LinkedHashMap<String, String>() // token -> first source label
        fun consider(label: String, headerValue: String?) {
            if (headerValue.isNullOrBlank()) return
            candidateValues(headerValue).forEach { v ->
                JwtAnalyzer.extractToken(v)?.let { tok -> sources.putIfAbsent(tok, label) }
            }
        }

        ctx.config.authHeadersA.forEach { (k, v) -> consider("identity A ($k)", v) }
        ctx.config.authHeadersB.forEach { (k, v) -> consider("identity B ($k)", v) }
        consider("request Authorization", runCatching { ctx.request.headerValue("Authorization") }.getOrNull())
        consider("request Cookie", runCatching { ctx.request.headerValue("Cookie") }.getOrNull())

        return sources.mapNotNull { (token, label) ->
            val a = JwtAnalyzer.analyze(token) ?: return@mapNotNull null
            if (!a.hasIssues) return@mapNotNull null
            val critical = a.issues.any { it.startsWith("alg:none") }
            Finding(
                name = "Weak JWT in $label" + (a.alg?.let { " (alg: $it)" } ?: ""),
                detail = "The JWT supplied via `$label` has these weaknesses:\n" +
                    a.issues.joinToString("\n") { "  - $it" } +
                    "\n\nClaims present: ${a.claims.joinToString(", ").ifEmpty { "(none decoded)" }}.\n" +
                    "No signature verification was performed (the key is not known to the extension).\n\n" +
                    "CVSS v3.1: ${if (critical) "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (8.1, High) if the server accepts alg:none" else "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N (4.0, Medium) pending key/acceptance testing"}.",
                severity = if (critical) Severity.HIGH else Severity.MEDIUM,
                confidence = Confidence.TENTATIVE,
                remediation = "Use asymmetric signing (RS256/ES256), reject `alg:none` and algorithm downgrades, " +
                    "set a short `exp`, and keep authorization decisions server-side rather than trusting token claims.",
            )
        }
    }

    /** A header value may be a single token, `Bearer <token>`, or a `k=v; k=v` cookie string. */
    private fun candidateValues(headerValue: String): List<String> =
        if (headerValue.contains('=') && headerValue.contains(';')) {
            headerValue.split(";").map { it.substringAfter('=', it).trim() }
        } else {
            listOf(headerValue)
        }
}
