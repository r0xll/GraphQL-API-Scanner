package com.redcell.gqlanalyzer.report

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Pure formatters that render scan [ReportFinding]s into a client-deliverable document:
 * Markdown, HTML, CSV, or JSON. No Montoya types, so every formatter is unit-testable.
 * Severity order (High → Low → Information) drives sorting; the CVSS vector lives inside
 * each finding's `detail`, so it rides along verbatim.
 */
object FindingReport {

    private val json = Json { prettyPrint = true }

    private val SEVERITY_RANK = mapOf(
        "HIGH" to 0, "MEDIUM" to 1, "LOW" to 2, "INFORMATION" to 3, "FALSE_POSITIVE" to 4,
    )

    private fun sorted(findings: List<ReportFinding>): List<ReportFinding> =
        findings.sortedBy { SEVERITY_RANK[it.severity.uppercase()] ?: 9 }

    private fun counts(findings: List<ReportFinding>): Map<String, Int> =
        findings.groupingBy { it.severity.uppercase() }.eachCount()

    // ---- Markdown ----

    fun markdown(target: String, findings: List<ReportFinding>): String = buildString {
        append("# GraphQL OWASP-API Analyzer — Findings\n\n")
        append("**Target:** ").append(target).append("\n\n")
        append("**Total findings:** ").append(findings.size)
        val c = counts(findings)
        if (c.isNotEmpty()) append("  (").append(c.entries.joinToString(", ") { "${it.key}: ${it.value}" }).append(")")
        append("\n\n")

        if (findings.isEmpty()) {
            append("_No findings._\n")
            return@buildString
        }

        append("| # | Severity | Confidence | OWASP | Operation | Finding |\n")
        append("|---|---|---|---|---|---|\n")
        sorted(findings).forEachIndexed { i, f ->
            append("| ").append(i + 1).append(" | ").append(f.severity).append(" | ").append(f.confidence)
                .append(" | ").append(f.owaspId).append(" | ").append(f.affectedOperation ?: "—")
                .append(" | ").append(mdCell(f.name)).append(" |\n")
        }
        append("\n---\n\n")

        sorted(findings).forEachIndexed { i, f ->
            append("## ").append(i + 1).append(". ").append(f.name).append("\n\n")
            append("- **Severity:** ").append(f.severity).append(" · **Confidence:** ").append(f.confidence).append("\n")
            append("- **OWASP:** ").append(f.owaspId)
            if (f.checkId.isNotEmpty()) append(" · **Check:** ").append(f.checkId)
            append("\n")
            if (f.affectedOperation != null) append("- **Affected operation:** `").append(f.affectedOperation).append("`\n")
            if (f.location.isNotEmpty()) append("- **Location:** ").append(f.location).append("\n")
            append("\n**Detail**\n\n").append(f.detail.trim()).append("\n\n")
            append("**Remediation**\n\n").append(f.remediation.trim()).append("\n\n")
            if (f.evidence.isNotEmpty()) {
                append("**Evidence**\n\n")
                f.evidence.forEach { append("```http\n").append(it.trim()).append("\n```\n\n") }
            }
        }
    }

    private fun mdCell(s: String) = s.replace("|", "\\|").replace("\n", " ")

    // ---- CSV ----

    fun csv(findings: List<ReportFinding>): String = buildString {
        append("severity,confidence,owasp,check,operation,location,finding\n")
        sorted(findings).forEach { f ->
            append(
                listOf(f.severity, f.confidence, f.owaspId, f.checkId, f.affectedOperation ?: "", f.location, f.name)
                    .joinToString(",") { csvCell(it) },
            ).append("\n")
        }
    }

    private fun csvCell(s: String): String =
        if (s.any { it == ',' || it == '"' || it == '\n' || it == '\r' }) "\"" + s.replace("\"", "\"\"") + "\"" else s

    // ---- JSON ----

    fun json(target: String, findings: List<ReportFinding>): String =
        json.encodeToString(ReportDocument(target, findings.size, counts(findings), sorted(findings)))

    @kotlinx.serialization.Serializable
    private data class ReportDocument(
        val target: String,
        val total: Int,
        val countsBySeverity: Map<String, Int>,
        val findings: List<ReportFinding>,
    )

    // ---- HTML ----

    fun html(target: String, findings: List<ReportFinding>): String = buildString {
        append("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
        append("<title>GraphQL OWASP-API Analyzer — Findings</title>\n")
        append("<style>")
        append("body{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#1a1a1a}")
        append("h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem;border-top:1px solid #ddd;padding-top:1rem}")
        append("table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}")
        append("th{background:#f3f3f3}pre{background:#f6f8fa;border:1px solid #e1e4e8;padding:8px;overflow:auto;white-space:pre-wrap}")
        append(".sev-HIGH{color:#b00020;font-weight:600}.sev-MEDIUM{color:#b35900;font-weight:600}.sev-LOW{color:#555}.sev-INFORMATION{color:#0a6}")
        append("</style></head><body>\n")
        append("<h1>GraphQL OWASP-API Analyzer — Findings</h1>\n")
        append("<p><b>Target:</b> ").append(esc(target)).append("<br><b>Total:</b> ").append(findings.size)
        val c = counts(findings)
        if (c.isNotEmpty()) append(" (").append(esc(c.entries.joinToString(", ") { "${it.key}: ${it.value}" })).append(")")
        append("</p>\n")

        if (findings.isEmpty()) {
            append("<p><em>No findings.</em></p>\n</body></html>\n")
            return@buildString
        }

        append("<table><thead><tr><th>#</th><th>Severity</th><th>Confidence</th><th>OWASP</th><th>Operation</th><th>Finding</th></tr></thead><tbody>\n")
        sorted(findings).forEachIndexed { i, f ->
            append("<tr><td>").append(i + 1).append("</td><td class=\"sev-").append(esc(f.severity.uppercase())).append("\">")
                .append(esc(f.severity)).append("</td><td>").append(esc(f.confidence)).append("</td><td>").append(esc(f.owaspId))
                .append("</td><td>").append(esc(f.affectedOperation ?: "—")).append("</td><td>").append(esc(f.name)).append("</td></tr>\n")
        }
        append("</tbody></table>\n")

        sorted(findings).forEachIndexed { i, f ->
            append("<h2>").append(i + 1).append(". ").append(esc(f.name)).append("</h2>\n")
            append("<p><span class=\"sev-").append(esc(f.severity.uppercase())).append("\">").append(esc(f.severity)).append("</span>")
                .append(" · ").append(esc(f.confidence)).append(" · ").append(esc(f.owaspId))
            if (f.checkId.isNotEmpty()) append(" · ").append(esc(f.checkId))
            append("</p>\n")
            if (f.affectedOperation != null) append("<p><b>Affected operation:</b> <code>").append(esc(f.affectedOperation)).append("</code></p>\n")
            if (f.location.isNotEmpty()) append("<p><b>Location:</b> ").append(esc(f.location)).append("</p>\n")
            append("<p><b>Detail</b></p><pre>").append(esc(f.detail.trim())).append("</pre>\n")
            append("<p><b>Remediation</b></p><pre>").append(esc(f.remediation.trim())).append("</pre>\n")
            if (f.evidence.isNotEmpty()) {
                append("<p><b>Evidence</b></p>\n")
                f.evidence.forEach { append("<pre>").append(esc(it.trim())).append("</pre>\n") }
            }
        }
        append("</body></html>\n")
    }

    private fun esc(s: String): String =
        s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    /** Pick a formatter by file extension; defaults to Markdown. */
    fun render(target: String, findings: List<ReportFinding>, extension: String): String =
        when (extension.lowercase().removePrefix(".")) {
            "html", "htm" -> html(target, findings)
            "csv" -> csv(findings)
            "json" -> json(target, findings)
            else -> markdown(target, findings)
        }
}
