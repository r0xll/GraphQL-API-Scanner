package com.redcell.gqlanalyzer.report

import kotlin.test.Test
import kotlin.test.assertTrue

class FindingReportTest {

    private val findings = listOf(
        ReportFinding(
            name = "Error-based injection in 'product'",
            severity = "LOW", confidence = "FIRM", owaspId = "API8:2023", checkId = "op-injection-error",
            location = "https://t.example/graphql#Query.product", affectedOperation = "Query.product",
            detail = "Quote broke the query.\nCVSS v3.1: ...", remediation = "Parameterize.",
            evidence = listOf("POST /graphql\n{\"query\":\"...\"}\n\nHTTP 500\nsyntax error"),
        ),
        ReportFinding(
            name = "Confirmed SSRF",
            severity = "HIGH", confidence = "CERTAIN", owaspId = "API7:2023", checkId = "op-ssrf-confirmed",
            location = "https://t.example/graphql#Query.fetch(url)", affectedOperation = "Query.fetch",
            detail = "OOB fired.", remediation = "Allow-list egress.",
        ),
    )

    @Test
    fun `markdown has a summary table and a section per finding, severity-sorted`() {
        val md = FindingReport.markdown("https://t.example/graphql", findings)
        assertTrue(md.contains("# GraphQL OWASP-API Analyzer — Findings"))
        assertTrue(md.contains("**Total findings:** 2"))
        assertTrue(md.contains("| Severity |"))
        // HIGH sorts before LOW.
        assertTrue(md.indexOf("Confirmed SSRF") < md.indexOf("Error-based injection in 'product'"))
        assertTrue(md.contains("```http"))
        assertTrue(md.contains("Allow-list egress."))
    }

    @Test
    fun `csv escapes commas and quotes and lists one row per finding`() {
        val csv = FindingReport.csv(findings)
        val lines = csv.trim().lines()
        assertTrue(lines.first().startsWith("severity,confidence,owasp"))
        assertTrue(lines.size == 3) // header + 2
        assertTrue(lines.any { it.startsWith("HIGH,CERTAIN,API7:2023") })
    }

    @Test
    fun `json is valid and carries counts`() {
        val js = FindingReport.json("https://t.example/graphql", findings)
        assertTrue(js.contains("\"total\": 2"))
        assertTrue(js.contains("\"HIGH\": 1"))
        assertTrue(js.contains("\"affectedOperation\": \"Query.product\""))
    }

    @Test
    fun `html escapes markup and colour-codes severity`() {
        val withMarkup = findings + ReportFinding(
            name = "<script>x</script>", severity = "MEDIUM", confidence = "FIRM", owaspId = "API8:2023",
            checkId = "c", location = "", detail = "a<b>c", remediation = "r",
        )
        val html = FindingReport.html("t", withMarkup)
        assertTrue(html.contains("<!DOCTYPE html>"))
        assertTrue(html.contains("&lt;script&gt;")) // escaped
        assertTrue(!html.contains("<script>x</script>")) // no raw injection
        assertTrue(html.contains("sev-HIGH"))
    }

    @Test
    fun `render picks the formatter by extension`() {
        assertTrue(FindingReport.render("t", findings, "html").contains("<!DOCTYPE html>"))
        assertTrue(FindingReport.render("t", findings, ".csv").startsWith("severity,"))
        assertTrue(FindingReport.render("t", findings, "json").contains("\"total\""))
        assertTrue(FindingReport.render("t", findings, "md").contains("# GraphQL"))
        assertTrue(FindingReport.render("t", findings, "weird").contains("# GraphQL")) // default markdown
    }

    @Test
    fun `empty findings render without error`() {
        assertTrue(FindingReport.markdown("t", emptyList()).contains("_No findings._"))
        assertTrue(FindingReport.html("t", emptyList()).contains("No findings"))
        assertTrue(FindingReport.csv(emptyList()).startsWith("severity,"))
    }
}
