package com.redcell.gqlanalyzer.report

import kotlinx.serialization.Serializable

/**
 * A plain, serializable projection of a [com.redcell.gqlanalyzer.model.Finding] for export.
 * Montoya types (HttpRequestResponse) are flattened to raw-HTTP text at the UI layer, so the
 * [FindingReport] formatters stay pure and unit-testable.
 */
@Serializable
data class ReportFinding(
    val name: String,
    val severity: String,
    val confidence: String,
    val owaspId: String,
    val checkId: String,
    val location: String,
    val affectedOperation: String? = null,
    val detail: String,
    val remediation: String,
    /** Raw request/response evidence blocks, already rendered to text. */
    val evidence: List<String> = emptyList(),
)
