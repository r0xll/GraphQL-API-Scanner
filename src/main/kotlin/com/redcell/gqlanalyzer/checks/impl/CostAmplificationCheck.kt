package com.redcell.gqlanalyzer.checks.impl

import com.redcell.gqlanalyzer.checks.GraphQLCheck
import com.redcell.gqlanalyzer.checks.Heuristics
import com.redcell.gqlanalyzer.model.CheckContext
import com.redcell.gqlanalyzer.model.Confidence
import com.redcell.gqlanalyzer.model.Finding
import com.redcell.gqlanalyzer.model.Severity
import com.redcell.gqlanalyzer.transport.GraphQLHttp
import com.redcell.gqlanalyzer.transport.QueryBuilder

/**
 * API4:2023 — quantified query-cost amplification. Sends one baseline field and the same
 * field aliased `N` times (N capped at the proof-level batch limit) in a single request,
 * measures the latency of each, and — if the aliased request resolves with no cost/complexity
 * limit error — reports the amplification with a measured latency ratio. Read-only root field,
 * proof-capped; it never loops or escalates. Complements the acceptance-only batching/duplication
 * checks by attaching a number.
 */
class CostAmplificationCheck : GraphQLCheck {
    override val id = "cost-amplification"
    override val owaspId = "API4:2023"

    override fun run(ctx: CheckContext): List<Finding> {
        val schema = ctx.schema ?: return emptyList()
        val field = Heuristics.noArgQueryFields(schema).firstOrNull() ?: return emptyList()
        val n = ctx.config.maxBatch.coerceIn(2, 10)

        val baseMs = time { GraphQLHttp.postJson(ctx.api, ctx.request, GraphQLHttp.queryEnvelope(QueryBuilder.bareFieldQuery(schema, field))) }
        val aliased = timeRr { GraphQLHttp.postJson(ctx.api, ctx.request, GraphQLHttp.queryEnvelope(QueryBuilder.aliasedQuery(schema, field, n))) }
        val body = aliased.rr.response()?.bodyToString().orEmpty()

        // Server limited it (cost/complexity/too-many) ⇒ protected ⇒ no finding.
        val limited = Heuristics.containsDepthLimitError(body) || Heuristics.containsLimitError(body)
        if (limited || !GraphQLHttp.hasData(body)) return emptyList()

        val ratio = if (baseMs > 0) "%.1f".format(aliased.ms.toDouble() / baseMs) else "n/a"
        return listOf(
            Finding(
                name = "No query-cost limiting — ${n}× alias amplification accepted",
                detail = "`$n` aliased copies of root field `${field.name}` resolved in a single request with no " +
                    "cost/complexity limit error. Baseline ~${baseMs}ms, aliased ~${aliased.ms}ms (×$ratio). " +
                    "An attacker can multiply server work arbitrarily within one request (alias/batch amplification), " +
                    "a denial-of-service lever. Proof capped at $n aliases; a real attacker would use far more.\n\n" +
                    "CVSS v3.1: AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L (5.3, Medium); higher if the field is expensive.",
                severity = Severity.MEDIUM,
                confidence = Confidence.FIRM,
                remediation = "Enforce a query cost/complexity limit and an alias/field-count cap; rate-limit expensive fields.",
                evidence = listOf(aliased.rr),
            ),
        )
    }

    private fun time(block: () -> Unit): Long {
        val t = System.nanoTime(); block(); return (System.nanoTime() - t) / 1_000_000
    }

    private class Timed(val rr: burp.api.montoya.http.message.HttpRequestResponse, val ms: Long)
    private fun timeRr(block: () -> burp.api.montoya.http.message.HttpRequestResponse): Timed {
        val t = System.nanoTime(); val rr = block(); return Timed(rr, (System.nanoTime() - t) / 1_000_000)
    }
}
