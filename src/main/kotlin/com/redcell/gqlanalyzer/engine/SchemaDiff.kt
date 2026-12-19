package com.redcell.gqlanalyzer.engine

import com.redcell.gqlanalyzer.schema.SchemaModel

/**
 * Diffs the root operations of two schemas — typically the live target against a client-provided
 * schema — to surface **hidden/undocumented** operations (reachable live but absent from the
 * client schema) and **phantom** ones (documented but not reachable). Pure and unit-testable.
 */
object SchemaDiff {

    data class Result(val onlyInFirst: List<String>, val onlyInSecond: List<String>) {
        val identical: Boolean get() = onlyInFirst.isEmpty() && onlyInSecond.isEmpty()
    }

    /** Root operations as "Type.field" (query/mutation/subscription entry points). */
    fun rootOps(schema: SchemaModel): Set<String> =
        OperationEnumerator.enumerate(schema).map { "${it.parentTypeName}.${it.field.name}" }.toSet()

    fun diff(first: SchemaModel, second: SchemaModel): Result {
        val a = rootOps(first)
        val b = rootOps(second)
        return Result((a - b).sorted(), (b - a).sorted())
    }
}
