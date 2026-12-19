package com.redcell.gqlanalyzer.engine

import com.redcell.gqlanalyzer.checks.MockContext
import com.redcell.gqlanalyzer.model.OperationStatus
import com.redcell.gqlanalyzer.schema.GqlField
import com.redcell.gqlanalyzer.schema.GqlInputValue
import com.redcell.gqlanalyzer.schema.GqlType
import com.redcell.gqlanalyzer.schema.GqlTypeRef
import com.redcell.gqlanalyzer.schema.SchemaModel
import com.redcell.gqlanalyzer.transport.InjectionPayloads
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AdaptiveProbeTest {

    private fun rsp(body: String) = MockContext.mockResponse(200, body)
    private fun nn(name: String) = GqlTypeRef(kind = "NON_NULL", ofType = GqlTypeRef(kind = "SCALAR", name = name))

    /** Query { product(serial: ProductSerialNumber!): Product } */
    private fun schema(scalar: String): SchemaModel {
        val query = GqlType(
            "Query", "OBJECT",
            fields = listOf(GqlField("product", GqlTypeRef(kind = "OBJECT", name = "Product"), args = listOf(GqlInputValue("serial", nn(scalar))))),
        )
        return SchemaModel("Query", null, null, listOf(query, GqlType("Product", "OBJECT"), GqlType(scalar, "SCALAR")))
    }

    @Test
    fun `adapts to a scalar coercion error and resolves on retry`() {
        val s = schema("ProductSerialNumber")
        val op = OperationEnumerator.enumerate(s).first { it.name == "QUERY.product" }
        val coercion = """{"errors":[{"message":"Expected value of type \"ProductSerialNumber!\", found \"test\"; must be a string that is exactly 16 characters long where each character is parsable as an integer."}]}"""
        val resolved = """{"data":{"product":{"__typename":"Product"}}}"""

        // primary(coercion) + adaptive retry(resolved), then the injection catalog on `serial`
        // (an injectable custom scalar) — all resolved/clean here, so nothing fires.
        val (ctx, sent) = MockContext.build(listOf(rsp(coercion), rsp(resolved)), config = com.redcell.gqlanalyzer.model.CheckConfig(blindTechniques = true), schema = s)
        val r = OperationScanner(maxInputRetries = 3).scan(ctx, listOf(op))

        assertEquals(OperationStatus.RESOLVED, r.statuses[op])
        assertEquals(2 + InjectionPayloads.inBand.size, sent.requests.size) // primary + retry + full catalog
        assertTrue(!sent.bodies.first().contains("0000000000000000")) // first try used the dumb placeholder
        assertTrue(sent.bodies[1].contains("0000000000000000")) // adaptive retry used the mined value
    }

    @Test
    fun `unsatisfiable scalar ends as INVALID_INPUT, not ERROR, and is bounded`() {
        val s = schema("Weird")
        val op = OperationEnumerator.enumerate(s).first { it.name == "QUERY.product" }
        // Coercion error whose type isn't in the table and carries no usable hint.
        val coercion = """{"errors":[{"message":"Expected value of type \"Weird!\", found \"test\"; bad value."}]}"""

        val (ctx, sent) = MockContext.build(listOf(rsp(coercion)), schema = s)
        // Disable the injection pass here so the count isolates the adaptive-retry bound.
        val r = OperationScanner(maxInputRetries = 3, maxInjectionPoints = 0).scan(ctx, listOf(op))

        assertEquals(OperationStatus.INVALID_INPUT, r.statuses[op])
        assertEquals(1, sent.requests.size) // no progress possible -> no wasted retries
    }

    @Test
    fun `adapts a custom scalar nested inside an input object`() {
        // mutation { evt(event: EventInput!) }  EventInput { serial: ProductSerialNumber! }
        val input = GqlType(
            "EventInput", "INPUT_OBJECT",
            inputFields = listOf(GqlInputValue("serial", nn("ProductSerialNumber"))),
        )
        val mutation = GqlType(
            "Mutation", "OBJECT",
            fields = listOf(GqlField("evt", GqlTypeRef(kind = "SCALAR", name = "Boolean"), args = listOf(GqlInputValue("event", GqlTypeRef(kind = "NON_NULL", ofType = GqlTypeRef(kind = "INPUT_OBJECT", name = "EventInput")))))),
        )
        val s = SchemaModel("Query", "Mutation", null, listOf(GqlType("Query", "OBJECT"), mutation, input, GqlType("ProductSerialNumber", "SCALAR")))
        val op = OperationEnumerator.enumerate(s).first { it.name == "MUTATION.evt" }
        val coercion = """{"errors":[{"message":"Expected value of type \"ProductSerialNumber!\", found \"test\"; must be a string that is exactly 16 characters long where each character is parsable as an integer."}]}"""
        val resolved = """{"data":{"evt":true}}"""
        val (ctx, sent) = MockContext.build(listOf(rsp(coercion), rsp(resolved)), schema = s)

        val r = OperationScanner(maxInputRetries = 3, maxInjectionPoints = 0).scan(ctx, listOf(op))

        assertEquals(OperationStatus.RESOLVED, r.statuses[op])
        // The synthesized value landed in the NESTED input-object field via the type-override.
        assertTrue(sent.bodies[1].contains("0000000000000000"))
    }

    @Test
    fun `classify maps coercion errors to INVALID_INPUT`() {
        val coercion = """{"errors":[{"message":"Expected value of type \"DateTime!\", found \"test\"; cannot represent"}]}"""
        assertEquals(OperationStatus.INVALID_INPUT, OperationScanner.classify(coercion, "x", 200))
        assertEquals(OperationStatus.ERROR, OperationScanner.classify("""{"errors":[{"message":"boom"}]}""", "x", 500))
    }
}
