package com.redcell.gqlanalyzer.checks

import com.redcell.gqlanalyzer.checks.impl.CostAmplificationCheck
import com.redcell.gqlanalyzer.engine.SchemaDiff
import com.redcell.gqlanalyzer.schema.GqlField
import com.redcell.gqlanalyzer.schema.GqlInputValue
import com.redcell.gqlanalyzer.schema.GqlType
import com.redcell.gqlanalyzer.schema.GqlTypeRef
import com.redcell.gqlanalyzer.schema.SchemaModel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class CostAndDiffTest {

    private fun rsp(body: String) = MockContext.mockResponse(200, body)

    @Test
    fun `cost amplification fires when aliased query resolves without a cost limit`() {
        val s = SchemaFixtures.full()
        // baseline + aliased both resolve with data (no cost/complexity error).
        val resolved = """{"data":{"a0":{"__typename":"User"}}}"""
        val (ctx, sent) = MockContext.build(listOf(rsp("""{"data":{"me":{"__typename":"User"}}}"""), rsp(resolved)), schema = s)

        val f = CostAmplificationCheck().run(ctx)
        assertEquals(1, f.size)
        assertEquals("cost-amplification", CostAmplificationCheck().id)
        assertTrue(f[0].name.contains("alias amplification"))
        assertTrue(sent.bodies.last().contains("a0:") && sent.bodies.last().contains("a9:")) // 10 aliases
    }

    @Test
    fun `cost amplification is silent when the server imposes a complexity limit`() {
        val s = SchemaFixtures.full()
        val limited = """{"errors":[{"message":"query complexity exceeds maximum allowed cost"}]}"""
        val (ctx, _) = MockContext.build(listOf(rsp("""{"data":{"me":{"__typename":"User"}}}"""), rsp(limited)), schema = s)
        assertTrue(CostAmplificationCheck().run(ctx).isEmpty())
    }

    // ---- schema diff ----

    private fun schemaWith(vararg queryFields: String): SchemaModel {
        val q = GqlType(
            "Query", "OBJECT",
            fields = queryFields.map { GqlField(it, GqlTypeRef(kind = "SCALAR", name = "String")) },
        )
        return SchemaModel("Query", null, null, listOf(q))
    }

    @Test
    fun `diff reports operations present on only one side`() {
        val live = schemaWith("users", "me", "secretAdminPanel")
        val documented = schemaWith("users", "me")
        val d = SchemaDiff.diff(live, documented)
        assertEquals(listOf("Query.secretAdminPanel"), d.onlyInFirst) // hidden/undocumented
        assertTrue(d.onlyInSecond.isEmpty())
        assertTrue(!d.identical)
    }

    @Test
    fun `identical schemas diff clean`() {
        val a = schemaWith("me", "users")
        assertTrue(SchemaDiff.diff(a, schemaWith("users", "me")).identical)
    }
}
