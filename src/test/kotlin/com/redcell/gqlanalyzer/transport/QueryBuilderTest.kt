package com.redcell.gqlanalyzer.transport

import com.redcell.gqlanalyzer.checks.SchemaFixtures
import com.redcell.gqlanalyzer.engine.OperationEnumerator
import com.redcell.gqlanalyzer.schema.GqlInputValue
import com.redcell.gqlanalyzer.schema.GqlType
import com.redcell.gqlanalyzer.schema.GqlTypeRef
import com.redcell.gqlanalyzer.schema.SchemaModel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class QueryBuilderTest {

    private fun scalar(name: String) = GqlTypeRef(kind = "SCALAR", name = name)
    private fun nonNull(ref: GqlTypeRef) = GqlTypeRef(kind = "NON_NULL", ofType = ref)

    @Test
    fun `placeholder maps scalars by name`() {
        val s = SchemaFixtures.full()
        assertEquals("1", QueryBuilder.placeholderFor(s, scalar("Int")))
        assertEquals("1.5", QueryBuilder.placeholderFor(s, scalar("Float")))
        assertEquals("true", QueryBuilder.placeholderFor(s, scalar("Boolean")))
        assertEquals("\"1\"", QueryBuilder.placeholderFor(s, scalar("ID")))
        assertEquals("\"test\"", QueryBuilder.placeholderFor(s, scalar("String")))
        // NON_NULL is unwrapped.
        assertEquals("\"1\"", QueryBuilder.placeholderFor(s, nonNull(scalar("ID"))))
    }

    @Test
    fun `placeholder picks a bare enum value`() {
        val enumType = GqlType("Role", "ENUM", enumValues = listOf("USER", "ADMIN"))
        val schema = SchemaModel("Query", null, null, listOf(enumType))
        assertEquals("USER", QueryBuilder.placeholderFor(schema, GqlTypeRef(kind = "ENUM", name = "Role")))
    }

    @Test
    fun `placeholder builds a minimal input object with required fields only`() {
        val input = GqlType(
            "CreateUserInput", "INPUT_OBJECT",
            inputFields = listOf(
                GqlInputValue("email", nonNull(scalar("String"))), // required
                GqlInputValue("nickname", scalar("String")),       // optional -> omitted
            ),
        )
        val schema = SchemaModel("Query", null, null, listOf(input))
        val lit = QueryBuilder.placeholderFor(schema, GqlTypeRef(kind = "INPUT_OBJECT", name = "CreateUserInput"))
        assertTrue(lit.contains("email: \"test\""))
        assertTrue(!lit.contains("nickname"))
    }

    @Test
    fun `recursive input object is bounded by the depth cap`() {
        // Node { child: Node! } -> must terminate at the cap, not stack-overflow.
        val node = GqlType(
            "Node", "INPUT_OBJECT",
            inputFields = listOf(GqlInputValue("child", nonNull(GqlTypeRef(kind = "INPUT_OBJECT", name = "Node")))),
        )
        val schema = SchemaModel("Query", null, null, listOf(node))
        val lit = QueryBuilder.placeholderFor(schema, GqlTypeRef(kind = "INPUT_OBJECT", name = "Node"))
        assertTrue(lit.startsWith("{"))
        assertTrue(lit.endsWith("}"))
    }

    @Test
    fun `operationDocument fills required args and omits optional ones`() {
        val schema = SchemaFixtures.full()
        val ops = OperationEnumerator.enumerate(schema).associateBy { it.name }

        val userDoc = QueryBuilder.operationDocument(schema, ops["QUERY.user"]!!)
        assertEquals("query { user(id: \"1\") { __typename } }", userDoc)

        val searchDoc = QueryBuilder.operationDocument(schema, ops["QUERY.search"]!!)
        assertTrue(!searchDoc.contains("term:")) // optional arg omitted
        assertTrue(searchDoc.startsWith("query { search"))

        val mutationDoc = QueryBuilder.operationDocument(schema, ops["MUTATION.updateUser"]!!)
        assertTrue(mutationDoc.startsWith("mutation { updateUser"))
    }

    @Test
    fun `operationDocument selects sensitive leaves when provided`() {
        val schema = SchemaFixtures.full()
        val me = OperationEnumerator.enumerate(schema).first { it.name == "QUERY.me" }
        val doc = QueryBuilder.operationDocument(schema, me, listOf("password", "token"))
        assertEquals("query { me { password token } }", doc)
    }

    // ---- v0.21.0: variables-based operations ----

    @Test
    fun `typeRefSdl renders wrappers`() {
        fun nn(r: GqlTypeRef) = GqlTypeRef(kind = "NON_NULL", ofType = r)
        fun list(r: GqlTypeRef) = GqlTypeRef(kind = "LIST", ofType = r)
        assertEquals("ID!", QueryBuilder.typeRefSdl(nn(scalar("ID"))))
        assertEquals("[String!]!", QueryBuilder.typeRefSdl(nn(list(nn(scalar("String"))))))
    }

    @Test
    fun `literalToJson maps GraphQL literals to JSON values`() {
        assertEquals("1", QueryBuilder.literalToJson("1").toString())
        assertEquals("1.5", QueryBuilder.literalToJson("1.5").toString())
        assertEquals("true", QueryBuilder.literalToJson("true").toString())
        assertEquals("\"test\"", QueryBuilder.literalToJson("\"test\"").toString())
        assertEquals("\"USER\"", QueryBuilder.literalToJson("USER").toString()) // bare enum -> JSON string
    }

    @Test
    fun `operationWithVariables declares typed variables and passes values in the map`() {
        val schema = SchemaFixtures.full()
        val user = OperationEnumerator.enumerate(schema).first { it.name == "QUERY.user" }
        val (doc, vars) = QueryBuilder.operationWithVariables(schema, user)
        assertTrue(doc.contains("query gqlAnalyzerOp(\$id: ID!)"))
        assertTrue(doc.contains("user(id: \$id)"))
        assertEquals("\"1\"", vars["id"].toString()) // ID placeholder, as a JSON string
    }

    @Test
    fun `operationWithVariables honours overrides and no-arg ops`() {
        val schema = SchemaFixtures.full()
        val ops = OperationEnumerator.enumerate(schema).associateBy { it.name }
        val (doc, vars) = QueryBuilder.operationWithVariables(schema, ops["QUERY.user"]!!, overrides = mapOf("id" to "\"42\""))
        assertEquals("\"42\"", vars["id"].toString())

        val (meDoc, meVars) = QueryBuilder.operationWithVariables(schema, ops["QUERY.me"]!!)
        assertTrue(!meDoc.contains("(")) // no args -> no variable declaration
        assertTrue(meVars.isEmpty())
    }

    // ---- v0.15.0: injection into nested input-object leaves ----

    /** mutation { evt(event: EventInput!) }  EventInput { id: ID!, profileId: String!, ts: DateTime!, value: Float!, type: Cat! } */
    private fun inputObjectSchema(): SchemaModel {
        val input = GqlType(
            "EventInput", "INPUT_OBJECT",
            inputFields = listOf(
                GqlInputValue("id", nonNull(GqlTypeRef(kind = "SCALAR", name = "ID"))),
                GqlInputValue("profileId", nonNull(scalar("String"))),
                GqlInputValue("ts", nonNull(scalar("DateTime"))),
                GqlInputValue("value", nonNull(scalar("Float"))),
                GqlInputValue("type", nonNull(GqlTypeRef(kind = "ENUM", name = "Cat"))),
            ),
        )
        val mutation = GqlType(
            "Mutation", "OBJECT",
            fields = listOf(com.redcell.gqlanalyzer.schema.GqlField("evt", scalar("Boolean"), args = listOf(GqlInputValue("event", nonNull(GqlTypeRef(kind = "INPUT_OBJECT", name = "EventInput")))))),
        )
        return SchemaModel("Query", "Mutation", null, listOf(GqlType("Query", "OBJECT"), mutation, input, GqlType("Cat", "ENUM", enumValues = listOf("A")), GqlType("DateTime", "SCALAR")))
    }

    @Test
    fun `injectableLeafPaths descends into input objects and keeps only string-backed leaves`() {
        val s = inputObjectSchema()
        val evt = OperationEnumerator.enumerate(s).first { it.name == "MUTATION.evt" }
        val paths = QueryBuilder.injectableLeafPaths(s, evt.field)
        assertEquals(
            listOf(listOf("event", "id"), listOf("event", "profileId"), listOf("event", "ts")),
            paths,
        ) // Float and enum excluded
    }

    @Test
    fun `injectedDocumentForPath places the payload at the nested leaf and keeps siblings valid`() {
        val s = inputObjectSchema()
        val evt = OperationEnumerator.enumerate(s).first { it.name == "MUTATION.evt" }
        val doc = QueryBuilder.injectedDocumentForPath(s, evt, listOf("event", "profileId"), QueryBuilder.literal("'"))

        assertTrue(doc.startsWith("mutation { evt(event: {"))
        assertTrue(doc.contains("profileId: \"'\""))         // payload at the targeted field
        assertTrue(doc.contains("ts: \"2020-01-01T00:00:00Z\"")) // sibling custom scalar kept valid
        assertTrue(doc.contains("value: 1.5"))                // sibling Float kept valid
        assertTrue(doc.contains("type: A"))                   // sibling enum kept valid
        assertTrue(doc.contains("id: \"1\""))                 // sibling ID kept valid
    }
}
