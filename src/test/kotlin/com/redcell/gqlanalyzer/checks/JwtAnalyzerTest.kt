package com.redcell.gqlanalyzer.checks

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JwtAnalyzerTest {

    private val enc = Base64.getUrlEncoder().withoutPadding()
    private fun seg(json: String) = enc.encodeToString(json.toByteArray())
    private fun jwt(header: String, payload: String) = "${seg(header)}.${seg(payload)}.sig"

    private val now = 1_700_000_000L

    @Test
    fun `alg none is flagged`() {
        val t = jwt("""{"alg":"none","typ":"JWT"}""", """{"sub":"1","exp":${now + 3600}}""")
        val a = JwtAnalyzer.analyze(t, now)!!
        assertTrue(a.issues.any { it.startsWith("alg:none") })
    }

    @Test
    fun `HS256 with no exp and authz claims flags all three`() {
        val t = jwt("""{"alg":"HS256"}""", """{"sub":"1","role":"admin"}""")
        val a = JwtAnalyzer.analyze(t, now)!!
        assertTrue(a.issues.any { it.contains("symmetric signing") })
        assertTrue(a.issues.any { it.contains("no `exp`") })
        assertTrue(a.issues.any { it.contains("authorization claims") && it.contains("role") })
    }

    @Test
    fun `expired token is noted`() {
        val t = jwt("""{"alg":"RS256"}""", """{"sub":"1","exp":${now - 10}}""")
        val a = JwtAnalyzer.analyze(t, now)!!
        assertTrue(a.issues.any { it.startsWith("expired at") })
    }

    @Test
    fun `clean RS256 short-lived token has no issues`() {
        val t = jwt("""{"alg":"RS256"}""", """{"sub":"1","exp":${now + 600}}""")
        val a = JwtAnalyzer.analyze(t, now)!!
        assertFalse(a.hasIssues)
        assertEquals("RS256", a.alg)
    }

    @Test
    fun `non-JWT input is rejected`() {
        assertNull(JwtAnalyzer.analyze("not-a-token", now))
        assertFalse(JwtAnalyzer.isJwt("a.b")) // too few segments
        assertTrue(JwtAnalyzer.isJwt(jwt("""{"alg":"HS256"}""", """{"sub":"1"}""")))
    }

    @Test
    fun `extractToken handles Bearer prefix and bare tokens`() {
        val t = jwt("""{"alg":"HS256"}""", """{"sub":"1"}""")
        assertEquals(t, JwtAnalyzer.extractToken("Bearer $t"))
        assertEquals(t, JwtAnalyzer.extractToken(t))
        assertNull(JwtAnalyzer.extractToken("Bearer notajwt"))
    }
}
