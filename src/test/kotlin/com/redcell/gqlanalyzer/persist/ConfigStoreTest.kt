package com.redcell.gqlanalyzer.persist

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ConfigStoreTest {

    private class MemStore : StringStore {
        val m = HashMap<String, String>()
        override fun get(key: String) = m[key]
        override fun put(key: String, value: String) { m[key] = value }
    }

    @Test
    fun `round-trips config per target url`() {
        val store = ConfigStore(MemStore())
        val url = "https://t.example/graphql"
        val cfg = PanelConfig(
            identityA = "Authorization: Bearer A",
            identityB = "Authorization: Bearer B",
            knownId = "42",
            userEnumValid = "alice@example.com",
            userEnumInvalid = "nope@example.com",
        )
        store.save(url, cfg)
        assertEquals(cfg, store.load(url))
    }

    @Test
    fun `configs are keyed independently by url`() {
        val store = ConfigStore(MemStore())
        store.save("https://a/graphql", PanelConfig(knownId = "1"))
        store.save("https://b/graphql", PanelConfig(knownId = "2"))
        assertEquals("1", store.load("https://a/graphql")?.knownId)
        assertEquals("2", store.load("https://b/graphql")?.knownId)
    }

    @Test
    fun `missing or malformed entries load as null`() {
        val store = ConfigStore(MemStore())
        assertNull(store.load("https://never-saved/graphql"))
    }

    @Test
    fun `empty config is detected`() {
        assertTrue(PanelConfig().isEmpty())
        assertTrue(!PanelConfig(knownId = "1").isEmpty())
    }
}
