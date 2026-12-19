package com.redcell.gqlanalyzer.persist

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/** A minimal string key/value store — backed by Burp's Persistence at runtime, a map in tests. */
interface StringStore {
    fun get(key: String): String?
    fun put(key: String, value: String)
}

/** The operator-entered config for one target tab, persisted verbatim (the text they typed). */
@Serializable
data class PanelConfig(
    val identityA: String = "",
    val identityB: String = "",
    val knownId: String = "",
    val userEnumValid: String = "",
    val userEnumInvalid: String = "",
    val blind: Boolean = false,
) {
    fun isEmpty() = identityA.isBlank() && identityB.isBlank() && knownId.isBlank() &&
        userEnumValid.isBlank() && userEnumInvalid.isBlank() && !blind
}

/**
 * Persists each target's config (identities, known id, user-enum identifiers) keyed by target
 * URL, so the tester doesn't re-enter credentials after a Burp restart. Serialization is pure
 * JSON; storage goes through a [StringStore] so the core is unit-testable without Montoya.
 */
class ConfigStore(private val store: StringStore) {

    private val json = Json { ignoreUnknownKeys = true }

    private fun key(targetUrl: String) = "cfg:$targetUrl"

    fun save(targetUrl: String, config: PanelConfig) {
        runCatching { store.put(key(targetUrl), json.encodeToString(config)) }
    }

    fun load(targetUrl: String): PanelConfig? =
        runCatching { store.get(key(targetUrl))?.let { json.decodeFromString<PanelConfig>(it) } }.getOrNull()
}
