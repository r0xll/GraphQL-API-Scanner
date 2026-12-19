package com.redcell.gqlanalyzer.persist

import burp.api.montoya.MontoyaApi

/**
 * [StringStore] backed by Burp's project-scoped extension data
 * (`api.persistence().extensionData()`), so saved config survives a Burp restart with the
 * project. All access is defensive — persistence must never break the UI.
 */
class PersistenceStore(private val api: MontoyaApi) : StringStore {
    private val data by lazy { api.persistence().extensionData() }

    override fun get(key: String): String? = runCatching { data.getString(key) }.getOrNull()

    override fun put(key: String, value: String) {
        runCatching { data.setString(key, value) }
    }
}
