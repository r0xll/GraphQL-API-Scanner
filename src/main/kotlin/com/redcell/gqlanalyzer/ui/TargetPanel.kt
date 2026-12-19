package com.redcell.gqlanalyzer.ui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.message.requests.HttpRequest
import com.redcell.gqlanalyzer.engine.AnalyzerService
import com.redcell.gqlanalyzer.engine.OperationScanner
import com.redcell.gqlanalyzer.engine.SchemaDiff
import com.redcell.gqlanalyzer.engine.Workers
import com.redcell.gqlanalyzer.model.CheckConfig
import com.redcell.gqlanalyzer.model.Finding
import com.redcell.gqlanalyzer.model.Operation
import com.redcell.gqlanalyzer.persist.ConfigStore
import com.redcell.gqlanalyzer.persist.PanelConfig
import com.redcell.gqlanalyzer.report.FindingReport
import com.redcell.gqlanalyzer.report.ReportFinding
import com.redcell.gqlanalyzer.schema.SchemaFileLoader
import com.redcell.gqlanalyzer.schema.SchemaModel
import com.redcell.gqlanalyzer.scanner.FindingAuditIssue
import com.redcell.gqlanalyzer.transport.GraphQLHttp
import com.redcell.gqlanalyzer.transport.QueryBuilder
import java.awt.BorderLayout
import java.awt.Component
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.GridLayout
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import javax.swing.BorderFactory
import javax.swing.JButton
import javax.swing.JCheckBox
import javax.swing.JFileChooser
import javax.swing.JLabel
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JSplitPane
import javax.swing.JTabbedPane
import javax.swing.JTable
import javax.swing.JTextArea
import javax.swing.JTextField
import javax.swing.JTree
import javax.swing.SwingUtilities

/**
 * Per-request detail panel: config, schema tree, a selectable operations grid, and
 * a findings grid, with Enumerate (introspect + endpoint checks + list operations)
 * and Scan selected (actively test the ticked operations) actions.
 */
class TargetPanel(
    private val api: MontoyaApi,
    private val base: HttpRequest,
    private val service: AnalyzerService,
    private val workers: Workers,
    private val configStore: ConfigStore,
) {
    @Volatile private var schema: SchemaModel? = null
    @Volatile private var lastScan: OperationScanner.ScanResult? = null
    private val findings = mutableListOf<Finding>()

    private val statusLabel = JLabel(" ")
    private val enumerateButton = JButton("Enumerate")
    private val loadSchemaButton = JButton("Load schema (OOB)…")
    private val scanButton = JButton("Scan selected").apply { isEnabled = false }
    private val stopButton = JButton("Stop").apply { isEnabled = false }
    private val diffButton = JButton("Diff vs schema file…").apply { isEnabled = false }
    private val exportButton = JButton("Export findings…").apply { isEnabled = false }

    @Volatile private var scanFuture: java.util.concurrent.Future<*>? = null

    private val identityA = JTextArea(3, 24)
    private val identityB = JTextArea(3, 24)
    private val knownIdField = JTextField(16)
    private val userEnumValidField = JTextField(16)
    private val userEnumInvalidField = JTextField(16)
    private val blindCheckbox = JCheckBox("Enable intrusive blind SQLi (time delay + boolean) — off by default")

    private val operationsModel = OperationsTableModel()
    private val operationsTable = JTable(operationsModel)
    private val findingsModel = FindingsTableModel()
    private val findingsTable = JTable(findingsModel)
    private val schemaTree = JTree(SchemaTree.build(null))

    val component: Component = buildUi()

    private fun buildUi(): Component {
        val root = JPanel(BorderLayout(8, 8))
        root.border = BorderFactory.createEmptyBorder(8, 8, 8, 8)
        root.add(buildTop(), BorderLayout.NORTH)

        val sub = JTabbedPane()
        sub.addTab("Scan", buildScanView())
        sub.addTab("Config", buildConfigView())
        root.add(sub, BorderLayout.CENTER)

        enumerateButton.addActionListener { enumerate() }
        loadSchemaButton.addActionListener { loadSchemaFile() }
        scanButton.addActionListener { scanSelected() }
        stopButton.addActionListener { scanFuture?.cancel(true); statusLabel.text = "Stopping scan…" }
        diffButton.addActionListener { diffAgainstFile() }
        exportButton.addActionListener { exportFindings() }
        installSelectAllHeaderToggle()
        installOperationEditor()
        restoreConfig()
        return root
    }

    private fun buildTop(): Component {
        val top = JPanel(BorderLayout(8, 8))

        val buttons = JPanel(FlowLayout(FlowLayout.LEFT, 8, 0))
        buttons.add(enumerateButton)
        buttons.add(loadSchemaButton)
        buttons.add(scanButton)
        buttons.add(stopButton)
        buttons.add(diffButton)
        buttons.add(exportButton)

        val header = JPanel(BorderLayout(8, 8))
        header.add(JLabel(targetLabel()), BorderLayout.CENTER)
        header.add(buttons, BorderLayout.EAST)

        top.add(header, BorderLayout.NORTH)
        top.add(statusLabel, BorderLayout.SOUTH)
        return top
    }

    private fun buildConfigView(): Component {
        val config = JPanel(GridLayout(1, 3, 8, 8))
        config.border = BorderFactory.createTitledBorder("Config (optional) — one 'Header: value' per line")
        config.add(labeled("Identity A (low-priv)", JScrollPane(identityA)))
        config.add(labeled("Identity B (attacker)", JScrollPane(identityB)))
        config.add(labeled("Known object id (A-owned)", knownIdField))

        val enumRow = JPanel(GridLayout(1, 2, 8, 8))
        enumRow.border = BorderFactory.createTitledBorder("User enumeration (optional) — enables the API2 login-differential probe")
        enumRow.add(labeled("Valid identifier (existing user)", userEnumValidField))
        enumRow.add(labeled("Invalid identifier (no such user)", userEnumInvalidField))

        val blindRow = JPanel(BorderLayout(8, 8))
        blindRow.border = BorderFactory.createTitledBorder("Intrusive injection (opt-in)")
        blindRow.add(blindCheckbox, BorderLayout.CENTER)

        val mid = JPanel(BorderLayout(8, 8))
        mid.add(enumRow, BorderLayout.NORTH)
        mid.add(blindRow, BorderLayout.CENTER)

        val wrapper = JPanel(BorderLayout(8, 8))
        wrapper.add(config, BorderLayout.NORTH)
        wrapper.add(mid, BorderLayout.CENTER)
        wrapper.add(
            JLabel("Identities drive BOLA/BFLA; user-enum fields drive API2. Blind SQLi (sleep + boolean) is off unless ticked. All optional; never stored outside this tab."),
            BorderLayout.SOUTH,
        )
        return wrapper
    }

    private fun labeled(title: String, inner: Component): JPanel {
        val p = JPanel(BorderLayout(4, 4))
        p.add(JLabel(title), BorderLayout.NORTH)
        p.add(inner, BorderLayout.CENTER)
        return p
    }

    private fun buildScanView(): Component {
        val treeScroll = JScrollPane(schemaTree).apply { preferredSize = Dimension(320, 400) }

        val opsScroll = JScrollPane(operationsTable)
        opsScroll.border = BorderFactory.createTitledBorder("Operations — all ticked by default; untick to skip, or click the 'Test' header to toggle all")
        val findingsScroll = JScrollPane(findingsTable)
        findingsScroll.border = BorderFactory.createTitledBorder("Findings")
        val rightSplit = JSplitPane(JSplitPane.VERTICAL_SPLIT, opsScroll, findingsScroll)
        rightSplit.resizeWeight = 0.5
        rightSplit.dividerLocation = 240

        val split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, treeScroll, rightSplit)
        split.dividerLocation = 330
        split.resizeWeight = 0.3
        return split
    }

    /** Clicking the "Test" column header selects/deselects every operation. */
    private fun installSelectAllHeaderToggle() {
        operationsTable.tableHeader.addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent) {
                val col = operationsTable.columnAtPoint(e.point)
                if (col == 0) {
                    operationsModel.setAllSelected(!operationsModel.allSelected())
                }
            }
        })
    }

    /** Double-clicking an operation opens a Repeater-style editor to view/edit/re-send it. */
    private fun installOperationEditor() {
        operationsTable.addMouseListener(object : MouseAdapter() {
            override fun mouseClicked(e: MouseEvent) {
                if (e.clickCount < 2) return
                val viewRow = operationsTable.rowAtPoint(e.point)
                if (viewRow < 0) return
                val op = operationsModel.operationAt(operationsTable.convertRowIndexToModel(viewRow)) ?: return
                openOperationEditor(op)
            }
        })
    }

    /** Seed the editor from the last scan's probe for [op], or build a fresh request. */
    private fun openOperationEditor(op: Operation) {
        val config = readConfig()
        val probe = lastScan?.probes?.get(op)
        val seedRequest = probe?.requestResponse?.request() ?: freshRequestFor(op, config)
        val seedResponse = probe?.requestResponse?.response()
        OperationEditorDialog(
            api = api,
            service = service,
            workers = workers,
            op = op,
            schema = schema,
            config = config,
            seedRequest = seedRequest,
            seedResponse = seedResponse,
            onApply = { status, newFindings -> applyRetest(op, status, newFindings) },
        ).show(ownerWindow())
    }

    /** The request the scanner would send for [op] (used when it was never scanned). */
    private fun freshRequestFor(op: Operation, config: CheckConfig): burp.api.montoya.http.message.requests.HttpRequest {
        val snapshot = schema
        val doc = if (snapshot != null) {
            QueryBuilder.operationDocument(snapshot, op)
        } else {
            "query { ${op.field.name} }"
        }
        return GraphQLHttp.buildJsonRequest(base, GraphQLHttp.queryEnvelope(doc), config.authHeadersA)
    }

    /** Push a re-tested operation's status/findings back into the grid, findings table, and site map. */
    private fun applyRetest(op: Operation, status: com.redcell.gqlanalyzer.model.OperationStatus, newFindings: List<Finding>) {
        operationsModel.applyStatuses(mapOf(op to status), mapOf(op to newFindings.size))
        if (newFindings.isNotEmpty()) {
            findings.addAll(newFindings)
            findingsModel.setFindings(findings.toList())
            exportButton.isEnabled = findings.isNotEmpty()
            addToSiteMap(newFindings)
        }
        statusLabel.text = "Re-tested ${op.parentTypeName}.${op.field.name}: ${status.name}, ${newFindings.size} finding(s)."
    }

    /** Diff the current (live/loaded) schema against a client-provided schema file; report hidden ops. */
    private fun diffAgainstFile() {
        val current = schema
        if (current == null) {
            statusLabel.text = "Enumerate or load a schema first, then diff it against a file."
            return
        }
        val chooser = JFileChooser().apply { dialogTitle = "Diff against schema file (introspection JSON or SDL)" }
        if (chooser.showOpenDialog(ownerWindow() ?: component) != JFileChooser.APPROVE_OPTION) return
        val file = chooser.selectedFile ?: return
        val other = runCatching { file.readText() }.getOrNull()?.let { SchemaFileLoader.load(it) }
        if (other == null) {
            statusLabel.text = "Unrecognized schema file (expected introspection JSON or GraphQL SDL)."
            return
        }
        val result = SchemaDiff.diff(current, other)
        if (result.identical) {
            statusLabel.text = "Schema diff: no operation differences vs ${file.name}."
            return
        }
        val newFindings = buildList {
            result.onlyInFirst.forEach { op ->
                add(
                    Finding(
                        name = "Undocumented operation reachable on target: $op",
                        detail = "Root operation `$op` is reachable on the live target but absent from `${file.name}`. " +
                            "If that file is the client's authoritative schema, this is a hidden/undocumented operation " +
                            "— review it for unintended exposure.\n\nCVSS v3.1: not scored (informational inventory).",
                        severity = com.redcell.gqlanalyzer.model.Severity.INFORMATION,
                        confidence = com.redcell.gqlanalyzer.model.Confidence.FIRM,
                        remediation = "Confirm the operation is intended to be exposed; remove or lock down hidden operations.",
                        checkId = "schema-diff-hidden",
                        owaspId = "API9:2023",
                        affectedOperation = op,
                    ),
                )
            }
            result.onlyInSecond.forEach { op ->
                add(
                    Finding(
                        name = "Documented operation not reachable on target: $op",
                        detail = "Root operation `$op` is in `${file.name}` but was not reachable on the live target " +
                            "(removed, renamed, or access-gated).\n\nCVSS v3.1: not scored (informational inventory).",
                        severity = com.redcell.gqlanalyzer.model.Severity.INFORMATION,
                        confidence = com.redcell.gqlanalyzer.model.Confidence.FIRM,
                        remediation = "Reconcile the documented schema with what the target actually serves.",
                        checkId = "schema-diff-phantom",
                        owaspId = "API9:2023",
                        affectedOperation = op,
                    ),
                )
            }
        }
        findings.addAll(newFindings)
        findingsModel.setFindings(findings.toList())
        exportButton.isEnabled = findings.isNotEmpty()
        addToSiteMap(newFindings)
        statusLabel.text = "Schema diff vs ${file.name}: ${result.onlyInFirst.size} undocumented, ${result.onlyInSecond.size} phantom operation(s)."
    }

    /** Export the accumulated findings to a client-deliverable report; format from the file extension. */
    private fun exportFindings() {
        if (findings.isEmpty()) {
            statusLabel.text = "No findings to export yet — run Enumerate / Scan selected first."
            return
        }
        val chooser = JFileChooser().apply {
            dialogTitle = "Export findings (.md / .html / .csv / .json)"
            selectedFile = java.io.File("graphql-findings.md")
        }
        if (chooser.showSaveDialog(ownerWindow() ?: component) != JFileChooser.APPROVE_OPTION) return
        val file = chooser.selectedFile ?: return
        val ext = file.name.substringAfterLast('.', "md")
        val content = runCatching { FindingReport.render(targetLabel(), reportFindings(), ext) }
            .getOrElse { statusLabel.text = "Export failed: ${it.message}"; return }
        runCatching { file.writeText(content) }
            .onSuccess { statusLabel.text = "Exported ${findings.size} finding(s) to ${file.name}." }
            .onFailure { statusLabel.text = "Could not write ${file.name}: ${it.message}" }
    }

    /** Project the live findings to the pure report DTO, rendering evidence to raw-HTTP text. */
    private fun reportFindings(): List<ReportFinding> = findings.map { f ->
        ReportFinding(
            name = f.name,
            severity = f.severity.name,
            confidence = f.confidence.name,
            owaspId = f.owaspId,
            checkId = f.checkId,
            location = f.location,
            affectedOperation = f.affectedOperation,
            detail = f.detail,
            remediation = f.remediation,
            evidence = f.evidence.mapNotNull { evidenceText(it) },
        )
    }

    private fun evidenceText(rr: burp.api.montoya.http.message.HttpRequestResponse): String? = runCatching {
        val req = rr.request()
        val resp = rr.response()
        val reqText = if (req != null) "${req.method()} ${req.path()}\n${req.bodyToString()}".trim() else ""
        val respText = if (resp != null) "HTTP ${resp.statusCode()}\n${resp.bodyToString()}".trim() else ""
        listOf(reqText, respText).filter { it.isNotBlank() }.joinToString("\n\n")
    }.getOrNull()?.ifBlank { null }

    /**
     * Publish findings as Burp site-map AuditIssues. Scanner/Issues is Professional-only, so on
     * Community `siteMap().add` may be inert or throw — guard each so findings never break the UI
     * (they always remain visible in the Findings grid regardless of edition).
     */
    private fun addToSiteMap(findings: List<Finding>) {
        findings.forEach { runCatching { api.siteMap().add(FindingAuditIssue.toAuditIssue(it)) } }
    }

    private fun targetLabel(): String = runCatching { base.url() }.getOrDefault(base.path())

    private fun readConfig(): CheckConfig {
        persistConfig() // save whatever the operator entered, keyed by target, for next session
        return CheckConfig(
            authHeadersA = AnalyzerTab.parseHeaders(identityA.text),
            authHeadersB = AnalyzerTab.parseHeaders(identityB.text),
            knownObjectId = knownIdField.text.trim().ifEmpty { null },
            userEnumValid = userEnumValidField.text.trim().ifEmpty { null },
            userEnumInvalid = userEnumInvalidField.text.trim().ifEmpty { null },
            blindTechniques = blindCheckbox.isSelected,
        )
    }

    private fun persistConfig() {
        configStore.save(
            targetLabel(),
            PanelConfig(
                identityA = identityA.text,
                identityB = identityB.text,
                knownId = knownIdField.text,
                userEnumValid = userEnumValidField.text,
                userEnumInvalid = userEnumInvalidField.text,
                blind = blindCheckbox.isSelected,
            ),
        )
    }

    /** Repopulate the Config fields from the last saved session for this target, if any. */
    private fun restoreConfig() {
        val c = configStore.load(targetLabel()) ?: return
        if (c.isEmpty()) return
        identityA.text = c.identityA
        identityB.text = c.identityB
        knownIdField.text = c.knownId
        userEnumValidField.text = c.userEnumValid
        userEnumInvalidField.text = c.userEnumInvalid
        blindCheckbox.isSelected = c.blind
        statusLabel.text = "Restored saved config for this target."
    }

    /** Introspect, enumerate operations, and run endpoint-level checks. */
    fun enumerate() {
        val config = readConfig()
        enumerateButton.isEnabled = false
        statusLabel.text = "Enumerating…"
        runOffEdt("gql-enumerate") {
            val res = runCatching { service.enumerate(base, config) }
            SwingUtilities.invokeLater {
                enumerateButton.isEnabled = true
                res.onFailure { statusLabel.text = "Error: ${it.message}" }
                    .onSuccess { r ->
                        val intro = if (r.introspectionEnabled) "introspection ON" else "introspection off/partial"
                        publishEnumeration(r, "live introspection ($intro)")
                    }
            }
        }
    }

    /** Load an operator-supplied schema file (introspection JSON or SDL) instead of introspecting. */
    fun loadSchemaFile() {
        val chooser = JFileChooser().apply { dialogTitle = "Load GraphQL schema / introspection file" }
        if (chooser.showOpenDialog(ownerWindow() ?: component) != JFileChooser.APPROVE_OPTION) return
        val file = chooser.selectedFile ?: return
        val text = runCatching { file.readText() }.getOrElse {
            statusLabel.text = "Could not read file: ${it.message}"
            return
        }
        val parsed = SchemaFileLoader.load(text)
        if (parsed == null) {
            statusLabel.text = "Unrecognized schema file (expected introspection JSON or GraphQL SDL)."
            return
        }
        val config = readConfig()
        loadSchemaButton.isEnabled = false
        enumerateButton.isEnabled = false
        statusLabel.text = "Loading schema from ${file.name}…"
        runOffEdt("gql-load-schema") {
            val res = runCatching { service.enumerateWithProvidedSchema(base, config, parsed) }
            SwingUtilities.invokeLater {
                loadSchemaButton.isEnabled = true
                enumerateButton.isEnabled = true
                res.onFailure { statusLabel.text = "Error: ${it.message}" }
                    .onSuccess { r -> publishEnumeration(r, "file: ${file.name}") }
            }
        }
    }

    /** Publish an enumeration result to the tree, operations grid, findings, and site map. */
    private fun publishEnumeration(r: AnalyzerService.EnumerationResult, source: String) {
        schema = r.schema
        schemaTree.model = SchemaTree.build(r.schema)
        operationsModel.setOperations(r.operations)
        findings.clear()
        findings.addAll(r.endpointFindings)
        findingsModel.setFindings(findings.toList())
        addToSiteMap(r.endpointFindings)
        scanButton.isEnabled = r.operations.isNotEmpty()
        diffButton.isEnabled = r.schema != null
        exportButton.isEnabled = findings.isNotEmpty()
        statusLabel.text = "${r.operations.size} operation(s); ${r.endpointFindings.size} endpoint finding(s); schema source: $source."
    }

    /** Actively test the ticked operations. */
    fun scanSelected() {
        val selected = operationsModel.selectedOperations()
        if (selected.isEmpty()) {
            statusLabel.text = "Tick at least one operation to scan."
            return
        }
        val config = readConfig()
        val snapshotSchema = schema
        scanButton.isEnabled = false
        enumerateButton.isEnabled = false
        stopButton.isEnabled = true
        statusLabel.text = "Scanning ${selected.size} operation(s)…"
        scanFuture = runOffEdt("gql-op-scan") {
            val res = runCatching {
                service.scanOperations(base, config, snapshotSchema, selected) { done, total ->
                    SwingUtilities.invokeLater { if (stopButton.isEnabled) statusLabel.text = "Scanning $done/$total operation(s)…" }
                }
            }
            SwingUtilities.invokeLater {
                scanButton.isEnabled = true
                enumerateButton.isEnabled = true
                stopButton.isEnabled = false
                res.onFailure { statusLabel.text = "Error: ${it.message}" }
                    .onSuccess { r ->
                        lastScan = r
                        findings.addAll(r.findings)
                        findingsModel.setFindings(findings.toList())
                        exportButton.isEnabled = findings.isNotEmpty()
                        addToSiteMap(r.findings)
                        val perOp = countPerOperation(selected, r.findings)
                        operationsModel.applyStatuses(r.statuses, perOp)
                        statusLabel.text = "Scanned ${selected.size}; ${r.findings.size} new finding(s). Issues added to site map."
                        api.logging().logToOutput("GraphQL Analyzer: scanned ${selected.size} operation(s), ${r.findings.size} finding(s).")
                    }
            }
        }
    }

    private fun countPerOperation(ops: List<Operation>, found: List<Finding>): Map<Operation, Int> =
        ops.associateWith { op ->
            // Per-op findings tag their location with `#Type.field` (parentTypeName.field),
            // not the op's `KIND.field` name — match that so the grid's Findings column fills.
            val label = "${op.parentTypeName}.${op.field.name}"
            found.count { it.location.endsWith("#$label") || it.location == label }
        }

    private fun runOffEdt(name: String, block: () -> Unit): java.util.concurrent.Future<*>? =
        workers.submit(api, name, block)

    /** The Burp suite frame, used to parent dialogs so they land on the right monitor (rule 8). */
    private fun ownerWindow(): java.awt.Window? =
        runCatching { api.userInterface().swingUtils().suiteFrame() }.getOrNull()
            ?: SwingUtilities.getWindowAncestor(component)
}
