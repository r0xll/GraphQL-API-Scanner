# GraphQL OWASP-API Analyzer

A Burp Suite extension (Montoya API, Kotlin) that detects GraphQL endpoints and
runs OWASP API Security Top 10 (2023) checks, surfacing results as native Burp
`AuditIssue`s and in a custom **GraphQL OWASP-API Analyzer** tab.

> Proof-level only. No check sends more than 10 batched/aliased operations,
> recurses depth as an attack, or writes privileged state. Mutation-adjacent
> risks (mass assignment, BFLA) are detected via schema analysis / response
> shape — never by confirming persistence.

## Build

```fish
./gradlew build        # compile + test (must stay green)
./gradlew shadowJar    # produce the loadable fat JAR
```

Artifact: `build/libs/graphql-owasp-analyzer-0.1.0-all.jar`
(Montoya API is `compileOnly` — provided by Burp, never bundled.)

## Load

Burp → **Extensions → Add** → Extension type *Java* → select the `-all.jar`.
On load the Output tab logs:
`GraphQL OWASP-API Analyzer v0.1.0 loaded. Passive detection, UI tab, and scan check active.`

## Use

1. **Passive detection** — proxy traffic through Burp; GraphQL responses are
   highlighted (cyan) and annotated, and a passive scan issue is raised per
   endpoint. Fingerprints on path (`/(graphql|graphiql|playground|altair)`),
   request body (top-level `query`/`mutation`/`operationName`), or `data`+`errors`
   response shape.
2. **Open a target tab** — right-click a GraphQL request → *Send to GraphQL
   Analyzer*. Each request you send becomes its own **closable, Repeater-style
   tab**, so multiple targets are retained side by side (not overwritten).
3. **Enumerate** — in the target tab, click **Enumerate**: the extension confirms
   introspection, fetches (or reconstructs) the schema into the tree, runs the
   endpoint-level OWASP checks, and lists every root operation in the
   **Operations** grid. If introspection is disabled, click **Load schema (OOB)…**
   instead and pick a client-provided schema file — an introspection JSON dump
   (`schema.json`, in the `{"data":{"__schema":…}}`, `{"__schema":…}`, or bare-schema
   shapes) or GraphQL **SDL** (`.graphql`/`.graphqls`). The schema populates the tree
   and operations grid and drives the schema-static checks + per-operation scan
   exactly as live introspection would — no introspection request is sent.
   The scanner is **adaptive about input**: required arguments get format-aware sample
   values for common custom scalars (DateTime/UUID/Email/URL/…), and when the server
   rejects a value with a scalar-validation error it feeds that error back in to
   synthesize a satisfying value and retries (bounded). An operation whose input still
   can't be satisfied is marked **INVALID_INPUT** rather than ERROR.
4. **Crawl & scan per operation** — the Operations grid is Burp-API-scan-style:
   **all operations are ticked by default**; untick the ones you don't want, or click
   the **Test** column header to toggle all on/off, then click **Scan selected**. (The
   explicit Scan — not enumerate — is the write-safety gate for mutations.) Each
   selected operation is probed individually; its status (RESOLVED / DENIED / EMPTY /
   ERROR) and per-operation findings appear in the grid, and every finding is added to
   Burp's site map as an `AuditIssue` with evidence. Per-operation findings cover BOLA
   (API1), BFLA (API5), sensitive-field exposure (API3), verbose errors (API8), and
   **active in-band injection** (error-based SQL/NoSQL + SSTI) on the operation's injectable
   arguments, each tagged `url#Type.field`.
5. **Edit & re-test an operation** — double-click any row in the Operations grid (handy for
   ones stuck at **INVALID_INPUT**/**ERROR**) to open a Repeater-style editor: it shows the exact
   request the scanner sent and the API's response. Edit the request — query, variables, or
   headers — click **Send** to re-run just that operation, read the new response, and **Apply to
   grid** to push the re-scored status and any findings back. The request is sent only when you
   click Send (the write gate), so a mutation goes out only on your explicit action.
6. **Two-identity checks (BOLA/BFLA)** — in each target's **Config** sub-tab, supply
   two identities (one `Header: value` per line) and, for a firm BOLA proof, a known
   object id owned by identity A. These checks are skipped unless configured — no creds
   are ever hardcoded.

## Checks

| Check | OWASP | Method |
|---|---|---|
| Introspection enabled | API9:2023 | `__schema` probe |
| Field-suggestion leakage | API9:2023 | "Did you mean" clairvoyance |
| CSRF (GET / form-urlencoded) | API8:2023 | benign `{__typename}` over forgeable transports |
| Query batching (alias + array) | API4:2023 | capped at 10, fires only if all resolve |
| Depth limiting | API4:2023 | one self-referential deep query (cap 15), no escalation |
| Sensitive field exposure | API3:2023 | sensitive leaf fields returned to caller |
| Mass-assignment surface | API3:2023 | schema-static (sends nothing) |
| BOLA | API1:2023 | two-identity object access |
| BFLA | API5:2023 | privileged query reachable by low-priv identity (read-only) |
| Verbose errors | API8:2023 | stack-trace / SQL / framework leakage |
| Injection insertion points | (A03 Injection) | schema-static seeder for sqlmap/nuclei (String/ID + custom scalars) |
| Active in-band injection (per operation) | API8:2023 / A03 | during **Scan selected**, every injectable leaf of each selected op (String/ID/custom scalars, **incl. fields nested in input-object args**): SQLi/NoSQLi error-based, multi-engine SSTI (`7*191`→`1337`), path-traversal read, **time-based** & **boolean-based** blind SQLi |
| Confirmed SSRF / OOB (per operation) | API7:2023 / A03 | during **Scan selected**, a Burp Collaborator URL in each injectable leaf (incl. nested + mutations); a real out-of-band interaction ⇒ confirmed SSRF (url-named arg) or blind dereference |
| SSRF candidate arguments | API7:2023 | schema-static seeder (url/webhook/callback args) + Collaborator scaffold |
| GraphQL IDE exposed in prod | API8:2023 | GET detects GraphiQL/Playground/Altair |
| Content-Type CORS bypass | API8:2023 | `{__typename}` as `text/plain` (simple request, no preflight) |
| Directive overloading | API4:2023 | 10 repeated `@skip` directives accepted (proof-capped) |
| Engine fingerprinting | API9:2023 | graphw00f-style engine ID from error signatures |
| Alternate introspection | API9:2023 | schema leaks via GET / text-plain / `__type` when POST blocked |
| APQ enabled | API9:2023 | Automatic Persisted Queries detected (`PersistedQueryNotFound`) |
| Tracing/perf extensions | API8:2023 | `extensions.tracing`/`apollo` leaked to clients |
| Incremental delivery | API9:2023 | `@defer`/`@stream` supported (recon + DoS lever) |
| Deprecated-field inventory | API9:2023 | schema-static list of deprecated fields |
| Fragment-cycle detection | API4:2023 | self-spreading fragment accepted (missing cycle guard) |
| Unbounded pagination | API4:2023 | `first/limit:1000000` accepted with no cap |
| Field duplication | API4:2023 | field repeated ×10 accepted (proof-capped) |
| IDOR / object enumeration | API1:2023 | adjacent ids both resolve to distinct objects |
| Auth brute-force amplification | API2:2023 | schema-static: batchable auth operations (rate-limit bypass) |
| CORS misconfiguration | API8:2023 | reflected Origin + credentials (credentialed cross-origin read) |
| BFLA (per-operation, incl. mutations) | API5:2023 | privileged op resolves for the low-priv identity (operation scan) |
| Sensitive business flows | API6:2023 | schema-static: high-value mutations flagged for manual review |
| User enumeration | API2:2023 | config-gated: valid vs invalid identifier login differential |
| CSWSH (subscriptions) | API8:2023 | cross-origin WebSocket handshake accepted |

## Active out-of-band checks (Burp Collaborator)

OOB confirmation runs **per operation during Scan selected**, over the same injectable leaves
as in-band injection (String/ID/custom scalars, **including fields nested in input-object args**,
on queries and the mutations you ticked). A unique Collaborator URL is placed in each leaf; a real
out-of-band interaction ⇒ **confirmed SSRF** (`op-ssrf-confirmed`) for a url-named field, else a
**confirmed blind dereference** (`op-oob-confirmed`). Payloads are canary URLs only
(non-destructive) and the pass **no-ops unless Collaborator is available**. Observed, not inferred —
the extension's key differentiator over static GraphQL scanners.

## Active in-band injection (no Collaborator)

Injection runs **per operation during Scan selected** — alongside the BOLA/BFLA/field-authz
probes — so it tests exactly the operations you tick (queries **and** selected mutations; the
selection + Scan click is the write gate) and the requests stream into Burp's Logger as you
scan. It targets every **injectable leaf** of an operation — `String`, `ID`, **and custom scalars**
(`DateTime`, `UUID`, `ProductSerialNumber`, …; numeric/bool built-ins are excluded) — **including
fields nested inside input-object arguments**, e.g. `mutation { createEvent(event: { profileId: … }) }`
injects at `event.profileId`. One leaf carries the payload per request while every sibling field is
kept valid; the payload rides the operation's *otherwise-valid* request (top-level scalar args reuse
the values that satisfied validation in the adaptive probe), and the response is compared against
that operation's baseline:

- a *new* backend error signature (SQLSTATE / SQL syntax / Oracle / SQLite / SQL Server / Mongo /
  command-path) ⇒ **error-based SQL/NoSQL injection** (`op-injection-error`, FIRM);
- `${7*7}` coming back as `49` ⇒ **template/expression injection** (`op-injection-ssti`, TENTATIVE
  — confirm it's evaluation, not coincidence).

Findings are tagged to the affected operation (`url#Type.field`, with the vulnerable position named
by its dotted path, e.g. `event.profileId`) and counted in the grid's **Findings** column.
Proof-level and non-destructive: ≤2 sends per injectable leaf, a per-op leaf cap, benign payloads
only (a quote and an arithmetic expression) — no boolean-blind data tampering, stacked/destructive
SQL, or OS command execution. Injection is attempted on every selected op (even those the grid marks
`INVALID_INPUT`, so you still see the attempts in Logger). Use the injection-seeder's sqlmap scaffold
to confirm and exploit a hit.

## Stack

Kotlin 2.1 (JDK 21), Gradle Kotlin DSL, Montoya API 2025.8, kotlinx.serialization,
JUnit5 + MockK. Package root: `com.redcell.gqlanalyzer`.

## New in v0.17–v0.24

- **Report export** — `Export findings…` writes the findings to Markdown / HTML / CSV / JSON
  (severity-sorted, CVSS + remediation + request/response evidence) for a client deliverable.
- **Authorization matrix** — during Scan selected, each op is replayed unauthenticated / identity A
  / identity B; flags ops reachable with no credentials (`op-no-auth`) and A/B divergence.
- **JWT inspection** — decodes the JWTs in the configured identities and the base request
  (`Authorization`/`Cookie`) and flags `alg:none`, symmetric signing, missing/expired `exp`, and
  authorization claims. Sends nothing.
- **Config persistence** — identities, known id, user-enum identifiers and the blind-SQLi toggle
  persist per target across Burp restarts (project-scoped).
- **Variables-based probing** — the baseline operation probe sends typed GraphQL variables like a
  real client (less brittle against inline-literal WAF rules).
- **Cost amplification** (`cost-amplification`, API4) — measured alias amplification with a latency
  ratio; and **schema diff** (`Diff vs schema file…`) surfaces undocumented/hidden operations.
- **Accuracy** — time- and boolean-blind hits are confirmed by a repeat probe; adaptive scalar
  synthesis now reaches **nested input-object fields**.
- **UX** — a **Stop** button cancels a running scan (with per-op progress), and the operation
  editor has a **Copy sqlmap req** button. Blind SQLi (time/boolean) is **opt-in** in the Config tab.

## Editions

Works in **Burp Suite Community and Professional**. The active, HTTP-driven workflow — the tab,
Enumerate, Scan selected (all endpoint + per-operation checks, including injection), the operation
editor, and proxy-traffic highlighting — runs on **Community**. Three features need **Professional**:
the passive "GraphQL endpoint detected" scan issue, findings mirrored into the site-map **Issues**
view, and **Collaborator** OOB confirmation (`op-ssrf-confirmed`/`op-oob-confirmed`). On Community
these are skipped cleanly (findings still appear in the tab's Findings grid); the edition is detected
at load and logged.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
