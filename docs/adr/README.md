# Architecture decision records

One short record per decision, in English. Each says what forced the decision, what was
decided, and what it costs. An ADR without a cost section is usually a decision nobody
examined.

Add one with the next free number, using [0000-template.md](0000-template.md).

| ADR | Decision |
| --- | --- |
| [0001](0001-a-suite-around-the-existing-viewer.md) | Build a suite around the existing viewer rather than replacing it |
| [0002](0002-package-and-cli-name.md) | The package and CLI are named `agentforensics` |
| [0003](0003-catalogue-is-the-single-source-of-truth.md) | The artifact catalogue is the single source of truth |
| [0004](0004-two-single-file-collectors.md) | Two single-file collectors, Python 3.8 and PowerShell 5.1 |
| [0005](0005-bundle-mirrors-original-paths.md) | The evidence bundle mirrors original paths, custody is a hash chain |
| [0006](0006-standard-library-web-server.md) | The local UI uses the standard library, not a web framework |
| [0007](0007-bilingual-documentation.md) | Documentation is bilingual, code is English |
| [0008](0008-opsec-guard-and-fresh-history.md) | Fresh history, and an OpSec guard against identity leakage |
| [0009](0009-never-drop-a-record.md) | No record is ever dropped, truncated or hidden |
| [0010](0010-no-organization-scope-feature.md) | The suite does not look for one organization's own data |
| [0011](0011-agent-guidance-stays-local.md) | Agent guidance and the original brief are not published |
| [0012](0012-runtime-dependencies.md) | Two runtime dependencies, both pure Python |
| [0013](0013-catalogue-schema-fields.md) | Five fields added to the artifact entry beyond the original list |
| [0014](0014-one-path-one-manifest-entry.md) | One path is one manifest entry, and the strictest claim on it wins |
| [0015](0015-verified-means-the-vendor-said-so.md) | verified means the vendor said so, not that somebody wrote it down |
| [0016](0016-one-sqlite-file-per-case.md) | One SQLite file per case, with every event keyed by its provenance |
| [0017](0017-unattributed-evidence-is-a-finding.md) | A file the catalogue does not claim is a finding, not a non-event |
| [0018](0018-one-unified-log-format.md) | One unified log format, and it is the event model on the wire |
| [0019](0019-rules-are-data-with-their-own-tests.md) | A rule is data, carries its own tests, and findings live in the case |
| [0020](0020-the-case-is-read-as-a-unified-log.md) | The local UI reads a case as a unified log, under a per-run token |
| [0021](0021-source-available-licence.md) | The licence is the Elastic License 2.0, not MIT |
| [0022](0022-an-unknown-sqlite-store-is-read-uninterpreted.md) | A SQLite store with no verified schema is read uninterpreted, never guessed |
| [0023](0023-the-instruction-surface-is-its-own-event-kind.md) | The instruction surface is read into its own event kind, and is never called a system prompt |
| [0024](0024-the-python-floor-is-3-14.md) | The analyzer requires Python 3.14, so zstd comes from the standard library |
| [0025](0025-the-attribution-of-a-file-is-a-hint-not-a-verdict.md) | The entry a source attributed a file to is a hint, and the best claimant wins |
| [0026](0026-a-store-comparison-is-a-view-not-a-rule.md) | Comparing an agent's stores against each other is a view, and produces no findings |
| [0027](0027-a-json-document-is-split-by-structure-not-meaning.md) | A whole JSON document is split by its structure, one level deep, and never by a guess at its meaning |
| [0028](0028-yaml-and-toml-are-read-the-way-json-is.md) | The YAML and TOML documents are read by the same rule, from one shared reader |
| [0029](0029-an-encrypted-store-is-read-only-with-the-analysts-key.md) | An encrypted store is opened only with a key the examiner supplies, and the cipher is an optional extra |
| [0030](0030-a-record-nobody-mapped-is-still-looked-at-by-every-rule.md) | A rule that names a kind still looks at a record nobody has mapped, and the finding says the kind is unknown |
| [0031](0031-the-browser-engines-store-is-implemented-rather-than-depended-on.md) | The browser engine's key-value store and the Snappy its blocks use are implemented here, with no new dependency |
| [0032](0032-a-database-without-its-log-is-a-gap-not-a-silence.md) | Every catalogued database claims the siblings holding its newest records, and a store without them is a gap rather than a silence |
| [0033](0033-a-registry-key-is-collected-as-a-document.md) | A registry key is collected as a JSON document with its own manifest entry, from a live host only, for four catalogue entries |
| [0034](0034-a-databases-sidecar-is-named-rather-than-opened.md) | A database's write-ahead log is named for what it is and says whether its database came with it, instead of being reported as a store that could not be read |
| [0035](0035-a-deleted-prompt-is-evidence-and-is-read-out-of-the-free-pages.md) | One editor's prompt library is read out of its page format, and the prompts in the pages its tree no longer points at are instruction sources that say they are gone |
| [0036](0036-a-settings-file-is-read-the-way-its-own-product-reads-it.md) | A JSON document that is not strict JSON is read the way the product that wrote it reads it, with the relaxation named on the event and the text carried with it |
| [0037](0037-a-first-hand-measurement-may-refute-a-path-but-never-verifies-one.md) | A first-hand measurement may add, correct or refute a catalogue path, and never makes one verified |
| [0038](0038-a-store-is-read-with-the-file-that-says-which-project-it-is.md) | A per-workspace store is read with the file beside it that names its folder, and every row carries that folder |
| [0039](0039-a-file-nothing-could-read-is-a-record-in-the-case.md) | A file nothing could read is a record in the case |
| [0040](0040-a-redirected-known-folder-is-another-spelling-of-the-same-path.md) | A redirected known folder is another spelling of the same path |
| [0041](0041-a-patterns-anchor-is-a-property-of-the-pattern.md) | A pattern's anchor is a property of the pattern, not of its entry |
| [0042](0042-a-view-names-the-field-the-evidence-does-not-hold.md) | A view names the field the design asked for and the evidence does not hold, rather than leaving it blank |
| [0043](0043-a-filter-applies-as-it-is-set.md) | A filter applies as it is set, so the count of what it hides is never stale |
| [0044](0044-an-env-override-is-one-of-several-kinds-and-the-rule-does-not-say-which.md) | An env_override is one of several kinds, and the generated rule does not say which |
| [0045](0045-a-finding-says-how-far-its-evidence-carries-it.md) | A finding is observed or inferred by what its rule's title claims, and only a person makes it corroborated |
| [0046](0046-a-match-in-a-reference-copy-is-counted-not-reported.md) | A match in public text the agent downloaded for itself is counted and set aside, not reported as a finding |
| [0047](0047-the-password-rule-only-counts-in-program-files.md) | The rule for unrecognised credentials only counts its matches in the files of installed programs and plugins |
