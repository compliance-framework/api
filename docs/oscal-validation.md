# Plan: complete, validated OSCAL import and export

Status: plan, 2026-12-11. Phases 1 to 5 are being implemented; see [Phases](#phases).

## Goal

1. **Export.** For every document CCF holds (catalog, profile, component definition, SSP,
   assessment plan, assessment results, POA&M), CCF can export a complete OSCAL 1.1.3 document that
   passes go-oscal's schema validation. This holds even when the document was built step by step in
   the UI and is still a draft.
2. **Import.** CCF accepts any document that passes 1.1.3 validation, stores all of it, and exports
   it back with the same content.
3. **The UI keeps working unchanged.** No route or response shape the UI uses today changes.

Version 1.1.3, because CCF's model is go-oscal's `oscal-1-1-3` types. Moving to 1.2.3 is a later,
separate step.

**Out of scope:** UI changes, profile resolution (`/resolved`), and Metaschema constraint checks
(unique IDs, allowed values beyond the schema). See [Out of scope](#out-of-scope).

## Why not fix `/full`

The UI uses `/full` as its data model in about 25 places (control pickers, dashboards, JSON views,
downloads), and it depends on `/full`'s current shape. For example, `useControlList` reads only
`catalog.groups[].controls`. It shows controls from nested groups only because `/full` also copies
every nested group to the top level, which is one of the bugs to fix.

So this plan leaves `/full` and every other UI route untouched, and adds **a separate export
path** with its own loading code. Once the export path exists, the UI can move its "Download JSON"
buttons to it in its own PR.

## What we measured (2026-12-10)

These numbers come from one-off runs of the OSCAL conformance corpus and local-dev's
`oscal-content` through CCF's import and `/full` export, with go-oscal's validator pinned to 1.1.3.

### Documents built in the UI don't validate

| Built in the UI | Problems |
|---|---|
| Catalog | `metadata.version: ""` |
| Profile | `imports: []`, `back-matter.resources: []`, `exclude-controls: []`, `version: ""` |
| SSP, after every UI form plus a component and an implemented control | `status.state: ""`, plus `null` for `system-ids`, `information-types` and `users` |
| Every document | `oscal-version: "1.2.3"` (from `versioning.GetLatestSupportedVersion()`), although the model is 1.1.3 |

### Exporting valid imported documents breaks them

- **SSP:** adds `parties[].location-uuids: []` and `member-of-organizations: []`. The FedRAMP SSP
  goes from 2 errors to 28.
- **AP and AR:** `control-selections: null`, `assessment-platforms: null`.
- **Profile:** adds `exclude-controls: []`.

### What each type loses on import → export

SSP loses nothing. Every other type loses content:

| Type | Lost |
|---|---|
| All except SSP | `metadata.roles`, `parties` (with addresses, email addresses, links), `locations`, `responsible-parties`. Only the SSP's `Full` handler loads the whole metadata tree. |
| Catalog, AP, AR, POA&M | `back-matter.resources` (with `citation`, `rlinks[].hashes`, `base64`) |
| Catalog | controls three levels deep. Every control also appears at the root, and nested groups also appear at the top level (12 MB export from a 10 MB 800-53). Cause: fixed-depth preloads, and controls and groups joined on `catalog_id` instead of their parent. |
| AP | `local-definitions` (activities, components, inventory items, users, objectives and methods), `assessment-assets` (platforms, components), `assessment-subjects[].include/exclude-subjects`, `reviewed-controls` (selections, objective selections, remarks), `terms-and-conditions.parts`, `tasks[].tasks[].associated-activities`. The FedRAMP AP goes from 102 KB to 10 KB. |
| AR | `local-definitions.activities` and `objectives-and-methods`; for each result: `local-definitions` (assets, inventory items, tasks), `reviewed-controls.control-selections`, `assessment-log.entries`, `attestations[].parts`, `observations[].props` |
| POA&M | `metadata.revisions`; risk `characterizations[].facets[].props` and `origin.actors[].props`; `remediations[].required-assets`; `risk-log.entries[].related-responses` |
| Component definition | `components[].responsible-roles[].party-uuids` |

Most of these are the `/full` preloads. The exporters' own loaders give them back; the round
trips of phases 2 to 4 list what import itself doesn't store, for phase 5 to fix:

| Type | Not stored on import |
|---|---|
| AP | `assessment-assets.components`; `tasks[].dependencies[].task-uuid` (the column also holds the owning task); the `type` of `include-subjects`/`exclude-subjects`, and which of the two lists a subject is in (an AP that has them exports as a 422); a `uuid` is added to terms-and-conditions parts that have none. Back-matter was dropped too; phase 4 stores it on import. |
| AR | logged-by and related tasks of assessment log entries (their tables are never migrated, so importing them fails); the `uuid` of assessment log entries (the export uses the row's); a `uuid` is added to attestation parts that have none; go-oscal's single LocalDefinitions type drops a result's `tasks` and `assessment-assets` while parsing. Back-matter was dropped too; phase 4 stores it on import. |
| POA&M | Nothing found. The order of POA&M items was lost (`goodread_poam.json` came back reordered); phase 4 orders them. |

Phase 5 stores all of these except one: go-oscal's single 1.1.3 `LocalDefinitions` type has no
`tasks` or `assessment-assets`, so a result's are dropped while the document is parsed, before CCF
sees them. That is a parser limitation, left as it is. An AP's include and exclude subjects stored
before phase 5 have no `type` and no list; nothing guesses them, so those plans export as a 422
until they are imported again.

Two other differences:
- **Datetimes:** exported in the server's timezone (`+01:00`) instead of the original offset, and
  fractions are cut to microseconds.
- **Order:** POA&M `poam-items` come back in a different order.

### Import

- **Profile import fails on valid documents.** A profile with no back-matter gets a 500 (nil
  `BackMatter` in `FindOscalCatalogFromBackMatter`, `profiles.go:1711`). A profile whose import
  `href` isn't a CCF catalog gets a 400, because import resolves controls as it imports
  (`SyncProfileControls`).
- **Re-importing an existing UUID writes nothing** (`FirstOrCreate`). local-dev works around this
  in `scripts/ensure-showcase-catalogs.sh`.
- **There are two import implementations:** `cmd/oscal/import.go` (its own `upsertDocument`) and
  `ImportHandler.processOSCALFile`.
- **27 of the 51 files in `local-dev/oscal-content` fail 1.1.3 validation**, for reasons in the
  content itself:
  - numeric control IDs (SAMA);
  - empty `groups` and `controls` arrays (OWASP ASVS);
  - missing `last-modified` and empty `set-parameters`/`alters` (demo profiles);
  - `ns: "ccf"`, which isn't a URI;
  - `remarks` where the schema doesn't allow it (SOC2-CCF);
  - malformed UUIDs.

### Cost

go-oscal's `Validator.Validate()` recompiles the schema on every call, about 10 ms each time. With
the schema compiled once:

| Document | Validate |
|---|---|
| 10–12 MB 800-53 catalog | 96–228 ms (its `/full` export takes 117 ms) |
| Typical SSP, AP, AR or POA&M | under 1 ms |

## Fields OSCAL requires per type

These are every field the 1.1.3 schema requires at document level, generated from go-oscal's
embedded schema. Required fields inside optional objects (for example `parties[].type`) matter only
when the object is present, and CCF stores those.

| Type | Required |
|---|---|
| All | `uuid`; `metadata.title`, `last-modified`, `version`, `oscal-version` |
| Catalog | nothing more |
| Component definition | nothing more |
| Profile | `imports` (at least 1), `imports[].href` |
| SSP | `import-profile.href`; `system-characteristics.system-ids` (at least 1, with `id`), `system-name`, `description`, `system-information.information-types` (at least 1, with `title` and `description`), `status.state`, `authorization-boundary.description`; `system-implementation.users` (at least 1), `components` (at least 1, with `uuid`, `type`, `title`, `description` and `status.state`); `control-implementation.description`, `implemented-requirements` (at least 1, with `uuid` and `control-id`) |
| AP | `import-ssp.href`; `reviewed-controls.control-selections` (at least 1) |
| AR | `import-ap.href`; `results` (at least 1, with `uuid`, `title`, `description`, `start`, and `reviewed-controls.control-selections` (at least 1)) |
| POA&M | `poam-items` (at least 1, with `title` and `description`) |

Also, **every array in OSCAL JSON must have at least one item.** An empty array is never valid,
which is what makes the pruning step below safe.

## Design

### Export pipeline

New package `internal/oscal/export`. It has one exporter per type, and each runs the same steps:

1. **Load.** Read the whole document with a loader that belongs to the exporter, separate from the
   `Full` handlers' preloads:
   - the complete metadata tree;
   - back-matter with resources;
   - every nested collection the type has;
   - catalog groups and controls loaded by **parent**, to any depth;
   - array order preserved. Groups, controls and back-matter resources have no position of
     their own, and Postgres returns rows in neither insertion nor document order, so those
     tables get a `seq` column (`bigserial`, Postgres only, not a model field) and the loader
     orders siblings by it.
2. **Marshal** with the existing `MarshalOscal`, which stays unchanged so `/full` doesn't change.
3. **Prune.** Remove every `null` and every empty array from the JSON. Never remove `{}`, because
   `include-all: {}` and `merge.as-is` carry meaning.
4. **Fill in the required fields**, using the rules in the next section.
5. **Normalize:**
   - `metadata.oscal-version` is always `"1.1.3"`;
   - every datetime is in UTC (`Z`).
6. **Validate** with the 1.1.3 validator. A document that fails here comes from stored content
   CCF accepted (for example a control id that isn't an OSCAL token, or a document imported in
   `warn` mode) or from a CCF bug. Answer with a **422** whose body lists the problems, so the
   user can see which fields break the export and fix them, and log the problems with the type
   and ID:

   ```json
   {"errors": {
     "body": "exported catalog <uuid> fails OSCAL 1.1.3 validation with 1 problem(s)",
     "problems": [{"pointer": "/catalog/controls/0/id", "message": "'1 bad id' does not match pattern ..."}]
   }}
   ```

   `problems` holds at most `validation.MaxProblems` (100) entries, each an RFC 6901 `pointer`
   and a `message`. Every other failure (database, marshal, schema compile) is a 500 with
   `api.InternalServerError()`.

The new route serves the result, and the `oscal export` CLI uses the same exporter.

### Filling in required fields

A value is **derived** when OSCAL has an obvious correct value that CCF already knows. When no true
value exists, CCF adds a **placeholder**: an object marked with a CCF prop.

```json
{ "name": "placeholder", "ns": "https://compliance-framework.github.io/ns/oscal", "value": "true" }
```

Placeholders keep the document valid, show readers what CCF made up, and are **removed again on
import**. Exporting and re-importing a draft doesn't add made-up items to it.

| Field, when CCF has nothing | Filled with | Kind |
|---|---|---|
| `metadata.version` | the latest revision's `version`, otherwise `"1.0.0"` | derived |
| `metadata.last-modified` | `metadata.published`, otherwise the time of the export (CCF's document tables have no `updated_at`) | derived |
| SSP `system-name` | `metadata.title` | derived |
| SSP `system-ids` | `[{ "identifier-type": "https://ietf.org/rfc/rfc4122", "id": <SSP uuid> }]` | derived |
| SSP `status.state` | `other`, with `status.remarks` "Not set in CCF" | derived |
| SSP `import-profile.href` | `#<resource uuid>` of a back-matter resource that links each profile attached to the SSP. The link uses the `application/ccf+oscal+json` convention profiles already use for catalogs. With no profile attached, the resource is marked as a placeholder. | derived, else placeholder |
| SSP `information-types` | one information type titled "Unspecified" | placeholder |
| SSP `users` | one user titled "Unspecified" | placeholder |
| SSP `components` | one `this-system` component (the OSCAL convention), with the system's title and status | placeholder |
| SSP `implemented-requirements` | one requirement, `control-id` set to the first control of the attached profiles in catalog order (or `"placeholder"` when there is none) | placeholder |
| Profile `imports` | an import of a back-matter resource marked as a placeholder | placeholder |
| AP `import-ssp.href`, AR `import-ap.href` | the stored link, otherwise a back-matter resource marked as a placeholder. CCF has no link from an AP to one of its SSPs, or from an AR to one of its APs, to derive it from; the create routes require the href, so this only covers data stored some other way. | placeholder |
| AP and AR `control-selections` | the stored selections, otherwise `include-all` | placeholder |
| AR `results` | one result titled "No results recorded", starting at `metadata.last-modified` | placeholder |
| POA&M `poam-items` | one item titled "No items recorded" | placeholder |
| Required empty strings (`description`, `authorization-boundary.description`, `control-implementation.description`) | left as `""`; the schema allows empty markup | — |

A draft can't simply leave these lists out or empty. They are required in OSCAL 1.1.3 and still
required in 1.2.3. For example, every SSP must have `control-implementation`, which requires
`implemented-requirements` with at least one item. A marked placeholder is the only way such a
draft exports as a valid document without CCF claiming something it doesn't know.

### Import pipeline

New package `internal/oscal/importer`, replacing both current implementations. The HTTP handler and
the CLI both call it.

1. **Parse** into go-oscal 1.1.3 types, as today.
2. **Validate** with the 1.1.3 validator. A document that fails is reported as a problem in `warn`
   mode and rejected in `enforce` mode. 1.1.3 rejects properties it doesn't define, so a document
   using 1.2-only fields fails. That is right: CCF would otherwise drop those fields without saying
   so.
3. **Remove placeholders.** Drop every object carrying the CCF placeholder prop, and every
   back-matter resource carrying it, together with the `href`s that point at those resources.
4. **Store all of it.** The round-trip tests show which fields `UnmarshalOscal` or the database
   don't keep. Fix them there.
5. **Replace on re-import (decided).** Importing a UUID that already exists fully overwrites the
   stored document, in one transaction. Afterwards the stored document is exactly the imported one:
   nothing merged, nothing left over. This replaces `FirstOrCreate`'s "writes nothing" and retires
   local-dev's `scripts/ensure-showcase-catalogs.sh`.
   - **Keep the root row.** Replace its OSCAL content instead of deleting and recreating it. CCF
     data that hangs off the document's UUID survives: SSP scope matchers, attached profiles,
     dashboards, leverage links, workflows.
   - **Match children by UUID.** For identified children (components, implemented requirements,
     by-components, parties, back-matter resources and so on), update the ones the new document
     still has. CCF data keyed on their UUIDs (risks, evidence filters, shared-responsibility
     links) then keeps working.
   - **Delete children the new document no longer has.** List the CCF tables that reference child
     UUIDs, and for each decide whether to delete those rows too or let them dangle. That inventory
     is part of the importer PR.
   - Catalog controls are identified by `id`, not UUID. Match them by `(catalog, control id)` so
     profile pivots and control links keep working.
6. **Profiles:** store the profile even when its imports can't be resolved. `SyncProfileControls`
   becomes best effort (the problem is logged), and a nil `BackMatter` no longer panics. The
   resolution logic itself is out of scope.
7. **Report problems:** the result for each file gains `problems: [{pointer, message}]` (an
   additive field).

### The validator

New package `internal/oscal/validation`:
- compiles the 1.1.3 schema from go-oscal's embedded bytes once (`sync.Once`), using
  `santhosh-tekuri/jsonschema/v6`;
- always validates against 1.1.3, whatever version the document claims;
- returns at most 100 problems, each with a JSON pointer and a message;
- takes bytes and has no HTTP or GORM dependencies;
- has a benchmark on the 800-53 catalog.

### API surface

| Change | Notes |
|---|---|
| New `GET /api/oscal/{type}/{id}/export` for the 7 types | Returns the **bare OSCAL document** (`{"system-security-plan": {...}}`) as `application/json` with `Content-Disposition: attachment`. A document that fails validation is a 422 listing the problems (pipeline step 6). Decided: the goal is OSCAL compatibility, so the response is the document itself, with no `GenericDataResponse` envelope. Note this exception in `AGENTS.md` under Conventions. Register it in each handler's `Register` with `guard.Read()` on the type's existing resource (no new authz action), with swag annotations and `make swag`. |
| `POST /api/oscal/import` | Same request. Each result gains `problems`. In `enforce` mode, invalid files fail. Re-importing an existing UUID now replaces the document; the result message says "replaced" instead of today's "nothing was written". |
| `ccf oscal import` | Calls the shared importer and prints the problems. |
| `ccf oscal export` | Calls the exporter and writes **one valid OSCAL file per document** (`<type>-<uuid>.json`) into a directory. Today it writes a JSON array of root-less documents, which isn't valid OSCAL. Nothing in local-dev or the Helm charts calls it. |
| `CCF_OSCAL_IMPORT_VALIDATION` (`warn` or `enforce`) | Add to `internal/config` and `.env.example`. Starts as `warn`. |

`/full` and every other route stay byte-for-byte the same. The UI imports through
`POST /api/oscal/import` and reads `results[].success` and `message`. Both stay; `problems` is new.

## How we prove it

An integration test suite, `internal/oscal/roundtrip_integration_test.go`, with fixtures vendored
under `testdata/oscal/`:
- NIST oscal-content examples for all 7 types (public domain);
- the local-dev files that pass 1.1.3;
- the corpus round-trip documents that pass 1.1.3.

1. **Lossless round trip.** For each fixture:
   - the fixture validates;
   - it imports with no problems;
   - its `/export` validates;
   - the export equals the fixture after normalization: datetimes to UTC, fractions to
     microseconds, `oscal-version`, and no placeholders added.
2. **Drafts.** Through the same routes the UI calls, create:
   - an empty catalog;
   - a profile with no imports;
   - an SSP with only a title;
   - an AP, an AR and a POA&M with only their required create fields.

   Each one's `/export` must validate, and must contain placeholders only where the table above
   says so.
3. **Stable re-export.** Exporting a draft, re-importing it under a new UUID and exporting again
   gives the same document apart from UUID and timestamps, with no placeholders stored after the
   import.
4. **Validation on import.** A fixture with one schema fault gives one problem at the right pointer
   in `warn` mode, and is rejected in `enforce` mode.
5. **Overwrite.** Importing a fixture, then importing a changed copy under the same UUID (a field
   edited, one child added, one child removed), exports exactly the changed copy. CCF data attached
   to the root, such as an SSP's scope matcher or attached profile, is still there.

All five assert behaviour. Performance is covered only by the validator's benchmark.

## Phases

Each phase is an API PR under 1000 lines, unless noted.

| # | Change | Depends on |
|---|---|---|
| 1 | Validator package and config variable | — |
| 2 | Export framework (load, prune, fill in, normalize, validate), the `/export` route, and the exporters for catalog, profile and component definition, with their round-trip and draft tests | 1 |
| 3 | SSP exporter, including the SSP fill-in rules | 2 |
| 4 | AP, AR and POA&M exporters: complete loaders for the losses listed above, plus fill-in rules | 2 |
| 5 | Shared importer: validation in `warn`, placeholder removal, profile import that doesn't depend on resolution, `problems` in results, the CLI moved onto it, and fixes for whatever the round-trip tests show isn't stored | 1; the round-trip tests from 2–4 |
| 5b | Replace on re-import: keep the root, match children by UUID (catalog controls by `id`), delete children that are gone, plus the inventory of CCF tables that reference child UUIDs and the overwrite test. A separate PR because it is the riskiest change. | 5 |
| 6 | `ccf oscal export` moved onto the exporter, writing one file per document | 2–4 |
| 7 | local-dev PR fixing the 27 invalid content files (check showcase SSPs and filters that reference the renamed SAMA and CCC control IDs), and removing `scripts/ensure-showcase-catalogs.sh` once 5b ships | — (removal waits for 5b) |
| 8 | Default `CCF_OSCAL_IMPORT_VALIDATION` to `enforce`, with a release-notes entry | 5, 7 |

Phases 3 and 4 touch different files and can run in parallel after phase 2. Phase 5 can start
after phase 1, and gains its store-side fixes as phases 2–4 land their round-trip tests.

Neither `sdk/` nor `pkg/policyeval` changes, so the agent isn't affected.

## Decisions

Decided on 2026-12-11:

1. **`/export` returns the bare OSCAL document**, with no envelope. The goal is OSCAL
   compatibility.
2. **Re-importing an existing UUID fully overwrites it**, by default. See import step 5 and
   phase 5b.
3. **Required lists a draft doesn't have get a marked placeholder**, and an SSP's implemented
   requirements work the same way. They can't be left out or empty: OSCAL 1.1.3 and 1.2.3 both
   require at least one item. Import removes placeholders.
4. **An export that fails validation is a 422 with the problems**, not a 500 (decided on
   2026-12-13). Stored data can't always be made valid, and the user needs to see which field
   breaks the export to fix it.

## Out of scope

- UI changes (moving its downloads to `/export`, and forms for the fields it doesn't ask for).
- Fixing `/full` (the duplicated catalog tree, the missing metadata) for the UI.
- Profile resolution (`include-all` resolves to an empty catalog, `matching` returns a 500) and
  exporting resolved catalogs.
- Metaschema constraint checks (unique IDs, allowed values, index references), for example with the
  verified evaluator in `cairn-proofs/oscal-bindings-specs`.
- The missing route for deleting a profile.
- Moving to OSCAL 1.2.3 types. go-oscal v0.7.3 already ships them. Once phases 1–8 land, the
  validator pin, the `oscal-version` constant and the types move together.
