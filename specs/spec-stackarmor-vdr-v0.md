# StackArmor VDR Plugin Specification

FedRAMP publishes the PAIN levels N1 to N5 and the remediation matrix, and not a rule that turns a vulnerability on an asset into a VDR evaluation with attached SLA. stackArmor's Matthew Venne has published a [whitepaper](https://stackarmor.github.io/rfc-fedramp-vdr/vdr-pain-cvss.pdf) and an [explanatory site](https://stackarmor.github.io/rfc-fedramp-vdr/) that supplies an implementation. This prototype plugin implements their approach using data from the grid.

## Plugin Identity

| Row | Value |
| --- | --- |
| Slug | `stackarmor_vdr` |
| Display name | `StackArmor VDR` |
| Description | The stackArmor deterministic, CVSS-environmental PAIN method for FedRAMP VDR: a finding's N-level and deadline from its CVSS impact, its asset's requirements and its exposure. |
| Kind | Method plugin. It consumes `fedramp_20x_vdr` (the exposures, the finding reach, the PAIN levels and the timeframe rows), `computing_core` (the program a stamp describes) and `compliance_core` (vulnerability facts), writes its end result into `fedramp_20x_vdr` as the evaluations of scheme `stackarmor`, and is consumed by the pages, products and emitters that show or send vulnerability posture (`regscale`). |

The display name omits the `TAP` prefix by the owner's choice (George, 2026-10-21).

Default dimensions, one key for every node and edge the plugin ships:

| Key | Value | Why |
| --- | --- | --- |
| `fedramp.rule` | `vdr` | The same rule-family key as `fedramp_20x_vdr`, so one filter scopes to VDR. The value is not the entity type. |

## Philosophy

FedRAMP publishes PAIN's vocabulary (N1 to N5) and the remediation matrix, and not a function from a vulnerability and an asset to an N-level. The memo supplies one: re-weight the CVSS impact of the vulnerability by what the affected asset requires, rescale, map to a word, then to an N-level with the affected-agency flag. It is one defensible method. Other methods can exist, so the method lives in its own plugin and the shared parts live in `fedramp_20x_vdr`, which a second method would reuse unchanged.

The plugin follows the same stair-step as its base: it starts from the worst case and lowers a value only on evidence. A missing CVSS vector scores High, an unclassified asset is High on all three objectives, and the affected-agency flag defaults to 1. Each such assumption is named in the row, so a reader can tell an evidenced derivation from the conservative compatibility result.

**The end result lands in the base's shape.** `fedramp_20x_vdr` is the normalized result layer for VDR methods, as `compliance_core` is for scanners: it mints one `vdr_exposure` per reach row (one finding on one component in one container under one owner, never collapsed per finding), and every method writes its end result as a `vdr_evaluation` of each open exposure under its own scheme. This plugin is the method meant for use, scheme `stackarmor` (ruled by George, 2026-11-29). Its house format (the stamps, the archetypes, the weights and thresholds, the policy records stating its defaults, and its Searches with every intermediate) stays here; only the end result, the PAIN level with a short rationale, is written there, by one collector, the method writer (`req-stackarmor-vdr-method-writer`), and each value cites the records it was computed from. Until 2026-11-29 the plugin stored nothing (`req-stackarmor-vdr-search-5`); the Searches still store nothing and are the house views.

What the plugin deliberately does not do: it does not decide which asset a finding belongs to or which exposures exist (the base's reach and exposure collector do), it computes neither internet reachability nor likely exploitability (they are `fedramp_20x_vdr`'s analysis records from its v0.6.0, Q201a), it adds nothing to any node or edge that describes the system (a program's profile is a separate stamp node that points at the program, ruled by George, 2026-10-21), and it implements none of the memo's optional extensions in this version (the Backlog rows).

Three states. A value the plugin cannot know is reported as assumed, never as the favourable answer; an exposure no likely-exploitability record covers is likely exploitable, not safe, and one no reachability record covers is internet-reachable.

**Provenance markers.** *Documented:* the memo *A Deterministic, CVSS-Environmental Method for FedRAMP VDR/VER Vulnerability Prioritization* (stackArmor, July 2026; informational, not FedRAMP canon), read in full on 2026-10-20, and the companion paper *Internet Reachability at Scale under the FedRAMP VDR/VER Rules* (July 2026), whose sections 1 to 5 were read in full on 2026-10-21. The memo's other companion papers were not read. *Observed:* the 48 `VDR-TFR-PVR` timeframe rows seeded by `fedramp_20x_vdr` equal the memo's Appendix B (compared 2026-10-20, no mismatch). *Designed:* everything under Requirements.

## Goals

| # | Name | Description |
| --- | --- | --- |
| 1 | Reproducible Score | The same finding, asset and parameters give the same N-level, and a reviewer can redo it by hand from the row. |
| 2 | Conservative By Default | A missing input raises the score and is named, never silently lowers it. |
| 3 | Governed Parameters | Weights and thresholds are Search input defaults, and the archetype catalog is data in the grid, both with history and neither a constant in code. |
| 4 | One Method, Reusable Base | The plugin holds only what is the method's own, so another method can sit beside it. |

## Requirements

| RID | Name | Status | Notes |
| --- | --- | :---: | --- |
| req-stackarmor-vdr-score | [The Score](#the-score) | Implemented | The pure function from impact, requirements and the affected-agency flag to U, S, the word and the N-level. |
| req-stackarmor-vdr-impact | [Impact From The Vector](#impact-from-the-vector) | Implemented | C, I and A from a CVSS 3.0, 3.1 or 4.0 vector; a missing vector is High. |
| req-stackarmor-vdr-exposure | [Likely Exploitable](#likely-exploitable) | Implemented | LEV and IRV are the base's analysis resolutions for the row's exposure; the method computes neither (Q201a). Until `fedramp_20x_vdr` v0.6.0 the method computed LEV from KEV and EPSS thresholds that depend on reachability. |
| req-stackarmor-vdr-stamp | [Asset Profile Stamp](#asset-profile-stamp) | Implemented | The `asset_profile` node, a stamp holding an explicit CR, IR and AR or pointing at an archetype, with its rationale, and the `PROFILES_PROGRAM`, `PROFILES_HOST` and `PROFILES_HOST_GROUP` edges to the program, host or host group it describes. Program, then host, then group, then the default. |
| req-stackarmor-vdr-archetypes | [Archetype Catalog](#archetype-catalog) | Implemented | The `archetype` node, one per archetype carrying its CR, IR and AR, the sixteen memo entries seeded as data, and the `USES_ARCHETYPE` edge a stamp uses to name one. |
| req-stackarmor-vdr-search | [The PAIN Search](#the-pain-search) | Implemented | The `stackarmor-pain` and `stackarmor-assets` `module` Search runners, which read the stamps, reduce them with the base and score. The house views; they store nothing. Backed factors are read per exposure from 2026-11-29; rulings (compliance_core exceptions) reach the row from 2026-12-10 (SAV-5), and the records behind LEV and IRV from `fedramp_20x_vdr` v0.6.0 (Q201a). |
| req-stackarmor-vdr-method-writer | [The Method Writer](#the-method-writer) | In Development | The `stackarmor_eval` collector: the stackArmor PAIN level of every open exposure as a `vdr_evaluation` of scheme `stackarmor`, backed by `CITES_INPUT` and named defaults, re-sent only when it changes; and the registration of the scheme. PAIN only from `fedramp_20x_vdr` v0.6.0 (Q201a). |
| req-stackarmor-vdr-config | [Method Configuration](#method-configuration) | In Development | The method writer is configurable: its settings are the governed parameters, it computes with them, cites and records the configuration on every evaluation, and the Searches default to them. Q145a and Q145b, approved by George 2026-11-29. |
| req-stackarmor-vdr-policy | [Method Policy](#method-policy) | In Development | The `method_policy` node: one seeded record per documented default of the method, which a value resting on that default cites. |
| req-stackarmor-vdr-summary | [Summary Counts](#summary-counts) | Implemented | The `stackarmor-summary` `module` Search runner: counts of the `stackarmor-pain` rows by PAIN level and by what was assumed, for charts and cards. |
| req-stackarmor-vdr-trace | [Trace](#trace) | Implemented | The `stackarmor-trace` `module` Search runner: the objects behind one finding's score (finding, vulnerability, component, owner, programs, stamps, archetypes) as a graph, for a graph panel. |
| req-stackarmor-vdr-panel-prose | [The Prose Panel](#the-prose-panel) | Implemented | The `stackarmor_prose` panel type: styled prose from config text, as plain paragraphs, a magazine-style method or a numbered stepper, themed from the palette tokens, text always escaped. |
| req-stackarmor-vdr-finding | [Finding Walk-Through](#finding-walk-through) | In Development | The `stackarmor-finding` `module` Search runner: one finding on one component under one owner, returned as a breakdown and as the ordered steps of its evaluation. |
| req-stackarmor-vdr-panel-finding | [The Finding Panel](#the-finding-panel) | In Development | The `stackarmor_finding` panel type: the breakdown, one field to a line with each value linked to its step, and the walk-through, a description column beside a values column with each step expandable. |
| req-stackarmor-vdr-panel-html | [The HTML Panel](#the-html-panel) | In Development | The `stackarmor_html` panel type: styled HTML from config or from a field of a linked Search, cleaned on every render by an allowlist, so grid content can be shown as rich, good-looking markup without being able to run anything, load anything or restyle the page. |
| req-stackarmor-vdr-pages | [Opt-In Pages Bundle](#opt-in-pages-bundle) | Implemented | The plugin's own Search records and a minimal finding page, as the GRIFT bundle `pages`, seeded only by a boot record that names it. George, Q209b. |
| req-stackarmor-vdr-nongoals | [v0 Non-Goals](#v0-non-goals) | Implemented | What this version does not build. |
| req-stackarmor-vdr-ceiling | [Intended-Use Ceiling](#v0-non-goals) | Backlog | The Security Requirements ceiling per agency scope; until it exists the result is the uncapped, conservative compatibility mode and says so. |
| req-stackarmor-vdr-mitigation | [Mitigation Ladder](#v0-non-goals) | Backlog | Evidence-gated Modified C/I/A (High to Low, never None), the residual-response PAIN proxy and the retained consequence PAIN. Until it is specified, a row ruled mitigated shows the mitigation and says no PAIN adjustment applied (`req-stackarmor-vdr-search-19`). |
| req-stackarmor-vdr-agencies | [Affected Agencies](#v0-non-goals) | Backlog | The affected-agency flag from governed hierarchical metadata, and the ephemeral-workload exclusion. A program's stamp may state the flag (`req-stackarmor-vdr-stamp-9`); the rest takes the Search input. |
| req-stackarmor-vdr-library | [Library Profile](#v0-non-goals) | Backlog | A profile for a library or package inside its program, for operators who want finer than the program level. |
| req-stackarmor-vdr-trigger | [Indirect Triggers](#v0-non-goals) | Backlog | The companion paper's carried-content and chained branches of reachability: a CVE-level indirect-trigger status, the CAPEC chain table and the CVE record references a reviewer needs. Parts belong to `compliance_core` (references) and `fedramp_20x_vdr` (the reachability computation). |

### The Score
----
RID: `req-stackarmor-vdr-score`

Status: `Implemented`

#### Implementation

A Django-free module `tap_plugin/stackarmor_vdr/score.py` takes the impact vector (C, I, A), the effective requirement vector (CR, IR, AR) and the affected-agency flag `m`, and returns every intermediate value. With the weights None 0, Low 0.22, High 0.56 for impact and Low 0.5, Medium 1.0, High 1.5 for requirements:

    U = 1 - (1 - C*CR) * (1 - I*IR) * (1 - A*AR)
    D_H = 1 - (1 - 0.56*1.5)^3 = 0.995904        (computed from the weights, not typed in)
    S = U / D_H

The word is Minimal below `theta1`, Narrow from `theta1` to below `theta2`, Disruptive from `theta2` to below `theta3`, Debilitating from `theta3`, with `theta1 = 0.28 / D_H`, `theta2 = 0.56 / D_H` and `theta3 = 0.933`. The N-level is N1 for Minimal, N2 for Narrow, N3 for Disruptive with `m = 0`, N4 for Disruptive with `m = 1` or Debilitating with `m = 0`, and N5 for Debilitating with `m = 1`. The arithmetic uses `decimal.Decimal`, and the first two boundaries are compared as `U` against 0.28 and 0.56, because the memo's worked example 5 sits exactly on `theta1` (`S = 0.28 / D_H`) and a rounded decimal threshold would flip it.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-score-1 | Pure Function | Implemented | `score.py` imports and runs with Django blocked, reads no node and gives the same output for the same input. | |
| req-stackarmor-vdr-score-2 | The Memo's Five Examples | Implemented | The function returns N5, N4, N3, N3 and N2 for the memo's worked examples 1 to 5, with the memo's `U` and `S` to six places. | Requirements and flag: 1 is H/H/H, `m` 1 (impact H/H/H); 2 is M/M/M, `m` 1 (impact H/H/H); 3 is L/L/L, `m` 0 (impact H/H/H); 4 is M/M/H, `m` 0 (impact A only); 5 is L/M/M, `m` 0 (impact C only). |
| req-stackarmor-vdr-score-3 | Exact Boundaries | Implemented | One High impact at a Low requirement (`U` exactly 0.28) is Narrow and one High impact at a Medium requirement (`U` exactly 0.56) is Disruptive; a test fails if the comparison is done on a rounded decimal threshold. | Example 5 sits on the first boundary. |
| req-stackarmor-vdr-score-4 | Maximum Is D_H | Implemented | `D_H` is computed from the weights and equals 0.995904; all-High impact at all-High requirements gives `S` of exactly 1. | |
| req-stackarmor-vdr-score-5 | N-Level From Word And Scope | Implemented | The eight word-and-flag combinations map as stated above: Minimal gives N1 and Narrow N2 for either flag; Disruptive gives N3 with `m` 0 and N4 with `m` 1; Debilitating gives N4 with `m` 0 and N5 with `m` 1. | |

### Impact From The Vector
----
RID: `req-stackarmor-vdr-impact`

Status: `Implemented`

#### Implementation

`compliance_vulnerability.cvss_vector` with `cvss_version` 3.0 or 3.1 gives C, I and A (None, Low, High). Version 4.0 gives VC, VI and VA, the memo's limited compatibility path; the Subsequent-System metrics are returned in the row as evidence and not scored. A missing or unparseable vector assumes High on all three, and the row says `impact_source` is `assumed`, because missing data must not lower PAIN.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-impact-1 | Version 3 Vectors | Implemented | A 3.0 or 3.1 vector gives C, I and A as None, Low or High. | |
| req-stackarmor-vdr-impact-2 | Version 4 Vectors | Implemented | A 4.0 vector gives C, I and A from VC, VI and VA; the subsequent-system metrics are returned and not scored. | The memo's limited compatibility path. |
| req-stackarmor-vdr-impact-3 | Missing Is High | Implemented | A missing or unparseable vector gives High on all three with `impact_source` `assumed`. | |
| req-stackarmor-vdr-impact-4 | Malformed Is High | Implemented | A vector with no `CVSS:3.0`, `CVSS:3.1` or `CVSS:4.0` prefix, a missing Base metric or a Base metric outside its permitted values gives High on all three with `impact_source` `assumed`; a valid vector of no impact stays `vector` and none. | A string that only looks like a vector must never lower PAIN. Found by the codex review of 2026-10-25. |

### Likely Exploitable
----
RID: `req-stackarmor-vdr-exposure`

Status: `Implemented`

#### Implementation

Likely exploitable (LEV) and internet reachability (IRV) are the base's: `resolve_exploitability` and `resolve_reachability` for the row's open exposure (`req-fedramp-20x-vdr-exploitability`, `-reachability`), read through `factor_sources(..., scheme="stackarmor")`, each `None` read as `true`. The method computes neither (Q201a). KEV and EPSS are read into LEV by `fedramp_20x_vdr`'s `kev_epss_exploitability` action, under the thresholds in its run configuration; with either reading absent it writes no record, so the exposure is likely exploitable (Q202a). Its record is a fallback: a person's or another analyzer's record on the exposure, or on its program, container or host, beats it (Q201b, Q202b). A reach row with no exposure yet reads both as `true`. The column and the deadline come from the base's exposure-column and deadline functions, as before. George's rule of 2026-10-21, that an evidenced value overrides KEV and EPSS, now holds in the base as Q201b and Q202b. The ephemeral-workload exclusion needs a flag no node carries and is Backlog (`req-stackarmor-vdr-agencies`); until then no workload is ephemeral.

Until `fedramp_20x_vdr` v0.6.0, LEV was the method's own: an evidence-backed `likely_exploitable` on the exposure's evaluation of the Search input `evaluation_scheme` (default `max`), else KEV, or EPSS at or above 0.20 for an internet-reachable row or 0.55 for one that is not, else true when a reading was unobserved. The retired criteria below keep that text.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-exposure-1 | KEV Or EPSS | Retired | KEV true, or `epss_score` at or above the threshold for the row's reachability, or both unobserved, gives LEV true; KEV false with a lower EPSS gives false. | Retired with `fedramp_20x_vdr` v0.6.0: moved to `req-fedramp-20x-vdr-kev-epss-2` (Q201a). |
| req-stackarmor-vdr-exposure-2 | Thresholds Are Inputs | Retired | The two EPSS thresholds are Search inputs with the defaults 0.20 and 0.55. | Retired with `fedramp_20x_vdr` v0.6.0: the thresholds are required fields of `kev_epss_exploitability`'s run configuration (Q201a). |
| req-stackarmor-vdr-exposure-3 | An Evidenced Factor Overrides | Retired | An evidence-backed `likely_exploitable` on the finding's evaluation for the Search's `evaluation_scheme` decides LEV, whether true or false; a null or unsupported factor does not, and KEV and EPSS decide. | Ruled by George, 2026-10-21. Retired with `fedramp_20x_vdr` v0.6.0: now `req-fedramp-20x-vdr-exploitability-2` (Q201b, Q202b). |
| req-stackarmor-vdr-exposure-4 | Evaluation Scheme Is An Input | Retired | The scheme whose evaluation is read is the Search input `evaluation_scheme`, default `max`. | Separate from the stamp's `scheme`. Retired with `fedramp_20x_vdr` v0.6.0: analysis records carry no scheme, and `evaluation_scheme` is removed (Q198, Q201a). |
| req-stackarmor-vdr-exposure-5 | LEV And IRV Are The Base's | Implemented | Every row's `lev` and `irv` equal the base's resolutions for its exposure (`None` read as `true`); a row with no exposure, or one no record covers, reads both as `true` with `lev_basis` `unanalyzed`, whatever KEV and EPSS say. No input of either Search changes them. | Q201a, Q202. |
| req-stackarmor-vdr-exposure-6 | Results Unchanged | Approved for Development | On the playground grid, with the playground's `kev_epss_exploitability` configuration (0.20 and 0.55), every row's `lev`, `pain`, `deadline_hours` and ruling equal v0.9.9's, except rows that v0.9.9 ruled `fully-mitigated` by a backed N0 (none exist: no writer produces N0). | Q201a: "stackarmor's results don't change". Verified in the playground step, not by this plugin's suite. |

### Asset Profile Stamp
----
RID: `req-stackarmor-vdr-stamp`

Status: `Implemented`

The method needs to know what a program requires. That is the method's own judgment, so it lives in this plugin as a **stamp**: a node of its own that points at what it describes, so adding the method changes no node or edge that describes the system (ruled by George, 2026-10-21). A stamp describes a program, a host or a host group. The program-only rule of 2026-10-20 is retired for hosts and host groups: George chose option a of atc2 Q4 ("add new edges PROFILES_HOST and PROFILES_HOST_GROUP; retire stamp-5/stamp-8 for them"), source handoffs/2026-12-10-stackarmor-vdr/RULING.md. A VM host that runs no program the grid names, or an estate profiled by autoscaling group or tag, has no program to stamp, so its findings could only ever read the default.

**Which profile decides a row** (George chose option c of atc2 Q5 ("the most specific profile wins: program, then host, then group, then default. Stricter-per-property applies only between profiles at the same level"), source handoffs/2026-12-10-stackarmor-vdr/RULING.md). A row's profile is the first of these that has a stamp of the Search's scheme:

1. **Program.** A program involved in the row (its owner, or a program the container runs) has a stamp: the row resolves from the programs as before (`override`, `archetype`, `empty-stamp`, or `container`).
2. **Host.** The row's host (`host_id`, from the base's reach) has a stamp: `profile_source` `host`.
3. **Group.** A host group the host is a member of (computing_core's `MEMBER_OF_HOST_GROUP`; a host may be in several) has a stamp: `profile_source` `group`. When several groups do, the stricter value per objective wins, with the base's reducer.
4. **Default.** Nothing above has a stamp: High on all three objectives, `profile_source` `default`.

Stricter-per-objective applies only among the stamps of one level: a host's Low never loses to its group's High, and a stamped program's profile is not raised by its host's.

#### Implementation

Entity type `stackarmor_vdr__asset_profile`, `NATURAL_KEY = ("source", "stamp_key")`, default dimensions `{"fedramp.rule": "vdr"}`.

| Field | Meaning |
| --- | --- |
| `source` | Required. Who made the stamp (a collector, a person, a seed). |
| `stamp_key` | Required. The source's own name for the stamp, unique within the source. |
| `scheme` | Required, free text, default `stackarmor`. The evaluation scheme the stamp serves, so the Search can filter on it. |
| `cr`, `ir`, `ar` | `low`, `medium`, `high`, or null. An explicit value for one objective. |
| `multi_agency` | `0`, `1` or null. The affected-agency flag `m` for this program: `1` when more than one agency is affected, `0` for one, null says nothing. Added in v0.2.0. |
| `rationale` | Required text: why this profile. The memo asks for the evidence and rationale to be retained. |

A stamp names an archetype by a `USES_ARCHETYPE` edge (see Archetype Catalog) and may also carry explicit `cr`, `ir`, `ar`. A stamp that leaves an objective with no value (no explicit value and no readable archetype for it) reads High on that objective, with `profile_source` `empty-stamp`. Per objective, an explicit value beats the archetype's value (the memo's per-asset override), so an override of one objective leaves the others on the archetype. A stamp is not containment of the program and not contained by it.

Edge `PROFILES_PROGRAM__stackarmor_vdr`, `<asset_profile> PROFILES_PROGRAM <program>`, sources `stackarmor_vdr__asset_profile`, targets `computing_core__program` only. Edge `PROFILES_HOST__stackarmor_vdr`, `<asset_profile> PROFILES_HOST <host>`, targets `computing_core__host` only. Edge `PROFILES_HOST_GROUP__stackarmor_vdr`, `<asset_profile> PROFILES_HOST_GROUP <host_group>`, targets `computing_core__host_group` only. Each is a reference with the plain identity (`discriminators: []`), no properties and the default dimensions above. A target may have several stamps (another source, another scheme); the Search filters by `scheme` and, if several remain, takes the per-objective maximum with the base's reducer, so a second stamp never lowers the result.

**`classification`.** Each row says, apart from where its profile came from, whether that profile rests on the unclassified default: `unclassified` when any objective of any profile the row used fell to High for want of a stamp or a value (`profile_source` `default` or `empty-stamp`, or a container or level whose profiles include one), else `classified` ({QRS}). A row with no stamp anywhere reads `profile_source` `default` and `classification` `unclassified`. A partial stamp (one objective explicit, the others with no value and no archetype) reads `empty-stamp` and `unclassified`. The row does not record which objectives fell to the default: its `cr`, `ir`, `ar` show the values used, `profiles` names the stamps read, and the stamp nodes show which objectives they state, so a reader finds the assumed objectives there; the finding walk-through marks the whole profile assumed.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-stamp-1 | Keyed By Source And Stamp Key | Implemented | The node declares `NATURAL_KEY = (source, stamp_key)` and both are required; the same pair is one node. | |
| req-stackarmor-vdr-stamp-2 | Values Are Checked | Implemented | `cr`, `ir` and `ar` outside `low`, `medium`, `high` and null are refused, and `rationale` and `scheme` are required. | |
| req-stackarmor-vdr-stamp-3 | A Stamp Says Something | Implemented | A stamp with no `USES_ARCHETYPE` edge and none of `cr`, `ir`, `ar` is read as High on all three objectives, with `profile_source` `empty-stamp` and `classification` `unclassified`. | An edge arrives after its node, so the node cannot be refused for lacking one; the read fails safe instead. |
| req-stackarmor-vdr-stamp-4 | An Explicit Objective Wins | Implemented | Per objective an explicit `cr`, `ir` or `ar` beats the named archetype's value for that objective, which beats High. | The memo's override rule. |
| req-stackarmor-vdr-stamp-5 | Each Edge Points At One Kind | Implemented | `PROFILES_PROGRAM` connects an `asset_profile` to a `computing_core__program`, `PROFILES_HOST` to a `computing_core__host`, and `PROFILES_HOST_GROUP` to a `computing_core__host_group`; any other target, a container included, is refused wherever an endpoint declares its edges. | Ruled by George, 2026-10-20, for programs; retired for hosts and host groups: George chose option a of atc2 Q4 ("add new edges PROFILES_HOST and PROFILES_HOST_GROUP; retire stamp-5/stamp-8 for them"), source handoffs/2026-12-10-stackarmor-vdr/RULING.md. |
| req-stackarmor-vdr-stamp-6 | Plain Reference | Implemented | The edge declares `identity: {discriminators: []}`, has no `property_schema` and is in no model's `CONTAINMENT_EDGES`. | |
| req-stackarmor-vdr-stamp-7 | Several Stamps Never Lower | Implemented | A program with more than one stamp for the Search's scheme is scored on the per-objective maximum of them. | |
| req-stackarmor-vdr-stamp-9 | A Stamp May State The Agency Flag | Implemented | `multi_agency` outside `0`, `1` and null is refused; a program's, host's or host group's flag is the highest value any of its stamps states, and one with none stated uses the Search input `multi_agency`. The level that decides the profile (`req-stackarmor-vdr-stamp-12`) also gives the flag. | The flag is the method's own judgment, so it lives on the stamp and changes no system node. Several stamps never lower it. At host and group level: atc2's call under SAV-2's definition of a profile ("archetype or explicit requirements, rationale, the agency flag m") and its V1 ("M/M/M, m = 1" on a group), stackarmor-vdr-tap#61. |
| req-stackarmor-vdr-stamp-8 | Nothing Describing The System Changes | Implemented | The plugin adds no field or dimension to a `program`, `host`, `host_group`, `container` or any node it does not ship, and no edge between such nodes; its only edges end at them from its own `asset_profile`. | Ruled by George, 2026-10-21; the stamp edges to hosts and host groups: George chose option a of atc2 Q4 ("add new edges PROFILES_HOST and PROFILES_HOST_GROUP; retire stamp-5/stamp-8 for them"), source handoffs/2026-12-10-stackarmor-vdr/RULING.md. |
| req-stackarmor-vdr-stamp-10 | A Host May Be Stamped | Implemented | A row on a host with no stamped program, whose host has a stamp of the scheme, resolves from the host's stamps with `profile_source` `host` and names them in `profiles`; the host's own stamp beats its groups'. | stackarmor-vdr-tap#61 V2. |
| req-stackarmor-vdr-stamp-11 | A Host Group May Be Stamped | Implemented | A row on a host with no stamped program and no host stamp, in a host group with a stamp of the scheme, resolves from the group's stamps with `profile_source` `group`; a host added to the group scores from it on its first run, and a removed group stamp falls to the default on the next. | stackarmor-vdr-tap#61 V1, V3, V5. |
| req-stackarmor-vdr-stamp-12 | Program, Then Host, Then Group, Then Default | Implemented | A stamped program involved in the row decides it whatever its host or groups say; an unstamped program falls to its host, then its groups; a row with no stamp at any level is High on all three with `profile_source` `default`. | George chose option c of atc2 Q5 ("the most specific profile wins: program, then host, then group, then default. Stricter-per-property applies only between profiles at the same level"), source handoffs/2026-12-10-stackarmor-vdr/RULING.md. stackarmor-vdr-tap#61 V4. |
| req-stackarmor-vdr-stamp-13 | Stricter Only Within A Level | Implemented | Several stamped groups of one host give the per-objective maximum of their profiles, and `profiles` names every stamp read. | George chose option c of atc2 Q5 ("the most specific profile wins: program, then host, then group, then default. Stricter-per-property applies only between profiles at the same level"), source handoffs/2026-12-10-stackarmor-vdr/RULING.md. stackarmor-vdr-tap#61 V6. |
| req-stackarmor-vdr-stamp-14 | Classification Is Its Own Field | Implemented | Every row carries `classification`: `unclassified` when its profile rests on the unclassified default (`profile_source` `default` or `empty-stamp`, or a container or level with such a profile), else `classified`. A row with no stamp anywhere reads `default` and `unclassified`; a partial stamp reads `empty-stamp` and `unclassified`. | atc2's Q-rs1 ruling under George's V4 text ("the row is unclassified and its source reads default"), stackarmor-vdr-tap#61. Which objectives were assumed is read from the stamps named in `profiles`. |

### Archetype Catalog
----
RID: `req-stackarmor-vdr-archetypes`

Status: `Implemented`

An archetype is a named shorthand for a set of requirements. The memo's illustrative catalog (its Appendix A) maps each to a CR, IR and AR, and the memo says the provider owns and justifies its own mapping. So the catalog is data in the grid: one node per archetype, which a provider reads on a page and changes by editing a node, not by a release. Ruled by George, 2026-10-21: one archetype node type, with an edge from the stamp.

#### Implementation

Entity type `stackarmor_vdr__archetype`, `NATURAL_KEY = ("name",)`, default dimensions `{"fedramp.rule": "vdr"}`.

| Field | Meaning |
| --- | --- |
| `name` | Required. A lower-case name, underscores for the memo's hyphens. |
| `cr`, `ir`, `ar` | Required. `low`, `medium` or `high`. |
| `description` | Required text: the typical members and why this mapping. |

Edge `USES_ARCHETYPE__stackarmor_vdr`, `<asset_profile> USES_ARCHETYPE <archetype>`, sources `stackarmor_vdr__asset_profile`, targets `stackarmor_vdr__archetype` only. It is a reference with the plain identity (`discriminators: []`), no properties and the default dimensions above. A stamp may name several archetypes; the Search takes the per-objective maximum of them with the base's reducer, so a second never lowers the result.

The plugin seeds the memo's sixteen as reference data, with the source `stackarmor-memo-appendix-a`:

| Name | CR | IR | AR | Typical members |
| --- | :---: | :---: | :---: | --- |
| `cicd_pipeline` | H | H | H | Build and deploy runners, artifact signing, registries |
| `orchestrator` | H | H | H | Control plane, etcd, scheduler, coordination |
| `config_actuation` | H | H | H | IaC and GitOps, schema registry, admin and migration |
| `identity_secrets` | H | H | H | IdP and SSO, KMS, secrets managers, session stores |
| `security_tooling` | H | H | M | Scanners, SIEM, EDR, runtime security |
| `change_record` | M | M | M | ITSM and ticketing, record only |
| `platform_foundation` | L | H | H | DNS, NTP, service discovery, internal L4 load balancers, metadata only |
| `data_sensitive` | H | H | H | PII and CUI datastores |
| `data_backbone` | H | H | H | Payload queues and brokers, the system-of-record database |
| `telemetry_backbone` | M | M | M | Metrics and trace pipelines, event buses carrying no agency payload |
| `app_tier` | M | M | M | Stateless services, APIs, user interfaces, caches |
| `batch_analytics` | M | M | L | ETL, reporting, analytics jobs |
| `public_edge` | M | M | H | TLS-terminating layer 7: ingress, API gateways, public web |
| `passthrough_edge` | L | L | H | Layer 4 and SNI passthrough load balancers, no TLS termination |
| `internal_tooling` | L | L | L | Dashboards, metrics and log agents |
| `dev_test` | L | L | L | Non-production |

The classification rule the memo recommends is control-plane first: an asset that can deploy, orchestrate, hold cross-estate credentials or actuate configuration is classified by that function, not by the data it stores. Which program carries which archetype is the instance's data, a stamp node and its edge, not this plugin's. A stamp whose archetype edge points at nothing readable (the node is tombstoned, or no edge exists) and states no value reads High on all three objectives, `profile_source` `empty-stamp`, `classification` `unclassified`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-archetypes-1 | Sixteen Archetypes Seeded | Implemented | The seed holds exactly the sixteen archetypes of the table, with the table's CR, IR and AR, and a re-seed adds no duplicate. | |
| req-stackarmor-vdr-archetypes-2 | Catalog Is Data | Implemented | The Searches read each archetype's values from `archetype` nodes through `USES_ARCHETYPE`, and no constant, input default or other copy in code holds them. | The memo requires governed configuration; a node has the grid's history. |
| req-stackarmor-vdr-archetypes-3 | Unknown Archetype Is Unclassified | Implemented | A stamp with no readable archetype and no explicit value gives High on all three objectives with `profile_source` `empty-stamp` and `classification` `unclassified`. | Fail safe. |
| req-stackarmor-vdr-archetypes-4 | Archetype Values Are Checked | Implemented | The node declares `NATURAL_KEY = (name)`; `name`, `cr`, `ir`, `ar` and `description` are required, `cr`, `ir` and `ar` outside `low`, `medium` and `high` are refused, and a name that is not lower-case with underscores is refused. | |
| req-stackarmor-vdr-archetypes-5 | The Edge Joins A Stamp To An Archetype | Implemented | `USES_ARCHETYPE` connects an `asset_profile` to an `archetype` only, declares `identity: {discriminators: []}`, has no `property_schema` and is in no model's `CONTAINMENT_EDGES`. | |
| req-stackarmor-vdr-archetypes-6 | Several Archetypes Never Lower | Implemented | A stamp with more than one archetype is scored on the per-objective maximum of them. | |
| req-stackarmor-vdr-archetypes-7 | A Seed Never Overwrites An Edit | Implemented | Re-seeding creates a missing archetype and leaves an existing archetype of the same name as the instance has it. | The provider owns the mapping; the sixteen are a starting point. |

### The PAIN Search
----
RID: `req-stackarmor-vdr-search`

Status: `Implemented`

#### Implementation

Two `module` Search runners in `tap_plugin/stackarmor_vdr/searches/`, under the read rules of `tap_grid.gryphon.read_scope`. They return rows and write nothing; the Search nodes that point at them are the instance's.

**`stackarmor-pain`** imports the base's `reach_rows`. For each reach row it finds the row's open exposure (`open_exposure_rows`, matched on finding, component, owner and container), reads the stamp of each program involved by following `PROFILES_PROGRAM`, filtered by `scheme`, resolves each program's profile per objective (an explicit value, else the value of the archetype its stamp names through `USES_ARCHETYPE`, else High), reduces the programs with the base's `reduce_profiles`, then computes the impact, the score, the exposure and the deadline. A row with no stamp on its programs falls to its host's stamps, then its host groups', then the default, High on all three (`req-stackarmor-vdr-stamp-12`). One row per finding per owner per container. Inputs, all with defaults: the weights, the three thresholds, `multi_agency` (default 1), `fedramp_class` (default `d`) and `scheme` (default `stackarmor`). `evaluation_scheme` and the two EPSS thresholds were removed with `fedramp_20x_vdr` v0.6.0 (Q201a), and passing one is refused as an unknown input. LEV and IRV are the base's resolutions for the row's exposure (`req-stackarmor-vdr-exposure`). The governed ones default to the method writer's configuration when one is found, else to these memo values (`req-stackarmor-vdr-config-4`); `run_configuration_id` names the configuration when there are several.

**`stackarmor-assets`** returns one row for each node with `RUNS_PROGRAM` edges (a host, a container, an instance): the per-objective maximum of its programs' resolved profiles, reduced with the base, the program count and the classified count. It is computed on read and nothing is stamped on the asset (ruled by George, 2026-10-20).

**`profile_source`.** `default` for a row with no stamp on any program involved, its host or its host groups, whatever its owner kind (program, container, host or none): High on all three. `host` and `group` when the host's or a group's stamps decide it (`req-stackarmor-vdr-stamp-10`, `-11`). Otherwise, with a stamped program involved: `container` for a row owned by a container (its profile is the reduction of its programs), and for a row with no owner that still names programs (an exposure the base degraded to no owner); for a program owner, `override` when every objective came from an explicit value, `archetype` when an objective came from an archetype node and none fell to High, `empty-stamp` when a stamp leaves an objective with no value. A program owner the grid no longer names reads `default`. `classification` is separate (`req-stackarmor-vdr-stamp-14`).

**The row.** `finding_id`, `exposure_id` (the row's open `vdr_exposure`, null while the exposure collector has not kept it; a source exposure, one vulnerability on every binary of one source package on a runner, `req-fedramp-20x-vdr-exposure-7`, is the `exposure_id` of each of its binaries' rows, found through the base's `members`), `vuln_id` (the vulnerability node's entity id), `cve` (its own id, such as the CVE number; null when the node is missing), `component`, `component_id`, `component_type`, `owner_type` and `container_type` (the entity types of the component, owner and container, so a page can link each to its viewer),  `container_id`, `container` (the container in which the owner owns the package; a package node is shared by every host that installs it, so a program-owned row still names its container), `owner_kind`, `owner_id`, `owner`, `row_key` (the row's place within its finding, never empty: `req-stackarmor-vdr-finding-12`), `scheme`, `host_id`, `host` (the host the row is on, from the base's reach; null when it names none), `no_owner_reason` (why a row with no owner has none, from the base's reach: `found_on_not_a_host`, `no_host_record`, `carrier_not_followed` or `no_carrier`, `req-fedramp-20x-vdr-reach-18`; null on an owned row), `profile_source`, `classification`, `profiles` (the entity ids of the stamps that decided the profile), `impact_source`, `c`, `i`, `a`, `cr`, `ir`, `ar`, `u`, `s` (decimal strings), `word`, `m`, `multi_agency_source`, `pain`, `pain_rank` (the level as a number 1 to 5, so a chart can plot it), `lev`, `lev_basis` (`record` when an analysis record decided LEV, `unanalyzed` when none did), `lev_level`, `lev_record_ids`, `lev_analyzers`, `irv`, `irv_level`, `irv_record_ids`, `irv_analyzers` (below), `column`, `fedramp_class`, `deadline_hours`, and the ruling fields `ruling`, `exception_id`, `exception_instance_id`, `exception_kind`, `exception_justification`, `exception_approver`, `exception_granted_at`, `exception_description`, `pain_adjustment` and `open_work` (below). Every input of the derivation is in the row, which is the audit trail the memo asks for.

**Rulings reach the row** (`req-stackarmor-vdr-search-18`, `-19`, `-21`). After scoring, `stackarmor-pain` asks compliance_core whether an exception covers each row's finding now. It calls compliance_core's `finding-exception-coverage` runner (`req-compliance-core-exception-coverage`) and does not re-derive coverage, so a finding is covered exactly when that runner says so: a live, active, granted, unexpired exception with a kind grants a held, freshly verified instance that exempts the finding's vulnerability, is scoped to its anchors and covers the finding. The runner returns at most its own page of rows, sorted by finding; when a page comes back full, every finding sorted after its last row is asked for by itself, so no covered finding is read as uncovered. The covering exception gives the row's `ruling` by the exception rows of `fedramp_20x_vdr`'s disposition table (`req-fedramp-20x-vdr-mapping`; `report/records.py`, `disposition`), in that order and with its values, so the row and the FedRAMP report built from the same grid name the finding alike:

| `ruling` | When |
| --- | --- |
| `false-positive` | kind `false-positive`, or `not-affected` with any justification except `inline-mitigations-already-exist` |
| `fully-mitigated` | `not-affected` with `inline-mitigations-already-exist` |
| `accepted` | `accepted-risk` or `operational-requirement` |
| `partially-mitigated` | `mitigated`, whatever the PAIN (Q200: a backed N0 no longer makes it a full mitigation, here or in the report) |

The report's other rows (`remediated`, the 192-day acceptance) are not rulings: `stackarmor-pain` returns open findings only, and the clock is the report's. The row carries the covering exception's `exception_id`, the covering instance's `exception_instance_id`, and the exception's `kind`, `justification`, `approver`, `granted_at` and `description` (by compliance_core's convention the rationale: what was found, or the compensating control relied on). A row with no covering exception has every ruling field null. A `false-positive`, `fully-mitigated` or `accepted` ruling settles the row: `deadline_hours` is null and `open_work` is false, so it is not presented as a remediation deadline nor counted as open work. A `partially-mitigated` row stays open with its deadline, as the FedRAMP report keeps a partially mitigated record active with its overdue status. The score is never changed by a ruling: `pain`, `lev` and `column` are the method's. A row whose ruling is a mitigation (`fully-mitigated` or `partially-mitigated`) carries `pain_adjustment` `none`, saying no PAIN adjustment was applied, while the mitigation ladder (`req-stackarmor-vdr-mitigation`) is Backlog; every other row has it null. The method writer's evaluation is unchanged by a ruling: the report reads the exception itself. When several exceptions cover one finding, compliance_core's runner names one (the lowest instance id), and that one is the row's.

**The records behind LEV and IRV are named** (`req-stackarmor-vdr-search-20`). Every row carries, from `factor_sources` for its exposure, the level (`exposure`, `program`, `container` or `host`), the record ids and the analyzers of the records that decided LEV (`lev_level`, `lev_record_ids`, `lev_analyzers`) and IRV (`irv_level`, `irv_record_ids`, `irv_analyzers`). Each is null when no record decided the value, and `lev_basis` says which (`record` or `unanalyzed`). Until `fedramp_20x_vdr` v0.6.0 the row named instead the evaluation and evidence behind an evidence-backed LEV (`lev_evaluation_id`, `lev_evaluator`, `lev_evaluated_at`, `lev_evidence_ids`); those fields are gone with the evidence path (Q201a).

Built on George's go of 2026-12-10 for the mop-up issues (George, 2026-12-10, via atc2: "go ahead and have the mop-up tasks worked on by the appropriate sessions and push plugins when ready."), for SAV-5 (stackarmor-vdr-tap#65). That a settled row shows no deadline and is not open work, and that a mitigation is shown with PAIN unchanged, is atc2's scoping of that go, not George's wording.

**The affected-agency flag.** A program's `m` is the highest `multi_agency` value its stamps state (`req-stackarmor-vdr-stamp-9`); a program that states none uses the Search input `multi_agency`, default 1, the worst case. A container-owned row takes the highest `m` over the programs involved, each counted at the input default when it states none. `multi_agency_source` is `stamp` when every program involved stated its flag, else `assumed`. A flag from governed hierarchical metadata is Backlog.

**Governed parameters.** The weights and the three thresholds are Search input defaults, and the catalog is archetype nodes, so each has history and a reviewer can see a change. The memo says they must not be changed after seeing a finding's deadline.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-search-1 | One Row Per Finding And Owner | Implemented | The Search returns the base's reach rows, one per open finding and owner, each with a score. | Ruled by George, 2026-10-20. |
| req-stackarmor-vdr-search-2 | Derivation In The Row | Implemented | Every row carries every input and intermediate listed under "The row", so a reviewer can redo it by hand. | |
| req-stackarmor-vdr-search-3 | Parameters Are Search Defaults | Implemented | The weights, thresholds and scheme are declared in the runner's input schema with defaults, and no constant in code duplicates one. The catalog is the archetype nodes (`req-stackarmor-vdr-archetypes-2`). `evaluation_scheme`, `epss_irv` and `epss_non_irv` are not inputs, and passing one is refused. | The three were removed with `fedramp_20x_vdr` v0.6.0 (Q198, Q201a). |
| req-stackarmor-vdr-search-4 | Agencies Assumed Visibly | Implemented | `m` is the stamp's `multi_agency` when the program states one, else the input `multi_agency` (default 1), and every row carries `multi_agency_source` (`stamp` or `assumed`). | The worst case when nothing is stated. |
| req-stackarmor-vdr-search-5 | The Searches Store Nothing | Implemented | No Search runner writes a node or an edge; the stamp node is the instance's data, written by whoever stamps. The plugin's one writer of grid results is the method writer (`req-stackarmor-vdr-method-writer`). | Was "Nothing Is Stored" (the evaluation's `pain` refused). Reversed for the method writer by George's ruling of 2026-11-29: the end result is a standardized node every method shares; the Searches stay house views. |
| req-stackarmor-vdr-search-6 | Unclassified Is Not Evidence | Implemented | A Search's description says that a row with `classification` `unclassified`, or with `multi_agency_source` assumed, is the conservative compatibility result and not an evidenced, agency-specific derivation. | The memo forbids describing it as evidenced. |
| req-stackarmor-vdr-search-7 | Runner Keys | Implemented | The runners are registered as `tap_plugin.stackarmor_vdr.searches.pain:stackarmor-pain` and `tap_plugin.stackarmor_vdr.searches.pain:stackarmor-assets`, the keys the instance's Searches name. | |
| req-stackarmor-vdr-search-8 | Dependency Floor | Implemented | `depends_on` (as `min_version`) and the dependency floor name `fedramp_20x_vdr` at v0.9.2, `computing_core` at v0.18.0 and `compliance_core` at v0.10.0, each its release on tap 0.10 (tap#1760), which the CI record pins. What earlier floors brought: `fedramp_20x_vdr` v0.6.0 (its analysis resolutions and `factor_sources`, `register_method` without `accepts_evidence`, and the evaluation without the two flags, Q201a; before it, v0.5.16 and v0.5.13, its first release on `computing_core` 0.16.1; v0.5.8 first carried `vex` on reach rows, v0.5.4 first named `no_owner_reason`, v0.5.3 `host_id`), `computing_core` v0.16.1 (v0.13.2 was the first with `host_group` and `MEMBER_OF_HOST_GROUP`; v0.15.0 keys `package` and v0.16.0 `source_package` by `distro`) and `compliance_core` v0.9.4 (the found-on edge v0.5.3 reads). Earlier: v0.5.2, v0.13.1 and v0.9.3 were their releases on the TAP 0.7.1 floor (tap#1760); `fedramp_20x_vdr` v0.5.0 was the run-report release, which needs tap 0.6.4; v0.4.0 shipped `method_defaults`, the configuration columns, `CITES_INPUT` and `register_method`'s `documented_defaults`; v0.3.0 shipped the exposures and the per-exposure `backed_factors`; v0.1.2 shipped `reach_rows`, `reduce_profiles`, `exposure_column` and `deadline_hours`. `computing_core` v0.13.0 is the first release that keys program by `runs_on`, `program_name`, `path` and `entry`, so an exposure names a program owner. `computing_core` is accepted below 0.17: 0.14 removes its AWS conventions (Q25), and this plugin imports none of them. The CI record pins `computing_core` v0.16.2, `compliance_core` v0.9.9 and `fedramp_20x_vdr` v0.6.0, each equal to its floor (Q187b). | CI re-pinned 2026-12-18 onto `fedramp_20x_vdr` v0.6.0 (was v0.5.16), its release. Floor raised to `fedramp_20x_vdr` v0.6.0 on 2026-12-17 for the vdr_max removal (Q198, Q201, Q202). CI re-pinned 2026-12-16 onto the latest releases for the TAP 0.8.0 floor (was v0.5.13, v0.16.1, v0.9.6; floors unchanged). Floor raised to `computing_core` v0.16.1 and CI re-pinned 2026-12-13 for field deployment. CI re-pinned 2026-12-11 onto the latest `computing_core` (was v0.5.4, v0.13.2, v0.9.4; floors unchanged). Re-pinned 2026-12-07 for the TAP 0.7.1 floor (was v0.5.0, v0.13.0, v0.8.7 with CI v0.9.1); 2026-12-03 for the run report (was v0.4.0 and v0.9.0); 2026-11-30 for Q162 (was v0.3.0); 2026-11-29 for the method writer (was v0.2.0, v0.12.0, v0.9.0). |
| req-stackarmor-vdr-search-9 | Stamps Are Read Through The Edge | Implemented | The Search reads a program's profile only from `asset_profile` nodes reached by `PROFILES_PROGRAM` with the Search's `scheme`, and their archetypes only through `USES_ARCHETYPE`, and from no dimension key. | |
| req-stackarmor-vdr-search-11 | One Vulnerability | Implemented | The optional input `vuln_id` limits `stackarmor-pain` to the rows of that vulnerability. | Lets a page show one CVE across different assets. |
| req-stackarmor-vdr-search-10 | Rows Carry Their Scheme | Implemented | Every row of both Searches carries `scheme`, the Search input. | So the result can be compared with another scheme's. |
| req-stackarmor-vdr-search-14 | Parameters Are Validated | Implemented | Weights and thresholds outside the method's domain are refused with a named error before any row is scored: impact weights `0 <= none < low < high <= 1`, requirement weights `0 < low <= medium <= high`, impact high times requirement high at most 1, `0 < u1 < u2 <= D_H`, `0 < theta3 <= 1`. | All-zero impact weights divided 0 by 0, and impact 1 with requirement 3 scored U = -3. A what-if run may pass its own weights inside this domain; the defaults are the governed policy. The EPSS thresholds left with `fedramp_20x_vdr` v0.6.0; its `kev_epss_exploitability` action validates them (Q201a). |
| req-stackarmor-vdr-search-16 | Factors Are Read Per Exposure | Implemented | The row's LEV and IRV are the base's resolutions for the row's open exposure, read through `factor_sources(..., scheme="stackarmor")`; a row with no exposure yet has `exposure_id` null and reads both as `true`. The ruling reads no backed PAIN (Q200). | `fedramp_20x_vdr` keys evaluations by exposure from v0.3.0, and resolves the analysis records per exposure from v0.6.0 (Q201a). |
| req-stackarmor-vdr-search-17 | The Deadline Is Read Once Per Cell | Implemented | `score_rows` reads each (class, PAIN level, exposure column) deadline once per call, however many rows share it, and the memo ends with the call, so an edited timeframe row is read fresh by the next call. | Field reports 2026-11-17, 2026-11-23 and on v0.7.1: one `VdrTimeframe` query per row made the pages unusable at production counts. Not a process-lifetime cache, which would serve stale hours after an edit. |
| req-stackarmor-vdr-search-18 | A Ruling Reaches Its Row | Implemented | A finding covered under compliance_core's `finding-exception-coverage` gives its rows the covering exception's `ruling`, ids, kind, justification, approver, grant time and description; a `false-positive`, `fully-mitigated` or `accepted` row has `deadline_hours` null and `open_work` false, and the score is unchanged. An exception that does not cover (expired, not active, falsified, no kind) leaves the row open with its deadline, and a ruling reaches only the findings its instance covers. A coverage page that comes back full still reaches every finding. | SAV-5 V1 (stackarmor-vdr-tap#65). George, 2026-12-10, via atc2: "go ahead and have the mop-up tasks worked on by the appropriate sessions and push plugins when ready." V1's 2099 grant date is moved before the test's instant, since a future grant covers nothing (`req-compliance-core-exception-coverage-12`), and V1's false positive is written as `not-affected` with `component-not-present`, since compliance_core allows a justification only with that kind. |
| req-stackarmor-vdr-search-19 | A Mitigation Is Shown, PAIN Unchanged | Implemented | A `mitigated` exception gives `ruling` `partially-mitigated`, whatever the PAIN, shows the exception's kind and description on the row, keeps `pain`, `deadline_hours` and `open_work` true as they were, and sets `pain_adjustment` `none`. | SAV-5 V2, its first half. Whether PAIN is lowered waits on `req-stackarmor-vdr-mitigation` (Backlog); until then the row says none was applied. Same go as `-18`. The backed-N0 path (`fully-mitigated`) was dropped with `fedramp_20x_vdr` v0.6.0 (Q200). |
| req-stackarmor-vdr-search-20 | The Records Behind LEV And IRV Are Named | Implemented | Every row carries `lev_level`, `lev_record_ids` and `lev_analyzers`, and `irv_level`, `irv_record_ids` and `irv_analyzers`, from `factor_sources`. Each is null when no record decided the value. `lev_basis` is `record` or `unanalyzed`. | Was "Evidence Behind LEV Is Named" (SAV-5 V3, G3), rewritten with `fedramp_20x_vdr` v0.6.0 (Q201a). |
| req-stackarmor-vdr-search-21 | Rulings Agree With The Report | Implemented | For every exception kind, justification and backed PAIN, the row's `ruling` equals `fedramp_20x_vdr`'s own `disposition` of an open exposure carrying that one exception before the 192-day rule. | So the rows and the FedRAMP report built from the same grid describe the same findings the same way (SAV-5). Same go as `-18`. Both lost the backed-N0 path in the same release (Q200). |
| req-stackarmor-vdr-search-22 | A No-Owner Row Says Why | Implemented | Every row carries `no_owner_reason` as the base's reach gives it: a finding a scanner's own host record carries, with no found-on edge, reads `carrier_not_followed`; an owned row reads null. With `profile_source` `default`, a reader can tell a gap in the inventory (no owner, and why) from a gap in classification (an owner with no stamp at any level). The method writer passes the exposure's reason through too. | stackarmor-vdr-tap#66 (SAV-6) V1 and V2; atc2's call on Q-r6a. |
| req-stackarmor-vdr-search-23 | Vendor Statements Shown, Not Scored | Implemented | Every row carries `vex`, the current vendor VEX statements on its package stream as the base's reach gives them (`req-fedramp-20x-vdr-vex`), empty when none applies. A statement changes no factor, requirement, PAIN or deadline: the row and the stored evaluation are the same with and without it. | George chose option a of atc2 Q39f ("39 yes to all your recommendations"), 2026-12-11. stackarmor-vdr-tap#73. |
| req-stackarmor-vdr-search-24 | A Source Exposure Is Every Binary's | Implemented | A reach row whose source exposure stands for several rows (one per binary and finding) carries that exposure's `exposure_id`, read through `members` of the base's `open_exposure_rows`; an exposure with no `members` is matched on its own finding, component, owner and container as before. | George, Q197, 2026-12-17 (fedramp_20x_vdr source exposures). |
| req-stackarmor-vdr-search-25 | Class In Either Case | Implemented | `fedramp_class` given as `A` to `D`, as a Search input or in the method writer's run configuration, is read as `a` to `d`, and rows name it in lower case; any other value is refused as before. The input schema and `CONFIG_SCHEMA` list both cases. Every configuration valid before stays valid and means the same, so this change raised no `CONFIG_SCHEMA_VERSION` and owed no migration step. | George, Q209c, 2026-12-17. The version is 2 from `req-stackarmor-vdr-config-6`, for another reason. |
| req-stackarmor-vdr-search-15 | Rows Say They Are Uncapped | Implemented | Every `stackarmor-pain` row carries `uncapped` true while the intended-use ceiling (`req-stackarmor-vdr-ceiling`) is Backlog, including a row whose profile and agency flag are fully stamped. | A stamp supplies the requirements, it does not derive them from the agency's intended use. |

### The Method Writer
----
RID: `req-stackarmor-vdr-method-writer`

Status: `In Development`

The method's end result has to be where every other method's is, so a page, a comparison or an emitter reads one shape (`req-fedramp-20x-vdr-method`). The method writer computes it with the plugin's own maths and writes it there. Ruled by George, 2026-11-29: `fedramp_20x_vdr` is the normalized layer, this plugin is the real method under scheme `stackarmor`, and exposures are never collapsed.

#### Implementation

A `tap_cares` collector, `tap_plugin/stackarmor_vdr/collectors/stackarmor_eval/collector.py`, registered as `stackarmor_eval` under scope `stackarmor_vdr`, configurable: its run configuration's settings are the method's parameters (`req-stackarmor-vdr-config`). At `ready()` the plugin calls `register_method(scheme="stackarmor", evaluator="stackarmor_vdr", collector=("stackarmor_vdr", "stackarmor_eval"), documented_defaults=<the three>)`. There is no `accepts_evidence` any more: a person's judgement of likely exploitability or reachability is an analysis record in the base, not evidence on an evaluation (Q199, Q201).

Each run reads the open exposures (`open_exposure_rows`) and scores each exactly as `stackarmor-pain` scores the reach row the exposure stands for, through the one shared computation (`score_rows`), with the exposure's own `owner_kind` (an exposure the base degraded to `none` is scored as one with no owner: the reduction of whatever programs its row names, High when none). An exposure the reach no longer has, not yet closed, gets the method's defaults. For each open exposure it writes one `vdr_evaluation`: the exposure's key and `scheme` `stackarmor`, the dimension `vdr.scheme: stackarmor` on the node and on its `EVALUATES_EXPOSURE` edge, and:

| field | value |
| --- | --- |
| `pain` | The N-level. The evaluation carries `pain` only: `likely_exploitable` and `internet_reachable` are not columns any more (`fedramp_20x_vdr` v0.6.0, Q200, Q202c). |
| `evaluator` | `stackarmor_vdr`, the registered evaluator. |
| `evaluated_at` | The run's time. |
| `rationale` | One short paragraph: the impact and its source, the requirements and their source, U, S, the word, `m` and its source, that the result is uncapped, and the run configuration's id, revision (history id) and version with every parameter value used (`req-stackarmor-vdr-config-3`). |

Each record it computed a factor from gets one `CITES_INPUT` edge listing the factors that record backs (`factors`; one edge per input, George Q162c):

| factor | inputs cited |
| --- | --- |
| `pain` | Every `asset_profile` stamp read for the programs involved and every `archetype` those stamps name, and the `compliance_vulnerability` (its CVSS vector is the impact). |

Every edge lists `pain` alone, the one factor `CITES_INPUT` accepts from `fedramp_20x_vdr` v0.6.0.

The documented defaults a value rests on are named, per factor, in the evaluation's `method_defaults` column, not cited by edge (George, Q162a): for `pain`, `unclassified_is_high` (a program with no stamp or an objective nothing classifies, a container whose programs include one, an exposure with no program), `missing_vector_is_high` (impact assumed) and `unstated_agency_flag_is_one` (`m` assumed). `unobserved_is_likely_exploitable` was removed with `fedramp_20x_vdr` v0.6.0: the method sets no LEV (Q201a). Those are the names `ready()` declares to `register_method` (`documented_defaults`) and the names of the seeded `method_policy` records, so the base reads them as backing. The run configuration is recorded in `run_configuration_id` and `run_configuration_version` (Q162b), not cited by edge.

It is the sole writer of scheme `stackarmor`. It compares each result with the evaluation held under the key and re-sends the node, its edge and every citation when anything differs: a value, the named defaults, the rationale (so a new configuration revision or any parameter), the recorded configuration, the set of input edges and their factors, a retired `CITES_METHOD_INPUT` edge still on it, a missing `EVALUATES_EXPOSURE` edge, a null `evaluated_at`, or an `evaluated_at` before the exposure's `opened_at` (a judgement made before the exposure last opened backs nothing, so a reopened exposure is evaluated again even when the result is the same). An input edge that no longer holds, and every retired `CITES_METHOD_INPUT` edge the evaluation still has (one per factor, and those to the policy records and the configuration that v0.7 wrote), is removed in the same batch: a GRIFT `deletes` by edge identity, the retired one named by its `factor`. An evaluation that is right is not sent, so a second run with nothing changed emits nothing. It never writes an exposure or an evaluation of another scheme, and leaves the evaluation of a closed exposure as it is. Bounded batches, each its own document and transaction (`-12` to `-14`); the run aborts on rejection. The run fails and submits nothing when the scheme is not registered to this evaluator, when a policy record is missing, when its settings break the method's domain, or when a factor it sets would have neither an input to cite nor a documented default to name. It reads through `tap_grid.gryphon.read_scope`, calls no outside service and needs no credential. The instance schedules it after the exposure collector.

**Run report.** The writer reports through core's run report (`req-tap-cares-run-report`, `req-tap-cares-run-conclusion` in `spec-tap-cares-run.md`). It implements `run(self, ctx)` and declares no scopes, because it reads the grid, not an account, surface or stream of a source system; it declares no completeness surfaces either. Its summary, diagnostics and the counts `sent` and `citations_removed` go on `ctx.report`, and its batches on `ctx.submit_grift`. A normal return concludes `complete`. A run that stops (`METHOD_NOT_REGISTERED`, `POLICY_MISSING`, `SETTINGS_OUT_OF_DOMAIN`, `UNBACKED_VALUE`, a refused batch) records an error diagnostic and raises, so the job closes `failed` / `error` with the diagnostic kept on its report; "the run fails" in the criteria here means exactly that.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-method-writer-1 | One Per Open Exposure | Implemented | After a run every open exposure has exactly one evaluation of scheme `stackarmor` with `EVALUATES_EXPOSURE`, `evaluator` `stackarmor_vdr` and `evaluated_at` set; one finding in two containers is two exposures and two evaluations; a closed exposure gets none. | `req-fedramp-20x-vdr-method-1`. |
| req-stackarmor-vdr-method-writer-2 | The Same Result As The Search | Implemented | The `pain` written for an exposure equals the `pain` of the `stackarmor-pain` row of the same reach row under the default inputs. | One computation (`score_rows`). Was `pain` and `likely_exploitable` until `fedramp_20x_vdr` v0.6.0 (Q201a). |
| req-stackarmor-vdr-method-writer-3 | Reachability Is Not Written | Retired | `internet_reachable` stays null on every evaluation it writes: a non-null value another writer left is cleared on the next run, after which the writer reports no changes. | The method does not compute IRV. Found by coalfire-method, which had the same gap. Retired with `fedramp_20x_vdr` v0.6.0: the column is gone (Q200). |
| req-stackarmor-vdr-method-writer-4 | Every Value Cites Its Inputs | Implemented | `pain` cites the stamps, the archetypes and the vulnerability, one `CITES_INPUT` edge each, listing `pain`, and reads as backed through `backed_pain(scheme="stackarmor")`. | `req-fedramp-20x-vdr-method-3`. One edge per input since v0.8.0 (Q162c). PAIN only from `fedramp_20x_vdr` v0.6.0 (Q201a). |
| req-stackarmor-vdr-method-writer-5 | Defaults Are Named, Not Cited | Implemented | A value resting on a documented default (no stamp, a container or unowned exposure, a missing vector, an unstated agency flag) names that default in `method_defaults` under `pain`, `ready()` declares the three names, no edge reaches a `method_policy` record, and a value resting only on defaults still reads as backed. | `req-fedramp-20x-vdr-method-6`. Was an edge to the policy record until v0.8.0, which made the four records super-nodes (George, Q162a). `unobserved_is_likely_exploitable` was removed from `ready()`, the seed and the default table with `fedramp_20x_vdr` v0.6.0 (Q201a). |
| req-stackarmor-vdr-method-writer-6 | Idempotent | Implemented | A second run with nothing changed emits nothing. | |
| req-stackarmor-vdr-method-writer-7 | A Changed Result Is Re-Sent | Implemented | When an input changes the result (a stamp added), the next run re-sends that evaluation with the new values and a new `evaluated_at`, and removes a citation that no longer holds; the others are not sent. | Sole writer of its scheme. |
| req-stackarmor-vdr-method-writer-8 | A Reopened Exposure Is Re-Evaluated | Implemented | An evaluation whose `evaluated_at` is before its exposure's `opened_at` is re-sent with a new `evaluated_at`, even when the result is the same. | `req-fedramp-20x-vdr-method-3` (`opened_at`, vdr spec 329175f). |
| req-stackarmor-vdr-method-writer-9 | Other Schemes And Exposures Are Not Its Business | Implemented | No run writes a `vdr_exposure` or an evaluation of another scheme. | `req-fedramp-20x-vdr-method-4`. |
| req-stackarmor-vdr-method-writer-10 | Registered | Implemented | `ready()` registers the collector as `stackarmor_vdr:stackarmor_eval` and the method as `register_method(scheme="stackarmor", evaluator="stackarmor_vdr", collector=..., documented_defaults=<the three>)`, with no `accepts_evidence`; the collector's run-configuration declaration passes registration's check as configurable. | `req-fedramp-20x-vdr-method-7`. Was not configurable with a seeded configuration until Q145a. `accepts_evidence` was removed with `fedramp_20x_vdr` v0.6.0. |
| req-stackarmor-vdr-method-writer-11 | Fails Rather Than Writes Unbacked | Implemented | With the scheme unregistered to `stackarmor_vdr` or a policy record missing, the run fails and submits nothing. | Explicit over silent. |
| req-stackarmor-vdr-method-writer-12 | Written In Bounded Batches | Implemented | A run's changed evaluations are written as one or more GRIFT documents of one batch each, packed in order, each of at most `CHUNK_ROWS` (2,000) rows (nodes, edges and edge deletions); an evaluation, its `EVALUATES_EXPOSURE` edge and its citations are never split, so one bigger than the bound is a batch alone, and every evaluation appears exactly once. | Field report on v0.7.0: one batch per run exceeded Postgres's lock table. The bound is the one ruled for qualys's chunked write (qualys Q36b). `WORKAROUND(unified-systems-com/tap#1348)`. |
| req-stackarmor-vdr-method-writer-13 | A Removal Rides With Its Evaluation | Implemented | A citation that no longer holds is deleted in the batch that writes its evaluation, so the evaluation and the citations it rests on change in one transaction. | |
| req-stackarmor-vdr-method-writer-14 | Each Batch Its Own Transaction | Implemented | Each batch commits on its own: a refused batch, at validation or while writing, leaves the batches before it on the grid and stops the run, and the next run sends only what is still not current. The summary names the batch count. | One document per batch, because GRIFT validates a whole document before writing; core applies each batch atomically and the run holds no outer transaction. |
| req-stackarmor-vdr-method-writer-15 | Old Edges Are Rewritten Once | Implemented | An evaluation of an open exposure still carrying retired `CITES_METHOD_INPUT` edges is re-sent in the new shape on the next run, with its retired edges deleted in the same batch. An evaluation the run does not rewrite (its exposure closed) has its retired edges deleted in delete-only batches of at most `CHUNK_ROWS`, and is otherwise left as it is. The run after that sends nothing. | George, Q162c: deleting every old-shape edge is allowed. The first v0.8.0 run therefore rewrites every evaluation once. |
| req-stackarmor-vdr-method-writer-16 | Reports Through The Run Report | Implemented | A run that sends closes `complete` / `complete` with no scopes declared (`scopes_declared` `none`), its summary naming what it sent and the counts `sent` and `citations_removed` on the report; a run with the scheme unregistered closes `failed` / `error` with `METHOD_NOT_REGISTERED` among the report's error diagnostics. | Cut over to the run report with tap#1447. |

### Method Configuration
----
RID: `req-stackarmor-vdr-config`

Status: `In Development`

The memo's weights and thresholds are governed parameters: a provider may set its own, with history, and must not change them after seeing a deadline. Stored results and the pages that explain them must agree on which were used. So the method writer takes them from its run configuration (`tap_cares` run configurations, `req-tap-cares-runconfig-schema`), records and cites the configuration on every result, and the Searches default to the same settings. Approved by George, 2026-11-29 (Q145a; Q145b for the citation).

#### Implementation

`StackarmorEvalCollector` declares `CONFIG_SCHEMA_VERSION = 2` and `CONFIG_SCHEMA` (`$id` `https://github.com/unified-systems-com/stackarmor-vdr-tap/schemas/stackarmor_eval.config.v2.json`, form-safe, `additionalProperties: false`), built from `INPUT_SCHEMA`'s defaults so the memo's values are written once:

| setting | type and range | memo default |
| --- | --- | --- |
| `impact_weights` | object `none`, `low`, `high`, each a number in [0, 1] | 0, 0.22, 0.56 |
| `requirement_weights` | object `low`, `medium`, `high`, each a number above 0 | 0.5, 1.0, 1.5 |
| `u1`, `u2`, `theta3` | numbers in (0, 1] | 0.28, 0.56, 0.933 |
| `multi_agency` | 0 or 1: `m` for a program whose stamps state none | 1 |
| `fedramp_class` | `a` to `d`: the class the Searches compute deadlines for | `d` |

**Version 2** removes `epss_irv` and `epss_non_irv` (0.20 and 0.55 by default in version 1): they moved to the run configuration of `fedramp_20x_vdr`'s `kev_epss_exploitability` action (Q201a), and the playground boot records declare them there. The collector ships the step 1→2 in `CONFIG_MIGRATIONS` (`req-tap-cares-runconfig-schema-migration`): it drops the two settings and keeps every other as it is, so core migrates a version 1 configuration as a new revision when a run reads it.

Every setting is required, so a configuration states every value (explicit over silent defaults). The relations between values (`none < low < high`, `low <= medium <= high`, impact high times requirement high at most 1, `u1 < u2 <= D_H`) cannot be written in the form-safe subset; the run checks them with `validate_policy` at start (`req-stackarmor-vdr-search-14`), and settings outside the domain fail the run with `SETTINGS_OUT_OF_DOMAIN` before anything is written.

**Who makes the configuration.** A configurable collector's configurations are an operator's, made in the editor, through the API or by a boot profile `configurations` entry, never by a plugin seed (`req-tap-cares-runconfig-seed-guard-2`, which boot enforces). The plugin therefore ships no run-configuration bundle; an instance that runs the method declares one configuration of `stackarmor_vdr:stackarmor_eval` stating every setting.

**The run.** It reads its settings from its run context (`self.config.settings`) and computes with them, never with the Search literals. The configuration's entity id, history id (the revision the run read) and version come from the same context. Each evaluation's `rationale` ends with `Config <id> rev <history id> v<version>:` and every value used, and each evaluation records the configuration's entity id and version in `run_configuration_id` and `run_configuration_version` (columns, not an edge to the `run_configuration` node, George Q162b). A new revision changes every rationale and another configuration changes the recorded id, so the next run re-sends every evaluation either affects (`req-stackarmor-vdr-method-writer-7`).

**The Searches.** `stackarmor-pain`, `-summary`, `-assets` and `-finding` take each governed input in turn from: the explicit input; else the settings of the method writer's configuration (the one named by the new input `run_configuration_id`, or the only one); else the memo's defaults. A Search never fails for want of a configuration: when none is found, there are several and none is named, the named one is missing, or its settings are incomplete or outside the domain, it uses the memo's defaults and says so in `warnings.memo_defaults`. Every result carries `info.parameters`: `source` (`run_configuration` or `memo`) and, for a configuration, its `id` and `version` (the version names the revision; the Searches read no history table).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-config-1 | Settings Are Declared And Checked | Implemented | The collector's declaration is configurable at version 2; every governed parameter is required with the memo's value as its default; a value of the wrong type or outside its range, an unstated one or an unknown key is refused; settings that pass the schema but break the method's domain fail the run with `SETTINGS_OUT_OF_DOMAIN` and nothing written. | |
| req-stackarmor-vdr-config-2 | The Run Uses Its Settings | Implemented | The written result follows the configuration's settings: a configuration with `multi_agency` 0 gives an unstated program `m` 0 and the level that follows. | |
| req-stackarmor-vdr-config-3 | The Configuration Is Recorded | Implemented | Every evaluation's rationale names the configuration's id, history id and version and every value used, the evaluation records the configuration's id and version in its columns with no edge to the `run_configuration` node, a settings change re-sends every evaluation (even one whose values are unchanged), and a run under another configuration records the other one. | Q145b; an edge per factor until v0.8.0, which made the configuration a super-node (Q162b). |
| req-stackarmor-vdr-config-4 | The Searches Default To It | Implemented | With no input given, the Searches use the method writer's configuration's settings, so a row agrees with the stored evaluation; an explicit input overrides; with none, several unnamed, or a named one missing, they use the memo's defaults, say so in `warnings.memo_defaults`, and do not fail; every result says its `info.parameters` source. | |
| req-stackarmor-vdr-config-5 | No Plugin Seed | Implemented | The plugin ships no run configuration for the collector. | `req-tap-cares-runconfig-seed-guard-2`. |
| req-stackarmor-vdr-config-6 | The EPSS Thresholds Leave | Implemented | `epss_irv` and `epss_non_irv` are not settings at version 2, and a configuration stating one is refused; a version 1 configuration is migrated by the step 1→2, which drops both and keeps every other setting, when a run reads it, and the run computes with the migrated settings. | Q201a. Their values now belong to `kev_epss_exploitability`'s configuration. |

### Method Policy
----
RID: `req-stackarmor-vdr-policy`

Status: `In Development`

A value the method gets from its own default still has to be backed, and inventing an input would be a lie. The default is the method's documented rule, so the plugin seeds the rule as a record and a defaulted value cites it (`req-fedramp-20x-vdr-method-6`).

#### Implementation

Entity type `stackarmor_vdr__method_policy`, `NATURAL_KEY = ("name",)`, default dimensions `{"fedramp.rule": "vdr"}`, icon `method-policy`.

| Field | Meaning |
| --- | --- |
| `name` | Required. Lower-case with underscores. The identity. |
| `factor` | Required. The evaluation factor a value resting on the default backs: `pain`. `likely_exploitable` and `internet_reachable` are still accepted by the schema and unused: the method sets neither from `fedramp_20x_vdr` v0.6.0. |
| `statement` | Required text: the default, as the method states it. |
| `documented_in` | Required text: where it is documented (this spec's requirement, the memo). |

Seeded once by `grift/method-policy.grift.json` (a record edited afterwards is not overwritten), three records:

| `name` | `factor` | Default |
| --- | --- | --- |
| `unclassified_is_high` | `pain` | An unclassified asset is High on C, I and A (`-stamp-3`, `-archetypes-3`). |
| `missing_vector_is_high` | `pain` | A missing or unparseable vector is High impact (`-impact-3`, `-impact-4`). |
| `unstated_agency_flag_is_one` | `pain` | An unstated affected-agency flag is 1 (`-search-4`). |

The weights and thresholds are not policy records: they are the Search input defaults (`req-stackarmor-vdr-search-3`), and a value computed with them cites the inputs it scored, not the parameters.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-policy-1 | Keyed And Checked | Implemented | The node declares `NATURAL_KEY = (name)`; `name`, `factor`, `statement` and `documented_in` are required, a `factor` outside the three is refused and a name that is not lower-case with underscores is refused. | |
| req-stackarmor-vdr-policy-2 | Three Seeded | Implemented | The seed holds exactly the three records above, and a re-seed adds no duplicate. | Four until `fedramp_20x_vdr` v0.6.0, when `unobserved_is_likely_exploitable` left with the method's LEV (Q201a). A grid seeded before keeps that record until it is reloaded; nothing names it. |

### Summary Counts
----
RID: `req-stackarmor-vdr-summary`

Status: `Implemented`

A chart or a card needs counts, and `stackarmor-pain` returns one row per finding and owner. `stackarmor-summary` is the `module` Search runner that counts those rows, using the same computation (`pain_rows`) so the counts can never differ from the rows.

#### Implementation

Inputs: those of `stackarmor-pain` except `entity_id`, `vuln_id` and `max_results`, plus `view` (`by_pain` default, or `assumptions`). It stores nothing.

| View | Rows |
| --- | --- |
| `by_pain` | Five rows, N1 to N5, each with `pain`, `rows` (the count of open-work rows, 0 when none) and `percent` (of all open-work rows to one decimal, null when there are none). A row a ruling settled (`open_work` false) is not counted. |
| `assumptions` | One row: `rows`, `unclassified` (by `classification`), `empty_stamp`, `container_owned`, `host`, `group`, `default`, `archetype`, `override` (by `profile_source`), `assumed_impact`, `assumed_agency`, `stamped_agency` and `settled` (rows whose `open_work` is false). |

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-summary-1 | Counts Match The Rows | Implemented | The `by_pain` counts sum to the number of open-work `stackarmor-pain` rows for the same inputs, and every N-level is listed, with 0 where none. | Open work from SAV-5 (`-5`); with no ruling every row is open work. |
| req-stackarmor-vdr-summary-2 | Assumptions Are Counted | Implemented | The `assumptions` row counts rows by `profile_source` and by `classification`, rows whose `impact_source` is `assumed`, and rows whose `multi_agency_source` is `assumed` and `stamp`, from the same rows. | |
| req-stackarmor-vdr-summary-3 | Registered | Implemented | The runner is registered as `tap_plugin.stackarmor_vdr.searches.pain:stackarmor-summary` and writes nothing. | |
| req-stackarmor-vdr-summary-4 | Bad Input Refused | Implemented | An unknown input or a `view` other than the two is refused with a `ValueError` naming it. | |
| req-stackarmor-vdr-summary-5 | Settled Rows Are Not Open Work | Implemented | A row a ruling settled is left out of the `by_pain` counts and counted in the `assumptions` row's `settled`. | SAV-5 (stackarmor-vdr-tap#65). George, 2026-12-10, via atc2: "go ahead and have the mop-up tasks worked on by the appropriate sessions and push plugins when ready." |

### Trace
----
RID: `req-stackarmor-vdr-trace`

Status: `Implemented`

A page that explains the method wants to show the objects the score was computed from, not only the numbers. `stackarmor-trace` returns them as a graph envelope (`nodes` and `edges`, no rows) so a graph panel can draw it.

#### Implementation

Inputs: `entity_id` (required, a finding) and `scheme` (default `stackarmor`). It uses the base's reach to name the owner, the container and the programs, then returns those nodes, the finding's vulnerability and component, each program's `RUNS_PACKAGE` roots, the stamps of the scheme that point at the programs and the archetypes they name, with every live edge among them. It stores nothing. A component's route to a program is drawn only as far as the grid's own edges between these objects go.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-trace-1 | The Objects Behind The Score | Implemented | The result holds the finding, its vulnerability, the component, the owner and container, the programs, their stamps and the archetypes the stamps name, and the edges among them. | |
| req-stackarmor-vdr-trace-2 | One Scheme | Implemented | Only stamps of the input `scheme` are shown. | |
| req-stackarmor-vdr-trace-3 | No Owner Is Said | Implemented | A finding the grid ties to no owner returns the finding alone and a `no_owner` warning. | |
| req-stackarmor-vdr-trace-4 | Bad Input Refused | Implemented | A missing or non-string `entity_id` and an unknown input are refused with a `ValueError` naming the input. | |
| req-stackarmor-vdr-trace-5 | Registered, Read Only | Implemented | The runner is registered as `tap_plugin.stackarmor_vdr.searches.pain:stackarmor-trace` and writes nothing. | |

### The Prose Panel
----
RID: `req-stackarmor-vdr-panel-prose`

Status: `Implemented`

A page that explains the method wants the explanation set as prose, not as a pre-wrapped block of text. `stackarmor_prose` is a panel type that takes only config: it runs no Search and reads no node, so a page can mount it with nothing but text.

#### Implementation

`tap_plugin/stackarmor_vdr/panels/prose.py` defines `StackarmorProsePanelType` (slug `stackarmor_prose`, view `stackarmor_vdr/panels/prose.html`, css `stackarmor_vdr/css/prose.css`), registered in `apps.py` `ready()` on `tap_web.registry.panel_type_registry`; the manifest has no panel field in v0 (`req-tap-plugin-manifest-v0-nongoals-2`). The module imports no Django: the text is parsed into plain strings and the template renders them with autoescaping, so no markup in the text is ever run. An instance is a `panel` node whose `view` is `stackarmor_vdr/panels/prose.html` and whose `config` is `{"text": ..., "variant": ..., "hide_header": ...}` (`PROSE_PANEL_CONFIG_SCHEMA`: every property described, unknown keys refused, `text` required).

| Variant | Text is read as | Set as |
| --- | --- | --- |
| `plain` (default) | Blank-line-separated blocks, each a paragraph that keeps its lines. | Sans paragraphs on a tinted card. |
| `method` | Blocks as above; the first is the lead. A line `Label: text` (label at most 40 characters) has the label run in as a small head; an unlabelled line holding ` = ` is a formula, and a block of formulas is set in a monospace inset. | A serif, magazine-style card with a lead, a line length of at most 46rem and one accent rule. |
| `steps` | Lines `1. Title: description`, `2) Title: description` or `- Title: description` are the steps (the numbering is counted, not read); text before the first step is an intro and text after the last is a note. With no such line every blank-line-separated block is a step. A step with no `Title:` shows its description alone. | A numbered vertical stepper: badges on a connecting line, a title line and a description. |

Every colour is a theme token (`rgb(var(--tap-...))` from `tap_web/static/tap_web/css/theme.css`), which the theme redefines for dark, so the stylesheet has no literal colour and needs no dark block (`req-web-theme-scope`). The wording is the config's: the panel never edits, reorders or drops text; whitespace, a step's leading number or dash and the colon after a step's title are the only characters it does not show.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-panel-prose-1 | Registered With A Described Config | Implemented | The panel type is registered under `stackarmor_prose` in `apps.py`, and its config schema describes every property, requires `text` and refuses unknown keys. | |
| req-stackarmor-vdr-panel-prose-2 | Variants Are An Allowlist | Implemented | `variant` accepts `plain`, `method` and `steps`; any other value is refused, and a config with no `variant` renders as `plain`. | |
| req-stackarmor-vdr-panel-prose-3 | Text Is Escaped | Implemented | `<script>` and other markup in the text renders as text in every variant, and the template uses no `safe` filter or `autoescape off`. | |
| req-stackarmor-vdr-panel-prose-4 | The Steps Are Parsed | Implemented | Numbered and dash lines become ordered steps with a title where one is given, a step without a title keeps its whole text, an intro and a note are kept apart from the steps, and a text with no step lines becomes one step per block. | |
| req-stackarmor-vdr-panel-prose-5 | The Method Is Parsed | Implemented | The first block is the lead, a labelled line gives its label and text, and a block of unlabelled ` = ` lines is a formula. | |
| req-stackarmor-vdr-panel-prose-6 | Every Word Survives | Implemented | The words of the text, in order, are the words rendered in every variant, with only a step's leading number or dash and the colon after its title left out. | |
| req-stackarmor-vdr-panel-prose-7 | Theme Tokens Only | Implemented | The stylesheet holds no hex or rgb literal and reads every colour from `--tap-*` tokens. | Both themes were checked by screenshot on 2026-10-22. |
| req-stackarmor-vdr-panel-prose-8 | Bad Config Is Shown, Not Raised | Implemented | An invalid config renders a visible message and raises nothing, so one bad panel does not take the page down. | |

### Finding Walk-Through
----
RID: `req-stackarmor-vdr-finding`

Status: `In Development`

The basic unit of the method is one vulnerability on one component under one owner: vulnerability X in library Y as used by program Z. `stackarmor-pain` already returns exactly that grain, one row for each finding, component and owner (a row's container is part of it). `stackarmor-finding` explains one such row: how each number came from the one before it, so a reader meets the method in the context of a real vulnerability. Ruled by George, 2026-10-26 (the unit is finding, component and owner; container rows are linkable; StackArmor only). A row with no owner (owner kind `none`, the common case on a new deployment before programs are stamped) is a row like any other and is walked through too: its values rest on documented defaults, and the walk-through is where a reader sees which.

#### Implementation

Inputs: `finding_id` (required), and the row named one of two ways, never both: `row_key` (the `stackarmor-pain` row's own, which reaches every row, one with no owner included), or `component_id` and `owner_id` with an optional `container_id` (it tells apart one owner reached through two containers), which reaches a row that has an owner; the `scheme` of `stackarmor-pain`, and the same scoring parameters with the same defaults, taken from the one `INPUT_SCHEMA`. The runner runs the same computation as `stackarmor-pain` (`pain_rows`) for that finding, keeps the one row whose key matches, and builds the walk-through from that row, so every number it shows is the row's own and is never recomputed by a second routine. It adds, from the same reads, what the row does not carry: the programs behind a container owner and which of them set each requirement, the per-dimension products, the thresholds, and the raw vector and observations. It writes nothing and stores nothing.

The result has two kinds of row, told apart by `kind`:

- `breakdown`: one row per field, in order, with `key`, `label`, `value` (the human text), `assumed` (true when the value rests on a default, a missing input or an unclassified owner) and `step` (the number of the step that explains it). The fields are the PAIN level, the word, U, S, the affected-agency flag, the profile and its source, impact (C, I, A), likely exploitable, the exposure column, and the deadline allowance.
- `step`: one row per step, in order, with `step`, `title`, `summary` (the pithy sentence or two), `detail` (the longer text, shown on request), `inputs` and `results` (each a list of `{label, value, assumed}`), and `anchor`. A step's `inputs` repeat the `results` of the steps it reads, so the values carry down the page.

The steps, with what each shows:

| # | Step | Inputs | Results |
| --- | --- | --- | --- |
| 1 | The Finding | the finding, its vulnerability (CVE, title, KEV, EPSS), the component (type, name, version) | the finding on the component |
| 2 | The Owner | the owner, its kind, the container; for a container, the programs behind it | the owner the profile is read from |
| 3 | The Profile | the stamp or archetype, per program for a container, with the origin of each of CR, IR and AR | CR, IR, AR and the profile source |
| 4 | The Impact | the CVSS vector and version | C, I and A and the impact source |
| 5 | The Products | each impact weight and the requirement weight of its dimension | one product per dimension |
| 6 | The Score | the products, D_H | U and S |
| 7 | The Word | U, S, u1, u2, theta3 | Minimal, Narrow, Disruptive or Debilitating, and the bound that decided it |
| 8 | The Agency Flag | the stamps' `multi_agency`, the input default | m and whether it was stamped or assumed |
| 9 | The PAIN Level | the word and m | N1 to N5 |
| 10 | Likely Exploitable | KEV and EPSS, and the analyzers, level and record ids that decided LEV and IRV, or "no record" | LEV, reachability and the exposure column |
| 11 | The Deadline | the class, the PAIN level, the column | the allowance in hours; for a row a ruling settled, none, with the ruling and the exception's kind |
| 12 | What Is Assumed | every step's assumed values | the list of assumptions, the uncapped note and the local choices |

The `summary` of all twelve steps together holds at most 550 words, which is one printed page: a step's summary is at most two sentences and 45 words. Everything longer is the step's `detail`. The wording is a constant of the plugin, versioned with it, filled with the row's own values; it names no one and quotes nothing it cannot source: each step's detail cites the memo section it follows and the local choice where the plugin departs from the memo (`req-stackarmor-vdr-nongoals`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-finding-1 | One Row Is The Subject | Implemented | The runner returns the walk-through of the one `stackarmor-pain` row whose `finding_id`, `component_id`, `owner_id` and, when given, `container_id` match the inputs, for a program owner and for a container owner alike. | The grain of the method. |
| req-stackarmor-vdr-finding-2 | The Same Numbers As The Row | Implemented | Every figure in the breakdown and the steps equals the field of that `stackarmor-pain` row under the same inputs, and the runner holds no second scoring routine. | One computation (`req-stackarmor-vdr-search-2`). |
| req-stackarmor-vdr-finding-3 | Values Carry Down | Implemented | Each step's `inputs` are the `results` of the steps it reads, so no value first appears in a step without having been a result above it or a stated input. | Reads like working an equation. |
| req-stackarmor-vdr-finding-4 | A Container Shows Its Programs | Implemented | For a container owner, step 3 lists the programs behind it with each one's stamp or archetype and names, per requirement, the program whose level was taken. | `profile_source` `container`. |
| req-stackarmor-vdr-finding-5 | Assumed Is Marked | Implemented | A value that rests on an unclassified owner, an assumed impact, an assumed agency flag or a LEV or IRV no record decided has `assumed` true in its breakdown row and its step, and step 12 lists each one; a result that assumes nothing says so. | Missing data is not evidence. |
| req-stackarmor-vdr-finding-6 | Every Breakdown Field Has A Step | Implemented | Each breakdown row's `step` names a step that exists, and the two lists are in the order of the steps. | |
| req-stackarmor-vdr-finding-7 | One Page Of Summaries | Implemented | The twelve `summary` texts total at most 550 words and none exceeds two sentences or 45 words. | If it cannot be said on one page it is not understood. |
| req-stackarmor-vdr-finding-8 | Detail On Request | Implemented | Every step carries a `detail` text longer than its `summary`, which cites the memo section followed and names any local choice. | Local choices: `req-stackarmor-vdr-nongoals`. |
| req-stackarmor-vdr-finding-9 | The Row Is Not Found | Implemented | A key that matches no row returns no rows and a `not_found` warning; a missing required input or an unknown one is refused with a `ValueError` naming it. | As `req-stackarmor-vdr-trace-4`. |
| req-stackarmor-vdr-finding-10 | Registered, Read Only | Implemented | The runner is registered as `tap_plugin.stackarmor_vdr.searches.finding:stackarmor-finding`, writes nothing, and takes its parameter defaults from the one `INPUT_SCHEMA`. | |
| req-stackarmor-vdr-finding-11 | Memo Examples Walk Through | In Development | The five worked examples of the memo, run through the runner, give steps whose U, S, word and N-level are the memo's printed values. | The same five as `req-stackarmor-vdr-score`. |
| req-stackarmor-vdr-finding-12 | Every Row Can Be Reached | Implemented | Every `stackarmor-pain` row carries a `row_key` that is never empty, and `finding_id` with that `row_key` returns that row's walk-through, a row with no owner included; `row_key` given with `component_id`, `owner_id` or `container_id` is refused. | A row with no owner has no `owner_id`, so a page row link built from `{owner_id}` has nothing to fill; one built from `{finding_id}` and `{row_key}` reaches every row. |
| req-stackarmor-vdr-finding-13 | No Owner Is Said Plainly | Implemented | For a row with no owner, steps 1 and 2 say the grid ties the component to no owner, no step names a missing owner as `None`, step 3's summary rates no owner and names no container, and step 3 gives the profile source `default`, assumed. | Its values rest on defaults; the words say so. Step 2's detail explains every kind of owner, a container included, as background for any row. |
| req-stackarmor-vdr-finding-14 | A Settled Row Says Why It Has No Deadline | Implemented | For a row a ruling settled (`req-stackarmor-vdr-search-18`), step 11's summary names the ruling and the exception's kind and says no remediation deadline applies, and the deadline breakdown reads `none (ruled <ruling>)`, never "carries no timeframe". | SAV-5 (stackarmor-vdr-tap#65). Same go as `req-stackarmor-vdr-search-18`. |
| req-stackarmor-vdr-finding-15 | No Owner Is Explained | Implemented | For a row with no owner and no programs, step 2 says why in words from the base's reason (for `carrier_not_followed`, that the scanner carried the finding on its own host record, usually a host with no software inventory); an unknown reason is shown as the reach reports it, and a row with no reason adds nothing. | SAV-6. |
| req-stackarmor-vdr-finding-16 | Vendor Statements Are Cited | Implemented | For a row with vendor statements, step 1's detail names each (who says what, and why when given) and says a statement is a claim that changes nothing below; each is an input of step 1. The summaries, the breakdown and every later step are the same as without them. | Q39a, Q39f. |
| req-stackarmor-vdr-finding-17 | The Records Behind LEV And IRV Are Shown | Implemented | Step 10's inputs name, for LEV and for IRV, the analyzers and level of the deciding records and their ids, marked not assumed; with no record they read `no record`, assumed. | Q201a, `req-stackarmor-vdr-search-20`. |

### The Finding Panel
----
RID: `req-stackarmor-vdr-panel-finding`

Status: `In Development`

`stackarmor_finding` draws the result of `stackarmor-finding` for a page: the breakdown a person reads first, and below it the walk-through. Like `stackarmor_prose` it is a panel type of this plugin, so the plugin stays self-contained and a page mounts it with config alone.

#### Implementation

`tap_plugin/stackarmor_vdr/panels/finding.py` defines `StackarmorFindingPanelType` (slug `stackarmor_finding`, view `stackarmor_vdr/panels/finding.html`, css `stackarmor_vdr/css/finding.css`, no JavaScript), registered in `apps.py` `ready()`. Its config holds `part` (`breakdown` or `walkthrough`, required). The panel runs the one Search the panel node is linked to by `USES_SEARCH`, with the page's query parameters (`finding_id`, `component_id`, `owner_id`, `container_id`) passed as inputs, once per render, and writes nothing. A page mounts the panel twice, once for each part, so a layout can place the breakdown above the walk-through.

- **Breakdown:** one line per field, the label at the left and the value at the right, set as plain lines and never as a table. Each value is a link to `#step-<n>`, the step that explains it; an assumed value carries a visible mark and the word, never colour alone.
- **Walk-through:** one band per step. The left column holds the step's number, title and `summary`, then a closed `details` element holding the `detail`. The right column holds the step's `inputs` and then its `results`, each as label and value, the results set apart from the inputs, so that reading down the right column follows the arithmetic from the finding to the deadline.
- The text is the Search's, rendered through Django autoescaping with no `safe` filter; the panel computes nothing.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-panel-finding-1 | Registered With A Described Config | Implemented | The panel type is registered under `stackarmor_finding`, its config schema describes every property, requires `part`, allows only `breakdown` and `walkthrough`, and refuses unknown keys. | As `req-stackarmor-vdr-panel-prose-1`. |
| req-stackarmor-vdr-panel-finding-2 | One Line To A Field | Implemented | The breakdown renders one line for each `breakdown` row, label and value, in the Search's order, and holds no `table` element. | |
| req-stackarmor-vdr-panel-finding-3 | Values Jump To Their Step | Implemented | Each breakdown value is a link whose target is the element of the step it names, and every such element exists once on the page, in the walk-through part. | Same-document anchors; no script. |
| req-stackarmor-vdr-panel-finding-4 | Two Columns | In Development | Each step renders its description in a left column and its inputs and results in a right column, the steps in order down the page; at a narrow width the right column follows the left. | |
| req-stackarmor-vdr-panel-finding-5 | Detail Is Expandable | Implemented | Each step holds one closed native `details` element carrying the step's `detail`, and the summaries stay visible with every `details` closed. | No script. |
| req-stackarmor-vdr-panel-finding-6 | Assumed Is Marked In Words | Implemented | An assumed value is marked with the word `assumed` beside it in the breakdown and in the step, not by colour alone. | |
| req-stackarmor-vdr-panel-finding-7 | Text Is Escaped | Implemented | Markup in any field renders as text, and the template uses no `safe` filter or `autoescape off`. | |
| req-stackarmor-vdr-panel-finding-8 | The Panel Does No Arithmetic | Implemented | Every figure shown is a field of the Search result, formatted only; the panel and its template compute none. | |
| req-stackarmor-vdr-panel-finding-9 | Not Found And Failure Are Shown | Implemented | A Search that fails or finds no row renders a visible message naming which, and raises nothing. | As `req-stackarmor-vdr-panel-prose-8`. |
| req-stackarmor-vdr-panel-finding-10 | Theme Tokens Only | Implemented | The stylesheet holds no hex or rgb literal and reads every colour from `--tap-*` tokens. | |
| req-stackarmor-vdr-panel-finding-11 | Prints On A Page | In Development | A `@media print` block sets the walk-through on portrait pages without splitting a step. | Checked in a print preview. |

#### Consumer

The plugin ships no page (`req-stackarmor-vdr-nongoals`). An instance builds the page: a route taking `finding_id`, `component_id`, `owner_id` and `container_id`, the two panels, one `USES_SEARCH` edge from each to `stackarmor-finding`, and a `row_url_template` on the StackArmor table that sends every row, program-owned or container-owned, to it. The playground's spec carries that page's requirements.

### The HTML Panel
----
RID: `req-stackarmor-vdr-panel-html`

Status: `In Development`

A page sometimes wants rich text that no existing panel sets well: a styled explanation, a callout, a small table, a figure with a caption. When the markup comes from the grid, it comes from data somebody wrote or something collected, so it is untrusted however it got there. `stackarmor_html` shows such markup with the look of the plugin and the guarantee that it cannot run script, load anything from elsewhere, send anything anywhere or change how the rest of the page looks. Requested by George, 2026-10-27.

#### Threat Model

The HTML is attacker-influenced: a node field that a collector filled from a scanner or an advisory, a Search row, or a config string that anyone with edit access to the panel can change. What it must not be able to do:

| Threat | Example | Closed by |
| --- | --- | --- |
| Script execution | `<script>`, `onerror=`, `javascript:` URLs, `<svg onload>` | Tags and attributes outside an allowlist are dropped; only `http`, `https` and `mailto` URL schemes pass; no SVG or MathML. |
| Mutation XSS | Markup that is safe to the sanitizer and unsafe once the browser re-parses it | A maintained sanitizer built on a browser-grade HTML5 parser, no SVG, MathML or `template`, and the output checked by a second parser. |
| Loading from elsewhere | `<img src=https://x/pixel>`, CSS `url()`, `<link>`, `<iframe>` | No external resource: `img` may point only at this site; no `style`, `link`, `iframe`, `object`, `embed`, `audio` or `video`. |
| Sending data out | `<form action=https://x>`, `<meta http-equiv=refresh>`, `<a ping>` | No `form`, `input`, `button`, `meta` or `base`; no `ping`. |
| Restyling or covering the page | `style="position:fixed;inset:0"`, a fake sign-in box over the real page | No `style` attribute and no `<style>`; `class` limited to a fixed list the plugin styles; the panel's own CSS contains the content to its box. |
| Name collisions | `<a id=config>`, `name=location` shadowing a script's globals | No `id`, `name` or `form` attribute passes. |
| Tab-napping | `target=_blank` without `rel` | No `target`; every link gets `rel="noopener noreferrer nofollow"`. |
| Resource exhaustion | A very large or deeply nested document | A size limit, an element limit and a depth limit, each refusing the whole document. |
| A bypass that comes back | A sanitizer fix that never reaches stored content | Cleaning is done on every render, never once on write, so a fixed sanitizer fixes what is already stored. |

#### Implementation

`tap_plugin/stackarmor_vdr/htmlsafe.py` holds the cleaning and imports no Django: `clean(html, *, max_bytes, max_elements, max_depth)` returns the cleaned markup and the number of things it removed, or raises `HtmlRefused` for an over-limit document. `tap_plugin/stackarmor_vdr/panels/html_panel.py` defines `StackarmorHtmlPanelType` (slug `stackarmor_html`, view `stackarmor_vdr/panels/html.html`, css `stackarmor_vdr/css/html.css`, no JavaScript), registered in `apps.py` `ready()`.

- **Source.** The config names exactly one of `html` (a string written in the panel's config) or `field` (the row field of the panel's one linked Search that holds the markup, with an optional `row` index, default 0). The Search is run once per render with the page's query parameters, as `stackarmor_finding` does. Both sources are cleaned the same way: where the markup came from earns it no trust.
- **The cleaning.** An allowlist, not a blocklist, built from a closed vocabulary of named features (the table below). A panel chooses which features it uses; it can only narrow the vocabulary and can never name a tag, attribute or scheme that is not in it. Everything not allowed is dropped; the content of `script`, `style`, `iframe`, `object`, `embed`, `noscript`, `template`, `svg`, `math`, `select`, `textarea`, `form` and similar tags is dropped with the tag. Comments, processing instructions and doctype are dropped. No tag has `id`, `name`, `form`, `style`, `target`, an event handler, `srcset` or `ping`. `lang` and `dir` are allowed on any allowed tag.
- **Per-panel features.** The panel config may carry: `features` (default every feature but `images`; `text` is always on), `classes` (a subset of the ten, default all), `link_schemes` (a subset of `http`, `https`, `mailto`, default all), `link_hosts` (host names an `http` or `https` link may point at, default any), `image_prefixes` (path prefixes on this site an image may come from, default `/static/`) and `max_bytes` (at most 262144, default 65536). A value outside its vocabulary makes the config invalid, which the panel shows and does not render. A page can therefore give a free-text panel only paragraphs and links, a report panel tables and headings, and a figure panel images from one folder, each by data.
- **The second check.** After the library cleans, the output is read again by the standard library's HTML parser and every tag, attribute and URL is checked against the same policy; anything outside it, a comment, or an unbalanced tree refuses the document. The element count and depth limits (2000 and 20) are measured on this read. A bug in the library that let something through is stopped here.
- **The one trusted step.** The cleaned string is marked safe in exactly one place, the panel's context builder, and nowhere else in the plugin; the template prints that one variable and every other variable with Django's autoescaping.
- **Fails closed.** If cleaning raises, the library is missing or the document is over a limit, the panel shows a message saying so and no content; it never falls back to the raw markup or to the markup as text.
- **Styling.** The panel's stylesheet scopes every rule under `.tap-panel--sa-html`, sets the typography for the allowed tags and the ten classes from theme tokens only (no colour literals), contains its content (`overflow` clipped, `contain: content`), and has a print block. It needs no inline style and no script, so it works under a Content Security Policy that forbids `unsafe-inline`.
- **Dependency.** The sanitizer is a library, not code written here: `nh3`, the Python bindings for Rust's `ammonia` (built on the `html5ever` HTML5 parser). Approved by George, 2026-10-29 ("i'm okay adding another include"; the content is any structured text the grid holds, so cleaning markup, not rendering blocks, is the route). The comparison is under Sanitizer Decision below.
- **Reading is the Search's.** The panel adds no access of its own; what a viewer can see through it is what the linked Search returns to them.

#### Features

| `feature` | Tags | Attributes |
| --- | --- | --- |
| `text` | `p`, `br`, `strong`, `em`, `b`, `i`, `u`, `s`, `sub`, `sup`, `span`, `div` | |
| `headings` | `h2`, `h3`, `h4` | |
| `lists` | `ul`, `ol`, `li`, `dl`, `dt`, `dd` | |
| `tables` | `table`, `thead`, `tbody`, `tfoot`, `tr`, `th`, `td`, `caption` | `th`: `colspan`, `rowspan`, `scope`; `td`: `colspan`, `rowspan` |
| `code` | `code`, `pre`, `kbd` | |
| `quotes` | `blockquote`, `hr` | |
| `figures` | `figure`, `figcaption` | |
| `disclosure` | `details`, `summary` | |
| `links` | `a` | `a`: `href`, `title` |
| `images` | `img` | `img`: `src`, `alt`, `width`, `height`, `title` |

The ten classes are `sa-lead`, `sa-muted`, `sa-callout`, `sa-callout-note`, `sa-callout-warning`, `sa-columns`, `sa-badge`, `sa-figure`, `sa-table` and `sa-quote`. A link may point at a path on this site, a `#fragment`, or an `http`, `https` or `mailto` URL, with no whitespace, control character or backslash in it; an image may come only from a path on this site under an allowed prefix. Widths, heights and spans are digits only.

#### Sanitizer Decision

Checked 2026-10-29 from the package index, the projects' repositories and the OSV advisory database, not from memory.

| Axis | `nh3` 0.3.7 (chosen) | `bleach` 6.4.0 | `lxml-html-clean` 0.4.6 | `html-sanitizer` 2.7.0 |
| --- | --- | --- | --- | --- |
| Model and parser | Allowlist; Rust `ammonia` 4.1.4 on `html5ever`, a browser-grade HTML5 parser | Allowlist; pure Python on `html5lib` | Blocklist cleaner on `libxml2` (an HTML4 parser) | Allowlist on `lxml` and `lxml-html-clean` |
| Status | Released 2026-08-23; repository pushed 2026-10-27, 404 stars, 7 open issues, not archived | Package classifier `Development Status :: 7 - Inactive`; called deprecated by the `nh3` README (its own README was not found to say so) | Active (2026-10-26) | Stable (2026-10-25) |
| Security fitness | The sanitizer the lxml cleaner's own README names as the alternative for security-sensitive use | Deprecated | Its README: "not considered appropriate for security sensitive environments" | Inherits that cleaner |
| Advisories | None against `nh3`; 15 against `ammonia` since 2019, six in 2026 (SVG/MathML mutation XSS, `animate`/`set` tags, CSS `url()`), each fixed in a later `ammonia` release | 13 recorded | Not queried | 2 recorded |
| Dependencies | None | `webencodings` | `lxml` | `beautifulsoup4`, `lxml`, `lxml-html-clean` |
| Wheels for Python 3.14 | `cp38-abi3` wheels for Linux x86-64 and aarch64, glibc and musl, macOS, Windows; sdist 25 KB | Pure Python | Needs `lxml` build | Needs `lxml` build |
| Licence, cryptography | MIT; the package has no cryptography or network code (not independently audited here) | Apache-2.0 | BSD-3-Clause | BSD-3-Clause |
| Distribution identity | `nh3` on PyPI, author `messense`, source link `github.com/messense/nh3`, which is the repository checked | | | |

Two findings shape how it is used, not whether. First, the 2026 `ammonia` advisories are in SVG, MathML and CSS handling, the three things this panel never allows (no `svg`, `math`, `style` element or `style` attribute), so the allowlist avoids the code they fixed; this is a reason for the narrow allowlist, not a reason to trust the library. Second, `nh3` 0.3.7 bundles `ammonia` 4.1.4, and `ammonia` 4.1.8 and 4.2.4 (2026-10-17) fix RUSTSEC-2026-0373 (CSS `url()` matching), which needs a `style` attribute to be exploitable and so does not reach this panel; the plugin pins `nh3>=0.3.7` and takes later releases as they appear, and a Renovate or equivalent update is the control for the next advisory. Not verified: whether the `nh3` release is built with an attested, trusted-publishing workflow. The comparison is to be repeated when `nh3` gains a release, when a second consumer of a sanitizer appears, or when an advisory names a release in use.

**Meant for the core.** Nothing in `htmlsafe.py`, `panels/html_panel.py` or the template names the StackArmor method, and the panel reads a Search only through the shared helper, so the module can move to `tap_web` as a standard panel unchanged except for its slug, its stylesheet prefix and the class names (George, 2026-10-30). Until then it lives here.

Not in v0, and why: a sandboxed `iframe` mode (the strongest isolation, but it cannot inherit the theme or link to the page's anchors); Markdown input; `style` through a vetted property list; and any write path. They are Backlog if wanted.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-panel-html-1 | Registered With A Described Config | Implemented | The panel type is registered under `stackarmor_html`; its config schema describes every property, requires exactly one of `html` and `field`, refuses unknown keys, and bounds `html` to the size limit. | As `req-stackarmor-vdr-panel-prose-1`. |
| req-stackarmor-vdr-panel-html-2 | Allowlist Only | Implemented | Every tag in the output is in the tag allowlist and every attribute is allowed on its tag; the test parses the output with a second, independent parser and walks every element. | A check that does not trust the cleaner it checks. |
| req-stackarmor-vdr-panel-html-3 | Script Cannot Run | Implemented | The published XSS evasion corpus (OWASP filter-evasion vectors), a set of event-handler, `javascript:`, `data:` and `vbscript:` URL vectors, and SVG and MathML vectors, run through the panel, leave no `script` element, no `on*` attribute and no URL with a scheme outside `http`, `https` and `mailto`. | The corpus is a test fixture with its source named. |
| req-stackarmor-vdr-panel-html-4 | Mutation Vectors | Implemented | A set of known mutation-XSS payloads (nested `noscript`, `style` and `select`, namespace confusion, `<math>` and `<svg>` breakouts) is cleaned to the same output when the output is cleaned again. | Idempotence: `clean(clean(x)) == clean(x)`. |
| req-stackarmor-vdr-panel-html-5 | Nothing Is Fetched | Implemented | No output element has a `src` or `href` that points off this site except an `a` `href` to `http`, `https` or `mailto`; there is no `style`, `link`, `iframe`, `object`, `embed`, `form`, `meta` or `base`, and no `ping`. | Beacons and exfiltration. |
| req-stackarmor-vdr-panel-html-6 | Links Are Safe | Implemented | Every `a` in the output has `rel="noopener noreferrer nofollow"` and no `target`. | |
| req-stackarmor-vdr-panel-html-7 | No Names | Implemented | No output element has `id`, `name` or `form`. | DOM clobbering. |
| req-stackarmor-vdr-panel-html-8 | Classes Are The Plugin's | Implemented | Only the ten listed classes survive, and a class outside them is removed without removing its element. | |
| req-stackarmor-vdr-panel-html-9 | Limits Refuse | Implemented | A document over the byte, element or depth limit raises `HtmlRefused` and the panel shows a message and no content. | A depth bomb must not reach the browser or exhaust the parser. |
| req-stackarmor-vdr-panel-html-10 | Cleaned Every Render | Implemented | The panel cleans the markup each time it renders and stores nothing cleaned; a fixture whose cleaner is changed between two renders shows the second cleaner's output. | |
| req-stackarmor-vdr-panel-html-11 | Fails Closed | Implemented | When the cleaner raises, or the library cannot be imported, the panel renders a visible message and no content, and neither the raw markup nor an escaped copy of it appears. | |
| req-stackarmor-vdr-panel-html-12 | One Trusted Step | Implemented | The plugin contains exactly one `mark_safe`, in the panel's context builder, applied to the cleaner's output; the templates use no `safe` filter and no `autoescape off`. | A grep test. |
| req-stackarmor-vdr-panel-html-13 | The Same From Both Sources | Implemented | The same markup given as the `html` config string and as the `field` of a linked Search's row yields identical output. | The source earns no trust. |
| req-stackarmor-vdr-panel-html-14 | Failures Of The Search | Implemented | A Search that fails, or a row or field that is missing or not text, renders a visible message and raises nothing; the error text is logged by class only. | As `req-stackarmor-vdr-panel-finding-9`. |
| req-stackarmor-vdr-panel-html-15 | Needs No Script Or Inline Style | Implemented | The template holds no `script` element and no `style` attribute or element, and the stylesheet is the only style source, so the panel works under a policy that forbids `unsafe-inline`. | |
| req-stackarmor-vdr-panel-html-16 | Theme Tokens Only | Implemented | The stylesheet holds no hex or rgb literal, scopes every rule under `.tap-panel--sa-html`, and has a print block. | As `req-stackarmor-vdr-panel-prose-7`. |
| req-stackarmor-vdr-panel-html-19 | Features Narrow Per Panel | Implemented | A panel's `features`, `classes`, `link_schemes`, `link_hosts` and `image_prefixes` narrow what is allowed: a feature that is off has its tags stripped and its text kept, images are off unless asked for, and a name outside the vocabulary or a value past a ceiling makes the config invalid. | The vocabulary is the ceiling; no config can reach a forbidden tag. |
| req-stackarmor-vdr-panel-html-20 | The Second Check Stops The Library | Implemented | When the library's output contains anything outside the policy, the document is refused instead of shown. | A test replaces the library's result with markup that breaks the policy. |
| req-stackarmor-vdr-panel-html-17 | The Dependency Is Recorded | In Development | `nh3` is in `pyproject` with a lower bound of 0.3.7 and no upper pin below the next major, the manifest's FIPS posture stays `compatible` with a note on the dependency, and the Sanitizer Decision above is kept current. | Approved by George, 2026-10-29. |
| req-stackarmor-vdr-panel-html-18 | No Style Reaches The Cleaner's Allowlist | Implemented | The cleaner is configured with no `style` attribute, no `style` element and no `svg` or `math` element, and a test asserts the configured allowlist equals the one in this spec, so a library default cannot widen it. | The 2026 advisories are all in those features. |

### Opt-In Pages Bundle
----
RID: `req-stackarmor-vdr-pages`

Status: `Implemented`

George, Q209 ("yes to all"), 2026-12-17: ship an opt-in GRIFT bundle of the plugin's own Search records and a minimal page with its finding panel, which a product's boot record turns on. Nothing is seeded unless the bundle is named.

#### Implementation

The `[grift]` bundle `pages` (`grift/pages.grift.json`, one batch with a fixed id) holds one `module` Search record per runner the manifest registers (`stackarmor-pain`, `stackarmor-summary`, `stackarmor-assets`, `stackarmor-trace` and `stackarmor-finding`), and the page `/stackarmor/finding`: a breakdown panel and a walk-through panel of the plugin's finding panel type, each reading the finding Search by `USES_SEARCH`. No Search record defaults a run configuration or a class: those belong to the instance, so the page passes them in its query string with the finding and the exposure. A `seed-plugin` step with no `bundle` imports every bundle of a plugin, so a boot record that seeds this plugin names each bundle it wants. The plugin's own CI record names all three, `pages` included, so CI proves the bundle imports. The playground's demo and codespace records named their bundles first (rampart-20x-playground-tap PR #213), so this bundle reaches no record that does not ask for it.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-stackarmor-vdr-pages-1 | Imports And Names Only Its Runners | Implemented | The bundle imports through GRIFT; its Search records name exactly the runners the manifest registers; its panels are the plugin's finding panel. | George, Q209b. |
| req-stackarmor-vdr-pages-2 | Opt-In | Implemented | The plugin's CI record seeds the plugin only by named bundles, so no record seeds `pages` without naming it. | |

### v0 Non-Goals
----
RID: `req-stackarmor-vdr-nongoals`

Status: `Implemented`

This version does not:

- store an owner or a profile, or any intermediate of the score: only the end result is written, as the base's evaluation (`req-stackarmor-vdr-method-writer`; the Searches store nothing, `req-stackarmor-vdr-search-5`);
- decide which asset a finding belongs to, or compute reachability or likely exploitability: all three are the base's;
- implement the memo's intended-use ceiling, mitigation ladder, per-asset agency flag or per-library profile (the Backlog rows), or the memo's cross-system aggregation of CVSS v4.0 subsequent-system impact, which the memo itself does not specify;
- ship pages, or any panel that reads the grid: the Searches are the surface other pages read (its one panel type, `stackarmor_prose`, takes only config, `req-stackarmor-vdr-panel-prose`);
- ship any model or edge beyond the stamp, the archetype, the method policy and the stamp's two edges (the evaluation and its edges are the base's).

Local choices, named so they are not read as exact conformance to the memo: a person's or another analyzer's likely-exploitability record overrides KEV and EPSS (`fedramp_20x_vdr`'s rule, Q201b and Q202b, read here through `req-stackarmor-vdr-exposure`), where the memo reads KEV or EPSS; the agency flag is stamped on a program or assumed, not derived per finding; and `deadline_hours` is the PVR table allowance for the row's class, PAIN and exposure column, not a due date or an SLA verdict. The method source is the stackArmor memo at `stackArmor/rfc-fedramp-vdr` commit `e3368d72d4354d107d6002cdc881a1d8110d617f`.

The model catalog and edge list above are unchanged by v0.2.0; the stamp gains one field (`multi_agency`).

## Model catalog

| Model | Entity type | Category | Rationale |
| --- | --- | --- | --- |
| Asset Profile | `stackarmor_vdr__asset_profile` | Evaluation input | The method's judgment of what a program requires, kept apart from the program so the system's own nodes are untouched. |
| Archetype | `stackarmor_vdr__archetype` | Reference | A named set of requirements (CR, IR, AR) a stamp can point at, so the catalog is data a provider can read and change. |
| Method Policy | `stackarmor_vdr__method_policy` | Reference | One documented default of the method, so a value resting on it cites a record instead of an invented input. |

## Edge types

| Edge | From → To | Properties | Rationale |
| --- | --- | --- | --- |
| `PROFILES_PROGRAM__stackarmor_vdr` | `asset_profile` → `computing_core__program` | none | The stamp points at the thing it describes. |
| `PROFILES_HOST__stackarmor_vdr` | `asset_profile` → `computing_core__host` | none | A host with no program the grid names can still be profiled (Q4a). |
| `PROFILES_HOST_GROUP__stackarmor_vdr` | `asset_profile` → `computing_core__host_group` | none | One stamp profiles every member host, including ones added later (Q4a). |
| `USES_ARCHETYPE__stackarmor_vdr` | `asset_profile` → `archetype` | none | The stamp names the archetype whose requirements it takes. |

## Reference data

The plugin seeds the sixteen archetype nodes of `req-stackarmor-vdr-archetypes-1` and the three method policy records of `req-stackarmor-vdr-policy-2`. Stamps, and the method writer's run configuration, are the instance's.

It writes, through the method writer, evaluations of scheme `stackarmor` into `fedramp_20x_vdr`, with their `EVALUATES_EXPOSURE` and `CITES_INPUT` edges and the `method_defaults` and configuration columns; those types are the base's.
