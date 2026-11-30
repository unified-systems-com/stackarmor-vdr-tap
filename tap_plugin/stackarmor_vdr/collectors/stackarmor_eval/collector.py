"""The stackArmor method writer: one `vdr_evaluation` of scheme ``stackarmor`` for every open exposure.

A derived collector (``req-stackarmor-vdr-method-writer``). Its input is the grid: it reads the open exposures that
``fedramp_20x_vdr`` keeps (``open_exposure_rows``), scores each with the method's own maths, exactly as ``stackarmor-pain``
scores the reach row the exposure stands for (``searches.pain.score_rows``), and writes the end result in the base's one
shape (``req-fedramp-20x-vdr-method``): ``pain`` (the N-level), ``likely_exploitable`` (LEV), ``evaluator``,
``evaluated_at`` (the run time) and a short ``rationale``, with the ``EVALUATES_EXPOSURE`` edge and a
``CITES_METHOD_INPUT`` edge, per factor it sets, to each record it computed that factor from:

- ``pain``: the stamps (``asset_profile``) and archetypes it read for the programs involved, the
  ``compliance_vulnerability`` whose CVSS vector gave the impact, and the method's own ``method_policy`` record for each
  documented default the level rests on (an unclassified asset is High, a missing vector is High, an unstated agency
  flag is 1);
- ``likely_exploitable``: the vulnerability whose KEV or EPSS decided it, the ``compliance_evidence`` behind the ``max``
  evaluation's evidence-backed factor that overrode them (or whose backed reachability set the EPSS threshold), and the
  ``unobserved_is_likely_exploitable`` policy record when an absent reading made it true.

``internet_reachable`` is left null: the method reads reachability, it does not compute it.

It is the sole writer of its scheme, so it re-sends an evaluation whenever the result changes (a value, the rationale,
the cited inputs, a missing edge, or an evaluation made before the exposure last opened, which backs nothing), removes a
citation that no longer holds, and sends nothing for an evaluation that is already right: a second run with nothing
changed emits nothing. It never writes an exposure or an evaluation of another scheme, and leaves the evaluation of a
closed exposure as it is.

It is configurable (``req-stackarmor-vdr-config``): its run configuration's settings are the method's governed
parameters (the weights, the three PAIN thresholds, both EPSS thresholds, the default agency flag and the class), every
one required, with the memo's values as the schema's defaults. It computes with those settings, never with the Search
literals; every factor it sets also cites the run configuration that produced it, and the rationale records the
configuration's id, revision (history id) and version and the values used, so a settings change re-sends every
evaluation it affects. It reads through ``tap_grid.gryphon.read_scope``, writes through ``submit_grift``, calls no
outside service and needs no credential.

Spec: specs/spec-stackarmor-vdr-v0.md (req-stackarmor-vdr-method-writer, req-stackarmor-vdr-policy).
"""

from __future__ import annotations

import datetime
import uuid
from collections import defaultdict
from typing import Any, ClassVar

from tap_plugin.fedramp_20x_vdr.evaluations import backed_factors
from tap_plugin.fedramp_20x_vdr.exposures import evaluation_key, exposure_key, open_exposure_rows
from tap_plugin.fedramp_20x_vdr.methods import METHOD_INPUT_EDGE, registered_method
from tap_plugin.fedramp_20x_vdr.models.vdr_evaluation import VdrEvaluation
from tap_plugin.fedramp_20x_vdr.models.vdr_exposure import VdrExposure

from tap_cares.collectors import CollectorBase
from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope

from ...models.method_policy import MethodPolicy
from ...policy import PolicyError, validate_policy
from ...searches import pain

#: The scheme this method writes (George, 2026-11-29), and the evaluator it registers and writes.
SCHEME = "stackarmor"
EVALUATOR = "stackarmor_vdr"
#: The collector's registration, which `register_method` names.
COLLECTOR_SCOPE = "stackarmor_vdr"
COLLECTOR_KEY = "stackarmor_eval"

EVALUATION_TYPE = "fedramp_20x_vdr__vdr_evaluation"
EVALUATES_EDGE = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
FACTOR_EVIDENCE_EDGE = "CITES_FACTOR_EVIDENCE__fedramp_20x_vdr"
FINDING_EVIDENCE_EDGE = "CITES_COMPLIANCE_EVIDENCE__compliance_core"
BATCH_SOURCE = "plugins.stackarmor_vdr.collectors.stackarmor_eval"
NODE_DIMENSIONS = {"fedramp.rule": "vdr", "vdr.scheme": SCHEME}
CITE_DIMENSIONS = {"fedramp.rule": "vdr"}
#: The most rows (nodes, edges and edge deletions) one batch carries. Core takes an advisory lock per natural key a
#: batch writes and holds them all until the batch commits, in a table of about max_locks_per_transaction x
#: max_connections slots, so one batch for a whole run fails once the grid is big enough (the field report on
#: v0.7.0). Each batch is its own transaction. The bound is the one ruled for qualys's chunked write (George,
#: 2026-11-23, qualys Q36b, `CHUNK_KEYS`), about one lock a row. An evaluation's rows are never split.
#: WORKAROUND(unified-systems-com/tap#1348): until core offers a chunked submit.
CHUNK_ROWS = 2000

#: The policy records the collector may cite; every one must be on the grid (`req-stackarmor-vdr-policy-2`).
POLICY_NAMES = (
    pain.DEFAULT_UNCLASSIFIED,
    pain.DEFAULT_MISSING_VECTOR,
    pain.DEFAULT_AGENCY_FLAG,
    pain.DEFAULT_UNOBSERVED_LEV,
)

_SITE_RUN_STARTED = "5a01"
_SITE_NOT_REGISTERED = "5a02"
_SITE_POLICY_MISSING = "5a03"
_SITE_NOTHING_TO_DO = "5a04"
_SITE_BATCH_SUBMITTED = "5a05"
_SITE_UNBACKED = "5a06"
_SITE_SETTINGS = "5a07"


def _settings_schema() -> dict[str, Any]:
    """The configuration schema: every governed parameter, required, typed and bounded, the memo's value its default.

    Built from `searches.pain.INPUT_SCHEMA`, which holds the memo's values once. The relations between values (low
    below high, U thresholds below D_H) are not expressible in the form-safe subset and are checked at run start by
    `policy.validate_policy` (`req-stackarmor-vdr-config-1`).
    """
    props = pain.INPUT_SCHEMA["properties"]

    def unit(description: str, default: Any, *, exclusive_minimum: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {"type": "number", "maximum": 1, "default": default, "description": description}
        out["exclusiveMinimum" if exclusive_minimum else "minimum"] = 0
        return out

    impact, requirement = props["impact_weights"]["default"], props["requirement_weights"]["default"]
    return {
        "$id": "https://github.com/unified-systems-com/stackarmor-vdr-tap/schemas/stackarmor_eval.config.v1.json",
        "title": "StackArmor VDR evaluations",
        "description": "The stackArmor method's governed parameters (req-stackarmor-vdr-config). The defaults are the "
        "memo's; the memo says they must not be changed after seeing a finding's deadline.",
        "type": "object",
        "additionalProperties": False,
        "required": list(pain.GOVERNED),
        "properties": {
            "impact_weights": {
                "type": "object",
                "title": "CVSS impact weights",
                "description": "The weight of a CVSS impact of None, Low and High; 0 <= none < low < high <= 1.",
                "additionalProperties": False,
                "required": ["none", "low", "high"],
                "default": dict(impact),
                "properties": {
                    "none": unit("Weight of impact None.", impact["none"]),
                    "low": unit("Weight of impact Low.", impact["low"]),
                    "high": unit("Weight of impact High.", impact["high"]),
                },
            },
            "requirement_weights": {
                "type": "object",
                "title": "Security requirement weights",
                "description": "The weight of a CR, IR or AR of Low, Medium and High; 0 < low <= medium <= high, and "
                "impact high times requirement high at most 1.",
                "additionalProperties": False,
                "required": ["low", "medium", "high"],
                "default": dict(requirement),
                "properties": {
                    level: {
                        "type": "number",
                        "exclusiveMinimum": 0,
                        "default": requirement[level],
                        "description": f"Weight of requirement {level.capitalize()}.",
                    }
                    for level in ("low", "medium", "high")
                },
            },
            "u1": unit("U below this is Minimal (theta1 times D_H).", props["u1"]["default"], exclusive_minimum=True),
            "u2": unit("U below this is Narrow (theta2 times D_H).", props["u2"]["default"], exclusive_minimum=True),
            "theta3": unit("S below this is Disruptive, at or above it Debilitating.", props["theta3"]["default"], exclusive_minimum=True),
            "epss_irv": unit("EPSS threshold for an internet-reachable exposure.", props["epss_irv"]["default"]),
            "epss_non_irv": unit("EPSS threshold for one that is not.", props["epss_non_irv"]["default"]),
            "multi_agency": {
                "type": "integer",
                "enum": [0, 1],
                "default": props["multi_agency"]["default"],
                "title": "Default affected-agency flag",
                "description": "m for a program whose stamps state none; 1 (more than one agency) is the worst case.",
            },
            "fedramp_class": {
                "type": "string",
                "enum": ["a", "b", "c", "d"],
                "default": props["fedramp_class"]["default"],
                "title": "FedRAMP class",
                "description": "The class the Searches compute deadlines for; d, the strictest, by default.",
            },
        },
    }


#: The memo's value of every setting: what a configuration that states every value explicitly carries by default.
DEFAULT_SETTINGS: dict[str, Any] = pain.memo_defaults()

Cite = tuple[str, str]  # (target entity id, factor)


class StackarmorEvalCollectorError(RuntimeError):
    """The method cannot write a result it can back; the run stops and submits nothing."""


class StackarmorEvalCollector(CollectorBase):
    """Writes the stackArmor method's end result for every open exposure as a `vdr_evaluation` of scheme `stackarmor`."""

    # The governed parameters, every one required (explicit over silent defaults). No secret. A configurable
    # collector's configurations are an operator's (req-tap-cares-runconfig-seed-guard-2): the editor, the API or a
    # boot profile `configurations` entry, never this plugin's seed.
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 1
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = _settings_schema()
    # One run at a time (req-tap-cares-runconfig-concurrency-1): overlapping runs would race the same evaluations.
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    db_alias = "default"

    def run(self) -> None:
        self.record_info(_SITE_RUN_STARTED, "RUN_STARTED", "Reading open exposures and scoring each with stackArmor.")
        self.declare_no_surfaces()
        now = datetime.datetime.now(datetime.UTC)

        method = registered_method(SCHEME)
        if method is None or method.evaluator != EVALUATOR:
            self.record_error(
                _SITE_NOT_REGISTERED,
                "METHOD_NOT_REGISTERED",
                f"Scheme {SCHEME!r} is not registered to evaluator {EVALUATOR!r}, so nothing it wrote would count; "
                "nothing was submitted.",
            )
            raise StackarmorEvalCollectorError("The stackarmor scheme is not registered to this method.")
        policies = self._policies()
        p = self._parameters()
        configuration = {
            "id": str(self.config.run_configuration_entity_id),
            "history_id": self.config.run_configuration_history_id,
            "version": self.config.run_configuration_version,
        }

        exposures = open_exposure_rows(self.db_alias)
        ids = [x["exposure_id"] for x in exposures]
        backed = backed_factors(ids, scheme=p["evaluation_scheme"], db_alias=self.db_alias)
        scored = pain.score_rows(
            [self._reach_row(x) for x in exposures],
            p,
            factors=[backed.get(x, pain.NO_FACTORS) for x in ids],
            db_alias=self.db_alias,
        )
        evidence = self._evidence_of(exposures, p["evaluation_scheme"])
        opened = self._opened_at(ids)
        held, held_cites, held_edges = self._held(ids)

        changed: list[dict[str, Any]] = []
        removed = 0
        for x, (row, provenance) in zip(exposures, scored, strict=True):
            fields = {
                "likely_exploitable": row["lev"],
                "pain": row["pain"],
                "evaluator": EVALUATOR,
                "rationale": rationale(row, provenance, p, configuration),
            }
            cites = self._cites(provenance, policies, evidence.get(x["exposure_id"], {}))
            # The configuration that produced the values backs each factor set (Q145b, `-config-3`).
            cites |= {(configuration["id"], "pain"), (configuration["id"], "likely_exploitable")}
            for factor in ("pain", "likely_exploitable"):
                if not any(f == factor for _, f in cites):
                    # Every value the method sets is backed (req-fedramp-20x-vdr-method-3); a gap is a defect here.
                    self.record_error(
                        _SITE_UNBACKED, "UNBACKED_VALUE", f"No input backs {factor} of one exposure; nothing was submitted."
                    )
                    raise StackarmorEvalCollectorError(f"No input backs {factor}.")
            key = exposure_key_of(x)
            current = held.get(key)
            if current is not None and self._unchanged(current, fields, cites, held_cites, held_edges, x, opened):
                continue
            stale = [] if current is None else [(str(current.entity_id), c) for c in sorted(held_cites[str(current.entity_id)] - cites)]
            changed.append({"exposure": x, "fields": fields, "cites": cites, "removals": stale})
            removed += len(stale)

        if not changed:
            self.summary = f"No changes: {len(exposures)} open exposure(s), every stackarmor evaluation current."
            self.record_info(_SITE_NOTHING_TO_DO, "NOTHING_TO_DO", self.summary)
            return

        documents = self._documents(changed, now)
        for document in documents:
            # One document per batch: GRIFT validates a whole document before it writes, so a batch refused at
            # validation would otherwise take the batches beside it down too. A refusal raises and stops the rest.
            self.submit_grift(document)
        self.summary = (
            f"Sent {len(changed)} stackarmor evaluation(s) of {len(exposures)} open exposure(s) in "
            f"{len(documents)} batch(es); removed {removed} citation(s) that no longer hold."
        )
        self.record_info(
            _SITE_BATCH_SUBMITTED,
            "BATCH_SUBMITTED",
            self.summary,
            message_data={
                "sent": len(changed),
                "open_exposures": len(exposures),
                "citations_removed": removed,
                "batches": len(documents),
            },
        )

    # --- reads -------------------------------------------------------------------------------------------------------

    def _parameters(self) -> dict[str, Any]:
        """The run's parameters: the configuration's settings for every governed one; nothing from the Search literals."""
        settings = self.config.settings or {}
        missing = [k for k in pain.GOVERNED if k not in settings]
        p = {**pain._with_defaults({}), **{k: settings[k] for k in pain.GOVERNED if k in settings}}  # noqa: SLF001
        try:
            if missing:
                raise PolicyError(f"the configuration does not state {', '.join(missing)}")
            validate_policy(p)
        except PolicyError as exc:
            self.record_error(
                _SITE_SETTINGS,
                "SETTINGS_OUT_OF_DOMAIN",
                f"The run configuration's settings cannot be used: {exc}; nothing was submitted.",
            )
            raise StackarmorEvalCollectorError(str(exc)) from exc
        return p

    def _policies(self) -> dict[str, str]:
        found = {
            name: str(entity_id)
            for name, entity_id in read_scope.node_relation(read_scope.DEFAULT_SCOPE, MethodPolicy, db_alias=self.db_alias)
            .filter(name__in=POLICY_NAMES)
            .values_list("name", "entity_id")
        }
        missing = sorted(set(POLICY_NAMES) - set(found))
        if missing:
            # A default with no record to cite would be written unbacked or backed by something else (-method-6).
            self.record_error(
                _SITE_POLICY_MISSING,
                "POLICY_MISSING",
                f"The method's policy record(s) {', '.join(missing)} are not on the grid (seed stackarmor_vdr); "
                "nothing was submitted.",
                message_data={"missing": missing},
            )
            raise StackarmorEvalCollectorError("A method policy record is missing.")
        return found

    @staticmethod
    def _reach_row(x: dict[str, Any]) -> dict[str, Any]:
        """The reach row an exposure stands for, with the exposure's own owner kind (a degraded one reads as `none`)."""
        return {
            "finding_id": x.get("finding_id"),
            "vuln_id": x.get("vuln_id"),
            "component": x.get("component"),
            "component_id": x.get("component_id"),
            "owner_kind": x["owner_kind"],
            "owner_id": x.get("owner_id"),
            "owner": x.get("owner"),
            "container_id": x.get("container_id"),
            "container": x.get("container"),
            "programs": list(x.get("programs") or []),
        }

    def _evidence_of(self, exposures: list[dict[str, Any]], scheme: str) -> dict[str, dict[str, set[str]]]:
        """`{exposure id: {factor: evidence ids}}`: the evidence behind a person's backed factor on the exposure's
        evaluation of ``scheme`` (`max` by default), the evidence its finding also cites (`req-fedramp-20x-vdr-effective-6`).

        The evaluation itself is not cited: it is a judgement, the evidence is the input, and the base's evaluation
        accepts no inbound edge.
        """
        if not exposures:
            return {}
        scope = read_scope.DEFAULT_SCOPE
        edges = read_scope.edge_relation(scope, db_alias=self.db_alias)
        finding_of = {x["exposure_id"]: x.get("finding_id") for x in exposures}
        pairs = list(
            edges.filter(edge_type=EVALUATES_EDGE, to_entity_id__in=sorted(finding_of)).values_list(
                "from_entity_id", "to_entity_id"
            )
        )
        of_scheme = {
            str(e)
            for e in read_scope.node_relation(scope, VdrEvaluation, db_alias=self.db_alias)
            .filter(entity_id__in=sorted({str(f) for f, _ in pairs}), scheme=scheme)
            .values_list("entity_id", flat=True)
        }
        exposure_of = {str(e): str(x) for e, x in pairs if str(e) in of_scheme}
        if not exposure_of:
            return {}
        cited_by: dict[str, set[str]] = defaultdict(set)
        findings = sorted({f for f in finding_of.values() if f})
        for finding, proof in edges.filter(edge_type=FINDING_EVIDENCE_EDGE, from_entity_id__in=findings).values_list(
            "from_entity_id", "to_entity_id"
        ):
            cited_by[str(finding)].add(str(proof))
        out: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for evaluation, proof, properties in edges.filter(
            edge_type=FACTOR_EVIDENCE_EDGE, from_entity_id__in=sorted(exposure_of)
        ).values_list("from_entity_id", "to_entity_id", "properties"):
            exposure = exposure_of[str(evaluation)]
            factor = (properties or {}).get("factor")
            if factor and str(proof) in cited_by.get(str(finding_of.get(exposure)), set()):
                out[exposure][str(factor)].add(str(proof))
        return out

    def _opened_at(self, exposure_ids: list[str]) -> dict[str, datetime.datetime | None]:
        """When each exposure was minted or last reopened; a judgement made before it backs nothing (-method-3)."""
        if not exposure_ids:
            return {}
        rows = read_scope.node_relation(read_scope.DEFAULT_SCOPE, VdrExposure, db_alias=self.db_alias).filter(
            entity_id__in=exposure_ids
        )
        return {str(row.entity_id): getattr(row, "opened_at", None) for row in rows}

    def _held(
        self, exposure_ids: list[str]
    ) -> tuple[dict[tuple[str, ...], Any], dict[str, set[Cite]], set[tuple[str, str]]]:
        """The stackarmor evaluations held, by exposure key; their citations; and their (evaluation, exposure) edges."""
        scope = read_scope.DEFAULT_SCOPE
        held = {
            exposure_key(row): row
            for row in read_scope.node_relation(scope, VdrEvaluation, db_alias=self.db_alias).filter(scheme=SCHEME)
        }
        evaluation_ids = sorted(str(row.entity_id) for row in held.values())
        cites: dict[str, set[Cite]] = defaultdict(set)
        edges: set[tuple[str, str]] = set()
        if evaluation_ids:
            for source, target, edge_type, properties in (
                read_scope.edge_relation(scope, db_alias=self.db_alias)
                .filter(edge_type__in=[METHOD_INPUT_EDGE, EVALUATES_EDGE], from_entity_id__in=evaluation_ids)
                .values_list("from_entity_id", "to_entity_id", "edge_type", "properties")
            ):
                if edge_type == EVALUATES_EDGE:
                    edges.add((str(source), str(target)))
                elif (properties or {}).get("factor"):
                    cites[str(source)].add((str(target), str(properties["factor"])))
        return held, cites, edges

    # --- the result ----------------------------------------------------------------------------------------------------

    @staticmethod
    def _cites(provenance: dict[str, Any], policies: dict[str, str], evidence: dict[str, set[str]]) -> set[Cite]:
        """What each factor the method sets was computed from (`req-stackarmor-vdr-method-writer-4`)."""
        out: set[Cite] = set()
        vuln = provenance["vuln"]
        out.update((target, "pain") for target in provenance["inputs"])
        if vuln:
            out.add((vuln, "pain"))  # its CVSS vector is the impact
        out.update((policies[name], "pain") for name in provenance["defaults"])
        basis = provenance["lev_basis"]
        if basis == "evidence":
            out.update((proof, "likely_exploitable") for proof in evidence.get("likely_exploitable", ()))
        else:
            if vuln:
                out.add((vuln, "likely_exploitable"))  # its KEV and EPSS
            if provenance["lev_default"]:
                out.add((policies[provenance["lev_default"]], "likely_exploitable"))
            if basis in ("epss", "observed") and provenance["irv_backed"]:
                # The backed reachability chose the EPSS threshold.
                out.update((proof, "likely_exploitable") for proof in evidence.get("internet_reachable", ()))
        return out

    @staticmethod
    def _unchanged(
        current: Any,
        fields: dict[str, Any],
        cites: set[Cite],
        held_cites: dict[str, set[Cite]],
        held_edges: set[tuple[str, str]],
        x: dict[str, Any],
        opened: dict[str, datetime.datetime | None],
    ) -> bool:
        if any(getattr(current, name) != value for name, value in fields.items()):
            return False
        if current.internet_reachable is not None or current.evaluated_at is None:
            return False
        opened_at = opened.get(x["exposure_id"])
        if opened_at is not None and current.evaluated_at < opened_at:
            return False  # made before the exposure last opened: it backs nothing until evaluated again
        if (str(current.entity_id), x["exposure_id"]) not in held_edges:
            return False
        return held_cites.get(str(current.entity_id), set()) == cites

    # --- the batch ---------------------------------------------------------------------------------------------------

    @staticmethod
    def _rows(item: dict[str, Any]) -> int:
        """The rows one evaluation puts in a batch: the node, its EVALUATES edge, its citations and its removals."""
        return 2 + len(item["cites"]) + len(item["removals"])

    @classmethod
    def _chunks(cls, changed: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
        """``changed`` packed in order into batches of at most `CHUNK_ROWS` rows; an evaluation bigger than that is a
        batch alone, since its edges name it by a ref that means something only inside its own batch."""
        chunks: list[list[dict[str, Any]]] = []
        rows = 0
        for item in changed:
            size = cls._rows(item)
            if chunks and rows + size <= CHUNK_ROWS:
                chunks[-1].append(item)
                rows += size
            else:
                chunks.append([item])
                rows = size
        return chunks

    @classmethod
    def _documents(cls, changed: list[dict[str, Any]], now: datetime.datetime) -> list[dict[str, Any]]:
        """GRIFT documents of one batch each, in order, each batch at most `CHUNK_ROWS` rows and its own transaction."""
        evaluated_at = now.isoformat()
        chunks = cls._chunks(changed)
        documents: list[dict[str, Any]] = []
        for part, chunk in enumerate(chunks, start=1):
            document: dict[str, Any] = {"_reserved": {}, "batches": [cls._batch(chunk, evaluated_at, part, len(chunks))]}
            document["metadata"] = build_header(document)
            documents.append(document)
        return documents

    @staticmethod
    def _batch(chunk: list[dict[str, Any]], evaluated_at: str, part: int, parts: int) -> dict[str, Any]:
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        removals: list[tuple[str, Cite]] = []
        for index, item in enumerate(chunk):
            x = item["exposure"]
            ref = f"evaluation-{index}"
            name = f"VDR {x.get('name') or x['finding_source_key']}"
            nodes.append(
                {
                    "entity": {"ref": ref, "entity_type": EVALUATION_TYPE, "name": name, "dimensions": dict(NODE_DIMENSIONS)},
                    # internet_reachable is left out, so it stays null: the method does not compute reachability.
                    "node": {**evaluation_key(x, SCHEME), **item["fields"], "evaluated_at": evaluated_at},
                }
            )
            edges.append(
                {
                    "entity": {
                        "ref": f"evaluates-{index}",
                        "entity_type": "edge",
                        "name": EVALUATES_EDGE,
                        "dimensions": dict(NODE_DIMENSIONS),
                    },
                    "edge": {
                        "from_ref": ref,
                        "to_entity_id": x["exposure_id"],
                        "edge_type": EVALUATES_EDGE,
                        "properties": {},
                    },
                }
            )
            for n, (target, factor) in enumerate(sorted(item["cites"])):
                edges.append(
                    {
                        "entity": {
                            "ref": f"cites-{index}-{n}",
                            "entity_type": "edge",
                            "name": METHOD_INPUT_EDGE,
                            "dimensions": dict(CITE_DIMENSIONS),
                        },
                        "edge": {
                            "from_ref": ref,
                            "to_entity_id": target,
                            "edge_type": METHOD_INPUT_EDGE,
                            "properties": {"factor": factor},
                        },
                    }
                )
            removals.extend(item["removals"])
        part_text = f", part {part} of {parts}" if parts > 1 else ""
        title = f"StackArmor VDR evaluations ({len(chunk)} sent, {len(removals)} citations removed{part_text})"
        batch: dict[str, Any] = {
            "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
            "batch_node": {
                "source": BATCH_SOURCE,
                "name": title,
                "description": "The stackArmor method's end result for each open exposure whose result changed, as a "
                "vdr_evaluation of scheme stackarmor with the inputs each factor was computed from, and the removal "
                "of citations that no longer hold. A large run is written in several batches, each its own "
                "transaction; an evaluation and its edges are always in one batch.",
                "description_json": {
                    "format": "tap.stackarmor_vdr.evaluations-v0",
                    "data": {"sent": len(chunk), "citations_removed": len(removals), "part": part, "parts": parts},
                },
            },
            "nodes": nodes,
            "edges": edges,
        }
        if removals:
            batch["deletes"] = {
                "on_missing": "warn",
                "on_tombstoned": "ignore",
                "nodes": [],
                "edges": [
                    {
                        "edge_type": METHOD_INPUT_EDGE,
                        "from": {"entity_id": source},
                        "to": {"entity_id": target},
                        "discriminators": {"factor": factor},
                        "reason": "the stackarmor method no longer computes this factor from this input",
                    }
                    for source, (target, factor) in removals
                ],
            }
        return batch


def exposure_key_of(x: dict[str, Any]) -> tuple[str, ...]:
    """The exposure key of an `open_exposure_rows` row, as `exposure_key` gives it for a stored evaluation."""
    return tuple(str(v) for k, v in evaluation_key(x, SCHEME).items() if k != "scheme")


def _n(value: Any) -> str:
    return format(value, "g") if isinstance(value, float) else str(value)


def parameters_text(p: dict[str, Any], configuration: dict[str, Any]) -> str:
    """The configuration revision and every value used, compactly (`req-stackarmor-vdr-config-3`)."""
    iw, rw = p["impact_weights"], p["requirement_weights"]
    return (
        f"Config {configuration['id']} rev {configuration['history_id']} v{configuration['version']}: "
        f"impact N/L/H {_n(iw['none'])}/{_n(iw['low'])}/{_n(iw['high'])}, "
        f"requirement L/M/H {_n(rw['low'])}/{_n(rw['medium'])}/{_n(rw['high'])}, "
        f"u1 {_n(p['u1'])}, u2 {_n(p['u2'])}, theta3 {_n(p['theta3'])}, "
        f"EPSS IRV/non-IRV {_n(p['epss_irv'])}/{_n(p['epss_non_irv'])}, m default {p['multi_agency']}, "
        f"class {p['fedramp_class']}."
    )


def rationale(row: dict[str, Any], provenance: dict[str, Any], p: dict[str, Any], configuration: dict[str, Any]) -> str:
    """A short human-readable why: the inputs and intermediates a reviewer needs to redo the level by hand, and the
    configuration revision and parameters they were computed with."""
    lev = {
        "evidence": "an evidence-backed factor",
        "kev": "KEV",
        "epss": "EPSS at or above the threshold",
        "unobserved": "an unobserved KEV or EPSS (the method's default)",
        "observed": "KEV and EPSS both below",
    }[provenance["lev_basis"]]
    return (
        f"stackArmor {row['pain']}: impact C/I/A {row['c']}/{row['i']}/{row['a']} ({row['impact_source']}); "
        f"requirements CR/IR/AR {row['cr']}/{row['ir']}/{row['ar']} ({row['profile_source']}); "
        f"U {row['u']}, S {row['s']}, {row['word']}; m {row['m']} ({row['multi_agency_source']}). "
        f"Likely exploitable {'yes' if row['lev'] else 'no'}, from {lev}. Uncapped: the intended-use ceiling is not applied. "
        + parameters_text(p, configuration)
    )
