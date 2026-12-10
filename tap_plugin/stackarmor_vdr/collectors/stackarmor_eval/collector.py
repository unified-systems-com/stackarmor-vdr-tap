"""The stackArmor method writer: one `vdr_evaluation` of scheme ``stackarmor`` for every open exposure.

A derived collector (``req-stackarmor-vdr-method-writer``). Its input is the grid: it reads the open exposures that
``fedramp_20x_vdr`` keeps (``open_exposure_rows``), scores each with the method's own maths, exactly as ``stackarmor-pain``
scores the reach row the exposure stands for (``searches.pain.score_rows``), and writes the end result in the base's one
shape (``req-fedramp-20x-vdr-method``): ``pain`` (the N-level), ``likely_exploitable`` (LEV), ``evaluator``,
``evaluated_at`` (the run time) and a short ``rationale``, with the ``EVALUATES_EXPOSURE`` edge and one ``CITES_INPUT``
edge to each record it computed from, listing the factors that record backs:

- ``pain``: the stamps (``asset_profile``) and archetypes it read for the programs involved, and the
  ``compliance_vulnerability`` whose CVSS vector gave the impact;
- ``likely_exploitable``: the vulnerability whose KEV or EPSS decided it (the same edge as ``pain`` when both use it), and
  the ``compliance_evidence`` behind the ``max`` evaluation's evidence-backed factor that overrode them (or whose backed
  reachability set the EPSS threshold).

The documented defaults a value rests on (an unclassified asset is High, a missing vector is High, an unstated agency
flag is 1, an unobserved KEV or EPSS is likely exploitable) are named, per factor, in the evaluation's
``method_defaults`` column, and the run configuration in ``run_configuration_id`` and ``run_configuration_version``:
columns, not edges to the same few nodes from every evaluation (George, Q162). The first run on v0.8.0 rewrites every
evaluation once and deletes its old ``CITES_METHOD_INPUT`` edges (one per factor, and to the policy records and the
configuration).

``internet_reachable`` is left null: the method reads reachability, it does not compute it.

It is the sole writer of its scheme, so it re-sends an evaluation whenever the result changes (a value, the rationale,
the cited inputs, a missing edge, or an evaluation made before the exposure last opened, which backs nothing), removes a
citation that no longer holds, and sends nothing for an evaluation that is already right: a second run with nothing
changed emits nothing. It never writes an exposure or an evaluation of another scheme, and leaves the evaluation of a
closed exposure as it is.

It is configurable (``req-stackarmor-vdr-config``): its run configuration's settings are the method's governed
parameters (the weights, the three PAIN thresholds, both EPSS thresholds, the default agency flag and the class), every
one required, with the memo's values as the schema's defaults. It computes with those settings, never with the Search
literals; every evaluation records the run configuration that produced it, and the rationale records the
configuration's id, revision (history id) and version and the values used, so a settings change re-sends every
evaluation it affects. It reads through ``tap_grid.gryphon.read_scope``, writes through ``submit_grift``, calls no
outside service and needs no credential.

Spec: specs/spec-stackarmor-vdr-v0.md (req-stackarmor-vdr-method-writer, req-stackarmor-vdr-policy).
"""

from __future__ import annotations

import datetime
import uuid
from collections import defaultdict
from typing import TYPE_CHECKING, Any, ClassVar

from tap_plugin.fedramp_20x_vdr.evaluations import backed_factors
from tap_plugin.fedramp_20x_vdr.exposures import evaluation_key, exposure_key, open_exposure_rows
from tap_plugin.fedramp_20x_vdr.methods import METHOD_INPUT_EDGE, RETIRED_METHOD_INPUT_EDGE, registered_method
from tap_plugin.fedramp_20x_vdr.models.vdr_evaluation import VdrEvaluation
from tap_plugin.fedramp_20x_vdr.models.vdr_exposure import VdrExposure

from tap_cares.collectors import CollectorBase
from tap_grid.grift.upgrade import build_header
from tap_grid.gryphon import read_scope

from ...models.method_policy import MethodPolicy
from ...policy import PolicyError, validate_policy
from ...searches import pain

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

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
#: A removal: (edge type, evaluation id, target id, factor for the retired per-factor type, else None).
Removal = tuple[str, str, str, str | None]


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

    def run(self, ctx: CollectionContext) -> None:
        report = ctx.report
        # A derived run: it reads the grid, not an account, surface or stream of a source system, so it declares
        # no scopes (req-tap-cares-run-conclusion-2). A run that stops raises, and closes failed / error with its
        # diagnostics kept (req-stackarmor-vdr-method-writer-16).
        report.declare_no_scopes()
        report.info(_SITE_RUN_STARTED, "RUN_STARTED", "Reading open exposures and scoring each with stackArmor.")
        ctx.declare_no_surfaces()
        now = datetime.datetime.now(datetime.UTC)

        method = registered_method(SCHEME)
        if method is None or method.evaluator != EVALUATOR:
            report.error(
                _SITE_NOT_REGISTERED,
                "METHOD_NOT_REGISTERED",
                f"Scheme {SCHEME!r} is not registered to evaluator {EVALUATOR!r}, so nothing it wrote would count; "
                "nothing was submitted.",
            )
            raise StackarmorEvalCollectorError("The stackarmor scheme is not registered to this method.")
        policies = self._policies(ctx)
        p = self._parameters(ctx)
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
        held, held_cites, held_retired, held_edges = self._held(ids)

        changed: list[dict[str, Any]] = []
        removed = 0
        for x, (row, provenance) in zip(exposures, scored, strict=True):
            defaults = self._defaults(provenance, policies)
            fields = {
                "likely_exploitable": row["lev"],
                "pain": row["pain"],
                "evaluator": EVALUATOR,
                "rationale": rationale(row, provenance, p, configuration),
                # The documented defaults and the configuration are columns, not edges (George, Q162a, Q162b).
                "method_defaults": defaults or None,
                "run_configuration_id": configuration["id"],
                "run_configuration_version": configuration["version"],
            }
            cites = self._cites(provenance, evidence.get(x["exposure_id"], {}))
            for factor in ("pain", "likely_exploitable"):
                if not any(factor in fs for fs in cites.values()) and factor not in defaults:
                    # Every value the method sets is backed (req-fedramp-20x-vdr-method-3); a gap is a defect here.
                    report.error(
                        _SITE_UNBACKED, "UNBACKED_VALUE", f"No input backs {factor} of one exposure; nothing was submitted."
                    )
                    raise StackarmorEvalCollectorError(f"No input backs {factor}.")
            key = exposure_key_of(x)
            current = held.get(key)
            if current is not None and self._unchanged(
                current, fields, cites, held_cites, held_retired, held_edges, x, opened
            ):
                continue
            stale = [] if current is None else self._stale(str(current.entity_id), cites, held_cites, held_retired)
            changed.append({"exposure": x, "fields": fields, "cites": cites, "removals": stale})
            removed += len(stale)

        # An evaluation this run does not rewrite (its exposure closed) still loses its retired edges (Q162c), so no
        # old edge keeps a policy record or the configuration a super-node.
        rewritten = {str(held[exposure_key_of(x)].entity_id) for x in exposures if exposure_key_of(x) in held}
        sweep = [
            removal
            for evaluation_id in sorted(held_retired)
            if evaluation_id not in rewritten
            for removal in self._stale(evaluation_id, {}, {}, held_retired)
        ]
        removed += len(sweep)

        if not changed and not sweep:
            summary = f"No changes: {len(exposures)} open exposure(s), every stackarmor evaluation current."
            report.set_summary(summary)
            report.info(_SITE_NOTHING_TO_DO, "NOTHING_TO_DO", summary)
            return

        documents = self._documents(changed, now) if changed else []
        documents += self._sweep_documents(sweep)
        for document in documents:
            # One document per batch: GRIFT validates a whole document before it writes, so a batch refused at
            # validation would otherwise take the batches beside it down too. A refusal raises and stops the rest.
            ctx.submit_grift(document)
        summary = (
            f"Sent {len(changed)} stackarmor evaluation(s) of {len(exposures)} open exposure(s) in "
            f"{len(documents)} batch(es); removed {removed} citation(s) that no longer hold."
        )
        report.set_summary(summary)
        report.count("sent", len(changed))
        report.count("citations_removed", removed)
        report.info(
            _SITE_BATCH_SUBMITTED,
            "BATCH_SUBMITTED",
            summary,
            message_data={
                "sent": len(changed),
                "open_exposures": len(exposures),
                "citations_removed": removed,
                "batches": len(documents),
            },
        )

    # --- reads -------------------------------------------------------------------------------------------------------

    def _parameters(self, ctx: CollectionContext) -> dict[str, Any]:
        """The run's parameters: the configuration's settings for every governed one; nothing from the Search literals."""
        settings = self.config.settings or {}
        missing = [k for k in pain.GOVERNED if k not in settings]
        p = {**pain._with_defaults({}), **{k: settings[k] for k in pain.GOVERNED if k in settings}}  # noqa: SLF001
        try:
            if missing:
                raise PolicyError(f"the configuration does not state {', '.join(missing)}")
            validate_policy(p)
        except PolicyError as exc:
            ctx.report.error(
                _SITE_SETTINGS,
                "SETTINGS_OUT_OF_DOMAIN",
                f"The run configuration's settings cannot be used: {exc}; nothing was submitted.",
            )
            raise StackarmorEvalCollectorError(str(exc)) from exc
        return p

    def _policies(self, ctx: CollectionContext) -> dict[str, str]:
        found = {
            name: str(entity_id)
            for name, entity_id in read_scope.node_relation(read_scope.DEFAULT_SCOPE, MethodPolicy, db_alias=self.db_alias)
            .filter(name__in=POLICY_NAMES)
            .values_list("name", "entity_id")
        }
        missing = sorted(set(POLICY_NAMES) - set(found))
        if missing:
            # A default with no record to cite would be written unbacked or backed by something else (-method-6).
            ctx.report.error(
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
            # The host the exposure is on, so a host or host-group stamp decides the evaluation as it decides the Search.
            "host_id": x.get("host_id"),
            "host": x.get("host"),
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
    ) -> tuple[dict[tuple[str, ...], Any], dict[str, dict[str, frozenset[str]]], dict[str, set[Cite]], set[tuple[str, str]]]:
        """The stackarmor evaluations held, by exposure key; their ``CITES_INPUT`` edges as ``{target: factors}``; their
        retired per-factor ``CITES_METHOD_INPUT`` edges as ``(target, factor)``; and their (evaluation, exposure) edges."""
        scope = read_scope.DEFAULT_SCOPE
        held = {
            exposure_key(row): row
            for row in read_scope.node_relation(scope, VdrEvaluation, db_alias=self.db_alias).filter(scheme=SCHEME)
        }
        evaluation_ids = sorted(str(row.entity_id) for row in held.values())
        cites: dict[str, dict[str, frozenset[str]]] = defaultdict(dict)
        retired: dict[str, set[Cite]] = defaultdict(set)
        edges: set[tuple[str, str]] = set()
        if evaluation_ids:
            for source, target, edge_type, properties in (
                read_scope.edge_relation(scope, db_alias=self.db_alias)
                .filter(
                    edge_type__in=[METHOD_INPUT_EDGE, RETIRED_METHOD_INPUT_EDGE, EVALUATES_EDGE],
                    from_entity_id__in=evaluation_ids,
                )
                .values_list("from_entity_id", "to_entity_id", "edge_type", "properties")
            ):
                if edge_type == EVALUATES_EDGE:
                    edges.add((str(source), str(target)))
                elif edge_type == METHOD_INPUT_EDGE:
                    cites[str(source)][str(target)] = frozenset((properties or {}).get("factors") or ())
                else:  # an edge written before v0.8.0: always removed (Q162c)
                    retired[str(source)].add((str(target), str((properties or {}).get("factor"))))
        return held, cites, retired, edges

    # --- the result ----------------------------------------------------------------------------------------------------

    @staticmethod
    def _cites(provenance: dict[str, Any], evidence: dict[str, set[str]]) -> dict[str, frozenset[str]]:
        """``{input entity id: the factors it backs}``: one ``CITES_INPUT`` edge each (`req-stackarmor-vdr-method-writer-4`)."""
        pairs: set[Cite] = set()
        vuln = provenance["vuln"]
        pairs.update((target, "pain") for target in provenance["inputs"])
        if vuln:
            pairs.add((vuln, "pain"))  # its CVSS vector is the impact
        basis = provenance["lev_basis"]
        if basis == "evidence":
            pairs.update((proof, "likely_exploitable") for proof in evidence.get("likely_exploitable", ()))
        else:
            if vuln:
                pairs.add((vuln, "likely_exploitable"))  # its KEV and EPSS
            if basis in ("epss", "observed") and provenance["irv_backed"]:
                # The backed reachability chose the EPSS threshold.
                pairs.update((proof, "likely_exploitable") for proof in evidence.get("internet_reachable", ()))
        out: dict[str, set[str]] = defaultdict(set)
        for target, factor in pairs:
            out[target].add(factor)
        return {target: frozenset(factors) for target, factors in out.items()}

    @staticmethod
    def _defaults(provenance: dict[str, Any], policies: dict[str, str]) -> dict[str, list[str]]:
        """``{factor: [documented default name, ...]}``: what goes in ``method_defaults`` (`-method-writer-5`)."""
        out: dict[str, list[str]] = {}
        if provenance["defaults"]:
            out["pain"] = sorted(provenance["defaults"])
        if provenance["lev_default"]:
            out["likely_exploitable"] = [provenance["lev_default"]]
        unknown = sorted({name for names in out.values() for name in names} - set(policies))
        if unknown:  # a name with no seeded record would back nothing in the base (fail closed); a defect here
            raise StackarmorEvalCollectorError(f"undocumented default(s) {', '.join(unknown)}")
        return out

    @staticmethod
    def _stale(
        evaluation_id: str,
        cites: dict[str, frozenset[str]],
        held_cites: dict[str, dict[str, frozenset[str]]],
        held_retired: dict[str, set[Cite]],
    ) -> list[Removal]:
        """The edges to delete with this evaluation: every retired per-factor edge it still has, and each input edge to
        a target it no longer cites. An input it still cites with other factors is re-sent, which replaces it."""
        out: list[Removal] = [
            (RETIRED_METHOD_INPUT_EDGE, evaluation_id, target, factor)
            for target, factor in sorted(held_retired.get(evaluation_id, ()))
        ]
        out.extend(
            (METHOD_INPUT_EDGE, evaluation_id, target, None)
            for target in sorted(set(held_cites.get(evaluation_id, {})) - set(cites))
        )
        return out

    @staticmethod
    def _unchanged(
        current: Any,
        fields: dict[str, Any],
        cites: dict[str, frozenset[str]],
        held_cites: dict[str, dict[str, frozenset[str]]],
        held_retired: dict[str, set[Cite]],
        held_edges: set[tuple[str, str]],
        x: dict[str, Any],
        opened: dict[str, datetime.datetime | None],
    ) -> bool:
        for name, value in fields.items():
            have = getattr(current, name)
            if name == "run_configuration_id":
                have = None if have is None else str(have)
            if have != value:
                return False
        if held_retired.get(str(current.entity_id)):
            return False  # written before v0.8.0: rewritten once in the new shape, and its old edges deleted
        if current.internet_reachable is not None or current.evaluated_at is None:
            return False
        opened_at = opened.get(x["exposure_id"])
        if opened_at is not None and current.evaluated_at < opened_at:
            return False  # made before the exposure last opened: it backs nothing until evaluated again
        if (str(current.entity_id), x["exposure_id"]) not in held_edges:
            return False
        return held_cites.get(str(current.entity_id), {}) == cites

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
    def _sweep_documents(sweep: list[Removal]) -> list[dict[str, Any]]:
        """Delete-only documents, at most `CHUNK_ROWS` deletions each, for the retired edges of evaluations this run
        does not rewrite (a closed exposure's). Sent after the rewrites."""
        documents: list[dict[str, Any]] = []
        for start in range(0, len(sweep), CHUNK_ROWS):
            part = sweep[start : start + CHUNK_ROWS]
            title = f"StackArmor VDR retired citations removed ({len(part)})"
            batch = {
                "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": title, "dimensions": {}},
                "batch_node": {
                    "source": BATCH_SOURCE,
                    "name": title,
                    "description": "The retired per-factor CITES_METHOD_INPUT edges of stackarmor evaluations this run "
                    "did not rewrite (their exposure is closed), removed so no old edge keeps a policy record or the "
                    "configuration a super-node (George, Q162c).",
                    "description_json": {"format": "tap.stackarmor_vdr.evaluations-v0", "data": {"citations_removed": len(part)}},
                },
                "nodes": [],
                "edges": [],
                "deletes": {
                    "on_missing": "warn",
                    "on_tombstoned": "ignore",
                    "nodes": [],
                    "edges": [_removal(removal) for removal in part],
                },
            }
            document: dict[str, Any] = {"_reserved": {}, "batches": [batch]}
            document["metadata"] = build_header(document)
            documents.append(document)
        return documents

    @staticmethod
    def _batch(chunk: list[dict[str, Any]], evaluated_at: str, part: int, parts: int) -> dict[str, Any]:
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        removals: list[Removal] = []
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
            for n, (target, factors) in enumerate(sorted(item["cites"].items())):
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
                            "properties": {"factors": sorted(factors)},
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
                "edges": [_removal(removal) for removal in removals],
            }
        return batch


def _removal(removal: Removal) -> dict[str, Any]:
    """One edge delete. A retired per-factor edge is named by its factor, as its type's identity declares; an input
    edge, whose identity has no discriminator, by its two ends alone."""
    edge_type, source, target, factor = removal
    out: dict[str, Any] = {"edge_type": edge_type, "from": {"entity_id": source}, "to": {"entity_id": target}}
    if factor is None:
        out["reason"] = "the stackarmor method no longer computes anything from this input"
    else:
        out["discriminators"] = {"factor": factor}
        out["reason"] = "written before v0.8.0 in the retired per-factor shape (George, Q162c)"
    return out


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
