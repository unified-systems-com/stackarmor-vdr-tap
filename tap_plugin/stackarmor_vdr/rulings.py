"""What a `stackarmor-pain` row shows of the decisions made about its finding (`req-stackarmor-vdr-search-18` to `-21`).

Two reads, both on the Search side only (the method writer's evaluation is not changed by either):

- **The ruling.** A compliance_core exception that covers the row's finding. Coverage is compliance_core's own
  computation, its `finding-exception-coverage` runner (`req-compliance-core-exception-coverage`), called here rather
  than re-derived, so "covered" means exactly its eight conditions. The covering exception's `kind` (and `justification`,
  and for `mitigated` the backed PAIN) gives the ruling, with the values and the order of the exception rows of
  fedramp_20x_vdr's disposition table (`report/records.py`, `disposition`), so a row and the FedRAMP report built from
  the same grid name the finding alike. A false positive, a full mitigation and an acceptance settle the row: it shows
  no remediation deadline and is not open work. A partial mitigation does not: as in the FedRAMP report, it stays open
  with its deadline, and its PAIN is not lowered (`req-stackarmor-vdr-mitigation` is Backlog).
- **The evidence behind LEV.** When an evidence-backed `likely_exploitable` decided the row's LEV, the evaluation that
  backs it and the records it cites for that factor.

Reads go through `tap_grid.gryphon.read_scope` with the caller's `db_alias`; nothing is written.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from typing import Any

from tap_plugin.compliance_core.models.compliance_exception import ComplianceException
from tap_plugin.compliance_core.searches.exception_coverage import MAX_RESULTS as COVERAGE_MAX_RESULTS
from tap_plugin.compliance_core.searches.exception_coverage import finding_exception_coverage
from tap_plugin.fedramp_20x_vdr.methods import FACTOR_EVIDENCE_EDGE, METHOD_INPUT_EDGE
from tap_plugin.fedramp_20x_vdr.models.vdr_evaluation import VdrEvaluation
from tap_plugin.fedramp_20x_vdr.report.records import (
    ACCEPTED,
    FALSE_POSITIVE,
    FULLY_MITIGATED,
    PARTIALLY_MITIGATED,
)

from tap_grid.gryphon import read_scope
from tap_grid.models import Search

EVALUATES_EDGE = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
FINDING_EVIDENCE_EDGE = "CITES_COMPLIANCE_EVIDENCE__compliance_core"
LEV = "likely_exploitable"

#: The OpenVEX justification that makes a `not-affected` exception a full mitigation rather than a false positive.
INLINE_MITIGATION = "inline-mitigations-already-exist"
#: The exception kinds that accept the risk (fedramp_20x_vdr's disposition row 4).
ACCEPTING_KINDS = frozenset({"accepted-risk", "operational-requirement"})
#: The rulings that settle a row: no remediation deadline, not open work.
SETTLED = frozenset({FALSE_POSITIVE, FULLY_MITIGATED, ACCEPTED})
#: The rulings a mitigation gives; a row with one says no PAIN adjustment was applied.
MITIGATIONS = frozenset({FULLY_MITIGATED, PARTIALLY_MITIGATED})
#: `pain_adjustment` while the mitigation ladder (`req-stackarmor-vdr-mitigation`) is Backlog: PAIN is never lowered.
NO_PAIN_ADJUSTMENT = "none"

#: The row fields a ruling fills, null on a row whose finding no exception covers.
RULING_FIELDS = (
    "ruling",
    "exception_id",
    "exception_instance_id",
    "exception_kind",
    "exception_justification",
    "exception_approver",
    "exception_granted_at",
    "exception_description",
    "pain_adjustment",
)
#: The row fields that name what decided an evidence-backed LEV, null unless `lev_basis` is `evidence`.
LEV_EVIDENCE_FIELDS = ("lev_evaluation_id", "lev_evaluator", "lev_evaluated_at", "lev_evidence_ids")


def ruling(kind: str | None, justification: str | None, backed_pain: str | None) -> str | None:
    """The ruling one covering exception gives, by the exception rows of fedramp_20x_vdr's disposition table, in order.

    `false-positive`: kind `false-positive`, or `not-affected` with any justification except an inline mitigation.
    `fully-mitigated`: `not-affected` with an inline mitigation, or `mitigated` with a backed PAIN of N0. `accepted`:
    `accepted-risk` or `operational-requirement`. `partially-mitigated`: any other `mitigated`. None for no kind.
    """
    if kind == "false-positive" or (kind == "not-affected" and justification != INLINE_MITIGATION):
        return FALSE_POSITIVE
    if (kind == "not-affected" and justification == INLINE_MITIGATION) or (kind == "mitigated" and backed_pain == "N0"):
        return FULLY_MITIGATED
    if kind in ACCEPTING_KINDS:
        return ACCEPTED
    if kind == "mitigated":
        return PARTIALLY_MITIGATED
    return None


def _coverage_rows(inputs: dict[str, Any], *, db_alias: str) -> list[dict[str, Any]]:
    # compliance_core's runner, called as a function (its `search` argument is unused), as its own tests call it.
    return finding_exception_coverage(Search(), inputs, db_alias=db_alias)["rows"]


def covering_exceptions(
    finding_ids: Iterable[str], *, entity_id: str | None, db_alias: str
) -> dict[str, dict[str, Any]]:
    """`{finding id: the covering exception's fields}` for each of ``finding_ids`` that an exception covers now.

    One call of compliance_core's `finding-exception-coverage` (for one finding when ``entity_id`` is given). That runner
    returns at most its own `MAX_RESULTS` rows, sorted by finding id, so when a call comes back full, every wanted finding
    sorted after the last row returned is asked for by itself: nothing is silently left uncovered.
    """
    wanted = {str(f) for f in finding_ids if f}
    if not wanted:
        return {}
    if entity_id is not None:
        rows = _coverage_rows({"entity_id": str(entity_id)}, db_alias=db_alias)
    else:
        rows = _coverage_rows({"max_results": COVERAGE_MAX_RESULTS}, db_alias=db_alias)
        if len(rows) >= COVERAGE_MAX_RESULTS:
            last = str(rows[-1]["entity_id"])
            for finding in sorted(f for f in wanted if f > last):
                rows.extend(_coverage_rows({"entity_id": finding}, db_alias=db_alias))
    covered = {str(r["entity_id"]): r for r in rows if r["covered"] and str(r["entity_id"]) in wanted}
    exceptions = {
        str(e.entity_id): e
        for e in read_scope.node_relation(read_scope.DEFAULT_SCOPE, ComplianceException, db_alias=db_alias).filter(
            entity_id__in=sorted({str(r["exception_id"]) for r in covered.values() if r["exception_id"]})
        )
    }
    out: dict[str, dict[str, Any]] = {}
    for finding, row in covered.items():
        exception = exceptions.get(str(row["exception_id"]))
        if exception is None:
            continue  # retired between the two reads: it covers nothing now
        out[finding] = {
            "exception_id": str(exception.entity_id),
            "exception_instance_id": str(row["instance_id"]),
            "exception_kind": exception.kind,
            "exception_justification": exception.justification,
            "exception_approver": exception.approver,
            "exception_granted_at": exception.granted_at.isoformat() if exception.granted_at else None,
            # By compliance_core's convention the rationale: what was found, or the compensating control relied on.
            "exception_description": exception.description,
        }
    return out


def apply_ruling(row: dict[str, Any], exception: Mapping[str, Any] | None, backed_pain: str | None) -> None:
    """Fill the row's ruling fields and `open_work`; withhold `deadline_hours` when the ruling settles the row."""
    for name in RULING_FIELDS:
        row[name] = None
    row["open_work"] = True
    if exception is None:
        return
    row.update(exception)
    decided = ruling(exception["exception_kind"], exception["exception_justification"], backed_pain)
    row["ruling"] = decided
    if decided in MITIGATIONS:
        row["pain_adjustment"] = NO_PAIN_ADJUSTMENT
    if decided in SETTLED:
        row["open_work"] = False
        row["deadline_hours"] = None


def person_evidence(
    finding_of: Mapping[str, str | None], scheme: str, *, db_alias: str
) -> dict[str, dict[str, dict[str, set[str]]]]:
    """`{exposure id: {evaluation id: {factor: evidence ids}}}`: the evidence a person cites for a factor on an evaluation
    of ``scheme`` of the exposure, kept only when the exposure's finding also cites it (`req-fedramp-20x-vdr-effective-6`).

    ``finding_of`` maps each exposure to its finding. Shared by the method writer, which cites this evidence, and the
    `stackarmor-pain` row, which names it.
    """
    if not finding_of:
        return {}
    scope = read_scope.DEFAULT_SCOPE
    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    pairs = list(
        edges.filter(edge_type=EVALUATES_EDGE, to_entity_id__in=sorted(finding_of)).values_list(
            "from_entity_id", "to_entity_id"
        )
    )
    of_scheme = {
        str(e)
        for e in read_scope.node_relation(scope, VdrEvaluation, db_alias=db_alias)
        .filter(entity_id__in=sorted({str(f) for f, _ in pairs}), scheme=scheme)
        .values_list("entity_id", flat=True)
    }
    exposure_of = {str(e): str(x) for e, x in pairs if str(e) in of_scheme}
    if not exposure_of:
        return {}
    cited_by: dict[str, set[str]] = defaultdict(set)
    findings = sorted({str(f) for f in finding_of.values() if f})
    for finding, proof in edges.filter(edge_type=FINDING_EVIDENCE_EDGE, from_entity_id__in=findings).values_list(
        "from_entity_id", "to_entity_id"
    ):
        cited_by[str(finding)].add(str(proof))
    out: dict[str, dict[str, dict[str, set[str]]]] = defaultdict(lambda: defaultdict(lambda: defaultdict(set)))
    for evaluation, proof, properties in edges.filter(
        edge_type=FACTOR_EVIDENCE_EDGE, from_entity_id__in=sorted(exposure_of)
    ).values_list("from_entity_id", "to_entity_id", "properties"):
        exposure = exposure_of[str(evaluation)]
        factor = (properties or {}).get("factor")
        if factor and str(proof) in cited_by.get(str(finding_of.get(exposure)), set()):
            out[exposure][str(evaluation)][str(factor)].add(str(proof))
    return out


def lev_evidence(
    decided: Mapping[str, tuple[str | None, bool]], scheme: str, *, db_alias: str
) -> dict[str, dict[str, Any]]:
    """`{exposure id: the LEV evidence fields}` for exposures whose LEV an evidence-backed factor decided.

    ``decided`` maps each such exposure to `(its finding, the backed LEV)`. The evaluation named is the exposure's
    evaluation of ``scheme`` that states that value (one per exposure per scheme, by its key; the lowest id if the grid
    ever holds two). The evidence is what it cites for `likely_exploitable`: a person's evidence that the finding also
    cites, and a method's `CITES_INPUT` records that list the factor.
    """
    if not decided:
        return {}
    scope = read_scope.DEFAULT_SCOPE
    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    exposure_of = {
        str(e): str(x)
        for e, x in edges.filter(edge_type=EVALUATES_EDGE, to_entity_id__in=sorted(decided)).values_list(
            "from_entity_id", "to_entity_id"
        )
    }
    chosen: dict[str, VdrEvaluation] = {}
    for evaluation in read_scope.node_relation(scope, VdrEvaluation, db_alias=db_alias).filter(
        entity_id__in=sorted(exposure_of), scheme=scheme
    ):
        exposure = exposure_of[str(evaluation.entity_id)]
        value = evaluation.likely_exploitable
        if value is None or bool(value) is not decided[exposure][1]:
            continue
        held = chosen.get(exposure)
        if held is None or str(evaluation.entity_id) < str(held.entity_id):
            chosen[exposure] = evaluation
    if not chosen:
        return {}
    person = person_evidence({x: decided[x][0] for x in chosen}, scheme, db_alias=db_alias)
    method: dict[str, set[str]] = defaultdict(set)
    for evaluation, target, properties in edges.filter(
        edge_type=METHOD_INPUT_EDGE, from_entity_id__in=sorted(str(e.entity_id) for e in chosen.values())
    ).values_list("from_entity_id", "to_entity_id", "properties"):
        listed = (properties or {}).get("factors")
        if isinstance(listed, list) and LEV in listed:
            method[str(evaluation)].add(str(target))
    out: dict[str, dict[str, Any]] = {}
    for exposure, evaluation in chosen.items():
        eid = str(evaluation.entity_id)
        proofs = set(person.get(exposure, {}).get(eid, {}).get(LEV, set())) | method.get(eid, set())
        out[exposure] = {
            "lev_evaluation_id": eid,
            "lev_evaluator": evaluation.evaluator,
            "lev_evaluated_at": evaluation.evaluated_at.isoformat() if evaluation.evaluated_at else None,
            "lev_evidence_ids": sorted(proofs),
        }
    return out
