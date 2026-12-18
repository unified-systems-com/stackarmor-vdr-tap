"""What a `stackarmor-pain` row shows of the decisions made about its finding (`req-stackarmor-vdr-search-18`, `-19`, `-21`).

**The ruling.** A compliance_core exception that covers the row's finding. Coverage is compliance_core's own computation,
its `finding-exception-coverage` runner (`req-compliance-core-exception-coverage`), called here rather than re-derived,
so "covered" means exactly its eight conditions. The covering exception's `kind` and `justification` give the ruling,
with the values and the order of the exception rows of fedramp_20x_vdr's disposition table (`report/records.py`,
`disposition`), so a row and the FedRAMP report built from the same grid name the finding alike. A false positive, a
full mitigation and an acceptance settle the row: it shows no remediation deadline and is not open work. A mitigation
(`mitigated`) does not: as in the FedRAMP report, it is partially mitigated, stays open with its deadline, and its PAIN
is not lowered (`req-stackarmor-vdr-mitigation` is Backlog). No backed PAIN makes it a full mitigation (Q200).

The records behind the row's LEV and IRV are the base's analysis resolutions (`factor_sources`), named on the row by
`searches.pain`; nothing here reads them. The ruling is a Search-side read: the method writer's evaluation is not changed
by it.

Reads go through `tap_grid.gryphon.read_scope` with the caller's `db_alias`; nothing is written.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from tap_plugin.compliance_core.models.compliance_exception import ComplianceException
from tap_plugin.compliance_core.searches.exception_coverage import MAX_RESULTS as COVERAGE_MAX_RESULTS
from tap_plugin.compliance_core.searches.exception_coverage import finding_exception_coverage
from tap_plugin.fedramp_20x_vdr.report.records import (
    ACCEPTED,
    FALSE_POSITIVE,
    FULLY_MITIGATED,
    PARTIALLY_MITIGATED,
)

from tap_grid.gryphon import read_scope
from tap_grid.models import Search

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


def ruling(kind: str | None, justification: str | None) -> str | None:
    """The ruling one covering exception gives, by the exception rows of fedramp_20x_vdr's disposition table, in order.

    `false-positive`: kind `false-positive`, or `not-affected` with any justification except an inline mitigation.
    `fully-mitigated`: `not-affected` with an inline mitigation. `accepted`: `accepted-risk` or
    `operational-requirement`. `partially-mitigated`: `mitigated`, whatever the PAIN (Q200). None for no kind.
    """
    if kind == "false-positive" or (kind == "not-affected" and justification != INLINE_MITIGATION):
        return FALSE_POSITIVE
    if kind == "not-affected" and justification == INLINE_MITIGATION:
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


def apply_ruling(row: dict[str, Any], exception: Mapping[str, Any] | None) -> None:
    """Fill the row's ruling fields and `open_work`; withhold `deadline_hours` when the ruling settles the row."""
    for name in RULING_FIELDS:
        row[name] = None
    row["open_work"] = True
    if exception is None:
        return
    row.update(exception)
    decided = ruling(exception["exception_kind"], exception["exception_justification"])
    row["ruling"] = decided
    if decided in MITIGATIONS:
        row["pain_adjustment"] = NO_PAIN_ADJUSTMENT
    if decided in SETTLED:
        row["open_work"] = False
        row["deadline_hours"] = None
