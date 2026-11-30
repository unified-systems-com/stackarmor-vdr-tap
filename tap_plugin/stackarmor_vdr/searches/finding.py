"""`stackarmor-finding`: one finding on one component under one owner (or under none), explained step by step (`req-stackarmor-vdr-finding`).

The row is `stackarmor-pain`'s own (`pain_rows`), found by its key, so no number here is computed a second time. What the row
does not carry (the programs behind a container, the vulnerability's readings, the evidenced factors) is read through the same
reads `stackarmor-pain` uses, and the words and steps are built by the Django-free `walkthrough`. Rows only; nothing is written.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tap_plugin.fedramp_20x_vdr.evaluations import backed_factors
from tap_plugin.fedramp_20x_vdr.searches.reach import reach_rows

from ..walkthrough import build
from . import pain

if TYPE_CHECKING:
    from tap_grid.models import Search

#: Besides `finding_id`, a row is named one of two ways, never both: by `row_key` (every row, an owner-less one included), or
#: by `component_id` and `owner_id` with an optional `container_id` (a row that has an owner).
BY_ROW_KEY = ("row_key",)
BY_OWNER = ("component_id", "owner_id")
INPUT_SCHEMA: dict[str, Any] = {
    **pain.INPUT_SCHEMA,
    "required": ["finding_id"],
    "properties": {
        **{k: v for k, v in pain.INPUT_SCHEMA["properties"].items() if k not in ("entity_id", "vuln_id", "max_results")},
        "finding_id": {"type": "string", "minLength": 1, "description": "The finding (required)."},
        "row_key": {
            "type": "string",
            "minLength": 1,
            "description": "The stackarmor-pain row's row_key; reaches every row, one with no owner included. Not with component_id or owner_id.",
        },
        "component_id": {"type": "string", "minLength": 1, "description": "The component it is on; with owner_id, instead of row_key."},
        "owner_id": {"type": "string", "minLength": 1, "description": "The owner: a program or a container; with component_id, instead of row_key."},
        "container_id": {"type": "string", "description": "The container, when one owner is reached through several; with owner_id."},
    },
}


def _named(inputs: dict[str, Any]) -> str:
    """Which way the row is named: `row_key` or `owner`; anything else is refused, naming what is missing or mixed."""
    if not isinstance(inputs.get("finding_id"), str) or not inputs["finding_id"]:
        raise ValueError("finding_id must be given")
    given = {k for k in (*BY_ROW_KEY, *BY_OWNER, "container_id") if inputs.get(k) not in (None, "")}
    if "row_key" in given:
        if given - {"row_key"}:
            raise ValueError(f"row_key names the row alone; drop {', '.join(sorted(given - {'row_key'}))}")
        if not isinstance(inputs["row_key"], str):
            raise ValueError("row_key must be a string")
        return "row_key"
    for key in BY_OWNER:
        if not isinstance(inputs.get(key), str) or not inputs[key]:
            raise ValueError(f"{key} must be given, or row_key instead (a row with no owner has only row_key)")
    return "owner"


def _matches(row: dict[str, Any], inputs: dict[str, Any], named: str) -> bool:
    if row["finding_id"] != inputs["finding_id"]:
        return False
    if named == "row_key":
        return row["row_key"] == inputs["row_key"]
    return (
        row["component_id"] == inputs["component_id"]
        and row["owner_id"] == inputs["owner_id"]
        and (not inputs.get("container_id") or row["container_id"] == inputs["container_id"])
    )


def stackarmor_finding(
    search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full"
) -> dict[str, Any]:
    """The breakdown and the twelve steps of one row, as rows told apart by `kind`.

    req-stackarmor-vdr-finding
    """
    props = INPUT_SCHEMA["properties"]
    unknown = sorted(set(inputs) - set(props))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    named = _named(inputs)
    scoring = {k: v for k, v in inputs.items() if k in pain.INPUT_SCHEMA["properties"]}
    p = pain._with_defaults({**scoring, "entity_id": inputs["finding_id"]}, db_alias=db_alias)  # noqa: SLF001
    matched = [r for r in pain.pain_rows(p, db_alias=db_alias) if _matches(r, inputs, named)]
    if not matched:
        return {
            "nodes": [], "edges": [], "rows": [],
            "info": {"row_count": 0},
            "warnings": {"not_found": ["no stackarmor-pain row of this finding matches the row named"]},
        }  # fmt: skip
    row = matched[0]
    reach = next(
        r
        for r in reach_rows({"entity_id": inputs["finding_id"]}, db_alias=db_alias)
        if r["component_id"] == row["component_id"]
        and r["owner_id"] == row["owner_id"]
        and r["container_id"] == row["container_id"]
    )
    program_ids = [prog["id"] for prog in reach["programs"]]
    resolved = pain.resolve_programs(program_ids, p["scheme"], db_alias=db_alias)
    vuln = pain._vulnerabilities([row["vuln_id"]], db_alias=db_alias).get(row["vuln_id"])  # noqa: SLF001
    # Backed factors are per exposure (`req-fedramp-20x-vdr-method`); a row with no exposure yet has none backed.
    exposure_id = row.get("exposure_id")
    factors = (
        backed_factors([exposure_id], scheme=p["evaluation_scheme"], db_alias=db_alias)[exposure_id]
        if exposure_id
        else dict(pain.NO_FACTORS)
    )
    extra = {
        "vuln": {
            "title": getattr(vuln, "title", None),
            "kev": getattr(vuln, "kev", None),
            "epss": getattr(vuln, "epss_score", None),
            "vector": getattr(vuln, "cvss_vector", None) or None,
            "version": getattr(vuln, "cvss_version", None) or None,
        },
        "programs": [
            {"name": prog["name"], "levels": resolved[prog["id"]][0], "source": resolved[prog["id"]][1], "m": resolved[prog["id"]][3]}
            for prog in reach["programs"]
        ],
        "factors": factors,
    }
    built = build(row, extra, p)
    out = [{"kind": "breakdown", **b} for b in built["breakdown"]] + [{"kind": "step", **s} for s in built["steps"]]
    info, warnings = pain.parameters_info(p)
    return {"nodes": [], "edges": [], "rows": out, "info": {"row_count": len(out), **info}, "warnings": warnings}
