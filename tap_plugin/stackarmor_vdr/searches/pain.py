"""The stackArmor PAIN Searches, as `module` Search runners (`req-stackarmor-vdr-search`).

`stackarmor-pain` scores every open vulnerability finding the base's reach (`fedramp_20x_vdr`) ties to an owner: it reads the
profile stamps of the programs involved, reduces them with the base's reducer, then computes the impact, the score, the
exposure and the deadline. `stackarmor-assets` shows the profile each node resolves to, from the programs it runs. Both read
through `tap_grid.gryphon.read_scope` with the caller's `db_alias`, return rows and write nothing; the Search nodes that point
at them are the instance's.

A row whose `classification` is `unclassified` (its profile rests on the unclassified default: `profile_source` `default`
or `empty-stamp`, or a container with such a program), or whose `multi_agency_source` is `assumed`, is the
conservative compatibility result and is not an evidenced, agency-specific derivation of the method. Every row is also
``uncapped``: the memo's intended-use ceiling is not applied, so every result is the uncapped (compatibility) subset.

Parameters live in ``INPUT_SCHEMA``, once: a Search node copies it as its ``input_schema`` and the runner fills any missing
input from it, so a caller that passes nothing gets the same answer as the Search. The archetype catalog is not here; it is
the `archetype` nodes.
"""

from __future__ import annotations

import copy
from collections import Counter, defaultdict
from collections.abc import Callable
from decimal import Decimal
from typing import Any

from tap_plugin.compliance_core.models.compliance_vulnerability import ComplianceVulnerability
from tap_plugin.fedramp_20x_vdr.analysis import factor_sources
from tap_plugin.fedramp_20x_vdr.deadlines import deadline_hours
from tap_plugin.fedramp_20x_vdr.exposures import open_exposure_rows
from tap_plugin.fedramp_20x_vdr.levels import exposure_column, reduce_profiles
from tap_plugin.fedramp_20x_vdr.searches.reach import reach_rows

from tap_grid.grift.subgraph import serialize_edge_full, serialize_edge_lite, serialize_node_full, serialize_node_lite
from tap_grid.gryphon import read_scope
from tap_grid.models import Search

from .. import rulings
from ..impact import parse_impact
from ..models.archetype import Archetype
from ..models.asset_profile import AssetProfile
from ..policy import PolicyError, validate_policy
from ..score import score

PROFILES_EDGE = "PROFILES_PROGRAM__stackarmor_vdr"
PROFILES_HOST_EDGE = "PROFILES_HOST__stackarmor_vdr"
PROFILES_GROUP_EDGE = "PROFILES_HOST_GROUP__stackarmor_vdr"
MEMBER_OF_GROUP_EDGE = "MEMBER_OF_HOST_GROUP__computing_core"
ARCHETYPE_EDGE = "USES_ARCHETYPE__stackarmor_vdr"
RUNS_PROGRAM_EDGE = "RUNS_PROGRAM__computing_core"
DEFAULT_MAX_RESULTS = 1000
MAX_RESULTS = 5000
_NUMBER: dict[str, Any] = {"type": "number", "minimum": 0}

INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "impact_weights": {
            "type": "object",
            "description": "CVSS impact weights by level.",
            "default": {"none": 0, "low": 0.22, "high": 0.56},
            "required": ["none", "low", "high"],
            "additionalProperties": False,
            "properties": {"none": _NUMBER, "low": _NUMBER, "high": _NUMBER},
        },
        "requirement_weights": {
            "type": "object",
            "description": "Security requirement weights by level.",
            "default": {"low": 0.5, "medium": 1.0, "high": 1.5},
            "required": ["low", "medium", "high"],
            "additionalProperties": False,
            "properties": {"low": _NUMBER, "medium": _NUMBER, "high": _NUMBER},
        },
        "u1": {**_NUMBER, "default": 0.28, "description": "U below this is Minimal (the memo's theta1 times D_H)."},
        "u2": {**_NUMBER, "default": 0.56, "description": "U below this is Narrow (the memo's theta2 times D_H)."},
        "theta3": {
            **_NUMBER,
            "default": 0.933,
            "description": "S below this is Disruptive, at or above it Debilitating.",
        },
        "multi_agency": {"type": "integer", "enum": [0, 1], "default": 1, "description": "The affected-agency flag m."},
        # Q209c: upper case is accepted and read as lower case (`fedramp_class_of`).
        "fedramp_class": {"type": "string", "enum": ["a", "b", "c", "d", "A", "B", "C", "D"], "default": "d"},
        "scheme": {"type": "string", "minLength": 1, "default": "stackarmor", "description": "Stamp scheme to read."},
        "entity_id": {
            "type": "string",
            "description": "One finding (stackarmor-pain) or one node (stackarmor-assets).",
        },
        "vuln_id": {"type": "string", "description": "Only the rows of one vulnerability (stackarmor-pain)."},
        "run_configuration_id": {
            "type": "string",
            "description": "The stackarmor_eval run configuration whose settings are the defaults; needed only when "
            "the collector has several.",
        },
        "max_results": {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS, "default": DEFAULT_MAX_RESULTS},
    },
}

_UNSTAMPED = (None, None, None)
#: The scheme the method writes (George, 2026-11-29); the scheme `factor_sources` is asked under.
METHOD_SCHEME = "stackarmor"

#: The names of the method's seeded policy records (`stackarmor_vdr__method_policy`, `req-stackarmor-vdr-policy`), one
#: per documented default. A row that used a default names it in its provenance, and the method writer cites the record.
DEFAULT_UNCLASSIFIED = "unclassified_is_high"
#: The profile sources that rest on the unclassified default: no stamp, or a stamp that leaves an objective without a value.
UNCLASSIFIED_SOURCES = ("default", "empty-stamp")
DEFAULT_MISSING_VECTOR = "missing_vector_is_high"
DEFAULT_AGENCY_FLAG = "unstated_agency_flag_is_one"


#: The method's governed parameters: the method writer's configuration settings (`req-stackarmor-vdr-config`) and the
#: Searches' defaults. The memo's values are their `INPUT_SCHEMA` defaults, used when no configuration is found.
GOVERNED = (
    "impact_weights",
    "requirement_weights",
    "u1",
    "u2",
    "theta3",
    "multi_agency",
    "fedramp_class",
)
#: The method writer's registry key: its configuration's settings are the Searches' defaults.
EVAL_COLLECTOR = "stackarmor_vdr:stackarmor_eval"


def memo_defaults() -> dict[str, Any]:
    """The memo's value of every governed parameter, from `INPUT_SCHEMA` (the one place they are written)."""
    props = INPUT_SCHEMA["properties"]
    return {key: copy.deepcopy(props[key]["default"]) for key in GOVERNED}


def configured_parameters(run_configuration_id: str | None = None, *, db_alias: str) -> dict[str, Any]:
    """The governed parameters a Search defaults to (`req-stackarmor-vdr-config-4`).

    The settings of the method writer's run configuration (the one named, or the only one), so a page agrees with the
    stored evaluations; else the memo's defaults. Never raises for want of a configuration: ``source`` says which
    (`run_configuration` or `memo`), ``warning`` why the memo's were used, and the configuration's ``id`` and
    ``version`` are carried when one was used: the version names the revision, so no history table is read.
    """
    from tap_cares.models import Collector, RunConfiguration

    scope = read_scope.DEFAULT_SCOPE
    fallback = {"source": "memo", "values": memo_defaults()}
    collector = (
        read_scope.node_relation(scope, Collector, db_alias=db_alias)
        .filter(collector_registry=EVAL_COLLECTOR)
        .values_list("entity_id", flat=True)
        .first()
    )
    ids = (
        sorted(
            str(c)
            for c in read_scope.edge_relation(scope, db_alias=db_alias)
            .filter(edge_type="CONFIGURES", to_entity_id=collector)
            .values_list("from_entity_id", flat=True)
        )
        if collector
        else []
    )
    configurations = {
        str(c.entity_id): c for c in read_scope.node_relation(scope, RunConfiguration, db_alias=db_alias).filter(entity_id__in=ids)
    }
    if run_configuration_id:
        chosen = configurations.get(str(run_configuration_id))
        if chosen is None:
            return {**fallback, "warning": f"run configuration {run_configuration_id} of {EVAL_COLLECTOR} was not found"}
    elif len(configurations) == 1:
        (chosen,) = configurations.values()
    else:
        reason = "has no run configuration" if not configurations else f"has {len(configurations)} run configurations"
        return {**fallback, "warning": f"{EVAL_COLLECTOR} {reason}; pass run_configuration_id to choose one"}
    settings = chosen.settings or {}
    values = {**memo_defaults(), **{k: settings[k] for k in GOVERNED if k in settings}}
    missing = [k for k in GOVERNED if k not in settings]
    try:
        if missing:
            raise PolicyError(f"the configuration lacks {', '.join(missing)}")
        validate_policy(values)
    except (PolicyError, KeyError, TypeError, ValueError) as exc:
        return {**fallback, "warning": f"run configuration {chosen.entity_id} cannot be used ({exc})"}
    version = (
        read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(pk=chosen.entity_id)
        .values_list("version", flat=True)
        .first()
    )
    return {
        "source": "run_configuration",
        "values": values,
        "id": str(chosen.entity_id),
        "version": version,
    }


CLASSES = ("a", "b", "c", "d")


def fedramp_class_of(value: Any) -> Any:
    """A FedRAMP class given in upper case (`A` to `D`) as its lower-case name (George, Q209c); any other value as it is,
    for the reader to refuse (`req-stackarmor-vdr-search-25`)."""
    if isinstance(value, str) and value.lower() in CLASSES and len(value) == 1:
        return value.lower()
    return value


def _with_defaults(inputs: dict[str, Any], *, db_alias: str | None = None) -> dict[str, Any]:
    """Every input, defaulted: an explicit input, else (with ``db_alias``) the method writer's configuration, else the
    memo. ``p["_parameters"]`` says where the governed defaults came from."""
    props = INPUT_SCHEMA["properties"]
    unknown = sorted(set(inputs) - set(props))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    merged = {key: sub["default"] for key, sub in props.items() if "default" in sub}
    source: dict[str, Any] = {"source": "memo", "values": memo_defaults()}
    if db_alias is not None:
        source = configured_parameters(inputs.get("run_configuration_id"), db_alias=db_alias)
        merged.update(copy.deepcopy(source["values"]))
    merged.update({k: v for k, v in inputs.items() if v is not None})
    merged["fedramp_class"] = fedramp_class_of(merged.get("fedramp_class"))
    validate_policy(merged)  # a weight or threshold outside the method's domain is refused before any row is scored
    merged["_parameters"] = {k: v for k, v in source.items() if k != "values"}
    return merged


def parameters_info(p: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """`(info, warnings)` entries a Search result carries about where its default parameters came from."""
    source = p.get("_parameters") or {"source": "memo"}
    info = {"parameters": {k: v for k, v in source.items() if k != "warning"}}
    warnings = {"memo_defaults": [source["warning"]]} if source.get("warning") else {}
    return info, warnings


def _fmt(value: Decimal) -> str:
    return f"{value:.6f}"


def _stamp_triples(
    program_ids: list[str],
    scheme: str,
    *,
    db_alias: str,
    cited: dict[str, set[str]] | None = None,
    edge_type: str = PROFILES_EDGE,
    stamps_of: dict[str, set[str]] | None = None,
) -> dict[str, list[tuple[tuple[str | None, ...], tuple[str, ...], int | None]]]:
    """For each target (a program, host or host group, by ``edge_type``), one `(levels, origins, multi_agency)` per stamp
    of the scheme. ``stamps_of`` receives, per target, the entity ids of the stamps read.

    ``levels`` is the stamp's value per objective (an explicit value, else the highest value of the archetypes it names,
    else None), and ``origins`` is `explicit`, `archetype` or `none` for each. When ``cited`` is given, it receives, per
    program, the entity ids of the stamps read and of the archetypes they name: what the method writer cites.
    """
    scope = read_scope.DEFAULT_SCOPE
    edges = read_scope.edge_relation(scope, db_alias=db_alias)
    pairs = list(
        edges.filter(edge_type=edge_type, to_entity_id__in=program_ids).values_list(
            "from_entity_id", "to_entity_id"
        )
    )
    stamp_ids = sorted({str(stamp) for stamp, _ in pairs})
    stamps = {
        str(row.entity_id): row
        for row in read_scope.node_relation(scope, AssetProfile, db_alias=db_alias).filter(
            entity_id__in=stamp_ids, scheme=scheme
        )
    }
    names: dict[str, list[str]] = defaultdict(list)  # stamp -> archetype ids
    for stamp, archetype in edges.filter(edge_type=ARCHETYPE_EDGE, from_entity_id__in=sorted(stamps)).values_list(
        "from_entity_id", "to_entity_id"
    ):
        names[str(stamp)].append(str(archetype))
    archetypes = {
        str(row.entity_id): (row.cr, row.ir, row.ar)
        for row in read_scope.node_relation(scope, Archetype, db_alias=db_alias).filter(
            entity_id__in=sorted({a for ids in names.values() for a in ids})
        )
    }
    out: dict[str, list[tuple[tuple[str | None, ...], tuple[str, ...], int | None]]] = defaultdict(list)
    for stamp, program in pairs:
        row = stamps.get(str(stamp))
        if row is None:
            continue  # another scheme, or tombstoned
        named = [archetypes[a] for a in names.get(str(stamp), []) if a in archetypes]
        if stamps_of is not None:
            stamps_of.setdefault(str(program), set()).add(str(stamp))
        if cited is not None:
            cited.setdefault(str(program), set()).add(str(stamp))
            cited[str(program)].update(a for a in names.get(str(stamp), []) if a in archetypes)
        from_archetype = reduce_profiles(named) if named else _UNSTAMPED
        levels: list[str | None] = []
        origins: list[str] = []
        for explicit, inherited in zip((row.cr, row.ir, row.ar), from_archetype, strict=True):
            if explicit:
                levels.append(explicit)
                origins.append("explicit")
            elif inherited:
                levels.append(inherited)
                origins.append("archetype")
            else:
                levels.append(None)
                origins.append("none")
        out[str(program)].append((tuple(levels), tuple(origins), row.multi_agency))
    return out


def resolve_programs(
    program_ids: list[str],
    scheme: str,
    *,
    db_alias: str,
    cited: dict[str, set[str]] | None = None,
    edge_type: str = PROFILES_EDGE,
    stamps_of: dict[str, set[str]] | None = None,
) -> dict[str, tuple[tuple[str, str, str], str, bool, int | None]]:
    """`{target: ((cr, ir, ar), profile_source, stamped, multi_agency)}`, for programs or, by ``edge_type``, hosts or groups.

    An unstamped target is High and `default`; a target whose stamps leave an objective with no value (no explicit value and
    no readable archetype) is High there and `empty-stamp`. `multi_agency` is the highest value any of the target's stamps states
    (1 beats 0), or None when no stamp states one.
    """
    stamps = _stamp_triples(
        sorted(set(program_ids)), scheme, db_alias=db_alias, cited=cited, edge_type=edge_type, stamps_of=stamps_of
    )
    out: dict[str, tuple[tuple[str, str, str], str, bool, int | None]] = {}
    for program in set(program_ids):
        found = stamps.get(program, [])
        profile = reduce_profiles([levels for levels, _, _ in found])
        origins = {origin for _, got, _ in found for origin in got}
        if not found:
            source = "default"
        elif "none" in origins:
            source = "empty-stamp"
        elif "archetype" in origins:
            source = "archetype"
        else:
            source = "override"
        stated = [m for _, _, m in found if m is not None]
        out[program] = (profile, source, bool(found), max(stated) if stated else None)
    return out


def _vulnerabilities(vuln_ids: list[str], *, db_alias: str) -> dict[str, Any]:
    return {
        str(row.entity_id): row
        for row in read_scope.node_relation(
            read_scope.DEFAULT_SCOPE, ComplianceVulnerability, db_alias=db_alias
        ).filter(entity_id__in=sorted(set(vuln_ids)))
    }


def _entity_types(ids: set[str], *, db_alias: str) -> dict[str, str]:
    """`{entity id: entity type}` for the live entities among `ids`, so a page can link a row to the right viewer."""
    if not ids:
        return {}
    return {
        str(pk): kind
        for pk, kind in read_scope.node_relation(read_scope.DEFAULT_SCOPE, None, db_alias=db_alias)
        .filter(pk__in=sorted(ids))
        .values_list("pk", "entity_type")
    }


def _row_key(row: dict[str, Any]) -> tuple[Any, ...]:
    return (row.get("finding_id"), row.get("component_id"), row.get("owner_id"), row.get("container_id"))


def row_key(row: dict[str, Any]) -> str:
    """The row's place within its finding, as one string that is never empty (`req-stackarmor-vdr-finding-12`).

    Owner kind, component, owner and container, joined with `:`; an absent one is an empty segment. A row with no owner has
    no `owner_id` (and a finding with no carrier no `component_id`), so a link built from those fields has no value to fill;
    this key always has one. It is compared whole and never parsed.
    """
    return ":".join(
        "" if v is None else str(v) for v in (row["owner_kind"], row["component_id"], row["owner_id"], row["container_id"])
    )


def exposure_ids_of(reach: list[dict[str, Any]], *, entity_id: str | None, db_alias: str) -> dict[tuple[Any, ...], str]:
    """`{reach row key: exposure id}` for the reach rows that have an open exposure (`req-fedramp-20x-vdr-exposure`).

    A row the exposure collector has not yet kept has none, and reads every backed factor as `None` (the worst case).
    """
    if not reach:
        return {}
    out: dict[tuple[Any, ...], str] = {}
    for x in open_exposure_rows(db_alias, finding_id=entity_id):
        if not x.get("in_reach", True):
            continue
        # A source exposure (req-fedramp-20x-vdr-exposure-7) stands for several reach rows, one per binary and finding;
        # its `members` name each, so every one of those rows finds it. Any other exposure is its own row.
        for member in x.get("members") or [x]:
            out[_row_key(member)] = x["exposure_id"]
    return out


#: `deadline(fedramp_class, level, column) -> hours | None`, as `deadline_reader` gives it.
Deadline = Callable[[str, str, str], "int | None"]
#: The row fields that name the records behind LEV and IRV (`req-stackarmor-vdr-search-20`), each null when no record
#: decided the value.
RECORD_FIELDS = ("lev_level", "lev_record_ids", "lev_analyzers", "irv_level", "irv_record_ids", "irv_analyzers")


def pain_rows(p: dict[str, Any], *, db_alias: str) -> list[dict[str, Any]]:
    """Every scored row for already-defaulted inputs `p`; the one computation both Search runners share.

    PAIN is the method's (`score_rows`). LEV and IRV are the base's resolutions of the analysis records for the row's
    open exposure (`factor_sources`, `req-stackarmor-vdr-search-16`), each `None` read as true; each row carries its
    ``exposure_id``, null while the exposure collector has not kept it, and such a row reads both as true. Then what was
    decided about the finding reaches the row (`rulings`): the exception that covers it.
    """
    reach = reach_rows({"entity_id": p["entity_id"]} if p.get("entity_id") else {}, db_alias=db_alias)
    exposure_of = exposure_ids_of(reach, entity_id=p.get("entity_id"), db_alias=db_alias)
    exposure_ids = [exposure_of.get(_row_key(r)) for r in reach]
    sources = factor_sources(sorted({x for x in exposure_ids if x}), scheme=METHOD_SCHEME, db_alias=db_alias)
    scored = score_rows(reach, p, db_alias=db_alias)
    covering = rulings.covering_exceptions(
        {r["finding_id"] for r in reach}, entity_id=p.get("entity_id"), db_alias=db_alias
    )
    deadline = deadline_reader(db_alias=db_alias)
    out: list[dict[str, Any]] = []
    for (row, _provenance), exposure_id in zip(scored, exposure_ids, strict=True):
        row["exposure_id"] = exposure_id
        place_row(row, sources.get(exposure_id) if exposure_id else None, deadline)
        rulings.apply_ruling(row, covering.get(str(row["finding_id"])))
        out.append(row)
    return out


def _record_fields(prefix: str, source: dict[str, Any] | None) -> dict[str, Any]:
    """`<prefix>_level`, `_record_ids` and `_analyzers` of one factor's source; all null when no record decided it."""
    if source is None or source.get("value") is None:
        return {f"{prefix}_level": None, f"{prefix}_record_ids": None, f"{prefix}_analyzers": None}
    return {
        f"{prefix}_level": source["level"],
        f"{prefix}_record_ids": list(source["record_ids"]),
        f"{prefix}_analyzers": list(source["analyzers"]),
    }


def deadline_reader(*, db_alias: str) -> Deadline:
    """`deadline(fedramp_class, level, column) -> hours | None`, reading each distinct cell once per call
    (`req-stackarmor-vdr-search-17`).

    The deadline depends only on (class, level, column), so it is read once per distinct cell in this call, not once per
    row: at most a few dozen reads where a production grid has tens of thousands of rows. The memo lives only as long as
    the reader, so an edited timeframe row is read fresh by the next call (no process-lifetime cache).
    """
    deadlines: dict[tuple[str, str, str], int | None] = {}

    def deadline(fedramp_class: str, level: str, column: str) -> int | None:
        cell = (fedramp_class, level, column)
        if cell not in deadlines:
            deadlines[cell] = deadline_hours(fedramp_class, level, column, db_alias=db_alias)
        return deadlines[cell]

    return deadline


def place_row(row: dict[str, Any], sources: dict[str, Any] | None, deadline: Deadline) -> None:
    """Fill a scored row's LEV, IRV, exposure column and deadline from its exposure's ``sources`` (`factor_sources`).

    LEV and IRV are the base's (`req-stackarmor-vdr-exposure-5`): the resolution's value, `None` (no record, or no
    exposure yet) read as true. `lev_basis` is `record` when a record decided LEV, else `unanalyzed`.
    """
    lev_source = (sources or {}).get("likely_exploitable")
    irv_source = (sources or {}).get("internet_reachable")
    lev_value = lev_source.get("value") if lev_source else None
    irv_value = irv_source.get("value") if irv_source else None
    row["lev"] = lev_value is not False
    row["lev_basis"] = "record" if lev_value is not None else "unanalyzed"
    row.update(_record_fields("lev", lev_source))
    row["irv"] = irv_value is not False
    row.update(_record_fields("irv", irv_source))
    row["column"] = exposure_column(lev_value, irv_value)
    row["deadline_hours"] = deadline(row["fedramp_class"], row["pain"], row["column"])


def host_groups(host_ids: set[str], *, db_alias: str) -> dict[str, set[str]]:
    """`{host: its host groups}` through computing_core's `MEMBER_OF_HOST_GROUP`; a host may be in several groups."""
    out: dict[str, set[str]] = defaultdict(set)
    if not host_ids:
        return out
    for host, group in (
        read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias=db_alias)
        .filter(edge_type=MEMBER_OF_GROUP_EDGE, from_entity_id__in=sorted(host_ids))
        .values_list("from_entity_id", "to_entity_id")
    ):
        out[str(host)].add(str(group))
    return out


def score_rows(
    reach: list[dict[str, Any]], p: dict[str, Any], *, db_alias: str
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Score reach-shaped rows under inputs `p`: the PAIN of each, `(row, provenance)` per row.

    The method computes PAIN only (Q201a); `place_row` adds the base's LEV and IRV, the column and the deadline to a
    Search row. The provenance is what the method writer cites (`req-stackarmor-vdr-method-writer-4`): ``inputs`` (the
    entity ids of the stamps and archetypes read), ``vuln`` (the vulnerability, when it exists) and ``defaults`` (the
    names of the documented defaults the PAIN used).
    """
    # A program owner's stamps are read even when its row's `programs` no longer names it (an exposure the reach dropped):
    # otherwise its row would fall to the host or group level and a weaker stamp there could decide it.
    program_ids = [prog["id"] for row in reach for prog in row["programs"]] + [
        row["owner_id"] for row in reach if row["owner_kind"] == "program" and row.get("owner_id")
    ]
    cited: dict[str, set[str]] = {}
    stamps_of: dict[str, set[str]] = {}
    resolved = resolve_programs(program_ids, p["scheme"], db_alias=db_alias, cited=cited, stamps_of=stamps_of)
    # The host and host-group levels (req-stackarmor-vdr-stamp-10, -11): read once for every row's host.
    hosts = {str(r["host_id"]) for r in reach if r.get("host_id")}
    groups_of = host_groups(hosts, db_alias=db_alias)
    by_host = {
        h: v
        for h, v in resolve_programs(
            sorted(hosts), p["scheme"], db_alias=db_alias, cited=cited, edge_type=PROFILES_HOST_EDGE, stamps_of=stamps_of
        ).items()
        if v[2]
    }
    by_group = {
        g: v
        for g, v in resolve_programs(
            sorted({g for gs in groups_of.values() for g in gs}),
            p["scheme"],
            db_alias=db_alias,
            cited=cited,
            edge_type=PROFILES_GROUP_EDGE,
            stamps_of=stamps_of,
        ).items()
        if v[2]
    }
    vulns = _vulnerabilities([row["vuln_id"] for row in reach if row.get("vuln_id")], db_alias=db_alias)
    types = _entity_types(
        {x for r in reach for x in (r["owner_id"], r["component_id"], r["container_id"]) if x}, db_alias=db_alias
    )
    rows: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for r in reach:
        defaults: set[str] = set()
        host = str(r["host_id"]) if r.get("host_id") else None
        involved_programs = [r["owner_id"]] if r["owner_kind"] == "program" else [prog["id"] for prog in r["programs"]]
        program_stamped = any(resolved.get(prog, (None, None, False))[2] for prog in involved_programs if prog)
        level_targets: list[str] = []  # the host or groups whose stamps decide the row, below the program level
        if not program_stamped and host in by_host:
            level_targets, profile_source, table = [host], "host", by_host
        elif not program_stamped and any(g in by_group for g in groups_of.get(host or "", ())):
            level_targets = sorted(g for g in groups_of[host or ""] if g in by_group)
            profile_source, table = "group", by_group
        if level_targets:
            # Program, then host, then group (Q5c); stricter per objective only among the profiles of one level.
            cr_ir_ar = reduce_profiles([table[t][0] for t in level_targets])
            stated_all = [table[t][3] for t in level_targets]
            involved = level_targets
            if any(table[t][1] in UNCLASSIFIED_SOURCES for t in level_targets):
                defaults.add(DEFAULT_UNCLASSIFIED)
        elif not program_stamped:
            # No stamp at any level: the unclassified default, High on all three (req-stackarmor-vdr-stamp-12).
            cr_ir_ar, profile_source, stated_all = reduce_profiles([]), "default", [None]
            involved = [prog for prog in involved_programs if prog]
            defaults.add(DEFAULT_UNCLASSIFIED)
        elif r["owner_kind"] == "program" and r.get("owner_id") in resolved:
            cr_ir_ar, profile_source, _, stated = resolved[r["owner_id"]]
            stated_all = [stated]
            involved = [r["owner_id"]]
            if profile_source in UNCLASSIFIED_SOURCES:
                defaults.add(DEFAULT_UNCLASSIFIED)
        elif r["owner_kind"] == "program":
            # A program owner the grid no longer names (an exposure the reach dropped): nothing is known, so High.
            cr_ir_ar, profile_source, stated_all, involved = reduce_profiles([]), "default", [None], []
            defaults.add(DEFAULT_UNCLASSIFIED)
        else:
            # A container (or an owner the grid could not name) is the reduction of the programs involved.
            involved = [prog["id"] for prog in r["programs"]]
            cr_ir_ar = reduce_profiles([resolved[prog][0] for prog in involved])
            # A row with no owner and no program behind it is nothing's profile: the default, as for a program the grid
            # no longer names; with programs (an exposure degraded to no owner) it is their reduction, as for a container.
            profile_source = "container" if involved or r["owner_kind"] == "container" else "default"
            stated_all = [resolved[prog][3] for prog in involved] or [None]
            if not involved or any(resolved[prog][1] in UNCLASSIFIED_SOURCES for prog in involved):
                defaults.add(DEFAULT_UNCLASSIFIED)  # no program, or one with no stamp or archetype: High
        # The flag: what the stamps say, the higher value winning; a program that says nothing counts as the input default.
        multi_agency = max(p["multi_agency"] if m is None else m for m in stated_all)
        multi_agency_source = "stamp" if all(m is not None for m in stated_all) else "assumed"
        if multi_agency_source == "assumed":
            defaults.add(DEFAULT_AGENCY_FLAG)
        vuln = vulns.get(r["vuln_id"]) if r.get("vuln_id") else None
        impact = parse_impact(getattr(vuln, "cvss_vector", None), getattr(vuln, "cvss_version", None))
        if impact.source == "assumed":
            defaults.add(DEFAULT_MISSING_VECTOR)
        result = score(
            impact.vector,
            cr_ir_ar,
            multi_agency,
            impact_weights=p["impact_weights"],
            requirement_weights=p["requirement_weights"],
            u1=p["u1"],
            u2=p["u2"],
            theta3=p["theta3"],
        )
        inputs = {x for prog in involved for x in cited.get(prog, ())}
        profiles = sorted({x for target in involved for x in stamps_of.get(target, ())})
        row = {
            "finding_id": r["finding_id"],
            "vuln_id": r["vuln_id"],
            "cve": getattr(vuln, "vuln_id", None),
            "component": r["component"],
            "component_type": types.get(r["component_id"]),
            "owner_type": types.get(r["owner_id"]),
            "container_type": types.get(r["container_id"]) if r["container_id"] else None,
            "component_id": r["component_id"],
            "container_id": r["container_id"],
            "container": r["container"],
            "owner_kind": r["owner_kind"],
            "owner_id": r["owner_id"],
            "owner": r["owner"],
            "row_key": row_key(r),
            "scheme": p["scheme"],
            "host_id": r.get("host_id"),
            "host": r.get("host"),
            # Why a no-owner row has no owner, from the base's reach (req-fedramp-20x-vdr-reach-18); null when owned.
            "no_owner_reason": r.get("no_owner_reason"),
            # The vendor VEX statements on the row's package stream, from the base's reach (req-fedramp-20x-vdr-vex):
            # shown, never scored. A statement changes no factor here (George, atc2 Q39f option a).
            "vex": list(r.get("vex") or []),
            "profile_source": profile_source,
            # Separate from where the profile came from: whether it rests on the unclassified default (High on all
            # three). atc2's Q-rs1 ruling under George's V4 text ("the row is unclassified and its source reads default").
            "classification": "unclassified" if DEFAULT_UNCLASSIFIED in defaults else "classified",
            "profiles": profiles,
            "impact_source": impact.source,
            "c": impact.c,
            "i": impact.i,
            "a": impact.a,
            "subsequent": list(impact.subsequent) if impact.subsequent else None,
            "cr": cr_ir_ar[0],
            "ir": cr_ir_ar[1],
            "ar": cr_ir_ar[2],
            "u": _fmt(result.u),
            "s": _fmt(result.s),
            "word": result.word,
            "m": multi_agency,
            "multi_agency_source": multi_agency_source,
            "pain": result.pain,
            "pain_rank": int(result.pain[1:]),
            "fedramp_class": p["fedramp_class"],
            "uncapped": True,  # the intended-use ceiling is not applied (`req-stackarmor-vdr-search-15`)
        }
        provenance = {
            "inputs": inputs,
            "vuln": str(vuln.entity_id) if vuln is not None else None,
            "defaults": defaults,
        }
        rows.append((row, provenance))
    return rows


def stackarmor_pain(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """One row per open finding per owner per container, each with the score and every input behind it.

    req-stackarmor-vdr-search-1
    """
    p = _with_defaults(inputs, db_alias=db_alias)
    rows = pain_rows(p, db_alias=db_alias)
    if p.get("vuln_id"):
        rows = [r for r in rows if r["vuln_id"] == p["vuln_id"]]
    return _envelope(rows, p["max_results"], p)


SUMMARY_VIEWS = ("by_pain", "assumptions")
SUMMARY_INPUT_SCHEMA: dict[str, Any] = {
    **INPUT_SCHEMA,
    "properties": {
        **{k: v for k, v in INPUT_SCHEMA["properties"].items() if k not in ("entity_id", "vuln_id", "max_results")},
        "view": {"type": "string", "enum": list(SUMMARY_VIEWS), "default": "by_pain"},
    },
}


def stackarmor_summary(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """Counts of the `stackarmor-pain` rows, for charts and cards (`req-stackarmor-vdr-summary`).

    `by_pain`: one row for each N-level N1 to N5 (`pain`, `rows`, `percent`), counting the open-work rows only.
    `assumptions`: one row of counts (`rows`, `unclassified` (rows whose `classification` is `unclassified`),
    `empty_stamp`, `container_owned`, `host`, `group`, `default`, `archetype`, `override`, `assumed_impact`,
    `assumed_agency`, `stamped_agency`, `settled` (rows a ruling settled)), so a reader sees how much of the result is
    the conservative result.
    """
    props = SUMMARY_INPUT_SCHEMA["properties"]
    unknown = sorted(set(inputs) - set(props))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    view = inputs.get("view", props["view"]["default"])
    if view not in SUMMARY_VIEWS:
        raise ValueError(f"view must be one of {', '.join(SUMMARY_VIEWS)}")
    p = _with_defaults({k: v for k, v in inputs.items() if k != "view"}, db_alias=db_alias)
    rows = pain_rows(p, db_alias=db_alias)
    if view == "by_pain":
        # Open work only: a row a ruling settled (`open_work` false) is not ranked (`req-stackarmor-vdr-summary-5`).
        open_rows = [r for r in rows if r["open_work"]]
        counts = Counter(r["pain"] for r in open_rows)
        out = [
            {
                "pain": level,
                "rows": counts.get(level, 0),
                "percent": round(100 * counts.get(level, 0) / len(open_rows), 1) if open_rows else None,
            }
            for level in ("N1", "N2", "N3", "N4", "N5")
        ]
    else:
        source = Counter(r["profile_source"] for r in rows)
        out = [
            {
                "rows": len(rows),
                "unclassified": sum(1 for r in rows if r["classification"] == "unclassified"),
                "empty_stamp": source.get("empty-stamp", 0),
                "container_owned": source.get("container", 0),
                "host": source.get("host", 0),
                "group": source.get("group", 0),
                "default": source.get("default", 0),
                "archetype": source.get("archetype", 0),
                "override": source.get("override", 0),
                "assumed_impact": sum(1 for r in rows if r["impact_source"] == "assumed"),
                "assumed_agency": sum(1 for r in rows if r["multi_agency_source"] == "assumed"),
                "stamped_agency": sum(1 for r in rows if r["multi_agency_source"] == "stamp"),
                "settled": sum(1 for r in rows if not r["open_work"]),
            }
        ]
    info, warnings = parameters_info(p)
    return {"nodes": [], "edges": [], "rows": out, "info": {"row_count": len(out), **info}, "warnings": warnings}


def stackarmor_assets(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """One row per node that runs programs: the reduction of their resolved profiles, nothing stamped on the node.

    Row: `asset_id`, `asset`, `scheme`, `programs`, `classified`, `cr`, `ir`, `ar`.
    """
    p = _with_defaults(inputs, db_alias=db_alias)
    scope = read_scope.DEFAULT_SCOPE
    runs: dict[str, set[str]] = defaultdict(set)
    edges = read_scope.edge_relation(scope, db_alias=db_alias).filter(edge_type=RUNS_PROGRAM_EDGE)
    if p.get("entity_id"):
        edges = edges.filter(from_entity_id=p["entity_id"])
    for asset, program in edges.values_list("from_entity_id", "to_entity_id"):
        runs[str(asset)].add(str(program))
    resolved = resolve_programs([prog for ps in runs.values() for prog in ps], p["scheme"], db_alias=db_alias)
    names = {
        str(pk): name or ""
        for pk, name in read_scope.node_relation(scope, None, db_alias=db_alias)
        .filter(pk__in=sorted(runs))
        .values_list("pk", "name")
    }
    rows = []
    for asset in sorted(runs):
        programs = sorted(runs[asset])
        cr, ir, ar = reduce_profiles([resolved[prog][0] for prog in programs])
        rows.append(
            {
                "asset_id": asset,
                "asset": names.get(asset, ""),
                "scheme": p["scheme"],
                "programs": len(programs),
                "classified": sum(1 for prog in programs if resolved[prog][1] not in UNCLASSIFIED_SOURCES),
                "cr": cr,
                "ir": ir,
                "ar": ar,
            }
        )
    return _envelope(rows, p["max_results"], p)


def _envelope(everything: list[dict[str, Any]], limit: int, p: dict[str, Any] | None = None) -> dict[str, Any]:
    rows = everything[:limit]
    info, warnings = parameters_info(p or {})
    if len(everything) > len(rows):
        warnings["rows_omitted"] = [
            f"{len(everything) - len(rows)} of {len(everything)} rows were left out; max_results is {limit}"
        ]
    return {
        "nodes": [],
        "edges": [],
        "rows": rows,
        "info": {"row_count": len(rows), "total_rows": len(everything), **info},
        "warnings": warnings,
    }


RUNS_PACKAGE_EDGE = "RUNS_PACKAGE__computing_core"
TRACE_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "entity_id": {"type": "string", "description": "The finding whose objects are shown (required)."},
        "scheme": {"type": "string", "minLength": 1, "default": "stackarmor", "description": "Stamp scheme to read."},
    },
}


def stackarmor_trace(search: Search, inputs: dict[str, Any], *, db_alias: str, layer: str = "full") -> dict[str, Any]:
    """The objects behind one finding's score, as a graph: the finding, its vulnerability, the component, the owner and
    container, the programs involved, their stamps and the archetypes the stamps name, with the edges among them.

    Returns `nodes` and `edges` (no rows). The component's route to the program is shown only as far as the grid's own edges
    between these objects go (the program's `RUNS_PACKAGE` roots are included); a longer dependency route is not drawn.

    req-stackarmor-vdr-trace
    """
    unknown = sorted(set(inputs) - set(TRACE_INPUT_SCHEMA["properties"]))
    if unknown:
        raise ValueError(f"unknown input {', '.join(unknown)}")
    finding = inputs.get("entity_id")
    if not isinstance(finding, str) or not finding:
        raise ValueError("entity_id must be the id of a finding")
    scheme = inputs.get("scheme", TRACE_INPUT_SCHEMA["properties"]["scheme"]["default"])
    scope = read_scope.DEFAULT_SCOPE
    reach = reach_rows({"entity_id": finding}, db_alias=db_alias)
    ids: set[str] = {finding}
    programs: set[str] = set()
    for r in reach:
        ids.update(x for x in (r["vuln_id"], r["component_id"], r["owner_id"], r["container_id"]) if x)
        programs.update(prog["id"] for prog in r["programs"])
    ids.update(programs)
    edges_rel = read_scope.edge_relation(scope, db_alias=db_alias)
    ids.update(
        str(t)
        for t in edges_rel.filter(edge_type=RUNS_PACKAGE_EDGE, from_entity_id__in=sorted(programs)).values_list(
            "to_entity_id", flat=True
        )
    )
    stamp_ids = {
        str(f)
        for f in edges_rel.filter(edge_type=PROFILES_EDGE, to_entity_id__in=sorted(programs)).values_list(
            "from_entity_id", flat=True
        )
    }
    stamps = {
        str(row.entity_id)
        for row in read_scope.node_relation(scope, AssetProfile, db_alias=db_alias).filter(
            entity_id__in=sorted(stamp_ids), scheme=scheme
        )
    }
    ids.update(stamps)
    ids.update(
        str(a)
        for a in edges_rel.filter(edge_type=ARCHETYPE_EDGE, from_entity_id__in=sorted(stamps)).values_list(
            "to_entity_id", flat=True
        )
    )
    entities = list(read_scope.node_relation(scope, None, db_alias=db_alias).filter(pk__in=sorted(ids)))
    live = {str(e.pk) for e in entities}
    edge_rows = list(edges_rel.filter(from_entity_id__in=sorted(live), to_entity_id__in=sorted(live)))
    nodes = [serialize_node_lite(e) if layer == "lite" else serialize_node_full(e) for e in entities]
    edges = [serialize_edge_lite(e) if layer == "lite" else serialize_edge_full(e) for e in edge_rows]
    return {
        "nodes": nodes,
        "edges": edges,
        "rows": [],
        "info": {"node_count": len(nodes), "edge_count": len(edges)},
        "warnings": {}
        if reach
        else {"no_owner": ["the grid ties this finding to no owner, so only the finding is shown"]},
    }
