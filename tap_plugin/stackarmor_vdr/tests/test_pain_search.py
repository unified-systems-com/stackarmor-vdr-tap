"""The PAIN Searches (`req-stackarmor-vdr-search`, `-stamp-3/4/7`, `-archetypes-2/3/6`, `-exposure-5`).

Each test builds a small estate through the service layer with computing_core's real types: a program with a root package, an
image host that installs it, a container that runs the program, and a finding on the package.
"""

from __future__ import annotations

import datetime
import json
from datetime import UTC
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr as base_package
import tap_plugin.fedramp_20x_vdr.models as vdr  # noqa: F401 - trigger model registration
import tap_plugin.stackarmor_vdr.models as sa  # noqa: F401 - trigger model registration
from tap_plugin.computing_core.package_identity import NO_DISTRO
from tap_plugin.fedramp_20x_vdr.deadlines import deadline_hours
from tap_plugin.stackarmor_vdr.searches import pain

from tap_grid.grift import grift_import
from tap_grid.models import Entity, Search
from tap_grid.search import execute_search
from tap_grid.services import create_edge, create_node, delete_node, patch_node

FINDING = "compliance_core__compliance_finding"
VULN = "compliance_core__compliance_vulnerability"
C = "computing_core__"
PACKAGE = Path(pain.__file__).parents[1]
SEEDS = (
    PACKAGE / "grift" / "archetypes.grift.json",
    Path(base_package.__file__).parent / "grift" / "timeframes.grift.json",
)
HHH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])

ANALYZES_EXPOSURE = "ANALYZES_EXPOSURE__fedramp_20x_vdr"


def record(kind: str, target: Entity, edge: str, *, analyzer: str, value: bool) -> Entity:
    """One analysis record (`likely_exploitability` or `network_reachability`) by ``analyzer`` about ``target``."""
    model = vdr.LikelyExploitability if kind == "exploitability" else vdr.NetworkReachability
    flag = "likely_exploitable" if kind == "exploitability" else "reachable"
    made = create_node(model.ENTITY_TYPE, {
        "analyzer": analyzer, "analyzer_key": f"{analyzer}/{target.pk}", flag: value,
        "analysis": {"basis": "test"}, "analyzed_at": datetime.datetime.now(UTC).isoformat(),
    })  # fmt: skip
    assert made.success, made.errors
    entity = Entity.objects.get(pk=made.entity_id)
    create_edge(entity, target, edge)
    return entity


def _node(type_slug: str, payload: dict[str, Any], dimensions: dict[str, str] | None = None) -> Entity:
    made = create_node(type_slug, payload, dimensions=dimensions)
    assert made.success, made.errors
    return Entity.objects.get(pk=made.entity_id)


def _edge(src: Entity, name: str, dst: Entity) -> None:
    create_edge(src, dst, f"{name}__computing_core")


def _program(runner: str, name: str) -> Entity:
    """A program instance run by the `assert` host whose `stable_id` is ``runner``: its identity names its runner
    (`runs_on`, computing_core's program natural key), so it is referenceable and owns as a program."""
    from tap_plugin.computing_core.key_dimensions import HOST_TYPE_ENTRY
    from tap_plugin.computing_core.references import runner_ref

    runs_on = runner_ref(C + "host", {HOST_TYPE_ENTRY: "assert", "stable_id": runner})
    return _node(C + "program", {"runs_on": runs_on, "program_name": name, "path": "", "entry": ""})


@pytest.fixture(autouse=True)
def seeded() -> None:
    for path in SEEDS:
        result = grift_import(json.loads(path.read_text(encoding="utf-8")))
        assert result.success, result.errors


class Estate:
    def __init__(self, *, vector: str | None = HHH, kev: bool | None = False, epss: float | None = 0.0) -> None:
        payload: dict[str, Any] = {"vuln_id": "CVE-2026-1", "title": "t", "kev": kev, "epss_score": epss}
        if vector:
            payload.update(cvss_vector=vector, cvss_version="3.1")
        self.vuln = _node(VULN, payload)
        self.root = _node(C + "package", {"ecosystem": "pypi", "distro": NO_DISTRO, "name": "app", "version": "1.0"})
        self.dep = _node(C + "package", {"ecosystem": "pypi", "distro": NO_DISTRO, "name": "lib", "version": "1.0"})
        _edge(self.root, "REQUIRES_PACKAGE", self.dep)
        self.image = _node(
            C + "host", {"stable_id": "image", "kind": "container"}, dimensions={"tap.computing.host_type": "assert"}
        )
        for package in (self.root, self.dep):
            _edge(self.image, "INSTALLS_PACKAGE", package)
        self.container = _node(
            C + "host",
            {"stable_id": "container", "kind": "container"},
            dimensions={"tap.computing.host_type": "assert"},
        )
        _edge(self.container, "RUNS_IMAGE", self.image)
        self.program = _program("container", "app")
        _edge(self.program, "RUNS_PACKAGE", self.root)
        _edge(self.container, "RUNS_PROGRAM", self.program)
        self.finding = self.finding_on(self.dep, "f1")

    def finding_on(self, package: Entity, key: str) -> Entity:
        finding = _node(FINDING, {"source": "t", "source_key": key, "name": key, "status": "open"})
        create_edge(finding, self.vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(package, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        return finding

    def stamp(
        self, key: str = "s1", *, archetype: str | None = None, scheme: str = "stackarmor", **levels: str
    ) -> Entity:
        stamp = _node(
            "stackarmor_vdr__asset_profile",
            {"source": "test", "stamp_key": key, "scheme": scheme, "rationale": "because", **levels},
        )
        create_edge(stamp, self.program, "PROFILES_PROGRAM__stackarmor_vdr")
        if archetype:
            self.name(stamp, archetype)
        return stamp

    @staticmethod
    def name(stamp: Entity, archetype: str) -> None:
        node = sa.Archetype.objects.live().get(name=archetype)
        create_edge(stamp, Entity.objects.get(pk=node.entity_id), "USES_ARCHETYPE__stackarmor_vdr")


def run(**inputs: Any) -> list[dict[str, Any]]:
    return pain.stackarmor_pain(None, inputs, db_alias="default")["rows"]  # type: ignore[arg-type]


def one(**inputs: Any) -> dict[str, Any]:
    (row,) = run(**inputs)
    return row


def levels(row: dict[str, Any]) -> tuple[str, str, str]:
    return (row["cr"], row["ir"], row["ar"])


class TestRow:
    @pytest.mark.spec("req-stackarmor-vdr-search-2")
    def test_the_row_carries_every_input_and_intermediate(self) -> None:
        estate = Estate()
        estate.stamp(archetype="app_tier")
        row = one()
        assert set(row) >= {
            "finding_id", "vuln_id", "component", "component_id", "container_id", "container", "owner_kind", "owner_id",
            "owner", "scheme", "profile_source", "impact_source", "c", "i", "a", "cr", "ir", "ar", "u", "s", "word", "m",
            "multi_agency_source", "pain", "lev", "irv", "column", "fedramp_class", "deadline_hours", "uncapped",
            "lev_basis", *pain.RECORD_FIELDS,
        }  # fmt: skip
        assert (row["owner_kind"], row["owner_id"], row["container_id"]) == (
            "program", str(estate.program.pk), str(estate.container.pk),
        )  # fmt: skip
        assert row["uncapped"] is True  # `search-15`: even a fully stamped row is the uncapped subset
        assert (row["c"], row["i"], row["a"]) == ("high", "high", "high")
        assert levels(row) == ("medium", "medium", "medium")
        assert (row["u"], row["word"], row["pain"]) == ("0.914816", "Disruptive", "N4")
        assert row["pain_rank"] == 4
        assert row["cve"] == "CVE-2026-1" and row["vuln_id"] != row["cve"]
        assert (row["owner_type"], row["component_type"], row["container_type"]) == (
            "computing_core__program",
            "computing_core__package",
            "computing_core__host",
        )
        assert row["profile_source"] == "archetype" and row["scheme"] == "stackarmor"

    @pytest.mark.spec("req-stackarmor-vdr-search-25")
    def test_the_class_in_upper_case_reads_as_lower_case(self) -> None:
        Estate()
        upper, lower = one(fedramp_class="B"), one(fedramp_class="b")
        assert upper == lower and upper["fedramp_class"] == "b"

    @pytest.mark.spec("req-stackarmor-vdr-search-1")
    def test_the_deadline_is_the_bases_for_the_column_and_class(self) -> None:
        Estate(kev=True).stamp(archetype="app_tier")
        row = one(fedramp_class="b")
        assert (row["lev"], row["irv"], row["column"]) == (True, True, "lev_irv")
        assert row["deadline_hours"] == deadline_hours("b", row["pain"], "lev_irv")

    @pytest.mark.spec("req-stackarmor-vdr-search-17")
    def test_the_deadline_is_read_once_per_cell_and_fresh_on_every_call(self, monkeypatch: pytest.MonkeyPatch) -> None:
        estate = Estate(kev=True)
        estate.stamp(archetype="app_tier")
        for n in range(2, 7):
            estate.finding_on(estate.dep, f"f{n}")  # six rows, one (class, level, column) cell
        reads: list[tuple[str, str, str]] = []

        def counted(fedramp_class: str, level: str, column: str, *, db_alias: str = "default") -> int | None:
            reads.append((fedramp_class, level, column))
            return deadline_hours(fedramp_class, level, column, db_alias=db_alias)

        monkeypatch.setattr(pain, "deadline_hours", counted)
        rows = run(fedramp_class="b")
        assert len(rows) == 6 and len({(r["pain"], r["column"]) for r in rows}) == 1
        assert len(reads) == 1  # one read for the cell, not one per row
        # The memo lasts one call: an edited timeframe row is what the next call reads.
        row = rows[0]
        timeframe = vdr.VdrTimeframe.objects.live().get(rule="VDR-TFR-PVR", fedramp_class="b", pain=row["pain"], exposure=row["column"])
        patch_node(timeframe.entity_id, {"hours": int(timeframe.hours) + 1})
        assert {r["deadline_hours"] for r in run(fedramp_class="b")} == {int(timeframe.hours) + 1}
        assert len(reads) == 2

    @pytest.mark.spec("req-stackarmor-vdr-search-4")
    def test_the_agency_flag_is_an_input_and_assumed_visibly(self) -> None:
        Estate().stamp(archetype="app_tier")
        assert (one()["m"], one()["multi_agency_source"]) == (1, "assumed")
        assert (one(multi_agency=0)["m"], one(multi_agency=0)["pain"]) == (0, "N3")

    @pytest.mark.spec("req-stackarmor-vdr-search-10")
    def test_the_row_carries_the_scheme_asked_for(self) -> None:
        Estate().stamp(scheme="other", archetype="app_tier")
        assert one(scheme="other")["scheme"] == "other"


class TestProfiles:
    @pytest.mark.spec("req-stackarmor-vdr-stamp-3")
    @pytest.mark.spec("req-stackarmor-vdr-archetypes-3")
    def test_a_program_with_no_stamp_is_high_and_unclassified(self) -> None:
        """No stamp on the program, its host or a group: the default, High on all three (stamp-12)."""
        Estate()
        row = one()
        assert (levels(row), row["profile_source"], row["classification"]) == (
            ("high", "high", "high"),
            "default",
            "unclassified",
        )

    @pytest.mark.spec("req-stackarmor-vdr-stamp-3")
    @pytest.mark.spec("req-stackarmor-vdr-stamp-14")
    def test_a_stamp_that_says_nothing_is_an_empty_stamp_and_unclassified(self) -> None:
        Estate().stamp()
        row = one()
        assert (row["profile_source"], row["classification"]) == ("empty-stamp", "unclassified")

    @pytest.mark.spec("req-stackarmor-vdr-stamp-4")
    def test_an_explicit_objective_beats_the_archetype_and_leaves_the_others(self) -> None:
        Estate().stamp(archetype="app_tier", cr="low")
        row = one()
        assert (levels(row), row["profile_source"], row["classification"]) == (
            ("low", "medium", "medium"),
            "archetype",
            "classified",
        )

    @pytest.mark.spec("req-stackarmor-vdr-stamp-4")
    def test_explicit_on_all_three_is_an_override(self) -> None:
        Estate().stamp(cr="low", ir="low", ar="medium")
        row = one()
        assert (levels(row), row["profile_source"]) == (("low", "low", "medium"), "override")

    @pytest.mark.spec("req-stackarmor-vdr-stamp-4")
    @pytest.mark.spec("req-stackarmor-vdr-stamp-14")
    def test_one_explicit_objective_alone_leaves_the_rest_high_and_unclassified(self) -> None:
        Estate().stamp(cr="low")
        row = one()
        assert (levels(row), row["profile_source"], row["classification"]) == (
            ("low", "high", "high"),
            "empty-stamp",
            "unclassified",
        )

    @pytest.mark.spec("req-stackarmor-vdr-archetypes-6")
    def test_several_archetypes_take_the_per_objective_maximum(self) -> None:
        estate = Estate()
        stamp = estate.stamp(archetype="internal_tooling")  # L/L/L
        estate.name(stamp, "platform_foundation")  # L/H/H
        assert levels(one()) == ("low", "high", "high")

    @pytest.mark.spec("req-stackarmor-vdr-stamp-7")
    def test_a_second_stamp_never_lowers(self) -> None:
        estate = Estate()
        estate.stamp("a", archetype="data_sensitive")  # H/H/H
        estate.stamp("b", archetype="dev_test")  # L/L/L
        assert levels(one()) == ("high", "high", "high")

    @pytest.mark.spec("req-stackarmor-vdr-search-9")
    def test_only_stamps_of_the_searchs_scheme_count(self) -> None:
        Estate().stamp("a", scheme="other", archetype="dev_test")
        assert one(scheme="stackarmor")["profile_source"] == "default"
        assert one(scheme="other")["profile_source"] == "archetype"

    @pytest.mark.spec("req-stackarmor-vdr-archetypes-2")
    def test_the_values_come_from_the_node_so_an_edit_changes_the_result(self) -> None:
        Estate().stamp(archetype="app_tier")
        node = sa.Archetype.objects.live().get(name="app_tier")
        assert patch_node(node.entity_id, {"cr": "low", "ir": "low", "ar": "low"}).success
        assert levels(one()) == ("low", "low", "low")

    @pytest.mark.spec("req-stackarmor-vdr-archetypes-3")
    def test_a_tombstoned_archetype_is_unclassified_not_low(self) -> None:
        Estate().stamp(archetype="app_tier")
        delete_node(sa.Archetype.objects.live().get(name="app_tier").entity_id)
        row = one()
        assert (levels(row), row["profile_source"]) == (("high", "high", "high"), "empty-stamp")


class TestAgencyFlag:
    @pytest.mark.spec("req-stackarmor-vdr-stamp-9")
    def test_a_stamp_states_the_flag_and_the_row_says_where_it_came_from(self) -> None:
        Estate().stamp(archetype="app_tier", multi_agency=0)
        row = one()
        assert (row["m"], row["multi_agency_source"], row["pain"]) == (0, "stamp", "N3")  # the same score at m=1 is N4

    @pytest.mark.spec("req-stackarmor-vdr-stamp-9")
    def test_a_program_that_states_nothing_uses_the_input_default_and_says_assumed(self) -> None:
        Estate().stamp(archetype="app_tier")
        assert (one()["m"], one()["multi_agency_source"]) == (1, "assumed")
        assert (one(multi_agency=0)["m"], one(multi_agency=0)["multi_agency_source"]) == (0, "assumed")

    @pytest.mark.spec("req-stackarmor-vdr-stamp-9")
    def test_several_stamps_never_lower_the_flag(self) -> None:
        estate = Estate()
        estate.stamp("a", archetype="app_tier", multi_agency=0)
        estate.stamp("b", archetype="app_tier", multi_agency=1)
        assert one()["m"] == 1

    @pytest.mark.spec("req-stackarmor-vdr-stamp-9")
    def test_a_container_row_takes_the_highest_flag_of_its_programs_counting_silence_at_the_default(self) -> None:
        estate = Estate()
        estate.stamp(archetype="dev_test", multi_agency=0)
        orphan = _node(C + "package", {"ecosystem": "apk", "distro": "alpine", "name": "musl", "version": "1"})
        _edge(estate.image, "INSTALLS_PACKAGE", orphan)
        finding = estate.finding_on(orphan, "f2")
        row = next(r for r in run() if r["finding_id"] == str(finding.pk))
        assert (row["owner_kind"], row["m"], row["multi_agency_source"]) == ("container", 0, "stamp")
        second = _program("container", "sidecar")
        _edge(estate.container, "RUNS_PROGRAM", second)  # a second program that states nothing
        row = next(r for r in run() if r["finding_id"] == str(finding.pk))
        assert (row["m"], row["multi_agency_source"]) == (1, "assumed")

    @pytest.mark.spec("req-stackarmor-vdr-score-2")
    @pytest.mark.parametrize(
        ("levels", "flag", "u", "pain"),
        [
            ({"cr": "low", "ir": "low", "ar": "low"}, 0, "0.626752", "N3"),  # the memo's example 3 on this system
            ({"cr": "medium", "ir": "medium", "ar": "medium"}, 1, "0.914816", "N4"),  # example 2
            ({"cr": "high", "ir": "high", "ar": "high"}, 1, "0.995904", "N5"),  # example 1
        ],
    )
    def test_stamps_reproduce_the_memos_worked_examples_end_to_end(
        self, levels: dict[str, str], flag: int, u: str, pain: str
    ) -> None:
        Estate().stamp(multi_agency=flag, **levels)
        row = one()
        assert (row["u"], row["pain"], row["profile_source"]) == (u, pain, "override")


class TestVulnerabilityFilter:
    @pytest.mark.spec("req-stackarmor-vdr-search-11")
    def test_vuln_id_limits_the_rows_to_one_vulnerability(self) -> None:
        estate = Estate()
        estate.stamp(archetype="app_tier")
        other = _node(VULN, {"vuln_id": "CVE-2026-2", "title": "t2", "cvss_vector": HHH, "cvss_version": "3.1"})
        finding = _node(FINDING, {"source": "t", "source_key": "f9", "name": "f9", "status": "open"})
        create_edge(finding, other, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(estate.dep, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        assert len(run()) == 2
        assert [r["vuln_id"] for r in run(vuln_id=str(other.pk))] == [str(other.pk)]


class TestSummary:
    @pytest.mark.spec("req-stackarmor-vdr-summary-1")
    def test_by_pain_lists_every_level_and_the_counts_match_the_rows(self) -> None:
        Estate().stamp(archetype="app_tier")
        out = pain.stackarmor_summary(None, {"view": "by_pain"}, db_alias="default")["rows"]  # type: ignore[arg-type]
        assert [r["pain"] for r in out] == ["N1", "N2", "N3", "N4", "N5"]
        assert sum(r["rows"] for r in out) == len(run()) == 1
        assert {r["pain"]: r["rows"] for r in out}["N4"] == 1

    @pytest.mark.spec("req-stackarmor-vdr-summary-1")
    def test_with_no_rows_every_level_is_zero_and_the_percent_is_null(self) -> None:
        out = pain.stackarmor_summary(None, {}, db_alias="default")["rows"]  # type: ignore[arg-type]
        assert [(r["rows"], r["percent"]) for r in out] == [(0, None)] * 5

    @pytest.mark.spec("req-stackarmor-vdr-summary-2")
    def test_assumptions_are_counted_from_the_same_rows(self) -> None:
        Estate(vector=None)  # no stamp, no vector
        (row,) = pain.stackarmor_summary(None, {"view": "assumptions"}, db_alias="default")["rows"]  # type: ignore[arg-type]
        assert (
            row["rows"],
            row["default"],
            row["assumed_impact"],
            row["assumed_agency"],
            row["stamped_agency"],
        ) == (1, 1, 1, 1, 0)

    @pytest.mark.spec("req-stackarmor-vdr-summary-3")
    def test_it_is_registered_and_writes_nothing(self) -> None:
        from tap_grid.registry import get_search_runner

        assert (
            get_search_runner("tap_plugin.stackarmor_vdr.searches.pain:stackarmor-summary") is pain.stackarmor_summary
        )
        Estate().stamp(archetype="app_tier")
        before = Entity.objects.count()
        pain.stackarmor_summary(None, {}, db_alias="default")  # type: ignore[arg-type]
        assert Entity.objects.count() == before

    @pytest.mark.spec("req-stackarmor-vdr-summary-4")
    @pytest.mark.parametrize("bad", [{"view": "nope"}, {"bogus": 1}, {"entity_id": "x"}])
    def test_bad_input_is_refused(self, bad: dict[str, Any]) -> None:
        with pytest.raises(ValueError):  # noqa: PT011
            pain.stackarmor_summary(None, bad, db_alias="default")  # type: ignore[arg-type]


class TestTrace:
    @pytest.mark.spec("req-stackarmor-vdr-trace-1")
    def test_it_returns_the_objects_behind_a_finding_and_the_edges_among_them(self) -> None:
        estate = Estate()
        stamp = estate.stamp(archetype="app_tier")
        out = pain.stackarmor_trace(None, {"entity_id": str(estate.finding.pk)}, db_alias="default")  # type: ignore[arg-type]
        types = {n["entity_type"] for n in out["nodes"]}
        assert {
            "compliance_core__compliance_finding",
            "compliance_core__compliance_vulnerability",
            "computing_core__package",
            "computing_core__program",
            "computing_core__host",
            "stackarmor_vdr__asset_profile",
            "stackarmor_vdr__archetype",
        } <= types
        edge_types = {e["data"]["edge_type"] for e in out["edges"]}
        assert {
            "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core",
            "CARRIES_COMPLIANCE_FINDING__compliance_core",
            "RUNS_PROGRAM__computing_core",
            "PROFILES_PROGRAM__stackarmor_vdr",
            "USES_ARCHETYPE__stackarmor_vdr",
        } <= edge_types
        assert str(stamp.pk) in {n["entity_id"] for n in out["nodes"]}
        ends = {n["entity_id"] for n in out["nodes"]}
        assert all(e["data"]["from_entity_id"] in ends and e["data"]["to_entity_id"] in ends for e in out["edges"])

    @pytest.mark.spec("req-stackarmor-vdr-trace-2")
    def test_only_stamps_of_the_scheme_are_shown(self) -> None:
        estate = Estate()
        estate.stamp("a", scheme="other", archetype="dev_test")
        out = pain.stackarmor_trace(None, {"entity_id": str(estate.finding.pk)}, db_alias="default")  # type: ignore[arg-type]
        assert "stackarmor_vdr__asset_profile" not in {n["entity_type"] for n in out["nodes"]}

    @pytest.mark.spec("req-stackarmor-vdr-trace-3")
    def test_a_finding_with_no_owner_shows_itself_and_says_so(self) -> None:
        lone = _node(FINDING, {"source": "t", "source_key": "lone", "name": "lone", "status": "open"})
        out = pain.stackarmor_trace(None, {"entity_id": str(lone.pk)}, db_alias="default")  # type: ignore[arg-type]
        assert [n["entity_id"] for n in out["nodes"]] == [str(lone.pk)] and out["edges"] == []
        assert "no_owner" in out["warnings"]

    @pytest.mark.spec("req-stackarmor-vdr-trace-4")
    @pytest.mark.parametrize("bad", [{}, {"entity_id": ""}, {"entity_id": 5}, {"entity_id": "x", "bogus": 1}])
    def test_bad_input_is_refused(self, bad: dict[str, Any]) -> None:
        with pytest.raises(ValueError):  # noqa: PT011
            pain.stackarmor_trace(None, bad, db_alias="default")  # type: ignore[arg-type]

    @pytest.mark.spec("req-stackarmor-vdr-trace-5")
    def test_it_is_registered_and_writes_nothing(self) -> None:
        from tap_grid.registry import get_search_runner

        assert get_search_runner("tap_plugin.stackarmor_vdr.searches.pain:stackarmor-trace") is pain.stackarmor_trace
        estate = Estate()
        estate.stamp(archetype="app_tier")
        before = Entity.objects.count()
        pain.stackarmor_trace(None, {"entity_id": str(estate.finding.pk)}, db_alias="default")  # type: ignore[arg-type]
        assert Entity.objects.count() == before


class TestContainer:
    @pytest.mark.spec("req-stackarmor-vdr-search-1")
    def test_a_container_owned_row_reduces_the_programs_involved(self) -> None:
        estate = Estate()
        estate.stamp(archetype="dev_test")
        orphan = _node(C + "package", {"ecosystem": "apk", "distro": "alpine", "name": "musl", "version": "1"})
        _edge(estate.image, "INSTALLS_PACKAGE", orphan)  # installed here, required by no program
        finding = estate.finding_on(orphan, "f2")
        row = next(r for r in run() if r["finding_id"] == str(finding.pk))
        assert (row["owner_kind"], row["profile_source"]) == ("container", "container")
        assert levels(row) == ("low", "low", "low")


class TestImpactAndExposure:
    @pytest.mark.spec("req-stackarmor-vdr-impact-3")
    def test_a_missing_vector_is_high_and_assumed(self) -> None:
        Estate(vector=None).stamp(archetype="dev_test")
        row = one()
        assert (row["c"], row["i"], row["a"], row["impact_source"]) == ("high", "high", "high", "assumed")

    @pytest.mark.spec("req-stackarmor-vdr-exposure-5")
    def test_kev_and_epss_are_not_read_with_no_record_lev_and_irv_are_true(self, collectors: Any) -> None:
        """Q201a: the method computes no LEV. KEV false and EPSS 0.01 no longer make a row not likely exploitable; with
        no record the base's resolution is `None`, read as true, the worst case."""
        Estate(kev=False, epss=0.01).stamp(archetype="app_tier")
        collectors.expose()
        row = one()
        assert (row["lev"], row["irv"], row["lev_basis"], row["column"]) == (True, True, "unanalyzed", "lev_irv")

    @pytest.mark.spec("req-stackarmor-vdr-exposure-5")
    def test_lev_is_the_bases_resolution_and_no_input_changes_it(self, collectors: Any) -> None:
        """A `kev_epss` record `false` on the exposure is the resolution, whatever KEV and EPSS say, and no input of the
        Search changes it (the removed EPSS thresholds are refused, `search-3`)."""
        Estate(kev=True, epss=0.99).stamp(archetype="app_tier")
        collectors.expose()
        (exposure,) = vdr.VdrExposure.objects.live()
        made = record(
            "exploitability", Entity.objects.get(pk=exposure.entity_id), ANALYZES_EXPOSURE, analyzer="kev_epss", value=False
        )
        row = one()
        assert (row["lev"], row["lev_basis"], row["column"]) == (False, "record", "nlev")
        assert (row["lev_analyzers"], row["lev_record_ids"]) == (["kev_epss"], [str(made.pk)])
        assert one(multi_agency=0, fedramp_class="a")["lev"] is False

    @pytest.mark.spec("req-stackarmor-vdr-search-3")
    @pytest.mark.parametrize("removed", [{"evaluation_scheme": "max"}, {"epss_irv": 0.2}, {"epss_non_irv": 0.55}])
    def test_the_removed_inputs_are_refused(self, removed: dict[str, Any]) -> None:
        Estate()
        with pytest.raises(ValueError, match="unknown input"):
            run(**removed)

    @pytest.mark.spec("req-stackarmor-vdr-search-16")
    def test_lev_and_irv_are_read_per_exposure_and_a_row_without_one_reads_true(self, collectors: Any) -> None:
        estate = Estate(kev=True)
        second = _node(C + "host", {"stable_id": "c2", "kind": "container"}, dimensions={"tap.computing.host_type": "assert"})
        _edge(second, "RUNS_IMAGE", estate.image)
        app = _program("c2", "app")  # one program instance per runner
        _edge(app, "RUNS_PACKAGE", estate.root)
        _edge(second, "RUNS_PROGRAM", app)
        rows = run()
        assert {r["exposure_id"] for r in rows} == {None}  # no exposure yet: the worst case
        assert {(r["lev"], r["irv"], r["lev_basis"]) for r in rows} == {(True, True, "unanalyzed")}
        collectors.expose()
        rows = run()
        ids = [r["exposure_id"] for r in rows]
        assert len(rows) == 2 and None not in ids and len(set(ids)) == 2  # one exposure per container
        # Only the first container's exposure has a record: likely exploitable false, and not internet-reachable.
        first = Entity.objects.get(pk=ids[0])
        record("exploitability", first, ANALYZES_EXPOSURE, analyzer="person:alice", value=False)
        record("reachability", first, ANALYZES_EXPOSURE, analyzer="person:alice", value=False)
        got = {r["exposure_id"]: (r["lev"], r["irv"]) for r in run()}
        assert got == {ids[0]: (False, False), ids[1]: (True, True)}


class TestAssets:
    @pytest.mark.spec("req-stackarmor-vdr-search-5")
    def test_one_row_per_node_that_runs_programs_computed_on_read(self) -> None:
        estate = Estate()
        estate.stamp(archetype="app_tier")
        before = Entity.objects.count()
        (row,) = pain.stackarmor_assets(None, {}, db_alias="default")["rows"]  # type: ignore[arg-type]
        assert Entity.objects.count() == before
        assert row["asset_id"] == str(estate.container.pk)
        assert (row["programs"], row["classified"], levels(row)) == (1, 1, ("medium", "medium", "medium"))


class TestSurface:
    @pytest.mark.spec("req-stackarmor-vdr-search-5")
    def test_the_pain_runner_writes_nothing(self) -> None:
        Estate().stamp(archetype="app_tier")
        before = Entity.objects.count()
        run()
        assert Entity.objects.count() == before

    @pytest.mark.spec("req-stackarmor-vdr-search-7")
    def test_the_runners_are_registered_under_the_keys_the_searches_name(self) -> None:
        from tap_grid.registry import get_search_runner

        assert get_search_runner("tap_plugin.stackarmor_vdr.searches.pain:stackarmor-pain") is pain.stackarmor_pain
        assert get_search_runner("tap_plugin.stackarmor_vdr.searches.pain:stackarmor-assets") is pain.stackarmor_assets

    @pytest.mark.spec("req-stackarmor-vdr-search-3")
    def test_it_runs_through_the_search_service_with_the_schema_defaults(self) -> None:
        Estate().stamp(archetype="app_tier")
        search = Search(
            search_type="module",
            root="node",
            name="stackarmor-pain",
            definition={"runner_key": "tap_plugin.stackarmor_vdr.searches.pain:stackarmor-pain"},
            input_schema=pain.INPUT_SCHEMA,
        )
        envelope = execute_search(search, {})
        assert envelope["nodes"] == [] and len(envelope["rows"]) == 1

    @pytest.mark.spec("req-stackarmor-vdr-search-3")
    def test_the_defaults_are_the_memos_and_no_pure_module_repeats_them(self) -> None:
        props = pain.INPUT_SCHEMA["properties"]
        assert props["impact_weights"]["default"] == {"none": 0, "low": 0.22, "high": 0.56}
        assert props["requirement_weights"]["default"] == {"low": 0.5, "medium": 1.0, "high": 1.5}
        assert (props["u1"]["default"], props["u2"]["default"], props["theta3"]["default"]) == (0.28, 0.56, 0.933)
        assert (props["multi_agency"]["default"], props["fedramp_class"]["default"]) == (1, "d")
        assert props["scheme"]["default"] == "stackarmor"
        assert not {"evaluation_scheme", "epss_irv", "epss_non_irv"} & set(props)  # Q201a: not this method's
        for module in ("score.py", "impact.py"):
            text = (PACKAGE / module).read_text(encoding="utf-8")
            assert "0.933" not in text and "1.5" not in text and "0.22" not in text, module

    @pytest.mark.spec("req-stackarmor-vdr-search-3")
    def test_an_unknown_input_is_refused(self) -> None:
        with pytest.raises(ValueError, match="unknown input"):
            run(bogus=1)

    @pytest.mark.spec("req-stackarmor-vdr-search-8")
    def test_the_manifest_and_ci_record_pin_the_floors(self) -> None:
        manifest = (PACKAGE / "tap-plugin.toml").read_text(encoding="utf-8")
        # fedramp_20x_vdr 0.6.0: the analysis resolutions and the PAIN-only method shape (Q201a). The CI record moves
        # to v0.6.0 when it is released; until then it still pins v0.5.16 below.
        for slug, floor in (("fedramp_20x_vdr", "0.6.0"), ("computing_core", "0.16.2"), ("compliance_core", "0.9.9")):
            assert f'slug = "{slug}", min_version = "{floor}"' in manifest
        ci = json.loads((PACKAGE / "boot" / "ci.boot.json").read_text(encoding="utf-8"))
        revs = {p["slug"]: p["source"]["rev"] for p in ci["install"]["plugins"]}
        assert (revs["fedramp_20x_vdr"], revs["computing_core"], revs["compliance_core"]) == (
            "v0.5.16",  # open_exposure_rows' members (a source exposure's reach rows); floors equal the pins (Q187b)
            "v0.16.2",
            "v0.9.9",  # the floor of fedramp_20x_vdr v0.5.16; v0.9.6 added the status the withdrawn guard writes
        )


class TestParametersValidated:
    @pytest.mark.spec("req-stackarmor-vdr-search-14")
    @pytest.mark.parametrize(
        "inputs",
        [
            {"impact_weights": {"none": 0, "low": 0, "high": 0}},
            {"impact_weights": {"none": 0, "low": 0.22, "high": 1.0}, "requirement_weights": {"low": 1, "medium": 2, "high": 3}},
        ],
    )
    def test_a_weight_set_outside_the_domain_is_refused_before_any_row(self, inputs: dict[str, Any]) -> None:
        Estate()
        with pytest.raises(ValueError, match="must"):
            run(**inputs)


class TestFindingWalkthrough:
    @staticmethod
    def keys(row: dict[str, Any]) -> dict[str, Any]:
        return {"finding_id": row["finding_id"], "component_id": row["component_id"], "owner_id": row["owner_id"]}

    @staticmethod
    def walk(**inputs: Any) -> dict[str, Any]:
        from tap_plugin.stackarmor_vdr.searches import finding

        return finding.stackarmor_finding(None, inputs, db_alias="default")  # type: ignore[arg-type]

    @pytest.mark.spec("req-stackarmor-vdr-finding-1")
    @pytest.mark.spec("req-stackarmor-vdr-finding-2")
    def test_the_walkthrough_is_the_rows_own_numbers(self) -> None:
        estate = Estate()
        estate.stamp(archetype="app_tier")
        row = one()
        out = self.walk(**self.keys(row))
        steps = {r["title"]: r for r in out["rows"] if r["kind"] == "step"}
        shown = {i["label"]: i["value"] for i in steps["The Score"]["results"]}
        assert (shown["U"], shown["S"]) == (row["u"], row["s"])
        assert steps["The PAIN Level"]["results"][0]["value"] == row["pain"]
        assert steps["The Word"]["results"][0]["value"] == row["word"]
        assert len([r for r in out["rows"] if r["kind"] == "step"]) == 12 and out["rows"][0]["kind"] == "breakdown"

    @pytest.mark.spec("req-stackarmor-vdr-finding-9")
    def test_a_key_that_matches_no_row_is_not_found_and_bad_input_is_refused(self) -> None:
        estate = Estate()
        estate.stamp(archetype="app_tier")
        row = one()
        out = self.walk(**{**self.keys(row), "owner_id": "00000000-0000-0000-0000-000000000000"})
        assert out["rows"] == [] and "not_found" in out["warnings"]
        with pytest.raises(ValueError, match="owner_id must be given, or row_key"):
            self.walk(finding_id=row["finding_id"], component_id=row["component_id"])
        with pytest.raises(ValueError, match="finding_id"):
            self.walk(row_key=row["row_key"])
        with pytest.raises(ValueError, match="unknown input"):
            self.walk(**self.keys(row), bogus=1)

    @staticmethod
    def ownerless(estate: Estate) -> dict[str, Any]:
        """A finding carried by a host that runs no program: its row has no owner (`owner_kind` none, `owner_id` null)."""
        vm = _node(C + "host", {"stable_id": "vm", "kind": "virtual_machine"}, dimensions={"tap.computing.host_type": "assert"})
        lone = estate.finding_on(vm, "f-vm")
        (row,) = run(entity_id=str(lone.pk))
        assert (row["owner_kind"], row["owner_id"], row["container_id"]) == ("none", None, None)
        return row

    @pytest.mark.spec("req-stackarmor-vdr-finding-12")
    def test_every_row_has_a_row_key_that_reaches_it(self) -> None:
        estate = Estate()
        estate.stamp(archetype="app_tier")
        owned = one()
        lone = self.ownerless(estate)
        assert owned["row_key"] and lone["row_key"] and owned["row_key"] != lone["row_key"]
        for row in (owned, lone):
            out = self.walk(finding_id=row["finding_id"], row_key=row["row_key"])
            steps = {r["title"]: r for r in out["rows"] if r["kind"] == "step"}
            assert len(steps) == 12, out["warnings"]
            assert steps["The PAIN Level"]["results"][0]["value"] == row["pain"]
        # The owner form still reaches an owned row, and gives the same walk-through as its row_key.
        assert self.walk(**self.keys(owned))["rows"] == self.walk(finding_id=owned["finding_id"], row_key=owned["row_key"])["rows"]
        # A row_key of another finding's row is not this finding's.
        assert "not_found" in self.walk(finding_id=owned["finding_id"], row_key=lone["row_key"])["warnings"]

    @pytest.mark.spec("req-stackarmor-vdr-finding-12")
    @pytest.mark.parametrize(
        ("extra", "message"),
        [
            ({"component_id": "c"}, "row_key names the row alone"),
            ({"owner_id": "o"}, "row_key names the row alone"),
            ({"container_id": "k"}, "row_key names the row alone"),
        ],
    )
    def test_row_key_is_not_mixed_with_the_owner_form(self, extra: dict[str, Any], message: str) -> None:
        with pytest.raises(ValueError, match=message):
            self.walk(finding_id="f", row_key="none:c::", **extra)

    @pytest.mark.spec("req-stackarmor-vdr-finding-13")
    def test_an_ownerless_row_is_told_as_having_no_owner(self) -> None:
        estate = Estate()
        lone = self.ownerless(estate)
        assert lone["profile_source"] == "default" and levels(lone) == ("high", "high", "high")
        out = self.walk(finding_id=lone["finding_id"], row_key=lone["row_key"])
        steps = {r["title"]: r for r in out["rows"] if r["kind"] == "step"}
        text = " ".join(s["summary"] + " " + s["detail"] for s in steps.values())
        # The report's three: "under None.", "None is a program", requirements "from the programs the container runs".
        assert "under None" not in text
        assert "None is a program" not in text
        assert "no owner" in steps["The Finding"]["summary"] and "no owner" in steps["The Owner"]["summary"]
        assert "container" not in steps["The Profile"]["summary"] and "owner is rated" not in steps["The Profile"]["summary"]
        profile = {i["label"]: i for i in steps["The Profile"]["results"]}
        assert profile["Requirements from"]["value"] == "default" and profile["Requirements from"]["assumed"]

    @pytest.mark.spec("req-stackarmor-vdr-finding-10")
    def test_registered_and_read_only(self) -> None:
        from tap_grid.registry import get_search_runner
        from tap_plugin.stackarmor_vdr.searches import finding

        assert get_search_runner("tap_plugin.stackarmor_vdr.searches.finding:stackarmor-finding") is finding.stackarmor_finding
        estate = Estate()
        estate.stamp(archetype="app_tier")
        before = Entity.objects.count()
        self.walk(**self.keys(one()))
        assert Entity.objects.count() == before


FOUND_ON = "FOUND_ON_COMPLIANCE_TARGET__compliance_core"
MEMBER_OF = "MEMBER_OF_HOST_GROUP__computing_core"


class VmEstate:
    """SAV-2 (stackarmor-vdr-tap#61): VM hosts a scanner found findings on, with no program or container on the grid."""

    def __init__(self) -> None:
        self.vuln = _node(VULN, {"vuln_id": "CVE-2099-0005", "title": "t", "kev": False, "epss_score": 0.0,
                                 "cvss_vector": HHH, "cvss_version": "3.1"})  # fmt: skip
        self.package = _node(C + "package", {"ecosystem": "rpm", "distro": "amzn", "name": "openssl-libs", "version": "3.0.0-1.example"})
        self.n = 0

    def host(self, name: str) -> Entity:
        host = _node(C + "host", {"stable_id": name, "kind": "virtual_machine"}, dimensions={"tap.computing.host_type": "aws-ec2"})
        _edge(host, "INSTALLS_PACKAGE", self.package)
        return host

    def group(self, name: str) -> Entity:
        # Literal values, so the test does not depend on which plugin names this group type (computing_core
        # 0.14.0 names none). A tag group's id is `<Key>=<Value>`; the key `app` needs no encoding.
        return _node(
            C + "host_group", {"stable_id": f"app={name}", "name": name},
            dimensions={"tap.computing.host_group_type": "aws-tag"},
        )  # fmt: skip

    def finding(self, host: Entity, key: str = "F-1") -> Entity:
        finding = _node(FINDING, {"source": "t", "source_key": key, "name": key, "status": "open"})
        create_edge(finding, self.vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(self.package, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        create_edge(finding, host, FOUND_ON)
        return finding

    def stamp(self, target: Entity, edge: str, **levels: Any) -> Entity:
        self.n += 1
        stamp = _node(
            "stackarmor_vdr__asset_profile",
            {"source": "test", "stamp_key": f"s{self.n}", "scheme": "stackarmor", "rationale": "because", **levels},
        )
        create_edge(stamp, target, edge)
        return stamp


HOST_EDGE = "PROFILES_HOST__stackarmor_vdr"
GROUP_EDGE = "PROFILES_HOST_GROUP__stackarmor_vdr"
MMM1 = {"cr": "medium", "ir": "medium", "ar": "medium", "multi_agency": 1}


class TestHostAndGroupProfiles:
    @pytest.mark.spec("req-stackarmor-vdr-stamp-11")
    def test_v1_a_host_in_a_group_scores_from_the_groups_profile(self) -> None:
        e = VmEstate()
        host, group = e.host("host-1.example"), e.group("example-app-group")
        create_edge(host, group, MEMBER_OF)
        stamp = e.stamp(group, GROUP_EDGE, **MMM1)
        e.finding(host)
        row = one()
        assert (levels(row), row["m"], row["profile_source"]) == (("medium", "medium", "medium"), 1, "group")
        assert (row["owner_kind"], row["host_id"], row["profiles"]) == ("host", str(host.pk), [str(stamp.pk)])

    @pytest.mark.spec("req-stackarmor-vdr-stamp-10")
    @pytest.mark.spec("req-stackarmor-vdr-stamp-12")
    def test_v2_the_hosts_own_profile_beats_its_groups(self) -> None:
        e = VmEstate()
        host, group = e.host("host-1.example"), e.group("example-app-group")
        create_edge(host, group, MEMBER_OF)
        e.stamp(group, GROUP_EDGE, **MMM1)
        own = e.stamp(host, HOST_EDGE, cr="high", ir="high", ar="high")
        e.finding(host)
        row = one()
        assert (levels(row), row["profile_source"], row["profiles"]) == (("high", "high", "high"), "host", [str(own.pk)])

    @pytest.mark.spec("req-stackarmor-vdr-stamp-11")
    def test_v3_a_new_host_in_the_group_scores_from_it_on_its_first_run(self) -> None:
        e = VmEstate()
        group = e.group("example-app-group")
        e.stamp(group, GROUP_EDGE, **MMM1)
        e.finding(e.host("host-1.example"), "F-0")  # an existing member with no group edge: not scored from the group
        newcomer = e.host("host-2.example")
        create_edge(newcomer, group, MEMBER_OF)
        finding = e.finding(newcomer, "F-5")
        (row,) = [r for r in run() if r["finding_id"] == str(finding.pk)]
        assert (levels(row), row["profile_source"]) == (("medium", "medium", "medium"), "group")

    @pytest.mark.spec("req-stackarmor-vdr-stamp-12")
    @pytest.mark.spec("req-stackarmor-vdr-stamp-14")
    def test_v4_a_host_in_no_group_with_no_profile_reads_default(self) -> None:
        e = VmEstate()
        e.finding(e.host("host-1.example"))
        row = one()
        assert (levels(row), row["profile_source"], row["profiles"]) == (("high", "high", "high"), "default", [])
        assert (row["classification"], row["multi_agency_source"]) == ("unclassified", "assumed")

    @pytest.mark.spec("req-stackarmor-vdr-stamp-11")
    @pytest.mark.spec("req-stackarmor-vdr-stamp-12")
    def test_v5_a_removed_group_profile_falls_to_default_on_the_next_run(self) -> None:
        e = VmEstate()
        host, group = e.host("host-1.example"), e.group("example-app-group")
        create_edge(host, group, MEMBER_OF)
        stamp = e.stamp(group, GROUP_EDGE, **MMM1)
        e.finding(host)
        assert one()["profile_source"] == "group"
        delete_node(stamp.pk)
        row = one()
        assert (levels(row), row["profile_source"]) == (("high", "high", "high"), "default")

    @pytest.mark.spec("req-stackarmor-vdr-stamp-13")
    def test_v6_two_profiles_at_one_level_take_the_stricter_per_objective_and_name_both(self) -> None:
        e = VmEstate()
        host = e.host("host-1.example")
        groups = [e.group("example-app-group"), e.group("example-tag-group")]
        stamps = []
        for group, values in zip(groups, ({"cr": "medium", "ir": "medium", "ar": "medium"}, {"cr": "high", "ir": "low", "ar": "medium"}), strict=True):
            create_edge(host, group, MEMBER_OF)
            stamps.append(e.stamp(group, GROUP_EDGE, **values))
        e.finding(host)
        row = one()
        assert (levels(row), row["profile_source"]) == (("high", "medium", "medium"), "group")
        assert row["profiles"] == sorted(str(s.pk) for s in stamps)

    @pytest.mark.spec("req-stackarmor-vdr-stamp-12")
    def test_a_stamped_program_beats_the_hosts_profile(self) -> None:
        estate = Estate()
        estate.stamp(cr="low", ir="low", ar="low")
        image_stamp = _node(
            "stackarmor_vdr__asset_profile",
            {"source": "test", "stamp_key": "host", "scheme": "stackarmor", "rationale": "because", "cr": "high", "ir": "high", "ar": "high"},
        )  # fmt: skip
        create_edge(image_stamp, estate.image, HOST_EDGE)
        row = one()
        assert (levels(row), row["profile_source"]) == (("low", "low", "low"), "override")

    @pytest.mark.spec("req-stackarmor-vdr-stamp-12")
    def test_an_unstamped_program_falls_to_its_hosts_profile(self) -> None:
        estate = Estate()
        host_stamp = _node(
            "stackarmor_vdr__asset_profile",
            {"source": "test", "stamp_key": "host", "scheme": "stackarmor", "rationale": "because", "cr": "low", "ir": "medium", "ar": "low"},
        )  # fmt: skip
        create_edge(host_stamp, estate.image, HOST_EDGE)
        row = one()
        assert (levels(row), row["profile_source"], row["host_id"]) == (("low", "medium", "low"), "host", str(estate.image.pk))


class TestDroppedProgramOwner:
    @pytest.mark.spec("req-stackarmor-vdr-stamp-12")
    def test_a_program_owner_missing_from_the_rows_programs_still_beats_its_host(self) -> None:
        """An exposure row whose program owner is not in its `programs` (the reach dropped it) still reads the owner's
        stamps first: a weaker host stamp never decides a row whose program is stamped (PR# 62 review, Grok)."""
        estate = Estate()
        estate.stamp(cr="high", ir="high", ar="high")
        host_stamp = _node(
            "stackarmor_vdr__asset_profile",
            {"source": "test", "stamp_key": "h1", "scheme": "stackarmor", "rationale": "because", "cr": "low", "ir": "low",
             "ar": "low"},
        )  # fmt: skip
        reach = pain.reach_rows({}, db_alias="default")
        program_rows = [dict(r, programs=[]) for r in reach if r["owner_kind"] == "program"]
        assert program_rows and all(r.get("host_id") for r in program_rows)
        for host in {r["host_id"] for r in program_rows}:
            create_edge(host_stamp, Entity.objects.get(pk=host), "PROFILES_HOST__stackarmor_vdr")
        p = pain._with_defaults({}, db_alias="default")
        scored = pain.score_rows(program_rows, p, db_alias="default")
        for row, _ in scored:
            assert (levels(row), row["profile_source"], row["classification"]) == (
                ("high", "high", "high"),
                "override",
                "classified",
            )


class TestNoOwnerReason:
    """SAV-6 (stackarmor-vdr-tap#66): a no-owner row carries the base's reason (req-fedramp-20x-vdr-reach-18)."""

    @pytest.mark.spec("req-stackarmor-vdr-search-22")
    def test_v1_a_finding_a_scanner_host_record_carries_reads_carrier_not_followed(self) -> None:
        e = VmEstate()
        scanner_host = e.host("qualys-host-record")
        finding = _node(FINDING, {"source": "t", "source_key": "F-3", "name": "F-3", "status": "open"})
        create_edge(finding, e.vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(scanner_host, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        rows = [r for r in run() if r["finding_id"] == str(finding.pk)]
        assert [(r["owner_kind"], r["no_owner_reason"]) for r in rows] == [("none", "carrier_not_followed")]

    @pytest.mark.spec("req-stackarmor-vdr-search-22")
    def test_v2_an_owned_row_on_a_host_with_no_profile_has_no_reason_and_reads_default(self) -> None:
        e = VmEstate()
        e.finding(e.host("host-1.example"))
        row = one()
        assert (row["owner_kind"], row["no_owner_reason"], row["profile_source"]) == ("host", None, "default")


@pytest.mark.spec("req-stackarmor-vdr-search-24")
def test_every_member_row_of_a_source_exposure_finds_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """A source exposure (req-fedramp-20x-vdr-exposure-7) stands for one reach row per binary; each finds its id."""
    rows = [
        {"exposure_id": "x-source", "in_reach": True, "finding_id": "f1", "component_id": None, "owner_id": "h", "container_id": None,
         "members": [{"finding_id": "f1", "component_id": "p1", "owner_id": "h", "container_id": None},
                     {"finding_id": "f2", "component_id": "p2", "owner_id": "h", "container_id": None}]},
        {"exposure_id": "x-binary", "in_reach": True, "finding_id": "f3", "component_id": "p3", "owner_id": "h", "container_id": None},
        {"exposure_id": "x-gone", "in_reach": False, "finding_id": "f4", "component_id": "p4", "owner_id": "h", "container_id": None},
    ]  # fmt: skip
    monkeypatch.setattr(pain, "open_exposure_rows", lambda db_alias, finding_id=None: rows)
    got = pain.exposure_ids_of([{"finding_id": "f1"}], entity_id=None, db_alias="default")
    assert got == {("f1", "p1", "h", None): "x-source", ("f2", "p2", "h", None): "x-source", ("f3", "p3", "h", None): "x-binary"}
