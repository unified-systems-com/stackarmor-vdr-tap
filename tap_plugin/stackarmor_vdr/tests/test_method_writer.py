"""The method writer (`req-stackarmor-vdr-method-writer`): stackArmor's end result as `vdr_evaluation` nodes of scheme
`stackarmor`, end to end through `run_collection`.

Each test builds the estate of `test_pain_search` through the service layer, runs `fedramp_20x_vdr`'s exposure collector
(the instance schedules it first) and then the method writer, and reads what landed on the grid.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr as base_package
import tap_plugin.fedramp_20x_vdr.models as vdr
import tap_plugin.stackarmor_vdr.models as sa
from tap_plugin.fedramp_20x_vdr.evaluations import backed_factors
from tap_plugin.fedramp_20x_vdr.methods import registered_method
from tap_plugin.stackarmor_vdr.collectors.stackarmor_eval import collector as writer
from tap_plugin.stackarmor_vdr.searches import pain

from tap_cares.models import CollectionJobStatus
from tap_grid.grift import grift_import
from tap_grid.gryphon import read_scope
from tap_grid.models import Entity
from tap_grid.services import create_edge, create_node, patch_node

from .test_pain_search import FINDING, VULN, C, Estate, _edge, _node, _program

PACKAGE = Path(pain.__file__).parents[1]
SEEDS = (
    PACKAGE / "grift" / "archetypes.grift.json",
    PACKAGE / "grift" / "method-policy.grift.json",
    Path(base_package.__file__).parent / "grift" / "timeframes.grift.json",
)
EVALUATES = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
KEY = ("finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref")
CITES = "CITES_METHOD_INPUT__fedramp_20x_vdr"

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture(autouse=True)
def seeded() -> None:
    for path in SEEDS:
        result = grift_import(json.loads(path.read_text(encoding="utf-8")))
        assert result.success, result.errors


def dimension_view(entity: Entity) -> dict[str, Any]:
    """An entity's dimensions as `{name: value}`, whichever way the grid under test stores them."""
    try:
        from tap_grid.dimension_names import view
    except ImportError:
        return dict(entity.dimensions or {})
    return view(entity.dimensions)


def evaluations(scheme: str = "stackarmor") -> list[Any]:
    return list(vdr.VdrEvaluation.objects.live().filter(scheme=scheme))


def only() -> Any:
    (evaluation,) = evaluations()
    return evaluation


def cites(evaluation: Any) -> set[tuple[str, str]]:
    """`(target entity type or policy name, factor)` for every live citation of the evaluation."""
    out: set[tuple[str, str]] = set()
    edges = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default").filter(
        edge_type=CITES, from_entity_id=evaluation.entity_id
    )
    for target, properties in edges.values_list("to_entity_id", "properties"):
        policy = sa.MethodPolicy.objects.live().filter(entity_id=target).first()
        label = policy.name if policy else Entity.objects.get(pk=target).entity_type
        out.add((label, properties["factor"]))
    return out


def policies(evaluation: Any) -> set[str]:
    names = set(sa.MethodPolicy.objects.live().values_list("name", flat=True))
    return {label for label, _ in cites(evaluation) if label in names}


def exposure_ids() -> list[str]:
    return [str(x.entity_id) for x in vdr.VdrExposure.objects.live().filter(status="open")]


def second_container(estate: Estate, name: str = "c2") -> Entity:
    host = _node(C + "host", {"stable_id": name, "kind": "container"}, dimensions={"tap.computing.host_type": "assert"})
    _edge(host, "RUNS_IMAGE", estate.image)
    app = _program(name, "app")  # a program instance is per runner (computing_core's program natural key)
    _edge(app, "RUNS_PACKAGE", estate.root)
    _edge(host, "RUNS_PROGRAM", app)
    return host


class TestOnePerOpenExposure:
    @pytest.mark.spec("req-stackarmor-vdr-method-writer-1")
    @pytest.mark.spec("req-stackarmor-vdr-method-writer-3")
    def test_one_exposure_gets_one_stackarmor_evaluation(self, collectors: Any) -> None:
        estate = Estate(kev=True)
        estate.stamp(archetype="app_tier")
        collectors.expose()
        job = collectors.evaluate()
        evaluation = only()
        (exposure,) = vdr.VdrExposure.objects.live()
        assert [getattr(evaluation, f) for f in KEY] == [getattr(exposure, f) for f in KEY]
        # The program is referenceable (computing_core's program natural key), so the exposure is owned by it.
        assert exposure.owner_kind == "program"
        assert json.loads(exposure.owner_ref)["type"] == "computing_core__program"
        assert json.loads(exposure.container_ref)["type"] == "computing_core__host"
        assert json.loads(exposure.component_ref)["type"] == "computing_core__package"
        assert (evaluation.scheme, evaluation.evaluator) == ("stackarmor", "stackarmor_vdr")
        assert evaluation.evaluated_at is not None
        assert evaluation.internet_reachable is None  # the method reads reachability, it does not compute it
        assert (evaluation.pain, evaluation.likely_exploitable) == ("N4", True)
        assert evaluation.rationale.startswith("stackArmor N4: impact C/I/A high/high/high (vector)")
        edges = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default").filter(edge_type=EVALUATES)
        assert list(edges.filter(from_entity_id=evaluation.entity_id).values_list("to_entity_id", flat=True)) == [
            exposure.entity_id
        ]
        assert dimension_view(Entity.objects.get(pk=evaluation.entity_id)).get("vdr.scheme") == "stackarmor"
        assert "1 stackarmor evaluation" in job.summary

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-1")
    def test_two_containers_are_two_exposures_and_two_evaluations(self, collectors: Any) -> None:
        estate = Estate()
        second_container(estate)
        collectors.expose()
        collectors.evaluate()
        assert len(exposure_ids()) == 2
        got = evaluations()
        assert len(got) == 2
        assert len({e.container_ref for e in got}) == 2

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-1")
    def test_a_closed_exposure_gets_none(self, collectors: Any) -> None:
        estate = Estate()
        collectors.expose()
        finding = compliance.ComplianceFinding.objects.live().get(entity_id=estate.finding.pk)
        assert patch_node(finding.entity_id, {"status": "resolved"}).success
        collectors.expose()
        assert not exposure_ids()
        collectors.evaluate()
        assert evaluations() == []

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-2")
    def test_the_result_is_the_searchs_row(self, collectors: Any) -> None:
        estate = Estate(kev=False, epss=0.3)
        estate.stamp(archetype="internal_tooling", multi_agency=0)
        second_container(estate)
        collectors.expose()
        collectors.evaluate()
        rows = {r["exposure_id"]: r for r in pain.stackarmor_pain(None, {}, db_alias="default")["rows"]}  # type: ignore[arg-type]
        assert len(rows) == 2
        by_exposure = {}
        for e in evaluations():
            (x,) = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default").filter(
                edge_type=EVALUATES, from_entity_id=e.entity_id
            ).values_list("to_entity_id", flat=True)
            by_exposure[str(x)] = e
        for exposure_id, row in rows.items():
            assert (by_exposure[exposure_id].pain, by_exposure[exposure_id].likely_exploitable) == (row["pain"], row["lev"])


class TestCitations:
    @pytest.mark.spec("req-stackarmor-vdr-method-writer-4")
    def test_values_cite_the_stamp_archetype_and_vulnerability_and_read_as_backed(self, collectors: Any) -> None:
        estate = Estate(kev=True)
        estate.stamp(archetype="app_tier", multi_agency=1)
        collectors.expose()
        collectors.evaluate()
        evaluation = only()
        assert cites(evaluation) == {
            ("stackarmor_vdr__asset_profile", "pain"),
            ("stackarmor_vdr__archetype", "pain"),
            (VULN, "pain"),
            (VULN, "likely_exploitable"),
            ("run_configuration", "pain"),
            ("run_configuration", "likely_exploitable"),
        }
        (exposure_id,) = exposure_ids()
        assert backed_factors([exposure_id], scheme="stackarmor") == {
            exposure_id: {"likely_exploitable": True, "internet_reachable": None, "pain": "N4"}
        }

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-5")
    def test_no_stamp_cites_the_unclassified_default(self, collectors: Any) -> None:
        Estate(kev=True)
        collectors.expose()
        collectors.evaluate()
        evaluation = only()
        assert evaluation.pain == "N5"
        assert policies(evaluation) == {"unclassified_is_high", "unstated_agency_flag_is_one"}
        assert ("unclassified_is_high", "pain") in cites(evaluation)

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-5")
    def test_a_container_owned_exposure_with_an_unstamped_program_cites_the_default(self, collectors: Any) -> None:
        estate = Estate(kev=True)
        stray = _node(C + "package", {"ecosystem": "apk", "name": "musl", "version": "1"})
        _edge(estate.image, "INSTALLS_PACKAGE", stray)
        estate.finding.delete()  # only the container-owned finding remains
        estate.finding_on(stray, "f2")
        collectors.expose()
        collectors.evaluate()
        evaluation = only()
        assert evaluation.owner_kind == "container"
        assert ("unclassified_is_high", "pain") in cites(evaluation)

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-5")
    def test_a_missing_vector_and_unobserved_kev_cite_their_defaults(self, collectors: Any) -> None:
        Estate(vector=None, kev=None, epss=None).stamp(archetype="app_tier", multi_agency=1)
        collectors.expose()
        collectors.evaluate()
        evaluation = only()
        assert evaluation.likely_exploitable is True
        assert ("missing_vector_is_high", "pain") in cites(evaluation)
        assert ("unobserved_is_likely_exploitable", "likely_exploitable") in cites(evaluation)
        assert "unclassified_is_high" not in policies(evaluation)


    @pytest.mark.spec("req-stackarmor-vdr-method-writer-4")
    def test_an_evidence_override_cites_the_evidence(self, collectors: Any) -> None:
        estate = Estate(kev=True)
        estate.stamp(archetype="app_tier", multi_agency=1)
        collectors.expose()
        (exposure,) = vdr.VdrExposure.objects.live()
        person = create_node(
            vdr.VdrEvaluation.ENTITY_TYPE,
            {
                **{f: getattr(exposure, f) for f in KEY},
                "scheme": "max",
                "likely_exploitable": False,
                "evaluator": "a.reviewer",
                "evaluated_at": datetime.datetime.now(datetime.UTC).isoformat(),
            },
        )
        assert person.success, person.errors
        evaluated = Entity.objects.get(pk=person.entity_id)
        create_edge(evaluated, Entity.objects.get(pk=exposure.entity_id), EVALUATES)
        proof = _node("compliance_core__compliance_evidence", {"source": "t", "source_key": "p1", "name": "p1", "kind": "screenshot"})
        create_edge(evaluated, proof, "CITES_FACTOR_EVIDENCE__fedramp_20x_vdr", {"factor": "likely_exploitable", "basis": "code_not_reachable"})
        create_edge(estate.finding, proof, "CITES_COMPLIANCE_EVIDENCE__compliance_core", {"support_kind": "informational"})
        collectors.evaluate()
        evaluation = only()
        assert evaluation.likely_exploitable is False  # the person's evidence overrides KEV (`req-stackarmor-vdr-exposure-3`)
        assert {c for c in cites(evaluation) if c[1] == "likely_exploitable"} == {
            ("compliance_core__compliance_evidence", "likely_exploitable"),
            ("run_configuration", "likely_exploitable"),
        }


class TestChanges:
    @pytest.mark.spec("req-stackarmor-vdr-method-writer-6")
    def test_a_second_run_with_nothing_changed_emits_nothing(self, collectors: Any) -> None:
        Estate(kev=True).stamp(archetype="app_tier")
        collectors.expose()
        collectors.evaluate()
        def grid() -> tuple[dict[str, int], int]:
            # The evaluations and every VDR edge; the run's own job record is not the grid's result.
            evaluated = {str(e.entity_id): Entity.objects.get(pk=e.entity_id).version for e in vdr.VdrEvaluation.objects.live()}
            edges = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default").filter(
                edge_type__in=[CITES, EVALUATES]
            )
            return evaluated, edges.count()

        before = grid()
        job = collectors.evaluate()
        assert "No changes" in job.summary
        assert not any(i.get("message_code") == "BATCH_SUBMITTED" for i in job.results["info"])
        assert grid() == before

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-7")
    def test_a_changed_result_is_re_sent_and_a_stale_citation_removed(self, collectors: Any) -> None:
        estate = Estate(kev=True)
        other_vuln = _node(VULN, {"vuln_id": "CVE-2026-2", "title": "t", "kev": False, "epss_score": 0.0})
        other = _node(FINDING, {"source": "t", "source_key": "f9", "name": "f9", "status": "open"})
        create_edge(other, other_vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(estate.root, other, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        collectors.expose()
        collectors.evaluate()
        first = {e.finding_source_key: e for e in evaluations()}
        assert first["f1"].pain == "N5" and ("unclassified_is_high", "pain") in cites(first["f1"])
        untouched = Entity.objects.get(pk=first["f9"].entity_id).version

        estate.stamp(archetype="app_tier")  # f1 and f9 both score on the program; only the stamp changed
        patch_node(other_vuln.pk, {"kev": True})
        collectors.evaluate()
        again = {e.finding_source_key: e for e in evaluations()}
        assert again["f1"].pain == "N4"
        assert again["f1"].evaluated_at > first["f1"].evaluated_at
        assert ("unclassified_is_high", "pain") not in cites(again["f1"])
        assert ("stackarmor_vdr__asset_profile", "pain") in cites(again["f1"])
        assert again["f9"].likely_exploitable is True and untouched != Entity.objects.get(pk=again["f9"].entity_id).version

        # Now only f9's vulnerability changes back: f1 is not sent.
        f1_version = Entity.objects.get(pk=again["f1"].entity_id).version
        patch_node(other_vuln.pk, {"kev": False})
        collectors.evaluate()
        assert Entity.objects.get(pk=again["f1"].entity_id).version == f1_version
        assert {e.finding_source_key: e for e in evaluations()}["f9"].likely_exploitable is False

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-8")
    def test_an_exposure_opened_after_the_evaluation_is_evaluated_again(self, collectors: Any) -> None:
        if not hasattr(vdr.VdrExposure, "opened_at"):
            pytest.skip("waits on fedramp_20x_vdr: vdr_exposure.opened_at")
        Estate(kev=True).stamp(archetype="app_tier")
        collectors.expose()
        collectors.evaluate()
        before = only()
        (exposure,) = vdr.VdrExposure.objects.live()
        later = before.evaluated_at + datetime.timedelta(microseconds=1)
        assert patch_node(exposure.entity_id, {"opened_at": later.isoformat()}).success
        collectors.evaluate()
        after = only()
        assert after.pain == before.pain and after.evaluated_at >= later
        assert collectors.evaluate().summary.startswith("No changes")


class TestBoundaries:
    @pytest.mark.spec("req-stackarmor-vdr-method-writer-9")
    def test_no_exposure_or_other_scheme_is_written(self, collectors: Any) -> None:
        Estate(kev=True)
        collectors.expose()
        (exposure,) = vdr.VdrExposure.objects.live()
        key = {f: getattr(exposure, f) for f in KEY}
        made = create_node(vdr.VdrEvaluation.ENTITY_TYPE, {**key, "scheme": "coalfire", "rationale": "theirs"})
        assert made.success, made.errors
        theirs = Entity.objects.get(pk=made.entity_id).version
        exposure_version = Entity.objects.get(pk=exposure.entity_id).version
        collectors.evaluate()
        assert Entity.objects.get(pk=made.entity_id).version == theirs
        assert Entity.objects.get(pk=exposure.entity_id).version == exposure_version
        assert vdr.VdrExposure.objects.live().count() == 1
        assert {e.scheme for e in vdr.VdrEvaluation.objects.live()} == {"coalfire", "stackarmor"}

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-10")
    def test_the_method_and_its_collector_are_registered(self) -> None:
        from tap_cares.registry import collector_registry
        from tap_cares.run_configuration import check_declaration

        method = registered_method("stackarmor")
        assert method is not None
        assert (method.evaluator, method.collector) == ("stackarmor_vdr", ("stackarmor_vdr", "stackarmor_eval"))
        if hasattr(method, "accepts_evidence"):  # the base's v0.3.0 registry (unconditional after the re-pin)
            assert method.accepts_evidence is False
        assert collector_registry.get("stackarmor_vdr:stackarmor_eval") is writer.StackarmorEvalCollector
        assert check_declaration(writer.StackarmorEvalCollector).configurable

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-11")
    def test_an_unregistered_scheme_fails_and_writes_nothing(self, collectors: Any, method_registry: Any) -> None:
        Estate(kev=True)
        collectors.expose()
        method_registry._REGISTRY.pop("stackarmor", None)  # noqa: SLF001
        job = collectors.evaluate(ok=False)
        assert job.status == CollectionJobStatus.FAILED.value
        assert any(e.get("message_code") == "METHOD_NOT_REGISTERED" for e in job.results["error"])
        assert evaluations() == []

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-11")
    def test_a_missing_policy_record_fails_and_writes_nothing(self, collectors: Any) -> None:
        from tap_grid.services import delete_node

        Estate(kev=True)
        collectors.expose()
        record = sa.MethodPolicy.objects.live().get(name="unclassified_is_high")
        assert delete_node(record.entity_id).success
        job = collectors.evaluate(ok=False)
        assert job.status == CollectionJobStatus.FAILED.value
        assert any(e.get("message_code") == "POLICY_MISSING" for e in job.results["error"])
        assert evaluations() == []

