"""The method writer's configuration (`req-stackarmor-vdr-config`): its settings schema, the run computing with the
settings, the configuration cited and recorded on every evaluation, and the Searches defaulting to it.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from tap_plugin.stackarmor_vdr.collectors.stackarmor_eval import collector as writer
from tap_plugin.stackarmor_vdr.searches import pain

from tap_cares.runs import RunStatus
from tap_cares.run_configuration import assert_migrates, check_declaration, validation_errors
from tap_cares.services.run_configuration import RunConfigurationRefused
from tap_grid.gryphon import read_scope
from tap_grid.models import Entity

from .test_method_writer import SEEDS, evaluations, only, second_container
from .test_pain_search import Estate
from tap_plugin.stackarmor_vdr.tests._report import entries, summary_of

PACKAGE = Path(pain.__file__).parents[1]
CITES = "CITES_INPUT__fedramp_20x_vdr"
MEMO = {
    "impact_weights": {"none": 0, "low": 0.22, "high": 0.56},
    "requirement_weights": {"low": 0.5, "medium": 1.0, "high": 1.5},
    "u1": 0.28,
    "u2": 0.56,
    "theta3": 0.933,
    "multi_agency": 1,
    "fedramp_class": "d",
}

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture(autouse=True)
def seeded() -> None:
    from tap_grid.grift import grift_import

    for path in SEEDS:
        result = grift_import(json.loads(path.read_text(encoding="utf-8")))
        assert result.success, result.errors


def settings(**changes: Any) -> dict[str, Any]:
    out = copy.deepcopy(MEMO)
    out.update(changes)
    return out


def search(**inputs: Any) -> dict[str, Any]:
    return pain.stackarmor_pain(None, inputs, db_alias="default")  # type: ignore[arg-type]


def recorded_configuration(evaluation: Any) -> tuple[str, int]:
    """The configuration the evaluation records in its columns (George, Q162b): id and version."""
    return str(evaluation.run_configuration_id), evaluation.run_configuration_version


def config_edges(evaluation: Any) -> int:
    """Edges from the evaluation to any run configuration: none, the configuration is a column."""
    edges = read_scope.edge_relation(read_scope.DEFAULT_SCOPE, db_alias="default").filter(from_entity_id=evaluation.entity_id)
    return sum(1 for t in edges.values_list("to_entity_id", flat=True) if Entity.objects.get(pk=t).entity_type == "run_configuration")


class TestSchema:
    @pytest.mark.spec("req-stackarmor-vdr-config-1")
    def test_every_governed_parameter_is_required_with_the_memos_default(self) -> None:
        declaration = check_declaration(writer.StackarmorEvalCollector)
        assert declaration.configurable and declaration.schema_version == 2
        schema = writer.StackarmorEvalCollector.CONFIG_SCHEMA
        assert sorted(schema["required"]) == sorted(MEMO)
        assert {k: schema["properties"][k]["default"] for k in MEMO} == MEMO
        assert writer.DEFAULT_SETTINGS == MEMO == pain.memo_defaults()
        assert validation_errors(declaration, settings()) == []

    @pytest.mark.spec("req-stackarmor-vdr-config-1")
    @pytest.mark.parametrize(
        "bad",
        [
            {"u1": 2}, {"u1": 0}, {"theta3": "x"}, {"multi_agency": 2}, {"epss_irv": 0.2}, {"epss_non_irv": 0.55},
            {"fedramp_class": "e"}, {"impact_weights": {"none": 0, "low": 0.2}},
            {"requirement_weights": {"low": 0, "medium": 1, "high": 1.5}}, {"extra": 1},
        ],
    )  # fmt: skip
    def test_a_value_outside_its_type_or_range_is_refused(self, bad: dict[str, Any]) -> None:
        declaration = check_declaration(writer.StackarmorEvalCollector)
        assert validation_errors(declaration, settings(**bad))

    @pytest.mark.spec("req-stackarmor-vdr-search-25")
    def test_the_class_in_upper_case_is_valid_at_the_same_version(self) -> None:
        declaration = check_declaration(writer.StackarmorEvalCollector)
        assert declaration.schema_version == 2  # raised by config-6 (the EPSS thresholds), not by the class
        assert validation_errors(declaration, settings(fedramp_class="C")) == []
        assert validation_errors(declaration, settings(fedramp_class="E"))
        assert pain.fedramp_class_of("C") == "c" and pain.fedramp_class_of("cc") == "cc"

    @pytest.mark.spec("req-stackarmor-vdr-config-1")
    def test_an_unstated_value_is_refused(self) -> None:
        declaration = check_declaration(writer.StackarmorEvalCollector)
        partial = settings()
        del partial["theta3"]
        assert validation_errors(declaration, partial)

    @pytest.mark.spec("req-stackarmor-vdr-config-1")
    def test_the_service_refuses_bad_settings(self, collectors: Any) -> None:
        with pytest.raises(RunConfigurationRefused):
            collectors.configure(settings(u2=7), name="bad")

    @pytest.mark.spec("req-stackarmor-vdr-config-1")
    def test_values_that_break_the_methods_domain_fail_the_run(self, collectors: Any) -> None:
        Estate(kev=True)
        collectors.expose()
        broken = collectors.configure(settings(impact_weights={"none": 0, "low": 0.6, "high": 0.5}), name="broken")
        job = collectors.evaluate(ok=False, configuration=broken)
        assert job.status == RunStatus.FAILED.value
        assert any(e.get("message_code") == "SETTINGS_OUT_OF_DOMAIN" for e in entries(job, "error"))
        assert evaluations() == []

    @pytest.mark.spec("req-stackarmor-vdr-config-5")
    def test_the_plugin_seeds_no_configuration_for_it(self) -> None:
        manifest = (PACKAGE / "tap-plugin.toml").read_text(encoding="utf-8")
        assert "run_configuration" not in manifest
        for bundle in (PACKAGE / "grift").glob("*.grift.json"):
            for batch in json.loads(bundle.read_text(encoding="utf-8"))["batches"]:
                assert all(n["entity"]["entity_type"] != "run_configuration" for n in batch["nodes"])


class TestTheRunUsesItsSettings:
    @pytest.mark.spec("req-stackarmor-vdr-config-2")
    def test_the_result_follows_the_configuration_not_the_literals(self, collectors: Any) -> None:
        Estate(kev=True).stamp(archetype="app_tier")
        collectors.expose()
        collectors.evaluate()
        assert only().pain == "N4"  # m 1, the memo's default
        collectors.reconfigure(collectors.configuration, settings(multi_agency=0))
        collectors.evaluate()
        assert only().pain == "N3"  # m 0 from the configuration

    @pytest.mark.spec("req-stackarmor-vdr-config-3")
    def test_the_rationale_records_the_revision_and_values_and_the_columns_the_configuration(self, collectors: Any) -> None:
        Estate(kev=True).stamp(archetype="app_tier")
        collectors.expose()
        collectors.evaluate()
        evaluation = only()
        config = collectors.configuration
        history = type(config).history.filter(entity_id=config.entity_id).order_by("-history_id").first()
        version = Entity.objects.get(pk=config.entity_id).version
        assert f"Config {config.entity_id} rev {history.history_id} v{version}:" in evaluation.rationale
        assert (
            "impact N/L/H 0/0.22/0.56, requirement L/M/H 0.5/1/1.5, u1 0.28, u2 0.56, theta3 0.933, m default 1, class d."
            in evaluation.rationale
        )
        assert "EPSS" not in evaluation.rationale
        assert recorded_configuration(evaluation) == (str(config.entity_id), version)
        assert config_edges(evaluation) == 0

    @pytest.mark.spec("req-stackarmor-vdr-config-3")
    def test_a_settings_change_re_sends_every_affected_evaluation(self, collectors: Any) -> None:
        estate = Estate(kev=True)
        estate.stamp(archetype="app_tier")
        second_container(estate)
        collectors.expose()
        collectors.evaluate()
        before = {str(e.entity_id): (e.evaluated_at, Entity.objects.get(pk=e.entity_id).version) for e in evaluations()}
        assert len(before) == 2
        # The class changes no written value, only the parameters: every evaluation is still re-sent.
        collectors.reconfigure(collectors.configuration, settings(fedramp_class="c"))
        job = collectors.evaluate()
        assert "Sent 2 stackarmor evaluation(s)" in summary_of(job)
        for e in evaluations():
            evaluated_at, version = before[str(e.entity_id)]
            assert e.evaluated_at > evaluated_at and Entity.objects.get(pk=e.entity_id).version > version
            assert "class c." in e.rationale
        assert summary_of(collectors.evaluate()).startswith("No changes")

    @pytest.mark.spec("req-stackarmor-vdr-config-3")
    def test_another_configuration_is_recorded_instead(self, collectors: Any) -> None:
        Estate(kev=True).stamp(archetype="app_tier")
        collectors.expose()
        collectors.evaluate()
        other = collectors.configure(settings(), name="other")
        collectors.evaluate(configuration=other)
        evaluation = only()
        assert recorded_configuration(evaluation) == (str(other.entity_id), Entity.objects.get(pk=other.entity_id).version)
        assert f"Config {other.entity_id} " in evaluation.rationale
        assert config_edges(evaluation) == 0


class TestSearchDefaults:
    @pytest.mark.spec("req-stackarmor-vdr-config-4")
    def test_the_search_defaults_to_the_configuration_and_an_input_overrides(self, collectors: Any) -> None:
        Estate(kev=True).stamp(archetype="app_tier")
        collectors.reconfigure(collectors.configuration, settings(multi_agency=0, fedramp_class="b"))
        out = search()
        (row,) = out["rows"]
        assert (row["m"], row["pain"], row["fedramp_class"]) == (0, "N3", "b")
        assert out["info"]["parameters"]["source"] == "run_configuration"
        assert out["info"]["parameters"]["id"] == str(collectors.configuration.entity_id)
        # The configuration is cited by its version; no history table is read (a page's Search must not touch one).
        assert set(out["info"]["parameters"]) == {"source", "id", "version"}
        assert isinstance(out["info"]["parameters"]["version"], int)
        assert "memo_defaults" not in out["warnings"]
        (row,) = search(multi_agency=1)["rows"]
        assert (row["m"], row["pain"], row["fedramp_class"]) == (1, "N4", "b")  # the explicit input wins

    @pytest.mark.spec("req-stackarmor-vdr-config-4")
    def test_the_search_and_the_stored_result_agree(self, collectors: Any) -> None:
        Estate(kev=False, epss=0.3).stamp(archetype="app_tier")
        collectors.reconfigure(collectors.configuration, settings(multi_agency=0))
        collectors.expose()
        collectors.evaluate()
        (row,) = search()["rows"]
        assert only().pain == row["pain"] == "N3"

    @pytest.mark.spec("req-stackarmor-vdr-config-4")
    def test_with_no_configuration_the_search_uses_the_memo_and_says_so(self) -> None:
        Estate(kev=True).stamp(archetype="app_tier")
        out = search()
        (row,) = out["rows"]
        assert (row["m"], row["pain"]) == (1, "N4")
        assert out["info"]["parameters"]["source"] == "memo"
        assert "has no run configuration" in out["warnings"]["memo_defaults"][0]

    @pytest.mark.spec("req-stackarmor-vdr-config-4")
    def test_several_configurations_need_a_choice_and_the_choice_is_honoured(self, collectors: Any) -> None:
        Estate(kev=True).stamp(archetype="app_tier")
        other = collectors.configure(settings(multi_agency=0), name="other")
        out = search()
        assert out["info"]["parameters"]["source"] == "memo"
        assert "2 run configurations" in out["warnings"]["memo_defaults"][0]
        chosen = search(run_configuration_id=str(other.entity_id))
        assert chosen["rows"][0]["m"] == 0 and chosen["info"]["parameters"]["id"] == str(other.entity_id)
        missing = search(run_configuration_id="01a22833-0000-7000-8000-000000000000")
        assert "was not found" in missing["warnings"]["memo_defaults"][0]

    @pytest.mark.spec("req-stackarmor-vdr-config-4")
    def test_the_summary_and_assets_runners_say_where_their_defaults_came_from(self) -> None:
        Estate(kev=True).stamp(archetype="app_tier")
        summary = pain.stackarmor_summary(None, {}, db_alias="default")  # type: ignore[arg-type]
        assets = pain.stackarmor_assets(None, {}, db_alias="default")  # type: ignore[arg-type]
        for out in (summary, assets):
            assert out["info"]["parameters"]["source"] == "memo" and out["warnings"]["memo_defaults"]



class TestSearchRole:
    """The Searches run as the least-privilege search role (`req-grid-search-readonly-role`). A page's Search reaches
    the configuration preset through `configured_parameters`, so it must cite the configuration by version and never
    read its history. Since TAP 0.7.1 the role is granted the history tables and a history read needs
    `grid.read_history` (`req-grid-history-read-capability`), which a page's viewer need not hold; so the runners are
    held to reading no configuration history at all, checked on the SQL they send."""

    @staticmethod
    def _as_search_role(run: Any) -> tuple[Any, list[str]]:
        from django.conf import settings as django_settings
        from django.db import connections
        from django.test.utils import CaptureQueriesContext

        from tap_grid.search_role import provision_search_role, search_role_name

        conn = connections["default"]
        # The role exactly as boot provisions it: its default grant set, nothing added for this test.
        provision_search_role(
            conn,
            password=django_settings.SEARCH_READONLY_PASSWORD,
            database=conn.settings_dict["NAME"],
            gucs=django_settings.SEARCH_ROLE_GUCS,
        )
        try:
            with conn.cursor() as cur:
                cur.execute(f'SET ROLE "{search_role_name()}"')
            with (
                CaptureQueriesContext(conn) as default_sql,
                CaptureQueriesContext(connections["search_readonly"]) as search_sql,
            ):
                result = run()
            return result, [q["sql"] for q in [*default_sql.captured_queries, *search_sql.captured_queries]]
        finally:
            with conn.cursor() as cur:
                cur.execute("RESET ROLE")
            conn.close()

    @pytest.mark.spec("req-stackarmor-vdr-config-4")
    def test_every_runner_reads_a_configuration_preset_as_the_search_role(self, collectors: Any) -> None:
        from tap_plugin.stackarmor_vdr.searches.finding import stackarmor_finding

        Estate(kev=True).stamp(archetype="app_tier")
        collectors.reconfigure(collectors.configuration, settings(multi_agency=0, fedramp_class="b"))
        configuration = str(collectors.configuration.entity_id)

        def run() -> dict[str, Any]:
            out = {
                "pain": search(),
                "summary": pain.stackarmor_summary(None, {}, db_alias="default"),  # type: ignore[arg-type]
                "assets": pain.stackarmor_assets(None, {}, db_alias="default"),  # type: ignore[arg-type]
            }
            (row,) = out["pain"]["rows"]
            keys = {k: row[k] for k in ("finding_id", "component_id", "owner_id")}
            out["finding"] = stackarmor_finding(None, keys, db_alias="default")  # type: ignore[arg-type]
            return out

        from tap_cares.models import RunConfiguration

        results, sql = self._as_search_role(run)
        history = RunConfiguration.history.model._meta.db_table
        assert sql, "no SQL was captured, so the history check below would prove nothing"
        assert not [s for s in sql if history in s], f"a runner read {history}"
        (row,) = results["pain"]["rows"]
        assert (row["m"], row["pain"], row["fedramp_class"]) == (0, "N3", "b")  # the preset, not the memo
        for name, out in results.items():
            assert out["info"]["parameters"]["source"] == "run_configuration", name
            assert out["info"]["parameters"]["id"] == configuration, name
            assert set(out["info"]["parameters"]) == {"source", "id", "version"}, name
            assert "memo_defaults" not in out["warnings"], name


class TestMigration:
    V1 = {**MEMO, "epss_irv": 0.20, "epss_non_irv": 0.55}

    @pytest.mark.spec("req-stackarmor-vdr-config-6")
    def test_version_1_drops_the_epss_thresholds_and_keeps_the_rest(self) -> None:
        assert_migrates(writer.StackarmorEvalCollector, self.V1, MEMO)
        assert_migrates(writer.StackarmorEvalCollector, settings(multi_agency=0), settings(multi_agency=0))

    @pytest.mark.spec("req-stackarmor-vdr-config-6")
    def test_a_version_1_configuration_is_migrated_when_a_run_reads_it(self, collectors: Any) -> None:
        from tap_cares.models import RunConfiguration

        Estate(kev=True).stamp(archetype="app_tier")
        collectors.expose()
        config = collectors.configuration
        RunConfiguration.objects.filter(entity_id=config.entity_id).update(  # type: ignore[misc]
            settings=settings(multi_agency=0, epss_irv=0.3, epss_non_irv=0.6), schema_version=1
        )
        collectors.evaluate()
        stored = RunConfiguration.objects.get(entity_id=config.entity_id)
        assert stored.schema_version == 2
        assert stored.settings == settings(multi_agency=0)
        assert only().pain == "N3"  # computed with the migrated settings
