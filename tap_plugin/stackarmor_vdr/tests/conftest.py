"""Shared fixtures: the exposure collector and the method writer, registered and runnable inside a test."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

TEST_SCOPE = "tap_plugin.stackarmor_vdr.tests"
#: The writer is registered under its real key, so the Searches find its configuration (`searches.pain.EVAL_COLLECTOR`).
WRITER = "stackarmor_vdr:stackarmor_eval"


class Collectors:
    """Runs `fedramp_20x_vdr`'s exposure collector and this plugin's method writer through `run_collection`."""

    def __init__(self) -> None:
        from tap_plugin.stackarmor_vdr.collectors.stackarmor_eval.collector import DEFAULT_SETTINGS

        from tap_cares.models import Collector

        self.exposures = Collector.objects.get(collector_registry=f"{TEST_SCOPE}:vdr_exposures")
        self.writer = Collector.objects.get(collector_registry=WRITER)
        # The writer is configurable, so its configuration is an operator's: one stating every value explicitly.
        self.configuration = self.configure(dict(DEFAULT_SETTINGS))

    @staticmethod
    def configure(settings: dict[str, Any], name: str = "stackarmor") -> Any:
        from tap_cares.services.run_configuration import create_run_configuration

        return create_run_configuration(
            component=WRITER, name=name, settings=settings, reconcile_authority=False, reconcile_budget=0
        )

    @staticmethod
    def reconfigure(configuration: Any, settings: dict[str, Any]) -> Any:
        from tap_cares.services.run_configuration import update_run_configuration

        return update_run_configuration(configuration.entity_id, settings=settings)

    @staticmethod
    def _run(collector: Any, *, ok: bool = True, configuration: Any = None) -> Any:
        from tap_cares.services import run_collection

        job = run_collection(collector, run_configuration=configuration)
        job.refresh_from_db()
        if ok:
            assert (job.status, job.conclusion) == ("complete", "complete"), job.report
        return job

    def expose(self) -> Any:
        """Keep the exposures equal to the reach (the base's collector, which the instance schedules first)."""
        return self._run(self.exposures)

    def evaluate(self, *, ok: bool = True, configuration: Any = None) -> Any:
        return self._run(self.writer, ok=ok, configuration=configuration or self.configuration)


@pytest.fixture
def collectors() -> Iterator[Collectors]:
    """Both collectors registered under the test scope in an emptied, restored collector registry."""
    from tap_plugin.fedramp_20x_vdr.collectors.vdr_exposures.collector import VdrExposuresCollector
    from tap_plugin.stackarmor_vdr.collectors.stackarmor_eval.collector import StackarmorEvalCollector

    from tap.pytest_harness import isolated_registry
    from tap_cares.registry import collector_registry, reconcile_collector_nodes, register_collector
    from tap_cares.tests.fakes import seed_test_configurations

    with isolated_registry(collector_registry):
        register_collector(
            key="vdr_exposures", cls=VdrExposuresCollector, scope=TEST_SCOPE, name="exposures fixture", description="fixture"
        )
        register_collector(
            key="stackarmor_eval", cls=StackarmorEvalCollector, scope="stackarmor_vdr", name="writer fixture", description="fixture"
        )
        reconcile_collector_nodes()
        seed_test_configurations()
        yield Collectors()


@pytest.fixture
def method_registry() -> Iterator[Any]:
    """The base's method registry, restored after the test, so a test may remove or change a registration."""
    from tap_plugin.fedramp_20x_vdr import methods

    saved = dict(methods._REGISTRY)  # noqa: SLF001
    try:
        yield methods
    finally:
        methods._REGISTRY.clear()  # noqa: SLF001
        methods._REGISTRY.update(saved)  # noqa: SLF001
