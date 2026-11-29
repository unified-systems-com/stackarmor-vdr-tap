"""TAP StackArmor VDR plugin AppConfig."""

from tap_plugins.base import TapPluginConfig


class StackarmorVdrConfig(TapPluginConfig):
    """The method plugin: its house models, Searches and panels, and the method writer that records its end result."""

    def ready(self) -> None:
        # Base ready() loads tap-plugin.toml and registers the plugin's models, edges and Searches.
        super().ready()

        # The prose panel type (req-stackarmor-vdr-panel-prose). Registered in ready(), after every app has loaded.
        from tap_plugin.stackarmor_vdr.panels.prose import StackarmorProsePanelType

        from tap_web.registry import panel_type_registry

        panel_type_registry.register(StackarmorProsePanelType.slug, StackarmorProsePanelType)

        # The finding walk-through panel type (req-stackarmor-vdr-panel-finding).
        from tap_plugin.stackarmor_vdr.panels.finding import StackarmorFindingPanelType

        panel_type_registry.register(StackarmorFindingPanelType.slug, StackarmorFindingPanelType)

        # The cleaned-HTML panel type (req-stackarmor-vdr-panel-html).
        from tap_plugin.stackarmor_vdr.panels.html_panel import StackarmorHtmlPanelType

        panel_type_registry.register(StackarmorHtmlPanelType.slug, StackarmorHtmlPanelType)

        # The method writer (req-stackarmor-vdr-method-writer): the stackArmor end result of every open exposure as a
        # vdr_evaluation of scheme `stackarmor`, and the registration that binds the scheme to it
        # (req-fedramp-20x-vdr-method, George 2026-11-29).
        from tap_plugin.fedramp_20x_vdr.methods import register_method
        from tap_plugin.stackarmor_vdr.collectors.stackarmor_eval.collector import (
            COLLECTOR_KEY,
            COLLECTOR_SCOPE,
            EVALUATOR,
            SCHEME,
            StackarmorEvalCollector,
        )

        from tap_cares.registry import register_collector

        register_collector(
            key=COLLECTOR_KEY,
            # Stable scope (the plugin slug), so the collector's derived entity id survives module renames.
            scope=COLLECTOR_SCOPE,
            cls=StackarmorEvalCollector,
            name="StackArmor VDR Evaluations",
            description=(
                "Scores every open VDR exposure with the stackArmor method and writes the result as a VDR evaluation "
                "of scheme stackarmor (PAIN and likely exploitable), citing the stamps, archetypes, vulnerability and "
                "method defaults each value was computed from. Re-sends only what changed. Schedule it after the "
                "exposure collector. Reads the grid, calls no external service and needs no credential."
            ),
        )
        # A person's evidence never backs a factor of the method's own evaluations: they are its result, re-sent each
        # time it changes, and a person evidences the `max` evaluation the method reads (accepts_evidence=False).
        import inspect

        options = {"accepts_evidence": False}
        if "accepts_evidence" not in inspect.signature(register_method).parameters:
            # Transitional, for a fedramp_20x_vdr working tree that predates the parameter (v0.3.0 requires it);
            # remove with the re-pin to fedramp_20x_vdr v0.3.0.
            options = {}
        register_method(scheme=SCHEME, evaluator=EVALUATOR, collector=(COLLECTOR_SCOPE, COLLECTOR_KEY), **options)
