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
            POLICY_NAMES,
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
                "Scores every open VDR exposure with the stackArmor method and writes its PAIN level as a VDR "
                "evaluation of scheme stackarmor, citing the stamps, archetypes and vulnerability it was computed from "
                "and naming the method defaults it rests on. Re-sends only what changed. Schedule it after the "
                "exposure collector. Reads the grid, calls no external service and needs no credential."
            ),
        )
        # A PAIN-only method (Q201a): likely exploitability and reachability are the base's analysis records, so the
        # method registers no evidence rule (req-stackarmor-vdr-method-writer-10).
        register_method(
            scheme=SCHEME,
            evaluator=EVALUATOR,
            collector=(COLLECTOR_SCOPE, COLLECTOR_KEY),
            # The names its evaluations may put in `method_defaults` (req-stackarmor-vdr-method-writer-5): the three
            # seeded method_policy records' names (req-stackarmor-vdr-policy).
            documented_defaults=POLICY_NAMES,
        )
