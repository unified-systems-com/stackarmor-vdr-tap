"""The opt-in pages bundle (George, Q209b, 2026-12-17): the plugin's own Search records and a minimal finding page.

Seeded only by a boot record that names the bundle `pages`; the plugin's own CI record names every bundle it seeds.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from tap_grid.grift import grift_import
from tap_grid.models import Entity

PACKAGE = Path(__file__).resolve().parents[1]
SLUG = "stackarmor_vdr"

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def _manifest() -> dict:
    return tomllib.loads((PACKAGE / "tap-plugin.toml").read_text(encoding="utf-8"))


@pytest.mark.spec("req-stackarmor-vdr-pages-1")
def test_the_bundle_imports_and_names_only_this_plugins_runners() -> None:
    manifest = _manifest()
    assert manifest["grift"]["pages"] == "grift/pages.grift.json"
    document = json.loads((PACKAGE / "grift" / "pages.grift.json").read_text(encoding="utf-8"))
    result = grift_import(document)
    assert result.success, result.errors
    runners = {
        n["node"]["definition"]["runner_key"]
        for b in document["batches"]
        for n in b["nodes"]
        if n["entity"]["entity_type"] == "search"
    }
    # A manifest entry "<key> = tap_plugin.<slug>.searches.<module>.<function>" is the runner "<...>.<module>:<key>".
    assert runners == {f"{v.rsplit('.', 1)[0]}:{k}" for k, v in manifest["searches"].items()}
    page = Entity.objects.get(entity_type="page", name__endswith="Finding Walk-Through")
    assert page.pk
    views = {n["node"].get("view") for b in document["batches"] for n in b["nodes"] if n["entity"]["entity_type"] == "panel"}
    assert views == {f"{SLUG}/panels/finding.html"}


@pytest.mark.spec("req-stackarmor-vdr-pages-2")
def test_the_ci_record_names_every_bundle_it_seeds() -> None:
    record = json.loads((PACKAGE / "boot" / "ci.boot.json").read_text(encoding="utf-8"))
    own = [s for s in record["population"]["steps"] if s.get("plugin") == SLUG]
    assert own and all(s.get("bundle") for s in own), "a step with no bundle would seed every bundle, pages included"
    assert {s["bundle"] for s in own} == set(_manifest()["grift"])
