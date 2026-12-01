"""The method writer writes a large run in several batches, each its own transaction (`req-stackarmor-vdr-method-writer-12`
to `-14`).

Core holds an advisory lock per natural key a batch writes until the batch commits, so one batch per run fails once a
grid is big enough. The pure half checks the packing; the end-to-end half runs the writer with a small bound.
"""

from __future__ import annotations

import datetime
import json
from typing import Any

import pytest
from tap_plugin.stackarmor_vdr.collectors.stackarmor_eval import collector as writer
from tap_plugin.stackarmor_vdr.collectors.stackarmor_eval.collector import StackarmorEvalCollector

from tap_grid.grift import grift_import
from tap_grid.models import Batch

from .test_method_writer import SEEDS, evaluations, second_container
from .test_pain_search import Estate
from tap_plugin.stackarmor_vdr.tests._report import summary_of

NOW = datetime.datetime(2026, 11, 30, tzinfo=datetime.UTC)

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])  # build_header reads the grid


def _item(n: int, cites: int, removals: int = 0) -> dict[str, Any]:
    return {
        "exposure": {
            "exposure_id": f"00000000-0000-7000-8000-{n:012d}",
            "finding_source": "t",
            "finding_source_key": f"f{n}",
            "component_ref": "c",
            "owner_kind": "program",
            "owner_ref": "o",
            "container_ref": "h",
        },
        "fields": {"pain": "N4", "likely_exploitable": True, "evaluator": "stackarmor_vdr", "rationale": "r"},
        "cites": {f"00000000-0000-7000-9000-{n:06d}{i:06d}": frozenset({"pain"}) for i in range(cites)},
        "removals": [
            (writer.RETIRED_METHOD_INPUT_EDGE, f"00000000-0000-7000-a000-{n:012d}", f"00000000-0000-7000-b000-{i:012d}", "pain")
            for i in range(removals)
        ],
    }


class TestPacking:
    @pytest.mark.spec("req-stackarmor-vdr-method-writer-12")
    def test_a_run_inside_the_bound_is_one_batch(self) -> None:
        (document,) = StackarmorEvalCollector._documents([_item(1, 3), _item(2, 3)], NOW)  # noqa: SLF001
        assert len(document["batches"]) == 1
        assert "part" not in document["batches"][0]["batch_node"]["name"]

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-12")
    def test_batches_stay_inside_the_bound_and_never_split_an_evaluation(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(writer, "CHUNK_ROWS", 10)
        items = [_item(n, 3, removals=n % 2) for n in range(7)]  # 5 or 6 rows each
        documents = StackarmorEvalCollector._documents(items, NOW)  # noqa: SLF001
        assert all(len(d["batches"]) == 1 for d in documents)  # one batch a document
        batches = [d["batches"][0] for d in documents]
        assert len(batches) == 7  # two never fit in 10
        seen: list[str] = []
        for batch in batches:
            rows = len(batch["nodes"]) + len(batch["edges"]) + len((batch.get("deletes") or {}).get("edges", []))
            assert rows <= 10
            refs = {node["entity"]["ref"] for node in batch["nodes"]}
            assert {edge["edge"]["from_ref"] for edge in batch["edges"]} <= refs  # every ref is its own batch's
            seen += [node["node"]["finding_source_key"] for node in batch["nodes"]]
        assert seen == [f"f{n}" for n in range(7)]  # every evaluation exactly once, in order

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-12")
    def test_an_evaluation_bigger_than_the_bound_is_a_batch_alone(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(writer, "CHUNK_ROWS", 4)
        batches = [d["batches"][0] for d in StackarmorEvalCollector._documents([_item(1, 1), _item(2, 9), _item(3, 1)], NOW)]  # noqa: SLF001
        assert [len(b["nodes"]) for b in batches] == [1, 1, 1]
        assert len(batches[1]["edges"]) == 10

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-13")
    def test_a_removal_rides_with_its_evaluation(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(writer, "CHUNK_ROWS", 6)
        first, second = (d["batches"][0] for d in StackarmorEvalCollector._documents([_item(1, 2), _item(2, 2, removals=2)], NOW))  # noqa: SLF001
        assert "deletes" not in first
        assert [d["from"]["entity_id"] for d in second["deletes"]["edges"]] == ["00000000-0000-7000-a000-000000000002"] * 2


class TestTheRunWritesInParts:
    @pytest.mark.spec("req-stackarmor-vdr-method-writer-14")
    def test_a_chunked_run_lands_every_evaluation_in_several_batches(self, collectors: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        for path in SEEDS:
            assert grift_import(json.loads(path.read_text(encoding="utf-8"))).success
        estate = Estate(kev=True)
        estate.stamp(archetype="app_tier")
        second_container(estate, "c2")
        second_container(estate, "c3")
        collectors.expose()
        before = set(Batch.objects.filter(source=writer.BATCH_SOURCE).values_list("pk", flat=True))
        monkeypatch.setattr(writer, "CHUNK_ROWS", 1, raising=False)  # every evaluation alone
        job = collectors.evaluate()
        batches = Batch.objects.filter(source=writer.BATCH_SOURCE).exclude(pk__in=before)
        assert batches.count() == 3
        assert "in 3 batch(es)" in summary_of(job)
        got = evaluations()
        assert len(got) == 3 and len({e.container_ref for e in got}) == 3  # one per exposure
        # Nothing changed, so the next run, chunked or not, sends nothing.
        monkeypatch.setattr(writer, "CHUNK_ROWS", 2000, raising=False)
        assert "No changes" in summary_of(collectors.evaluate())

    @pytest.mark.spec("req-stackarmor-vdr-method-writer-14")
    def test_a_refused_batch_leaves_the_earlier_batches_and_the_next_run_sends_the_rest(
        self, collectors: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for path in SEEDS:
            assert grift_import(json.loads(path.read_text(encoding="utf-8"))).success
        estate = Estate(kev=True)
        estate.stamp(archetype="app_tier")
        second_container(estate, "c2")
        collectors.expose()
        monkeypatch.setattr(writer, "CHUNK_ROWS", 1)  # each evaluation its own batch
        build = StackarmorEvalCollector._documents  # noqa: SLF001

        def refuse_the_second(changed: list[dict[str, Any]], now: datetime.datetime) -> list[dict[str, Any]]:
            documents = build(changed, now)
            # An edge to an entity that does not exist: core refuses that batch at validation (strict dangling edges).
            documents[1]["batches"][0]["edges"][0]["edge"]["to_entity_id"] = "00000000-0000-7000-8000-0000000000ff"
            return documents

        monkeypatch.setattr(StackarmorEvalCollector, "_documents", staticmethod(refuse_the_second))
        collectors.evaluate(ok=False)
        assert len(evaluations()) == 1  # the first batch committed on its own

        monkeypatch.setattr(StackarmorEvalCollector, "_documents", classmethod(build.__func__))
        job = collectors.evaluate()
        assert "Sent 1 stackarmor evaluation" in summary_of(job)  # only the one still missing
        assert len(evaluations()) == 2
