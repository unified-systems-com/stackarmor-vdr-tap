"""The walk-through builder, from a row and the facts beside it (`req-stackarmor-vdr-finding`). Django-free."""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any

import pytest
from tap_plugin.stackarmor_vdr import score
from tap_plugin.stackarmor_vdr.walkthrough import build

H, M, L, N = "high", "medium", "low", "none"
PARAMS = {
    "impact_weights": {"none": 0, "low": 0.22, "high": 0.56},
    "requirement_weights": {"low": 0.5, "medium": 1.0, "high": 1.5},
    "u1": 0.28, "u2": 0.56, "theta3": 0.933, "multi_agency": 1,
}  # fmt: skip


def row_for(impact: tuple[str, str, str], req: tuple[str, str, str], m: int, **over: Any) -> dict[str, Any]:
    result = score.score(
        impact, req, m, impact_weights=PARAMS["impact_weights"], requirement_weights=PARAMS["requirement_weights"],
        u1=PARAMS["u1"], u2=PARAMS["u2"], theta3=PARAMS["theta3"],
    )  # fmt: skip
    row = {
        "cve": "CVE-2026-1", "vuln_id": "v", "component": "libfoo", "component_type": "package", "owner": "app",
        "owner_kind": "program", "container": "c", "c": impact[0], "i": impact[1], "a": impact[2], "impact_source": "vector",
        "subsequent": None, "cr": req[0], "ir": req[1], "ar": req[2], "profile_source": "archetype", "classification": "classified",
        "u": f"{result.u:.6f}", "s": f"{result.s:.6f}", "word": result.word, "m": m, "multi_agency_source": "stamp",
        "pain": result.pain, "lev": True, "irv": True, "column": "lev_irv", "fedramp_class": "d", "deadline_hours": 168,
        "uncapped": True, "lev_basis": "record", "lev_level": "exposure", "lev_record_ids": ["r1"],
        "lev_analyzers": ["kev_epss"], "irv_level": "host", "irv_record_ids": ["r2"], "irv_analyzers": ["scanner-x"],
    }  # fmt: skip
    return {**row, **over}


def extra(**over: Any) -> dict[str, Any]:
    base = {
        "vuln": {"title": "t", "kev": True, "epss": 0.9, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "version": "3.1"},
        "programs": [{"name": "app", "levels": (M, M, M), "source": "archetype", "m": 1}],
    }  # fmt: skip
    return {**base, **over}


#: A row no analysis record decided: LEV and IRV are the worst case.
UNANALYZED = {
    "lev_basis": "unanalyzed", "lev_level": None, "lev_record_ids": None, "lev_analyzers": None,
    "irv_level": None, "irv_record_ids": None, "irv_analyzers": None,
}  # fmt: skip


def words(text: str) -> int:
    return len(text.split())


def sentences(text: str) -> int:
    return len(re.findall(r"[.!?](?:\s|$)", text.strip()))


class TestShape:
    @pytest.mark.spec("req-stackarmor-vdr-finding-3")
    def test_twelve_steps_in_order_with_anchors(self) -> None:
        steps = build(row_for((H, H, H), (M, M, M), 1), extra(), PARAMS)["steps"]
        assert [s["step"] for s in steps] == list(range(1, 13))
        assert [s["anchor"] for s in steps] == [f"step-{n}" for n in range(1, 13)]

    @pytest.mark.spec("req-stackarmor-vdr-finding-3")
    def test_values_carry_down(self) -> None:
        steps = {s["title"]: s for s in build(row_for((H, H, H), (M, M, M), 1), extra(), PARAMS)["steps"]}
        results = lambda t: {i["label"]: i["value"] for i in steps[t]["results"]}  # noqa: E731
        inputs = lambda t: {i["label"]: i["value"] for i in steps[t]["inputs"]}  # noqa: E731
        assert inputs("The Products")["C / I / A"] == results("The Impact")["C / I / A"]
        assert inputs("The Products")["CR / IR / AR"] == results("The Profile")["CR / IR / AR"]
        assert inputs("The Word")["U"] == results("The Score")["U"] and inputs("The Word")["S"] == results("The Score")["S"]
        assert inputs("The PAIN Level")["Word"] == results("The Word")["Word"]
        assert inputs("The Deadline")["PAIN"] == results("The PAIN Level")["PAIN"]
        assert inputs("The Deadline")["Column"] == results("Likely Exploitable")["Column"]

    @pytest.mark.spec("req-stackarmor-vdr-finding-6")
    def test_every_breakdown_row_names_a_step_and_the_lists_are_in_order(self) -> None:
        built = build(row_for((H, H, H), (M, M, M), 1), extra(), PARAMS)
        numbers = [b["step"] for b in built["breakdown"]]
        assert numbers == sorted(numbers) and set(numbers) <= {s["step"] for s in built["steps"]}

    @pytest.mark.spec("req-stackarmor-vdr-finding-2")
    @pytest.mark.parametrize(
        ("impact", "req", "m"),
        [((H, H, H), (H, H, H), 1), ((H, H, H), (M, M, M), 1), ((H, H, H), (L, L, L), 0), ((N, N, H), (M, M, H), 0), ((H, N, N), (L, M, M), 0)],
    )
    def test_the_products_rebuild_the_rows_u_and_the_memo_examples_walk_through(self, impact, req, m) -> None:  # type: ignore[no-untyped-def]
        """The five memo examples (the same five as `req-stackarmor-vdr-score`) through the builder; U, S, word and PAIN are the row's."""
        row = row_for(impact, req, m)
        steps = {s["title"]: s for s in build(row, extra(), PARAMS)["steps"]}
        products = [Decimal(i["value"]) for i in steps["The Products"]["results"]]
        survive = Decimal(1)
        for product in products:
            survive *= 1 - product
        assert f"{1 - survive:.6f}" == row["u"]
        shown = {i["label"]: i["value"] for i in steps["The Score"]["results"]}
        assert (shown["U"], shown["S"]) == (row["u"], row["s"])
        assert steps["The Word"]["results"][0]["value"] == row["word"] and steps["The PAIN Level"]["results"][0]["value"] == row["pain"]


class TestText:
    @pytest.mark.spec("req-stackarmor-vdr-finding-7")
    @pytest.mark.parametrize("variant", ["program", "container", "assumed", "no_owner"])
    def test_the_summaries_fit_one_page(self, variant: str) -> None:
        row = row_for((H, H, H), (M, M, M), 1)
        ex = extra()
        if variant == "container":
            row["owner_kind"] = "container"
            row["profile_source"] = "container"
            ex["programs"] = [{"name": f"prog{n}", "levels": (M, M, M), "source": "archetype", "m": 1} for n in range(3)]
        if variant == "no_owner":
            row.update(owner_kind="none", owner=None, container=None, profile_source="default", classification="unclassified", cr=H, ir=H, ar=H)
            ex["programs"] = []
        if variant == "assumed":
            row.update(impact_source="assumed", multi_agency_source="assumed", profile_source="default", classification="unclassified")
            ex["vuln"] = {**ex["vuln"], "kev": None, "epss": None, "vector": None}
            row.update(UNANALYZED)
        steps = build(row, ex, PARAMS)["steps"]
        assert sum(words(s["summary"]) for s in steps) <= 550
        for s in steps:
            assert sentences(s["summary"]) <= 2 and words(s["summary"]) <= 45, (s["title"], s["summary"])

    @pytest.mark.spec("req-stackarmor-vdr-finding-8")
    def test_every_detail_is_longer_than_its_summary(self) -> None:
        for s in build(row_for((H, H, H), (M, M, M), 1), extra(), PARAMS)["steps"]:
            assert words(s["detail"]) > words(s["summary"]), s["title"]

    @pytest.mark.spec("req-stackarmor-vdr-finding-4")
    def test_a_container_lists_its_programs_and_who_set_each_requirement(self) -> None:
        row = row_for((H, H, H), (H, M, M), 1, owner_kind="container", profile_source="container")
        ex = extra(programs=[
            {"name": "web", "levels": (H, L, M), "source": "archetype", "m": 1},
            {"name": "db", "levels": (M, M, L), "source": "override", "m": 1},
        ])  # fmt: skip
        step = build(row, ex, PARAMS)["steps"][2]
        assert [i["label"] for i in step["inputs"]] == ["web", "db"]
        assert "confidentiality High from web" in step["detail"] and "integrity Medium from db" in step["detail"]

    @pytest.mark.spec("req-stackarmor-vdr-finding-5")
    def test_assumed_is_marked_and_listed_and_a_clean_row_says_so(self) -> None:
        row = row_for((H, H, H), (M, M, M), 1, impact_source="assumed", multi_agency_source="assumed")
        built = build(row, extra(), PARAMS)
        marked = {b["key"] for b in built["breakdown"] if b["assumed"]}
        assert {"impact", "m", "pain", "deadline"} <= marked and "profile" not in marked
        assert "impact" in built["steps"][11]["summary"] and "agency flag" in built["steps"][11]["summary"]
        clean = build(row_for((H, H, H), (M, M, M), 1), extra(), PARAMS)["steps"][11]
        assert "the class" in clean["summary"]  # the class is always an input default


class TestHostDecidedProfile:
    @pytest.mark.spec("req-stackarmor-vdr-finding-5")
    def test_a_host_profile_over_an_unstamped_program_is_not_assumed(self) -> None:
        """A row its host decides is `classified`; the unstamped program behind it does not mark the profile assumed
        (PR# 62 review, Codex)."""
        row = row_for((H, H, H), (M, M, M), 1, profile_source="host", multi_agency_source="stamp")
        ex = extra()
        ex["programs"] = [{"name": "prog", "levels": (H, H, H), "source": "default", "m": None}]
        built = build(row, ex, PARAMS)
        marked = {b["key"] for b in built["breakdown"] if b["assumed"]}
        assert "profile" not in marked and "pain" not in marked


class TestNoOwnerReason:
    @pytest.mark.spec("req-stackarmor-vdr-finding-15")
    @pytest.mark.parametrize("reason,expected", [
        ("carrier_not_followed", "no software inventory"),
        ("no_host_record", "no host on the grid has this component"),
        ("something_new", "the reach reports something_new"),
    ])  # fmt: skip
    def test_the_owner_step_says_why_there_is_no_owner(self, reason: str, expected: str) -> None:
        row = row_for((H, H, H), (H, H, H), 1)
        row.update(owner_kind="none", owner=None, container=None, profile_source="default", classification="unclassified",
                   no_owner_reason=reason)  # fmt: skip
        ex = extra()
        ex["programs"] = []
        steps = {s["title"]: s for s in build(row, ex, PARAMS)["steps"]}
        assert expected in steps["The Owner"]["summary"]
        assert sentences(steps["The Owner"]["summary"]) <= 2 and words(steps["The Owner"]["summary"]) <= 45


class TestVendorVex:
    @pytest.mark.spec("req-stackarmor-vdr-finding-16")
    def test_the_finding_step_cites_the_vendor_and_scores_nothing_from_it(self) -> None:
        row = row_for((H, H, H), (M, M, M), 1)
        plain = build(row, extra(), PARAMS)
        row["vex"] = [{"author": "Amazon Linux", "status": "not_affected", "justification": "vulnerable_code_not_present"},
                      {"author": "Amazon Linux", "status": "fixed", "justification": None}]  # fmt: skip
        cited = build(row, extra(), PARAMS)
        first = cited["steps"][0]
        assert "Amazon Linux says not_affected (vulnerable_code_not_present); Amazon Linux says fixed" in first["detail"]
        assert first["summary"] == plain["steps"][0]["summary"]
        assert [i["label"] for i in first["inputs"]][-2:] == ["Vendor statement (Amazon Linux)"] * 2
        assert cited["breakdown"] == plain["breakdown"] and cited["steps"][1:] == plain["steps"][1:]


class TestLikelyExploitableStep:
    @pytest.mark.spec("req-stackarmor-vdr-finding-17")
    def test_the_step_names_the_deciding_records_and_analyzers(self) -> None:
        steps = {s["title"]: s for s in build(row_for((H, H, H), (M, M, M), 1), extra(), PARAMS)["steps"]}
        shown = {i["label"]: (i["value"], i["assumed"]) for i in steps["Likely Exploitable"]["inputs"]}
        assert shown["Exploitability decided by"] == ("kev_epss at the exposure level", False)
        assert shown["Exploitability records"] == ("r1", False)
        assert shown["Reachability decided by"] == ("scanner-x at the host level", False)
        assert shown["Reachability records"] == ("r2", False)
        assert "kev_epss" not in steps["Likely Exploitable"]["summary"]  # the summary stays short; the inputs name them

    @pytest.mark.spec("req-stackarmor-vdr-finding-5")
    @pytest.mark.spec("req-stackarmor-vdr-finding-17")
    def test_no_record_is_shown_assumed_and_listed(self) -> None:
        row = row_for((H, H, H), (M, M, M), 1, **UNANALYZED)
        built = build(row, extra(), PARAMS)
        steps = {s["title"]: s for s in built["steps"]}
        shown = {i["label"]: (i["value"], i["assumed"]) for i in steps["Likely Exploitable"]["inputs"]}
        assert shown["Exploitability decided by"] == ("no record", True)
        assert shown["Reachability decided by"] == ("no record", True)
        marked = {b["key"] for b in built["breakdown"] if b["assumed"]}
        assert {"lev", "column"} <= marked
        summary = steps["What Is Assumed"]["summary"]
        assert "likelihood" in summary and "reachability" in summary
