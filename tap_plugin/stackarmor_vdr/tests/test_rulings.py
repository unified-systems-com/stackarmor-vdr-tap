"""Rulings and the records behind LEV and IRV reach the `stackarmor-pain` row (SAV-5, stackarmor-vdr-tap#65;
`req-stackarmor-vdr-search-18` to `-21`, `req-stackarmor-vdr-exposure-5`, `req-stackarmor-vdr-summary-5`,
`req-stackarmor-vdr-finding-14`).

Each test builds, through the service layer, the issue's invented estate: package openssl-libs 3.0.0-1.example on
host-1.example (192.0.2.10), CVE-2099-0003, KEV false, EPSS 0.01, a finding F found on the host, and a compliance_core
exception that covers F the way compliance_core's coverage requires (an exception granting one held, freshly verified
instance that exempts the CVE, is scoped to an anchor and covers F).
"""

from __future__ import annotations

import datetime
import json
from datetime import UTC, timedelta
from pathlib import Path
from typing import Any

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 - trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 - trigger model registration
import tap_plugin.fedramp_20x_vdr as base_package
import tap_plugin.fedramp_20x_vdr.models as vdr
import tap_plugin.stackarmor_vdr.models as sa  # noqa: F401 - trigger model registration
from tap_plugin.fedramp_20x_vdr.analysis import factor_sources
from tap_plugin.fedramp_20x_vdr.report import records
from tap_plugin.stackarmor_vdr import rulings
from tap_plugin.stackarmor_vdr.searches import pain

from tap_grid.grift import grift_import
from tap_grid.models import Entity
from tap_grid.services import create_edge

from .test_pain_search import FINDING, FOUND_ON, HHH, HOST_EDGE, VULN, C, _edge, _node, record

PACKAGE = Path(pain.__file__).parents[1]
SEEDS = (
    PACKAGE / "grift" / "archetypes.grift.json",
    Path(base_package.__file__).parent / "grift" / "timeframes.grift.json",
)
CC = "compliance_core__compliance_"
EVALUATES = "EVALUATES_EXPOSURE__fedramp_20x_vdr"
EXPOSURE_KEY = ("finding_source", "finding_source_key", "component_ref", "owner_kind", "owner_ref", "container_ref")
NOW = datetime.datetime.now(UTC)

pytestmark = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@pytest.fixture(autouse=True)
def seeded() -> None:
    for path in SEEDS:
        result = grift_import(json.loads(path.read_text(encoding="utf-8")))
        assert result.success, result.errors


def iso(delta: timedelta) -> str:
    return (NOW + delta).isoformat()


class Estate:
    """The issue's V1 estate: F on openssl-libs on host-1.example, profiled on the host so the row is classified."""

    def __init__(self) -> None:
        self.vuln = _node(VULN, {"vuln_id": "CVE-2099-0003", "title": "t", "kev": False, "epss_score": 0.01,
                                 "cvss_vector": HHH, "cvss_version": "3.1"})  # fmt: skip
        self.package = _node(C + "package", {"ecosystem": "rpm", "distro": "amzn", "name": "openssl-libs", "version": "3.0.0-1.example"})
        self.host = _node(C + "host", {"stable_id": "host-1.example", "kind": "virtual_machine"},
                          dimensions={"tap.computing.host_type": "aws-ec2"})  # fmt: skip
        _edge(self.host, "INSTALLS_PACKAGE", self.package)
        stamp = _node("stackarmor_vdr__asset_profile", {"source": "test", "stamp_key": "s1", "scheme": "stackarmor",
                      "rationale": "because", "cr": "medium", "ir": "medium", "ar": "medium", "multi_agency": 1})  # fmt: skip
        create_edge(stamp, self.host, HOST_EDGE)
        self.findings = [self.finding("F")]

    @property
    def f(self) -> Entity:
        return self.findings[0]

    def finding(self, key: str) -> Entity:
        finding = _node(FINDING, {"source": "t", "source_key": key, "name": key, "status": "open"})
        create_edge(finding, self.vuln, "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(self.package, finding, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        create_edge(finding, self.host, FOUND_ON)
        return finding

    def except_(
        self, finding: Entity | None = None, *, key: str = "GRC-1", outcome: str = "held", **exception: Any
    ) -> Entity:
        """An exception that covers ``finding`` (F by default) under compliance_core's eight conditions."""
        finding = finding or self.f
        # The issue's V1 grants on 2099-01-01, but a grant after the coverage instant covers nothing
        # (`req-compliance-core-exception-coverage-12`), so the grant here is 30 days before now.
        made = _node(f"{CC}exception", {
            "source": "test", "source_key": key, "name": key, "status": "active",
            "approver": "reviewer@example.com", "granted_at": iso(timedelta(days=-30)),
            "verify_within_hours": 24, "description": "rationale", **exception,
        })  # fmt: skip
        instance = _node(f"{CC}exception_instance", {"source": "test", "source_key": f"{key}/{finding.pk}", "name": key,
                         "anchor_count": 1, "outcome": outcome, "verified_at": iso(timedelta(hours=-1))})  # fmt: skip
        create_edge(made, instance, "GRANTS_COMPLIANCE_EXCEPTION_INSTANCE__compliance_core")
        create_edge(instance, self.vuln, "EXEMPTS_COMPLIANCE_VULNERABILITY__compliance_core")
        create_edge(instance, self.package, "SCOPED_TO_COMPLIANCE_EXCEPTION_TARGET__compliance_core")
        create_edge(instance, finding, "COVERS_COMPLIANCE_FINDING__compliance_core")
        return Entity.objects.get(pk=made.pk)


def run(**inputs: Any) -> list[dict[str, Any]]:
    return pain.stackarmor_pain(None, inputs, db_alias="default")["rows"]  # type: ignore[arg-type]


def one(**inputs: Any) -> dict[str, Any]:
    (row,) = run(**inputs)
    return row


def summary(view: str) -> list[dict[str, Any]]:
    return pain.stackarmor_summary(None, {"view": view}, db_alias="default")["rows"]  # type: ignore[arg-type]


def report_disposition(kind: str, justification: str | None = None, backed_pain: str | None = None) -> str:
    """fedramp_20x_vdr's own disposition of an open exposure with one exception in force, before the 192-day rule."""
    exc = records.ExceptionFacts(kind=kind, justification=justification, description="d", in_force_since=NOW)
    facts = records.ExposureFacts(
        key={}, open=True, detected_at=NOW, created_at=NOW, detection_source="s", finding_name="F",
        pain=backed_pain, exceptions=(exc,),
    )  # fmt: skip
    tf = records.Timeframes(
        fedramp_class="d", evaluation_hours=1, acceptance_hours=4608, deadline_hours=lambda *_: None
    )
    return records.disposition(facts, NOW, tf).value


class TestRulingReachesTheRow:
    @pytest.mark.spec("req-stackarmor-vdr-search-18")
    def test_v1_a_false_positive_ruling_shows_on_the_row_with_no_open_deadline(self) -> None:
        estate = Estate()
        before = one()
        assert (before["ruling"], before["open_work"]) == (None, True) and before["deadline_hours"] is not None
        # compliance_core allows a justification only on `not-affected`; with an OpenVEX label other than an inline
        # mitigation it is a false positive, in the FedRAMP report as here.
        exception = estate.except_(kind="not-affected", justification="component-not-present")
        row = one()
        assert row["ruling"] == records.FALSE_POSITIVE == report_disposition("not-affected", "component-not-present")
        assert (row["exception_kind"], row["exception_justification"], row["exception_approver"]) == (
            "not-affected", "component-not-present", "reviewer@example.com",
        )  # fmt: skip
        assert row["exception_id"] == str(exception.pk) and row["exception_granted_at"] is not None
        assert (row["deadline_hours"], row["open_work"], row["pain_adjustment"]) == (None, False, None)
        assert (row["pain"], row["column"]) == (before["pain"], before["column"])  # the score itself is unchanged

    @pytest.mark.spec("req-stackarmor-vdr-search-18")
    @pytest.mark.parametrize(
        ("kind", "justification", "ruling", "open_work"),
        [
            ("false-positive", None, records.FALSE_POSITIVE, False),
            ("not-affected", "inline-mitigations-already-exist", records.FULLY_MITIGATED, False),
            ("accepted-risk", None, records.ACCEPTED, False),
            ("operational-requirement", None, records.ACCEPTED, False),
            ("mitigated", None, records.PARTIALLY_MITIGATED, True),
        ],
    )
    def test_each_kind_gives_the_reports_disposition(
        self, kind: str, justification: str | None, ruling: str, open_work: bool
    ) -> None:
        estate = Estate()
        estate.except_(kind=kind, justification=justification)
        row = one()
        assert row["ruling"] == ruling == report_disposition(kind, justification)
        assert row["open_work"] is open_work
        assert (row["deadline_hours"] is None) is (not open_work)

    @pytest.mark.spec("req-stackarmor-vdr-search-18")
    @pytest.mark.parametrize(
        "broken",
        [
            {"status": "expired"},
            {"expires_at": "2000-01-01T00:00:00+00:00"},
            {"outcome": "falsified"},
            {"kind": None},
        ],
    )
    def test_an_exception_that_does_not_cover_leaves_the_row_open(self, broken: dict[str, Any]) -> None:
        estate = Estate()
        estate.except_(**{"kind": "false-positive", **broken})
        row = one()
        assert (row["ruling"], row["exception_id"], row["open_work"]) == (None, None, True)
        assert row["deadline_hours"] is not None

    @pytest.mark.spec("req-stackarmor-vdr-search-18")
    def test_a_ruling_covers_only_the_findings_its_instance_covers(self) -> None:
        estate = Estate()
        other = estate.finding("F-2")
        estate.except_(kind="false-positive")
        rows = {r["finding_id"]: r for r in run()}
        assert rows[str(estate.f.pk)]["ruling"] == records.FALSE_POSITIVE
        assert (rows[str(other.pk)]["ruling"], rows[str(other.pk)]["open_work"]) == (None, True)
        assert one(entity_id=str(other.pk))["ruling"] is None
        assert one(entity_id=str(estate.f.pk))["ruling"] == records.FALSE_POSITIVE

    @pytest.mark.spec("req-stackarmor-vdr-search-18")
    def test_a_full_coverage_read_still_reaches_every_finding(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """compliance_core's runner returns at most its MAX_RESULTS rows; a full page never leaves a finding uncovered."""
        estate = Estate()
        second = estate.finding("F-2")
        estate.except_(kind="false-positive")
        estate.except_(second, key="GRC-2", kind="accepted-risk")
        monkeypatch.setattr(rulings, "COVERAGE_MAX_RESULTS", 1)
        rows = {r["finding_id"]: r["ruling"] for r in run()}
        assert rows == {str(estate.f.pk): records.FALSE_POSITIVE, str(second.pk): records.ACCEPTED}


class TestMitigationShown:
    @pytest.mark.spec("req-stackarmor-vdr-search-19")
    def test_v2_a_mitigation_is_shown_and_pain_is_not_adjusted(self) -> None:
        estate = Estate()
        before = one()
        estate.except_(
            kind="mitigated", description="Compensating control: WAF rule example-1 blocks the request path."
        )
        row = one()
        assert row["ruling"] == records.PARTIALLY_MITIGATED
        assert row["exception_kind"] == "mitigated"
        assert row["exception_description"].startswith("Compensating control")
        assert row["pain_adjustment"] == rulings.NO_PAIN_ADJUSTMENT == "none"
        assert (row["pain"], row["deadline_hours"], row["open_work"]) == (
            before["pain"],
            before["deadline_hours"],
            True,
        )

    @pytest.mark.spec("req-stackarmor-vdr-search-19")
    @pytest.mark.parametrize("backed_pain", [None, "N0", "N2"])
    def test_a_mitigation_is_partial_whatever_the_pain_as_in_the_report(self, backed_pain: str | None) -> None:
        """Q200: no backed PAIN, N0 included, makes a `mitigated` exception a full mitigation, here or in the report."""
        assert (
            rulings.ruling("mitigated", None)
            == records.PARTIALLY_MITIGATED
            == report_disposition("mitigated", None, backed_pain)
        )


class TestAgreesWithTheReport:
    @pytest.mark.spec("req-stackarmor-vdr-search-21")
    @pytest.mark.parametrize(
        "kind", ["false-positive", "not-affected", "mitigated", "operational-requirement", "accepted-risk"]
    )
    @pytest.mark.parametrize(
        "justification",
        [None, "component-not-present", "vulnerable-code-not-present", "vulnerable-code-not-in-execute-path",
         "vulnerable-code-cannot-be-controlled-by-adversary", "inline-mitigations-already-exist"],
    )  # fmt: skip
    @pytest.mark.parametrize("backed_pain", [None, "N0", "N3"])
    def test_every_kind_justification_and_backed_pain_names_the_reports_disposition(
        self, kind: str, justification: str | None, backed_pain: str | None
    ) -> None:
        assert rulings.ruling(kind, justification) == report_disposition(kind, justification, backed_pain)


class TestSummary:
    @pytest.mark.spec("req-stackarmor-vdr-summary-5")
    def test_a_settled_row_is_not_counted_as_open_work(self) -> None:
        estate = Estate()
        estate.finding("F-2")
        estate.except_(kind="false-positive")
        assert sum(r["rows"] for r in summary("by_pain")) == 1
        (assumptions,) = summary("assumptions")
        assert (assumptions["rows"], assumptions["settled"]) == (2, 1)


class TestRecordsNamed:
    @pytest.mark.spec("req-stackarmor-vdr-search-20")
    @pytest.mark.spec("req-stackarmor-vdr-exposure-5")
    def test_the_deciding_records_and_analyzers_are_named(self, collectors: Any) -> None:
        """A person's exposure-level `false` beats the kev_epss record (Q202b); a host-level reachability `false` decides
        IRV. The row's LEV and IRV are the base's resolutions, and it names the records and analyzers behind each."""
        estate = Estate()
        collectors.expose()
        (exposure,) = vdr.VdrExposure.objects.live()
        target = Entity.objects.get(pk=exposure.entity_id)
        record("exploitability", target, "ANALYZES_EXPOSURE__fedramp_20x_vdr", analyzer="kev_epss", value=True)
        person = record(
            "exploitability", target, "ANALYZES_EXPOSURE__fedramp_20x_vdr", analyzer="person:alice", value=False
        )
        host = record("reachability", estate.host, "ANALYZES_HOST__fedramp_20x_vdr", analyzer="scanner-x", value=False)
        row = one()
        sources = factor_sources([str(exposure.entity_id)], scheme="stackarmor")[str(exposure.entity_id)]
        assert (row["lev"], row["irv"]) == (False, False)
        assert (sources["likely_exploitable"]["value"], sources["internet_reachable"]["value"]) == (False, False)
        assert row["lev_basis"] == "record"
        assert (row["lev_level"], row["lev_record_ids"], row["lev_analyzers"]) == (
            "exposure", [str(person.pk)], ["person:alice"],
        )  # fmt: skip
        assert (row["irv_level"], row["irv_record_ids"], row["irv_analyzers"]) == ("host", [str(host.pk)], ["scanner-x"])
        assert row["column"] == "nlev"

    @pytest.mark.spec("req-stackarmor-vdr-search-20")
    @pytest.mark.spec("req-stackarmor-vdr-exposure-5")
    def test_a_row_no_record_decided_reads_the_worst_case_and_names_none(self, collectors: Any) -> None:
        """KEV false and EPSS 0.01 are on the vulnerability, but the method no longer reads them (Q201a): with no
        record, LEV and IRV are true, `unanalyzed`."""
        Estate()
        collectors.expose()
        row = one()
        assert (row["lev"], row["irv"], row["lev_basis"]) == (True, True, "unanalyzed")
        assert [row[f] for f in pain.RECORD_FIELDS] == [None] * 6

    @pytest.mark.spec("req-stackarmor-vdr-finding-14")
    def test_the_walkthrough_says_why_a_settled_row_has_no_deadline(self) -> None:
        from tap_plugin.stackarmor_vdr.searches import finding

        estate = Estate()
        estate.except_(kind="false-positive")
        row = one()
        out = finding.stackarmor_finding(None, {"finding_id": row["finding_id"], "row_key": row["row_key"]},
                                         db_alias="default")["rows"]  # type: ignore[arg-type]  # fmt: skip
        (step,) = [r for r in out if r["kind"] == "step" and r["title"] == "The Deadline"]
        assert "false-positive" in step["summary"] and "no remediation deadline" in step["summary"]
        (deadline,) = [r for r in out if r["kind"] == "breakdown" and r["key"] == "deadline"]
        assert deadline["value"] == "none (ruled false-positive)"
