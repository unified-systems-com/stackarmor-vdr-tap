"""The walk-through of one scored row (`req-stackarmor-vdr-finding`). Pure and Django-free.

`build` takes the `stackarmor-pain` row, what the row does not carry (`extra`) and the scoring parameters, and returns the
breakdown and the twelve steps. Every figure is the row's own; the only numbers computed here are the per-dimension
products, which are intermediates of the row's `u` and are checked against it in the tests. The words are this plugin's:
each step's detail cites the stackArmor memo section it follows and names a local choice where the plugin departs from it.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from .score import d_h

MEMO = "the stackArmor memo"
LEVEL = {"none": "None", "low": "Low", "medium": "Medium", "high": "High"}
SOURCE_TEXT = {
    "override": "the stamp's own values",
    "archetype": "the archetype its stamp names",
    "container": "the programs the container runs",
    "empty-stamp": "a stamp that leaves an objective with no value, so the conservative default",
    "host": "the host's own stamp",
    "group": "the stamp of the host's group",
    "default": "no stamp on the program, the host or its group, so the conservative default",
}
#: The profile sources that rest on the unclassified default (High on all three).
ASSUMED_SOURCES = ("empty-stamp", "default")


#: The base's no-owner reasons (req-fedramp-20x-vdr-reach-18), in words. An open vocabulary: an unknown value is shown as is.
NO_OWNER_TEXT = {
    "found_on_not_a_host": "the scanner found it on something that is not a host",
    "no_host_record": "no host on the grid has this component",
    "carrier_not_followed": "the scanner carried it on its own host record, usually a host with no software inventory",
    "no_carrier": "nothing on the grid carries the finding",
}


def _why_no_owner(reason: str | None) -> str:
    """One sentence saying why a row has no owner, or nothing when the base gave no reason."""
    if not reason:
        return ""
    return f" Why: {NO_OWNER_TEXT.get(reason, f'the reach reports {reason}')}."


def _vendor(statement: dict[str, Any]) -> str:
    """One vendor VEX statement in words: who says what, and why when the vendor gave a reason."""
    who = statement.get("author") or statement.get("source") or "a vendor"
    text = f"{who} says {statement.get('status')}"
    if statement.get("justification"):
        text += f" ({statement['justification']})"
    return text


def _lv(level: str) -> str:
    return LEVEL.get(level, str(level))


def _item(label: str, value: Any, assumed: bool = False) -> dict[str, Any]:
    return {"label": label, "value": "" if value is None else str(value), "assumed": assumed}


def _fmt(value: Decimal) -> str:
    return f"{value:.6f}"


def _hours_text(hours: int | None, pain: str) -> str:
    if hours is None:
        return f"none ({pain} carries no timeframe)"
    days = Decimal(hours) / 24
    return f"{hours} hours ({days:.1f} days)"


def _assumptions(row: dict[str, Any], extra: dict[str, Any]) -> list[tuple[str, str]]:
    """`(short name, why)` for each value resting on a default."""
    out: list[tuple[str, str]] = []
    # The row's classification is the whole answer: a host or group that decides the row supersedes an unstamped
    # program behind it, and a program-level row is already `unclassified` when any program it reduces is.
    if row["classification"] == "unclassified":
        out.append(("the profile", "an unclassified program counts as High on all three"))
    if row["impact_source"] == "assumed":
        out.append(("the impact", "no readable CVSS vector counts as High on all three"))
    if row["multi_agency_source"] == "assumed":
        out.append(("the agency flag", "the input default, not a stamp"))
    if row["lev_basis"] == "unanalyzed":
        out.append(("likelihood", "no likely-exploitability record, so likely exploitable"))
    if row["irv_level"] is None:
        out.append(("reachability", "no reachability record, so internet-reachable"))
    out.append(("the class", "the FedRAMP class is the Search input, not read from the system"))
    return out


def _bound_text(row: dict[str, Any], params: dict[str, Any]) -> str:
    u1, u2, theta3 = params["u1"], params["u2"], params["theta3"]
    word = row["word"]
    if word == "Minimal":
        return f"U is below {u1}"
    if word == "Narrow":
        return f"U is at least {u1} and below {u2}"
    if word == "Disruptive":
        return f"U is at least {u2} and S is below {theta3}"
    return f"U is at least {u2} and S is at least {theta3}"


def _setters(programs: list[dict[str, Any]], reduced: tuple[str, str, str]) -> list[str]:
    names = ("confidentiality", "integrity", "availability")
    out = []
    for position, name in enumerate(names):
        who = [p["name"] for p in programs if p["levels"][position] == reduced[position]]
        out.append(f"{name} {_lv(reduced[position])} from {', '.join(who) if who else 'no stamp'}")
    return out


def _decided_by(row: dict[str, Any], prefix: str) -> str:
    """Who decided a factor, in words: the analyzers of the deciding records and their level, or that none did."""
    if row[f"{prefix}_level"] is None:
        return "no record"
    return f"{', '.join(row[f'{prefix}_analyzers'] or [])} at the {row[f'{prefix}_level']} level"


def build(row: dict[str, Any], extra: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    """`{"breakdown": [...], "steps": [...]}` for one `stackarmor-pain` row."""
    vuln, programs = extra["vuln"], extra["programs"]
    iw, rw = params["impact_weights"], params["requirement_weights"]
    ceiling = d_h(iw, rw)
    impact = (row["c"], row["i"], row["a"])
    req = (row["cr"], row["ir"], row["ar"])
    products = [Decimal(str(iw[a])) * Decimal(str(rw[b])) for a, b in zip(impact, req, strict=True)]
    container_owner = row["owner_kind"] == "container"
    no_owner = row["owner_kind"] == "none"
    # Where the profile came from, in words: a row with no owner that is still scored from programs (an exposure the base
    # degraded to no owner) reads them from that exposure, not from a container.
    source_text = (
        "the programs its exposure names"
        if no_owner and row["profile_source"] == "container"
        else SOURCE_TEXT.get(row["profile_source"], row["profile_source"])
    )
    assumed_list = _assumptions(row, extra)
    profile_assumed = row["classification"] == "unclassified"
    impact_assumed = row["impact_source"] == "assumed"
    agency_assumed = row["multi_agency_source"] == "assumed"
    # LEV and IRV are the base's resolutions (Q201a); with no record deciding one, it is the worst case, assumed.
    lev_assumed = row["lev_basis"] == "unanalyzed"
    irv_assumed = row["irv_level"] is None
    # A row a ruling settled has no remediation deadline (`req-stackarmor-vdr-search-18`); say why, not "no timeframe".
    settled = row.get("open_work") is False
    hours = f"none (ruled {row['ruling']})" if settled else _hours_text(row["deadline_hours"], row["pain"])
    cve = row.get("cve") or row["vuln_id"]
    yes = "yes" if row["lev"] else "no"
    reach = "internet-reachable" if row["irv"] else "not internet-reachable"
    profile_text = f"{_lv(row['cr'])} / {_lv(row['ir'])} / {_lv(row['ar'])}"
    impact_text = f"{_lv(row['c'])} / {_lv(row['i'])} / {_lv(row['a'])}"

    steps: list[dict[str, Any]] = []

    def step(title: str, summary: str, detail: str, inputs: list, results: list) -> None:
        n = len(steps) + 1
        steps.append(
            {"step": n, "anchor": f"step-{n}", "title": title, "summary": summary, "detail": detail,
             "inputs": inputs, "results": results}
        )  # fmt: skip

    vex = list(row.get("vex") or [])
    step(
        "The Finding",
        f"{cve} is a flaw in {row['component']} ({row.get('component_type') or 'component'}). This page follows that one flaw on that one component" + (", which the grid ties to no owner." if no_owner else f" under {row['owner']}."),
        "A finding is one vulnerability observed on one component. The same flaw on another component, or the same component under another owner, is a different row with its own answer, so the unit of measurement here is the vulnerability, the component and the owner together. Nothing on this page is stored: the Search computes it when the page loads."
        + (f" Vendor statements on this package: {'; '.join(_vendor(v) for v in vex)}. A vendor's VEX statement is a claim about its package, not a decision: it is cited here and changes no factor, requirement or level below. Only an approved not-affected exception that cites it changes the outcome." if vex else ""),
        [_item("Vulnerability", cve), _item("Title", vuln.get("title")), _item("Component", row["component"]),
         _item("Component type", row.get("component_type"))]
        + [_item(f"Vendor statement ({v.get('author') or v.get('source') or 'vendor'})", str(v.get("status")) + (f", {v['justification']}" if v.get("justification") else "")) for v in vex],
        [_item("Finding on component", f"{cve} on {row['component']}")],
    )  # fmt: skip
    step(
        "The Owner",
        (f"No single program owns the component here, so the owner is the container {row['owner']}, standing for {len(programs)} programs."
         if container_owner else
         ("The grid ties the component to no program and no container, so there is no owner and no stamp to read."
          + _why_no_owner(row.get("no_owner_reason"))
          if no_owner and not programs else
          f"The grid no longer ties the component to an owner, so the requirements are taken from the {len(programs)} programs its exposure names.")
         if no_owner else f"{row['owner']} is a program that runs the component, so its profile decides the requirements."),
        "The grid ties a component to a program that loads or requires it. Where it ties the component only to the container that runs it, the container is the owner and the requirements are taken from every program the container runs (step 3). Where it ties the component to neither, as for a host's own packages before any program is stamped, there is no owner and the requirements are the conservative default (step 3). The owner is a fact read from the grid, not a judgement.",
        [_item("Owner", "none" if no_owner else row["owner"], no_owner), _item("Owner kind", row["owner_kind"]), _item("Container", row.get("container"))],
        [_item("Programs behind the owner", ", ".join(p["name"] for p in programs) or "none")],
    )  # fmt: skip
    step(
        "The Profile",
        (f"With no owner, the component's need for secrecy, correctness and uptime is taken as {profile_text}, from {source_text}."
         if no_owner else f"The owner is rated for how much it needs secrecy, correctness and uptime: {profile_text}, from {source_text}."),
        f"CR, IR and AR are the system's confidentiality, integrity and availability requirements ({MEMO}, section 7). A stamp states them directly or points at an archetype; a program with no stamp counts as High on all three, because missing classification must not lower PAIN (section 8). "
        + ("For a container, each requirement is the highest of its programs: " + "; ".join(_setters(programs, req)) + "." if container_owner else "")
        + ("With no owner there is no stamp, so all three are High." if no_owner and not programs else "")
        + " Weights: " + " / ".join(f"{k.title()} {v}" for k, v in rw.items()) + ".",
        [_item(p["name"], f"{_lv(p['levels'][0])} / {_lv(p['levels'][1])} / {_lv(p['levels'][2])} ({p['source']})", p["source"] in ASSUMED_SOURCES) for p in programs]
        or [_item("Stamp", "none", True)],
        [_item("CR / IR / AR", profile_text, profile_assumed), _item("Requirements from", row["profile_source"], profile_assumed)],
    )  # fmt: skip
    step(
        "The Impact",
        ("The CVSS vector costs this flaw " + f"{_lv(row['c'])} secrecy, {_lv(row['i'])} integrity and {_lv(row['a'])} availability."
         if not impact_assumed else "No readable CVSS vector, so impact is assumed High on all three."),
        f"C, I and A come from the Base metrics of the vulnerability's CVSS vector: None, Low or High (section 7). A missing, malformed or incomplete vector is High on all three, because missing data must not lower PAIN (section 8). Weights: {' / '.join(f'{k.title()} {v}' for k, v in iw.items())}."
        + (f" CVSS 4.0 subsequent-system impact ({'/'.join(_lv(x) for x in row['subsequent'])}) is shown as evidence and not scored." if row.get("subsequent") else ""),
        [_item("CVSS vector", vuln.get("vector") or "none", impact_assumed), _item("CVSS version", vuln.get("version"))],
        [_item("C / I / A", impact_text, impact_assumed), _item("Impact from", row["impact_source"], impact_assumed)],
    )  # fmt: skip
    step(
        "The Products",
        f"Each impact is multiplied by the requirement of its own dimension: {_fmt(products[0])}, {_fmt(products[1])} and {_fmt(products[2])}.",
        f"For each of confidentiality, integrity and availability the impact weight is multiplied by the requirement weight ({MEMO}, section 7). Each product is the share of that dimension that this flaw can damage on this system.",
        [_item("C / I / A", impact_text, impact_assumed), _item("CR / IR / AR", profile_text, profile_assumed)],
        [_item("C x CR", _fmt(products[0])), _item("I x IR", _fmt(products[1])), _item("A x AR", _fmt(products[2]))],
    )  # fmt: skip
    step(
        "The Score",
        f"The three combine as U = 1 - (1 - {_fmt(products[0])})(1 - {_fmt(products[1])})(1 - {_fmt(products[2])}) = {row['u']}. Dividing by the largest possible U, {_fmt(ceiling)}, gives S = {row['s']}.",
        f"U combines the three dimensions into one pre-cap damage aggregate: U = 1 - (1 - C x CR)(1 - I x IR)(1 - A x AR) ({MEMO}, equations 2 to 4). D_H is U for all-High impact at all-High requirements, so S = U / D_H is U rescaled to a range of 0 to 1. Both are exact decimals, shown to six places.",
        [_item("Products", f"{_fmt(products[0])} / {_fmt(products[1])} / {_fmt(products[2])}"), _item("D_H", _fmt(ceiling))],
        [_item("U", row["u"]), _item("S", row["s"])],
    )  # fmt: skip
    step(
        "The Word",
        f"U = {row['u']} and S = {row['s']} fall in {row['word']}, because {_bound_text(row, params)}.",
        f"The word is the plain-English band the score falls in: Minimal below U {params['u1']}, Narrow below U {params['u2']}, Disruptive below S {params['theta3']}, Debilitating from there. The thresholds are Search inputs with the memo's values as defaults, so a different policy is visible rather than buried.",
        [_item("U", row["u"]), _item("S", row["s"]), _item("u1 / u2 / theta3", f"{params['u1']} / {params['u2']} / {params['theta3']}")],
        [_item("Word", row["word"])],
    )  # fmt: skip
    step(
        "The Agency Flag",
        (f"The flag m is {row['m']}, " + ("assumed from the Search input because no stamp states it." if agency_assumed else "stated by the stamp.")),
        "m says whether the system serves several agencies (1) or one (0). It moves Disruptive between N3 and N4 and Debilitating between N4 and N5. The program's stamp states it; where none does, the Search input applies, which is the worst case unless set. A program's stamp is a baseline: two findings on one program may have different real blast radii.",
        [_item("Stamped value", "none" if agency_assumed else row["m"], agency_assumed), _item("Input default", params["multi_agency"])],
        [_item("m", row["m"], agency_assumed), _item("Agencies from", row["multi_agency_source"], agency_assumed)],
    )  # fmt: skip
    step(
        "The PAIN Level",
        f"{row['word']} with m = {row['m']} is {row['pain']}.",
        "The word and the flag select the level: Minimal is N1, Narrow N2, Disruptive N3 (one agency) or N4 (several), Debilitating N4 (one agency) or N5 (several). This is the memo's level, before any intended-use ceiling: the plugin does not apply the ceiling, so every result is the uncapped, conservative subset.",
        [_item("Word", row["word"]), _item("m", row["m"], agency_assumed)],
        [_item("PAIN", row["pain"], profile_assumed or impact_assumed or agency_assumed)],
    )  # fmt: skip
    step(
        "Likely Exploitable",
        f"Likely exploitable is {yes} and the finding is {reach}, so it sits in the {row['column']} column.",
        f"Likely exploitable and internet-reachable are not this method's own: they are what analyzers recorded about the exposure, or about its program, container or host, resolved by fedramp_20x_vdr. The most specific level with a record decides, and at that level a yes wins. fedramp_20x_vdr's KEV and EPSS action is one such analyzer: it records likely exploitable when the CVE is on the CISA KEV list or its EPSS reading is at or above the threshold its own configuration sets for the finding's reachability ({MEMO}, section 9), and it records nothing when a reading is absent. A person's or another analyzer's record beats it, which is a local choice: the memo reads KEV or EPSS only. With no record, the finding counts as likely exploitable and internet-reachable, the worst case.",
        [_item("KEV", {True: "yes", False: "no", None: "not observed"}[vuln["kev"]], vuln["kev"] is None),
         _item("EPSS", "not observed" if vuln["epss"] is None else vuln["epss"], vuln["epss"] is None),
         _item("Exploitability decided by", _decided_by(row, "lev"), lev_assumed),
         _item("Exploitability records", ", ".join(row["lev_record_ids"] or []) or "none", lev_assumed),
         _item("Reachability decided by", _decided_by(row, "irv"), irv_assumed),
         _item("Reachability records", ", ".join(row["irv_record_ids"] or []) or "none", irv_assumed)],
        [_item("Likely exploitable", yes, lev_assumed), _item("Internet-reachable", "yes" if row["irv"] else "no", irv_assumed), _item("Column", row["column"], lev_assumed or irv_assumed)],
    )  # fmt: skip
    step(
        "The Deadline",
        (f"A covering exception ({row['exception_kind']}) rules this finding {row['ruling']}, so no remediation deadline applies."
         if settled else
         f"Class {row['fedramp_class'].upper()}, {row['pain']} and the {row['column']} column give {hours} in the remediation table."
         if row["deadline_hours"] is not None else f"{row['pain']} carries no FedRAMP remediation timeframe."),
        "The VDR-TFR-PVR matrix gives the hours a class has to remediate at a PAIN level in an exposure column. The figure is the table's allowance, not a due date or a verdict on whether an SLA was met: the clock anchor and any separate KEV obligation are outside this row.",
        [_item("Class", row["fedramp_class"].upper(), True), _item("PAIN", row["pain"]), _item("Column", row["column"])],
        [_item("Deadline", hours)],
    )  # fmt: skip
    step(
        "What Is Assumed",
        (f"{'One value rests' if len(assumed_list) == 1 else f'{len(assumed_list)} values rest'} on a default: " + ", ".join(a for a, _ in assumed_list) + ". The result is uncapped: no intended-use ceiling is applied.")
        if assumed_list else "Nothing here rests on a default. The result is still uncapped: the intended-use ceiling is not applied.",
        "An assumed value is the conservative one, never a guess in the safe direction. The intended-use ceiling, the mitigation ladder and per-finding agency scope are not implemented, so a fully stamped row is the memo's compatibility result, not an agency-specific derivation. Local choices: a person's or another analyzer's 'not exploitable' record overrides KEV and EPSS; the agency flag is stamped per program.",
        [_item(a, why, True) for a, why in assumed_list] or [_item("Assumed", "nothing")],
        [_item("Uncapped", "yes", True)],
    )  # fmt: skip
    assert len(steps) == 12

    breakdown = [
        _bd("profile", "Profile", f"{profile_text} ({row['profile_source']})", 3, profile_assumed),
        _bd("impact", "Impact", impact_text, 4, impact_assumed),
        _bd("u", "U", row["u"], 6, False),
        _bd("s", "S", row["s"], 6, False),
        _bd("word", "Word", row["word"], 7, False),
        _bd("m", "Agency Flag", f"{row['m']} ({row['multi_agency_source']})", 8, agency_assumed),
        _bd("pain", "PAIN", row["pain"], 9, profile_assumed or impact_assumed or agency_assumed),
        _bd("lev", "Likely Exploitable", yes, 10, lev_assumed),
        _bd("column", "Exposure Column", row["column"], 10, lev_assumed or irv_assumed),
        _bd("deadline", "Deadline", hours, 11, True),
    ]
    return {"breakdown": breakdown, "steps": steps}


def _bd(key: str, label: str, value: Any, step: int, assumed: bool) -> dict[str, Any]:
    return {"key": key, "label": label, "value": str(value), "assumed": assumed, "step": step}
