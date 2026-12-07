import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher
from sigma.rule import SigmaRule
from synth_events import synthesize

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = [pytest.mark.corpus, pytest.mark.engine]

HERE = Path(__file__).resolve().parent
REPORT = HERE / "report.json"
REPORT_MD = HERE / "report.md"
DIVERGENCES = HERE / "divergences.yaml"
CLASSES = {"rsigma-bug", "pysigma-bug", "spec-difference", "known-limitation"}


def _key(rule):
    return str(rule.id) if rule.id is not None else rule.title


def _matched(matcher, event, rule):
    try:
        return int(any(match.rule is rule for match in matcher.match(event)))
    except Exception as error:  # noqa: BLE001
        return f"error:{type(error).__name__}"


def _listed():
    listed = yaml.safe_load(DIVERGENCES.read_text(encoding="utf-8")) or {}
    for key, entry in listed.items():
        assert entry.get("class") in CLASSES, f"{key}: unknown class {entry.get('class')!r}"
        assert entry["class"] != "rsigma-bug", f"{key}: rsigma bugs must be fixed, not listed"
        assert entry.get("rationale"), f"{key}: missing rationale"
    return listed


def _markdown(report):
    lines = [
        "# pySigma conformance corpus",
        "",
        f"- Rules with a synthesized event: {report['rules']}",
        f"- Detection agreement: {report['agreement']:.1%}",
        f"- Rules both matchers detect: {report['both_matched']}",
        f"- Divergences: {len(report['divergences'])}",
        "",
    ]
    if report["divergences"]:
        lines += ["| Rule | pySigma | rsigma | Class |", "| --- | --- | --- | --- |"]
        lines += [
            f"| {item['title']} | {item['pysigma']} | {item['rsigma']} | {item['class']} |"
            for item in report["divergences"]
        ]
    return "\n".join(lines) + "\n"


@pytest.mark.skipif(not os.environ.get("SIGMA_CORPUS"), reason="SIGMA_CORPUS is not set")
def test_corpus_agreement():
    collection = SigmaCollection.load_ruleset([os.environ["SIGMA_CORPUS"]], collect_errors=True)
    listed = _listed()
    pysigma_matcher = SigmaMatcher(collection, collect_errors=True)
    rsigma_matcher = RSigmaMatcher(collection, collect_errors=True)
    total = 0
    agreements = 0
    both_matched = 0
    divergences = []
    for rule in collection.rules:
        if not isinstance(rule, SigmaRule):
            continue
        event_data = synthesize(rule)
        if event_data is None:
            continue
        event = Event(
            datetime(2025, 1, 1, tzinfo=UTC),
            EventLogSource(
                category=rule.logsource.category,
                product=rule.logsource.product,
                service=rule.logsource.service,
            ),
            event_data,
        )
        pysigma = _matched(pysigma_matcher, event, rule)
        rsigma = _matched(rsigma_matcher, event, rule)
        total += 1
        if isinstance(pysigma, int) and pysigma == rsigma:
            agreements += 1
            both_matched += pysigma
            continue
        key = _key(rule)
        divergences.append(
            {
                "rule": key,
                "title": rule.title,
                "pysigma": pysigma,
                "rsigma": rsigma,
                "class": listed.get(key, {}).get("class", "unclassified"),
            }
        )
    report = {
        "rules": total,
        "agreement": agreements / total if total else 0.0,
        "both_matched": both_matched,
        "divergences": divergences,
    }
    if os.environ.get("RSIGMA_UPDATE_GOLDEN"):
        REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        REPORT_MD.write_text(_markdown(report), encoding="utf-8")
    unclassified = [item for item in divergences if item["class"] == "unclassified"]
    stale = sorted(set(listed) - {item["rule"] for item in divergences})
    assert not unclassified, f"divergences missing from {DIVERGENCES.name}: {unclassified}"
    assert not stale, f"entries in {DIVERGENCES.name} that no longer diverge: {stale}"
    assert report["agreement"] >= 0.95
    assert json.loads(REPORT.read_text(encoding="utf-8")) == report
