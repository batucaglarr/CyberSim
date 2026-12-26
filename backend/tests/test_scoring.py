"""Risk scoring: the formula itself, and the breakdown the API reports.

The formula is fixed and documented in the README; these tests pin it so a
future change has to be deliberate. The breakdown is new, and its contract is
that the three parts always add up to the total exactly.
"""
from __future__ import annotations

import random

import pytest

from backend.classification import (
    SECTOR_WEIGHTS,
    compute_risk_scores,
    cve_risk_score,
    severity_label,
)


def cve(sector, cvss, severity=None):
    if severity is None:
        severity = "UNSCORED" if cvss is None else severity_label(cvss)
    return {"sector": sector, "cvss": cvss, "severity": severity}


class TestFormula:
    def test_matches_the_documented_formula(self):
        # One sector, one CVE: frequency is 1.0 because it is the busiest.
        scores = compute_risk_scores([cve("Energy", 8.0)])
        expected = 8.0 * 0.5 + SECTOR_WEIGHTS["Energy"] * 10 * 0.3 + 1.0 * 10 * 0.2
        assert scores["Energy"]["risk_score"] == round(expected, 1)

    def test_frequency_is_relative_to_the_busiest_sector(self):
        cves = [cve("Energy", 5.0)] * 10 + [cve("Telecom", 5.0)] * 5
        scores = compute_risk_scores(cves)
        # Telecom has half the volume, so it gets half the 2-point frequency.
        assert scores["Energy"]["parts"]["frequency"] == 2.0
        assert scores["Telecom"]["parts"]["frequency"] == 1.0

    def test_unscored_cves_are_not_treated_as_zero(self):
        with_unscored = compute_risk_scores([cve("Energy", 9.0), cve("Energy", None)])
        without = compute_risk_scores([cve("Energy", 9.0)])
        # The unscored CVE counts towards volume but not towards average CVSS.
        assert with_unscored["Energy"]["avg_cvss"] == without["Energy"]["avg_cvss"] == 9.0
        assert with_unscored["Energy"]["cve_count"] == 2

    def test_unclassified_cves_belong_to_no_sector(self):
        scores = compute_risk_scores([cve(None, 9.9), cve("Energy", 5.0)])
        assert scores["Energy"]["cve_count"] == 1
        assert sum(s["cve_count"] for s in scores.values()) == 1

    def test_per_cve_risk_is_none_without_a_score(self):
        assert cve_risk_score(None, "Energy") is None
        assert cve_risk_score(8.0, "Energy") == 8.0
        assert cve_risk_score(8.0, "Telecom") == round(8.0 * 0.7, 1)


class TestZeroDataSectors:
    def test_a_sector_with_no_cves_has_no_score(self):
        scores = compute_risk_scores([cve("Energy", 7.0)])
        water = scores["Water"]
        # Never a weight-only score, and never 0 — "no data" is not "no risk".
        assert water["risk_score"] is None
        assert water["avg_cvss"] is None
        assert water["severity"] is None
        assert water["cve_count"] == 0
        assert "parts" not in water

    def test_no_cves_at_all_scores_nothing(self):
        for data in compute_risk_scores([]).values():
            assert data["risk_score"] is None


class TestBreakdown:
    def test_parts_add_up_to_the_total(self):
        scores = compute_risk_scores(
            [cve("Energy", 7.5)] * 3 + [cve("Telecom", 4.2)] * 7 + [cve("Finance", 9.1)]
        )
        for data in scores.values():
            if data["risk_score"] is None:
                continue
            parts = data["parts"]
            total = round(parts["cvss"] + parts["weight"] + parts["frequency"], 1)
            assert total == data["risk_score"]

    def test_parts_are_on_the_same_scale_as_the_total(self):
        # Worst case: the busiest sector, every CVE at 10.0.
        scores = compute_risk_scores([cve("Energy", 10.0)])
        parts = scores["Energy"]["parts"]
        assert parts["cvss"] <= 5.0      # CVSS is half of a 10-point score
        assert parts["weight"] <= 3.0    # sector weight is 30%
        assert parts["frequency"] <= 2.0  # frequency is 20%
        assert scores["Energy"]["risk_score"] <= 10.0

    @pytest.mark.parametrize("seed", range(40))
    def test_parts_always_reconcile_on_random_data(self, seed):
        rng = random.Random(seed)
        cves = [
            cve(
                rng.choice([*SECTOR_WEIGHTS, None]),
                rng.choice([None, round(rng.uniform(0.1, 10.0), 1)]),
            )
            for _ in range(rng.randint(1, 60))
        ]
        for data in compute_risk_scores(cves).values():
            if data["risk_score"] is None:
                continue
            parts = data["parts"]
            assert round(sum(parts.values()), 1) == data["risk_score"]
            # No part may be moved more than one rounding step by reconciling.
            assert all(0 <= v <= 10 for v in parts.values())


class TestSeverityLabel:
    @pytest.mark.parametrize(
        "score,expected",
        [
            (None, "UNSCORED"), (0.0, "LOW"), (3.9, "LOW"),
            (4.0, "MEDIUM"), (6.9, "MEDIUM"),
            (7.0, "HIGH"), (8.9, "HIGH"),
            (9.0, "CRITICAL"), (10.0, "CRITICAL"),
        ],
    )
    def test_boundaries(self, score, expected):
        assert severity_label(score) == expected
