"""MITRE ATT&CK for ICS parsing: tactics, retirement and links."""
from __future__ import annotations

import pytest

from backend import mitre
from backend.mitre import (
    TACTIC_ORDER,
    _is_retired,
    _tactics,
    fetch_mitre_techniques,
    tactic_label,
    technique_url,
)


def attack_pattern(tech_id, name, phases, **extra):
    return {
        "type": "attack-pattern",
        "name": name,
        "description": "d",
        "external_references": [
            {"source_name": "mitre-attack", "external_id": tech_id}
        ],
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-ics-attack", "phase_name": p} for p in phases
        ],
        **extra,
    }


class TestTactics:
    def test_every_tactic_is_kept_not_just_the_first(self):
        t = attack_pattern("T0859", "Valid Accounts", ["lateral-movement", "persistence"])
        # Stored in kill-chain order regardless of the order upstream lists them.
        assert _tactics(t) == ["persistence", "lateral-movement"]

    def test_denial_of_control_is_impact_not_collection(self):
        # The bug this replaced filed techniques under kill_chain_phases[0],
        # which put Denial of Control under Collection.
        t = attack_pattern("T0813", "Denial of Control", ["impact"])
        assert _tactics(t) == ["impact"]

    def test_phases_from_other_kill_chains_are_ignored(self):
        t = attack_pattern("T0001", "X", ["impact"])
        t["kill_chain_phases"].append(
            {"kill_chain_name": "mitre-attack", "phase_name": "exfiltration"}
        )
        assert _tactics(t) == ["impact"]

    def test_duplicates_are_collapsed(self):
        t = attack_pattern("T0001", "X", ["execution", "execution"])
        assert _tactics(t) == ["execution"]

    def test_an_unknown_tactic_is_kept_and_sorted_last(self):
        t = attack_pattern("T0001", "X", ["brand-new-tactic", "execution"])
        assert _tactics(t) == ["execution", "brand-new-tactic"]

    def test_no_ics_phases_means_no_tactics(self):
        assert _tactics({"kill_chain_phases": []}) == []


class TestRetirement:
    @pytest.mark.parametrize(
        "flags",
        [{"revoked": True}, {"x_mitre_deprecated": True},
         {"revoked": True, "x_mitre_deprecated": True}],
    )
    def test_revoked_and_deprecated_are_retired(self, flags):
        assert _is_retired(attack_pattern("T0001", "X", ["impact"], **flags))

    def test_a_live_technique_is_not_retired(self):
        assert not _is_retired(attack_pattern("T0001", "X", ["impact"]))
        assert not _is_retired(
            attack_pattern("T0001", "X", ["impact"], revoked=False,
                           x_mitre_deprecated=False)
        )


class TestLabelsAndLinks:
    def test_tactics_are_ordered_from_entry_to_impact(self):
        slugs = [slug for slug, _ in TACTIC_ORDER]
        assert slugs[0] == "initial-access"
        assert slugs[-1] == "impact"
        assert len(set(slugs)) == len(slugs)

    def test_labels_match_the_design(self):
        assert tactic_label("inhibit-response-function") == "Inhibit response"
        assert tactic_label("impair-process-control") == "Impair control"
        assert tactic_label("initial-access") == "Initial access"

    def test_an_unmapped_slug_still_gets_a_label(self):
        assert tactic_label("some-new-tactic") == "Some new tactic"

    def test_technique_links(self):
        assert technique_url("T0813") == "https://attack.mitre.org/techniques/T0813/"
        # Sub-techniques use a path segment, not a dot.
        assert technique_url("T0883.001") == (
            "https://attack.mitre.org/techniques/T0883/001/"
        )


class FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


class FakeClient:
    def __init__(self, payload):
        self.payload = payload

    async def get(self, url, timeout=None):
        return FakeResponse(self.payload)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class TestFetch:
    @pytest.mark.asyncio
    async def test_skips_retired_and_untactic_techniques(self, monkeypatch):
        bundle = {"objects": [
            attack_pattern("T0813", "Denial of Control", ["impact"]),
            attack_pattern("T0807", "Command-Line Interface", ["execution"],
                           x_mitre_deprecated=True),
            attack_pattern("T0999", "Revoked thing", ["impact"], revoked=True),
            attack_pattern("T0998", "No tactic", []),
            {"type": "course-of-action", "name": "not a technique"},
        ]}
        monkeypatch.setattr(
            mitre.httpx, "AsyncClient", lambda *a, **k: FakeClient(bundle)
        )
        records = await fetch_mitre_techniques()
        assert [r["technique_id"] for r in records] == ["T0813"]
        assert records[0]["tactics"] == ["impact"]
        # The legacy single-value column keeps the first tactic.
        assert records[0]["tactic"] == "impact"

    @pytest.mark.asyncio
    async def test_a_technique_with_no_keyword_match_gets_no_sector(self, monkeypatch):
        bundle = {"objects": [attack_pattern("T0813", "Denial of Control", ["impact"])]}
        monkeypatch.setattr(
            mitre.httpx, "AsyncClient", lambda *a, **k: FakeClient(bundle)
        )
        records = await fetch_mitre_techniques()
        # Previously everything unmatched was filed under Energy.
        assert records[0]["sectors"] == []
