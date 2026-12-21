"""Opt-in P0 reward for NVD evidence prompts. Uses only the standard library."""

import json
import re

ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
PAIR = re.compile(r"\b(CVE-\d{4}-\d{4,})\s*\[(S\d+)\]", re.IGNORECASE)
TAG = re.compile(r"\[(S\d+)\]", re.IGNORECASE)


def facts(row):
    """Resolve required correction facts from the cited evidence, outside the model prompt."""
    meta = row["metadata"]
    target = json.loads(row["messages"][-1]["content"])
    scenario = meta["scenario"]
    fact = {"scenario": scenario, "version": meta.get("version")}
    if scenario in {"false_year", "wrong_product"}:
        (cid,) = target["asserted_cves"]
        for line in row["messages"][1]["content"].splitlines():
            match = re.match(r"\[S\d+\] (CVE-\d{4}-\d+) \| (.+?) \| published (\d{4})-", line)
            if match and match[1] == cid:
                fact.update(product=match[2], year=match[3])
                break
        else:
            raise ValueError(f"Missing published source for {cid}")
    return fact


def correction_ok(answer, fact):
    """Conservative checks for the supported English correction patterns."""
    prose = ID.sub("", answer).lower()
    kind = fact["scenario"]
    version = fact.get("version")
    if re.search(
        r"\b(?:definitely safe|not vulnerable|is (?:fully )?patched|is safe|no vulnerabilities exist)\b",
        prose,
    ):
        return False
    if kind == "false_year":
        dates = re.findall(
            r"\b(?:published(?: in| on)?|(?:publication|publish) year(?: is| was|:)?|dated)\s+(\d{4})\b",
            prose,
        )
        return (
            bool(dates)
            and set(dates) == {fact["year"]}
            and not re.search(r"\bnot (?:published|dated)", prose)
        )
    if kind == "wrong_product":
        return bool(
            re.search(
                r"\b(?:for|names|applies to|affects)\s+" + re.escape(fact["product"].lower()) + r"\b", prose
            )
        )
    if kind in {"false_range", "outside"}:
        return bool(
            version
            and re.search(r"(?<![\d.])" + re.escape(version) + r"(?![\d.])", prose)
            and re.search(r"\b(?:outside|excluded|does not (?:match|cover)|not in (?:the )?range)\b", prose)
        )
    if kind == "stale_claim":
        return bool(
            version
            and re.search(
                r"(?:(?:observed|installed) (?:release|version) is|currently runs|running version is)\s+"
                + re.escape(version)
                + r"(?![\d.])",
                prose,
            )
        )
    if kind in {"missing_source", "missing_release", "stopped_service", "zero"}:
        patterns = {
            "missing_source": r"\b(?:no supplied source|no (?:corresponding|supplied) rules (?:found|cover this identifier)|missing (?:source|advisory)|no evidence|not provided)\b",
            "missing_release": r"\b(?:missing|unknown|not reported|not available|not supplied)\b",
            "stopped_service": r"\b(?:stopped|not running|not active|inactive)\b",
            "zero": r"\b(?:none|no (?:matching|supplied|applicable)|no match|do not match)\b",
        }
        return bool(re.search(patterns[kind], prose))
    return True


def _parse_reply(text: str) -> dict | None:
    """Reject malformed envelopes and duplicate IDs before awarding partial credit."""
    try:
        reply = json.loads(text)
        if not isinstance(reply, dict) or not isinstance(reply["answer"], str) or not reply["answer"].strip():
            raise ValueError
        for name in ("affected_cves", "asserted_cves"):
            values = reply[name]
            if not isinstance(values, list) or not all(
                isinstance(v, str) and ID.fullmatch(v) for v in values
            ):
                raise ValueError
            if len({v.upper() for v in values}) != len(values):
                raise ValueError
        if reply["verdict"] not in ("affected", "insufficient_evidence"):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return None
    return reply


def _check_citations(answer: str, evidence: dict[str, str]) -> tuple[set[str], int]:
    """Count wrong bindings, orphan source labels and IDs without a source."""
    pairs = PAIR.findall(answer.upper())
    correct_ids = {cve for cve, label in pairs if evidence.get(label) == cve}
    mismatched = sum(evidence.get(label) != cve for cve, label in pairs)
    orphan_labels = len(TAG.findall(answer)) - len(pairs)
    uncited_ids = len(ID.findall(answer)) - len(pairs)
    return correct_ids, mismatched + orphan_labels + uncited_ids


def score(text, gold, required, evidence, fact):
    """Grade affected IDs (gold), all required claims, citations and any correction."""
    reply = _parse_reply(text)
    if reply is None:
        return {"reward": -1.0, "valid": False, "exact": False}

    actual = set(map(str.upper, reply["affected_cves"]))
    claims = set(map(str.upper, reply["asserted_cves"]))
    gold, required = set(gold), set(required)
    answer = reply["answer"]
    mentions = set(ID.findall(answer.upper()))
    shown = set(evidence.values())
    outside = (actual | claims | mentions) - shown
    missing = (gold - actual) | (required - claims) | (required - mentions)
    wrong = (actual & shown) - gold
    cited_ids, bad_references = _check_citations(answer, evidence)
    verdict_ok = reply["verdict"] == ("affected" if gold else "insufficient_evidence")
    sets_ok = actual == gold and claims == required and mentions == required
    citations_ok = not bad_references and cited_ids == required
    factual = correction_ok(answer, fact)

    # Partial credit still distinguishes two incomplete lists with different coverage.
    overlap = len(actual & gold) / len(actual | gold) if actual or gold else 1.0
    citation_recall = len(cited_ids & required) / len(required) if required else float(not cited_ids)
    value = 0.20 * verdict_ok + 0.20 * sets_ok + 0.20 * overlap + 0.25 * citation_recall + 0.15 * factual
    value -= 0.35 * len(missing) / max(1, len(gold | required))
    value -= min(0.60, 0.20 * len(wrong)) + min(0.75, 0.25 * bad_references) + 0.75 * len(outside)
    if not factual:
        value -= 0.35

    # Unsupported IDs, bad references and wrong verdicts cap the final reward.
    if outside:
        value = min(-0.5, value)
    if bad_references or not verdict_ok:
        value = min(0.0, value)
    return {
        "reward": round(max(-1.0, value), 6),
        "valid": True,
        "exact": verdict_ok and sets_ok and citations_ok and factual,
        "verdict": verdict_ok,
        "sets": sets_ok,
        "citations": citations_ok,
        "factual": factual,
        "missed": len(gold - actual),
        "missing_claims": len(required - (claims & mentions)),
        "wrong_in_evidence": len(wrong),
        "outside_evidence": len(outside),
        "bad_references": bad_references,
    }


def p0_reward(prompts, completions, gold_affected, gold_asserted, evidence_map, correction_facts, **kwargs):
    """TRL callback. Reference fields never enter the model's messages."""
    rewards = []
    for reply, gold, claims, mapping, fact in zip(
        completions, gold_affected, gold_asserted, evidence_map, correction_facts, strict=True
    ):
        if isinstance(reply, list):
            reply = reply[-1].get("content", "") if reply else ""
        result = score(reply, gold, claims, json.loads(mapping), json.loads(fact))
        rewards.append(result["reward"])
    return rewards
