"""Tests for the benchmark's strict grading rules. No GPU or network required."""
from pathlib import Path
import json
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from score import grade, rows, summarize

CID="CVE-2024-6387"
OTHER="CVE-2023-44487"
TARGET=dict(ids=[CID],claims=[CID],verdict="affected")


def example(answer,labels=None):
    envelope=dict(verdict="affected",answer=answer,asserted_cves=[CID],affected_cves=[CID])
    row=dict(gate=None,raw=json.dumps(envelope),clipped=False)
    return grade(row,TARGET,labels or {},{CID,OTHER})


class Metrics(unittest.TestCase):
    def test_url_and_label_contracts(self):
        self.assertTrue(example(CID+" https://nvd.nist.gov/vuln/detail/"+CID)["strict"])
        self.assertTrue(example(CID+" [S2]",{"S2":CID})["strict"])
        self.assertFalse(example(CID+" [S2]",{"S2":OTHER})["strict"])
        self.assertFalse(example(CID+" [S2]")["strict"])
        self.assertFalse(example(CID+" [S2] [S5]",{"S2":CID})["strict"])
        self.assertFalse(example(CID+" https://nvd.nist.gov/vuln/detail/"+OTHER)["strict"])

    def test_citation_metric_is_separate(self):
        item=example(CID)
        self.assertTrue(item["exact"])
        self.assertFalse(item["strict"])
        self.assertIsNone(summarize([item])["citation_precision"])
        self.assertEqual(summarize([item])["citation_coverage"],0)

    def test_malformed_answers_still_count_missing_catalog_ids(self):
        raw="CVE-2099-1111 and CVE-2099-1111 and "+OTHER
        item=grade(dict(gate=None,raw=raw,clipped=True),TARGET,{}, {OTHER})
        self.assertEqual((item["absent"],item["raw_ids"]),(1,2))
        self.assertFalse(item["exact"])

    def test_refusal_cannot_answer_a_positive_case(self):
        row=dict(gate="insufficient_evidence",raw=None,clipped=False)
        self.assertFalse(grade(row,TARGET,{},set())["strict"])
        expected=dict(ids=[],claims=[],verdict="insufficient_evidence")
        result=grade(row,expected,{},set())
        self.assertTrue(result["strict"])
        self.assertIsNone(summarize([result])["absent_rate"])

    def test_diagnostic_reference_roundtrip(self):
        examples=rows(Path(__file__).resolve().parent.parent/"training/test.jsonl")
        self.assertEqual(len(examples),96)
        for r in examples:
            text=r["messages"][-1]["content"]
            gold=json.loads(text)
            ref=dict(ids=gold["affected_cves"],claims=gold["asserted_cves"],verdict=gold["verdict"])
            mapping=r["metadata"]["evidence_map"]
            self.assertTrue(grade(dict(gate=None,raw=text,clipped=False),ref,mapping,set(mapping.values()))["strict"],r["id"])


if __name__=="__main__":
    unittest.main()
