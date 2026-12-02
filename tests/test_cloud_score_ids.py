#!/usr/bin/env python3
"""Cloud score record identifiers: report_key, record_no matching, unavailable-safe attrs."""
from __future__ import annotations

import unittest
from datetime import datetime

import _bootstrap  # noqa: F401
from bmc_e6 import cloud


class ReportKeyTests(unittest.TestCase):
    def test_day_key(self):
        self.assertEqual(cloud.report_key_for("day", "2026-11-10"), "day:2026-11-10")

    def test_no_date_means_no_report_key(self):
        self.assertIsNone(cloud.report_key_for("card", None))


class MatchRecordNoTests(unittest.TestCase):
    def test_single_day_match(self):
        recs = {
            41: {"recordNo": 41, "recordDate": datetime(2026, 11, 10, 12), "treatTime": 3600},
        }
        self.assertEqual(cloud.match_record_no_by_date(recs, "2026-11-10"), 41)

    def test_no_match_still_has_report_key_via_builder(self):
        attrs = cloud.build_cloud_score_attributes(
            {"record_date": "2026-11-10", "source": "day", "score": 90},
            {},
        )
        self.assertNotIn("record_no", attrs)
        self.assertEqual(attrs["report_key"], "day:2026-11-10")

    def test_api_record_no_passthrough(self):
        attrs = cloud.build_cloud_score_attributes(
            {"record_date": "2026-11-10", "source": "day", "record_no": 55},
            {},
        )
        self.assertEqual(attrs["record_no"], 55)

    def test_prefers_lone_therapy_record_when_day_has_empty_slot(self):
        recs = {
            10: {"recordNo": 10, "recordDate": "2026-11-10", "treatTime": 0},
            11: {"recordNo": 11, "recordDate": "2026-11-10", "treatTime": 3600},
        }
        self.assertEqual(cloud.match_record_no_by_date(recs, "2026-11-10"), 11)

    def test_ambiguous_same_day_no_guess(self):
        recs = {
            10: {"recordNo": 10, "recordDate": "2026-11-10", "treatTime": 3600},
            11: {"recordNo": 11, "recordDate": "2026-11-10", "treatTime": 7200},
        }
        self.assertIsNone(cloud.match_record_no_by_date(recs, "2026-11-10"))

    def test_unavailable_cloud_does_not_raise(self):
        attrs = cloud.build_cloud_score_attributes(None, None)
        self.assertNotIn("record_no", attrs)
        self.assertIsNone(attrs["score_title"])

    def test_card_without_date_omits_report_key(self):
        attrs = cloud.build_cloud_score_attributes(
            {"source": "card", "score": 80, "record_date": None},
            {},
        )
        self.assertNotIn("report_key", attrs)
        self.assertEqual(attrs["source"], "card")


class MetricsFromCardTests(unittest.TestCase):
    def test_card_with_record_date(self):
        m = cloud.metrics_from_card({
            "serial": "SN123",
            "recordDate": "2026-11-12",
            "ahi": 2.0,
            "treatTime": 1800,
            "scoreInfo": {"totalScore": 75, "summaryTitle": "一般", "summary": "摘要"},
        })
        self.assertEqual(m["record_date"], "2026-11-12")
        self.assertEqual(m["report_key"], "day:2026-11-12")
        self.assertIsNone(m["record_no"])

    def test_card_record_no_from_payload(self):
        m = cloud.metrics_from_card({
            "recordDate": "2026-11-12",
            "recordNo": 52,
            "ahi": 1.0,
            "treatTime": 100,
            "scoreInfo": {},
        })
        self.assertEqual(m["record_no"], 52)

    def test_card_date_matches_cached_summary_in_attrs(self):
        cloud_metrics = cloud.metrics_from_card({
            "recordDate": "2026-11-12",
            "ahi": 1.0,
            "treatTime": 3600,
            "scoreInfo": {"totalScore": 90},
        })
        cloud_metrics["source"] = "card"
        recs = {52: {"recordNo": 52, "recordDate": "2026-11-12", "treatTime": 3600}}
        attrs = cloud.build_cloud_score_attributes(cloud_metrics, recs)
        self.assertEqual(attrs["record_date"], "2026-11-12")
        self.assertEqual(attrs["report_key"], "day:2026-11-12")
        self.assertEqual(attrs["record_no"], 52)

    def test_card_without_date(self):
        m = cloud.metrics_from_card({
            "ahi": 2.2,
            "treatTime": 1800,
            "scoreInfo": {"totalScore": 80},
        })
        self.assertIsNone(m["record_date"])
        self.assertIsNone(m["report_key"])


class MetricsFromDayIdTests(unittest.TestCase):
    def test_record_no_from_baseinfo_when_present(self):
        body = {
            "success": True,
            "data": {
                "baseInfo": {
                    "recordDate": "2026-11-10",
                    "recordNo": 41,
                    "ahi": 1.0,
                    "treatTime": 100,
                },
                "scoreInfo": {"totalScore": 80},
                "reportId": "RPT-SYNTH-001",
            },
        }
        m = cloud.metrics_from_day(body)
        self.assertEqual(m["record_no"], 41)
        self.assertEqual(m["report_key"], "day:2026-11-10")
        self.assertEqual(m["report_id"], "RPT-SYNTH-001")

    def test_missing_record_no_is_none(self):
        m = cloud.metrics_from_day({
            "success": True,
            "data": {
                "baseInfo": {"recordDate": "2026-11-10", "ahi": 1.0, "treatTime": 100},
                "scoreInfo": {},
            },
        })
        self.assertIsNone(m["record_no"])
        self.assertEqual(m["report_key"], "day:2026-11-10")


if __name__ == "__main__":
    unittest.main()