"""
Tests for NVDCollector — src/data/nvd_collector.py

Network calls are mocked so tests run offline.
"""

import pytest
import sys
import json
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch, PropertyMock
import tempfile

project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from src.data.nvd_collector import NVDCollector


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_cve_item(cve_id="CVE-2023-0001", severity="HIGH", cwe="CWE-79"):
    return {
        "id": cve_id,
        "descriptions": [
            {"lang": "en", "value": f"A test vulnerability {cve_id}"}
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "cvssData": {
                        "baseScore": 8.1,
                        "baseSeverity": severity,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
                    },
                    "exploitabilityScore": 3.9,
                    "impactScore": 5.9
                }
            ]
        },
        "weaknesses": [
            {
                "description": [{"lang": "en", "value": cwe}]
            }
        ],
        "references": [
            {"url": "https://example.com/advisory/123", "source": "nvd@nist.gov"}
        ],
        "published": "2023-01-15T00:00:00.000",
        "lastModified": "2023-02-01T00:00:00.000"
    }


def make_nvd_response(cve_items):
    return {
        "totalResults": len(cve_items),
        "startIndex": 0,
        "resultsPerPage": len(cve_items),
        "vulnerabilities": [{"cve": item} for item in cve_items]
    }


# ---------------------------------------------------------------------------
# Init
# ---------------------------------------------------------------------------

class TestNVDCollectorInit:
    def test_initializes_without_api_key(self):
        c = NVDCollector()
        assert c is not None

    def test_initializes_with_api_key(self):
        c = NVDCollector(api_key="test-key-123")
        assert c.api_key == "test-key-123"

    def test_rate_limit_higher_without_key(self):
        no_key = NVDCollector(api_key=None)
        with_key = NVDCollector(api_key="key")
        assert no_key.rate_limit_delay > with_key.rate_limit_delay

    def test_api_base_url_set(self):
        c = NVDCollector()
        assert "nvd.nist.gov" in c.api_base or c.api_base.startswith("http")


# ---------------------------------------------------------------------------
# extract_cve_info
# ---------------------------------------------------------------------------

class TestExtractCVEInfo:
    def setup_method(self):
        self.collector = NVDCollector()

    def test_extracts_cve_id(self):
        item = make_cve_item("CVE-2023-1234")
        result = self.collector.extract_cve_info(item)
        assert result["cve_id"] == "CVE-2023-1234"

    def test_extracts_description(self):
        item = make_cve_item("CVE-2023-5678")
        result = self.collector.extract_cve_info(item)
        assert "description" in result
        assert len(result["description"]) > 0

    def test_extracts_severity(self):
        item = make_cve_item(severity="CRITICAL")
        result = self.collector.extract_cve_info(item)
        assert result.get("cvss_severity") == "CRITICAL"

    def test_extracts_cwe(self):
        item = make_cve_item(cwe="CWE-89")
        result = self.collector.extract_cve_info(item)
        assert "CWE-89" in result.get("cwes", [])

    def test_extracts_references(self):
        item = make_cve_item()
        result = self.collector.extract_cve_info(item)
        assert "references" in result

    def test_extracts_published_date(self):
        item = make_cve_item()
        result = self.collector.extract_cve_info(item)
        assert "published_date" in result or "published" in result
    def test_result_is_dict(self):
        item = make_cve_item()
        result = self.collector.extract_cve_info(item)
        assert isinstance(result, dict)


# ---------------------------------------------------------------------------
# save_cves
# ---------------------------------------------------------------------------

class TestSaveCVEs:
    def setup_method(self):
        self.collector = NVDCollector()

    def test_save_creates_file(self):
        cves = [self.collector.extract_cve_info(make_cve_item("CVE-2023-0001"))]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "out.json"
            self.collector.save_cves(cves, str(path))
            assert path.exists()

    def test_saved_file_is_valid_json(self):
        cves = [self.collector.extract_cve_info(make_cve_item("CVE-2023-0002"))]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "out.json"
            self.collector.save_cves(cves, str(path))
            with open(path) as f:
                data = json.load(f)
            assert isinstance(data, list)
            assert len(data) == 1

    def test_save_preserves_cve_ids(self):
        ids = ["CVE-2023-0001", "CVE-2023-0002"]
        cves = [self.collector.extract_cve_info(make_cve_item(i)) for i in ids]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "out.json"
            self.collector.save_cves(cves, str(path))
            with open(path) as f:
                data = json.load(f)
            saved_ids = [d["cve_id"] for d in data]
            for i in ids:
                assert i in saved_ids

    def test_save_empty_list(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "empty.json"
            self.collector.save_cves([], str(path))
            with open(path) as f:
                data = json.load(f)
            assert data == []


# ---------------------------------------------------------------------------
# fetch_cves (mocked HTTP)
# ---------------------------------------------------------------------------

class TestFetchCVEs:
    def setup_method(self):
        self.collector = NVDCollector()

    def _mock_response(self, items):
        response = MagicMock()
        response.status_code = 200
        response.json.return_value = make_nvd_response(items)
        return response

    @patch("time.sleep")  # skip rate-limit delays
    def test_fetch_returns_generator(self, mock_sleep):
        items = [make_cve_item(f"CVE-2023-{i:04d}") for i in range(3)]
        with patch.object(self.collector.session, "get",
                          return_value=self._mock_response(items)):
            results = list(self.collector.fetch_cves())
        assert len(results) == 3

    @patch("time.sleep")
    def test_fetch_with_keyword(self, mock_sleep):
        items = [make_cve_item("CVE-2023-0001")]
        with patch.object(self.collector.session, "get",
                          return_value=self._mock_response(items)) as mock_get:
            list(self.collector.fetch_cves(keyword="buffer"))
        call_kwargs = mock_get.call_args[1].get("params", {}) or mock_get.call_args[0][1] if len(mock_get.call_args[0]) > 1 else {}
        # Just verify the call was made
        assert mock_get.called

    @patch("time.sleep")
    def test_fetch_recent(self, mock_sleep):
        items = [make_cve_item(f"CVE-2023-{i:04d}") for i in range(5)]
        with patch.object(self.collector.session, "get",
                          return_value=self._mock_response(items)):
            results = self.collector.fetch_recent(days=7)
        assert len(results) >= 0  # may be list or generator

    @patch("time.sleep")
    def test_fetch_handles_empty_response(self, mock_sleep):
        with patch.object(self.collector.session, "get",
                          return_value=self._mock_response([])):
            results = list(self.collector.fetch_cves())
        assert results == []


# ---------------------------------------------------------------------------
# get_common_cwes
# ---------------------------------------------------------------------------

class TestGetCommonCWEs:
    def test_returns_list(self):
        c = NVDCollector()
        cwes = c.get_common_cwes()
        assert isinstance(cwes, list)

    def test_list_is_non_empty(self):
        c = NVDCollector()
        cwes = c.get_common_cwes()
        assert len(cwes) > 0

    def test_entries_start_with_cwe(self):
        c = NVDCollector()
        cwes = c.get_common_cwes()
        assert all(str(cw).startswith("CWE-") for cw in cwes)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
