"""Offline tests for scripts/qa_registry.py (the QA-registry root discovery tool)."""
from __future__ import annotations

import importlib.util
import io
import json
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def load():
    spec = importlib.util.spec_from_file_location(
        "qa_registry", Path(__file__).resolve().parents[1] / "scripts" / "qa_registry.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_platform_of_follows_the_patch_digit():
    qr = load()
    assert qr.platform_of("7.11.201") == "ios"
    assert qr.platform_of("7.11.102") == "android"
    assert qr.platform_of("1.1.31") == "ios"          # two-digit launch-era patch
    assert qr.platform_of("7.0.302") == "android"


def test_version_grid_covers_both_real_hits_and_both_formats():
    qr = load()
    grid = qr.version_grid()
    assert ("1.1.31", "ios", "appstore") in grid       # found 2026-12-06
    assert ("7.0.302", "android", "playstore") in grid  # found 2026-12-06
    assert ("3.1.102", "android", "playstore") in grid
    assert len(grid) == len(set(grid))                 # no duplicate queries


def test_query_reports_registered_and_unregistered(monkeypatch):
    qr = load()

    def fake_urlopen(req, timeout=20):
        assert req.full_url == "https://account.qa.devsisters.cloud/v4/metadata"
        body = json.loads(req.data)
        assert "version_compatibility_key" not in body   # pre-2024 versions carry none
        assert req.get_header("X-api-key") == qr.API_KEY

        class R:
            def __init__(self, payload):
                self.payload = payload

            def read(self):
                return json.dumps(self.payload).encode()

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        if body["app_version"] == "1.1.31":
            return R({"code": 20000, "resource_hash": "b8K2pap1iKrlRREb",
                      "resource_endpoints": ["main", "https://static-stg.devscdn.com/ck/resource/x"]})
        raise urllib.error.HTTPError(req.full_url, 200, "OK", None, io.BytesIO(b'{"code":49101}'))

    monkeypatch.setattr(qr.urllib.request, "urlopen", fake_urlopen)
    assert qr.query("1.1.31", "ios", "appstore")["resource_hash"] == "b8K2pap1iKrlRREb"
    assert qr.query("1.1.99", "ios", "appstore")["code"] == 49101


def test_probe_root_tells_the_two_layouts_apart(monkeypatch):
    qr = load()
    served = {}

    def fake_get(url, timeout=60):
        if url in served:
            return served[url]()
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    monkeypatch.setattr(qr, "http_get", fake_get)
    base = "https://static.devscdn.com/ck/resource/"
    served[base + "OLD/index/metadata.json"] = lambda: json.dumps([{"key": "a"}, {"key": "b"}]).encode()
    served[base + "NEW/resourceKey.json"] = lambda: b'"patch-data-e1e903-4abdee-1cfa11"'
    assert qr.probe_root("OLD") == {"live": True, "layout": "2021", "prefix": "", "entries": 2}
    assert qr.probe_root("NEW") == {"live": True, "layout": "buildkey", "prefix": "",
                                    "resource_key": "patch-data-e1e903-4abdee-1cfa11"}
    assert qr.probe_root("DEAD") == {"live": False}
