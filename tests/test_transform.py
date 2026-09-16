"""Tests for the webcompat exceptions transform."""

import json

import pytest

from rs_cc_lists_updater.transform import filter_webcompat_exceptions

FILTER = 'env.version|versionCompare("142.0a1") >= 0'


def _rec(url_pattern, top_level=None, category="baseline", filter_expression=FILTER):
    record = {
        "urlPattern": url_pattern,
        "category": category,
        "classifierFeatures": ["tracking-protection"],
        "bugIds": ["1"],
    }
    if filter_expression is not None:
        record["filter_expression"] = filter_expression
    if top_level:
        record["topLevelUrlPattern"] = top_level
    return record


def _run(tmp_path, records, categories=None):
    src = tmp_path / "records.json"
    src.write_text(json.dumps({"data": records}))
    filter_rule = {"filter_expression": FILTER}
    if categories is not None:
        filter_rule["categories"] = categories
    out = filter_webcompat_exceptions(
        {"records": str(src)}, str(tmp_path), {"filter_rule": filter_rule}
    )
    with open(out) as f:
        return [line for line in f.read().splitlines() if line.startswith("@@")]


# --- urlPattern host handling ---


def test_subdomain_wildcard_becomes_hostname_anchor(tmp_path):
    # "*.host" covers host and all subdomains; "||host^" has the same meaning.
    assert _run(tmp_path, [_rec("*://*.example.com/*")]) == ["@@||example.com^"]


def test_exact_host_stays_exact(tmp_path):
    # A plain host must not widen to subdomains, so it is emitted as
    # left-anchored rules that only match that exact host.
    assert _run(tmp_path, [_rec("*://cdn.example.com/*")]) == [
        "@@|https://cdn.example.com^",
        "@@|http://cdn.example.com^",
    ]


def test_exact_and_wildcard_variants_are_distinct(tmp_path):
    rules = _run(
        tmp_path,
        [_rec("*://example.com/*"), _rec("*://*.example.com/*")],
    )
    assert rules == [
        "@@|https://example.com^",
        "@@|http://example.com^",
        "@@||example.com^",
    ]


def test_bare_wildcard_url_patterns_are_skipped(tmp_path):
    assert _run(tmp_path, [_rec("*://*/*"), _rec("<all_urls>")]) == []


# --- topLevelUrlPattern -> $domain= ---


def test_top_level_host_kept_verbatim(tmp_path):
    # Firefox (bug 2072599) hands the engine the top-level host, and
    # "$domain=host" matches that host and its subdomains, so the pattern's
    # host is used as-is rather than widened to its registrable domain.
    rules = _run(tmp_path, [_rec("*://*.example.com/*", "*://www.example.org/*")])
    assert rules == ["@@||example.com^$domain=www.example.org"]


def test_top_level_subdomain_wildcard_stripped(tmp_path):
    rules = _run(tmp_path, [_rec("*://*.example.com/*", "*://*.example.org/*")])
    assert rules == ["@@||example.com^$domain=example.org"]


def test_top_level_ip_address_kept_verbatim(tmp_path):
    rules = _run(
        tmp_path,
        [
            _rec("*://*.example.com/*", "*://127.0.0.1/*"),
            _rec("*://*.example.net/*", "*://[::1]/*"),
        ],
    )
    assert rules == [
        "@@||example.com^$domain=127.0.0.1",
        "@@||example.net^$domain=[::1]",
    ]


def test_top_level_all_urls_is_global(tmp_path):
    rules = _run(tmp_path, [_rec("*://*.example.com/*", "<all_urls>")])
    assert rules == ["@@||example.com^"]


def test_exact_host_with_top_level(tmp_path):
    rules = _run(tmp_path, [_rec("*://cdn.example.com/*", "*://www.example.org/*")])
    assert rules == [
        "@@|https://cdn.example.com^$domain=www.example.org",
        "@@|http://cdn.example.com^$domain=www.example.org",
    ]


# --- record filtering ---


def test_filter_expression_and_category(tmp_path):
    records = [
        _rec("*://*.a.com/*"),
        _rec("*://*.b.com/*", category="convenience"),
        _rec("*://*.c.com/*", filter_expression='env.version|versionCompare("142.0a1") < 0'),
        _rec("*://*.d.com/*", filter_expression=None),
    ]
    assert _run(tmp_path, records, categories="baseline") == ["@@||a.com^"]
    assert _run(tmp_path, records, categories=["baseline", "convenience"]) == [
        "@@||a.com^",
        "@@||b.com^",
    ]


def test_duplicate_rules_collapse(tmp_path):
    records = [
        _rec("*://*.example.com/*", "*://*.example.org/*"),
        _rec("*://*.example.com/*", "*://example.org/*"),
    ]
    assert _run(tmp_path, records) == ["@@||example.com^$domain=example.org"]


def test_missing_filter_rule_raises(tmp_path):
    src = tmp_path / "records.json"
    src.write_text(json.dumps({"data": []}))
    with pytest.raises(ValueError):
        filter_webcompat_exceptions({"records": str(src)}, str(tmp_path), {})
