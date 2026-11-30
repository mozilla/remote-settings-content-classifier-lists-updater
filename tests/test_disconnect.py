"""Tests for the Disconnect -> ABP transform."""

import json

from rs_cc_lists_updater.transform import disconnect_to_abp

AMAZON = {"Amazon": {"properties": ["amazon.com"], "resources": ["ssl-images-amazon.com"]}}


def _run(tmp_path, trackers, entities):
    blocklist = tmp_path / "blocklist.json"
    blocklist.write_text(
        json.dumps(
            {"categories": {"Analytics": [{"Co": {"https://co.example/": trackers}}]}}
        )
    )
    entitylist = tmp_path / "entitylist.json"
    entitylist.write_text(json.dumps({"entities": entities}))
    out = disconnect_to_abp(
        {"blocklist": str(blocklist), "entitylist": str(entitylist)}, str(tmp_path)
    )
    with open(out) as f:
        return [line for line in f.read().splitlines() if line.startswith("||")]


def test_entity_resource_covers_listed_tracker(tmp_path):
    assert _run(tmp_path, ["ssl-images-amazon.com"], AMAZON) == [
        "||ssl-images-amazon.com^$domain=~amazon.com"
    ]


def test_entity_resource_covers_tracker_subdomain(tmp_path):
    # Firefox's legacy classifier matches entity resources against the
    # request's base domain, so a blocklisted subdomain is covered.
    assert _run(tmp_path, ["images-na.ssl-images-amazon.com"], AMAZON) == [
        "||images-na.ssl-images-amazon.com^$domain=~amazon.com"
    ]


def test_public_suffix_resource_does_not_cover_its_subdomains(tmp_path):
    # cloudfront.net is a public suffix, so each *.cloudfront.net host is its
    # own site and does not belong to the entity listing cloudfront.net.
    entities = {"Amazon": {"properties": ["amazon.com"], "resources": ["cloudfront.net"]}}
    assert _run(tmp_path, ["d2lyx5ly60ksu3.cloudfront.net"], entities) == [
        "||d2lyx5ly60ksu3.cloudfront.net^"
    ]


def test_subdomain_resource_matches_exactly(tmp_path):
    entities = {"Atlassian": {"properties": ["atlassian.com"], "resources": ["as.atlassian.com"]}}
    assert _run(tmp_path, ["as.atlassian.com"], entities) == [
        "||as.atlassian.com^$domain=~atlassian.com"
    ]


def test_exact_and_base_domain_properties_are_merged(tmp_path):
    entities = {
        "A": {"properties": ["a.com"], "resources": ["example.com"]},
        "B": {"properties": ["b.com"], "resources": ["cdn.example.com"]},
    }
    assert _run(tmp_path, ["cdn.example.com"], entities) == [
        "||cdn.example.com^$domain=~a.com|~b.com"
    ]


def test_lookalike_resource_does_not_match(tmp_path):
    assert _run(tmp_path, ["notssl-images-amazon.com"], AMAZON) == [
        "||notssl-images-amazon.com^"
    ]
