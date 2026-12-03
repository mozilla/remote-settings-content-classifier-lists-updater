"""Transform functions for converting list formats before upload."""

import json
import os
import re
from datetime import datetime, timezone

from publicsuffixlist import PublicSuffixList

# WebExtension match pattern: <scheme>://<host>/<path>
# (see https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Match_patterns)
_WEBEXT_MATCH_RE = re.compile(r"^[a-z*]+://([^/]+)(?:/.*)?$")

# Mirrors shavar-list-creation's TEST_DOMAIN_TEMPLATE. Firefox tests load
# these hosts and expect the named list to block them.
TEST_DOMAIN_TEMPLATE = "%s.dummytracker.org"


def _webext_host(pattern):
    """Extract the host from a WebExtension match pattern.

    Returns (host, include_subdomains), where include_subdomains is True when
    the pattern carries a leading "*." subdomain wildcard. Returns None if the
    pattern is "<all_urls>", uses "*" as the host, or otherwise doesn't
    host-anchor.
    """
    if not pattern or pattern == "<all_urls>":
        return None
    m = _WEBEXT_MATCH_RE.match(pattern)
    if not m:
        return None
    host = m.group(1).lower()
    if host == "*":
        return None
    if host.startswith("*."):
        return host[2:], True
    return host, False


def get_transform(name):
    """Look up a transform function by name. Raises ValueError if not found."""
    if name not in TRANSFORMS:
        raise ValueError(
            f"Unknown transform '{name}'. Available: {list(TRANSFORMS.keys())}"
        )
    return TRANSFORMS[name]


def _extract_domains(categories_data, allowed_categories):
    """Collect tracker domains from the blocklist for the given category union.

    If allowed_categories is falsy, all categories are included.
    """
    domains = set()
    for cat_name, entries in categories_data.items():
        if allowed_categories and cat_name not in allowed_categories:
            continue
        for company_obj in entries:
            for company_name, url_map in company_obj.items():
                if not isinstance(url_map, dict):
                    continue
                for base_url, trackers in url_map.items():
                    if isinstance(trackers, list):
                        domains.update(trackers)
    return domains


def disconnect_to_abp(sources, output_dir, options=None):
    """Convert a Disconnect-format blocklist JSON to AdBlock Plus format.

    Handles both the Disconnect tracking lists (blocklist + entitylist) and
    other lists sharing the same nested shape that ship only a blocklist (e.g.
    harmful-addon-protection). The entitylist is optional: when present,
    same-entity property domains are folded into "$domain=~prop" exclusions on
    the blocking rule; when absent, each domain becomes a plain "||domain^" rule.

    Args:
        sources: dict mapping key -> local file path.
            "blocklist": path to block list file (required).
            "entitylist": path to entity list file (optional).
        output_dir: directory to write the output file.
        options: dict with optional keys:
            "categories": list of category names to include (e.g. ["Advertising", "Analytics"]).
                If not specified, all categories are included. The listed categories are unioned.
            "intersect_categories": list of category names whose union is intersected with the
                main "categories" union. Use this to express e.g. union(Advertising, Analytics,
                Social, Content) ∩ union(FingerprintingInvasive).
            "title": ABP header title (default "Disconnect Tracking Protection"). The output
                filename is derived from a slug of this title.
            "test_lists": list of shavar list names (e.g. ["ads-track-digest256"]). For each,
                "||<name>.dummytracker.org^" and "||nightly-<name>.dummytracker.org^" are
                emitted, regardless of categories and without entity exclusions.

    Returns:
        Path to the produced ABP-format text file.
    """
    options = options or {}

    if "blocklist" not in sources:
        raise ValueError("disconnect_to_abp: missing required source 'blocklist'")

    with open(sources["blocklist"]) as f:
        blacklist = json.load(f)

    categories = blacklist.get("categories", {})
    allowed_categories = options.get("categories")
    blocking_domains = _extract_domains(categories, allowed_categories)

    intersect_categories = options.get("intersect_categories")
    if intersect_categories:
        intersect_domains = _extract_domains(categories, intersect_categories)
        blocking_domains &= intersect_domains
        print(
            f"  Intersected with {sorted(intersect_categories)}: "
            f"{len(blocking_domains)} domains remain"
        )

    # Build a mapping from resource domain -> set of same-entity property
    # domains, so we can fold entity exceptions into domain-restricted
    # blocking rules instead of emitting separate exception rules. The
    # entitylist is optional; lists without one (e.g. harmful-addon) simply
    # produce plain "||domain^" rules.
    resource_to_properties = {}
    if "entitylist" in sources:
        with open(sources["entitylist"]) as f:
            entitylist = json.load(f)
        entities = entitylist.get("entities", {})
        for entity_name, entity_data in entities.items():
            properties = entity_data.get("properties", [])
            resources = entity_data.get("resources", [])
            if properties and resources:
                for resource in resources:
                    if resource not in resource_to_properties:
                        resource_to_properties[resource] = set()
                    resource_to_properties[resource].update(properties)

    # Generate blocking rules. For domains that have entity data, use
    # $domain=~prop1|~prop2 to exclude same-entity pages directly,
    # avoiding the need for separate exception rules. Firefox's legacy
    # classifier matches resources against the request's base domain, so a
    # blocklisted subdomain like images-na.ssl-images-amazon.com is covered by
    # ssl-images-amazon.com while hosts under a public suffix like
    # cloudfront.net are not.
    psl = PublicSuffixList()
    blocking_rules = []
    for domain in sorted(blocking_domains):
        props = resource_to_properties.get(domain, set()) | resource_to_properties.get(
            psl.privatesuffix(domain), set()
        )
        if props:
            exclusions = "|".join(f"~{p}" for p in sorted(props))
            blocking_rules.append(f"||{domain}^$domain={exclusions}")
        else:
            blocking_rules.append(f"||{domain}^")

    # shavar-prod-lists master is shavar's nightly branch, hence "nightly-".
    test_rules = []
    for name in options.get("test_lists", []):
        test_domain = TEST_DOMAIN_TEMPLATE % name
        test_rules += [f"||{test_domain}^", f"||nightly-{test_domain}^"]

    # Write ABP-format output. The filename doubles as the uploaded
    # attachment's name, so derive it from the title.
    title = options.get("title", "Disconnect Tracking Protection")
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-") or "list"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    output_path = os.path.join(output_dir, f"{slug}.txt")

    with open(output_path, "w") as f:
        f.write("[Adblock Plus 2.0]\n")
        f.write(f"! Title: {title}\n")
        f.write(f"! Last modified: {now}\n")
        f.write("\n")
        f.write("! --- Blocking rules ---\n")
        for rule in blocking_rules:
            f.write(rule + "\n")
        if test_rules:
            f.write("! --- Test domains ---\n")
            for rule in test_rules:
                f.write(rule + "\n")

    print(
        f"  Transform produced {len(blocking_rules)} blocking rules"
        f" and {len(test_rules)} test domain rules"
    )
    return output_path


def filter_webcompat_exceptions(sources, output_dir, options=None):
    """Filter url-classifier-exceptions records and emit ABP exception rules.

    Reads the JSON returned by
    /buckets/main/collections/url-classifier-exceptions/records (a
    {"data": [...]} envelope), keeps entries matching the configured
    filter_rule, and converts each kept entry's "urlPattern" into ABP
    exception rules:

      - "*://*.host/*" (host and all subdomains) -> "@@||host^"
      - "*://host/*"   (that exact host only)    -> "@@|https://host^" and
                                                    "@@|http://host^"

    If the entry has a "topLevelUrlPattern", the rules are scoped with
    "$domain=<top-host>" (leading "*." stripped, since "$domain=" already
    covers subdomains) so the exemption only applies under that page.

    Records whose urlPattern can't be reduced to a usable host (e.g.
    "<all_urls>", scheme://*/...) are skipped.

    Args:
        sources: dict mapping key -> local file path.
            "records": path to the records JSON file.
        output_dir: directory to write the output file.
        options: dict with:
            "filter_rule": required dict describing which source records to
                include. Recognized keys:
                  - "filter_expression" (required str): keep records whose
                    filter_expression field equals this exactly. Records
                    lacking the field are excluded.
                  - "categories" (optional str or list of str): keep only
                    records whose category field is in this list. If
                    omitted, entries from all tiers are included.

    Returns:
        Path to the produced ABP-format text file.
    """
    options = options or {}
    filter_rule = options.get("filter_rule")
    if not filter_rule:
        raise ValueError(
            "filter_webcompat_exceptions: missing 'filter_rule' option"
        )

    filter_expression = filter_rule.get("filter_expression")
    if not filter_expression:
        raise ValueError(
            "filter_webcompat_exceptions: 'filter_rule.filter_expression' is required"
        )

    if "records" not in sources:
        raise ValueError(
            "filter_webcompat_exceptions: missing required source 'records'"
        )

    allowed_categories = filter_rule.get("categories")
    if isinstance(allowed_categories, str):
        allowed_categories = [allowed_categories]

    with open(sources["records"]) as f:
        payload = json.load(f)

    records = payload.get("data", [])
    filtered = []
    for r in records:
        if r.get("filter_expression") != filter_expression:
            continue
        if allowed_categories and r.get("category") not in allowed_categories:
            continue
        filtered.append(r)

    rules = []
    seen = set()
    skipped = 0
    global_count = 0
    per_site_count = 0
    for r in filtered:
        parsed = _webext_host(r.get("urlPattern"))
        if not parsed:
            skipped += 1
            continue
        host, include_subdomains = parsed

        # "*://*.host/*" covers host and all subdomains, which is exactly
        # what a hostname-anchored "||host^" rule matches. A plain host is
        # exact in WebExtension patterns, so it becomes left-anchored rules
        # that only match that host, one per scheme covered by "*://".
        if include_subdomains:
            patterns = [f"@@||{host}^"]
        else:
            patterns = [f"@@|https://{host}^", f"@@|http://{host}^"]

        # "$domain=host" matches host and its subdomains, so the top-level
        # pattern's host is used as-is (leading "*." already stripped).
        top_level = r.get("topLevelUrlPattern")
        top_parsed = _webext_host(top_level) if top_level else None
        suffix = f"$domain={top_parsed[0]}" if top_parsed else ""

        for pattern in patterns:
            rule = pattern + suffix
            if rule in seen:
                continue
            seen.add(rule)
            rules.append(rule)
            if suffix:
                per_site_count += 1
            else:
                global_count += 1

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    output_path = os.path.join(output_dir, "webcompat-exceptions.txt")
    with open(output_path, "w") as f:
        f.write("[Adblock Plus 2.0]\n")
        f.write("! Title: Webcompat URL Classifier Exceptions\n")
        f.write(f"! Last modified: {now}\n")
        f.write("\n")
        f.write("! --- Exception rules ---\n")
        for rule in rules:
            f.write(rule + "\n")

    summary = (
        f"  Filter kept {len(filtered)} of {len(records)} records; "
        f"generated {len(rules)} exception rules "
        f"({global_count} global, {per_site_count} per-site)"
    )
    if skipped:
        summary += f"; {skipped} skipped (unparseable urlPattern)"
    print(summary)
    return output_path


TRANSFORMS = {
    "disconnect_to_abp": disconnect_to_abp,
    "filter_webcompat_exceptions": filter_webcompat_exceptions,
}
