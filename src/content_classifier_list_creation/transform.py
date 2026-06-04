"""Transform functions for converting list formats before upload."""

import json
import os
from datetime import datetime, timezone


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
    """Convert Disconnect blocklist + entitylist JSON to AdBlock Plus format.

    Args:
        sources: dict mapping key -> local file path.
            "blocklist": path to block list file
            "entitylist": path to entity list file
        output_dir: directory to write the output file.
        options: dict with optional keys:
            "categories": list of category names to include (e.g. ["Advertising", "Analytics"]).
                If not specified, all categories are included. The listed categories are unioned.
            "intersect_categories": list of category names whose union is intersected with the
                main "categories" union. Use this to express e.g. union(Advertising, Analytics,
                Social, Content) ∩ union(FingerprintingInvasive).

    Returns:
        Path to the produced ABP-format text file.
    """
    options = options or {}

    for key in ("blocklist", "entitylist"):
        if key not in sources:
            raise ValueError(f"disconnect_to_abp: missing required source '{key}'")

    with open(sources["blocklist"]) as f:
        blacklist = json.load(f)
    with open(sources["entitylist"]) as f:
        entitylist = json.load(f)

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
    # blocking rules instead of emitting separate exception rules.
    resource_to_properties = {}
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
    # avoiding the need for separate exception rules.
    blocking_rules = []
    for domain in sorted(blocking_domains):
        props = resource_to_properties.get(domain)
        if props:
            exclusions = "|".join(f"~{p}" for p in sorted(props))
            blocking_rules.append(f"||{domain}^$domain={exclusions}")
        else:
            blocking_rules.append(f"||{domain}^")

    # Write ABP-format output
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    output_path = os.path.join(output_dir, "disconnect-tracking-protection.txt")

    with open(output_path, "w") as f:
        f.write("[Adblock Plus 2.0]\n")
        f.write("! Title: Disconnect Tracking Protection\n")
        f.write(f"! Last modified: {now}\n")
        f.write("\n")
        f.write("! --- Blocking rules ---\n")
        for rule in blocking_rules:
            f.write(rule + "\n")

    print(f"  Transform produced {len(blocking_rules)} blocking rules")
    return output_path


def filter_webcompat_exceptions(sources, output_dir, options=None):
    """Filter a url-classifier-exceptions Remote Settings response.

    Reads the JSON returned by /buckets/main/collections/url-classifier-exceptions/records
    (a {"data": [...]} envelope), keeps only entries whose "filter_expression"
    field equals the configured value, and writes the result as JSON.

    Args:
        sources: dict mapping key -> local file path.
            "records": path to the records JSON file.
        output_dir: directory to write the output file.
        options: dict with:
            "filter_expression": required string — keep records whose
                filter_expression field equals this exactly. Records lacking
                the field are excluded.

    Returns:
        Path to the produced JSON file.
    """
    options = options or {}
    filter_expression = options.get("filter_expression")
    if not filter_expression:
        raise ValueError(
            "filter_webcompat_exceptions: missing 'filter_expression' option"
        )

    if "records" not in sources:
        raise ValueError(
            "filter_webcompat_exceptions: missing required source 'records'"
        )

    with open(sources["records"]) as f:
        payload = json.load(f)

    records = payload.get("data", [])
    filtered = [r for r in records if r.get("filter_expression") == filter_expression]

    output_path = os.path.join(output_dir, "webcompat-exceptions.json")
    with open(output_path, "w") as f:
        json.dump({"data": filtered}, f, indent=2)

    print(f"  Filter kept {len(filtered)} of {len(records)} records")
    return output_path


TRANSFORMS = {
    "disconnect_to_abp": disconnect_to_abp,
    "filter_webcompat_exceptions": filter_webcompat_exceptions,
}
