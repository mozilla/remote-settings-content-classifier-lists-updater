# remote-settings-content-classifier-lists-updater

A CLI tool to deploy filter lists to Mozilla Remote Settings for the Content Classifier.

## Usage

```bash
rs-cc-lists-updater -c config/dev.yaml -t <auth-token>
```

### Options

| Flag                 | Description                                              |
| -------------------- | -------------------------------------------------------- |
| `-c`, `--config`     | Path to YAML config file (default: `config.yaml`)        |
| `-t`, `--auth-token` | Bearer auth token (or set `AUTHORIZATION` env var)       |
| `--dry-run`          | Print what would be done without making any requests     |
| `--clear`            | Delete all records from the collection(s) and exit       |
| `--clear N`          | Delete at most N records from the collection(s) and exit |

## Configuration

Config files live in `config/` (dev, stage, prod). Each defines a Remote Settings target and a list of entries to deploy.

```yaml
remote_settings:
  server_url: "https://remote-settings-dev.allizom.org/v1" # overridden by the SERVER env var
  bucket: "main-workspace"
  collection: "content-classifier-lists" # default collection (optional if per-list)
  auto_approve: true # auto-approve changes (default: false)

lists:
  - name: "easylist"
    type: abp_records
    url: "https://easylist.to/easylist/easylist.txt"
    collection: "easylist-rules" # optional per-list collection override
    max_rules: 10000 # optional limit on number of rules
```

### List types

| Type                   | Description                                                                                                                                                                                                                                   |
| ---------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `abp`                  | Downloads an ABP filter list and uploads it as a single attachment to one record                                                                                                                                                              |
| `abp_records`          | Downloads an ABP filter list, parses individual rules, and creates one record per rule with diff-based updates                                                                                                                                |
| `disconnect`           | Downloads source JSON files, transforms to ABP format via `disconnect_to_abp`, and uploads as a single attachment. The `entitylist` source is optional, so lists that ship only a blocklist (e.g. harmful-addon-protection) use this type too |
| `disconnect_records`   | Same as `disconnect` but creates one record per rule with diff-based updates                                                                                                                                                                  |
| `webcompat_exceptions` | Downloads url-classifier-exceptions records, filters via `filter_webcompat_exceptions`, and uploads the resulting ABP exception rules as a single attachment                                                                                  |

### Webcompat exceptions transform options

For `webcompat_exceptions`, `transform_options` accepts a single `filter_rule` block describing which source records to include:

- `filter_rule.filter_expression` _(required)_: string — only records whose `filter_expression` field equals this value are kept. Records lacking the field are excluded.
- `filter_rule.categories`: optional string or list of category tiers to include (`baseline`, `convenience`, or both). If omitted, entries from all tiers are kept.

Each kept record is converted to ABP exception rules:

- `urlPattern` with a `*.` subdomain wildcard (`*://*.host/*`) → `@@||host^`, which matches the host and all of its subdomains, exactly like the source pattern.
- `urlPattern` with a plain host (`*://host/*`) matches only that host, so it becomes the left-anchored rules `@@|https://host^` and `@@|http://host^` rather than widening to subdomains.
- Records whose `urlPattern` can't be reduced to a host (e.g. `<all_urls>`, `scheme://*/...`) are skipped.
- `topLevelUrlPattern` (if present) → `$domain=top-host` (leading `*.` stripped, since `$domain=` already covers subdomains), scoping the exemption to that top-level page.

```yaml
- name: "webcompat-exceptions-baseline"
  type: webcompat_exceptions
  collection: "content-classifier-list-webcompat"
  sources:
    - key: "records"
      url: "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/url-classifier-exceptions/records"
  transform: "filter_webcompat_exceptions"
  transform_options:
    filter_rule:
      filter_expression: 'env.version|versionCompare("142.0a1") >= 0'
      categories: baseline
```

### Disconnect transform options

For `disconnect` and `disconnect_records`, `transform_options` accepts:

- `categories`: list of Disconnect category names to include. The listed categories are unioned. If omitted, all categories are included.
- `intersect_categories`: list of Disconnect category names whose union is intersected with the `categories` union. Use this to restrict the result to domains that also belong to one of the intersected categories — e.g. `union(Advertising, Analytics, Social, Content) ∩ union(FingerprintingInvasive)`.
- `title`: ABP header title for the generated list (default `Disconnect Tracking Protection`). The uploaded attachment's filename is derived from a slug of this title.
- `test_lists`: list of shavar list names (e.g. `ads-track-digest256`). For each name, the output gets `||<name>.dummytracker.org^` and `||nightly-<name>.dummytracker.org^` in a separate `Test domains` section. Firefox tests load these hosts and expect them blocked, matching the test domains shavar adds to its lists. These rules ignore `categories` and `intersect_categories` and carry no entity exclusions.

```yaml
transform_options:
  categories:
    - Advertising
    - Analytics
    - Social
    - Content
  intersect_categories:
    - FingerprintingInvasive
```

The `entitylist` source is optional. Lists that share the Disconnect JSON shape but ship only a blocklist (e.g. harmful-addon-protection) omit it; each domain then becomes a plain `||domain^` rule with no same-entity exclusions:

```yaml
- name: "harmful-addon"
  type: disconnect
  sources:
    - key: "blocklist"
      url: "https://raw.githubusercontent.com/mozilla-services/shavar-prod-lists/refs/heads/master/harmful-addon-protection-blacklist.json"
  transform: "disconnect_to_abp"
  transform_options:
    categories:
      - HarmfulAddonDomain
    title: "Harmful Addon Protection"
```

### Per-rule record types (`abp_records`, `disconnect_records`)

These types use deterministic UUID v5 record IDs derived from the rule content. On each run, the tool diffs the current rules against existing records and only creates new rules or deletes removed ones. This avoids re-uploading unchanged rules.

Optional fields:

- `collection`: override the default collection (supports one-list-one-collection model)
- `max_rules`: limit the maximum number of rules uploaded

## Project structure

```
config/
  dev.yaml            # Dev environment config
  stage.yaml          # Stage environment config
  prod.yaml           # Production environment config
src/rs_cc_lists_updater/
  __main__.py          # CLI entry point
  config.py            # YAML config loading and validation
  processors.py        # Processors for each list type
  rs.py                # Remote Settings API wrapper (kinto_http)
  abp_parser.py        # ABP filter list parser and deterministic ID generation
  diff.py              # Diff logic for per-rule records
  transform.py         # Transform functions (disconnect_to_abp, filter_webcompat_exceptions)
  utils.py             # Utilities (file download)
```
