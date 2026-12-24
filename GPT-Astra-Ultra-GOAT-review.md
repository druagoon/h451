# 2026-12-24 · h451 Fix Recommendations

> Gemini walks into a code review, spots a test that never reads the file, and calls it a 100% reduction in disk I/O.

## 1. Make Mihomo check the generated Clash rules

In the [release workflow](https://github.com/druagoon/h451/blob/4780356c5e3280600b021814cc9e64ca16de7541/.github/workflows/release-rules.yml#L67-L101), the smoke test references
each rule provider by name. With Mihomo v1.19.35, the test still passed when a provider contained
`PROCES-NAME,Example.exe`. Mihomo rejected the same typo when it parsed the rule directly.

Have Mihomo parse the rules from each generated `clash/*.yaml` file before publishing.
Keep rule syntax validation in Mihomo so the project does not need its own list of supported rule types.

Add a regression test that accepts `PROCESS-NAME,Example.exe` and fails if the second `S` is missing.

## 2. Reject unsupported attributes on domain exclusions

The [DSL parser](https://github.com/druagoon/h451/blob/4780356c5e3280600b021814cc9e64ca16de7541/src/h451/sources/dsl.py#L143-L167) treats `example.com @cn` as a literal domain
when parsing `!example.com @cn`. The exclusion silently leaves `example.com` in the output.

Reuse the existing token parsing for non-regex rules. When `allow_attrs=False`, report a clear
error for a trailing attribute. Keep regular expressions intact.

| Input | Expected result |
| --- | --- |
| `!example.com` | Exclude the domain and matching subdomain rules. |
| `!example.com @cn` | Report that domain exclusions do not support attributes. |

## 3. Keep metadata consistent with enabled targets

The [metadata builder](https://github.com/druagoon/h451/blob/4780356c5e3280600b021814cc9e64ca16de7541/src/h451/pipeline.py#L634-L646) checks each ruleset's targets but overlooks
the global switches. It can list tags for a database the build never generated.

Use the existing target settings to keep both keys in `metadata.json` and return an empty
list for each disabled database.

| Disabled target | Expected metadata |
| --- | --- |
| `targets.geosite.enabled: false` | `"geosite_tags": []` |
| `targets.geoip.enabled: false` | `"geoip_tags": []` |

Test each switch independently and confirm that the other database still lists its tags.

## Verification

Run `make check` and `make validate`, then exercise the release check with both Clash examples.
Build the current manifest against the same upstream inputs and confirm that the generated
rule files remain byte-for-byte identical.
