# h451 Build Report

- Default domain upstream source: `metacubex`
- Default IP upstream source: `metacubex_geoip`
- Aggregate artifact SHA256: `e2b3a86bdd5d4649bf8745d4b1ee9bfd16a1553529c5ed27982679a6b43e0b62`

## Sources

| Source | SHA256 |
| --- | --- |
| `217heidai` | `10c62bf487e3fbd9...` |
| `forecho_broker` | `a2c0339da0f8c4fe...` |
| `metacubex` | `5a8c5a5733c9589b...` |
| `metacubex_geoip` | `3886f20a9b8bc0f3...` |

## Domain Rulesets

| Ruleset | Policy | Total IR | Geosite | Quantumult X | QX Skipped Regex |
| --- | --- | ---: | ---: | ---: | ---: |
| `category-telemetry` | `Privacy` | 266 | 266 | 266 | 0 |
| `category-ads-all` | `Advertising` | 4455 | 4455 | 4454 | 1 |
| `private` | `DIRECT` | 136 | 136 | 135 | 1 |
| `category-porn` | `Porn` | 6674 | 6674 | 6533 | 141 |
| `apple-intelligence` | `AppleProxy` | 5 | 5 | 5 | 0 |
| `apple` | `Apple` | 1669 | 1669 | 1669 | 0 |
| `apple@cn` | `China` | - | - | 305 | 0 |
| `download` | `Download` | 56 | 56 | 56 | 0 |
| `twitch` | `Streaming` | 35 | 35 | 35 | 0 |
| `youtube` | `Streaming` | 194 | 194 | 194 | 0 |
| `tiktok` | `TikTok` | 44 | 44 | 44 | 0 |
| `game` | `Game` | 17 | 17 | 17 | 0 |
| `anthropic` | `AI` | 21 | 21 | 21 | 0 |
| `openai` | `AI` | 30 | 30 | 29 | 1 |
| `category-ai-!cn` | `AI` | 258 | 258 | 257 | 1 |
| `github` | `GitHub` | 45 | 45 | 44 | 1 |
| `telegram` | `Telegram` | 22 | 22 | 22 | 0 |
| `twitter` | `Twitter` | 26 | 26 | 26 | 0 |
| `ebay` | `eBay` | 364 | 364 | 364 | 0 |
| `ebay@cn` | `China` | - | - | 37 | 0 |
| `paypal` | `PayPal` | 245 | 245 | 245 | 0 |
| `paypal@cn` | `China` | - | - | 12 | 0 |
| `ifast` | `iFAST` | 19 | 19 | 19 | 0 |
| `ocbc` | `OCBC` | 1 | 1 | 1 | 0 |
| `wise` | `Wise` | 2 | 2 | 2 | 0 |
| `bank` | `Bank` | 22 | 22 | 22 | 0 |
| `chief` | `Chief` | 14 | 14 | 14 | 0 |
| `futu` | `Futu` | 23 | 23 | 22 | 1 |
| `ibkr` | `IBKR` | 26 | 26 | 26 | 0 |
| `itiger` | `iTiger` | 18 | 18 | 17 | 1 |
| `broker` | `Broker` | 163 | 163 | 161 | 2 |
| `amazon` | `Amazon` | 240 | 240 | 237 | 3 |
| `onedrive` | `OneDrive` | 11 | 11 | 11 | 0 |
| `microsoft` | `Microsoft` | 715 | 715 | 714 | 1 |
| `google` | `Google` | 988 | 988 | 986 | 2 |
| `cn` | `China` | 108695 | 108695 | - | 0 |
| `cn-lite` | `China` | 6991 | - | 6988 | 3 |

## IP Rulesets

| Ruleset | Policy | Total IR | GeoIP | Quantumult X | GeoIP Skipped ASN |
| --- | --- | ---: | ---: | ---: | ---: |
| `private` | `DIRECT` | 28 | 28 | 28 | 0 |
| `telegram` | `Telegram` | 12 | 12 | 12 | 0 |
| `twitter` | `Twitter` | 20 | 20 | 20 | 0 |
| `google` | `Google` | 6733 | 6733 | 6733 | 0 |
| `broker` | `Broker` | 64 | 64 | 64 | 0 |
| `cn` | `China` | 5407 | 5407 | - | 0 |
| `hk` | `HK` | 16186 | 16186 | - | 0 |
| `tw` | `TW` | 4956 | 4956 | - | 0 |
| `sg` | `SG` | 18003 | 18003 | - | 0 |
| `jp` | `JP` | 18553 | 18553 | - | 0 |
| `ru` | `HK` | 25476 | 25476 | - | 0 |

## Clash Extras

| Ruleset | Rules | Output |
| --- | ---: | --- |
| `game` | 3 | `clash/game.yaml` |
| `download` | 5 | `clash/download.yaml` |

## Skipped Regex Rules in Quantumult X

- `amazon` (3): `.+\.awsdns-[0-9][0-9]\.(co\.uk|com|net|org)$`, `.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$`, `.+\.awsdns-cn-[0-9][a-e0-9]\.cn$`
- `broker` (2): `(^|\.)futu[0-9]+\.com$`, `(^|\.)laohu[0-9]+\.com$`
- `category-ads-all` (1): `^speed\.(coe|open)\.ad\.[a-z]{2,6}\.prod\.hosts\.ooklaserver\.net$`
- `category-ai-!cn` (1): `^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$`
- `category-porn` (141): `(^|\.)13mei[5-7]\.buzz$`, `(^|\.)18j[efg]\.life$`, `(^|\.)18jmttios[0-9]{2}\.com$` (and 138 more)
- `cn-lite` (3): `.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$`, `.+\.awsdns-cn-[0-9][a-e0-9]\.cn$`, `^.+-mihayo\.akamaized\.net$`
- `futu` (1): `(^|\.)futu[0-9]+\.com$`
- `github` (1): `^productionresultssa\d+\.blob\.core\.windows\.net$`
- `google` (2): `^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$`, `^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.xn--ngstr-lra8j\.com$`
- `itiger` (1): `(^|\.)laohu[0-9]+\.com$`
- `microsoft` (1): `^productionresultssa\d+\.blob\.core\.windows\.net$`
- `openai` (1): `^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$`
- `private` (1): `^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`
