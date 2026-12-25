# h451 Build Report

- Default domain upstream source: `metacubex`
- Default IP upstream source: `metacubex_geoip`
- Aggregate artifact SHA256: `86265f1966ba2b952b16c63305e0deb91a25943d82f46b58c3b58d43fc1a5c91`

## Sources

| Source | SHA256 |
| --- | --- |
| `217heidai` | `d91e2c247f9ec0c6...` |
| `forecho_broker` | `a2c0339da0f8c4fe...` |
| `metacubex` | `d2102ff074f10e8e...` |
| `metacubex_geoip` | `ee2eef2e340ee287...` |

## Domain Rulesets

| Ruleset | Policy | Total IR | Geosite | Quantumult X | QX Skipped Regex |
| --- | --- | ---: | ---: | ---: | ---: |
| `category-telemetry` | `Privacy` | 243 | 243 | 243 | 0 |
| `category-ads-all` | `Advertising` | 6861 | 6861 | 6860 | 1 |
| `private` | `DIRECT` | 136 | 136 | 135 | 1 |
| `category-porn` | `Porn` | 6673 | 6673 | 6532 | 141 |
| `apple-intelligence` | `AppleProxy` | 5 | 5 | 5 | 0 |
| `apple` | `Apple` | 1668 | 1668 | 1668 | 0 |
| `apple@cn` | `China` | - | - | 304 | 0 |
| `download` | `Download` | 56 | 56 | 56 | 0 |
| `twitch` | `Streaming` | 35 | 35 | 35 | 0 |
| `youtube` | `Streaming` | 179 | 179 | 179 | 0 |
| `tiktok` | `TikTok` | 40 | 40 | 40 | 0 |
| `game` | `Game` | 17 | 17 | 17 | 0 |
| `anthropic` | `AI` | 21 | 21 | 21 | 0 |
| `openai` | `AI` | 30 | 30 | 29 | 1 |
| `category-ai-!cn` | `AI` | 254 | 254 | 253 | 1 |
| `github` | `GitHub` | 64 | 64 | 64 | 0 |
| `telegram` | `Telegram` | 21 | 21 | 21 | 0 |
| `twitter` | `Twitter` | 24 | 24 | 24 | 0 |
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
| `microsoft` | `Microsoft` | 713 | 713 | 713 | 0 |
| `google` | `Google` | 971 | 971 | 969 | 2 |
| `cn` | `China` | 108633 | 108633 | - | 0 |
| `cn-lite` | `China` | 6859 | - | 6856 | 3 |

## IP Rulesets

| Ruleset | Policy | Total IR | GeoIP | Quantumult X | GeoIP Skipped ASN |
| --- | --- | ---: | ---: | ---: | ---: |
| `private` | `DIRECT` | 28 | 28 | 28 | 0 |
| `telegram` | `Telegram` | 12 | 12 | 12 | 0 |
| `twitter` | `Twitter` | 20 | 20 | 20 | 0 |
| `google` | `Google` | 6698 | 6698 | 6698 | 0 |
| `broker` | `Broker` | 64 | 64 | 64 | 0 |
| `cn` | `China` | 5404 | 5404 | - | 0 |
| `hk` | `HK` | 16210 | 16210 | - | 0 |
| `tw` | `TW` | 4947 | 4947 | - | 0 |
| `sg` | `SG` | 18013 | 18013 | - | 0 |
| `jp` | `JP` | 18513 | 18513 | - | 0 |
| `ru` | `HK` | 25537 | 25537 | - | 0 |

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
- `google` (2): `^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$`, `^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.xn--ngstr-lra8j\.com$`
- `itiger` (1): `(^|\.)laohu[0-9]+\.com$`
- `openai` (1): `^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$`
- `private` (1): `^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`
