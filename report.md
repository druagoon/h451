# h451 Build Report

- Default upstream source: `metacubex`
- Aggregate artifact SHA256: `41a197119922f0d96d1afd9009732ac83d90e9519d205232faaa2b24310a2845`

## Sources

| Source | SHA256 |
| --- | --- |
| `217heidai` | `3f567d039478cfc9...` |
| `forecho_broker` | `a2c0339da0f8c4fe...` |
| `metacubex` | `4bcc438ebd2a3508...` |

## Rulesets

| Ruleset | Policy | Total IR | Geosite | Quantumult X | QX Skipped Regex |
| --- | --- | ---: | ---: | ---: | ---: |
| `category-telemetry` | `Privacy` | 241 | 241 | 241 | 0 |
| `category-ads-all` | `Advertising` | 6844 | 6844 | 6843 | 1 |
| `private` | `DIRECT` | 136 | 136 | 135 | 1 |
| `category-porn` | `Porn` | 6673 | 6673 | 6532 | 141 |
| `apple-intelligence` | `AppleProxy` | 5 | 5 | 5 | 0 |
| `apple` | `Apple` | 1668 | 1668 | 1668 | 0 |
| `apple@cn` | `China` | - | - | 304 | 0 |
| `download` | `Download` | 50 | 50 | 50 | 0 |
| `twitch` | `Streaming` | 35 | 35 | 35 | 0 |
| `youtube` | `Streaming` | 179 | 179 | 179 | 0 |
| `tiktok` | `TikTok` | 40 | 40 | 40 | 0 |
| `game` | `Game` | 17 | 17 | 17 | 0 |
| `anthropic` | `AI` | 21 | 21 | 21 | 0 |
| `openai` | `AI` | 30 | 30 | 29 | 1 |
| `category-ai-!cn` | `AI` | 242 | 242 | 241 | 1 |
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
| `onedrive` | `OneDrive` | 19 | 19 | 19 | 0 |
| `microsoft` | `Microsoft` | 713 | 713 | 713 | 0 |
| `google` | `Google` | 970 | 970 | 968 | 2 |
| `cn` | `China` | 110178 | 110178 | 110178 | 0 |

## Skipped Non-Domain External Rules

- `forecho_broker`: IP-CIDR: 64

## Skipped Regex Rules in Quantumult X

- `amazon` (3): `.+\.awsdns-[0-9][0-9]\.(co\.uk|com|net|org)$`, `.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$`, `.+\.awsdns-cn-[0-9][a-e0-9]\.cn$`
- `broker` (2): `(^|\.)futu[0-9]+\.com$`, `(^|\.)laohu[0-9]+\.com$`
- `category-ads-all` (1): `^speed\.(coe|open)\.ad\.[a-z]{2,6}\.prod\.hosts\.ooklaserver\.net$`
- `category-ai-!cn` (1): `^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$`
- `category-porn` (141): `(^|\.)13mei[5-7]\.buzz$`, `(^|\.)18j[efg]\.life$`, `(^|\.)18jmttios[0-9]{2}\.com$` (and 138 more)
- `futu` (1): `(^|\.)futu[0-9]+\.com$`
- `google` (2): `^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$`, `^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.xn--ngstr-lra8j\.com$`
- `itiger` (1): `(^|\.)laohu[0-9]+\.com$`
- `openai` (1): `^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$`
- `private` (1): `^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`
