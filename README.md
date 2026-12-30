# EldenVPN fresh subscription (GitHub Actions + secret Gist)

Every 20 minutes GitHub Actions runs `update.py`:

1. logs in to the EldenVPN panel with the repo secrets
2. fetches `/api/servers` and `/api/server-config` for every server
3. builds fresh share links + native Sing-box configs
4. updates a secret Gist (unlisted; anyone with the raw URL can read it)

## Files produced

| File | Use |
| --- | --- |
| `v2ray-plain.txt` | v2rayN / Hiddify / NekoBox / Karing subscription (base64, no fragmentation) |
| `v2ray-fragment.txt` | same, with `fm=` TLS-hello fragmentation |
| `v2ray-both.txt` | both variants |
| `links-plain.txt` / `links-fragment.txt` | raw links, one per line |
| `singbox-config.json` | native Sing-box 1.14 profile (selector + urltest + 39 compatible servers) |
| `singbox-config-fragment.json` | same with `tls.fragment: true` |

Sing-box 1.14 doesn't support XHTTP or VLESS-Encryption (`mlkem...`) servers, so the
Sing-box configs contain only the compatible VLESS TCP/Reality, plain VLESS and
Shadowsocks servers from the list.


## FlClash profile

`flclash.yaml` is a Clash/Concord profile built from the live panel:

- non-VIP servers only, names prefixed with country flags
- `🚀 Proxy` selector (default `⚡ Auto (Lowest Latency)`)
- `⚡ Auto (Lowest Latency)` — url-test over all servers, 180 s, 25 ms tolerance
- `🎮 Gaming (Smart)` — Concord `smart` group over all servers
- one `select` group per country (🇦🇹 Austria, 🇫🇮 Finland, 🇫🇷 France, 🇩🇪 Germany,
  🇮🇹 Italy, 🇱🇺 Luxembourg, 🇳🇱 Netherlands, 🇪🇸 Spain, 🇺🇦 Ukraine,
  🇬🇧 United Kingdom, 🇺🇸 United States)
- `mode: rule`: LAN/private and `.ir` direct, game domains → `🎮 Gaming (Smart)`,
  everything else → `🚀 Proxy`
- fragmentation is not representable in Clash profiles, so FlClash uses the normal
  links (xhttp/reality/utls/encryption preserved)

## Secrets

Repository secrets: `ELDENVPN_USER`, `ELDENVPN_PASS`, `ELDENVPN_DEVICE_ID`,
`GIST_ID`, `GIST_TOKEN` (GitHub token with `gist` scope).

## Subscription URLs

See the secret Gist raw URLs:
`https://gist.githubusercontent.com/<user>/<GIST_ID>/raw/v2ray-fragment.txt` etc.
