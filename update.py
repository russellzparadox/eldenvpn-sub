#!/usr/bin/env python3
"""Fetch EldenVPN server configs and publish fresh v2rayN/Sing-box subscriptions."""
import base64
import concurrent.futures
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API_BASES = [
    "https://app.eldenvpn.net",
    "https://app2.skytunnel.ir",
    "https://app3.eldenvpn.xyz",
]
UA = "Mozilla/5.0 (X11; Linux x86_64) EldenVPN-Update/1.0"
FETCH_CONCURRENCY = 12
SM_FRAG_PRESET = os.environ.get("FRAGMENT_PRESET", "tlshello:3-8:1-3")

# ---------- link building ----------

def fragment_finalmask(preset):
    parts = str(preset).split(":")
    lengths = [x.strip() for x in (parts[1] if len(parts) > 1 else "3-8").split(",") if x.strip()]
    delays = [x.strip() for x in (parts[2] if len(parts) > 2 else "1-3").split(",") if x.strip()]
    return {"tcp": [{"type": "fragment", "settings": {
        "packets": "tlshello", "lengths": lengths or ["3-8"], "delays": delays or ["1-3"], "maxSplit": "0",
    }}]}

def q_add(params, key, val):
    if val is not None and val != "":
        params.append((key, str(val)))

def encode_query(params):
    return urllib.parse.urlencode(params, quote_via=urllib.parse.quote, safe="").replace("+", "%20")

def stream_query(ss, params):
    ss = ss or {}
    network = ss.get("network") or "tcp"
    if network == "raw":
        network = "tcp"
    q_add(params, "type", network)
    security = ss.get("security") or "none"
    q_add(params, "security", security)
    if network in ("tcp", "raw"):
        hc = ((ss.get("tcpSettings") or ss.get("rawSettings") or {}).get("header") or {})
        ht = hc.get("type")
        if ht:
            q_add(params, "headerType", ht)
            req = hc.get("request") or {}
            if req.get("path"):
                p = req["path"]
                q_add(params, "path", ",".join(p) if isinstance(p, list) else p)
            host = (req.get("headers") or {}).get("Host")
            if host:
                q_add(params, "host", ",".join(host) if isinstance(host, list) else host)
    elif network == "ws":
        w = ss.get("wsSettings") or {}
        q_add(params, "path", w.get("path"))
        q_add(params, "host", w.get("host") or ((w.get("headers") or {}).get("Host")))
    elif network == "grpc":
        g = ss.get("grpcSettings") or {}
        q_add(params, "mode", "multi" if g.get("multiMode") else "gun")
        q_add(params, "serviceName", g.get("serviceName"))
        q_add(params, "authority", g.get("authority"))
    elif network == "httpupgrade":
        h = ss.get("httpupgradeSettings") or {}
        q_add(params, "host", h.get("host"))
        q_add(params, "path", h.get("path"))
    elif network == "xhttp":
        x = ss.get("xhttpSettings") or ss.get("splithttpSettings") or {}
        q_add(params, "host", x.get("host"))
        q_add(params, "path", x.get("path"))
        q_add(params, "mode", x.get("mode"))
        if x.get("extra") is not None:
            q_add(params, "extra", json.dumps(x["extra"], separators=(",", ":"), ensure_ascii=False))
    if security == "tls":
        t = ss.get("tlsSettings") or {}
        q_add(params, "fp", t.get("fingerprint"))
        q_add(params, "sni", t.get("serverName"))
        alpn = t.get("alpn")
        if alpn:
            q_add(params, "alpn", ",".join(alpn) if isinstance(alpn, list) else alpn)
        q_add(params, "ech", t.get("echConfigList"))
        q_add(params, "pcs", t.get("pinnedPeerCertSha256"))
        q_add(params, "vcn", t.get("verifyPeerCertByName"))
    elif security == "reality":
        r = ss.get("realitySettings") or {}
        q_add(params, "fp", r.get("fingerprint"))
        q_add(params, "sni", r.get("serverName"))
        q_add(params, "pbk", r.get("publicKey") or r.get("password"))
        q_add(params, "sid", r.get("shortId"))
        q_add(params, "pqv", r.get("mldsa65Verify"))
        q_add(params, "spx", r.get("spiderX"))
    fm = ss.get("finalMask")
    if fm is not None:
        q_add(params, "fm", json.dumps(fm, separators=(",", ":"), ensure_ascii=False))
    return params

def pick_proxy(cfg):
    proxies = [o for o in (cfg.get("outbounds") or []) if (o.get("protocol") or "").lower() in ("vless", "shadowsocks", "vmess", "trojan")]
    for o in proxies:
        if (o.get("tag") or "").lower() == "proxy":
            return o
    return proxies[0] if proxies else None

def make_plain_link(cfg, name):
    proxy = pick_proxy(cfg)
    if not proxy:
        raise ValueError("no proxy outbound")
    proto = (proxy.get("protocol") or "").lower()
    ss = proxy.get("streamSettings") or {}
    settings = proxy.get("settings") or {}
    frag = urllib.parse.quote(name, safe="")
    if proto == "vless":
        peer = (settings.get("vnext") or [{}])[0]
        user = (peer.get("users") or [{}])[0]
        uid = urllib.parse.quote(str(user.get("id", "")), safe="")
        params = []
        q_add(params, "flow", user.get("flow"))
        q_add(params, "encryption", user.get("encryption"))
        params = stream_query(ss, params)
        return f"vless://{uid}@{peer.get('address')}:{peer.get('port')}?{encode_query(params)}#{frag}"
    if proto == "shadowsocks":
        peer = (settings.get("servers") or [{}])[0]
        method = peer.get("method", "")
        password = peer.get("password", "")
        cipher = method.lower()
        if cipher in ("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"):
            cred = f"{urllib.parse.quote(method, safe='')}:{urllib.parse.quote(password, safe='')}"
        else:
            cred = base64.b64encode(f"{method}:{password}".encode()).decode()
        return f"ss://{cred}@{peer.get('address')}:{peer.get('port')}#{frag}"
    raise ValueError(f"unsupported protocol {proto}")

def add_fragment(link, fm_json):
    if not link.startswith("vless://"):
        base, sep, frag = link.partition("#")
        nm = urllib.parse.unquote(frag)
        if not nm.endswith(" [frag]"):
            nm += " [frag]"
        return base + sep + urllib.parse.quote(nm, safe="")
    u = urllib.parse.urlsplit(link)
    params = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
    sec = dict(params).get("security", "none")
    if sec in ("tls", "reality"):
        params = [(k, v) for (k, v) in params if k != "fm"]
        params.append(("fm", fm_json))
    q = encode_query(params)
    frag = urllib.parse.unquote(u.fragment) + " [frag]"
    return urllib.parse.urlunsplit(("vless", u.netloc, u.path, q, urllib.parse.quote(frag, safe="")))

# ---------- sing-box config building ----------

def singbox_outbound(link, tag, with_fragment):
    """Convert a vless:// or ss:// link to a sing-box outbound, or None if unsupported."""
    if link.startswith("ss://"):
        raw, _, frag = link[5:].partition("#")
        cred, _, hostport = raw.rpartition("@")
        host, _, port = hostport.rpartition(":")
        if ":" in urllib.parse.unquote(cred):
            method, password = urllib.parse.unquote(cred).split(":", 1)
        else:
            pad = "=" * (-len(cred) % 4)
            method, password = base64.b64decode(cred + pad).decode().split(":", 1)
        return {"type": "shadowsocks", "tag": tag, "server": host, "server_port": int(port), "method": method, "password": password}
    if not link.startswith("vless://"):
        return None
    u = urllib.parse.urlsplit(link)
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    network = q.get("type", "tcp")
    if network == "raw":
        network = "tcp"
    if network not in ("tcp", "httpupgrade", "ws", "grpc"):
        return None  # sing-box 1.14 has no xhttp transport
    enc = q.get("encryption", "none")
    if enc not in ("", "none"):
        return None  # VLESS Encryption (mlkem...) not in sing-box
    security = q.get("security", "none")
    if security not in ("none", "tls", "reality"):
        return None
    out = {
        "type": "vless",
        "tag": tag,
        "server": u.hostname,
        "server_port": int(u.port or 443),
        "uuid": urllib.parse.unquote(u.username or ""),
    }
    if q.get("flow"):
        out["flow"] = q["flow"]
    if security in ("tls", "reality"):
        tls = {
            "enabled": True,
            "server_name": q.get("sni") or u.hostname,
            "utls": {"enabled": True, "fingerprint": q.get("fp") or "chrome"},
        }
        if security == "tls":
            if q.get("alpn"):
                tls["alpn"] = q["alpn"].split(",")
        else:
            tls["reality"] = {"enabled": True, "public_key": q.get("pbk", ""), "short_id": q.get("sid", "")}
        if with_fragment and security in ("tls", "reality"):
            tls["fragment"] = True
        out["tls"] = tls
    if network == "httpupgrade":
        out["transport"] = {"type": "httpupgrade", "host": q.get("host", ""), "path": q.get("path", "/")}
    elif network == "ws":
        out["transport"] = {"type": "ws", "path": q.get("path", "/"), "headers": {"Host": q.get("host", "")} if q.get("host") else {}}
    elif network == "grpc":
        out["transport"] = {"type": "grpc", "service_name": q.get("serviceName", "")}
    return out

def display_name(sid, s, frag=False):
    flag = (s.get("flag") or "").strip()
    base = f"{flag} {s.get('name', sid)}".strip()
    if frag:
        base += " [frag]"
    return f"{base} ({sid})"

def _build_singbox(items):
    """items: list of (tag, outbound dict). Returns a complete Sing-box config."""
    tags = [o["tag"] for o in items]
    if not tags:
        return None, 0
    outbounds = [
        {"type": "selector", "tag": "proxy", "outbounds": ["auto"] + tags, "default": "auto"},
        {"type": "urltest", "tag": "auto", "outbounds": tags, "url": "https://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 25},
    ] + [o for _, o in items] + [{"type": "direct", "tag": "direct"}]
    config = {
        "log": {"level": "info"},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "proxy"},
                {"type": "udp", "tag": "dns-direct", "server": "8.8.8.8", "detour": "direct"},
            ],
            "final": "dns-remote",
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}
        ],
        "outbounds": outbounds,
        "route": {"auto_detect_interface": True, "default_domain_resolver": "dns-direct", "final": "proxy"},
    }
    return config, len(tags)

def build_singbox_variants(configs, servers_by_id):
    """Returns {name: (config, count)} for combined / normal-only / fragment-only profiles.

    Only non-VIP, Sing-box-1.14-compatible servers are included. The combined
    profile contains each compatible server as a normal outbound and (when TLS)
    as a [frag] outbound, with an urltest 'auto' group over everything so the
    client keeps the lowest-latency working option.
    """
    normal_items = []
    frag_items = []
    for sid, raw in configs.items():
        s = servers_by_id.get(sid)
        if not s or (s.get("tier") or "standard") == "vip":
            continue
        try:
            cfg = json.loads(raw)
            pl = make_plain_link(cfg, display_name(sid, s, False))
        except Exception:
            continue
        tag_n = display_name(sid, s, False)
        ob_n = singbox_outbound(pl, tag_n, False)
        if not ob_n:
            continue
        normal_items.append((tag_n, ob_n))
        if ob_n.get("tls"):
            tag_f = display_name(sid, s, True)
            # build fragment variant directly from the plain link, then rename tag
            pl_f = add_fragment(pl, "")
            ob_f = singbox_outbound(pl_f, tag_f, True)
            if ob_f:
                frag_items.append((tag_f, ob_f))

    def with_groups(items, groups_spec):
        if not items:
            return None, 0
        tags = [t for t, _ in items]
        extra = []
        for gname, gt in groups_spec:
            if gt:
                extra.append({"type": "urltest", "tag": gname, "outbounds": gt, "url": "https://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 25})
        outbounds = [
            {"type": "selector", "tag": "proxy", "outbounds": ["auto"] + [g for g, _ in groups_spec if _] + tags, "default": "auto"},
            {"type": "urltest", "tag": "auto", "outbounds": tags, "url": "https://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 25},
        ] + extra + [o for _, o in items] + [{"type": "direct", "tag": "direct"}]
        config = {
            "log": {"level": "info"},
            "dns": {
                "servers": [
                    {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "proxy"},
                    {"type": "udp", "tag": "dns-direct", "server": "8.8.8.8", "detour": "direct"},
                ],
                "final": "dns-remote",
                "strategy": "ipv4_only",
            },
            "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
            "outbounds": outbounds,
            "route": {"auto_detect_interface": True, "default_domain_resolver": "dns-direct", "final": "proxy"},
        }
        return config, len(tags)

    normal_tags = [t for t, _ in normal_items]
    frag_tags = [t for t, _ in frag_items]
    combined = normal_items + frag_items
    both_cfg, both_n = with_groups(combined, [("auto-normal", normal_tags), ("auto-frag", frag_tags)])
    normal_cfg, normal_n = with_groups(normal_items, [])
    frag_only = frag_items + [it for it in normal_items if it[1].get("tls") is None]
    frag_cfg, frag_n = with_groups(frag_only, [])
    return {
        "singbox-config.json": (both_cfg, both_n),
        "singbox-config-normal.json": (normal_cfg, normal_n),
        "singbox-config-fragment.json": (frag_cfg, frag_n),
    }

# ---------- FlClash / Clash (Concord core) profile ----------

FLAG_COUNTRY = {
    "🇺🇸": "United States", "🇩🇪": "Germany", "🇫🇮": "Finland", "🇦🇹": "Austria",
    "🇫🇷": "France", "🇬🇧": "United Kingdom", "🇮🇹": "Italy", "🇳🇱": "Netherlands",
    "🇪🇸": "Spain", "🇺🇦": "Ukraine", "🇱🇺": "Luxembourg", "🇨🇭": "Switzerland",
    "🇸🇪": "Sweden", "🇵🇱": "Poland", "🇨🇿": "Czechia", "🇷🇴": "Romania",
    "🇲🇩": "Moldova", "🇹🇷": "Turkey", "🇱🇹": "Lithuania", "🇱🇻": "Latvia",
    "🇪🇪": "Estonia", "🇧🇪": "Belgium", "🇩🇰": "Denmark", "🇳🇴": "Norway",
    "🇮🇪": "Ireland", "🇵🇹": "Portugal", "🇬🇷": "Greece", "🇧🇬": "Bulgaria",
    "🇭🇺": "Hungary", "🇸🇰": "Slovakia", "🇸🇮": "Slovenia", "🇭🇷": "Croatia",
    "🇷🇸": "Serbia", "🇨🇦": "Canada", "🇯🇵": "Japan", "🇸🇬": "Singapore",
    "🇮🇳": "India", "🇦🇪": "UAE", "🇮🇱": "Israel", "🇷🇺": "Russia",
    "🇰🇿": "Kazakhstan", "🇧🇷": "Brazil", "🇦🇺": "Australia", "🇭🇰": "Hong Kong",
    "🇰🇷": "South Korea", "🇹🇼": "Taiwan", "🇬🇪": "Georgia", "🇦🇲": "Armenia",
    "🇦🇿": "Azerbaijan", "🇮🇷": "Iran", "🇮🇶": "Iraq", "🇴🇲": "Oman",
    "🇶🇦": "Qatar", "🇸🇦": "Saudi Arabia", "🇧🇭": "Bahrain", "🇰🇼": "Kuwait",
    "🇯🇴": "Jordan", "🇱🇧": "Lebanon", "🇪🇬": "Egypt", "🇿🇦": "South Africa",
    "🇦🇷": "Argentina", "🇨🇱": "Chile", "🇲🇽": "Mexico",
}
GAME_DOMAINS = [
    "steampowered.com", "steamcontent.com", "steamstatic.com", "steamcommunity.com",
    "valvesoftware.com", "epicgames.com", "epicgames.dev", "riotgames.com",
    "leagueoflegends.com", "blizzard.com", "battle.net", "ea.com", "origin.com",
    "ubisoft.com", "ubi.com", "playstation.com", "playstation.net", "xboxlive.com",
    "xbox.com", "discord.com", "discord.gg", "discordapp.com", "roblox.com",
    "minecraft.net", "mojang.com", "faceit.com", "esea.net",
]

def _xhttp_opts(x):
    opts = {}
    if not isinstance(x, dict):
        return opts
    if x.get("path"):
        opts["path"] = x["path"]
    if x.get("host"):
        opts["host"] = x["host"]
    if x.get("mode"):
        opts["mode"] = x["mode"]
    if isinstance(x.get("headers"), dict) and x["headers"]:
        opts["headers"] = {str(k): str(v) for k, v in x["headers"].items()}
    extra = x.get("extra") if isinstance(x.get("extra"), dict) else {}
    if extra.get("xPaddingBytes") not in (None, ""):
        opts["x-padding-bytes"] = str(extra["xPaddingBytes"])
    if extra.get("scMaxEachPostBytes") not in (None, ""):
        opts["sc-max-each-post-bytes"] = str(extra["scMaxEachPostBytes"])
    if extra.get("scMinPostsIntervalMs") not in (None, ""):
        opts["sc-min-posts-interval-ms"] = str(extra["scMinPostsIntervalMs"])
    xmux = extra.get("xmux") if isinstance(extra.get("xmux"), dict) else {}
    reuse_map = {
        "maxConcurrency": "max-concurrency",
        "maxConnections": "max-connections",
        "cMaxReuseTimes": "c-max-reuse-times",
        "hMaxReusableSecs": "h-max-reusable-secs",
        "hMaxRequestTimes": "h-max-request-times",
        "hKeepAlivePeriod": "h-keep-alive-period",
    }
    reuse = {}
    for k, v in xmux.items():
        if k in reuse_map and v not in (None, ""):
            try:
                reuse[reuse_map[k]] = int(v) if reuse_map[k] == "h-keep-alive-period" else str(v)
            except Exception:
                reuse[reuse_map[k]] = str(v)
    if reuse:
        opts["reuse-settings"] = reuse
    return opts

def clash_proxy_from_config(cfg, name):
    proxy = pick_proxy(cfg)
    if not proxy:
        return None
    proto = (proxy.get("protocol") or "").lower()
    ss = proxy.get("streamSettings") or {}
    settings = proxy.get("settings") or {}
    if proto == "shadowsocks":
        peer = (settings.get("servers") or [{}])[0]
        return {
            "name": name, "type": "ss", "server": peer.get("address"), "port": int(peer.get("port") or 0),
            "cipher": peer.get("method", ""), "password": peer.get("password", ""), "udp": True,
        }
    if proto != "vless":
        return None
    peer = (settings.get("vnext") or [{}])[0]
    user = (peer.get("users") or [{}])[0]
    out = {
        "name": name, "type": "vless", "server": peer.get("address"), "port": int(peer.get("port") or 0),
        "uuid": user.get("id", ""), "udp": True,
    }
    if user.get("flow"):
        out["flow"] = user["flow"]
    enc = user.get("encryption")
    if enc and enc != "none":
        out["encryption"] = enc
    security = ss.get("security") or "none"
    if security == "reality":
        r = ss.get("realitySettings") or {}
        out["tls"] = True
        out["servername"] = r.get("serverName") or peer.get("address")
        out["client-fingerprint"] = r.get("fingerprint") or "chrome"
        ro = {"public-key": r.get("publicKey") or r.get("password") or "", "short-id": r.get("shortId") or ""}
        ro["support-x25519mlkem768"] = True
        out["reality-opts"] = ro
    elif security == "tls":
        t = ss.get("tlsSettings") or {}
        out["tls"] = True
        out["servername"] = t.get("serverName") or peer.get("address")
        if t.get("fingerprint"):
            out["client-fingerprint"] = t["fingerprint"]
        if t.get("alpn"):
            out["alpn"] = t["alpn"] if isinstance(t["alpn"], list) else [t["alpn"]]
    network = ss.get("network") or "tcp"
    if network in ("raw", "tcp"):
        pass
    elif network == "xhttp":
        out["network"] = "xhttp"
        out["xhttp-opts"] = _xhttp_opts(ss.get("xhttpSettings") or ss.get("splithttpSettings") or {})
        if "host" not in out["xhttp-opts"]:
            out["xhttp-opts"]["host"] = out.get("servername") or ""
    elif network == "httpupgrade":
        h = ss.get("httpupgradeSettings") or {}
        out["network"] = "ws"
        wo = {"path": h.get("path") or "/", "v2ray-http-upgrade": True}
        if h.get("host"):
            wo["headers"] = {"Host": h["host"]}
        out["ws-opts"] = wo
    elif network == "ws":
        w = ss.get("wsSettings") or {}
        out["network"] = "ws"
        wo = {"path": w.get("path") or "/"}
        host = w.get("host") or ((w.get("headers") or {}).get("Host"))
        if host:
            wo["headers"] = {"Host": host}
        out["ws-opts"] = wo
    elif network == "grpc":
        g = ss.get("grpcSettings") or {}
        out["network"] = "grpc"
        out["grpc-opts"] = {"grpc-service-name": g.get("serviceName") or ""}
    else:
        return None
    return out

def _yaml_scalar(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)

def yaml_dump(obj, indent=0):
    sp = " " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = k if isinstance(k, str) and all(c.isalnum() or c in "_-." for c in k) else json.dumps(str(k), ensure_ascii=False)
            if isinstance(v, dict):
                if v:
                    lines.append(f"{sp}{key}:")
                    lines.extend(yaml_dump(v, indent + 2))
                else:
                    lines.append(f"{sp}{key}: {{}}")
            elif isinstance(v, list):
                if v:
                    lines.append(f"{sp}{key}:")
                    lines.extend(yaml_dump(v, indent + 2))
                else:
                    lines.append(f"{sp}{key}: []")
            else:
                lines.append(f"{sp}{key}: {_yaml_scalar(v)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict) and item:
                lines.append(f"{sp}-")
                lines.extend(yaml_dump(item, indent + 2))
            elif isinstance(item, list) and item:
                lines.append(f"{sp}-")
                lines.extend(yaml_dump(item, indent + 2))
            else:
                lines.append(f"{sp}- {_yaml_scalar(item)}")
    return lines

def build_flclash_yaml(configs, servers_by_id):
    proxies = []
    country = {}
    country_order = []
    for sid, raw in configs.items():
        s = servers_by_id.get(sid)
        if not s or (s.get("tier") or "standard") == "vip":
            continue
        name = display_name(sid, s, False)
        try:
            p = clash_proxy_from_config(json.loads(raw), name)
        except Exception:
            p = None
        if not p:
            continue
        proxies.append(p)
        flag = (s.get("flag") or "🌐").strip() or "🌐"
        if flag not in country:
            country[flag] = []
            country_order.append(flag)
        country[flag].append(name)
    if not proxies:
        return None, 0
    all_names = [p["name"] for p in proxies]
    AUTO = "⚡ Auto (Lowest Latency)"
    GAME = "🎮 Gaming (Smart)"
    MAIN = "🚀 Proxy"
    country_groups = []
    country_names = []
    for flag in sorted(country_order, key=lambda f: FLAG_COUNTRY.get(f, f)):
        label = f"{flag} {FLAG_COUNTRY.get(flag, 'Other')}".strip()
        if label in country_names:
            label = f"{label} {len(country_names)}"
        country_names.append(label)
        country_groups.append({"name": label, "type": "select", "proxies": country[flag]})
    groups = [
        {"name": MAIN, "type": "select", "proxies": [AUTO, GAME] + country_names + ["DIRECT"], "default-selected": AUTO},
        {"name": AUTO, "type": "url-test", "url": "http://www.gstatic.com/generate_204", "interval": 180, "tolerance": 25, "lazy": False, "proxies": all_names},
        {"name": GAME, "type": "smart", "url": "http://www.gstatic.com/generate_204", "interval": 180, "tolerance": 25, "lazy": False, "proxies": all_names},
    ] + country_groups
    rules = [
        "DOMAIN-SUFFIX,local,DIRECT",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
        "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,ir,DIRECT",
    ]
    for d in GAME_DOMAINS:
        rules.append(f"DOMAIN-SUFFIX,{d},{GAME}")
    rules.append(f"MATCH,{MAIN}")
    profile = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "profile": {"store-selected": True, "store-fake-ip": True},
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "default-nameserver": ["1.1.1.1", "8.8.8.8"],
            "nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
        },
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": rules,
    }
    return "\n".join(yaml_dump(profile)) + "\n", len(proxies)

# ---------- panel ----------

class PanelClient:
    def __init__(self, username, password, device_id, device_name):
        self.username = username
        self.password = password
        self.device_id = device_id
        self.device_name = device_name
        self.token = None
        self.base = API_BASES[0]

    def _raw(self, path, method="GET", body=None, token=None, timeout=25):
        last = None
        bases = [self.base] + [b for b in API_BASES if b != self.base]
        for i, base in enumerate(bases):
            data = json.dumps(body).encode() if body is not None else None
            headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": UA}
            if token:
                headers["Authorization"] = "Bearer " + token
            req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    text = resp.read().decode("utf-8", "replace")
                    self.base = base
                    return resp.status, (json.loads(text) if text else None)
            except urllib.error.HTTPError as e:
                text = e.read().decode("utf-8", "replace")
                if e.code in (502, 503, 504) and i < len(bases) - 1:
                    last = e
                    continue
                try:
                    parsed = json.loads(text) if text else None
                except Exception:
                    parsed = {"raw": text[:300]}
                return e.code, parsed
            except Exception as e:
                last = e
                if i < len(bases) - 1:
                    continue
                raise
        raise last or RuntimeError("network_error")

    def login(self):
        st, d = self._raw("/api/auth/login", "POST", {
            "username": self.username, "password": self.password,
            "device_id": self.device_id, "device_name": self.device_name,
        })
        if st != 200 or not isinstance(d, dict) or not d.get("access_token"):
            raise RuntimeError(f"login failed: http {st} {str(d)[:160]}")
        self.token = d["access_token"]

    def call(self, path, method="GET", body=None):
        if not self.token:
            self.login()
        for attempt in range(4):
            st, d = self._raw(path, method, body, self.token)
            if st == 401:
                self.login(); continue
            if st == 429:
                time.sleep(8 + attempt * 7); continue
            return st, d
        return st, d

    def fetch_all(self):
        st, d = self.call("/api/servers")
        if st != 200 or not isinstance(d, dict):
            raise RuntimeError(f"servers failed: http {st}")
        servers = d.get("servers") or []
        servers_by_id = {int(s["id"]): s for s in servers if s.get("id") is not None}
        configs = {}
        errors = []
        def one(sid):
            try:
                st2, d2 = self.call("/api/server-config", "POST", {"server_id": sid, "device_id": self.device_id})
                if st2 == 200 and isinstance(d2, dict) and isinstance(d2.get("config"), str) and d2["config"].strip():
                    return sid, d2["config"].strip(), None
                return sid, None, f"http_{st2}"
            except Exception as e:
                return sid, None, str(e)
        with concurrent.futures.ThreadPoolExecutor(max_workers=FETCH_CONCURRENCY) as ex:
            for sid, cfg, err in ex.map(one, list(servers_by_id.keys())):
                if cfg:
                    configs[sid] = cfg
                else:
                    errors.append((sid, err))
        return servers_by_id, configs, errors

# ---------- publishing ----------

def write_dist(dist, files):
    dist.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (dist / name).write_text(content, encoding="utf-8")

def update_gist(gist_id, token, files, description):
    patch = {"description": description, "files": {name: {"content": content} for name, content in files.items()}}
    req = urllib.request.Request(
        f"https://api.github.com/gists/{gist_id}",
        data=json.dumps(patch).encode(),
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": UA,
            "X-GitHub-Api-Version": "2022-11-28",
        },
        method="PATCH",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode())
            return data
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"gist update failed: http {e.code} {e.read(300).decode('utf-8','replace')}")

def main():
    user = os.environ.get("ELDENVPN_USER", "").strip()
    pw = os.environ.get("ELDENVPN_PASS", "")
    device = os.environ.get("ELDENVPN_DEVICE_ID", "").strip()
    if not user or not pw or not device:
        raise SystemExit("ELDENVPN_USER / ELDENVPN_PASS / ELDENVPN_DEVICE_ID required")
    client = PanelClient(user, pw, device, os.environ.get("ELDENVPN_DEVICE_NAME", "GitHub Subscription Updater"))
    servers, configs, errors = client.fetch_all()
    if not configs:
        raise SystemExit(f"no configs fetched; errors={errors[:3]}")

    fm_json = json.dumps(fragment_finalmask(SM_FRAG_PRESET), separators=(",", ":"), ensure_ascii=False)
    standard = {sid: s for sid, s in servers.items() if (s.get("tier") or "standard") != "vip"}
    plain, frag, both = [], [], []
    for sid, raw in configs.items():
        s = standard.get(sid)
        if not s:
            continue
        name = display_name(sid, s, False)
        try:
            pl = make_plain_link(json.loads(raw), name)
        except Exception as e:
            errors.append((sid, str(e)))
            continue
        fl = add_fragment(pl, fm_json)
        plain.append(pl); frag.append(fl); both.extend([pl, fl])

    def b64(lines):
        return base64.b64encode(("\n".join(lines) + "\n").encode("utf-8")).decode() + "\n"

    sb = build_singbox_variants(configs, standard)
    flclash_yaml, n_flclash = build_flclash_yaml(configs, standard)
    files = {
        "v2ray-plain.txt": b64(plain),
        "v2ray-fragment.txt": b64(frag),
        "v2ray-both.txt": b64(both),
        "links-plain.txt": "\n".join(plain) + "\n",
        "links-fragment.txt": "\n".join(frag) + "\n",
        "links-both.txt": "\n".join(both) + "\n",
    }
    sb_counts = {}
    for fname, (cfg, cnt) in sb.items():
        sb_counts[fname] = cnt
        if cfg:
            files[fname] = json.dumps(cfg, ensure_ascii=False, indent=2) + "\n"
    if flclash_yaml:
        files["flclash.yaml"] = flclash_yaml

    dist = pathlib.Path(os.environ.get("DIST_DIR", "dist"))
    write_dist(dist, files)
    print(f"fetched servers={len(servers)} standard={len(standard)} configs={len(configs)} errors={len(errors)} links={len(plain)} singbox={sb_counts} flclash={n_flclash}")

    gist_id = os.environ.get("GIST_ID", "").strip()
    gist_token = os.environ.get("GIST_TOKEN", "").strip()
    if gist_id and gist_token:
        desc = f"EldenVPN subscription (non-VIP, normal+fragment) · {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())} · {len(plain)} servers"
        update_gist(gist_id, gist_token, files, desc)
        print("gist updated")
    else:
        print("GIST_ID/GIST_TOKEN not set; wrote local dist only")

if __name__ == "__main__":
    main()
