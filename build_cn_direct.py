#!/usr/bin/env python3
"""Build Anywhere domestic-direct routing set (cn-direct.arrs).

Merges public CN domain/IP lists, dedupes, prunes subdomains covered by a
parent suffix, removes exact overlaps with the Johnshall adblock set in this
repo, collapses IP ranges. Fails loudly (non-zero, no write) if any source
fails or the result is suspiciously small, so a broken upstream never
overwrites a good file. Run daily by GitHub Actions.
"""
import ipaddress, re, sys, urllib.request

SOURCES = {
 "loyalsoldier_direct": "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt",
 "blackmatrix7_china": "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/China/China.list",
 "blackmatrix7_chinamax": "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/ChinaMax/ChinaMax.list",
 "acl4ssr_chinadomain": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaDomain.list",
 "acl4ssr_chinaip": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaIp.list",
 "metacubex_geosite_cn": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.list",
 "metacubex_geoip_cn": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.list",
 "felixonmars_china": "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf",
 "johnshall_lazy": "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/lazy_group.conf",
 "adblock": "https://raw.githubusercontent.com/13553747497-dev/shadowrocket-config/main/johnshall-adblock.arrs",
}
OUT = "cn-direct.arrs"
ICON = (
    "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"
)
MIN_RULES = 100000

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    return urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "replace")

def main():
    texts = {k: fetch(v) for k, v in SOURCES.items()}
    domains, keywords, ips = set(), set(), []
    def add_domain(d):
        d = d.strip().lower().strip('.')
        if d.startswith('+.'): d = d[2:]
        if d.startswith('*.'): d = d[2:]
        if not d or ' ' in d or '/' in d or ':' in d: return
        if not re.fullmatch(r'[a-z0-9_\-\.]+', d) or '.' not in d: return
        domains.add(d)
    for name in ("loyalsoldier_direct", "metacubex_geosite_cn"):
        for line in texts[name].splitlines():
            line = line.strip()
            if line and not line.startswith('#'): add_domain(line)
    for line in texts["felixonmars_china"].splitlines():
        m = re.match(r'server=/([^/]+)/', line.strip())
        if m: add_domain(m.group(1))
    for name in ("blackmatrix7_china", "blackmatrix7_chinamax", "acl4ssr_chinadomain"):
        for line in texts[name].splitlines():
            line = line.strip()
            if not line or line.startswith('#'): continue
            p = [x.strip() for x in line.split(',')]
            k = p[0].upper()
            if k in ("DOMAIN", "DOMAIN-SUFFIX") and len(p) > 1: add_domain(p[1])
            elif k == "DOMAIN-KEYWORD" and len(p) > 1: keywords.add(p[1].lower())
            elif k in ("IP-CIDR", "IP-CIDR6") and len(p) > 1:
                try: ips.append(ipaddress.ip_network(p[1], strict=False))
                except ValueError: pass
    for line in texts["johnshall_lazy"].splitlines():
        p = [x.strip() for x in line.strip().split(',')]
        if len(p) >= 3 and p[-1].upper() == "DIRECT":
            k = p[0].upper()
            if k in ("DOMAIN", "DOMAIN-SUFFIX"): add_domain(p[1])
            elif k == "DOMAIN-KEYWORD": keywords.add(p[1].lower())
            elif k in ("IP-CIDR", "IP-CIDR6"):
                try: ips.append(ipaddress.ip_network(p[1], strict=False))
                except ValueError: pass
    for name in ("metacubex_geoip_cn", "acl4ssr_chinaip"):
        for line in texts[name].splitlines():
            line = line.strip()
            if not line or line.startswith('#'): continue
            p = [x.strip() for x in line.split(',')]
            v = p[1] if p[0].upper().startswith("IP-CIDR") and len(p) > 1 else p[0]
            try: ips.append(ipaddress.ip_network(v, strict=False))
            except ValueError: pass
    domains.update(["cn", "xn--fiqs8s", "xn--fiqz9s"])
    ad = {l.strip()[3:].strip() for l in texts["adblock"].splitlines() if l.strip().startswith("2, ")}
    domains -= ad
    kept, out = set(), []
    for d in sorted(domains, key=lambda d: (d.count('.'), d)):
        parts = d.split('.')
        if any('.'.join(parts[i:]) in kept for i in range(1, len(parts))): continue
        kept.add(d); out.append(d)
    lan = [ipaddress.ip_network(x) for x in
           ["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10",
            "127.0.0.0/8","169.254.0.0/16","224.0.0.0/4","255.255.255.255/32"]]
    v4 = list(ipaddress.collapse_addresses([n for n in ips if n.version == 4] + lan))
    v6 = list(ipaddress.collapse_addresses([n for n in ips if n.version == 6] +
              [ipaddress.ip_network(x) for x in ["::1/128","fc00::/7","fe80::/10","ff00::/8"]]))
    keywords = {k for k in keywords if len(k) >= 4} - \
               {'microsoft','stripe','appzapp','beplay','moke','duobao','.tmall.com'}
    total = len(out) + len(v4) + len(v6) + len(keywords)
    if total < MIN_RULES:
        print(f"Only {total} rules, refusing to write", file=sys.stderr); return 1
    lines = [
        "# 国内直连路由规则集 (Anywhere .arrs)",
        "# 合并来源: MetaCubeX geosite:cn / geoip:cn, Loyalsoldier direct, felixonmars dnsmasq-china-list,",
        "# blackmatrix7 China+ChinaMax, ACL4SSR ChinaDomain+ChinaIp, Johnshall lazy_group DIRECT 规则",
        "# 已去重、子域名被父后缀覆盖的已剪除、与 Johnshall 去广告完全重合的域名已剔除、IP 段已合并",
        "# 由 GitHub Actions 每日自动生成; routing=1 表示导入时默认直连",
        "name = misha-Direct",
        f"icon-light = {ICON}",
        f"icon-dark = {ICON}",
        "routing = 1",
        "",
    ]
    lines += [f"2, {d}" for d in sorted(out)]
    lines += [f"3, {k}" for k in sorted(keywords)]
    lines += [f"0, {n}" for n in v4]
    lines += [f"1, {n}" for n in v6]
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"Wrote {OUT}: {total} rules")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
