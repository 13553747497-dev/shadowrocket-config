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
        "name = 国内直连",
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
