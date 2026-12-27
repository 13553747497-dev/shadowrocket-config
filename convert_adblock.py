#!/usr/bin/env python3
"""Convert Johnshall sr_ad_only.conf (Shadowrocket) to Anywhere .arrs.

DOMAIN-SUFFIX -> "2, domain" ; IP-CIDR/IP-CIDR6 -> "0, cidr"
routing = 2 (REJECT). Dedupe preserving order; normalize CIDRs.
Fails loudly if upstream introduces a rule type we do not handle,
or if the result is suspiciously small, so a broken upstream
never overwrites a good file.
"""
import ipaddress
import sys
import urllib.request

SRC = "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/sr_ad_only.conf"
OUT = "johnshall-adblock.arrs"
MIN_RULES = 10000


def main() -> int:
    with urllib.request.urlopen(SRC, timeout=60) as resp:
        text = resp.read().decode("utf-8", "replace")

    seen = set()
    rules = []
    unknown = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        parts = [p.strip() for p in line.split(",")]
        kind = parts[0].upper()
        if len(parts) < 2:
            unknown.add(line)
            continue
        value = parts[1]
        if kind == "DOMAIN-SUFFIX":
            entry = f"2, {value.lower()}"
        elif kind in ("IP-CIDR", "IP-CIDR6"):
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError:
                unknown.add(line)
                continue
            entry = f"0, {net}"
        else:
            unknown.add(kind)
            continue
        if entry not in seen:
            seen.add(entry)
            rules.append(entry)

    if unknown:
        print(f"Unhandled upstream entries: {sorted(unknown)[:20]}", file=sys.stderr)
        return 1
    if len(rules) < MIN_RULES:
        print(f"Only {len(rules)} rules, refusing to write", file=sys.stderr)
        return 1

    header = [
        "# Johnshall sr_ad_only 纯去广告 -> Anywhere 路由规则集",
        f"# 源: {SRC}",
        "# 由 GitHub Actions 每日自动转换; DOMAIN-SUFFIX->2, IP-CIDR->0, 动作 Reject->routing=2",
        "name = Johnshall 纯去广告",
        "routing = 2",
        "",
    ]
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(header + rules) + "\n")
    print(f"Wrote {OUT}: {len(rules)} rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
