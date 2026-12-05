#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BASE_URL="https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists"

tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

fetch_list() {
  local name="$1"
  local out="$tmp_dir/${name}.txt"
  curl -fsSL --retry 4 --retry-delay 5 --retry-all-errors \
    --connect-timeout 15 --max-time 60 \
    "${BASE_URL}/${name}.txt" -o "$out"
}

fetch_list cmcc
fetch_list unicom
fetch_list chinanet

python3 - "$tmp_dir" "$tmp_dir/isp-cn.rsc" <<'PY'
import ipaddress
import sys
from pathlib import Path

tmp_dir = Path(sys.argv[1])
output_path = Path(sys.argv[2])

SPECS = [
    ("cmcc", "ISP-CMCC", 500),
    ("unicom", "ISP-CU", 1000),
    ("chinanet", "ISP-CT", 1500),
]

RESERVED = [
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
]


def load_networks(path: Path) -> list[ipaddress.IPv4Network]:
    nets = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            net = ipaddress.IPv4Network(line, strict=True)
        except ValueError as exc:
            raise SystemExit(f"Invalid CIDR in {path.name}:{lineno}: {exc}") from exc
        if any(net.overlaps(r) for r in RESERVED):
            # Strip out reserved overlap safely
            parts = [net]
            for r in RESERVED:
                next_parts = []
                for p in parts:
                    if not p.overlaps(r):
                        next_parts.append(p)
                    elif p.subnet_of(r):
                        continue
                    else:
                        next_parts.extend(p.address_exclude(r))
                parts = next_parts
            nets.extend(parts)
        else:
            nets.append(net)
    return list(ipaddress.collapse_addresses(nets))


def exclude_claimed(
    candidates: list[ipaddress.IPv4Network],
    claimed: list[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    if not claimed:
        return candidates
    result = []
    for net in candidates:
        fragments = [net]
        for used in claimed:
            next_frags = []
            for frag in fragments:
                if not frag.overlaps(used):
                    next_frags.append(frag)
                elif frag.subnet_of(used):
                    continue
                elif used.subnet_of(frag):
                    next_frags.extend(frag.address_exclude(used))
            fragments = next_frags
            if not fragments:
                break
        result.extend(fragments)
    return list(ipaddress.collapse_addresses(result))


claimed: list[ipaddress.IPv4Network] = []
built: list[tuple[str, list[ipaddress.IPv4Network]]] = []

for src_name, list_name, min_count in SPECS:
    nets = load_networks(tmp_dir / f"{src_name}.txt")
    deduped = exclude_claimed(nets, claimed)
    if len(deduped) < min_count:
        raise SystemExit(f"{list_name} count too small after normalization: {len(deduped)} < {min_count}")
    claimed = list(ipaddress.collapse_addresses(claimed + deduped))
    built.append((list_name, deduped))

with output_path.open("w", encoding="utf-8", newline="\n") as out:
    out.write("# Generated from gaoyifan/china-operator-ip (ip-lists)\n")
    for list_name, nets in built:
        out.write(f'/ip firewall address-list remove [find list="{list_name}"]\n')
        out.write("/ip firewall address-list\n")
        for net in nets:
            out.write(f"add address={net.with_prefixlen} disabled=no list={list_name} timeout=14d\n")

print(", ".join(f"{name}={len(nets)}" for name, nets in built))
PY

mv "$tmp_dir/isp-cn.rsc" "$SCRIPT_DIR/isp-cn.rsc"
