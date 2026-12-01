"""Snelle IP-lookups: losse adressen in een set, netwerken als gesorteerde intervallen (bisect)."""
import bisect
import ipaddress


class IPSet:
    def __init__(self, items=()):
        self._ips: set[int] = set()
        self._ips6: set[int] = set()
        self._starts = {4: [], 6: []}
        self._ends = {4: [], 6: []}
        nets = {4: [], 6: []}
        for it in items:
            self._add(it, nets)
        for v in (4, 6):
            merged = []
            for s, e in sorted(nets[v]):
                if merged and s <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], e)
                else:
                    merged.append([s, e])
            self._starts[v] = [m[0] for m in merged]
            self._ends[v] = [m[1] for m in merged]

    def _add(self, item, nets):
        try:
            if "/" in item:
                n = ipaddress.ip_network(item.strip(), strict=False)
                if n.num_addresses == 1:
                    (self._ips if n.version == 4 else self._ips6).add(int(n.network_address))
                else:
                    nets[n.version].append((int(n.network_address), int(n.broadcast_address)))
            else:
                a = ipaddress.ip_address(item.strip())
                if a.version == 6 and a.ipv4_mapped:
                    a = a.ipv4_mapped
                (self._ips if a.version == 4 else self._ips6).add(int(a))
        except ValueError:
            pass

    def __contains__(self, ip) -> bool:
        if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            try:
                ip = ipaddress.ip_address(ip)
            except ValueError:
                return False
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        v, n = ip.version, int(ip)
        if n in (self._ips if v == 4 else self._ips6):
            return True
        starts = self._starts[v]
        i = bisect.bisect_right(starts, n) - 1
        return i >= 0 and n <= self._ends[v][i]

    def __len__(self) -> int:
        return len(self._ips) + len(self._ips6) + len(self._starts[4]) + len(self._starts[6])


def is_public(ip) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global


def public_cidrs(text: str) -> list[str]:
    """Haal IP's/CIDR's uit een lijst (txt of json), zonder privé- en gereserveerde netwerken."""
    import re
    out = []
    for m in re.finditer(r"(?<![\w.:])((?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[0-9a-fA-F:]*:[0-9a-fA-F:]+(?:/\d{1,3})?)(?![\w.:])",
                         text):
        s = m.group(1)
        try:
            n = ipaddress.ip_network(s, strict=False)
        except ValueError:
            continue
        if n.prefixlen == 0 or not n.network_address.is_global or not n.broadcast_address.is_global:
            continue
        out.append(str(n))
    return out
