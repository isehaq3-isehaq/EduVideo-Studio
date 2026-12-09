"""
حارس — استخبارات التهديدات وسلسلة الإمداد (تحديث ذاتي من مصادر عالمية مفتوحة).

- قوائم عناوين خطرة: Spamhaus DROP، FireHOL level1، abuse.ch Feodo (خوادم تحكم لبرمجيات خبيثة).
- ثغرات المكتبات: OSV.dev (قاعدة Google المفتوحة للثغرات) لملفات requirements.txt و composer.lock.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
import urllib.request
from pathlib import Path

FEEDS = {
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",
    "firehol_level1": "https://iplists.firehol.org/files/firehol_level1.netset",
    "abuse_ch_feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
}
USER_AGENT = "haris-security/2.0"


def _fetch(url: str, timeout: int = 20, data: bytes | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT,
                                                          **({"Content-Type": "application/json"} if data else {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310 (روابط ثابتة موثوقة)
        return r.read(20_000_000)


def parse_feed(text: str) -> list[str]:
    nets = []
    for line in text.splitlines():
        line = re.split(r"[;#]", line, maxsplit=1)[0].strip()
        if not line:
            continue
        try:
            n = ipaddress.ip_network(line.split()[0], strict=False)
        except ValueError:
            continue
        if n.is_private or n.is_loopback or n.is_reserved or n.is_multicast or n.is_link_local or n.prefixlen < 8:
            continue
        nets.append(str(n))
    return nets


def update_intel(data_dir: str | Path, feeds: dict | None = None) -> dict:
    """ينزّل القوائم ويدمجها في intel_ips.json. يرجع ملخصاً بعدد العناوين لكل مصدر أو الخطأ."""
    out = Path(data_dir) / "intel_ips.json"
    old = json.loads(out.read_text("utf-8")) if out.exists() else {}
    summary, nets = {}, set()
    for name, url in (feeds or FEEDS).items():
        try:
            items = parse_feed(_fetch(url).decode("utf-8", "replace"))
            summary[name] = len(items)
            nets.update(items)
        except Exception as e:   # تعذّر مصدر واحد لا يوقف البقية
            summary[name] = f"error: {type(e).__name__}"
    if not nets and old.get("networks"):
        return {"updated": False, "sources": summary, "kept_previous": len(old["networks"])}
    collapsed = [str(n) for n in ipaddress.collapse_addresses(ipaddress.ip_network(x) for x in nets if ":" not in x)]
    collapsed += sorted(x for x in nets if ":" in x)
    data = {"updated": time.strftime("%Y-%m-%d %H:%M:%S"), "sources": summary, "count": len(collapsed), "networks": collapsed}
    out.write_text(json.dumps(data), "utf-8")
    return {"updated": True, "sources": summary, "count": len(collapsed)}


# ----------------------------------------------------------------------
# خبير سلسلة الإمداد: OSV.dev
# ----------------------------------------------------------------------
def read_dependencies(project: str | Path) -> list[tuple[str, str, str]]:
    """يرجع [(النظام، الاسم، الإصدار)] من requirements*.txt و composer.lock."""
    project = Path(project)
    deps = []
    for req in project.rglob("requirements*.txt"):
        for line in req.read_text("utf-8", "replace").splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*==\s*([^\s;#]+)", line)
            if m:
                deps.append(("PyPI", re.sub(r"\[.*\]", "", m.group(1)), m.group(2)))
    for lock in project.rglob("composer.lock"):
        try:
            for pkg in json.loads(lock.read_text("utf-8")).get("packages", []):
                deps.append(("Packagist", pkg["name"], pkg["version"].lstrip("v")))
        except (ValueError, KeyError):
            pass
    return deps


def osv_check(project: str | Path) -> list[dict]:
    deps = read_dependencies(project)
    if not deps:
        return []
    body = json.dumps({"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in deps]}).encode()
    res = json.loads(_fetch("https://api.osv.dev/v1/querybatch", data=body))
    findings = []
    for (eco, name, ver), r in zip(deps, res.get("results", [])):
        ids = [v["id"] for v in r.get("vulns", [])]
        if ids:
            findings.append({"ecosystem": eco, "package": name, "version": ver, "vulns": ids})
    return findings
