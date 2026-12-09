"""
واجهة سطر الأوامر لحارس.

  python -m haris scan <مسار>  [--json] [-o report.md] [--fail-on high]
  python -m haris status       [--data-dir DIR] [-n 20]
  python -m haris unban <IP>   [--data-dir DIR]
  python -m haris unpatch <ID> [--data-dir DIR]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .scanner import SEVERITY_ORDER, scan_path, to_json, to_markdown
from .signatures import CATEGORY_AR
from .waf import HarisState


def _state(args) -> HarisState:
    return HarisState(args.data_dir or os.getenv("HARIS_DATA_DIR", "/tmp/haris"))


def cmd_scan(args) -> int:
    findings = scan_path(args.path)
    text = to_json(findings) if args.json else to_markdown(findings, args.path)
    if args.output:
        Path(args.output).write_text(text, "utf-8")
        print(f"تم حفظ التقرير في {args.output} — {len(findings)} ملاحظة.")
    else:
        print(text)
    limit = SEVERITY_ORDER.get(args.fail_on)
    if limit is not None and any(SEVERITY_ORDER[f.severity] <= limit for f in findings):
        return 2
    return 0


def cmd_status(args) -> int:
    st = _state(args)
    d = st.data
    print(f"🛡️  حارس — مجلد البيانات: {st.dir}\n")
    print(f"العناوين المحظورة ({len(d['bans'])}):")
    for ip, until in d["bans"].items():
        print(f"  - {ip}  {'دائم' if until == 0 else 'حتى ' + __import__('time').strftime('%Y-%m-%d %H:%M', __import__('time').localtime(until))}")
    print(f"\nالسدود الافتراضية ({len(d['patches'])}):")
    for p in d["patches"]:
        print(f"  - [{p['id']}] {p['route']} ← الحقل '{p['param']}' ← {CATEGORY_AR.get(p['category'], p['category'])}"
              f"  (حروف مُسدّة: {p['sealed_chars']!r}, أُنشئ {p['created']})")
    print(f"\nآخر الحوادث:")
    if st.events_file.exists():
        lines = st.events_file.read_text("utf-8").splitlines()[-args.n:]
        for line in lines:
            e = json.loads(line)
            print(f"  {e['time']}  {e['ip']:<15} {e.get('method', ''):<6} {e['route']}  "
                  f"{CATEGORY_AR.get(e['category'], e['category'])}  [{e['action']}]"
                  + (f"  حقل={e['param']}" if e.get("param") else "")
                  + ("  ⛔ حُظر" if e.get("ip_banned") else "")
                  + (f"  🧱 سد جديد {e['new_patch']}" if e.get("new_patch") else ""))
    else:
        print("  لا توجد حوادث مسجلة.")
    return 0


def cmd_unban(args) -> int:
    print("تم فك الحظر." if _state(args).unban(args.ip) else "العنوان غير محظور.")
    return 0


def cmd_unpatch(args) -> int:
    print("تمت إزالة السد." if _state(args).remove_patch(args.id) else "لا يوجد سد بهذا المعرّف.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="haris", description="حارس — كشف الثغرات وصدّ الاختراقات")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="فحص الكود المصدري بحثاً عن ثغرات")
    s.add_argument("path")
    s.add_argument("--json", action="store_true", help="إخراج JSON بدل Markdown")
    s.add_argument("-o", "--output")
    s.add_argument("--fail-on", choices=list(SEVERITY_ORDER), help="رمز خروج 2 عند وجود ثغرة بهذه الخطورة أو أعلى (لـ CI)")
    s.set_defaults(func=cmd_scan)

    for name, fn, extra in (("status", cmd_status, None), ("unban", cmd_unban, "ip"), ("unpatch", cmd_unpatch, "id")):
        p = sub.add_parser(name)
        if extra:
            p.add_argument(extra)
        p.add_argument("--data-dir")
        if name == "status":
            p.add_argument("-n", type=int, default=20)
        p.set_defaults(func=fn)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
