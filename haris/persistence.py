"""
حارس — حفظ ما تعلّمه النظام في Google Cloud Storage (اختياري).

على Cloud Run مجلد /tmp يُمسح عند إعادة تشغيل الحاوية، فيضيع ما تعلّمه حارس.
عند تعريف HARIS_GCS_BUCKET تُرفع ملفات التعلّم بعد كل دورة تطور، وتُنزّل عند بدء التشغيل.
"""
from __future__ import annotations

import os
from pathlib import Path

FILES = ["learned_rules.json", "profiles.json", "attack_corpus.jsonl", "haris_state.json", "intel_ips.json"]


def _bucket():
    name = os.getenv("HARIS_GCS_BUCKET")
    if not name:
        return None, ""
    from google.cloud import storage   # موجودة أصلاً في تطبيق EduVideo
    return storage.Client().bucket(name), os.getenv("HARIS_GCS_PREFIX", "haris/").rstrip("/") + "/"


def pull(data_dir: str | Path) -> int:
    bucket, prefix = _bucket()
    if bucket is None:
        return 0
    n = 0
    for f in FILES:
        blob = bucket.blob(prefix + f)
        if blob.exists():
            blob.download_to_filename(str(Path(data_dir) / f))
            n += 1
    return n


def push(data_dir: str | Path) -> int:
    bucket, prefix = _bucket()
    if bucket is None:
        return 0
    n = 0
    for f in FILES:
        p = Path(data_dir) / f
        if p.exists():
            bucket.blob(prefix + f).upload_from_filename(str(p))
            n += 1
    return n
