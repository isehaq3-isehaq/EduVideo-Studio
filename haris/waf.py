"""
حارس — جدار حماية تطبيقات (WAF) يعمل كـ ASGI middleware لأي تطبيق FastAPI / Starlette.

ماذا يفعل مع كل طلب:
  1. يرفض العناوين المحظورة (IP ban).
  2. يطبّق حداً لعدد الطلبات لكل عنوان (rate limit).
  3. يفحص المسار، معاملات الرابط، الترويسات المهمة، وجسم الطلب (JSON / form / نص)
     بحثاً عن توقيعات الهجمات (SQLi, XSS, اجتياز المسارات, حقن الأوامر, SSRF ...).
  4. عند رصد هجوم: يصدّه (403)، يسجّل الحادثة، يضيف إنذاراً للعنوان ويحظره بعد تكرار،
     وينشئ "سداً افتراضياً" (virtual patch) دائماً على الحقل المستهدف في ذلك المسار:
     بعدها يُمنع أي إدخال يحمل حروف تلك الفئة في هذا الحقل، حتى لو تم تمويه الهجوم.
  5. يضيف ترويسات أمان للاستجابات.

الاستخدام:
    from haris import HarisGuard
    app.add_middleware(HarisGuard)
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import parse_qsl

from .signatures import CATEGORY_AR, SEAL_CHARS, inspect_value, normalize, score

INSPECTED_HEADERS = {"user-agent", "referer", "x-forwarded-host", "x-original-url", "x-rewrite-url"}

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
]


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


class HarisState:
    """الحالة الدائمة: العناوين المحظورة، الإنذارات، السدود الافتراضية، وسجل الحوادث."""

    def __init__(self, data_dir: str | os.PathLike):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.dir / "haris_state.json"
        self.events_file = self.dir / "haris_events.jsonl"
        self.lock = threading.Lock()
        self.data = {"bans": {}, "strikes": {}, "patches": []}
        if self.state_file.exists():
            try:
                self.data.update(json.loads(self.state_file.read_text("utf-8")))
            except (OSError, ValueError):
                pass

    def save(self) -> None:
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=2), "utf-8")
        os.replace(tmp, self.state_file)

    def log(self, event: dict) -> None:
        with self.lock, self.events_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")

    # ---- الحظر ----
    def is_banned(self, ip: str) -> bool:
        until = self.data["bans"].get(ip)
        if until is None:
            return False
        if until != 0 and until < time.time():
            with self.lock:
                self.data["bans"].pop(ip, None)
                self.save()
            return False
        return True

    def strike(self, ip: str, ban_after: int, ban_seconds: int) -> bool:
        """يضيف إنذاراً؛ يرجع True إذا تم حظر العنوان الآن."""
        with self.lock:
            n = self.data["strikes"].get(ip, 0) + 1
            self.data["strikes"][ip] = n
            banned = n >= ban_after
            if banned:
                self.data["bans"][ip] = 0 if ban_seconds <= 0 else time.time() + ban_seconds
                self.data["strikes"][ip] = 0
            self.save()
        return banned

    def unban(self, ip: str) -> bool:
        with self.lock:
            found = self.data["bans"].pop(ip, None) is not None
            self.data["strikes"].pop(ip, None)
            self.save()
        return found

    # ---- السدود الافتراضية ----
    def patches_for(self, route: str, param: str) -> list[dict]:
        return [p for p in self.data["patches"] if p["route"] == route and p["param"] == param]

    def add_patch(self, route: str, param: str, category: str, sample: str) -> dict | None:
        with self.lock:
            for p in self.data["patches"]:
                if p["route"] == route and p["param"] == param and p["category"] == category:
                    return None
            patch = {
                "id": uuid.uuid4().hex[:8],
                "route": route,
                "param": param,
                "category": category,
                "sealed_chars": SEAL_CHARS.get(category, ""),
                "created": time.strftime("%Y-%m-%d %H:%M:%S"),
                "trigger_sample": sample[:120],
            }
            self.data["patches"].append(patch)
            self.save()
        return patch

    def remove_patch(self, patch_id: str) -> bool:
        with self.lock:
            before = len(self.data["patches"])
            self.data["patches"] = [p for p in self.data["patches"] if p["id"] != patch_id]
            changed = len(self.data["patches"]) != before
            self.save()
        return changed


def _flatten(obj, prefix: str = ""):
    """يحوّل JSON متداخلاً إلى أزواج (اسم الحقل، القيمة النصية)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k))
            yield (f"{prefix}.{k}#key" if prefix else f"{k}#key", str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _flatten(v, f"{prefix}[]")
    elif obj is not None:
        yield (prefix or "body", str(obj))


class HarisGuard:
    def __init__(
        self,
        app,
        *,
        data_dir: str | None = None,
        mode: str | None = None,             # "block" أو "monitor" (رصد فقط بدون حجب)
        threshold: int | None = None,        # مجموع أوزان التوقيعات اللازم للحجب
        ban_after: int | None = None,        # عدد المحاولات قبل حظر العنوان
        ban_seconds: int | None = None,      # مدة الحظر (0 = دائم)
        rate_limit: int | None = None,       # أقصى عدد طلبات لكل عنوان في الدقيقة
        trusted_hops: int | None = None,     # عدد البروكسيات الموثوقة أمام التطبيق (Cloud Run = 1)
        max_body: int | None = None,         # أقصى حجم لجسم الطلب بالبايت
        exempt_paths: tuple[str, ...] = (),
    ):
        self.app = app
        self.mode = (mode or os.getenv("HARIS_MODE", "block")).lower()
        self.threshold = threshold or _env_int("HARIS_THRESHOLD", 5)
        self.ban_after = ban_after or _env_int("HARIS_BAN_AFTER", 3)
        self.ban_seconds = ban_seconds if ban_seconds is not None else _env_int("HARIS_BAN_SECONDS", 3600)
        self.rate_limit = rate_limit or _env_int("HARIS_RATE_LIMIT", 60)
        self.trusted_hops = trusted_hops if trusted_hops is not None else _env_int("HARIS_TRUSTED_HOPS", 0)
        self.max_body = max_body or _env_int("HARIS_MAX_BODY", 1_000_000)
        self.exempt_paths = exempt_paths
        self.state = HarisState(data_dir or os.getenv("HARIS_DATA_DIR", "/tmp/haris"))
        self._hits: dict[str, deque] = defaultdict(deque)
        self._rl_lock = threading.Lock()

    # ------------------------------------------------------------------
    def _client_ip(self, scope) -> str:
        if self.trusted_hops > 0:
            for name, value in scope.get("headers", []):
                if name == b"x-forwarded-for":
                    parts = [p.strip() for p in value.decode("latin-1").split(",") if p.strip()]
                    if parts:
                        return parts[max(0, len(parts) - self.trusted_hops)]
        client = scope.get("client")
        return client[0] if client else "unknown"

    def _rate_limited(self, ip: str) -> bool:
        now = time.monotonic()
        with self._rl_lock:
            q = self._hits[ip]
            while q and now - q[0] > 60:
                q.popleft()
            q.append(now)
            return len(q) > self.rate_limit

    def _collect_inputs(self, scope, body: bytes):
        """يرجع قائمة (الموقع، اسم الحقل، القيمة)."""
        items = [("path", "__path__", scope.get("path", ""))]
        raw_path = scope.get("raw_path")
        if raw_path:
            items.append(("path", "__path__", raw_path.decode("latin-1")))
        qs = scope.get("query_string", b"").decode("latin-1")
        for k, v in parse_qsl(qs, keep_blank_values=True):
            items.append(("query", k, v))
            items.append(("query", f"{k}#key", k))
        ctype = ""
        for name, value in scope.get("headers", []):
            n = name.decode("latin-1").lower()
            if n == "content-type":
                ctype = value.decode("latin-1").lower()
            if n in INSPECTED_HEADERS:
                items.append(("header", n, value.decode("latin-1")))
            elif n == "cookie":
                for part in value.decode("latin-1").split(";"):
                    if "=" in part:
                        ck, cv = part.split("=", 1)
                        items.append(("cookie", ck.strip(), cv.strip()))
        if body:
            text = body.decode("utf-8", errors="replace")
            if "application/json" in ctype:
                try:
                    items.extend(("body", k, v) for k, v in _flatten(json.loads(text)))
                except ValueError:
                    items.append(("body", "__raw__", text))
            elif "application/x-www-form-urlencoded" in ctype:
                for k, v in parse_qsl(text, keep_blank_values=True):
                    items.append(("body", k, v))
            elif "multipart/form-data" in ctype:
                # لا نفحص محتوى الملفات الثنائية؛ فقط أسماء الحقول والملفات والقيم النصية القصيرة
                for m in re.finditer(r'name="([^"]*)"(?:; filename="([^"]*)")?\r\n(?:Content-Type:[^\r]*\r\n)?\r\n(.{0,2000}?)\r\n--', text, re.S):
                    fname, filename, val = m.group(1), m.group(2), m.group(3)
                    if filename is not None:
                        items.append(("body", f"{fname}#filename", filename))
                    else:
                        items.append(("body", fname, val))
            else:
                items.append(("body", "__raw__", text[:20000]))
        return items

    def _evaluate(self, route: str, items):
        """يرجع (هجوم؟، تفاصيل) لأخطر حقل."""
        worst = None
        for loc, name, value in items:
            # 1) السدود الافتراضية الموجودة على هذا الحقل
            if loc in ("query", "body", "cookie"):
                for patch in self.state.patches_for(route, name):
                    norm = normalize(value)
                    sealed = [c for c in patch["sealed_chars"] if c in norm]
                    cat_hits = [h for h in inspect_value(value) if h.category == patch["category"]]
                    if sealed or cat_hits:
                        return True, {
                            "location": loc, "param": name, "category": "virtual_patch",
                            "patched_category": patch["category"], "patch_id": patch["id"],
                            "score": 99, "signatures": [h.description for h in cat_hits] or ["حرف مُسدّ: " + repr("".join(sealed))],
                            "sample": value[:120],
                        }
            # 2) التوقيعات العامة
            hits = inspect_value(value)
            if not hits:
                continue
            s = score(hits)
            if worst is None or s > worst["score"]:
                top = max(hits, key=lambda h: h.weight)
                worst = {
                    "location": loc, "param": name, "category": top.category, "score": s,
                    "signatures": [h.description for h in hits], "sample": top.sample,
                }
        if worst and worst["score"] >= self.threshold:
            return True, worst
        return False, worst

    # ------------------------------------------------------------------
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or (self.exempt_paths and scope.get("path", "").startswith(self.exempt_paths)):
            return await self.app(scope, receive, send)

        ip = self._client_ip(scope)
        route = scope.get("path", "")
        method = scope.get("method", "")

        if self.state.is_banned(ip):
            return await self._deny(send, 403, "banned", "تم حظر عنوانك بسبب محاولات اختراق متكررة.")

        if self._rate_limited(ip):
            self.state.log({"time": time.strftime("%Y-%m-%d %H:%M:%S"), "ip": ip, "method": method,
                            "route": route, "category": "rate_limit", "action": "blocked"})
            return await self._deny(send, 429, "rate_limit", "طلبات كثيرة جداً، حاول لاحقاً.")

        # قراءة جسم الطلب كاملاً (بحد أقصى) ثم إعادة تمريره للتطبيق
        chunks, size, more = [], 0, True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body:
                return await self._deny(send, 413, "body_too_large", "حجم الطلب أكبر من المسموح.")
            chunks.append(chunk)
            more = message.get("more_body", False)
        body = b"".join(chunks)

        attack, info = self._evaluate(route, self._collect_inputs(scope, body))

        if attack:
            incident = uuid.uuid4().hex[:12]
            event = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "incident": incident, "ip": ip,
                     "method": method, "route": route, **info,
                     "category_ar": CATEGORY_AR.get(info["category"], info["category"]),
                     "action": "blocked" if self.mode == "block" else "monitored"}
            if self.mode == "block":
                if info["category"] != "virtual_patch" and info["location"] in ("query", "body", "cookie") \
                        and not info["param"].endswith("#key"):
                    patch = self.state.add_patch(route, info["param"], info["category"], info["sample"])
                    if patch:
                        event["new_patch"] = patch["id"]
                # الصد بسبب سد افتراضي فقط لا يُحتسب إنذاراً (حتى لا يُحظر مستخدم شرعي كتب حرفاً مُسدّاً)
                if info["category"] != "virtual_patch" and self.state.strike(ip, self.ban_after, self.ban_seconds):
                    event["ip_banned"] = True
            self.state.log(event)
            if self.mode == "block":
                return await self._deny(send, 403, "attack_blocked",
                                        "تم صدّ الطلب بواسطة حارس لاحتوائه على نمط هجوم.", incident)

        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {h[0].lower() for h in headers}
                headers += [h for h in SECURITY_HEADERS if h[0] not in existing]
                message = {**message, "headers": headers}
            await send(message)

        return await self.app(scope, replay, send_with_headers)

    @staticmethod
    async def _deny(send, status: int, code: str, message: str, incident: str | None = None):
        payload = {"error": code, "message": message}
        if incident:
            payload["incident"] = incident
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json; charset=utf-8"),
                                (b"content-length", str(len(body)).encode())] + SECURITY_HEADERS})
        await send({"type": "http.response.body", "body": body})
