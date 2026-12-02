"""Remot cloud backup channel: OAuth2 refresh, day report, score analysis.

Migrated from the proven remot-e6 poller to an async client for Home Assistant.
Secrets are supplied by the caller (HA config entry / local file) and are never
logged. Token refreshes are persisted through the on_tokens_updated callback.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

TZ = timezone(timedelta(hours=8))
USER_AGENT = "ResmartHealth/2 CFNetwork/3896.300.31 Darwin/27.3.0"


class CloudAuthError(PermissionError):
    """401/403 or a business auth failure from the Remot cloud."""


def api_headers(sec: dict, *, auth: bool = True) -> dict:
    h = {
        "terminal-version": sec["terminal_version"],
        "terminal": sec["terminal"],
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Content-Type": "application/json",
        "Accept-Language": "zh-CN,zh-Hans;q=0.9",
    }
    if auth:
        h["Authorization"] = f"Bearer {sec['access_token']}"
    return h


def now_iso() -> str:
    """Issuance timestamp used for the proactive-refresh decision."""
    return datetime.now(TZ).isoformat()


def login_headers(sec: dict | None = None) -> dict:
    """Headers for the login endpoints (no Authorization: there is no token yet)."""
    sec = sec or {}
    return {
        "terminal-version": sec.get("terminal_version", "1.01.02"),
        "terminal": sec.get("terminal", "app_ios"),
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Content-Type": "application/x-www-form-urlencoded",
    }


async def send_login_sms(session, base_url: str, phone: str, sec: dict | None = None) -> None:
    """Ask the cloud to text a login code. Only ever called from the options flow.

    The vendor bills real SMS for this, so it stays user-initiated: no automatic
    re-login, no retries. Phone and code are never logged.
    """
    url = f"{base_url}/api1/authentication/sms/send?mobile={phone}"
    async with session.get(url, headers=login_headers(sec)) as resp:
        if resp.status != 200:
            raise RuntimeError(f"sms send HTTP {resp.status}")
        body = await resp.json(content_type=None)
    # This endpoint reports success=true even when it refuses, so trust only code.
    if body.get("code") not in (0, None) or not body.get("success"):
        raise RuntimeError(f"sms send refused: code={body.get('code')}")


async def login_with_sms_code(session, base_url: str, phone: str, code: str,
                             terminal_id: str, sec: dict | None = None) -> dict:
    """Exchange an SMS code for a token pair owned by this integration.

    Logging in separately (instead of reusing the app's tokens) avoids the
    refresh-token rotation race: whoever refreshes first invalidates the other copy.
    """
    payload = urlencode({
        "grant_type": "mobile_code",
        "phone": phone,
        "terminal-id": terminal_id,
        "code": code,
    }).encode()
    async with session.post(f"{base_url}/api1/oauth2/token",
                            data=payload, headers=login_headers(sec)) as resp:
        if resp.status != 200:
            raise RuntimeError(f"login HTTP {resp.status}")
        body = await resp.json(content_type=None)
    data = body.get("data") or {}
    if body.get("code") not in (0, None) or not data.get("accessToken") or not data.get("refreshToken"):
        # code 1100 = wrong/expired SMS code. success is true here even so.
        raise RuntimeError(f"login refused: code={body.get('code')} msg={body.get('msg')}")
    return data
    return data


def normalize_record_day(record_date) -> str | None:
    """YYYY-MM-DD slice used to line up cloud reports with device summaries."""
    if record_date is None:
        return None
    text = str(record_date).strip()
    if len(text) >= 10:
        return text[:10]
    return text or None


def report_key_for(source: str | None, record_date) -> str | None:
    """Stable dedupe key for cloud score rows (OpenHealthRouter and similar)."""
    day = normalize_record_day(record_date)
    if day:
        return f"day:{day}"
    return None


def _int_record_no(value) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        no = int(value)
    except (TypeError, ValueError):
        return None
    if 0 <= no <= 0xFFFFFFFF:
        return no
    return None


def record_no_from_cloud_base(base: dict) -> int | None:
    """recordNo when the day-report API includes it (not present on all builds)."""
    for key in ("recordNo", "record_no"):
        got = _int_record_no(base.get(key))
        if got is not None:
            return got
    return None


def report_id_from_cloud(data: dict) -> str | int | None:
    """Opaque cloud report id when the API exposes one."""
    for container in (data, data.get("baseInfo") or {}, data.get("scoreInfo") or {}):
        if not isinstance(container, dict):
            continue
        for key in ("reportId", "report_id", "id"):
            val = container.get(key)
            if val is not None and val != "":
                return val
    return None


def match_record_no_by_date(records: dict, record_date) -> int | None:
    """Match a cloud report day to a cached device summary by record_date only."""
    day = normalize_record_day(record_date)
    if not day or not records:
        return None
    hits: list[tuple[int, dict]] = []
    for no, rec in records.items():
        if not isinstance(rec, dict):
            continue
        if normalize_record_day(rec.get("recordDate")) != day:
            continue
        hits.append((no, rec))
    if not hits:
        return None
    if len(hits) == 1:
        rec = hits[0][1]
        return _int_record_no(rec.get("recordNo")) or hits[0][0]
    with_therapy = [h for h in hits if (h[1].get("treatTime") or 0) > 0]
    if len(with_therapy) == 1:
        rec = with_therapy[0][1]
        return _int_record_no(rec.get("recordNo")) or with_therapy[0][0]
    return None


def build_cloud_score_attributes(cloud: dict | None, records: dict | None) -> dict:
    """Attributes for sensor.bmc_cloud_score (pure; safe when cloud is empty/unavailable)."""
    c = cloud or {}
    recs = records if isinstance(records, dict) else {}
    attrs = {
        "score_title": c.get("score_title"),
        "score_summary": c.get("score_summary"),
        "record_date": c.get("record_date"),
        "ahi": c.get("ahi"),
        "treat_time_h": c.get("treat_time_h"),
        "leak_avg": c.get("leak_avg"),
        "spo2_avg": c.get("spo2_avg"),
        "source": c.get("source"),
        "polled_at": c.get("polled_at"),
    }
    record_no = _int_record_no(c.get("record_no"))
    if record_no is None:
        record_no = match_record_no_by_date(recs, c.get("record_date"))
    if record_no is not None:
        attrs["record_no"] = record_no
    report_key = c.get("report_key")
    if report_key is None:
        report_key = report_key_for(c.get("source"), c.get("record_date"))
    if report_key is not None:
        attrs["report_key"] = report_key
    report_id = c.get("report_id")
    if report_id is not None:
        attrs["report_id"] = report_id
    return attrs


def metrics_from_day(body: dict) -> dict | None:
    """Map a /api2/ventilator/report/day response to flat metrics (None if empty)."""
    if not body.get("success"):
        return None
    data = body.get("data") or {}
    base = data.get("baseInfo") or {}
    score = data.get("scoreInfo") or {}
    if not base.get("recordDate") and base.get("ahi") is None and not base.get("treatTime"):
        return None
    treat = base.get("treatTime") or 0
    record_date = base.get("recordDate")
    record_no = record_no_from_cloud_base(base)
    report_id = report_id_from_cloud(data)
    report_key = report_key_for("day", record_date)
    return {
        "record_date": record_date,
        "record_no": record_no,
        "report_id": report_id,
        "report_key": report_key,
        "serial_last4": str(base.get("serial") or "")[-4:],
        "ahi": float(base["ahi"]) if base.get("ahi") is not None else None,
        "treat_time_s": int(treat),
        "treat_time_h": round(int(treat) / 3600, 2),
        "leak_avg": base.get("leakAvg"),
        "spo2_avg": base.get("spo2Avg"),
        "epap_avg": base.get("epapAvg"),
        "ipap_avg": base.get("ipapAvg"),
        "epap95": base.get("epap95"),
        "ipap95": base.get("ipap95"),
        "rr_avg": base.get("rrAvg"),
        "vt_avg": base.get("vtAvg"),
        "sleep_total_min": base.get("sleepTotalMinute"),
        "sleep_deep_min": base.get("sleepDeepMinute"),
        "sleep_light_min": base.get("sleepLightMinute"),
        "sleep_wake_min": base.get("sleepWakeMinute"),
        "mouth_leak_s": base.get("mouthLeakTime"),
        "score": score.get("totalScore"),
        "score_title": score.get("summaryTitle"),
        "score_summary": score.get("summary"),
        "device_mode": base.get("deviceMode"),
        "polled_at": datetime.now(TZ).isoformat(),
    }


def metrics_from_card(data: dict) -> dict:
    """Map /api2/home/card/info data payload to flat metrics (card fallback)."""
    treat = data.get("treatTime") or 0
    score = data.get("scoreInfo") or {}
    record_date = data.get("recordDate")
    record_no = record_no_from_cloud_base(data)
    report_id = report_id_from_cloud({"baseInfo": data, "scoreInfo": score})
    report_key = report_key_for("card", record_date)
    return {
        "record_date": record_date,
        "record_no": record_no,
        "report_id": report_id,
        "report_key": report_key,
        "serial_last4": str(data.get("serial") or "")[-4:],
        "ahi": float(data["ahi"]) if data.get("ahi") is not None else None,
        "treat_time_s": int(treat),
        "treat_time_h": round(int(treat) / 3600, 2),
        "leak_avg": data.get("leakAvg"),
        "spo2_avg": data.get("spo2Avg"),
        "score": score.get("totalScore"),
        "score_title": score.get("summaryTitle"),
        "score_summary": score.get("summary"),
        "polled_at": datetime.now(TZ).isoformat(),
    }


class RemotCloudClient:
    """Async Remot cloud client. session must be aiohttp-like (get/post async CM)."""

    def __init__(self, session, secrets: dict, on_tokens_updated=None) -> None:
        sec = dict(secrets)
        for k in ("access_token", "refresh_token", "serial", "terminal_id", "base_url"):
            if not sec.get(k):
                raise ValueError(f"missing secret: {k}")
        sec.setdefault("client_id", "app_ios")
        sec.setdefault("terminal", "app_ios")
        sec.setdefault("terminal_version", "1.01.02")
        self._session = session
        self.secrets = sec
        self._on_tokens_updated = on_tokens_updated

    async def _get_json(self, path: str) -> dict:
        url = self.secrets["base_url"] + path
        async with self._session.get(url, headers=api_headers(self.secrets)) as resp:
            if resp.status in (401, 403):  # check status before parsing (may be non-JSON)
                raise CloudAuthError(f"HTTP {resp.status}")
            if resp.status != 200:  # 500 etc. must not be parsed as a normal result
                # Never interpolate the URL: it carries the cloud serial and this
                # text reaches home-assistant.log at WARNING.
                raise RuntimeError(f"HTTP {resp.status}")
            return await resp.json()

    async def refresh(self) -> None:
        body = urlencode({
            "grant_type": "refresh_token",
            "refresh_token": self.secrets["refresh_token"],
            "client_id": self.secrets["client_id"],
            "terminal-id": self.secrets["terminal_id"],
        }).encode()
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "terminal-version": self.secrets["terminal_version"],
            "terminal": self.secrets["terminal"],
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
        }
        async with self._session.post(
            f"{self.secrets['base_url']}/api1/oauth2/token", data=body, headers=headers
        ) as resp:
            if resp.status in (401, 403):  # status before parsing (may be non-JSON)
                raise CloudAuthError(f"refresh HTTP {resp.status}")
            if resp.status != 200:
                raise RuntimeError(f"refresh HTTP {resp.status}")
            j = await resp.json()
        if not j.get("success"):
            raise CloudAuthError(f"refresh failed: {j.get('code')} {j.get('msg')}")
        data = j["data"]
        self.secrets["access_token"] = data["accessToken"]
        if data.get("refreshToken"):
            self.secrets["refresh_token"] = data["refreshToken"]
        self.secrets["token_refreshed_at"] = now_iso()
        self.secrets["expires_in"] = data.get("expiresIn")
        if self._on_tokens_updated is not None:
            await self._on_tokens_updated(self.secrets)

    def update_tokens(self, tokens: dict) -> None:
        """Swap in tokens obtained by the options flow without rebuilding the client."""
        for key in ("access_token", "refresh_token", "expires_in"):
            if tokens.get(key) is not None:
                self.secrets[key] = tokens[key]
        self.secrets["token_refreshed_at"] = now_iso()

    def access_token_stale(self) -> bool:
        """True when the access token is past 3/4 of its lifetime.

        Refreshing proactively matters because the vendor rotates the refresh
        token on every use: the chain stays alive only while we keep using the
        current one, and a dead refresh token comes back as a bare HTTP 500.
        """
        issued_raw = self.secrets.get("token_refreshed_at")
        if not issued_raw:
            return True
        try:
            issued = datetime.fromisoformat(issued_raw)
        except ValueError:
            return True
        lifetime = self.secrets.get("expires_in") or 28800
        age = (datetime.now(TZ) - issued).total_seconds()
        return age >= lifetime * 0.75

    async def ensure_auth(self) -> None:
        if self.access_token_stale():
            await self.refresh()
            return
        try:
            card = await self._get_json("/api2/home/card/info?type=3")
            if card.get("success"):
                return
            if card.get("code") in (-401, 401, 403) or "认证" in str(card.get("msg") or ""):
                await self.refresh()
        except CloudAuthError:
            await self.refresh()

    async def _fetch_day(self, day: datetime) -> dict:
        midnight = day.replace(hour=0, minute=0, second=0, microsecond=0)
        ms = int(midnight.timestamp() * 1000)
        path = f"/api2/ventilator/report/day?serial={self.secrets['serial']}&time={ms}"
        body = await self._get_json(path)
        if body.get("success") is False and body.get("code") in (-1, 401, 403):
            raise CloudAuthError(body.get("msg") or "auth failed")
        return body

    async def pick_report(self) -> dict:
        """Prefer yesterday's night; fall back today/older, then the home card."""
        today = datetime.now(TZ)
        for days in (1, 0, 2, 3):
            day = today - timedelta(days=days)
            body = await self._fetch_day(day)
            m = metrics_from_day(body)
            if m and (m.get("treat_time_s") or 0) > 0:
                m["source"] = "day"
                return m
        card = await self._get_json("/api2/home/card/info?type=3")
        if not card.get("success") or not isinstance(card.get("data"), dict) or not card["data"]:
            # A failed card response must not masquerade as a normal card result.
            raise RuntimeError(f"cloud card fallback failed: code={card.get('code')} msg={card.get('msg')}")
        m = metrics_from_card(card["data"])
        m["source"] = "card"
        return m
