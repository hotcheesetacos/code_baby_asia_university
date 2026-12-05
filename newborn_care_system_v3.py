# -*- coding: utf-8 -*-
"""
新生兒 28 天照護系統（提案系統）— 依需求規格 3.1 ~ 3.6 實作
只使用 Python 標準庫（3.8+），資料存成 JSON。

執行方式：
    python newborn_care_system.py          # 互動式選單
    python newborn_care_system.py demo     # 自動示範完整流程

注意：疫苗時程、警示門檻皆為「示範用預設值」，集中放在檔案最上方的設定區，
正式使用前請對照衛福部疾管署公告與醫師建議調整。本程式不能取代醫療判斷。
"""
import json
import secrets
import sys
from dataclasses import dataclass, field, asdict
from datetime import date, datetime, timedelta
from pathlib import Path

DATA_FILE = Path("newborn_data.json")

# ───────────────────────── 設定區 ─────────────────────────
# 3.5 疫苗時程：(名稱, 出生後第幾個月；0 = 出生 24 小時內)。請依最新公告確認。
VACCINE_SOURCE = "衛福部疾病管制署「現行兒童預防接種時程表」（114 年 1 月版）"
VACCINE_SCHEDULE = [
    ("B 型肝炎疫苗 第1劑", 0),
    ("B 型肝炎疫苗 第2劑", 1),
    ("五合一疫苗 第1劑", 2),
    ("13 價肺炎鏈球菌疫苗 第1劑", 2),
    ("五合一疫苗 第2劑", 4),
    ("13 價肺炎鏈球菌疫苗 第2劑", 4),
    ("卡介苗", 5),
    ("五合一疫苗 第3劑", 6),
    ("B 型肝炎疫苗 第3劑", 6),
    ("水痘疫苗", 12),
    ("MMR 疫苗", 12),
    ("13 價肺炎鏈球菌疫苗 第3劑", 12),
    ("日本腦炎疫苗 第1劑", 15),
    ("五合一疫苗 第4劑", 18),
    ("A 型肝炎疫苗 第1劑", 18),
    ("A 型肝炎疫苗 第2劑", 27),
    ("日本腦炎疫苗 第2劑", 27),
    ("MMR 疫苗 第2劑", 60),
    ("DTaP-IPV 疫苗", 60),
]
VACCINE_NOTES = {
    "B 型肝炎疫苗 第1劑": "出生 24 小時內儘速接種（新生兒期唯一需要打的疫苗）",
    "B 型肝炎疫苗 第2劑": "滿 1 個月",
    "卡介苗": "出生滿 5 個月起，建議 5–8 個月內接種",
    "13 價肺炎鏈球菌疫苗 第3劑": "建議 12–15 個月",
    "MMR 疫苗 第2劑": "滿 5 歲至入國小前",
    "DTaP-IPV 疫苗": "滿 5 歲至入國小前",
}
REMIND_DAYS_BEFORE = 3  # 施打日前幾天開始提醒

# 3.1 兩種照護模式的預設警示門檻（主要照顧者可修改）
DEFAULT_THRESHOLDS = {
    "term": {          # 一般足月兒
        "temp_high": 38.0, "temp_low": 36.0, "spo2_low": 95,
        "feeds_min": 8, "wet_diapers_min": 6, "bili_by_day": {1: 5, 2: 10, 3: 13, 4: 15},
    },
    "preterm": {       # 早產兒／低體重兒：標準更嚴格
        "temp_high": 37.8, "temp_low": 36.3, "spo2_low": 96,
        "feeds_min": 8, "wet_diapers_min": 6, "bili_by_day": {1: 4, 2: 8, 3: 11, 4: 13},
    },
}
# 日常作息門檻（每日合計）。數值為 None 代表「不檢查」。示範預設值，請依醫師建議調整。
DAILY_DEFAULTS = {
    "feed_once_max": 180,            # 單次喝奶量上限 (ml)
    "ml_min": None, "ml_max": 1000,  # 每日奶量 (ml)：母乳親餵無法量 ml，所以下限預設不檢查
    "feeds_max": 16,                 # 每日餵奶次數上限（下限 feeds_min 原本就有）
    "sleep_min": 11, "sleep_max": 20,        # 每日睡眠 (小時)
    "wet_diapers_max": 20,           # 每日溼尿布 (片)（下限 wet_diapers_min 原本就有）
    "stool_min": 1, "stool_max": 12,         # 每日大便 (次)
}
for _m in DEFAULT_THRESHOLDS.values():
    for _k, _v in DAILY_DEFAULTS.items():
        _m.setdefault(_k, _v)

MODE_NAME = {"term": "一般足月兒模式", "preterm": "早產兒／低體重兒專屬模式"}

# 3.3 角色權限
PERMISSIONS = {
    "primary": {"log_routine", "log_vitals", "log_growth", "set_threshold",
                "export_report", "manage_roles", "receive_alerts", "view_records", "manage_vaccines"},
    "co":      {"log_routine", "receive_alerts"},
}
ROLE_NAME = {"primary": "主要照顧者", "co": "協同照顧者"}
ACTION_NAME = {"log_routine": "記錄日常作息", "log_vitals": "記錄生命徵象", "log_growth": "記錄成長數據",
               "set_threshold": "設定異常警示門檻", "export_report": "匯出健康報告",
               "manage_roles": "管理照顧者權限", "view_records": "管理病歷庫", "manage_vaccines": "管理疫苗項目"}


class PermissionDenied(Exception):
    pass


# ───────────────────────── 資料模型 ─────────────────────────
@dataclass
class Caregiver:
    name: str
    role: str  # "primary" | "co"


@dataclass
class Baby:
    name: str
    birth: str            # ISO 日期
    mode: str             # "term" | "preterm"
    thresholds: dict = field(default_factory=dict)
    caregivers: list = field(default_factory=list)
    routine: list = field(default_factory=list)    # 3.2 日常作息
    vitals: list = field(default_factory=list)     # 3.2 生命徵象
    growth: list = field(default_factory=list)     # 3.4 成長
    alerts: list = field(default_factory=list)     # 異常警示歷史
    visits: list = field(default_factory=list)     # 就醫診斷
    meds: list = field(default_factory=list)       # 處方用藥
    notifications: list = field(default_factory=list)
    vaccines_done: list = field(default_factory=list)
    custom_vaccines: list = field(default_factory=list)   # 自訂疫苗：{name, due, note}

    # ---- 基本 ----
    @property
    def birth_date(self):
        return date.fromisoformat(self.birth)

    def age_days(self, today=None):
        return ((today or date.today()) - self.birth_date).days

    def role_of(self, who):
        for c in self.caregivers:
            if c["name"] == who:
                return c["role"]
        raise PermissionDenied(f"{who} 不是此寶寶的照顧者")


# ───────────────────────── 系統核心 ─────────────────────────
class CareSystem:
    def __init__(self, baby: Baby):
        self.baby = baby
        for k, v in DEFAULT_THRESHOLDS[baby.mode].items():   # 舊資料沒有的新門檻，自動補上預設值
            baby.thresholds.setdefault(k, v)
        for r in baby.routine + baby.growth + baby.vitals:   # 每筆紀錄都有唯一編號，刪除時才不會刪錯（舊資料自動補上）
            r.setdefault("id", secrets.token_hex(4))

    # ---- 3.1 建檔 ----
    @classmethod
    def create(cls, name, birth, mode, primary_name):
        if mode not in MODE_NAME:
            raise ValueError("mode 必須是 term 或 preterm")
        baby = Baby(name=name, birth=birth, mode=mode,
                    thresholds=json.loads(json.dumps(DEFAULT_THRESHOLDS[mode])))
        baby.caregivers.append(asdict(Caregiver(primary_name, "primary")))
        return cls(baby)

    # ---- 3.3 權限 ----
    def _check(self, who, action):
        role = self.baby.role_of(who)
        if action not in PERMISSIONS[role]:
            raise PermissionDenied(f"{ROLE_NAME[role]}「{who}」沒有權限：{ACTION_NAME.get(action, action)}，請由主要照顧者操作")

    def add_caregiver(self, by, name, role):
        self._check(by, "manage_roles")
        self.baby.caregivers.append(asdict(Caregiver(name, role)))

    def rename_caregiver(self, by, old, new):
        """主要照顧者修改照顧者的名稱（= 登入帳號名稱），過去的紀錄與通知會跟著改成新名稱。"""
        self._check(by, "manage_roles")
        new = new.strip()
        if not 1 <= len(new) <= 20:
            raise ValueError("帳號名稱需為 1～20 個字")
        names = [c["name"] for c in self.baby.caregivers]
        if old not in names:
            raise ValueError("找不到這位照顧者")
        if new == old:
            return
        if new in names:
            raise ValueError("這個帳號名稱已經有人使用")
        for c in self.baby.caregivers:
            if c["name"] == old:
                c["name"] = new
        for n in self.baby.notifications:
            if n["to"] == old:
                n["to"] = new
        for r in self.baby.routine + self.baby.vitals:
            if r["by"] == old:
                r["by"] = new

    def remove_caregiver(self, by, name):
        """主要照顧者刪除協同照顧者（主要照顧者不能被刪除）。他之前記錄的資料會保留。"""
        self._check(by, "manage_roles")
        c = next((c for c in self.baby.caregivers if c["name"] == name), None)
        if c is None:
            raise ValueError("找不到這位照顧者")
        if c["role"] != "co":
            raise ValueError("只能刪除協同照顧者的帳號")
        self.baby.caregivers.remove(c)
        self.baby.notifications = [n for n in self.baby.notifications if n["to"] != name]

    def set_threshold(self, by, key, value):
        self._check(by, "set_threshold")
        if key not in self.baby.thresholds:
            raise KeyError(key)
        self.baby.thresholds[key] = value

    # ---- 3.2 / 3.4 記錄 ----
    def log_routine(self, by, kind, value, when=None):
        """kind: feed(ml) / sleep(小時) / wet(次) / stool(次)"""
        self._check(by, "log_routine")
        self.baby.routine.append({"id": secrets.token_hex(4), "t": (when or datetime.now()).isoformat(timespec="minutes"),
                                  "kind": kind, "value": value, "by": by})

    @staticmethod
    def _find(rows, rid):
        for r in rows:
            if r.get("id") == rid:
                return r
        raise ValueError("找不到這筆紀錄（可能已被刪除），請重新整理頁面")

    def _drop_alerts(self, prefix):
        """移除 key 以 prefix 開頭的警示，以及對應的通知（病歷庫的警示歷史與「通知」分頁都會跟著更新）。"""
        gone = [a for a in self.baby.alerts if a.get("key", "").startswith(prefix)]
        self.baby.alerts = [a for a in self.baby.alerts if a not in gone]
        self.baby.notifications = [n for n in self.baby.notifications if not n.get("key", "").startswith(prefix)]
        return len(gone)

    def delete_routine(self, by, rid):
        """刪除一筆日常作息：主要照顧者可刪任何一筆，協同照顧者只能刪自己記的。
        刪除後立刻重新檢查當天，不再成立的警示會被撤銷。"""
        role = self.baby.role_of(by)
        r = self._find(self.baby.routine, rid)
        if role != "primary" and r["by"] != by:
            raise PermissionDenied(f"{ROLE_NAME[role]}「{by}」只能刪除自己記錄的資料")
        self.baby.routine.remove(r)
        return self.sync_routine_alerts(date.fromisoformat(r["t"][:10]))

    def edit_routine_group(self, by, rids, values):
        """修改同一個時間的紀錄。values = {"feed": 60, "sleep": None, ...}，None 代表這一項不要了。"""
        role = self.baby.role_of(by)
        recs = [self._find(self.baby.routine, i) for i in rids]
        if not recs:
            raise ValueError("找不到這筆紀錄（可能已被刪除），請重新整理頁面")
        if len({(r["t"], r["by"]) for r in recs}) != 1:
            raise ValueError("只能一次修改同一個時間、同一個人記錄的資料")
        if role != "primary" and recs[0]["by"] != by:
            raise PermissionDenied(f"{ROLE_NAME[role]}「{by}」只能修改自己記錄的資料")
        names = {"feed": "喝奶量", "sleep": "睡眠", "wet": "溼尿布", "stool": "大便"}
        for k, v in values.items():
            if k not in names:
                raise ValueError("未知的作息類別")
            if v is not None and v < 0:
                raise ValueError(f"{names[k]}不能輸入負數")
        if all(v is None for v in values.values()):
            raise ValueError("至少要保留一項；整筆都不要的話，請按「刪除」")
        t, who = recs[0]["t"], recs[0]["by"]
        for k, v in values.items():   # 盡量原地修改，保留原本的編號，別人還停在舊頁面時也不會誤刪或找不到
            same = [r for r in recs if r["kind"] == k]
            if v is None:
                for r in same:
                    self.baby.routine.remove(r)
            elif same:
                same[0]["value"] = v
                for r in same[1:]:
                    self.baby.routine.remove(r)
            else:
                self.baby.routine.append({"id": secrets.token_hex(4), "t": t, "kind": k, "value": v, "by": who})
        return self.sync_routine_alerts(date.fromisoformat(t[:10]))

    def sync_routine_alerts(self, day):
        """某一天的作息被刪除或修改後，讓「安全通知」與「病歷庫的異常警示歷史」跟著更新：
        不再成立的警示撤銷；數字變了的更新；修改後新超標的立刻補發。"""
        prefix = f"{day.isoformat()}|"
        _, high, low, keys = self._routine_findings(day, final=True)
        now = {keys[m]: ("警告", m) for m in high}
        now.update({keys[m]: ("提醒", m) for m in low})
        had, removed, updated = set(), 0, 0
        for a in list(self.baby.alerts):
            k = a.get("key", "")
            if not k.startswith(prefix):
                continue
            had.add(k)
            if k in now:
                level, msg = now[k]
                if a["msg"] != msg:
                    a["msg"], a["level"] = msg, level
                    for n in self.baby.notifications:
                        if n.get("key") == k:
                            n["msg"], n["level"] = msg, level
                    updated += 1
            else:
                self.baby.alerts.remove(a)
                self.baby.notifications = [n for n in self.baby.notifications if n.get("key") != k]
                removed += 1
        added = []
        for k, (level, msg) in now.items():   # 「太少」要等使用者按檢查才會新增；「太多」立刻補發
            if k.endswith("|max") and k not in had:
                self._alert(level, msg, key=k)
                added.append(msg)
        return {"removed": removed, "updated": updated, "added": added}

    def delete_growth(self, by, gid):
        """刪除一筆成長紀錄（只有主要照顧者）。"""
        self._check(by, "log_growth")
        for g in self.baby.growth:
            if g.get("id") == gid:
                self.baby.growth.remove(g)
                return
        raise ValueError("找不到這筆紀錄（可能已被刪除），請重新整理頁面")

    @staticmethod
    def _validate_vitals(temp, spo2, bili):
        for label, v in (("體溫", temp), ("血氧", spo2), ("黃疸指數", bili)):
            if v is not None and v < 0:
                raise ValueError(f"{label}不能輸入負數")
        if spo2 is not None and spo2 > 100:
            raise ValueError("血氧不能超過 100%")

    def log_vitals(self, by, temp=None, spo2=None, bilirubin=None, when=None):
        self._check(by, "log_vitals")
        self._validate_vitals(temp, spo2, bilirubin)
        when = when or datetime.now()
        rec = {"id": secrets.token_hex(4), "t": when.isoformat(timespec="minutes"), "temp": temp,
               "spo2": spo2, "bili": bilirubin, "by": by}
        self.baby.vitals.append(rec)
        self._check_vitals(rec, when.date())

    def delete_vitals(self, by, vid):
        """刪除一筆生命徵象（只有主要照顧者），由它產生的異常警示與通知一併撤銷。"""
        self._check(by, "log_vitals")
        rec = self._find(self.baby.vitals, vid)
        self.baby.vitals.remove(rec)
        return {"removed": self._drop_alerts(f"vit|{vid}|"), "updated": 0, "added": []}

    def edit_vitals(self, by, vid, temp, spo2, bili):
        """修改一筆生命徵象：舊數值產生的警示撤銷，再用新數值重新檢查。"""
        self._check(by, "log_vitals")
        self._validate_vitals(temp, spo2, bili)
        if temp is None and spo2 is None and bili is None:
            raise ValueError("至少要保留一項數值；整筆都不要的話，請按「刪除」")
        rec = self._find(self.baby.vitals, vid)
        rec.update(temp=temp, spo2=spo2, bili=bili)
        removed = self._drop_alerts(f"vit|{vid}|")
        n = len(self.baby.alerts)
        self._check_vitals(rec, date.fromisoformat(rec["t"][:10]))
        return {"removed": removed, "updated": 0, "added": [a["msg"] for a in self.baby.alerts[n:]]}

    def log_growth(self, by, weight_g, height_cm, head_cm, when=None):
        self._check(by, "log_growth")
        for label, v in (("體重", weight_g), ("身長", height_cm), ("頭圍", head_cm)):
            if v < 0:
                raise ValueError(f"{label}不能輸入負數")
            if v == 0:
                raise ValueError(f"{label}必須大於 0")
        d = (when or date.today())
        self.baby.growth.append({"id": secrets.token_hex(4), "d": d.isoformat(), "weight_g": weight_g,
                                 "height_cm": height_cm, "head_cm": head_cm})

    # ---- 異常警示（3.2 / 3.3）----
    def _alert(self, level, msg, when=None, key=None):
        rec = {"t": (when or datetime.now()).isoformat(timespec="minutes"),
               "level": level, "msg": msg}
        if key:
            rec["key"] = key
        if any(a["t"][:10] == rec["t"][:10] and a.get("key", a["msg"]) == (key or msg) for a in self.baby.alerts):
            return  # 同一天內相同警示不重複發送（作息數值持續增加時，同一項只通知一次）
        self.baby.alerts.append(rec)
        # 所有照顧者都會收到安全通知
        for c in self.baby.caregivers:
            self.baby.notifications.append({"to": c["name"], **rec})

    def _check_vitals(self, rec, day):
        th = self.baby.thresholds
        vid = rec.get("id")
        K = lambda name: f"vit|{vid}|{name}" if vid else None
        if rec["temp"] is not None:
            if rec["temp"] >= th["temp_high"]:
                self._alert("緊急", f"體溫 {rec['temp']}°C 偏高（門檻 {th['temp_high']}）。"
                            "未滿 3 個月嬰兒發燒請立即就醫。", key=K("temp"))
            elif rec["temp"] < th["temp_low"]:
                self._alert("緊急", f"體溫 {rec['temp']}°C 偏低（門檻 {th['temp_low']}），請保暖並就醫評估。", key=K("temp"))
        if rec["spo2"] is not None and rec["spo2"] < th["spo2_low"]:
            self._alert("緊急", f"血氧 {rec['spo2']}% 低於門檻 {th['spo2_low']}%，請立即檢查呼吸並就醫。", key=K("spo2"))
        if rec["bili"] is not None:
            age = max(1, self.baby.age_days(day) + 1)
            table = {int(k): v for k, v in th["bili_by_day"].items()}  # JSON 會把鍵變字串
            limit = table[min(age, max(table))]
            if rec["bili"] >= limit:
                self._alert("警告", f"第 {age} 天黃疸指數 {rec['bili']} mg/dL 超過警示值 {limit}，請回診檢查。", key=K("bili"))

    def daily_check(self, day=None, final=True, kinds=None):
        """檢查某一天的日常作息是否異常。
        太多（上限）：每次記錄後即時檢查。太少（下限）：一天還沒結束無法判斷，所以 final=True 才檢查。
        門檻是 None 代表不檢查。kinds：只檢查這幾類紀錄（feed/sleep/wet/stool），None 代表全部。"""
        day = day or date.today()
        totals, high, low, keys = self._routine_findings(day, final, kinds)
        for m in high:
            self._alert("警告", m, key=keys[m])
        for m in low:
            self._alert("提醒", m, key=keys[m])
        return {**totals, "alerts": high + low, "high": high, "low": low}

    def _routine_findings(self, day, final=True, kinds=None):
        """只計算、不發警示。回傳 (當日總量, 太多的訊息, 太少的訊息, 訊息對應的 key)。"""
        th, age = self.baby.thresholds, self.baby.age_days(day)
        pre = "今日" if day == date.today() else f"{day.month}/{day.day} "
        want = lambda k: kinds is None or k in kinds
        rows = [r for r in self.baby.routine if r["t"][:10] == day.isoformat()]
        of = lambda k: [r["value"] for r in rows if r["kind"] == k]
        feed_list = of("feed")
        feeds, ml = len(feed_list), sum(feed_list)
        sleep, wet, stool = sum(of("sleep")), sum(of("wet")), sum(of("stool"))
        high, low, keys = [], [], {}

        def _add(lst, msg, key):
            lst.append(msg)
            keys[msg] = key
        once = th.get("feed_once_max")
        if once is not None and feed_list and want("feed") and max(feed_list) > once:
            _add(high, f"{pre}單次喝奶量 {max(feed_list):g} ml，超過上限 {once:g} ml", f"{day}|單次喝奶|max")
        for label, v, unit, kmin, kmax, kind in [
                ("喝奶總量", ml, "ml", "ml_min", "ml_max", "feed"), ("餵奶", feeds, "次", "feeds_min", "feeds_max", "feed"),
                ("睡眠", sleep, "小時", "sleep_min", "sleep_max", "sleep"),
                ("溼尿布", wet, "片", "wet_diapers_min", "wet_diapers_max", "wet"),
                ("大便", stool, "次", "stool_min", "stool_max", "stool")]:
            if not want(kind):
                continue
            top, bottom = th.get(kmax), th.get(kmin)
            if top is not None and v > top:
                _add(high, f"{pre}{label} {v:g} {unit}，超過上限 {top:g} {unit}，請留意是否異常", f"{day}|{label}|max")
            if final and bottom is not None and v < bottom:
                if kmin in ("ml_min", "sleep_min") and v == 0:
                    continue   # 完全沒有紀錄的奶量、睡眠無法判斷
                if kmin in ("wet_diapers_min", "stool_min") and age < 5:
                    continue   # 出生前幾天尿布與大便本來就少，從第 5 天起才檢查
                _add(low, f"{pre}{label} {v:g} {unit}，少於下限 {bottom:g} {unit}", f"{day}|{label}|min")
        return ({"feeds": feeds, "ml": ml, "sleep": sleep, "wet": wet, "stool": stool}, high, low, keys)

    # ---- 3.4 成長趨勢 ----
    def growth_trend(self):
        g = sorted(self.baby.growth, key=lambda x: x["d"])
        if len(g) < 2:
            return "成長紀錄不足（至少需要 2 筆）"
        a, b = g[0], g[-1]
        days = (date.fromisoformat(b["d"]) - date.fromisoformat(a["d"])).days or 1
        gain = (b["weight_g"] - a["weight_g"]) / days
        txt = [f"體重平均每日 {gain:+.1f} g",
               f"身長 {b['height_cm'] - a['height_cm']:+.1f} cm",
               f"頭圍 {b['head_cm'] - a['head_cm']:+.1f} cm"]
        if days >= 7 and self.baby.age_days(date.fromisoformat(b["d"])) >= 10 and gain < 15:
            self._alert("警告", f"體重成長偏慢（每日 {gain:.1f} g），建議與醫師討論餵養。")
            txt.append("⚠ 成長偏慢")
        return "；".join(txt)

    # ---- 3.5 疫苗 ----
    def vaccine_plan(self):
        plan = []
        done = self.baby.vaccines_done
        for name, months in VACCINE_SCHEDULE:
            due = self.baby.birth_date if months == 0 else _add_months(self.baby.birth_date, months)
            plan.append({"name": name, "due": due.isoformat(), "note": VACCINE_NOTES.get(name, ""),
                         "done": name in done, "custom": False})
        for c in self.baby.custom_vaccines:
            plan.append({"name": c["name"], "due": c["due"], "note": c.get("note", ""),
                         "done": c["name"] in done, "custom": True})
        plan.sort(key=lambda v: v["due"])   # 穩定排序：同一天維持原順序
        return plan

    def add_custom_vaccine(self, by, name, due, note=""):
        """自訂疫苗（例如自費的輪狀病毒、流感疫苗）。名稱不能與既有疫苗重複。"""
        self._check(by, "manage_vaccines")
        name, note = name.strip(), note.strip()
        if not name:
            raise ValueError("請輸入疫苗名稱")
        try:
            date.fromisoformat(due)
        except ValueError:
            raise ValueError("預定接種日期格式不正確")
        if name in [n for n, _ in VACCINE_SCHEDULE] or name in [c["name"] for c in self.baby.custom_vaccines]:
            raise ValueError("已經有同名的疫苗")
        self.baby.custom_vaccines.append({"name": name, "due": due, "note": note})

    def remove_custom_vaccine(self, by, name):
        self._check(by, "manage_vaccines")
        if name not in [c["name"] for c in self.baby.custom_vaccines]:
            raise ValueError("只能刪除自訂疫苗")
        self.baby.custom_vaccines = [c for c in self.baby.custom_vaccines if c["name"] != name]
        if name in self.baby.vaccines_done:
            self.baby.vaccines_done.remove(name)

    def vaccine_reminders(self, today=None):
        today = today or date.today()
        out = []
        for v in self.vaccine_plan():
            if v["done"]:
                continue
            left = (date.fromisoformat(v["due"]) - today).days
            if 0 <= left <= REMIND_DAYS_BEFORE:
                msg = f"疫苗提醒：{v['name']} 預定 {v['due']} 施打（還有 {left} 天）"
                out.append(msg)
                for c in self.baby.caregivers:
                    n = {"to": c["name"], "level": "提醒", "t": today.isoformat(), "msg": msg}
                    if n not in self.baby.notifications:  # 同一天不重複通知
                        self.baby.notifications.append(n)
        return out

    def mark_vaccinated(self, by, name):
        self._check(by, "log_vitals")  # 主要照顧者才可確認施打
        if name not in self.baby.vaccines_done:
            self.baby.vaccines_done.append(name)

    # ---- 3.6 病歷庫 ----
    def add_visit(self, by, diagnosis, note="", when=None):
        self._check(by, "view_records")
        self.baby.visits.append({"d": (when or date.today()).isoformat(),
                                 "diagnosis": diagnosis, "note": note})

    def add_medication(self, by, drug, dose, days, when=None):
        self._check(by, "view_records")
        self.baby.meds.append({"d": (when or date.today()).isoformat(),
                               "drug": drug, "dose": dose, "days": days})

    def export_report(self, by, path=None):
        """匯出完整健康報告（Markdown，可直接給醫師看）。"""
        self._check(by, "export_report")
        b = self.baby
        L = [f"# {b.name} 寶寶健康病歷庫",
             f"- 出生日期：{b.birth}（目前 {b.age_days()} 天）",
             f"- 照護模式：{MODE_NAME[b.mode]}",
             "", "## 成長紀錄", "| 日期 | 體重(g) | 身長(cm) | 頭圍(cm) |", "|---|---|---|---|"]
        L += [f"| {g['d']} | {g['weight_g']} | {g['height_cm']} | {g['head_cm']} |"
              for g in sorted(b.growth, key=lambda x: x['d'])]
        L += ["", f"成長趨勢：{self.growth_trend()}", "", "## 生命徵象"]
        L += [f"- {v['t']}　體溫 {v['temp']}　血氧 {v['spo2']}　黃疸 {v['bili']}" for v in b.vitals]
        L += ["", "## 異常警示歷史"] + [f"- [{a['level']}] {a['t']}　{a['msg']}" for a in b.alerts]
        L += ["", "## 就醫診斷"] + [f"- {v['d']}　{v['diagnosis']}　{v['note']}" for v in b.visits]
        L += ["", "## 處方用藥"] + [f"- {m['d']}　{m['drug']}　{m['dose']}　{m['days']} 天" for m in b.meds]
        L += ["", "## 疫苗接種"] + [f"- {'✔' if v['done'] else '○'} {v['name']}（{v['due']}）"
                                     for v in self.vaccine_plan()]
        L += ["", f"疫苗時程資料來源：{VACCINE_SOURCE}（請以疾管署最新公告為準）"]
        text = "\n".join(L)
        if path:
            Path(path).write_text(text, encoding="utf-8")
        return text

    # ---- 儲存 ----
    def save(self, path=DATA_FILE):
        Path(path).write_text(json.dumps(asdict(self.baby), ensure_ascii=False, indent=2),
                              encoding="utf-8")

    @classmethod
    def load(cls, path=DATA_FILE):
        return cls(Baby(**json.loads(Path(path).read_text(encoding="utf-8"))))


def _add_months(d: date, months: int) -> date:
    y, m = divmod(d.month - 1 + months, 12)
    y, m = d.year + y, m + 1
    last = [31, 29 if y % 4 == 0 and (y % 100 or y % 400 == 0) else 28, 31, 30, 31, 30,
            31, 31, 30, 31, 30, 31][m - 1]
    return date(y, m, min(d.day, last))


# ───────────────────────── 示範 ─────────────────────────
def demo():
    print("=== 3.1 建立新生兒檔案（早產兒模式）===")
    today = date.today()
    s = CareSystem.create("小寶", (today - timedelta(days=13)).isoformat(), "preterm", "媽媽")
    s.add_caregiver("媽媽", "奶奶", "co")
    print(f"{s.baby.name}｜{MODE_NAME[s.baby.mode]}｜出生第 {s.baby.age_days()} 天")

    print("\n=== 3.3 權限：協同照顧者可記作息，但不能記生命徵象 ===")
    now = datetime.now()
    for i in range(6):
        s.log_routine("奶奶", "feed", 60, now.replace(hour=6 + i * 2, minute=0))
    s.log_routine("奶奶", "wet", 4, now)
    s.log_routine("奶奶", "sleep", 9, now)
    try:
        s.log_vitals("奶奶", temp=36.8)
    except PermissionDenied as e:
        print("✗ 已攔截：", e)
    try:
        s.set_threshold("奶奶", "temp_high", 39)
    except PermissionDenied as e:
        print("✗ 已攔截：", e)

    print("\n=== 3.2 生命徵象與異常警示 ===")
    s.log_vitals("媽媽", temp=36.7, spo2=98, bilirubin=7)
    s.log_vitals("媽媽", temp=38.2, spo2=94, bilirubin=14)
    print("今日作息檢查：", s.daily_check())

    print("\n=== 3.4 成長紀錄與趨勢 ===")
    s.log_growth("媽媽", 2100, 46.0, 32.0, today - timedelta(days=13))
    s.log_growth("媽媽", 2250, 46.8, 32.5, today)
    print(s.growth_trend())

    print("\n=== 3.5 疫苗時程 ===")
    for v in s.vaccine_plan()[:4]:
        print(f"  {v['due']}  {v['name']}")
    s.baby.birth = (today - timedelta(days=28)).isoformat()  # 模擬滿 1 個月前夕
    for m in s.vaccine_reminders(today + timedelta(days=2)):
        print("  🔔", m)

    print("\n=== 3.6 病歷庫與報告匯出 ===")
    s.add_visit("媽媽", "新生兒黃疸，建議照光觀察", "門診追蹤")
    s.add_medication("媽媽", "益生菌", "每日 1 包", 14)
    try:
        s.export_report("奶奶")
    except PermissionDenied as e:
        print("✗ 已攔截：", e)
    s.export_report("媽媽", "baby_report.md")
    print("✔ 已匯出 baby_report.md")

    print("\n=== 奶奶收到的通知 ===")
    for n in s.baby.notifications:
        if n["to"] == "奶奶":
            print(f"  [{n['level']}] {n['msg']}")
    s.save()
    print(f"\n資料已存到 {DATA_FILE}")


# ───────────────────────── 互動選單 ─────────────────────────
def menu():
    if DATA_FILE.exists():
        s = CareSystem.load()
        print(f"已載入 {s.baby.name} 的資料")
    else:
        print("— 建立新生兒基本檔案 —")
        name = input("寶寶名字：").strip()
        birth = input("出生日期 (YYYY-MM-DD)：").strip()
        mode = "preterm" if input("早產兒／低體重兒？(y/N)：").lower() == "y" else "term"
        s = CareSystem.create(name, birth, mode, input("主要照顧者名字：").strip())

    items = ["記錄喝奶(ml)", "記錄睡眠(小時)", "記錄尿布", "記錄生命徵象", "記錄成長",
             "今日檢查", "疫苗時程", "新增就醫紀錄", "匯出報告", "查看通知", "新增照顧者"]
    while True:
        print("\n" + " ".join(f"{i + 1}.{t}" for i, t in enumerate(items)) + "  0.存檔離開")
        c = input("選擇：").strip()
        if c == "0":
            s.save(); print("已存檔。"); return
        try:
            if c in {"1", "2", "3", "4", "5", "8", "9", "11"}:
                who = input("你是誰（照顧者名字）：").strip()
            if c == "1":
                s.log_routine(who, "feed", float(input("毫升：")))
            elif c == "2":
                s.log_routine(who, "sleep", float(input("小時：")))
            elif c == "3":
                s.log_routine(who, "wet", int(input("溼尿布片數：")))
            elif c == "4":
                t = input("體溫(可空白)："); o = input("血氧(可空白)："); b = input("黃疸(可空白)：")
                s.log_vitals(who, float(t) if t else None, float(o) if o else None,
                             float(b) if b else None)
            elif c == "5":
                s.log_growth(who, float(input("體重(g)：")), float(input("身長(cm)：")),
                             float(input("頭圍(cm)：")))
                print(s.growth_trend())
            elif c == "6":
                print(s.daily_check())
            elif c == "7":
                for v in s.vaccine_plan():
                    print(f"  {'✔' if v['done'] else '○'} {v['due']}  {v['name']}")
                for m in s.vaccine_reminders():
                    print("  🔔", m)
            elif c == "8":
                s.add_visit(who, input("診斷："), input("備註："))
            elif c == "9":
                p = f"{s.baby.name}_report.md"
                s.export_report(who, p); print("已匯出", p)
            elif c == "10":
                for n in s.baby.notifications[-10:]:
                    print(f"  → {n['to']} [{n['level']}] {n['msg']}")
            elif c == "11":
                s.add_caregiver(who, input("新照顧者："), "co" if input("協同？(Y/n)：").lower() != "n" else "primary")
        except PermissionDenied as e:
            print("✗", e)
        except (ValueError, KeyError) as e:
            print("輸入有誤：", e)
        for a in s.baby.alerts[-3:]:
            if a["t"][:16] == datetime.now().isoformat(timespec="minutes"):
                print(f"🚨 [{a['level']}] {a['msg']}")


if __name__ == "__main__":
    demo() if len(sys.argv) > 1 and sys.argv[1] == "demo" else menu()
