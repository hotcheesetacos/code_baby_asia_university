# -*- coding: utf-8 -*-
"""
新生兒 28 天照護系統 — 網頁版（含帳號密碼登入；純 Python 標準庫，不需要 pip install）

用法（app.py 與 newborn_care_system.py 必須放在同一個資料夾）：
    python app.py            # 只有這台電腦可以開：http://127.0.0.1:8000
    python app.py --lan      # 同一個 Wi-Fi 的手機、平板也能開：http://你的電腦IP:8000

檔案：
    newborn_data.json   寶寶資料（所有照顧者共用）
    accounts.json       帳號與密碼雜湊（密碼不會以明文儲存）

第一次執行：建立寶寶檔案，同時設定「主要照顧者」的帳號與密碼。
之後由主要照顧者在「設定」分頁替家人（奶奶、保母…）建立帳號。
帳號名稱 = 照顧者名字。門檻與疫苗時程為示範預設值，不能取代醫療判斷。
"""
import hashlib
import hmac
import html
import json
import math
import os
import secrets
import sys
import threading
import time
from datetime import date, datetime, timedelta
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import newborn_care_system_v3 as nc
from newborn_care_system_v3 import CareSystem, PermissionDenied, MODE_NAME, ROLE_NAME, PERMISSIONS

PORT = int(os.environ.get("PORT", 8000))
LOCK = threading.Lock()
ACCOUNTS_FILE = Path("accounts.json")
SESSION_TTL = 7 * 24 * 3600          # 登入有效 7 天
PBKDF2_ITER = 310_000                # 密碼雜湊強度
MAX_FAILS, LOCK_SECONDS = 5, 60      # 連續輸錯 5 次，鎖 60 秒
MIN_PW = 8
SESSIONS = {}                        # token -> {"user","csrf","exp"}（重開伺服器會需要重新登入）
FAILS = {}                           # (ip, 帳號) -> (錯誤次數, 鎖定到何時)
CTX = {"csrf": ""}                   # 目前這個請求的 CSRF token（在 LOCK 內使用）

TABS = [("log", "今日記錄"), ("note", "通知"), ("grow", "成長"),
        ("vac", "疫苗"), ("rec", "病歷庫"), ("set", "設定")]
esc = html.escape

# ───────────────────────── 帳號與密碼 ─────────────────────────
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, PBKDF2_ITER)
    return {"salt": salt.hex(), "hash": h.hex()}


def check_pw(rec, pw):
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(rec["salt"]), PBKDF2_ITER)
    return hmac.compare_digest(h.hex(), rec["hash"])


DUMMY = hash_pw("dummy-password")  # 帳號不存在時也做一次雜湊，避免從回應時間猜出帳號是否存在


def load_accounts():
    try:
        return json.loads(ACCOUNTS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_accounts(acc):
    ACCOUNTS_FILE.write_text(json.dumps(acc, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        ACCOUNTS_FILE.chmod(0o600)
    except OSError:
        pass


def validate_new_account(username, pw, pw2=None):
    if not (1 <= len(username) <= 20):
        raise ValueError("帳號名稱需為 1～20 個字")
    if len(pw) < MIN_PW:
        raise ValueError(f"密碼至少需要 {MIN_PW} 個字元")
    if pw2 is not None and pw != pw2:
        raise ValueError("兩次輸入的密碼不一致")


def try_login(ip, user, pw):
    key, now = (ip, user.lower()), time.time()
    n, until = FAILS.get(key, (0, 0))
    if until > now:
        return False, f"嘗試次數過多，請 {int(until - now) + 1} 秒後再試"
    rec = load_accounts().get(user)
    ok = check_pw(rec or DUMMY, pw) and rec is not None
    if ok:
        FAILS.pop(key, None)
        return True, ""
    n += 1
    FAILS[key] = (0, now + LOCK_SECONDS) if n >= MAX_FAILS else (n, 0)
    return False, "帳號或密碼錯誤"


def new_session(user):
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {"user": user, "csrf": secrets.token_urlsafe(16), "exp": time.time() + SESSION_TTL}
    return token


CSS = """
:root{--bg:#f5f9f7;--sf:#fff;--ink:#14312b;--mu:#53706a;--ln:#d3e3dd;--g:#0b5d4b;--mint:#dcefe8;
--al:#b4651a;--alb:#fbeedd;--red:#b3261e;--redb:#fbe3e0;--on:#fff;--seg:rgba(118,118,128,.14);--thumb:#fff;--thumbtx:#0b5d4b}
@media(prefers-color-scheme:dark){:root{--bg:#0e1b18;--sf:#142623;--ink:#e3f1ec;--mu:#9bb8b0;--ln:#27423b;
--g:#4fc3a6;--mint:#1b3a33;--al:#f0a65a;--alb:#3a2a16;--red:#ff8a80;--redb:#3d1d1a;--on:#06201a;--seg:rgba(118,118,128,.26);--thumb:#3f544e;--thumbtx:#e3f1ec}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);line-height:1.7;
font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang TC","Noto Sans TC","Microsoft JhengHei",system-ui,sans-serif}
main{max-width:760px;margin:0 auto;padding:20px 16px 48px}
main.narrow{max-width:420px;padding-top:56px}
h1{font-size:1.6rem;margin:0}h2{font-size:1.15rem;margin:22px 0 8px}.mu{color:var(--mu);font-size:.9rem}
.top{display:flex;justify-content:space-between;gap:12px;align-items:flex-end;flex-wrap:wrap}
select,input,button{font:inherit;color:inherit}
select,input{background:var(--sf);border:1px solid var(--ln);border-radius:6px;padding:8px 10px;min-width:0}
input{width:130px}.col input,.col select{width:100%}label{display:flex;flex-direction:column;font-size:.85rem;color:var(--mu);gap:2px}
form{margin:0}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;margin:8px 0}
.col{display:grid;gap:12px;margin:12px 0}
.btn{background:var(--g);color:var(--on);border:0;border-radius:6px;padding:9px 16px;cursor:pointer;font-weight:600}
.btn.ghost{background:transparent;color:var(--g);border:1px solid var(--g)}
.btn:disabled,input:disabled{opacity:.45;cursor:not-allowed}
a.btn{display:inline-block;text-decoration:none}
.who{display:flex;gap:10px;align-items:center;font-size:.9rem;color:var(--mu)}
.tabs{display:flex;gap:2px;overflow-x:auto;margin-top:16px;padding:3px;background:var(--seg);border-radius:999px;
-webkit-overflow-scrolling:touch;scrollbar-width:none}
.tabs::-webkit-scrollbar{display:none}
.tabs a{flex:1 0 auto;display:flex;align-items:center;justify-content:center;min-height:36px;padding:0 16px;border-radius:999px;
white-space:nowrap;text-decoration:none;color:var(--mu);font-size:.92rem;font-weight:500;
transition:background .22s ease,color .22s ease,box-shadow .22s ease}
.tabs a:hover:not(.on){background:rgba(118,118,128,.14)}
.tabs a.on{background:var(--thumb);color:var(--thumbtx);font-weight:700;box-shadow:0 1px 3px rgba(0,0,0,.14),0 0 0 .5px rgba(0,0,0,.05)}
.badge{min-width:20px;height:20px;margin-left:6px;padding:0 6px;border-radius:999px;background:#ff3b30;color:#fff;
font-size:.72rem;font-weight:700;line-height:20px;text-align:center}
@media(max-width:480px){.tabs a{padding:0 12px;font-size:.88rem}}
@media(prefers-reduced-motion:reduce){.tabs a{transition:none}}
.card{background:var(--sf);border:1px solid var(--ln);border-radius:8px;padding:6px 14px 12px}
.sum{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:8px;margin:8px 0}
.sum div{background:var(--mint);border-radius:6px;padding:8px 12px}.sum b{font-size:1.3rem;display:block}
.msg{padding:10px 14px;border-left:4px solid var(--al);background:var(--alb);margin:14px 0;border-radius:0 6px 6px 0}
.msg.ok{border-color:var(--g);background:var(--mint)}
ul.l{list-style:none;padding:0;margin:0;display:grid;gap:6px}
ul.l li{background:var(--sf);border:1px solid var(--ln);border-radius:6px;padding:8px 12px;display:flex;gap:10px;justify-content:space-between;align-items:center}
.tag{font-size:.78rem;border-radius:999px;padding:1px 10px;white-space:nowrap}
.t緊急{background:var(--redb);color:var(--red)}.t警告{background:var(--alb);color:var(--al)}.t提醒{background:var(--mint);color:var(--g)}
.done{color:var(--mu);text-decoration:line-through}
table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{padding:6px 8px;border-bottom:1px solid var(--ln);text-align:left}
.chart{margin:16px 0}.chart h3{font-size:1rem;margin:0 0 4px}
.svg{width:100%;height:auto;display:block;background:var(--sf);border:1px solid var(--ln);border-radius:8px}
.gl{stroke:var(--ln);stroke-width:1}.tx{fill:var(--mu);font-size:12px}
.ln{fill:none;stroke:var(--g);stroke-width:2.5;stroke-linejoin:round}
.dot{fill:var(--sf);stroke:var(--g);stroke-width:2.5}.vl{fill:var(--ink);font-size:12px;font-weight:600}
.bl{stroke:var(--al);stroke-dasharray:5 4;stroke-width:1.5}.bt{fill:var(--al);font-size:12px}
small.mu{display:block}
ul.l li{flex-wrap:wrap}.acts{display:flex;gap:8px;align-items:center}
details.ed{flex-basis:100%}details.ed summary{cursor:pointer;color:var(--g);font-size:.9rem}
.sum div.bad{background:var(--redb);color:var(--red)}
@media print{.noprint{display:none!important}body{background:#fff}.chart,table,ul.l li{break-inside:avoid}}
"""


def page(body, title="新生兒 28 天照護系統", narrow=False):
    return (f'<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{esc(title)}</title><style>{CSS}</style></head><body>'
            f'<main class="{"narrow" if narrow else ""}">{body}</main></body></html>')


# ───────────────────────── 表單小工具 ─────────────────────────
def fld(name, label, typ="text", extra=""):
    return f'<label>{esc(label)}<input name="{name}" type="{typ}" {extra}></label>'


def form(act, tab, fields, button, enabled=True, ghost=False, confirm=None):
    on = f' onsubmit="return confirm(\'{confirm}\')"' if confirm else ""
    cls = "btn ghost" if ghost else "btn"
    return (f'<form method="post" action="/do"{on}><input type="hidden" name="act" value="{act}">'
            f'<input type="hidden" name="tab" value="{tab}"><input type="hidden" name="csrf" value="{CTX["csrf"]}">'
            f'<div class="row">{fields}<button class="{cls}" {"" if enabled else "disabled"}>{button}</button></div></form>')


def can(role, action):
    return action in PERMISSIONS[role]


def today_summary(b):
    t = date.today().isoformat()
    rows = [r for r in b.routine if r["t"][:10] == t]
    tot = lambda k: sum(r["value"] for r in rows if r["kind"] == k)
    return {"feeds": sum(1 for r in rows if r["kind"] == "feed"), "ml": tot("feed"),
            "sleep": tot("sleep"), "wet": tot("wet"), "stool": tot("stool")}



# ───────────────────────── 成長曲線與報告 ─────────────────────────
def growth_chart(b, key, title, unit, dec):
    """純 Python 產生 SVG 折線圖：橫軸為出生後天數，縱軸為測量值。"""
    pts = sorted(((date.fromisoformat(g["d"]) - b.birth_date).days, g[key])
                 for g in b.growth if g.get(key) is not None)
    if not pts:
        return f'<div class="chart"><h3>{esc(title)}</h3><p class="mu">尚無資料</p></div>'
    W, H, L, R, T, B = 640, 300, 58, 22, 22, 44
    xmax = max(28, -(-pts[-1][0] // 7) * 7)
    vals = [p[1] for p in pts]
    lo, hi = min(vals), max(vals)
    pad = (hi - lo) * 0.25 or max(abs(hi) * 0.05, 1)
    lo, hi = lo - pad, hi + pad
    X = lambda d: L + (W - L - R) * d / xmax
    Y = lambda v: T + (H - T - B) * (1 - (v - lo) / (hi - lo))
    fmt = lambda v: f"{v:.{dec}f}"
    o = [f'<svg viewBox="0 0 {W} {H}" class="svg" role="img" aria-label="{esc(title)}曲線圖">']
    for i in range(5):
        v = lo + (hi - lo) * i / 4
        y = Y(v)
        o.append(f'<line x1="{L}" x2="{W - R}" y1="{y:.1f}" y2="{y:.1f}" class="gl"/>'
                 f'<text x="{L - 8}" y="{y + 4:.1f}" text-anchor="end" class="tx">{fmt(v)}</text>')
    step = 7 * max(1, -(-(xmax // 7) // 8))
    for d in range(0, xmax + 1, step):
        x = X(d)
        o.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{T}" y2="{H - B}" class="gl"/>'
                 f'<text x="{x:.1f}" y="{H - B + 18}" text-anchor="middle" class="tx">{"出生" if d == 0 else d}</text>')
    o.append(f'<text x="{(L + W - R) / 2:.0f}" y="{H - 6}" text-anchor="middle" class="tx">出生後天數</text>')
    o.append(f'<text x="{L - 8}" y="{T - 8}" text-anchor="end" class="tx">{unit}</text>')
    if key == "weight_g" and pts[0][0] == 0:   # 出生體重參考線，方便看「是否回到出生體重」
        y = Y(pts[0][1])
        o.append(f'<line x1="{L}" x2="{W - R}" y1="{y:.1f}" y2="{y:.1f}" class="bl"/>'
                 f'<text x="{W - R - 4}" y="{y - 6:.1f}" text-anchor="end" class="bt">出生體重</text>')
    o.append('<polyline class="ln" points="' + " ".join(f"{X(d):.1f},{Y(v):.1f}" for d, v in pts) + '"/>')
    for d, v in pts:
        o.append(f'<circle cx="{X(d):.1f}" cy="{Y(v):.1f}" r="4.5" class="dot"/>')
        if len(pts) <= 14:
            o.append(f'<text x="{X(d):.1f}" y="{Y(v) - 10:.1f}" text-anchor="middle" class="vl">{fmt(v)}</text>')
    o.append("</svg>")
    return f'<div class="chart"><h3>{esc(title)}（{unit}）</h3>' + "".join(o) + "</div>"


def growth_charts(b):
    return (growth_chart(b, "weight_g", "體重", "g", 0) + growth_chart(b, "height_cm", "身長", "cm", 1)
            + growth_chart(b, "head_cm", "頭圍", "cm", 1))


def growth_table(b, deletable=False):
    h = ("<table><tr><th>日期</th><th>出生後</th><th>體重 g</th><th>身長 cm</th><th>頭圍 cm</th>"
         + ("<th></th>" if deletable else "") + "</tr>")
    for g in sorted(b.growth, key=lambda x: x["d"], reverse=True):
        days = (date.fromisoformat(g["d"]) - b.birth_date).days
        btn = ""
        if deletable:
            hid = f'<input type="hidden" name="idx" value="{esc(g["id"])}">'
            btn = "<td>" + form("growdel", "grow", hid, "刪除", True, True, "確定刪除這筆成長紀錄？") + "</td>"
        h += (f'<tr><td>{g["d"]}</td><td>{days} 天</td><td>{g["weight_g"]:g}</td>'
              f'<td>{g["height_cm"]:g}</td><td>{g["head_cm"]:g}</td>{btn}</tr>')
    return h + "</table>"


def report_html(s):
    """可列印的完整健康報告（含成長曲線圖）。"""
    b = s.baby
    trend = s.growth_trend()
    s.save()
    h = (f'<div class="top"><div><h1>{esc(b.name)} 健康報告</h1><span class="mu">出生日期 {b.birth}（目前 {b.age_days()} 天）'
         f'｜{MODE_NAME[b.mode]}｜報告日期 {date.today().isoformat()}</span></div>'
         f'<button class="btn noprint" onclick="window.print()">列印／另存為 PDF</button></div>'
         f'<p class="noprint"><a href="/?tab=rec">← 回到系統</a></p>'
         f'<h2>成長曲線</h2><p>{esc(trend)}</p>{growth_charts(b)}'
         f'<p class="mu">圖中是寶寶自己的測量值連線。要看與同齡寶寶相比的百分位，可用國健署「兒童生長曲線」查詢。</p>'
         f'<h2>成長紀錄</h2>{growth_table(b)}<h2>生命徵象</h2>')
    if b.vitals:
        h += "<table><tr><th>時間</th><th>體溫 °C</th><th>血氧 %</th><th>黃疸 mg/dL</th></tr>" + "".join(
            f'<tr><td>{esc(v["t"])}</td><td>{v["temp"] if v["temp"] is not None else "-"}</td>'
            f'<td>{v["spo2"] if v["spo2"] is not None else "-"}</td><td>{v["bili"] if v["bili"] is not None else "-"}</td></tr>'
            for v in b.vitals) + "</table>"
    else:
        h += '<p class="mu">尚無紀錄</p>'
    h += "<h2>異常警示歷史</h2>" + ('<ul class="l">' + "".join(
        f'<li><span><span class="tag t{a["level"]}">{a["level"]}</span> {esc(a["msg"])}</span><span class="mu">{esc(a["t"])}</span></li>'
        for a in b.alerts) + "</ul>" if b.alerts else '<p class="mu">無</p>')
    h += "<h2>就醫診斷</h2>" + ('<ul class="l">' + "".join(
        f'<li><span>{v["d"]}　{esc(v["diagnosis"])} {esc(v["note"])}</span></li>' for v in b.visits) + "</ul>"
        if b.visits else '<p class="mu">無</p>')
    h += "<h2>處方用藥</h2>" + ('<ul class="l">' + "".join(
        f'<li><span>{m["d"]}　{esc(m["drug"])} {esc(m["dose"])}（{m["days"]} 天）</span></li>' for m in b.meds) + "</ul>"
        if b.meds else '<p class="mu">無</p>')
    h += "<h2>疫苗接種</h2><table><tr><th></th><th>預定日期</th><th>疫苗</th></tr>" + "".join(
        f'<tr><td>{"✔" if v["done"] else "○"}</td><td>{v["due"]}</td><td>{esc(v["name"])}</td></tr>' for v in s.vaccine_plan()) + "</table>"
    h += f'<p class="mu">疫苗時程資料來源：{esc(nc.VACCINE_SOURCE)}，請以疾管署最新公告為準。本報告不能取代醫師診斷。</p>'
    return page(h, f"{b.name} 健康報告")


def lan_ip():
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
            sk.connect(("10.255.255.255", 1))
            return sk.getsockname()[0]
    except OSError:
        return None


# ───────────────────────── 各分頁 ─────────────────────────
KIND_LABEL = {"feed": ("喝奶", "ml"), "sleep": ("睡眠", "小時"), "wet": ("溼尿布", "片"), "stool": ("大便", "次")}


def routine_groups(b):
    """今天的作息紀錄，同一時間、同一個人記的會合併成一列。"""
    t, groups = date.today().isoformat(), {}
    for i, r in enumerate(b.routine):
        if r["t"][:10] == t:
            groups.setdefault((r["t"], r["by"]), []).append((i, r))
    return sorted(groups.items(), key=lambda kv: kv[0][0], reverse=True)


def vitals_today(b):
    t = date.today().isoformat()
    return sorted((r for r in b.vitals if r["t"][:10] == t), key=lambda r: r["t"], reverse=True)


def view_log(s, me, role):
    b, sm = s.baby, today_summary(s.baby)
    R, V = can(role, "log_routine"), can(role, "log_vitals")
    now = datetime.now().strftime("%Y-%m-%dT%H:%M")
    tfld = fld("t", "時間", "datetime-local", f'required max="{now}" value="{now}"')
    th = b.thresholds
    over = lambda v, k: th.get(k) is not None and v > th[k]
    cell = lambda v, t, bad=False: f'<div{" class=bad" if bad else ""}><b>{v:g}</b>{t}</div>'
    h = ('<div class="sum">' + cell(sm["feeds"], "餵奶次數", over(sm["feeds"], "feeds_max"))
         + cell(sm["ml"], "奶量 ml", over(sm["ml"], "ml_max")) + cell(sm["sleep"], "睡眠小時", over(sm["sleep"], "sleep_max"))
         + cell(sm["wet"], "溼尿布", over(sm["wet"], "wet_diapers_max")) + cell(sm["stool"], "大便", over(sm["stool"], "stool_max")) + "</div>")
    h += form("check", "log", "", "檢查今日是否異常", ghost=True)
    h += '<h2>日常作息</h2><div class="card"><p class="mu">同一個時間可以一次填多項，沒有的留白就好。</p>' + form("routine", "log",
         tfld + fld("feed", "喝奶量 (ml)", "number", 'min="0" step="any"') + fld("sleep", "睡眠 (小時)", "number", 'min="0" step="0.5"')
         + fld("wet", "溼尿布 (片)", "number", 'min="0" step="1"') + fld("stool", "大便 (次)", "number", 'min="0" step="1"'),
         "一次記錄", R) + "</div>"
    groups = routine_groups(b)
    h += "<h2>今天的紀錄</h2>"
    if groups:
        h += '<p class="mu">記錯了可以按「修改」或「刪除」，相關的異常警示、通知與病歷庫會立刻跟著更新。</p><ul class="l">'
        for (t, by), rows in groups:
            items = "、".join(f'{KIND_LABEL[r["kind"]][0]} {r["value"]:g} {KIND_LABEL[r["kind"]][1]}' for _, r in rows)
            idx = ",".join(r["id"] for _, r in rows)
            ok = role == "primary" or by == me
            hid = f'<input type="hidden" name="idx" value="{idx}">'
            sums = {}
            for _, r in rows:
                sums[r["kind"]] = sums.get(r["kind"], 0) + r["value"]
            fields = "".join(fld(k, f"{KIND_LABEL[k][0]} ({KIND_LABEL[k][1]})", "number",
                                f'step="any" value="{format(sums[k], "g") if k in sums else ""}"') for k in ("feed", "sleep", "wet", "stool"))
            edit = ('<details class="ed"><summary>修改這筆</summary>' + form("routedit", "log", hid + fields, "儲存修改", ok) + "</details>") if ok else ""
            btn = form("routdel", "log", hid, "刪除", ok, True, "確定刪除這筆紀錄？")
            h += (f'<li><span>{esc(t[11:])}　{esc(items)}<small class="mu">記錄者：{esc(by)}</small></span>'
                  f'<span class="acts">{btn}</span>{edit}</li>')
        h += "</ul>"
    else:
        h += '<p class="mu">今天還沒有紀錄。</p>'
    h += "<h2>生命徵象" + ("" if V else '<span class="mu">（僅主要照顧者）</span>') + "</h2>"
    h += '<div class="card">' + form("vitals", "log", tfld + fld("temp", "體溫 °C", "number", 'step="0.1"')
         + fld("spo2", "血氧 %", "number", 'step="1"') + fld("bili", "黃疸 mg/dL", "number", 'step="0.1"'),
         "記錄並檢查", V) + "</div>"
    vs = vitals_today(b)
    if vs:
        h += '<h2>今天的生命徵象</h2><ul class="l">'
        for r in vs:
            g_ = lambda v: "" if v is None else format(v, "g")
            parts = [x for x in (f'體溫 {g_(r["temp"])}°C' if r["temp"] is not None else "",
                                 f'血氧 {g_(r["spo2"])}%' if r["spo2"] is not None else "",
                                 f'黃疸 {g_(r["bili"])} mg/dL' if r["bili"] is not None else "") if x]
            hid = f'<input type="hidden" name="vid" value="{esc(r["id"])}">'
            edit = ('<details class="ed"><summary>修改這筆</summary>' + form("vitedit", "log", hid
                    + fld("temp", "體溫 °C", "number", f'step="0.1" value="{g_(r["temp"])}"')
                    + fld("spo2", "血氧 %", "number", f'step="1" value="{g_(r["spo2"])}"')
                    + fld("bili", "黃疸 mg/dL", "number", f'step="0.1" value="{g_(r["bili"])}"'), "儲存修改") + "</details>") if V else ""
            btn = form("vitdel", "log", hid, "刪除", V, True, "確定刪除這筆生命徵象？它產生的異常警示也會一併撤銷。")
            h += (f'<li><span>{esc(r["t"][11:])}　{esc("　".join(parts))}<small class="mu">記錄者：{esc(r["by"])}</small></span>'
                  f'<span class="acts">{btn}</span>{edit}</li>')
        h += "</ul>"
    return h


def note_items(s, me):
    """通知分頁要顯示的內容：昨天、今天的安全通知，以及即將到來（施打日前 N 天內）的疫苗提醒。
    更早的警示不在這裡顯示，可以到「病歷庫」的異常警示歷史查看。"""
    today = date.today()
    cutoff = (today - timedelta(days=1)).isoformat()
    stored = [n for n in s.baby.notifications
              if n["to"] == me and n["t"][:10] >= cutoff and not n["msg"].startswith("疫苗提醒")]
    upcoming = [v for v in s.vaccine_plan()
                if not v["done"] and 0 <= (date.fromisoformat(v["due"]) - today).days <= nc.REMIND_DAYS_BEFORE]
    return stored, upcoming


def view_note(s, me, role):
    stored, upcoming = note_items(s, me)
    today, yday = date.today(), date.today() - timedelta(days=1)
    h = (f"<h2>{esc(me)} 的通知</h2>"
         '<p class="mu">只顯示昨天、今天的安全通知，以及即將到來的疫苗提醒。更早的警示請到「病歷庫」查看。</p>')
    if upcoming:
        h += "<h2>即將到來的疫苗</h2><ul class=\"l\">"
        for v in upcoming:
            left = (date.fromisoformat(v["due"]) - today).days
            when = "今天施打" if left == 0 else f"還有 {left} 天"
            h += (f'<li><span><span class="tag t提醒">{when}</span> {v["due"]}　{esc(v["name"])}</span></li>')
        h += "</ul>"
    for label, day in (("今天", today), ("昨天", yday)):
        items = sorted((n for n in stored if n["t"][:10] == day.isoformat()), key=lambda n: n["t"], reverse=True)
        if items:
            h += f"<h2>{label}的安全通知</h2><ul class=\"l\">" + "".join(
                f'<li><span><span class="tag t{n["level"]}">{n["level"]}</span> {esc(n["msg"])}</span>'
                f'<span class="mu">{esc(n["t"][11:16])}</span></li>' for n in items) + "</ul>"
    if not stored and not upcoming:
        h += '<p class="mu">昨天和今天都沒有安全通知，也沒有即將到來的疫苗。記錄體溫、血氧或作息後，異常會出現在這裡。</p>'
    return h


def view_grow(s, me, role):
    b, G = s.baby, can(role, "log_growth")
    trend = s.growth_trend()
    today = date.today().isoformat()
    h = '<h2>新增測量</h2><div class="card">' + form("growth", "grow",
        fld("gd", "測量日期", "date", f'required min="{b.birth}" max="{today}" value="{today}"')
        + fld("w", "體重 (g)", "number", "required") + fld("h", "身長 (cm)", "number", 'step="0.1" required')
        + fld("c", "頭圍 (cm)", "number", 'step="0.1" required'), "新增", G) + "</div>"
    h += ('<p class="mu">出生當天的數值，請把測量日期選成出生日。至少 2 筆才會連成曲線。輸入錯的紀錄，可以在下方表格右側刪除。</p>' if G
          else '<p class="mu">僅主要照顧者可新增測量。</p>')
    return h + f"<h2>成長曲線</h2><p>{esc(trend)}</p>" + growth_charts(b) + "<h2>成長紀錄</h2>" + growth_table(b, G)


def view_vac(s, me, role):
    rem = s.vaccine_reminders()
    h = f'<div class="msg">{"<br>".join(esc(r) for r in rem)}</div>' if rem else ""
    h += '<h2>疫苗時程（依出生日自動計算）</h2><ul class="l">'
    ok = can(role, "log_vitals")
    M = can(role, "manage_vaccines")
    for v in s.vaccine_plan():
        hid = f'<input type="hidden" name="vn" value="{esc(v["name"])}">'
        btn = form("vacdone", "vac", hid, "取消" if v["done"] else "已施打", ok, ghost=True)
        if v["custom"]:
            btn += form("vacdel", "vac", hid, "刪除", M, True, "確定刪除這個自訂疫苗？")
        css = "done" if v["done"] else ""
        tag = ' <span class="tag t提醒">自訂</span>' if v["custom"] else ""
        note = f'<small class="mu">{esc(v["note"])}</small>' if v["note"] else ""
        h += f'<li><span class="{css}">{v["due"]}　{esc(v["name"])}{tag}{note}</span><span class="row" style="margin:0">{btn}</span></li>'
    h += "</ul><h2>新增自訂疫苗</h2><div class=\"card\">" + form("vacadd", "vac",
         fld("vname", "疫苗名稱", "text", 'required maxlength="40"') + fld("vdue", "預定接種日期", "date", "required")
         + fld("vnote", "備註（選填）", "text", 'maxlength="60"'), "新增", M) + "</div>"
    h += ('<p class="mu">可以加入自費疫苗（例如輪狀病毒、流感），或醫師另外建議的項目；新增後也會在施打日前提醒，並出現在健康報告裡。</p>'
          if M else '<p class="mu">僅主要照顧者可新增或刪除自訂疫苗。</p>')
    h += (f'<p class="mu">資料來源：{esc(nc.VACCINE_SOURCE)}。施打日前 {nc.REMIND_DAYS_BEFORE} 天會提醒。</p>'
          '<p class="mu">另外：流感疫苗滿 6 個月起每年接種（初次接種 2 劑）；輪狀病毒疫苗預計 2027/1/1 起納入公費，'
          '目前未列入此時程。實際接種請以疾管署最新公告與醫師建議為準。</p>')
    return h


def view_rec(s, me, role):
    b, D = s.baby, can(role, "view_records")
    h = '<h2>新增就醫診斷</h2><div class="card">' + form("visit", "rec",
        fld("dx", "診斷", "text", "required") + fld("note", "備註"), "新增", D) + "</div>"
    h += '<h2>新增處方用藥</h2><div class="card">' + form("med", "rec",
        fld("drug", "藥名", "text", "required") + fld("dose", "劑量") + fld("days", "天數", "number"), "新增", D) + "</div>"
    items = [f'<li><span>{v["d"]}　診斷：{esc(v["diagnosis"])} {esc(v["note"])}</span></li>' for v in b.visits]
    items += [f'<li><span>{m["d"]}　用藥：{esc(m["drug"])} {esc(m["dose"])}（{m["days"]} 天）</span></li>' for m in b.meds]
    items += [f'<li><span><span class="tag t{a["level"]}">{a["level"]}</span> {esc(a["msg"])}</span>'
              f'<span class="mu">{esc(a["t"][5:])}</span></li>' for a in b.alerts[::-1]]
    h += '<h2>病歷庫</h2><ul class="l">' + ("".join(items) or '<li class="mu">尚無紀錄</li>') + "</ul>"
    h += ('<p><a class="btn" href="/report.html" target="_blank">查看健康報告（含成長曲線，可列印／存成 PDF）</a> '
          '<a class="btn ghost" href="/report">下載 .md 文字檔</a></p>' if can(role, "export_report")
          else '<p class="mu">僅主要照顧者可匯出報告。</p>')
    return h


def view_set(s, me, role):
    b, T, M = s.baby, can(role, "set_threshold"), can(role, "manage_roles")
    t, accs = b.thresholds, load_accounts()
    def nf(k, label, req=False, step="any"):
        v = t.get(k)
        return fld(k, label, "number", f'step="{step}" min="0" {"required" if req else ""} {"" if T else "disabled"} value="{"" if v is None else format(v, "g")}"')
    grp = lambda title: f'<div style="width:100%"><b>{title}</b></div>'
    bt = {int(k): v for k, v in t["bili_by_day"].items()}   # JSON 存檔後鍵會變成字串，這裡統一轉回數字
    bf = lambda d, label: fld(f"bili_{d}", label, "number",
                              f'step="0.1" min="0" {"" if T else "disabled"} value="{"" if bt.get(d) is None else format(bt[d], "g")}"')
    fields = (grp("生命徵象") + nf("temp_high", "體溫上限 °C", True, "0.1") + nf("temp_low", "體溫下限 °C", True, "0.1")
              + nf("spo2_low", "血氧下限 %", True, "1")
              + grp("黃疸指數警示值 (mg/dL)") + bf(1, "出生第 1 天") + bf(2, "出生第 2 天") + bf(3, "出生第 3 天") + bf(4, "出生第 4 天起")
              + grp("喝奶") + nf("feed_once_max", "單次喝奶量上限 (ml)") + nf("ml_min", "每日奶量最少 (ml)") + nf("ml_max", "每日奶量最多 (ml)")
              + nf("feeds_min", "每日餵奶最少 (次)") + nf("feeds_max", "每日餵奶最多 (次)")
              + grp("睡眠") + nf("sleep_min", "每日睡眠最少 (小時)", step="0.5") + nf("sleep_max", "每日睡眠最多 (小時)", step="0.5")
              + grp("溼尿布") + nf("wet_diapers_min", "每日最少 (片)") + nf("wet_diapers_max", "每日最多 (片)")
              + grp("大便") + nf("stool_min", "每日最少 (次)") + nf("stool_max", "每日最多 (次)"))
    h = (f"<h2>異常警示門檻（{MODE_NAME[b.mode]}）</h2><div class=\"card\">"
         '<p class="mu">數字留白代表「不檢查」。「最多」會在你記錄的當下立刻判斷；「最少」要等一天結束，'
         '請在「今日記錄」按「檢查今日是否異常」才會判斷（出生前 5 天尿布與大便的下限不檢查）。'
         '母乳親餵量不到 ml，建議把奶量下限留白。</p>'
         '<p class="mu">黃疸指數：記錄的數字達到或超過警示值就會警示。依「出生後第幾天」判斷（出生當天算第 1 天，'
         '第 4 天起都用第 4 天的數字），留白代表那一天不檢查。一般會隨天數增加，實際數字請依醫師建議設定。</p>' + form("setth", "set", fields, "儲存門檻", T)
         + ("" if T else '<p class="mu">僅主要照顧者可以修改門檻。</p>') + "</div>")
    if M:   # 以下三項只有主要照顧者看得到
        h += ('<h2>照顧者與帳號</h2><p class="mu">可以修改帳號名稱與密碼（密碼留白代表不變）。'
              '協同照顧者的帳號可以刪除，主要照顧者不能被刪除。</p><ul class="l">')
        for c in b.caregivers:
            nm = c["name"]
            hid = f'<input type="hidden" name="target" value="{esc(nm)}">'
            note = "" if nm in accs else " <span class=mu>（尚無登入帳號，設定密碼即可建立）</span>"
            ed = ('<details class="ed"><summary>修改帳號名稱／密碼</summary>' + form("cgedit", "set", hid
                  + fld("newname", "帳號名稱", "text", f'required maxlength="20" value="{esc(nm)}"')
                  + fld("newpw", f"新密碼（至少 {MIN_PW} 字元，留白＝不變）", "password",
                        f'minlength="{MIN_PW}" autocomplete="new-password"'), "儲存修改") + "</details>")
            dl = (form("cgdel", "set", hid, "刪除帳號", True, True, "確定刪除這位協同照顧者的帳號？對方會被登出，且無法再登入。")
                  if c["role"] == "co" else "")
            h += (f'<li><span>{esc(nm)}{note}</span><span class="acts"><span class="tag t提醒">{ROLE_NAME[c["role"]]}</span>{dl}</span>{ed}</li>')
        h += "</ul>"
        roles = ('<label>角色<select name="role"><option value="co">協同照顧者（長輩、保母）</option>'
                 '<option value="primary">主要照顧者（父母）</option></select></label>')
        h += "<h2>新增照顧者帳號</h2>" + form("addcg", "set",
            fld("username", "帳號名稱", "text", 'required maxlength="20" autocomplete="off"')
            + fld("password", f"密碼（至少 {MIN_PW} 字元）", "password", f'required minlength="{MIN_PW}" autocomplete="new-password"')
            + roles, "建立帳號")
    h += "<h2>變更我的密碼</h2>" + form("changepw", "set",
        fld("old", "目前密碼", "password", 'required autocomplete="current-password"')
        + fld("new", "新密碼", "password", f'required minlength="{MIN_PW}" autocomplete="new-password"')
        + fld("new2", "再輸入一次", "password", 'required autocomplete="new-password"'), "變更密碼")
    if M:
        h += "<h2>清除資料</h2>" + form("reset", "set", fld("password", "輸入你的密碼確認", "password", "required"),
            "清除所有資料並重新建檔", True, True, "確定要清除所有資料與帳號嗎？此動作無法復原")
    return h + '<p class="mu">門檻與時程為示範預設值，本系統不能取代醫療判斷。</p>'


VIEWS = {"log": view_log, "note": view_note, "grow": view_grow,
         "vac": view_vac, "rec": view_rec, "set": view_set}


# ───────────────────────── 登入／建檔頁 ─────────────────────────
def msg_html(q):
    m = q.get("msg", [""])[0]
    return f'<div class="msg {"ok" if q.get("ok", [""])[0] else ""}">{esc(m)}</div>' if m else ""


def login_page(q):
    return page('<h1>登入</h1><p class="mu">請輸入照顧者的帳號與密碼。</p>' + msg_html(q)
                + '<form method="post" action="/login" class="col card">'
                  + fld("username", "帳號名稱", "text", 'required autofocus autocomplete="username"')
                  + fld("password", "密碼", "password", 'required autocomplete="current-password"')
                  + '<button class="btn">登入</button></form>'
                  '<p class="mu">忘記密碼時，請主要照顧者登入後到「設定」重新建立帳號，或刪除 accounts.json 後重新設定。</p>',
                "登入｜新生兒 28 天照護系統", True)


def setup_page(q, claim_name=None):
    today = date.today().isoformat()
    pw = (fld("password", f"密碼（至少 {MIN_PW} 字元）", "password", f'required minlength="{MIN_PW}" autocomplete="new-password"')
          + fld("password2", "再輸入一次密碼", "password", 'required autocomplete="new-password"'))
    if claim_name:
        body = (f'<h1>設定登入密碼</h1><p class="mu">已找到寶寶資料。請替主要照顧者「{esc(claim_name)}」設定登入密碼。</p>'
                + msg_html(q) + '<form method="post" action="/setup" class="col card">'
                + f'<input type="hidden" name="claim" value="1">' + pw + '<button class="btn">設定並登入</button></form>')
    else:
        body = ('<h1>建立新生兒檔案</h1><p class="mu">整合「日常照護紀錄」與「異常風險預警」，守住出生後 28 天。</p>' + msg_html(q)
                + '<form method="post" action="/setup" class="col card">'
                + fld("name", "寶寶名字", "text", "required")
                + fld("birth", "出生日期", "date", f'required max="{today}" value="{today}"')
                + f'<label>照護模式<select name="mode"><option value="term">{MODE_NAME["term"]}</option>'
                  f'<option value="preterm">{MODE_NAME["preterm"]}</option></select></label>'
                + '<h2>主要照顧者帳號</h2>'
                + fld("username", "帳號名稱（也是你的照顧者名字）", "text", 'required maxlength="20" autocomplete="username"')
                + pw + '<button class="btn">建立檔案並登入</button></form>')
    return page(body, "建立檔案｜新生兒 28 天照護系統", True)


# ───────────────────────── 主畫面 ─────────────────────────
def dashboard(s, me, q):
    b = s.baby
    role = b.role_of(me)
    tab = q.get("tab", ["log"])[0]
    tab = tab if tab in VIEWS else "log"
    inner = VIEWS[tab](s, me, role)
    s.save()  # 檢視疫苗／成長時可能產生新的提醒
    stored, upcoming = note_items(s, me)
    cnt = len(stored) + len(upcoming)
    nav = "".join(f'<a class="{"on" if k == tab else ""}" href="/?{urlencode({"tab": k})}"'
                  f'{" aria-current=page" if k == tab else ""}>{label}'
                  f'{f"<span class=badge>{cnt}</span>" if k == "note" and cnt else ""}</a>' for k, label in TABS)
    logout = (f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{CTX["csrf"]}">'
              f'<button class="btn ghost">登出</button></form>')
    body = (f'<div class="top"><div><h1>{esc(b.name)}</h1><span class="mu">出生第 {b.age_days()} 天｜{MODE_NAME[b.mode]}</span></div>'
            f'<div class="who"><span>登入身分：{esc(me)}（{ROLE_NAME[role]}）</span>{logout}</div></div>'
            f'<div class="tabs">{nav}</div>{msg_html(q)}{inner}')
    return page(body, f"{b.name}｜新生兒 28 天照護系統")


# ───────────────────────── 動作處理 ─────────────────────────
def sync_note(results):
    """把「刪除／修改後，警示跟著更新了什麼」整理成一句話。"""
    rm = sum(r["removed"] for r in results)
    up = sum(r["updated"] for r in results)
    added = [m for r in results for m in r["added"]]
    parts = []
    if rm:
        parts.append(f"已撤銷 {rm} 則不再成立的異常警示")
    if up:
        parts.append(f"已更新 {up} 則異常警示的數字")
    if added:
        parts.append("修改後仍有異常：" + "；".join(added))
    return "（" + "，".join(parts) + "）" if parts else ""


def handle_action(f, me):
    """回傳 (訊息, 是否成功)；權限不足會丟出 PermissionDenied。"""
    g = lambda k: f.get(k, [""])[0].strip()
    gr = lambda k: f.get(k, [""])[0]  # 密碼不 strip

    def num(k, required=True):
        v = g(k)
        if not v:
            if required:
                raise ValueError("請填寫數字")
            return None
        try:
            x = float(v)
        except ValueError:
            raise ValueError("請輸入數字")
        if not math.isfinite(x):   # 擋掉 nan / inf：存成門檻會讓警示永遠不觸發
            raise ValueError("請輸入有效的數字")
        return x

    act = g("act")
    s = CareSystem.load()
    msg = "已記錄。"

    def when_from(k):   # 表單的「時間」欄（datetime-local）
        v = g(k)
        if not v:
            return datetime.now()
        try:
            dt = datetime.fromisoformat(v)
        except ValueError:
            raise ValueError("時間格式不正確")
        if dt > datetime.now() + timedelta(minutes=5):
            raise ValueError("時間不能是未來")
        if dt.date() < s.baby.birth_date:
            raise ValueError("時間不能早於出生日")
        return dt

    if act == "routine":
        items = [(k, num(k, False)) for k in ("feed", "sleep", "wet", "stool")]
        items = [(k, v) for k, v in items if v is not None]
        if not items:
            raise ValueError("請至少填寫一項")
        if any(v < 0 for _, v in items):
            raise ValueError("數值不能是負數")
        when = when_from("t")
        for k, v in items:
            s.log_routine(me, k, v, when)
        r = s.daily_check(when.date(), final=False, kinds={k for k, _ in items})   # 即時檢查「太多」；「太少」要按「檢查今日」
        if r["high"]:
            s.save()
            return f"已記錄 {len(items)} 項，但偵測到異常：" + "；".join(r["high"]) + "。已通知所有照顧者。", False
        msg = f"已一次記錄 {len(items)} 項。"
    elif act == "routdel":
        ids = {x for x in g("idx").split(",") if x}
        recs = [r for r in s.baby.routine if r.get("id") in ids]
        if not recs:
            raise ValueError("找不到這筆紀錄（可能已被刪除），請重新整理頁面")
        if s.baby.role_of(me) != "primary" and any(r["by"] != me for r in recs):   # 先檢查權限，再刪除
            raise PermissionDenied(f"{ROLE_NAME[s.baby.role_of(me)]}「{me}」只能刪除自己記錄的資料")
        res = [s.delete_routine(me, r["id"]) for r in recs]
        s.save()
        return "已刪除。" + sync_note(res), True
    elif act == "routedit":
        vals = {k: num(k, False) for k in ("feed", "sleep", "wet", "stool")}
        if vals["sleep"] is not None and vals["sleep"] > 24:
            raise ValueError("睡眠不能超過 24 小時")
        res = s.edit_routine_group(me, [x for x in g("idx").split(",") if x], vals)
        s.save()
        return "已修改。" + sync_note([res]), not res["added"]
    elif act == "vitdel":
        res = s.delete_vitals(me, g("vid"))
        s.save()
        return "已刪除。" + sync_note([res]), True
    elif act == "vitedit":
        res = s.edit_vitals(me, g("vid"), num("temp", False), num("spo2", False), num("bili", False))
        s.save()
        return "已修改。" + sync_note([res]), not res["added"]
    elif act == "cgedit":
        s._check(me, "manage_roles")
        old, new, pw = g("target"), g("newname"), gr("newpw")
        new = new or old
        accs = load_accounts()
        if old not in [c["name"] for c in s.baby.caregivers]:
            raise ValueError("找不到這位照顧者")
        if new == old and not pw:
            raise ValueError("沒有修改任何內容")
        if new != old and new in accs:
            raise ValueError("這個帳號名稱已經有人使用")
        if pw:
            validate_new_account(new, pw)
        s.rename_caregiver(me, old, new)           # 名稱格式、是否重複都在這裡檢查，失敗時不會動到帳號檔
        if old in accs:
            accs[new] = accs.pop(old)
        if pw:
            accs[new] = hash_pw(pw)                # 沒有帳號的照顧者，設定密碼等於建立帳號
        save_accounts(accs)
        for v in SESSIONS.values():                # 已登入的人改名後不用重新登入
            if v["user"] == old:
                v["user"] = new
        if pw:                                     # 密碼被改了：該帳號在其他裝置上的登入全部失效
            keep = f.get("_tok", [""])[0]
            for tok in [t for t, v in SESSIONS.items() if v["user"] == new and t != keep]:
                del SESSIONS[tok]
        bits = ([f"名稱改為「{new}」"] if new != old else []) + (["密碼已更新，對方在其他裝置上的登入已失效"] if pw else [])
        msg = "已修改：" + "，".join(bits) + "。"
    elif act == "cgdel":
        s._check(me, "manage_roles")
        target = g("target")
        s.remove_caregiver(me, target)
        accs = load_accounts()
        accs.pop(target, None)
        save_accounts(accs)
        for tok in [t for t, v in SESSIONS.items() if v["user"] == target]:
            del SESSIONS[tok]
        msg = f"已刪除協同照顧者「{target}」的帳號，對方已被登出，也無法再登入。他之前記錄的資料會保留。"
    elif act == "growdel":
        s.delete_growth(me, g("idx"))
        msg = "已刪除成長紀錄。"
    elif act == "check":
        r = s.daily_check()
        s.save()
        return ("；".join(r["alerts"]) if r["alerts"] else "今日作息沒有發現異常。"), not r["alerts"]
    elif act == "vitals":
        t, o, bl = num("temp", False), num("spo2", False), num("bili", False)
        if t is None and o is None and bl is None:
            raise ValueError("請至少輸入一項數值")
        n = len(s.baby.alerts)
        s.log_vitals(me, temp=t, spo2=o, bilirubin=bl, when=when_from("t"))
        if len(s.baby.alerts) > n:
            s.save()
            return "已記錄，偵測到異常，請看「通知」分頁。", False
        msg = "已記錄，數值在門檻內。"
    elif act == "growth":
        try:
            d = date.fromisoformat(g("gd") or date.today().isoformat())
        except ValueError:
            raise ValueError("測量日期格式不正確")
        if not (s.baby.birth_date <= d <= date.today()):
            raise ValueError("測量日期需介於出生日與今天之間")
        s.log_growth(me, num("w"), num("h"), num("c"), d)
        msg = "已新增。"
    elif act == "vacdone":
        s._check(me, "log_vitals")
        name = g("vn")
        if name not in [v["name"] for v in s.vaccine_plan()]:
            raise ValueError("找不到這個疫苗")
        done = s.baby.vaccines_done
        done.remove(name) if name in done else done.append(name)
        msg = "已更新。"
    elif act == "vacadd":
        s.add_custom_vaccine(me, g("vname"), g("vdue"), g("vnote"))
        msg = f"已新增自訂疫苗「{g('vname')}」。"
    elif act == "vacdel":
        s.remove_custom_vaccine(me, g("vn"))
        msg = "已刪除自訂疫苗。"
    elif act == "visit":
        s.add_visit(me, g("dx"), g("note"))
        msg = "已新增就醫紀錄。"
    elif act == "med":
        s.add_medication(me, g("drug"), g("dose"), g("days") or "-")
        msg = "已新增用藥。"
    elif act == "setth":
        s._check(me, "set_threshold")
        old_bili = {int(k): v for k, v in s.baby.thresholds["bili_by_day"].items()}
        s.set_bili_thresholds(me, {d: (num(f"bili_{d}", False) if f"bili_{d}" in f else old_bili.get(d))   # 沒送出該欄 = 不變；送出空白 = 不檢查
                                   for d in (1, 2, 3, 4)})
        req = ("temp_high", "temp_low", "spo2_low")
        opt = ("feed_once_max", "ml_min", "ml_max", "feeds_min", "feeds_max", "sleep_min", "sleep_max",
               "wet_diapers_min", "wet_diapers_max", "stool_min", "stool_max")
        vals = {k: num(k) for k in req}
        vals.update({k: num(k, False) for k in opt})   # 留白 = None = 不檢查
        if any(v is not None and v < 0 for v in vals.values()):
            raise ValueError("門檻不能是負數")
        for label, lo, hi in [("每日奶量", "ml_min", "ml_max"), ("每日餵奶次數", "feeds_min", "feeds_max"),
                              ("每日睡眠", "sleep_min", "sleep_max"), ("每日溼尿布", "wet_diapers_min", "wet_diapers_max"),
                              ("每日大便", "stool_min", "stool_max")]:
            if vals[lo] is not None and vals[hi] is not None and vals[lo] > vals[hi]:
                raise ValueError(f"{label}的「最少」不能大於「最多」")
        for k, v in vals.items():
            if v is not None and v.is_integer() and k not in ("temp_high", "temp_low"):
                v = int(v)
            s.set_threshold(me, k, v)
        msg = "門檻已更新。"
    elif act == "addcg":
        s._check(me, "manage_roles")
        user, pw = g("username"), gr("password")
        validate_new_account(user, pw)
        accs = load_accounts()
        if user in accs:
            raise ValueError("這個帳號名稱已經有人使用")
        if user not in [c["name"] for c in s.baby.caregivers]:   # 新照顧者；若是舊資料中已存在的名字，只補建帳號
            s.add_caregiver(me, user, g("role") if g("role") in ("co", "primary") else "co")
        accs[user] = hash_pw(pw)
        save_accounts(accs)
        msg = f"已建立帳號「{user}」，請把帳號與密碼交給對方。"
    elif act == "changepw":
        accs = load_accounts()
        if me not in accs or not check_pw(accs[me], gr("old")):
            raise ValueError("目前密碼不正確")
        validate_new_account(me, gr("new"), gr("new2"))
        accs[me] = hash_pw(gr("new"))
        save_accounts(accs)
        for tok in [t for t, v in SESSIONS.items() if v["user"] == me and t != f.get("_tok", [""])[0]]:
            del SESSIONS[tok]   # 其他裝置上的登入全部失效
        return "密碼已變更，其他裝置上的登入已失效。", True
    elif act == "reset":
        s._check(me, "manage_roles")
        accs = load_accounts()
        if me not in accs or not check_pw(accs[me], gr("password")):
            raise ValueError("密碼不正確，未清除任何資料")
        nc.DATA_FILE.unlink(missing_ok=True)
        ACCOUNTS_FILE.unlink(missing_ok=True)
        SESSIONS.clear()
        return "已清除所有資料與帳號。", True
    else:
        raise ValueError("未知的動作")
    s.save()
    return msg, True


# ───────────────────────── HTTP 伺服器 ─────────────────────────
class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, qs, cookie=None):
        self.send_response(303)
        self.send_header("Location", "/?" + urlencode(qs) if qs else "/")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def _session(self):
        """回傳 (token, session)；沒登入回傳 (None, None)。同時設定 CTX['csrf']。"""
        try:
            c = SimpleCookie(self.headers.get("Cookie", ""))
            tok = c["sid"].value if "sid" in c else None
        except Exception:
            tok = None
        sess = SESSIONS.get(tok) if tok else None
        if sess and sess["exp"] < time.time():
            SESSIONS.pop(tok, None)
            sess = None
        CTX["csrf"] = sess["csrf"] if sess else ""
        return (tok, sess) if sess else (None, None)

    @staticmethod
    def _cookie(token, max_age=SESSION_TTL):
        return f"sid={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}"

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        with LOCK:
            tok, sess = self._session()
            has, accs = nc.DATA_FILE.exists(), load_accounts()
            if u.path == "/":
                if not has:
                    return self._send(200, setup_page(q))
                if not accs:
                    s = CareSystem.load()
                    first = next(c["name"] for c in s.baby.caregivers if c["role"] == "primary")
                    return self._send(200, setup_page(q, claim_name=first))
                if not sess:
                    return self._send(200, login_page(q))
                s = CareSystem.load()
                if sess["user"] not in [c["name"] for c in s.baby.caregivers]:
                    SESSIONS.pop(tok, None)
                    return self._redirect({"msg": "此帳號已不在照顧者名單中"})
                return self._send(200, dashboard(s, sess["user"], q))
            if u.path == "/report.html" and has and sess:
                s = CareSystem.load()
                try:
                    s._check(sess["user"], "export_report")
                except PermissionDenied as e:
                    return self._send(403, str(e), "text/plain; charset=utf-8")
                return self._send(200, report_html(s))
            if u.path == "/report" and has and sess:
                try:
                    text = CareSystem.load().export_report(sess["user"])
                    return self._send(200, text, "text/markdown; charset=utf-8",
                                      {"Content-Disposition": 'attachment; filename="baby_report.md"'})
                except PermissionDenied as e:
                    return self._send(403, str(e), "text/plain; charset=utf-8")
            if u.path in ("/report", "/report.html"):
                return self._redirect({"msg": "請先登入"})
            self._send(404, "Not found", "text/plain; charset=utf-8")

    def do_POST(self):
        n = min(int(self.headers.get("Content-Length", 0)), 100_000)
        f = parse_qs(self.rfile.read(n).decode("utf-8"), keep_blank_values=True)
        g = lambda k: f.get(k, [""])[0].strip()
        gr = lambda k: f.get(k, [""])[0]
        path = urlparse(self.path).path
        ip = self.client_address[0]
        with LOCK:
            tok, sess = self._session()
            has, accs = nc.DATA_FILE.exists(), load_accounts()

            # —— 登入 ——
            if path == "/login":
                ok, msg = try_login(ip, g("username"), gr("password"))
                if not ok:
                    return self._redirect({"msg": msg})
                return self._redirect(None, self._cookie(new_session(g("username"))))

            # —— 第一次建檔 / 補設密碼 ——
            if path == "/setup":
                try:
                    if has and accs:
                        raise ValueError("系統已經設定完成")
                    pw, pw2 = gr("password"), gr("password2")
                    if has:   # 舊資料補設主要照顧者密碼
                        s = CareSystem.load()
                        user = next(c["name"] for c in s.baby.caregivers if c["role"] == "primary")
                        validate_new_account(user, pw, pw2)
                    else:
                        user = g("username")
                        validate_new_account(user, pw, pw2)
                        if not (g("name") and g("birth")):
                            raise ValueError("請填寫寶寶名字與出生日期")
                        CareSystem.create(g("name"), g("birth"), g("mode"), user).save()
                    save_accounts({user: hash_pw(pw)})
                except (ValueError, KeyError) as e:
                    return self._redirect({"msg": str(e)})
                return self._redirect({"msg": "設定完成，歡迎使用。", "ok": "1"}, self._cookie(new_session(user)))

            # —— 以下都需要登入，且需要 CSRF token ——
            if not sess:
                return self._redirect({"msg": "請先登入"})
            if not hmac.compare_digest(gr("csrf"), sess["csrf"]):
                return self._send(403, "請求驗證失敗，請回上一頁重新整理後再試。", "text/plain; charset=utf-8")

            if path == "/logout":
                SESSIONS.pop(tok, None)
                return self._redirect({"msg": "已登出。", "ok": "1"}, self._cookie("", 0))

            if path == "/do":
                f["_tok"] = [tok]
                try:
                    msg, ok = handle_action(f, sess["user"])
                except PermissionDenied as e:
                    msg, ok = f"✗ {e}", False
                except (ValueError, KeyError, IndexError) as e:
                    msg, ok = f"輸入有誤：{e}", False
                if not nc.DATA_FILE.exists():   # 剛清除資料
                    return self._redirect({"msg": msg, "ok": "1"}, self._cookie("", 0))
                qs = {"tab": g("tab") or "log", "msg": msg}
                if ok:
                    qs["ok"] = "1"
                return self._redirect(qs)
            self._send(404, "Not found", "text/plain; charset=utf-8")

    def log_message(self, *a):
        pass


def main():
    host = "0.0.0.0" if ("--lan" in sys.argv or "PORT" in os.environ) else "127.0.0.1"
    srv = ThreadingHTTPServer((host, PORT), Handler)
    print(f"伺服器已啟動：http://127.0.0.1:{PORT}　（Ctrl+C 結束）")
    if host == "0.0.0.0":
        ip = lan_ip()
        print(f"手機（連同一個 Wi-Fi）請開：http://{ip}:{PORT}" if ip else f"手機請開：http://<這台電腦的 IP>:{PORT}")
        print("提醒：這是 http 不是 https，請只在家裡或可信任的 Wi-Fi 使用。")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已結束。")


if __name__ == "__main__":
    main()
