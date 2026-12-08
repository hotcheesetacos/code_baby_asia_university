# -*- coding: utf-8 -*-
"""
新生兒 28 天照護與 SDGs 3.2.2 智慧分析整合系統
（遵循 app4.1O 規範：含帳號密碼登入、角色權限控管、CSRF 防護；純 Python 標準庫，不需要 pip install）

用法（app.py 與 newborn_care_system_v3.py 必須放在同一個資料夾）：
    python app.py            # 只有這台電腦可以開：http://127.0.0.1:8000
    python app.py --lan      # 同一個 Wi-Fi 的手機、平板也能開：http://你的電腦IP:8000

檔案：
    newborn_data.json   寶寶資料（所有照顧者共用）
    accounts.json       帳號與密碼雜湊（密碼不會以明文儲存）
    countries.json      SDGs 3.2.2 匯入資料存放處（刪除或後台還原即恢復內建資料）
"""
import csv
import hashlib
import hmac
import html
import io
import json
import math
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta
from email.parser import BytesParser
from email.policy import default as email_default_policy
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import newborn_care_system_v3 as nc
from newborn_care_system_v3 import CareSystem, MODE_NAME, PERMISSIONS, PermissionDenied, ROLE_NAME

PORT = int(os.environ.get("PORT", 8000))
LOCK = threading.Lock()
ACCOUNTS_FILE = Path("accounts.json")
SDG_DATA_FILE = Path("countries.json")
SESSION_TTL = 7 * 24 * 3600          # 登入有效 7 天
PBKDF2_ITER = 310_000                # 密碼雜湊強度
MAX_FAILS, LOCK_SECONDS = 5, 60      # 連續輸錯 5 次，鎖 60 秒
MIN_PW = 8
SESSIONS = {}                        # token -> {"user","csrf","exp"}
FAILS = {}                           # (ip, 帳號) -> (錯誤次數, 鎖定到何時)
CTX = {"csrf": ""}                   # 目前這個請求的 CSRF token（在 LOCK 內使用）
# ───────────────────────── GitHub Gist 实时云端同步 ─────────────────────────
GIST_ID = os.environ.get("GIST_ID", "").strip()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
GIST_ETAG = None
GIST_LAST_CHECK = 0.0
NEWBORN_FILE = getattr(sys.modules.get("newborn_care_system_v3"), "DATA_FILE", Path("newborn_data.json"))
SYNC_FILES = [
    (NEWBORN_FILE, "newborn_data.json"),
    (ACCOUNTS_FILE, "accounts.json"),
    (SDG_DATA_FILE, "countries.json"),
]


def gist_pull(force=False):
    """从 GitHub Gist 实时读取最新 JSON（使用 ETag 缓存，未变更时不消耗 API 额度）。"""
    global GIST_ETAG, GIST_LAST_CHECK
    if not (GIST_ID and GITHUB_TOKEN):
        return
    now = time.time()
    if not force and (now - GIST_LAST_CHECK < 3.0):
        return
    GIST_LAST_CHECK = now
    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "SDGs322-NewbornCare-App",
    }
    if GIST_ETAG and not force:
        headers["If-None-Match"] = GIST_ETAG
    req = urllib.request.Request(f"https://api.github.com/gists/{GIST_ID}", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            GIST_ETAG = resp.headers.get("ETag")
            payload = json.loads(resp.read().decode("utf-8"))
        files = payload.get("files", {})
        for local_path, fname in SYNC_FILES:
            if fname not in files:
                continue
            raw = (files[fname].get("content") or "").strip()
            if not raw:
                local_path.unlink(missing_ok=True)
                continue
            parsed = json.loads(raw)
            if not parsed:
                local_path.unlink(missing_ok=True)
            else:
                formatted = json.dumps(parsed, ensure_ascii=False, indent=2)
                if not local_path.exists() or local_path.read_text(encoding="utf-8") != formatted:
                    local_path.write_text(formatted, encoding="utf-8")
    except urllib.error.HTTPError as e:
        if e.code != 304:
            print(f"[Gist Pull 警告] HTTP {e.code}")
    except Exception as e:
        print(f"[Gist Pull 警告] {e}")


def gist_push():
    """本地资料一有变动，立即将最新 JSON 推送到 GitHub Gist。"""
    global GIST_ETAG, GIST_LAST_CHECK
    if not (GIST_ID and GITHUB_TOKEN):
        return
    files_payload = {}
    for local_path, fname in SYNC_FILES:
        if local_path.exists():
            txt = local_path.read_text(encoding="utf-8").strip()
            files_payload[fname] = {"content": txt if txt else "{}"}
        else:
            files_payload[fname] = {"content": "{}"}
    body = json.dumps({"files": files_payload}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.github.com/gists/{GIST_ID}",
        data=body,
        method="PATCH",
        headers={
            "Authorization": f"Bearer {GITHUB_TOKEN}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "SDGs322-NewbornCare-App",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            GIST_ETAG = resp.headers.get("ETag")
            GIST_LAST_CHECK = time.time()
    except Exception as e:
        print(f"[Gist Push 警告] {e}")


_orig_care_save = CareSystem.save


def _synced_care_save(self):
    _orig_care_save(self)
    gist_push()


CareSystem.save = _synced_care_save
CARE_TABS = [("log", "今日記錄"), ("note", "通知"), ("grow", "成長"),
             ("vac", "疫苗"), ("rec", "病歷庫"), ("set", "設定")]
SDG_TABS = [("sdg_home", "總覽排名"), ("sdg_intro", "SDGs 介紹"), ("sdg_stats", "全球統計"),
            ("sdg_cmp", "國家比較"), ("sdg_trend", "歷年趨勢"), ("sdg_imp", "改善方向"),
            ("sdg_kb", "照護知識庫"), ("sdg_pred", "達標預測"), ("sdg_src", "資料來源"),
            ("sdg_admin", "後台管理")]
esc = html.escape

# ───────────────────────── SDGs 3.2.2 基本資料 ─────────────────────────
Y0, Y1 = 1990, 2024
YEARS = list(range(Y0, Y1 + 1))
TARGET = 12  # SDG 3.2.2：2030 年前降到每 1,000 活產 12 例以下

DATA = [
    {'c': 'TWN', 'n': '台灣', 'e': 'Taiwan', 'r': '東亞', 's': '台灣衛福部（MOHW）／國家永續發展委員會（NCSD）',
     'u': 'https://ncsd.ndc.gov.tw/Fore/SDSN03', 'o': 1,
     'nt': '台灣官方統計自 1995 年起（出生通報制度建立後），1990–1994 年無資料；2023、2024 年為含未滿 22 週／500 公克的全國數值，排除後分別為 1.9‰ 與 1.8‰。',
     'v': [None, None, None, None, None, 3.3, 3.5, 3.3, 3.4, 3.4, 3.4, 3.4, 3.0, 2.7, 2.9, 2.9, 2.7, 2.9, 2.7, 2.4, 2.6, 2.7, 2.3, 2.4, 2.2, 2.5, 2.4,
           2.5, 2.6, 2.3, 2.4, 2.7, 2.8, 2.8, 2.8]},
    {'c': 'JPN', 'n': '日本', 'e': 'Japan', 'r': '東亞', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays?langue=fr&codePays=JPN&codeTheme=3&codeStat=SH.DYN.NMRT', 'o': 0, 'nt': '',
     'v': [2.5, 2.5, 2.4, 2.3, 2.2, 2.2, 2.1, 2.0, 1.9, 1.8, 1.8, 1.7, 1.7, 1.6, 1.5, 1.4, 1.3, 1.3, 1.2, 1.2, 1.1, 1.1, 1.0, 1.0, 1.0, 0.9, 0.9, 0.9,
           0.9, 0.8, 0.8, 0.8, 0.8, 0.8, 0.9]},
    {'c': 'USA', 'n': '美國', 'e': 'United States', 'r': '北美洲', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays?langue=fr&codePays=USA&codeTheme=3&codeStat=SH.DYN.NMRT', 'o': 0, 'nt': '',
     'v': [5.8, 5.6, 5.4, 5.2, 5.1, 5.0, 4.9, 4.8, 4.7, 4.6, 4.6, 4.7, 4.7, 4.6, 4.5, 4.5, 4.4, 4.3, 4.2, 4.1, 4.1, 4.1, 4.1, 4.0, 4.0, 3.9, 3.8, 3.8,
           3.8, 3.7, 3.6, 3.5, 3.5, 3.6, 3.7]},
    {'c': 'GBR', 'n': '英國', 'e': 'United Kingdom', 'r': '歐洲', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=GBR&codeTheme=3', 'o': 0, 'nt': '',
     'v': [4.5, 4.4, 4.4, 4.3, 4.2, 4.1, 4.0, 3.9, 3.9, 3.8, 3.8, 3.7, 3.6, 3.6, 3.5, 3.5, 3.4, 3.3, 3.2, 3.1, 3.0, 2.9, 2.8, 2.7, 2.6, 2.6, 2.7, 2.7,
           2.7, 2.7, 2.8, 2.8, 2.9, 3.0, 3.0]},
    {'c': 'FRA', 'n': '法國', 'e': 'France', 'r': '歐洲', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=FRA&codeTheme=3', 'o': 0, 'nt': '',
     'v': [3.6, 3.4, 3.2, 3.1, 3.1, 3.1, 3.1, 3.0, 2.9, 2.8, 2.7, 2.7, 2.7, 2.6, 2.5, 2.4, 2.4, 2.4, 2.4, 2.4, 2.3, 2.3, 2.3, 2.3, 2.4, 2.4, 2.5, 2.5,
           2.6, 2.6, 2.6, 2.6, 2.7, 2.8, 2.8]},
    {'c': 'RUS', 'n': '俄羅斯', 'e': 'Russia', 'r': '歐洲／北亞', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=RUS&codeTheme=3', 'o': 0, 'nt': '',
     'v': [10.8, 10.8, 10.7, 10.8, 10.7, 10.6, 10.3, 10.1, 9.7, 9.4, 9.0, 8.5, 8.0, 7.4, 6.8, 6.3, 5.9, 5.4, 4.9, 4.5, 4.5, 4.7, 4.8, 4.7, 4.5, 4.2, 4.0,
           3.7, 3.4, 3.1, 2.8, 2.6, 2.4, 2.2, 2.0]},
    {'c': 'BRA', 'n': '巴西', 'e': 'Brazil', 'r': '南美洲', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=BRA&codeTheme=3', 'o': 0, 'nt': '',
     'v': [25.1, 24.1, 23.2, 22.4, 21.7, 21.1, 20.6, 20.1, 19.5, 18.9, 18.1, 17.2, 16.3, 15.4, 14.6, 13.9, 13.2, 12.6, 12.0, 11.5, 11.1, 10.7, 10.3,
           10.0, 9.7, 9.5, 10.1, 9.2, 9.1, 9.2, 9.2, 8.9, 8.3, 7.6, 7.1]},
    {'c': 'ARG', 'n': '阿根廷', 'e': 'Argentina', 'r': '南美洲', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=ARG&codeTheme=3', 'o': 0, 'nt': '',
     'v': [14.9, 14.7, 14.6, 14.6, 14.2, 13.4, 12.4, 11.6, 11.1, 11.0, 11.0, 11.0, 10.8, 10.2, 9.6, 9.1, 8.8, 8.5, 8.1, 7.8, 7.6, 7.5, 7.4, 7.3, 7.1,
           6.8, 6.5, 6.3, 6.2, 6.1, 6.0, 5.9, 5.7, 5.4, 5.1]},
    {'c': 'IND', 'n': '印度', 'e': 'India', 'r': '南亞', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=IND&codeTheme=3', 'o': 0, 'nt': '',
     'v': [57.0, 55.6, 54.3, 53.0, 51.7, 50.4, 49.1, 47.8, 46.5, 45.2, 43.8, 42.5, 41.1, 39.8, 38.6, 37.4, 36.2, 35.1, 34.0, 32.8, 31.7, 30.5, 29.4,
           28.2, 27.1, 26.0, 25.0, 24.0, 23.0, 21.8, 20.6, 19.5, 18.5, 17.5, 16.7]},
    {'c': 'IDN', 'n': '印尼', 'e': 'Indonesia', 'r': '東南亞', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=IDN&codeTheme=3', 'o': 0, 'nt': '',
     'v': [30.1, 29.5, 28.9, 28.2, 27.5, 26.7, 25.8, 25.0, 24.1, 23.2, 22.5, 21.7, 21.1, 20.5, 20.0, 19.5, 19.0, 18.6, 18.0, 17.3, 16.6, 16.0, 15.3,
           14.7, 14.0, 13.4, 12.8, 12.3, 11.8, 11.3, 10.8, 10.3, 9.9, 9.5, 9.2]},
    {'c': 'THA', 'n': '泰國', 'e': 'Thailand', 'r': '東南亞', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=tha&codeTheme=3', 'o': 0, 'nt': '',
     'v': [20.7, 19.6, 18.5, 17.5, 16.6, 15.7, 14.9, 14.2, 13.4, 12.8, 12.2, 11.6, 11.0, 10.5, 10.1, 9.6, 9.2, 8.8, 8.5, 8.2, 7.9, 7.6, 7.3, 7.1, 6.8,
           6.6, 6.4, 6.2, 6.1, 5.9, 5.7, 5.6, 5.4, 5.3, 5.1]},
    {'c': 'IRN', 'n': '伊朗', 'e': 'Iran', 'r': '中東', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=IRN&codeTheme=3', 'o': 0, 'nt': '',
     'v': [24.7, 24.0, 23.3, 22.7, 22.2, 21.8, 21.3, 20.8, 20.3, 19.9, 19.5, 18.8, 18.2, 17.5, 16.8, 16.1, 15.5, 14.8, 14.1, 13.3, 12.6, 12.0, 11.4,
           10.9, 10.5, 10.0, 9.6, 9.3, 8.9, 8.6, 8.3, 8.0, 7.7, 7.5, 7.2]},
    {'c': 'EGY', 'n': '埃及', 'e': 'Egypt', 'r': '北非', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=EGY&codeTheme=3', 'o': 0, 'nt': '',
     'v': [33.4, 32.0, 30.7, 29.4, 28.2, 27.0, 25.9, 25.0, 24.2, 23.4, 22.8, 22.2, 21.6, 21.1, 20.6, 20.1, 19.4, 18.7, 17.9, 17.3, 16.7, 16.3, 15.9,
           15.6, 15.5, 15.3, 15.3, 15.2, 15.2, 15.2, 15.1, 14.9, 14.6, 14.2, 13.9]},
    {'c': 'NGA', 'n': '奈及利亞', 'e': 'Nigeria', 'r': '西非', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays/?codeStat=SH.DYN.NMRT&codePays=NGA&codeTheme=3', 'o': 0, 'nt': '',
     'v': [49.5, 49.6, 49.7, 49.8, 49.8, 49.7, 49.4, 49.0, 48.3, 47.3, 46.1, 44.8, 43.4, 42.1, 40.9, 40.0, 39.3, 38.8, 38.4, 38.1, 37.9, 37.7, 37.6,
           37.7, 37.8, 38.0, 38.2, 38.5, 38.7, 39.0, 39.2, 39.3, 39.3, 39.2, 39.0]},
    {'c': 'ZAF', 'n': '南非', 'e': 'South Africa', 'r': '南部非洲', 's': 'World Bank WDI（SH.DYN.NMRT／UN IGME），經 Perspective Monde',
     'u': 'https://perspective.usherbrooke.ca/bilan/servlet/BMTendanceStatPays?langue=fr&codePays=ZAF&codeTheme=3&codeStat=SH.DYN.NMRT', 'o': 0, 'nt': '',
     'v': [20.5, 20.1, 19.7, 19.2, 18.7, 18.1, 17.2, 16.2, 15.1, 14.2, 13.5, 13.0, 12.7, 12.6, 12.6, 12.8, 13.1, 13.3, 13.4, 13.3, 13.0, 12.5, 12.1,
           11.9, 11.7, 11.7, 11.6, 11.5, 11.4, 11.5, 11.6, 11.7, 12.0, 12.2, 12.4]},
]

REGION_ZH = {
    "East Asia": "東亞", "South America": "南美洲", "North Africa": "北非", "Europe": "歐洲",
    "Southeast Asia": "東南亞", "South Asia": "南亞", "Middle East": "中東", "West Africa": "西非",
    "Europe / Northern Asia": "歐洲／北亞", "North America": "北美洲", "Southern Africa": "南部非洲",
}

SOURCE_NOTE = (
    "資料來源：World Bank WDI（SH.DYN.NMRT／UN IGME，經 Perspective Monde）；台灣為衛福部／國家永續發展委員會"
    "官方統計，定義與其他國家略有不同，比較時請留意。單位：每 1,000 名活產之新生兒死亡數（‰）。"
)

KB = [
    ("餵養", "出生後盡早哺乳", "建議出生後 1 小時內開始哺餵母乳，前 6 個月以純母乳為主。新生兒通常每天餵 8–12 次，依寶寶需求哺餵即可。"),
    ("保暖", "袋鼠式護理與保暖", "讓寶寶貼著大人胸口進行皮膚接觸，有助保暖與穩定心跳呼吸，對早產兒、低體重兒特別重要。沐浴建議延後到出生 24 小時以後。"),
    ("感染預防", "臍帶與衛生", "照顧寶寶前先洗手；臍帶殘端保持乾燥、清潔，不要塗抹偏方。依當地時程完成 B 型肝炎、卡介苗等疫苗。"),
    ("黃疸", "新生兒黃疸怎麼看", "多數黃疸屬生理性，出生後 2–3 天出現。若出生 24 小時內就發黃、黃色蔓延到手腳、或寶寶很想睡不吃奶，請立即就醫。"),
    ("睡眠安全", "安全睡眠環境", "讓寶寶仰睡在硬度適中的嬰兒床，床上不放枕頭、棉被、玩偶；可與父母同房、不同床。"),
    ("危險徵兆", "這些情況要立刻就醫", "呼吸急促或費力、嘴唇或臉色發紫、抽搐、不吃奶、嗜睡叫不醒、發燒 38°C 以上或體溫過低、臍帶紅腫流膿、黃疸蔓延到手腳。"),
    ("早產兒", "早產與低體重兒照護", "早產（未滿 37 週）或出生體重低於 2,500 克的寶寶，更需要保暖、頻繁哺餵與定期追蹤，請依醫療團隊建議回診。"),
    ("孕期", "產前檢查", "WHO 建議孕期至少進行 8 次產檢，及早發現妊娠併發症，是降低新生兒死亡的關鍵之一。"),
]

REC = [
    ("產前照護", "提升產前檢查的涵蓋與品質", ["產檢", "妊娠高血壓", "營養", "篩檢"],
     "及早發現並處理妊娠併發症，可降低早產與出生時併發症的風險。",
     ["孕期至少安排 8 次產檢（WHO 建議的最低接觸次數）", "篩檢並追蹤妊娠高血壓、妊娠糖尿病與感染（如梅毒、HIV、B 型肝炎）", "提供孕期營養指導與鐵劑、葉酸補充"],
     ["完成 8 次產檢的孕婦比例", "妊娠高血壓與先兆子癇的通報與處置率"]),
    ("安全接生", "專業人員接生與緊急產科轉診", ["接生", "轉診", "產程監測", "剖腹產"],
     "多數出生時併發症發生在生產前後，及時、安全的接生是關鍵。",
     ["確保由受過訓練的專業人員接生", "建立產程監測與高風險孕產婦的轉診機制", "確保緊急剖腹產與產科急救能力隨時可用"],
     ["專業人員接生比例", "機構生產比例與轉診時間"]),
    ("早產與低體重", "早產與低出生體重兒的專屬照護", ["早產", "低體重", "袋鼠式護理", "保暖"],
     "早產與低出生體重是新生兒死亡的重要風險因子，需要更密集的照護。",
     ["有早產風險時，由醫師評估是否使用產前皮質類固醇", "推廣袋鼠式護理（皮膚接觸）與母乳哺餵", "提供保暖、呼吸支持與新生兒加護，並建立轉診體系"],
     ["早產率與低出生體重比例", "早產兒存活出院率"]),
    ("感染預防", "預防與早期處理新生兒感染", ["感染", "敗血症", "臍帶護理", "疫苗"],
     "新生兒免疫力弱，清潔照護與及早治療能降低感染造成的死亡。",
     ["照護前洗手，維持接生與照護環境清潔", "臍帶保持清潔乾燥，不塗抹偏方", "教導家屬辨識發燒、不吃奶、嗜睡等徵兆，並及早就醫", "依時程完成 B 型肝炎、卡介苗等疫苗"],
     ["疑似新生兒敗血症的通報與治療", "出生劑量疫苗接種率"]),
    ("出生當下照護", "出生後第一小時的基本照護", ["新生兒復甦", "延遲斷臍", "皮膚接觸", "早期哺乳"],
     "出生後的立即處置會影響呼吸、體溫與日後哺餵。",
     ["接生人員接受新生兒復甦訓練", "在無需立即復甦時，延遲斷臍（出生後至少 1 分鐘，依 WHO 建議）", "出生後立即皮膚接觸並保暖，盡早開始哺乳"],
     ["復甦訓練涵蓋率", "出生 1 小時內開始哺乳比例"]),
    ("產後追蹤", "出院後的訪視與追蹤", ["產後訪視", "黃疸", "危險徵兆", "新生兒篩檢"],
     "出院後的前幾週仍是高風險期，持續追蹤能及早發現問題。",
     ["依 WHO 建議，於出生後 24 小時內、第 3 天、第 7–14 天與第 6 週安排產後照護接觸", "衛教黃疸、呼吸與餵奶的危險徵兆，並提供就醫管道", "完成新生兒篩檢並追蹤異常結果"],
     ["產後 48 小時內訪視比例", "新生兒篩檢完成率"]),
]

PALETTE = ["#0b5d4b", "#1d6fa5", "#d97706", "#c93c3c", "#7c3aed",
           "#0891b2", "#be185d", "#4d7c0f", "#b45309", "#374151"]


# ───────────────────────── 帳號與密碼 ─────────────────────────
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, PBKDF2_ITER)
    return {"salt": salt.hex(), "hash": h.hex()}


def check_pw(rec, pw):
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(rec["salt"]), PBKDF2_ITER)
    return hmac.compare_digest(h.hex(), rec["hash"])


DUMMY = hash_pw("dummy-password")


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
    gist_push()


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


# ───────────────────────── 樣式表（承襲 app4.1O） ─────────────────────────
CSS = """
:root{--bg:#f5f9f7;--sf:#fff;--ink:#14312b;--mu:#53706a;--ln:#d3e3dd;--g:#0b5d4b;--mint:#dcefe8;
--al:#b4651a;--alb:#fbeedd;--red:#b3261e;--redb:#fbe3e0;--on:#fff;--seg:rgba(118,118,128,.14);--thumb:#fff;--thumbtx:#0b5d4b}
@media(prefers-color-scheme:dark){:root{--bg:#0e1b18;--sf:#142623;--ink:#e3f1ec;--mu:#9bb8b0;--ln:#27423b;
--g:#4fc3a6;--mint:#1b3a33;--al:#f0a65a;--alb:#3a2a16;--red:#ff8a80;--redb:#3d1d1a;--on:#06201a;--seg:rgba(118,118,128,.26);--thumb:#3f544e;--thumbtx:#e3f1ec}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);line-height:1.7;
font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang TC","Noto Sans TC","Microsoft JhengHei",system-ui,sans-serif}
main{max-width:860px;margin:0 auto;padding:20px 16px 48px}
main.narrow{max-width:420px;padding-top:56px}
h1{font-size:1.6rem;margin:0}h2{font-size:1.15rem;margin:22px 0 8px}.mu{color:var(--mu);font-size:.9rem}
.top{display:flex;justify-content:space-between;gap:12px;align-items:flex-end;flex-wrap:wrap}
select,input,button{font:inherit;color:inherit}
select,input{background:var(--sf);border:1px solid var(--ln);border-radius:6px;padding:8px 10px;min-width:0}
input{width:130px}input[type="checkbox"]{width:auto}.col input,.col select{width:100%}
label{display:flex;flex-direction:column;font-size:.85rem;color:var(--mu);gap:2px}
label.chk{flex-direction:row;align-items:center;gap:6px;font-size:.9rem;color:var(--ink);cursor:pointer;
background:var(--sf);border:1px solid var(--ln);border-radius:999px;padding:4px 12px}
form{margin:0}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;margin:8px 0}
.col{display:grid;gap:12px;margin:12px 0}
.btn{background:var(--g);color:var(--on);border:0;border-radius:6px;padding:9px 16px;cursor:pointer;font-weight:600}
.btn.ghost{background:transparent;color:var(--g);border:1px solid var(--g)}
.btn:disabled,input:disabled{opacity:.45;cursor:not-allowed}
a.btn{display:inline-block;text-decoration:none}
.who{display:flex;gap:10px;align-items:center;font-size:.9rem;color:var(--mu)}
.modbar{display:flex;gap:6px;margin-top:14px;padding:4px;background:var(--mint);border-radius:10px}
.modbar a{flex:1;text-align:center;padding:8px 12px;border-radius:8px;text-decoration:none;color:var(--ink);font-weight:600;font-size:.95rem}
.modbar a.on{background:var(--g);color:var(--on)}
.tabs{display:flex;gap:2px;overflow-x:auto;margin-top:10px;padding:3px;background:var(--seg);border-radius:999px;
-webkit-overflow-scrolling:touch;scrollbar-width:none}
.tabs::-webkit-scrollbar{display:none}
.tabs a{flex:1 0 auto;display:flex;align-items:center;justify-content:center;min-height:36px;padding:0 14px;border-radius:999px;
white-space:nowrap;text-decoration:none;color:var(--mu);font-size:.9rem;font-weight:500;
transition:background .22s ease,color .22s ease,box-shadow .22s ease}
.tabs a:hover:not(.on){background:rgba(118,118,128,.14)}
.tabs a.on{background:var(--thumb);color:var(--thumbtx);font-weight:700;box-shadow:0 1px 3px rgba(0,0,0,.14),0 0 0 .5px rgba(0,0,0,.05)}
.badge{min-width:20px;height:20px;margin-left:6px;padding:0 6px;border-radius:999px;background:#ff3b30;color:#fff;
font-size:.72rem;font-weight:700;line-height:20px;text-align:center}
@media(max-width:480px){.tabs a{padding:0 11px;font-size:.86rem}}
@media(prefers-reduced-motion:reduce){.tabs a{transition:none}}
.card{background:var(--sf);border:1px solid var(--ln);border-radius:8px;padding:10px 14px 12px;margin:8px 0}
.card.prio{border-left:4px solid var(--g)}
.sum{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:8px;margin:8px 0}
.sum div{background:var(--mint);border-radius:6px;padding:8px 12px}.sum b{font-size:1.3rem;display:block}
.msg{padding:10px 14px;border-left:4px solid var(--al);background:var(--alb);margin:14px 0;border-radius:0 6px 6px 0}
.msg.ok{border-color:var(--g);background:var(--mint)}
ul.l{list-style:none;padding:0;margin:0;display:grid;gap:6px}
ul.l li{background:var(--sf);border:1px solid var(--ln);border-radius:6px;padding:8px 12px;display:flex;gap:10px;justify-content:space-between;align-items:center}
.tag{font-size:.78rem;border-radius:999px;padding:1px 10px;white-space:nowrap}
.t緊急,.t待加強{background:var(--redb);color:var(--red)}.t警告,.t接近目標{background:var(--alb);color:var(--al)}.t提醒,.t已達標{background:var(--mint);color:var(--g)}
.done{color:var(--mu);text-decoration:line-through}
.tblwrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{padding:6px 8px;border-bottom:1px solid var(--ln);text-align:left;white-space:nowrap}
.chart{margin:16px 0}.chart h3{font-size:1rem;margin:0 0 4px}
.legend{display:flex;flex-wrap:wrap;gap:12px;font-size:.85rem;margin:6px 0}
.legend span{display:inline-flex;align-items:center;gap:5px}
.legend i{display:inline-block;width:14px;height:3px;border-radius:2px}
.svg{width:100%;height:auto;display:block;background:var(--sf);border:1px solid var(--ln);border-radius:8px}
.gl{stroke:var(--ln);stroke-width:1}.tx{fill:var(--mu);font-size:12px}
.ln{fill:none;stroke:var(--g);stroke-width:2.5;stroke-linejoin:round}
.dot{fill:var(--sf);stroke:var(--g);stroke-width:2.5}.vl{fill:var(--ink);font-size:12px;font-weight:600}
.bl{stroke:var(--al);stroke-dasharray:5 4;stroke-width:1.5}.bt{fill:var(--al);font-size:12px}
.tl{stroke:var(--red);stroke-dasharray:5 4;stroke-width:1.6}.tt{fill:var(--red);font-size:12px;font-weight:600}
small.mu{display:block}
ul.l li{flex-wrap:wrap}.acts{display:flex;gap:8px;align-items:center}
details.ed{flex-basis:100%}details.ed summary{cursor:pointer;color:var(--g);font-size:.95rem;font-weight:600}
.sum div.bad{background:var(--redb);color:var(--red)}
@media print{.noprint{display:none!important}body{background:#fff}.chart,table,ul.l li{break-inside:avoid}}
.pred-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;align-items:center}
@media(max-width:600px){.pred-grid{grid-template-columns:1fr}}
.pred-grid select,.pred-grid input[type="range"]{width:100%}
input[type="range"]{accent-color:#6ea8fe;cursor:pointer;padding:4px 0;border:0;background:transparent}
"""


def page(body, title="新生兒 28 天照護與 SDGs 3.2.2 平台", narrow=False):
    return (f'<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{esc(title)}</title><style>{CSS}</style></head><body>'
            f'<main class="{"narrow" if narrow else ""}">{body}</main>'
            f'<script>setInterval(function(){{fetch("/ping").catch(function(){{}});}},300000);</script>'
            f'</body></html>')


# ───────────────────────── 表單小工具 ─────────────────────────
def fld(name, label, typ="text", extra=""):
    return f'<label>{esc(label)}<input name="{name}" type="{typ}" {extra}></label>'


def form(act, tab, fields, button, enabled=True, ghost=False, confirm=None, mod="care"):
    on = f' onsubmit="return confirm(\'{confirm}\')"' if confirm else ""
    cls = "btn ghost" if ghost else "btn"
    return (f'<form method="post" action="/do"{on}><input type="hidden" name="act" value="{act}">'
            f'<input type="hidden" name="mod" value="{mod}"><input type="hidden" name="tab" value="{tab}">'
            f'<input type="hidden" name="csrf" value="{CTX["csrf"]}">'
            f'<div class="row">{fields}<button class="{cls}" {"" if enabled else "disabled"}>{button}</button></div></form>')


def can(role, action):
    return action in PERMISSIONS[role]


def today_summary(b):
    t = date.today().isoformat()
    rows = [r for r in b.routine if r["t"][:10] == t]
    tot = lambda k: sum(r["value"] for r in rows if r["kind"] == k)
    return {"feeds": sum(1 for r in rows if r["kind"] == "feed"), "ml": tot("feed"),
            "sleep": tot("sleep"), "wet": tot("wet"), "stool": tot("stool")}


# ───────────────────────── 成長曲線與健康報告 ─────────────────────────
def growth_chart(b, key, title, unit, dec):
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
    if key == "weight_g" and pts[0][0] == 0:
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
    h = ("<div class='tblwrap'><table><tr><th>日期</th><th>出生後</th><th>體重 g</th><th>身長 cm</th><th>頭圍 cm</th>"
         + ("<th></th>" if deletable else "") + "</tr>")
    for g in sorted(b.growth, key=lambda x: x["d"], reverse=True):
        days = (date.fromisoformat(g["d"]) - b.birth_date).days
        btn = ""
        if deletable:
            hid = f'<input type="hidden" name="idx" value="{esc(g["id"])}">'
            btn = "<td>" + form("growdel", "grow", hid, "刪除", True, True, "確定刪除這筆成長紀錄？") + "</td>"
        h += (f'<tr><td>{g["d"]}</td><td>{days} 天</td><td>{g["weight_g"]:g}</td>'
              f'<td>{g["height_cm"]:g}</td><td>{g["head_cm"]:g}</td>{btn}</tr>')
    return h + "</table></div>"


def report_html(s):
    b = s.baby
    trend = s.growth_trend()
    s.save()
    h = (f'<div class="top"><div><h1>{esc(b.name)} 健康報告</h1><span class="mu">出生日期 {b.birth}（目前 {b.age_days()} 天）'
         f'｜{MODE_NAME[b.mode]}｜報告日期 {date.today().isoformat()}</span></div>'
         f'<button class="btn noprint" onclick="window.print()">列印／另存為 PDF</button></div>'
         f'<p class="noprint"><a href="/?mod=care&tab=rec">← 回到系統</a></p>'
         f'<h2>成長曲線</h2><p>{esc(trend)}</p>{growth_charts(b)}'
         f'<p class="mu">圖中是寶寶自己的測量值連線。要看與同齡寶寶相比的百分位，可用國健署「兒童生長曲線」查詢。</p>'
         f'<h2>成長紀錄</h2>{growth_table(b)}<h2>生命徵象</h2>')
    if b.vitals:
        h += "<div class='tblwrap'><table><tr><th>時間</th><th>體溫 °C</th><th>血氧 %</th><th>黃疸 mg/dL</th></tr>" + "".join(
            f'<tr><td>{esc(v["t"])}</td><td>{v["temp"] if v["temp"] is not None else "-"}</td>'
            f'<td>{v["spo2"] if v["spo2"] is not None else "-"}</td><td>{v["bili"] if v["bili"] is not None else "-"}</td></tr>'
            for v in b.vitals) + "</table></div>"
    else:
        h += '<p class="mu">尚無紀錄</p>'
    h += "<h2>異常警示歷史</h2>" + ('<ul class="l">' + "".join(
        f'<li><span><span class="tag t{a["level"]}">{a["level"]}</span> {esc(a["msg"])}</span><span class="mu">{esc(a["t"])}</span></li>'
        for a in b.alerts) + "</ul>" if b.alerts else '<p class="mu">無</p>')
    h += "<h2>就醫診斷</h2>" + ('<ul class="l">' + "".join(
        f'<li><span>{v["d"]} {esc(v["diagnosis"])} {esc(v["note"])}</span></li>' for v in b.visits) + "</ul>"
        if b.visits else '<p class="mu">無</p>')
    h += "<h2>處方用藥</h2>" + ('<ul class="l">' + "".join(
        f'<li><span>{m["d"]} {esc(m["drug"])} {esc(m["dose"])}（{m["days"]} 天）</span></li>' for m in b.meds) + "</ul>"
        if b.meds else '<p class="mu">無</p>')
    h += "<h2>疫苗接種</h2><div class='tblwrap'><table><tr><th></th><th>預定日期</th><th>疫苗</th></tr>" + "".join(
        f'<tr><td>{"✔" if v["done"] else "○"}</td><td>{v["due"]}</td><td>{esc(v["name"])}</td></tr>' for v in s.vaccine_plan()) + "</table></div>"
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


# ───────────────────────── 照護系統 6 大分頁 ─────────────────────────
KIND_LABEL = {"feed": ("喝奶", "ml"), "sleep": ("睡眠", "小時"), "wet": ("溼尿布", "片"), "stool": ("大便", "次")}


def routine_groups(b):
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
            h += (f'<li><span>{esc(t[11:])} {esc(items)}<small class="mu">記錄者：{esc(by)}</small></span>'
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
            h += (f'<li><span>{esc(r["t"][11:])} {esc(" ".join(parts))}<small class="mu">記錄者：{esc(r["by"])}</small></span>'
                  f'<span class="acts">{btn}</span>{edit}</li>')
        h += "</ul>"
    return h


def note_items(s, me):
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
        h += '<h2>即將到來的疫苗</h2><ul class="l">'
        for v in upcoming:
            left = (date.fromisoformat(v["due"]) - today).days
            when = "今天施打" if left == 0 else f"還有 {left} 天"
            h += f'<li><span><span class="tag t提醒">{when}</span> {v["due"]} {esc(v["name"])}</span></li>'
        h += "</ul>"
    for label, day in (("今天", today), ("昨天", yday)):
        items = sorted((n for n in stored if n["t"][:10] == day.isoformat()), key=lambda n: n["t"], reverse=True)
        if items:
            h += f'<h2>{label}的安全通知</h2><ul class="l">' + "".join(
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
        h += f'<li><span class="{css}">{v["due"]} {esc(v["name"])}{tag}{note}</span><span class="row" style="margin:0">{btn}</span></li>'
    h += '</ul><h2>新增自訂疫苗</h2><div class="card">' + form("vacadd", "vac",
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
    items = [f'<li><span>{v["d"]} 診斷：{esc(v["diagnosis"])} {esc(v["note"])}</span></li>' for v in b.visits]
    items += [f'<li><span>{m["d"]} 用藥：{esc(m["drug"])} {esc(m["dose"])}（{m["days"]} 天）</span></li>' for m in b.meds]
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
    bt = {int(k): v for k, v in t["bili_by_day"].items()}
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
    h = (f'<h2>異常警示門檻（{MODE_NAME[b.mode]}）</h2><div class="card">'
         '<p class="mu">數字留白代表「不檢查」。「最多」會在你記錄的當下立刻判斷；「最少」要等一天結束，'
         '請在「今日記錄」按「檢查今日是否異常」才會判斷（出生前 5 天尿布與大便的下限不檢查）。'
         '母乳親餵量不到 ml，建議把奶量下限留白。</p>'
         '<p class="mu">黃疸指數：記錄的數字達到或超過警示值就會警示。依「出生後第幾天」判斷（出生當天算第 1 天，'
         '第 4 天起都用第 4 天的數字），留白代表那一天不檢查。一般會隨天數增加，實際數字請依醫師建議設定。</p>' + form("setth", "set", fields, "儲存門檻", T)
         + ("" if T else '<p class="mu">僅主要照顧者可以修改門檻。</p>') + "</div>")
    if M:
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
            h += f'<li><span>{esc(nm)}{note}</span><span class="acts"><span class="tag t提醒">{ROLE_NAME[c["role"]]}</span>{dl}</span>{ed}</li>'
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


CARE_VIEWS = {"log": view_log, "note": view_note, "grow": view_grow,
              "vac": view_vac, "rec": view_rec, "set": view_set}


# ───────────────────────── SDGs 3.2.2 資料處理與純 Python SVG 圖表 ─────────────────────────
def load_sdg_data():
    rows = json.loads(SDG_DATA_FILE.read_text(encoding="utf-8")) if SDG_DATA_FILE.exists() else DATA
    return {r["n"]: r for r in rows}


def sdg_val(rec, year):
    return rec["v"][year - Y0]


def last_of(rec):
    for y in reversed(YEARS):
        if sdg_val(rec, y) is not None:
            return y, sdg_val(rec, y)
    return None, None


def status_of(v):
    return "已達標" if v <= TARGET else "接近目標" if v <= 20 else "待加強"


def cagr(a, b, y0, y1):
    if a is None or b is None or a <= 0 or b <= 0 or y1 <= y0:
        return None
    return ((b / a) ** (1 / (y1 - y0)) - 1) * 100


def fmt_pct(v):
    return "—" if v is None else f"{v:+.1f}%"


def sdg_to_csv(data):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["國家代碼", "國家／地區", "地區", "年份", "每千活產新生兒死亡率"])
    for r in data.values():
        for y in YEARS:
            v = sdg_val(r, y)
            writer.writerow([r["c"], r["n"], r["r"], y, "" if v is None else v])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def sdg_bar_chart(rows, year):
    """純 Python SVG 橫向長條圖（含 12‰ 目標虛線）。"""
    if not rows:
        return '<p class="mu">該年份無資料。</p>'
    W = 680
    row_h = 28
    L, R, T, B = 96, 56, 28, 28
    H = T + B + row_h * len(rows)
    xmax = max(TARGET + 3, max(v for _, v in rows) * 1.12)
    X = lambda v: L + (W - L - R) * v / xmax
    color_map = {"已達標": "var(--g)", "接近目標": "var(--al)", "待加強": "var(--red)"}

    o = [f'<svg viewBox="0 0 {W} {H}" class="svg" role="img" aria-label="{year} 年各國新生兒死亡率長條圖">']
    for i in range(5):
        v = xmax * i / 4
        x = X(v)
        o.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{T}" y2="{H - B}" class="gl"/>'
                 f'<text x="{x:.1f}" y="{H - B + 16}" text-anchor="middle" class="tx">{v:.0f}</text>')
    tx = X(TARGET)
    o.append(f'<line x1="{tx:.1f}" x2="{tx:.1f}" y1="{T - 6}" y2="{H - B}" class="tl"/>'
             f'<text x="{tx:.1f}" y="{T - 10}" text-anchor="middle" class="tt">SDG 目標 12‰</text>')
    for idx, (name, v) in enumerate(rows):
        y = T + idx * row_h + 4
        st_lbl = status_of(v)
        col = color_map[st_lbl]
        bw = max(2.0, X(v) - L)
        o.append(f'<text x="{L - 8}" y="{y + 14}" text-anchor="end" class="tx">{esc(name)}</text>'
                 f'<rect x="{L}" y="{y}" width="{bw:.1f}" height="18" rx="3" fill="{col}" opacity="0.88">'
                 f'<title>{esc(name)}：{v:.1f}‰（{st_lbl}）</title></rect>'
                 f'<text x="{L + bw + 6:.1f}" y="{y + 14}" class="vl">{v:.1f}‰</text>')
    o.append("</svg>")
    return '<div class="chart">' + "".join(o) + "</div>"


def sdg_line_chart(series_list, years_axis, dashed_from=None):
    """純 Python SVG 折線圖（支援多國比較與 dashed_from 虛線預測）。"""
    all_vals = [v for _, _, pts in series_list for v in pts.values() if v is not None]
    if not all_vals:
        return '<p class="mu">所選範圍沒有資料。</p>'
    W, H, L, R, T, B = 680, 320, 52, 24, 24, 42
    xmin, xmax = min(years_axis), max(years_axis)
    if xmin == xmax:
        xmax = xmin + 1
    lo = 0.0
    hi = max(TARGET + 3.0, max(all_vals) * 1.12)
    X = lambda yr: L + (W - L - R) * (yr - xmin) / (xmax - xmin)
    Y = lambda v: T + (H - T - B) * (1 - (v - lo) / (hi - lo))

    legend = '<div class="legend">' + "".join(
        f'<span><i style="background:{col}"></i>{esc(lbl)}</span>' for lbl, col, _ in series_list
    ) + "</div>"

    o = [f'<svg viewBox="0 0 {W} {H}" class="svg" role="img" aria-label="新生兒死亡率趨勢圖">']
    for i in range(5):
        v = lo + (hi - lo) * i / 4
        y = Y(v)
        o.append(f'<line x1="{L}" x2="{W - R}" y1="{y:.1f}" y2="{y:.1f}" class="gl"/>'
                 f'<text x="{L - 8}" y="{y + 4:.1f}" text-anchor="end" class="tx">{v:.1f}</text>')
    step = max(1, (xmax - xmin) // 8)
    for yr in range(xmin, xmax + 1, step):
        x = X(yr)
        o.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{T}" y2="{H - B}" class="gl"/>'
                 f'<text x="{x:.1f}" y="{H - B + 18}" text-anchor="middle" class="tx">{yr}</text>')

    ty = Y(TARGET)
    o.append(f'<line x1="{L}" x2="{W - R}" y1="{ty:.1f}" y2="{ty:.1f}" class="tl"/>'
             f'<text x="{W - R - 4}" y="{ty - 6:.1f}" text-anchor="end" class="tt">SDG 2030 目標 12‰</text>')

    for lbl, col, pts in series_list:
        ordered = sorted((yr, v) for yr, v in pts.items() if v is not None)
        if not ordered:
            continue
        if dashed_from is None:
            pstr = " ".join(f"{X(yr):.1f},{Y(v):.1f}" for yr, v in ordered)
            o.append(f'<polyline fill="none" stroke="{col}" stroke-width="2.4" stroke-linejoin="round" points="{pstr}"/>')
        else:
            solid = [(yr, v) for yr, v in ordered if yr <= dashed_from]
            dash = [(yr, v) for yr, v in ordered if yr >= dashed_from]
            if len(solid) >= 2:
                o.append(f'<polyline fill="none" stroke="{col}" stroke-width="2.4" stroke-linejoin="round" '
                         f'points="{" ".join(f"{X(yr):.1f},{Y(v):.1f}" for yr, v in solid)}"/>')
            if len(dash) >= 2:
                o.append(f'<polyline fill="none" stroke="{col}" stroke-width="2.4" stroke-dasharray="6 4" stroke-linejoin="round" '
                         f'points="{" ".join(f"{X(yr):.1f},{Y(v):.1f}" for yr, v in dash)}"/>')
        for yr, v in ordered:
            o.append(f'<circle cx="{X(yr):.1f}" cy="{Y(v):.1f}" r="3.5" fill="var(--sf)" stroke="{col}" stroke-width="2">'
                     f'<title>{esc(lbl)} {yr} 年：{v:.1f}‰</title></circle>')
    o.append("</svg>")
    return '<div class="chart">' + legend + "".join(o) + "</div>"


def sdg_summary_table(series_list):
    h = ("<div class='tblwrap'><table><tr><th>國家／地區</th><th>起始值</th><th>最新值</th>"
         "<th>總變化</th><th>年均變化</th><th>狀態</th></tr>")
    for lbl, _, pts in series_list:
        ordered = sorted((yr, v) for yr, v in pts.items() if v is not None)
        if not ordered:
            continue
        (y_start, v_start), (y_end, v_end) = ordered[0], ordered[-1]
        tot_chg = (v_end / v_start - 1) * 100 if v_start > 0 else None
        ann_chg = cagr(v_start, v_end, y_start, y_end)
        st_lbl = status_of(v_end)
        h += (f'<tr><td><b>{esc(lbl)}</b></td><td>{v_start:.1f}（{y_start}）</td>'
              f'<td>{v_end:.1f}（{y_end}）</td><td>{fmt_pct(tot_chg)}</td><td>{fmt_pct(ann_chg)}</td>'
              f'<td><span class="tag t{st_lbl}">{st_lbl}</span></td></tr>')
    return h + "</table></div>"


def check_sdg_report(data):
    total = len(data) * len(YEARS)
    allv = [v for r in data.values() for v in r["v"] if v is not None]
    miss, jumps = [], []
    for n, r in data.items():
        m = [y for y in YEARS if sdg_val(r, y) is None]
        if m:
            miss.append(f"{n} {m[0]}–{m[-1]}（{len(m)} 年）")
        for y in YEARS[1:]:
            a, b = sdg_val(r, y - 1), sdg_val(r, y)
            if a and b and abs(b / a - 1) > 0.15:
                jumps.append(f"{n} {y}（{a}→{b}）")
    min_v = f"{min(allv)}–{max(allv)}‰" if allv else "無資料"
    return [
        f"收錄 {len(data)} 個國家／地區 × {len(YEARS)} 年（{Y0}–{Y1}），共 {total} 格，有數值 {len(allv)} 格，缺值 {total - len(allv)} 格。",
        "缺值：" + ("、".join(miss) if miss else "無") + "。",
        "單年變化超過 ±15% 的點：" + ("、".join(jumps) if jumps else "無") + "。",
        f"數值範圍：{min_v}。",
    ]


def import_sdg_csv(text):
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    need = ["country_code", "country_name_zh", "year", "neonatal_mortality_rate_per_1000"]
    cols = reader.fieldnames or []
    miss = [c for c in need if c not in cols]
    if miss:
        return False, "缺少欄位：" + "、".join(miss), None
    issues, recs = [], {}
    for idx, row in enumerate(reader, start=2):
        code = (row.get("country_code") or "").strip()
        if not code:
            continue
        y = (row.get("year") or "").strip()
        raw = (row.get("neonatal_mortality_rate_per_1000") or "").strip()
        if not y.isdigit() or not (Y0 <= int(y) <= Y1):
            issues.append(f"第 {idx} 列年份「{y}」超出 {Y0}–{Y1}")
            continue
        try:
            v = float(raw) if raw else None
        except ValueError:
            issues.append(f"第 {idx} 列數值異常：{raw}")
            continue
        if v is not None and not (0 <= v <= 200):
            issues.append(f"第 {idx} 列數值超出範圍：{raw}")
            continue
        g = lambda k: (row.get(k) or "").strip()
        rec = recs.setdefault(code, {
            "c": code,
            "n": g("country_name_zh") or code,
            "e": g("country_name_en"),
            "r": REGION_ZH.get(g("region"), g("region")),
            "s": g("source_name"),
            "u": g("source_url"),
            "o": 0 if "World Bank" in g("source_name") or not g("source_name") else 1,
            "nt": "",
            "v": [None] * len(YEARS),
        })
        if v is not None:
            if rec["v"][int(y) - Y0] is not None:
                issues.append(f"{rec['n']} {y} 年重複")
            rec["v"][int(y) - Y0] = v
        if g("notes") and g("notes") not in rec["nt"]:
            rec["nt"] = (rec["nt"] + " " + g("notes")).strip()
    if issues:
        return False, f"發現 {len(issues)} 個問題，未套用：" + "；".join(issues[:8]), None
    if not recs:
        return False, "CSV 檔案中沒有有效資料列。", None
    return True, f"匯入成功：{len(recs)} 個國家／地區。", list(recs.values())


# ───────────────────────── SDGs 3.2.2 10 大分頁 ─────────────────────────
def view_sdg_home(s, me, role, q):
    data = load_sdg_data()
    latest = {n: last_of(r)[1] for n, r in data.items() if last_of(r)[1] is not None}
    ok = sum(1 for v in latest.values() if v <= TARGET)
    hi = max(latest, key=latest.get) if latest else "—"
    hi_val = f"{latest[hi]:.1f}‰" if latest else "—"

    h = ('<h2>每一個新生兒，都值得平安長大</h2>'
         '<p class="mu">SDG 3.2.2 的目標：2030 年前，各國新生兒死亡率降到每 1,000 活產 12 例以下。</p>'
         f'<div class="sum"><div><b>{len(data)}</b>收錄國家／地區</div>'
         f'<div><b>{ok} / {len(data)}</b>最新年已達標（≤12‰）</div>'
         f'<div class="bad"><b>{hi_val}</b>最新年最高：{esc(hi)}</div></div>'
         f'<h2>{Y1} 年各國排名（由低到高）</h2>')
    rows = sorted([(n, sdg_val(r, Y1)) for n, r in data.items() if sdg_val(r, Y1) is not None], key=lambda x: x[1])
    h += f"<div class='tblwrap'><table><tr><th>排名</th><th>國家／地區</th><th>{Y1}（‰）</th><th>狀態</th></tr>"
    for i, (n, v) in enumerate(rows, start=1):
        st_lbl = status_of(v)
        h += f'<tr><td>{i}</td><td><b>{esc(n)}</b></td><td>{v:.1f}</td><td><span class="tag t{st_lbl}">{st_lbl}</span></td></tr>'
    h += f'</table></div><p class="mu">{esc(SOURCE_NOTE)}</p>'
    return h


def view_sdg_intro(s, me, role, q):
    return """
<h2>認識 SDGs 與指標 3.2.2</h2>
<div class="card">
<p><b>SDG 3：良好健康與福祉</b><br>
確保各年齡層的健康生活，促進福祉。其中目標 3.2 聚焦在終結新生兒與五歲以下兒童的可預防死亡。</p>
<p><b>指標 3.2.2：新生兒死亡率</b><br>
指每 1,000 名活產嬰兒中，出生後 28 天內死亡的人數。<b>2030 目標：所有國家降至 12‰ 以下。</b></p>
<p><b>為什麼重要？</b><br>
新生兒期是兒童生命中最脆弱的階段。多數死亡與早產、出生時併發症、感染有關，其中許多可透過產前檢查、專業接生、保暖、哺乳與及時就醫來預防。</p>
<p><b>怎麼使用這個整合平台？</b><br>
・切換上方「<b>👶 新生兒 28 天照護</b>」：進行個人寶寶日常作息、生命徵象預警、疫苗與成長曲線管理。<br>
・使用本模組「<b>🌍 SDGs 3.2.2 全球分析</b>」：檢視全球統計、國家比較、歷年趨勢、改善方向與 2030 達標預測。</p>
</div>"""


def view_sdg_stats(s, me, role, q):
    data = load_sdg_data()
    try:
        y = int(q.get("y", [str(Y1)])[0])
        if y not in YEARS:
            y = Y1
    except ValueError:
        y = Y1
    try:
        a = max(Y0, min(Y1, int(q.get("y0", [str(Y0)])[0])))
        b = max(a, min(Y1, int(q.get("y1", [str(Y1)])[0])))
    except ValueError:
        a, b = Y0, Y1
    desc = q.get("desc", ["1"])[0] == "1"

    opts = "".join(f'<option value="{yr}"{" selected" if yr == y else ""}>{yr} 年</option>' for yr in YEARS[::-1])
    h = (f'<h2>全球死亡率統計 — {y} 年單年排名</h2>'
         f'<form method="get" action="/"><input type="hidden" name="mod" value="sdg"><input type="hidden" name="tab" value="sdg_stats">'
         f'<input type="hidden" name="y0" value="{a}"><input type="hidden" name="y1" value="{b}">'
         f'<div class="row"><label>查詢年份<select name="y">{opts}</select></label>'
         f'<button class="btn">查詢</button> <a class="btn ghost" href="/sdg_csv">下載全部資料 CSV</a></div></form>')
    rows = sorted([(n, sdg_val(r, y)) for n, r in data.items() if sdg_val(r, y) is not None], key=lambda x: x[1])
    h += sdg_bar_chart(rows, y)
    missing = [n for n, r in data.items() if sdg_val(r, y) is None]
    if missing:
        h += f'<p class="mu">{y} 年無資料：{"、".join(esc(m) for m in missing)}。</p>'

    opt_a = "".join(f'<option value="{yr}"{" selected" if yr == a else ""}>{yr}</option>' for yr in YEARS)
    opt_b = "".join(f'<option value="{yr}"{" selected" if yr == b else ""}>{yr}</option>' for yr in YEARS)
    opt_d = (f'<option value="1"{" selected" if desc else ""}>新到舊</option>'
             f'<option value="0"{" selected" if not desc else ""}>舊到新</option>')
    h += (f'<h2>歷年資料表</h2>'
          f'<form method="get" action="/"><input type="hidden" name="mod" value="sdg"><input type="hidden" name="tab" value="sdg_stats">'
          f'<input type="hidden" name="y" value="{y}">'
          f'<div class="row"><label>起始年<select name="y0">{opt_a}</select></label>'
          f'<label>結束年<select name="y1">{opt_b}</select></label>'
          f'<label>排序<select name="desc">{opt_d}</select></label>'
          f'<button class="btn">更新表格</button></div></form>')
    yr_iter = range(b, a - 1, -1) if desc else range(a, b + 1)
    names = list(data.keys())
    h += "<div class='tblwrap'><table><tr><th>年份</th>" + "".join(f"<th>{esc(n)}</th>" for n in names) + "</tr>"
    for yr in yr_iter:
        h += f"<tr><td><b>{yr}</b></td>" + "".join(
            f"<td>{sdg_val(data[n], yr):.1f}</td>" if sdg_val(data[n], yr) is not None else "<td class='mu'>—</td>"
            for n in names
        ) + "</tr>"
    h += f'</table></div><p class="mu">空白（—）表示資料集沒有該年的觀測值。{esc(SOURCE_NOTE)}</p>'
    return h


def view_sdg_cmp(s, me, role, q):
    data = load_sdg_data()
    code_to_name = {r["c"]: n for n, r in data.items()}
    if "submitted" in q:
        picks = [code_to_name[c] for c in q.get("c", []) if c in code_to_name]
    else:
        picks = [n for n in ["台灣", "日本", "印度", "奈及利亞"] if n in data]
    try:
        a = max(Y0, min(Y1, int(q.get("y0", [str(Y0)])[0])))
        b = max(a, min(Y1, int(q.get("y1", [str(Y1)])[0])))
    except ValueError:
        a, b = Y0, Y1

    chks = "".join(
        f'<label class="chk"><input type="checkbox" name="c" value="{esc(r["c"])}"{" checked" if n in picks else ""}>{esc(n)}</label>'
        for n, r in data.items()
    )
    opt_a = "".join(f'<option value="{yr}"{" selected" if yr == a else ""}>{yr}</option>' for yr in YEARS)
    opt_b = "".join(f'<option value="{yr}"{" selected" if yr == b else ""}>{yr}</option>' for yr in YEARS)
    h = ('<h2>國家比較分析</h2>'
         '<form method="get" action="/"><input type="hidden" name="mod" value="sdg"><input type="hidden" name="tab" value="sdg_cmp">'
         '<input type="hidden" name="submitted" value="1">'
         f'<div class="card"><div class="row">{chks}</div>'
         f'<div class="row"><label>起始年<select name="y0">{opt_a}</select></label>'
         f'<label>結束年<select name="y1">{opt_b}</select></label>'
         '<button class="btn">比較所選國家</button></div></div></form>')
    if not picks:
        return h + '<div class="msg">請至少勾選 1 個國家／地區。</div>'
    series = []
    for idx, n in enumerate(picks):
        pts = {yr: sdg_val(data[n], yr) for yr in range(a, b + 1) if sdg_val(data[n], yr) is not None}
        series.append((n, PALETTE[idx % len(PALETTE)], pts))
    h += sdg_line_chart(series, list(range(a, b + 1))) + sdg_summary_table(series)
    if "台灣" in picks:
        h += '<p class="mu">台灣為衛福部官方統計，定義與其他國家略有不同，比較時請留意。</p>'
    return h + f'<p class="mu">{esc(SOURCE_NOTE)}</p>'


def view_sdg_trend(s, me, role, q):
    data = load_sdg_data()
    names = list(data.keys())
    default_n = "台灣" if "台灣" in names else names[0]
    n = q.get("country", [default_n])[0]
    if n not in data:
        n = default_n
    r = data[n]
    opts = "".join(f'<option value="{esc(nm)}"{" selected" if nm == n else ""}>{esc(nm)}</option>' for nm in names)
    h = ('<h2>歷年趨勢圖</h2>'
         '<form method="get" action="/"><input type="hidden" name="mod" value="sdg"><input type="hidden" name="tab" value="sdg_trend">'
         f'<div class="row"><label>選擇國家／地區<select name="country">{opts}</select></label>'
         '<button class="btn">查看趨勢</button></div></form>')
    pts = {yr: sdg_val(r, yr) for yr in YEARS if sdg_val(r, yr) is not None}
    series = [(n, "#0b5d4b", pts)]
    h += sdg_line_chart(series, YEARS) + sdg_summary_table(series)
    ly, lv = last_of(r)
    if ly is not None:
        c = cagr(sdg_val(r, ly - 10), lv, ly - 10, ly)
        warn = "（近年未下降）" if c is not None and c > 0 else ""
        h += (f'<div class="card"><p><b>{esc(n)}</b>（{esc(r["e"])}，{esc(r["r"])}）最新值 <b>{lv:.1f}‰</b>（{ly} 年，{status_of(lv)}）。'
              f'近 10 年（{ly - 10}→{ly}）年均變化 <b>{fmt_pct(c)}</b>{warn}。</p>'
              f'<p class="mu">來源：{esc(r["s"])}' + (f' 備註：{esc(r["nt"])}' if r["nt"] else '') + '</p></div>')
    return h


def view_sdg_imp(s, me, role, q):
    data = load_sdg_data()
    n = q.get("country", ["未選擇"])[0]
    try:
        y = int(q.get("y", [str(Y1)])[0])
        if y not in YEARS:
            y = Y1
    except ValueError:
        y = Y1
    kw = q.get("q", [""])[0].strip()
    kw_low = kw.lower()

    c_opts = '<option value="未選擇">未選擇（顯示全部方向）</option>' + "".join(
        f'<option value="{esc(nm)}"{" selected" if nm == n else ""}>{esc(nm)}</option>' for nm in data
    )
    y_opts = "".join(f'<option value="{yr}"{" selected" if yr == y else ""}>{yr} 年</option>' for yr in YEARS[::-1])
    h = ('<h2>改善方向</h2>'
         '<form method="get" action="/"><input type="hidden" name="mod" value="sdg"><input type="hidden" name="tab" value="sdg_imp">'
         f'<div class="row"><label>國家／地區<select name="country">{c_opts}</select></label>'
         f'<label>年份<select name="y">{y_opts}</select></label>'
         f'{fld("q", "關鍵詞搜尋", "text", f"placeholder=\"例如：早產、感染\" value=\"{esc(kw)}\"")}'
         '<button class="btn">篩選</button></div></form>')

    priority = []
    if n in data:
        v = sdg_val(data[n], y)
        if v is None:
            h += f'<div class="msg">{esc(n)} {y} 年沒有資料。</div>'
        else:
            gap = v - TARGET
            gap_txt = f"尚差 {gap:.1f}‰" if gap > 0 else f"已低於 {-gap:.1f}‰"
            if v > 20:
                priority = [1, 3, 4]
                advice = "死亡率仍明顯高於目標，建議優先檢視安全接生、感染預防與出生當下照護。"
            elif v > 12:
                priority = [0, 2, 3]
                advice = "已接近目標，建議優先檢視產前照護、早產與低體重兒照護、感染預防。"
            else:
                priority = [5, 2]
                advice = "已達標，重點是維持成果、縮小地區與族群差距，並持續關注早產兒照護與產後追蹤。"
            h += (f'<div class="msg ok"><b>{esc(n)} {y} 年：{v:.1f}‰</b>（{status_of(v)}） '
                  f'SDG 2030 參考值：≤ 12‰（{gap_txt}）<br>{advice}</div>')

    shown = 0
    for i, (cat, title, kws, desc, acts, inds) in enumerate(REC):
        if kw_low and kw_low not in " ".join([cat, title, desc] + kws).lower():
            continue
        shown += 1
        is_prio = i in priority
        prio_tag = ' <span class="tag t已達標">⭐ 優先關注</span>' if is_prio else ""
        tags = " ".join(f'<span class="tag t提醒">{esc(k)}</span>' for k in kws)
        act_li = "".join(f"<li>{esc(a)}</li>" for a in acts)
        h += (f'<div class="card{" prio" if is_prio else ""}"><small class="mu">{esc(cat)}{prio_tag}</small>'
              f'<h3 style="margin:4px 0">{esc(title)}</h3><p>{esc(desc)}</p><p>{tags}</p>'
              f'<b>建議行動</b><ul>{act_li}</ul>'
              f'<p class="mu">可搭配查證的在地指標：{"；".join(esc(x) for x in inds)}</p></div>')
    if not shown:
        h += '<div class="msg">沒有符合的建議，請試試「早產」、「感染」或「追蹤」。</div>'
    h += '<p class="mu">本頁為依 WHO 等公開指引整理的一般性建議；死亡率數值本身不能判斷死因，實際政策請搭配在地指標與專業評估。</p>'
    return h


def view_sdg_kb(s, me, role, q):
    kw = q.get("q", [""])[0].strip()
    cat = q.get("cat", ["全部"])[0]
    cats = ["全部"] + sorted({k[0] for k in KB})
    c_opts = "".join(f'<option value="{esc(c)}"{" selected" if c == cat else ""}>{esc(c)}</option>' for c in cats)
    h = ('<h2>新生兒照護知識庫</h2>'
         '<form method="get" action="/"><input type="hidden" name="mod" value="sdg"><input type="hidden" name="tab" value="sdg_kb">'
         f'<div class="row">{fld("q", "搜尋關鍵字", "text", f"placeholder=\"例如：黃疸\" value=\"{esc(kw)}\"")}'
         f'<label>分類<select name="cat">{c_opts}</select></label>'
         '<button class="btn">搜尋</button></div></form>')
    found = [k for k in KB if (cat == "全部" or k[0] == cat) and kw in k[1] + k[2]]
    if not found:
        h += '<div class="msg">找不到符合的內容，換個關鍵字試試。</div>'
    for c, title, body in found:
        h += (f'<div class="card"><details class="ed" open><summary>{esc(title)} <span class="tag t提醒">{esc(c)}</span></summary>'
              f'<p style="margin:8px 0 2px">{esc(body)}</p></details></div>')
    return h + '<p class="mu">本頁為一般衛教資訊，不能取代醫師的診斷與建議。</p>'


def view_sdg_pred(s, me, role, q):
    data = load_sdg_data()
    names = list(data.keys())
    default_n = "台灣" if "台灣" in names else names[0]
    n = q.get("country", [default_n])[0]
    if n not in data:
        n = default_n
    r = data[n]
    y0, v0 = last_of(r)
    c = cagr(sdg_val(r, y0 - 10), v0, y0 - 10, y0)
    default_drop = 0.0 if c is None else max(0.0, min(12.0, round(-c, 1)))
    try:
        drop_pct = float(q.get("drop", [str(default_drop)])[0]) if q.get("prev_c") == n else default_drop
        drop_pct = max(0.0, min(12.0, round(drop_pct, 1)))
    except ValueError:
        drop_pct = default_drop
    drop = drop_pct / 100.0

    actual_pts = [(yr, sdg_val(r, yr)) for yr in range(2020, y0 + 1) if sdg_val(r, yr) is not None]
    proj_pts = [(yr, round(v0 * ((1 - drop) ** (yr - y0)), 2)) for yr in range(y0, 2031)]
    p30 = proj_pts[-1][1]
    st_lbl = status_of(p30)

    max_val = max([v for _, v in actual_pts + proj_pts] + [TARGET])
    if max_val <= 14.5:
        hi, step_y = 16.0, 4.0
    elif max_val <= 22.0:
        hi, step_y = 24.0, 4.0
    else:
        step_y = 10.0
        hi = math.ceil((max_val * 1.1) / step_y) * step_y

    W, H, L, R, T, B = 680, 320, 48, 22, 24, 38
    X = lambda yr: L + (W - L - R) * (yr - 2020) / 10.0
    Y = lambda v: T + (H - T - B) * (1.0 - v / hi)

    svg = [f'<svg id="pred-svg" viewBox="0 0 {W} {H}" class="svg" role="img" aria-label="SDGs 達標預測圖">']
    yv = 0.0
    while yv <= hi + 1e-6:
        y = Y(yv)
        lbl = f"{int(yv)}" if yv.is_integer() else f"{yv:.1f}"
        svg.append(f'<line x1="{L}" x2="{W - R}" y1="{y:.1f}" y2="{y:.1f}" class="gl"/>'
                   f'<text x="{L - 10}" y="{y + 4:.1f}" text-anchor="end" class="tx">{lbl}</text>')
        yv += step_y

    for yr in range(2020, 2031):
        x = X(yr)
        svg.append(f'<text x="{x:.1f}" y="{H - B + 20}" text-anchor="middle" class="tx">{yr}</text>')

    ty = Y(TARGET)
    svg.append(f'<line x1="{L}" x2="{W - R}" y1="{ty:.1f}" y2="{ty:.1f}" class="tl"/>'
               f'<text x="{W - R - 4}" y="{ty - 6:.1f}" text-anchor="end" class="tt">SDG 目標 12‰</text>')

    if len(actual_pts) >= 2:
        p_act = " ".join(f"{X(yr):.1f},{Y(v):.1f}" for yr, v in actual_pts)
        svg.append(f'<polyline fill="none" stroke="#1696a7" stroke-width="2.6" stroke-linejoin="round" points="{p_act}"/>')
    for yr, v in actual_pts:
        svg.append(f'<circle cx="{X(yr):.1f}" cy="{Y(v):.1f}" r="4" fill="#1696a7">'
                   f'<title>{esc(n)} {yr} 年（實際值）：{v:.1f}‰</title></circle>')

    p_proj = " ".join(f"{X(yr):.1f},{Y(v):.1f}" for yr, v in proj_pts)
    svg.append(f'<polyline id="pred-line" fill="none" stroke="#f58518" stroke-width="2.6" '
               f'stroke-dasharray="6 5" stroke-linejoin="round" points="{p_proj}"/>')
    svg.append("</svg>")

    opts = "".join(f'<option value="{esc(nm)}"{" selected" if nm == n else ""}>{esc(nm)}</option>' for nm in names)
    h = (
        '<h2>SDGs 達標預測</h2>'
        '<form id="pred-form" method="get" action="/" class="card" onsubmit="return false">'
        '<div class="pred-grid">'
        f'<label>國家／地區<select name="country" onchange="location.href=\'/?mod=sdg&tab=sdg_pred&country=\'+encodeURIComponent(this.value)">{opts}</select></label>'
        f'<label><span>假設每年下降率：<b id="drop-txt">{drop_pct:.1f}%</b></span>'
        f'<input id="drop-rng" name="drop" type="range" min="0" max="12" step="0.1" value="{drop_pct:.1f}"></label>'
        '</div></form>'
        '<div class="card">'
        '<div class="legend">'
        f'<span><i style="background:#1696a7"></i>{esc(n)}（實際值）</span>'
        '<span><i style="background:#f58518"></i>預測</span>'
        '</div>'
        + "".join(svg) +
        '</div>'
        f'<div class="sum"><div><b>{v0:.1f}‰</b>{y0} 年最新實際值</div>'
        f'<div><b><span id="p30-val">{p30:.1f}</span>‰</b>2030 年預測值（<span id="p30-st">{st_lbl}</span>）</div></div>'
    )

    if v0 <= TARGET:
        h += f'<div class="msg ok">{esc(n)} 目前（{y0} 年）{v0:.1f}‰，已低於 12‰ 目標，重點是維持成果。</div>'
    else:
        need = (1 - (TARGET / v0) ** (1 / (2030 - y0))) * 100
        h += f'<div class="msg">{esc(n)} 目前（{y0} 年）{v0:.1f}‰，要在 2030 年達標，每年需下降約 <b>{need:.1f}%</b>。</div>'

    h += (
        f'<script>(function(){{var r=document.getElementById("drop-rng"),t=document.getElementById("drop-txt"),'
        f'l=document.getElementById("pred-line"),pv=document.getElementById("p30-val"),ps=document.getElementById("p30-st");'
        f'if(!r||!l)return;var y0={y0},v0={v0},hi={hi},L={L},R={R},T={T},B={B},W={W},H={H};'
        f'r.addEventListener("input",function(){{'
        f'var d=parseFloat(r.value)||0;t.textContent=d.toFixed(1)+"%";var pts=[],p30=v0;'
        f'for(var yr=y0;yr<=2030;yr++){{var v=Math.round(v0*Math.pow(1-d/100,yr-y0)*100)/100;if(yr===2030)p30=v;'
        f'var x=L+(W-L-R)*(yr-2020)/10,y=T+(H-T-B)*(1-v/hi);pts.push(x.toFixed(1)+","+y.toFixed(1));}}'
        f'l.setAttribute("points",pts.join(" "));'
        f'if(pv)pv.textContent=p30.toFixed(1);'
        f'if(ps)ps.textContent=p30<=12?"已達標":(p30<=20?"接近目標":"待加強");'
        f'}});}})();</script>'
        f'<p class="mu">近 10 年（{y0 - 10}→{y0}）實際年均變化 {fmt_pct(c)}。預測為依假設下降率推算的情境，並非實際預估。</p>'
        f'<p class="mu">{esc(SOURCE_NOTE)}</p>'
    )
    return h


def view_sdg_src(s, me, role, q):
    data = load_sdg_data()
    h = '<h2>資料來源與檢查</h2><div class="card"><b>資料品質自動檢查</b><ul>'
    for line in check_sdg_report(data):
        h += f"<li>{esc(line)}</li>"
    h += "</ul></div><div class='tblwrap'><table><tr><th>國家／地區</th><th>英文</th><th>地區</th><th>缺漏年份</th><th>來源</th><th>備註</th><th>連結</th></tr>"
    for n, r in data.items():
        m = [y for y in YEARS if sdg_val(r, y) is None]
        miss_txt = f"{m[0]}–{m[-1]}" if m else "無"
        url = r.get("u", "")
        link = f'<a href="{esc(url)}" target="_blank" rel="noopener noreferrer">開啟來源</a>' if url.startswith(("http://", "https://")) else "—"
        h += (f'<tr><td><b>{esc(n)}</b></td><td>{esc(r["e"])}</td><td>{esc(r["r"])}</td>'
              f'<td>{miss_txt}</td><td>{esc(r["s"])}</td><td>{esc(r["nt"] or "—")}</td><td>{link}</td></tr>')
    h += f'</table></div><p class="mu">{esc(SOURCE_NOTE)}</p>'
    return h


def view_sdg_admin(s, me, role, q):
    data = load_sdg_data()
    M = can(role, "manage_roles")  # 遵循 app4.1O 規範：僅主要照顧者（primary）可執行管理操作
    using_custom = SDG_DATA_FILE.exists()
    h = (f'<h2>後台管理系統（依 {ROLE_NAME["primary"]} 權限控管）</h2>'
         f'<div class="sum"><div><b>{len(data)}</b>目前收錄國家／地區</div>'
         f'<div><b>{"自訂匯入資料" if using_custom else "系統內建資料"}</b>目前資料來源狀態</div></div>')
    if not M:
        h += '<div class="msg">目前登入身分為「協同照顧者」。依據系統權限規範，僅「主要照顧者」可以匯入新 CSV 或還原資料。</div>'
        h += '<p><a class="btn ghost" href="/sdg_csv">下載目前資料 CSV</a></p>'
        return h

    h += ('<div class="card"><p><b>匯入新 CSV 資料集</b>（年份限 1990–2024，需包含 <code>country_code</code>、<code>country_name_zh</code>、'
          '<code>year</code>、<code>neonatal_mortality_rate_per_1000</code> 欄位）</p>'
          '<form method="post" action="/sdg_upload" enctype="multipart/form-data">'
          f'<input type="hidden" name="csrf" value="{CTX["csrf"]}">'
          '<div class="row"><label>選擇 CSV 檔案<input type="file" name="csvfile" accept=".csv,text/csv" required style="width:auto"></label>'
          '<button class="btn">上傳並套用 CSV</button></div></form></div>')

    h += ('<div class="card"><p><b>匯出或還原內建資料</b></p><div class="row">'
          '<a class="btn ghost" href="/sdg_csv">下載目前資料 CSV</a>'
          + form("sdg_reset", "sdg_admin", "", "還原為系統內建資料", using_custom, True,
                 "確定要刪除匯入的 countries.json 並還原內建資料嗎？", mod="sdg")
          + '</div></div>')
    return h


SDG_VIEWS = {
    "sdg_home": view_sdg_home, "sdg_intro": view_sdg_intro, "sdg_stats": view_sdg_stats,
    "sdg_cmp": view_sdg_cmp, "sdg_trend": view_sdg_trend, "sdg_imp": view_sdg_imp,
    "sdg_kb": view_sdg_kb, "sdg_pred": view_sdg_pred, "sdg_src": view_sdg_src,
    "sdg_admin": view_sdg_admin,
}


# ───────────────────────── 登入／建檔頁 ─────────────────────────
def msg_html(q):
    m = q.get("msg", [""])[0]
    return f'<div class="msg {"ok" if q.get("ok", [""])[0] else ""}">{esc(m)}</div>' if m else ""


def login_page(q):
    return page('<h1>登入</h1><p class="mu">請輸入照顧者的帳號與密碼以進入新生兒 28 天照護與 SDGs 3.2.2 平台。</p>' + msg_html(q)
                + '<form method="post" action="/login" class="col card">'
                  + fld("username", "帳號名稱", "text", 'required autofocus autocomplete="username"')
                  + fld("password", "密碼", "password", 'required autocomplete="current-password"')
                  + '<button class="btn">登入</button></form>'
                  '<p class="mu">忘記密碼時，請主要照顧者登入後到「設定」重新建立帳號，或刪除 accounts.json 後重新設定。</p>',
                "登入｜新生兒 28 天照護與 SDGs 3.2.2 平台", True)


def setup_page(q, claim_name=None):
    today = date.today().isoformat()
    pw = (fld("password", f"密碼（至少 {MIN_PW} 字元）", "password", f'required minlength="{MIN_PW}" autocomplete="new-password"')
          + fld("password2", "再輸入一次密碼", "password", 'required autocomplete="new-password"'))
    if claim_name:
        body = (f'<h1>設定登入密碼</h1><p class="mu">已找到寶寶資料。請替主要照顧者「{esc(claim_name)}」設定登入密碼。</p>'
                + msg_html(q) + '<form method="post" action="/setup" class="col card">'
                + '<input type="hidden" name="claim" value="1">' + pw + '<button class="btn">設定並登入</button></form>')
    else:
        body = ('<h1>建立新生兒檔案</h1><p class="mu">整合「日常照護紀錄」、「異常風險預警」與「SDGs 3.2.2 全球分析」，守住出生後 28 天。</p>' + msg_html(q)
                + '<form method="post" action="/setup" class="col card">'
                + fld("name", "寶寶名字", "text", "required")
                + fld("birth", "出生日期", "date", f'required max="{today}" value="{today}"')
                + f'<label>照護模式<select name="mode"><option value="term">{MODE_NAME["term"]}</option>'
                  f'<option value="preterm">{MODE_NAME["preterm"]}</option></select></label>'
                + '<h2>主要照顧者帳號</h2>'
                + fld("username", "帳號名稱（也是你的照顧者名字）", "text", 'required maxlength="20" autocomplete="username"')
                + pw + '<button class="btn">建立檔案並登入</button></form>')
    return page(body, "建立檔案｜新生兒 28 天照護與 SDGs 3.2.2 平台", True)


# ───────────────────────── 主畫面 ─────────────────────────
def dashboard(s, me, q):
    b = s.baby
    role = b.role_of(me)
    mod = q.get("mod", ["care"])[0]
    if mod not in ("care", "sdg"):
        mod = "care"

    if mod == "sdg":
        tab = q.get("tab", ["sdg_home"])[0]
        tab = tab if tab in SDG_VIEWS else "sdg_home"
        inner = SDG_VIEWS[tab](s, me, role, q)
        tabs_cfg = SDG_TABS
    else:
        tab = q.get("tab", ["log"])[0]
        tab = tab if tab in CARE_VIEWS else "log"
        inner = CARE_VIEWS[tab](s, me, role)
        s.save()
        tabs_cfg = CARE_TABS

    stored, upcoming = note_items(s, me)
    cnt = len(stored) + len(upcoming)

    mod_nav = (f'<div class="modbar noprint">'
               f'<a class="{"on" if mod == "care" else ""}" href="/?mod=care&tab=log">👶 新生兒 28 天照護</a>'
               f'<a class="{"on" if mod == "sdg" else ""}" href="/?mod=sdg&tab=sdg_home">🌍 SDGs 3.2.2 全球分析</a>'
               f'</div>')
    nav = "".join(
        f'<a class="{"on" if k == tab else ""}" href="/?{urlencode({"mod": mod, "tab": k})}"'
        f'{" aria-current=page" if k == tab else ""}>{label}'
        f'{f"<span class=badge>{cnt}</span>" if k == "note" and cnt else ""}</a>'
        for k, label in tabs_cfg
    )
    logout = (f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{CTX["csrf"]}">'
              f'<button class="btn ghost">登出</button></form>')
    body = (f'<div class="top"><div><h1>{esc(b.name)}</h1><span class="mu">出生第 {b.age_days()} 天｜{MODE_NAME[b.mode]}｜SDGs 3.2.2 整合系統</span></div>'
            f'<div class="who"><span>登入身分：{esc(me)}（{ROLE_NAME[role]}）</span>{logout}</div></div>'
            f'{mod_nav}<div class="tabs noprint">{nav}</div>{msg_html(q)}{inner}')
    return page(body, f"{b.name}｜新生兒 28 天照護與 SDGs 3.2.2 平台")


# ───────────────────────── 動作處理 ─────────────────────────
def sync_note(results):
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
    g = lambda k: f.get(k, [""])[0].strip()
    gr = lambda k: f.get(k, [""])[0]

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
        if not math.isfinite(x):
            raise ValueError("請輸入有效的數字")
        return x

    act = g("act")
    s = CareSystem.load()
    msg = "已記錄。"

    def when_from(k):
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
        r = s.daily_check(when.date(), final=False, kinds={k for k, _ in items})
        if r["high"]:
            s.save()
            return f"已記錄 {len(items)} 項，但偵測到異常：" + "；".join(r["high"]) + "。已通知所有照顧者。", False
        msg = f"已一次記錄 {len(items)} 項。"
    elif act == "routdel":
        ids = {x for x in g("idx").split(",") if x}
        recs = [r for r in s.baby.routine if r.get("id") in ids]
        if not recs:
            raise ValueError("找不到這筆紀錄（可能已被刪除），請重新整理頁面")
        if s.baby.role_of(me) != "primary" and any(r["by"] != me for r in recs):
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
        s.rename_caregiver(me, old, new)
        if old in accs:
            accs[new] = accs.pop(old)
        if pw:
            accs[new] = hash_pw(pw)
        save_accounts(accs)
        for v in SESSIONS.values():
            if v["user"] == old:
                v["user"] = new
        if pw:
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
        s.set_bili_thresholds(me, {d: (num(f"bili_{d}", False) if f"bili_{d}" in f else old_bili.get(d))
                                   for d in (1, 2, 3, 4)})
        req = ("temp_high", "temp_low", "spo2_low")
        opt = ("feed_once_max", "ml_min", "ml_max", "feeds_min", "feeds_max", "sleep_min", "sleep_max",
               "wet_diapers_min", "wet_diapers_max", "stool_min", "stool_max")
        vals = {k: num(k) for k in req}
        vals.update({k: num(k, False) for k in opt})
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
        if user not in [c["name"] for c in s.baby.caregivers]:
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
            del SESSIONS[tok]
        return "密碼已變更，其他裝置上的登入已失效。", True
    elif act == "reset":
        s._check(me, "manage_roles")
        accs = load_accounts()
        if me not in accs or not check_pw(accs[me], gr("password")):
            raise ValueError("密碼不正確，未清除任何資料")
        nc.DATA_FILE.unlink(missing_ok=True)
        ACCOUNTS_FILE.unlink(missing_ok=True)
        SESSIONS.clear()
        gist_push()
        return "已清除所有資料與帳號。", True
    elif act == "sdg_reset":
        s._check(me, "manage_roles")
        SDG_DATA_FILE.unlink(missing_ok=True)
        gist_push()
        return "已還原為系統內建的 SDGs 3.2.2 資料庫。", True
    else:
        raise ValueError("未知的動作")
    s.save()
    return msg, True


# ───────────────────────── HTTP 伺服器 ─────────────────────────
class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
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
        self.send_header("Location", "/?" + urlencode(qs, doseq=True) if qs else "/")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def _session(self):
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
        if u.path == "/ping":
            return self._send(200, "ok", "text/plain; charset=utf-8")
        q = parse_qs(u.query)
        with LOCK:
            gist_pull()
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
            if u.path == "/sdg_csv" and has and sess:
                csv_bytes = sdg_to_csv(load_sdg_data())
                return self._send(200, csv_bytes, "text/csv; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="neonatal_mortality_1990_2024.csv"'})
            if u.path in ("/report", "/report.html", "/sdg_csv"):
                return self._redirect({"msg": "請先登入"})
            self._send(404, "Not found", "text/plain; charset=utf-8")

    def do_POST(self):
        ctype = self.headers.get("Content-Type", "")
        n = min(int(self.headers.get("Content-Length", 0)), 2_000_000)
        raw_body = self.rfile.read(n)
        path = urlparse(self.path).path
        ip = self.client_address[0]

        with LOCK:
            gist_pull(force=True)
            tok, sess = self._session()
            has, accs = nc.DATA_FILE.exists(), load_accounts()

            # —— 匯入 SDGs 3.2.2 CSV（multipart/form-data，純標準庫解析） ——
            if path == "/sdg_upload":
                if not sess:
                    return self._redirect({"msg": "請先登入"})
                if not ctype.startswith("multipart/form-data"):
                    return self._redirect({"mod": "sdg", "tab": "sdg_admin", "msg": "請選擇 CSV 檔案上傳"})
                msg_obj = BytesParser(policy=email_default_policy).parsebytes(
                    f"Content-Type: {ctype}\r\n\r\n".encode("utf-8") + raw_body
                )
                csrf_val = ""
                csv_bytes = b""
                if msg_obj.is_multipart():
                    for part in msg_obj.iter_parts():
                        pname = part.get_param("name", header="content-disposition")
                        if pname == "csrf":
                            csrf_val = (part.get_payload(decode=True) or b"").decode("utf-8", errors="ignore")
                        elif pname == "csvfile":
                            csv_bytes = part.get_payload(decode=True) or b""
                if not hmac.compare_digest(csrf_val, sess["csrf"]):
                    return self._send(403, "請求驗證失敗，請回上一頁重新整理後再試。", "text/plain; charset=utf-8")
                try:
                    s = CareSystem.load()
                    s._check(sess["user"], "manage_roles")
                    if not csv_bytes:
                        raise ValueError("請選擇有效的 CSV 檔案")
                    ok, msg, recs = import_sdg_csv(csv_bytes.decode("utf-8-sig"))
                    if ok:
                        SDG_DATA_FILE.write_text(json.dumps(recs, ensure_ascii=False, indent=2), encoding="utf-8")
                        gist_push()
                    qs = {"mod": "sdg", "tab": "sdg_admin", "msg": msg}
                    if ok:
                        qs["ok"] = "1"
                    return self._redirect(qs)
                except PermissionDenied as e:
                    return self._redirect({"mod": "sdg", "tab": "sdg_admin", "msg": f"✗ {e}"})
                except (UnicodeDecodeError, ValueError, csv.Error) as e:
                    return self._redirect({"mod": "sdg", "tab": "sdg_admin", "msg": f"匯入失敗：{e}"})

            f = parse_qs(raw_body.decode("utf-8"), keep_blank_values=True)
            g = lambda k: f.get(k, [""])[0].strip()
            gr = lambda k: f.get(k, [""])[0]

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
                    if has:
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
                mod = g("mod") if g("mod") in ("care", "sdg") else "care"
                try:
                    msg, ok = handle_action(f, sess["user"])
                except PermissionDenied as e:
                    msg, ok = f"✗ {e}", False
                except (ValueError, KeyError, IndexError) as e:
                    msg, ok = f"輸入有誤：{e}", False
                if not nc.DATA_FILE.exists():
                    return self._redirect({"msg": msg, "ok": "1"}, self._cookie("", 0))
                default_tab = "sdg_home" if mod == "sdg" else "log"
                qs = {"mod": mod, "tab": g("tab") or default_tab, "msg": msg}
                if ok:
                    qs["ok"] = "1"
                return self._redirect(qs)
            self._send(404, "Not found", "text/plain; charset=utf-8")

    def log_message(self, *a):
        pass


def main():
    gist_pull(force=True)
    host = "0.0.0.0" if ("--lan" in sys.argv or "PORT" in os.environ) else "127.0.0.1"
    srv = ThreadingHTTPServer((host, PORT), Handler)
    print(f"伺服器已啟動：http://127.0.0.1:{PORT} （Ctrl+C 結束）")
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
