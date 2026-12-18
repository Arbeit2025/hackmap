#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hackmap - リアルタイム・サイバー攻撃可視化ツール（防御側）

公開フィードで観測された攻撃元IPを、世界地図と統計で可視化する。
実際の攻撃・侵入は一切行わない。公開データの可視化のみ。

目次 (Units)
  Unit 0: 定数・フィード定義
  Unit 1: フィード取得
  Unit 2: パーサ（Feodo CSV / IPリスト）
  Unit 3: ジオロケーション補完（ip-api.com batch）
  Unit 4: イベント統合・統計・キャッシュ
  Unit 5: 画面 (HTML/CSS/JS)
  Unit 6: ルート
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import time
import urllib.request
from collections import Counter

from flask import Flask, jsonify, render_template_string

app = Flask(__name__)

# ---------------------------------------------------------------- Unit 0
# データ源は全て APIキー不要の公開フィード（2026-12-18 取得確認済み）。
# URLhaus / ThreatFox の従来エクスポートは abuse.ch の Auth-Key 必須化
# （2026-10-21〜）で 410 Gone になったため採用しない。
FEEDS = [
    {
        "id": "feodo",
        "name": "abuse.ch Feodo Tracker",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "kind": "feodo_csv",
        "type": "ボットネットC2",
        "source_url": "https://feodotracker.abuse.ch/blocklist/",
    },
    {
        "id": "blocklist_de",
        "name": "blocklist.de",
        "url": "https://lists.blocklist.de/lists/all.txt",
        "kind": "ip_list",
        "type": "攻撃元IP（報告ベース）",
        "source_url": "https://www.blocklist.de/en/index.html",
    },
    {
        "id": "et_compromised",
        "name": "Emerging Threats Compromised IPs",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "kind": "ip_list",
        "type": "侵害されたホスト",
        "source_url": "https://rules.emergingthreats.net/",
    },
    {
        "id": "cins",
        "name": "CINS Army List (CI Army)",
        "url": "http://cinsscore.com/list/ci-badguys.txt",
        "kind": "ip_list",
        "type": "悪性IP（スコア評価）",
        "source_url": "https://cinsscore.com/",
    },
]
CACHE_TTL = 600          # フィード再取得の間隔（秒）= 10分
GEO_LIMIT = 100          # 1回の表示でジオ解決する最大件数（ip-api の無料枠配慮）
IP_LIST_SAMPLE = 32      # IPリスト系フィード1件あたりの地図表示サンプル上限
FETCH_TIMEOUT = 12
USER_AGENT = "hackmap/1.0 (+https://github.com/Arbeit2025/hackmap)"

_cache = {"ts": 0.0, "data": None}

# ---------------------------------------------------------------- Unit 1
def fetch_text(url, timeout=FETCH_TIMEOUT):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")

# ---------------------------------------------------------------- Unit 2
def _valid_ip(value):
    try:
        ip = ipaddress.ip_address((value or "").strip())
        return str(ip) if ip.is_global else None
    except ValueError:
        return None


def parse_feodo_csv(text):
    """Feodo Tracker の CSV をイベント list に変換する。'#' 行はコメント。"""
    events = []
    body = "\n".join(l for l in text.splitlines() if not l.startswith("#"))
    for row in csv.DictReader(io.StringIO(body)):
        ip = _valid_ip(row.get("dst_ip"))
        if not ip:
            continue
        events.append({
            "ip": ip,
            "source": "abuse.ch Feodo Tracker",
            "type": "ボットネットC2",
            "detail": row.get("malware") or "",
            "port": row.get("dst_port") or "",
            "status": row.get("c2_status") or "",
            "first_seen": row.get("first_seen_utc") or "",
        })
    return events


def parse_ip_list(text, source, type_name, limit=None, sample=IP_LIST_SAMPLE):
    """1行1IP のリストをイベント list に変換する。

    件数が多いフィードは、地図表示用に等間隔サンプリングする
    （全件数は total として別に返す呼び出し側の集計とは分ける）。
    """
    ips = []
    seen = set()
    for line in text.splitlines():
        ip = _valid_ip(line)
        if ip and ip not in seen:
            seen.add(ip)
            ips.append(ip)
    total = len(ips)
    if sample and total > sample:
        step = total / sample
        ips = [ips[int(i * step)] for i in range(sample)]
    if limit:
        ips = ips[:limit]
    events = [{
        "ip": ip, "source": source, "type": type_name,
        "detail": "", "port": "", "status": "", "first_seen": "",
    } for ip in ips]
    return events, total


def parse_feed(feed, text):
    if feed["kind"] == "feodo_csv":
        events = parse_feodo_csv(text)
        return events, len(events)
    return parse_ip_list(text, feed["name"], feed["type"])

# ---------------------------------------------------------------- Unit 3
def geolocate(ips):
    """ip-api.com の batch API で IP -> 国・緯度経度 を引く。失敗時は {} を返す。"""
    result = {}
    ips = list(ips)[:GEO_LIMIT]
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        payload = json.dumps(
            [{"query": ip, "fields": "status,country,countryCode,lat,lon,query"}
             for ip in chunk]).encode()
        req = urllib.request.Request(
            "http://ip-api.com/batch", data=payload,
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
                for item in json.loads(resp.read().decode()):
                    if item.get("status") == "success":
                        result[item["query"]] = {
                            "country": item.get("country") or "不明",
                            "country_code": item.get("countryCode") or "",
                            "lat": item.get("lat"), "lon": item.get("lon"),
                        }
        except Exception:
            continue  # ジオ解決の失敗は致命的ではない（国名なしで表示する）
    return result

# ---------------------------------------------------------------- Unit 4
def collect_events(fetch=fetch_text, geo=geolocate):
    """全フィードを取得して統合する。失敗したフィードは error として記録し、
    1件でも取れれば全体は表示する。全滅時だけ status=error にする。"""
    events, feed_status, totals = [], [], {}
    for feed in FEEDS:
        try:
            ev, total = parse_feed(feed, fetch(feed["url"]))
            events.extend(ev)
            totals[feed["id"]] = total
            feed_status.append({"name": feed["name"], "ok": True,
                                "count": total, "url": feed["source_url"]})
        except Exception as exc:  # フィード単位で graceful に落とす
            feed_status.append({"name": feed["name"], "ok": False,
                                "count": 0, "url": feed["source_url"],
                                "error": type(exc).__name__})
    # IP の重複は、先に載った（詳細情報のある）フィードを優先して1件にする
    deduped, seen = [], set()
    for ev in events:
        if ev["ip"] not in seen:
            seen.add(ev["ip"])
            deduped.append(ev)
    events = deduped[:GEO_LIMIT]
    geo_map = geo([ev["ip"] for ev in events]) if events else {}
    for ev in events:
        g = geo_map.get(ev["ip"], {})
        ev["country"] = g.get("country", "不明")
        ev["country_code"] = g.get("country_code", "")
        ev["lat"] = g.get("lat")
        ev["lon"] = g.get("lon")
    ok = any(f["ok"] for f in feed_status)
    return {
        "status": "ok" if ok else "error",
        "fetched_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "events": events,
        "feeds": feed_status,
        "totals": totals,
        "stats": {
            "countries": Counter(ev["country"] for ev in events).most_common(10),
            "types": Counter(ev["type"] for ev in events).most_common(10),
            "sources": Counter(ev["source"] for ev in events).most_common(10),
            "shown": len(events),
            "observed_total": sum(totals.values()),
        },
    }


def get_data(force=False):
    now = time.time()
    if not force and _cache["data"] and now - _cache["ts"] < CACHE_TTL:
        return _cache["data"]
    data = collect_events()
    if data["status"] == "ok":      # 全滅時はキャッシュを汚さず次回再試行する
        _cache.update(ts=now, data=data)
    elif _cache["data"]:            # 直近の正常データを残し、鮮度だけ注記する
        stale = dict(_cache["data"])
        stale["stale"] = True
        return stale
    return data

# ---------------------------------------------------------------- Unit 5
CSS = """
* { box-sizing: border-box; }
body { margin:0; background:#0b1020; color:#e6e9f2; font-family:system-ui,sans-serif; }
header { padding:16px 20px 8px; }
h1 { margin:0; font-size:24px; } h1 span { color:#ff5d5d; }
.sub { color:#9aa3b8; font-size:13px; margin-top:4px; }
main { padding:12px 20px 24px; max-width:1200px; margin:0 auto; }
#map { height:440px; border-radius:10px; background:#11182e; }
.grid { display:flex; flex-wrap:wrap; gap:16px; margin-top:16px; }
.card { flex:1 1 280px; background:#131a30; border:1px solid #232c4a; border-radius:10px; padding:14px; min-width:0; }
.card h2 { font-size:15px; margin:0 0 10px; }
table { width:100%; border-collapse:collapse; font-size:12.5px; }
th, td { padding:5px 6px; border-bottom:1px solid #232c4a; text-align:left; word-break:break-all; }
.num { font-size:26px; font-weight:700; }
.bar { height:8px; background:#ff5d5d; border-radius:4px; }
.warn { background:#3a2b12; border:1px solid #8a6d1f; color:#ffd97a; padding:10px 12px; border-radius:8px; margin-top:12px; font-size:13px; }
.err { background:#3a1620; border-color:#8a2438; color:#ff9db0; }
button { background:#1d2a4d; color:#e6e9f2; border:1px solid #33477e; border-radius:8px; padding:8px 14px; cursor:pointer; }
footer { color:#7c869c; font-size:12px; padding:0 20px 20px; max-width:1200px; margin:0 auto; }
a { color:#7db4ff; }
"""

SCRIPT = """
let map, layer;
function initMap(){
  map = L.map('map').setView([25, 10], 2);
  L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',
    {attribution:'&copy; OpenStreetMap contributors &copy; CARTO', maxZoom:18}).addTo(map);
  layer = L.layerGroup().addTo(map);
}
function esc(s){ const d=document.createElement('div'); d.textContent=s==null?'':String(s); return d.innerHTML; }
function bars(el, pairs){
  const max = pairs.length ? pairs[0][1] : 0;
  el.innerHTML = pairs.map(p =>
    '<div style="margin:4px 0"><div style="display:flex;justify-content:space-between"><span>'+esc(p[0])+'</span><span>'+p[1]+'</span></div>'+
    '<div class="bar" style="width:'+(max? Math.round(p[1]/max*100):0)+'%"></div></div>').join('') || '<p>データなし</p>';
}
async function load(){
  const r = await fetch('/api/events'); const d = await r.json();
  document.getElementById('fetched').textContent = d.fetched_at || '-';
  document.getElementById('shown').textContent = d.stats ? d.stats.shown : 0;
  document.getElementById('total').textContent = d.stats ? d.stats.observed_total : 0;
  const warn = document.getElementById('warn');
  if (d.status !== 'ok') {
    warn.style.display='block'; warn.className='warn err';
    warn.textContent='データ取得に失敗しました。時間をおいて再読み込みしてください。サンプルデータでの代替表示はしていません。';
  } else if (d.stale) {
    warn.style.display='block'; warn.className='warn';
    warn.textContent='最新フィードの取得に失敗したため、前回取得したデータを表示しています。';
  } else { warn.style.display='none'; }
  layer.clearLayers();
  (d.events||[]).forEach(ev => {
    if (ev.lat == null || ev.lon == null) return;
    L.circleMarker([ev.lat, ev.lon], {radius:5, color:'#ff5d5d', fillColor:'#ff5d5d', fillOpacity:0.7})
      .bindPopup('<b>'+esc(ev.ip)+'</b><br>'+esc(ev.country)+'<br>'+esc(ev.type)+
        (ev.detail? '<br>'+esc(ev.detail):'')+'<br>'+esc(ev.source)).addTo(layer);
  });
  bars(document.getElementById('countries'), (d.stats && d.stats.countries) || []);
  bars(document.getElementById('types'), (d.stats && d.stats.types) || []);
  document.querySelector('#events tbody').innerHTML = (d.events||[]).map(ev =>
    '<tr><td>'+esc(ev.ip)+'</td><td>'+esc(ev.country)+'</td><td>'+esc(ev.type)+'</td><td>'+
    esc(ev.detail)+'</td><td>'+esc(ev.source)+'</td><td>'+esc(ev.first_seen)+'</td></tr>').join('');
  document.getElementById('feeds').innerHTML = (d.feeds||[]).map(f =>
    '<li><a href="'+esc(f.url)+'">'+esc(f.name)+'</a>：'+(f.ok? f.count+'件':'取得失敗')+'</li>').join('');
}
initMap(); load(); setInterval(load, 300000);
"""

HTML = """<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>hackmap - リアルタイム・サイバー攻撃可視化</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<style>{{ css|safe }}</style></head>
<body>
<header><h1>hack<span>map</span></h1>
<div class="sub">公開フィードで観測されたサイバー攻撃元を、ほぼリアルタイムに可視化する防御側のツールです。表示は公開データの集計であり、正確性はデータ源に依存します。</div></header>
<main>
<div id="map"></div>
<div id="warn" class="warn" style="display:none"></div>
<div class="grid">
  <div class="card"><h2>地図に表示中</h2><div class="num" id="shown">-</div><div class="sub">最終取得: <span id="fetched">-</span></div></div>
  <div class="card"><h2>観測総数（全フィード）</h2><div class="num" id="total">-</div><div class="sub">地図表示はジオ解決の上限に合わせてサンプリングしています</div></div>
  <div class="card"><h2>手動更新</h2><button onclick="load()">今すぐ再取得</button><div class="sub">自動更新: 5分ごと</div></div>
</div>
<div class="grid">
  <div class="card"><h2>国別ランキング（表示分）</h2><div id="countries"></div></div>
  <div class="card"><h2>種別（表示分）</h2><div id="types"></div></div>
  <div class="card"><h2>データ源</h2><ul id="feeds" style="margin:0;padding-left:18px;font-size:13px"></ul></div>
</div>
<div class="card" style="margin-top:16px"><h2>直近イベント一覧</h2>
<table id="events"><thead><tr><th>IP</th><th>国</th><th>種別</th><th>詳細</th><th>データ源</th><th>初回観測</th></tr></thead><tbody></tbody></table></div>
</main>
<footer>hackmap は公開フィードの可視化のみを行い、攻撃・侵入は一切扱いません。IPアドレスの位置は ip-api.com による概算です。</footer>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script>{{ script|safe }}</script>
</body></html>"""

# ---------------------------------------------------------------- Unit 6
@app.route("/")
def index():
    return render_template_string(HTML, css=CSS, script=SCRIPT)


@app.route("/api/events")
def api_events():
    return jsonify(get_data())


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok", "service": "hackmap",
                    "feeds": [f["name"] for f in FEEDS]})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
