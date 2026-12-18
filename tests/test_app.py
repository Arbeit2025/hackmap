# -*- coding: utf-8 -*-
"""hackmap の単体テスト。外部通信はしない（パーサとモック注入のみ）。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app as hm

FEODO_SAMPLE = """################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (CSV)
################################################################
#
"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2025-12-30 13:56:31","50.16.16.211","443","online","2026-03-12","QakBot"
"2022-06-04 21:24:53","999.1.1.1","8080","offline","2026-03-07","Emotet"
"2024-01-01 00:00:00","10.0.0.5","443","offline","2024-01-02","Private"
# END 3 entries
"""

IP_LIST_SAMPLE = """# comment
1.2.3.4
5.6.7.8
1.2.3.4
not-an-ip
192.168.0.1
"""


def test_parse_feodo_csv():
    events = hm.parse_feodo_csv(FEODO_SAMPLE)
    # 不正IPとプライベートIPは除外され、正味1件だけ残る
    assert len(events) == 1
    ev = events[0]
    assert ev["ip"] == "50.16.16.211"
    assert ev["detail"] == "QakBot"
    assert ev["port"] == "443"
    assert ev["status"] == "online"
    assert ev["type"] == "ボットネットC2"


def test_parse_ip_list_dedup_and_filter():
    events, total = hm.parse_ip_list(IP_LIST_SAMPLE, "src", "種別", sample=None)
    assert total == 2
    assert [e["ip"] for e in events] == ["1.2.3.4", "5.6.7.8"]
    assert events[0]["source"] == "src"


def test_parse_ip_list_sampling_keeps_total():
    text = "\n".join(f"1.0.0.{i}" for i in range(1, 200))
    events, total = hm.parse_ip_list(text, "src", "種別", sample=10)
    assert total == 199
    assert len(events) == 10


def test_collect_events_with_fake_feeds():
    def fake_fetch(url):
        if "feodo" in url:
            return FEODO_SAMPLE
        return IP_LIST_SAMPLE

    def fake_geo(ips):
        return {ip: {"country": "United States", "country_code": "US",
                     "lat": 39.0, "lon": -77.5} for ip in ips}

    data = hm.collect_events(fetch=fake_fetch, geo=fake_geo)
    assert data["status"] == "ok"
    assert data["stats"]["shown"] >= 3
    assert all(ev["country"] == "United States" for ev in data["events"])
    assert data["stats"]["countries"][0][0] == "United States"


def test_collect_events_all_feeds_fail():
    def bad_fetch(url):
        raise OSError("network down")

    data = hm.collect_events(fetch=bad_fetch, geo=lambda ips: {})
    assert data["status"] == "error"
    assert data["events"] == []
    assert all(not f["ok"] for f in data["feeds"])


def test_index_route_200():
    client = hm.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "hack" in body and "map" in body
    assert "leaflet" in body.lower()
    # CSS/JS が HTMLエスケープされていないこと（AGENTS.md の教訓）
    assert "&#39;" not in body.split("<script>")[-1]


def test_healthz():
    client = hm.app.test_client()
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.get_json()["service"] == "hackmap"
