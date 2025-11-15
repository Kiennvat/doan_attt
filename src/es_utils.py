#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
es_utils.py
-----------
Các hàm làm việc với Elasticsearch (fetch IoCs, connections, Cowrie logs).
"""
import re
from datetime import datetime, timezone, timedelta
from dateutil.relativedelta import relativedelta
import pandas as pd
from elasticsearch import Elasticsearch

from ioc_utils import first, many, classify_hash, normalize_url, normalize_domain
from config import URL_RE, LABELED_HASH_RE, BARE_HASH_RE, DOMAIN_RE, ES_URL, ES_INDEX, HOURS_LOOKBACK, ES_SOURCE_FIELDS, LIMIT, ES_INDEX2
from misp_utils import with_retry 

from logger import get_logger

logger = get_logger("es-utils")


# Tạo Elasticsearch client với cấu hình từ ENV.
def es_client():
    return Elasticsearch([ES_URL], http_compress=True, retry_on_timeout=True, max_retries=5)

# Sinh range query theo @timestamp cho số giờ lookback.
def time_range_clause(hours: int):
    now = datetime.now(timezone.utc)
    start = (now - relativedelta(hours=hours)).isoformat()
    return {"range": {"@timestamp": {"gte": start}}}


# Truy vấn ES và trích xuất IoC (IP, URL, domain, hash, credential).
def fetch_iocs_from_es():
    """Truy vấn ES, trích IoC (dedupe), trả về DataFrame(các IoC)."""
    # ES client
    es = es_client()
    esq = es.options(request_timeout=60)
    now = datetime.now(timezone.utc)
    start = (now - relativedelta(hours=HOURS_LOOKBACK)).isoformat()
    base_query = {
        "_source": ES_SOURCE_FIELDS,
        "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {"range": {"@timestamp": {"gte": start}}}
    }
    page_size = 3000
    search_after = None
    # Dedupe sớm theo (ioc_type, value)
    seen = set()    # {(type, value)}
    rows = []       # list[dict]
    def add_row(ts, src_ip, typ, val):
        """Thêm 1 IoC vào rows nếu chưa thấy trước đó."""
        if not typ or not val:
            return
        key = (typ, val)
        if key in seen:
            return
        seen.add(key)
        rows.append({"timestamp": ts, "src_ip": src_ip, "ioc_type": typ, "value": val})
    while True:
        body = dict(base_query)
        body["size"] = page_size
        if search_after:
            body["search_after"] = search_after
        body["track_total_hits"] = False
        resp = with_retry(lambda: esq.search(index=ES_INDEX, body=body), who="es.search")
        hits = resp.get("hits", {}).get("hits", [])
        if not hits:
            break
        for hit in hits:
            s = hit.get("_source", {}) or {}
            ts = first(s.get("@timestamp"))
            # 1) IP nguồn
            src_ip = first(s.get("source.ip")) or first(s.get("src_ip"))
            if src_ip:
                src_ip = str(src_ip)
                add_row(ts, src_ip, "ip", src_ip)
            # 2) Credentials (nếu có)
            u = first(s.get("user.name")) or first(s.get("username"))
            p = first(s.get("password"))
            if u or p:
                cred = f"{u or ''}:{p or ''}"
                add_row(ts, src_ip, "credential", cred)
            # 3) Hash từ field chuyên dụng
            for fld in ["md5", "sha1", "sha256", "sha512", "hash"]:
                for val in many(s.get(fld)):
                    if not val:
                        continue
                    v = str(val).strip()
                    if classify_hash(v):
                        add_row(ts, src_ip, "hash", v)
            # 3b) Hash trong text (hashes, message)
            text_buf = []
            for fld in ["hashes", "message"]:
                for val in many(s.get(fld)):
                    if val:
                        text_buf.append(str(val))
            if text_buf:
                merged = "\n".join(text_buf)
                labeled_found = False
                for _, h in LABELED_HASH_RE.findall(merged):
                    if classify_hash(h):
                        add_row(ts, src_ip, "hash", h)
                        labeled_found = True
                if not labeled_found:
                    for h in BARE_HASH_RE.findall(merged):
                        if classify_hash(h):
                            add_row(ts, src_ip, "hash", h)
            # 4) URL từ field có cấu trúc
            for fld in ["url.full", "url.original", "http.url", "url"]:
                for val in many(s.get(fld)):
                    if not val:
                        continue
                    v = normalize_url(str(val))
                    if v and v.lower().startswith(("http://", "https://")):
                        add_row(ts, src_ip, "url", v)
            # 4b) Nếu chỉ có host → ghép http://host thành URL tối thiểu
            host = first(s.get("url.domain")) or first(s.get("http.hostname")) \
                   or first(s.get("hostname"))   or first(s.get("domain"))
            if host:
                h = normalize_domain(str(host))
                if h and "." in h and " " not in h:
                    add_row(ts, src_ip, "url", f"http://{h}")
            # 4c) URL trong message (regex http/https)
            for val in many(s.get("message")):
                if not val:
                    continue
                for m in URL_RE.findall(str(val)):
                    v = normalize_url(m)
                    if v and v.lower().startswith(("http://", "https://")):
                        add_row(ts, src_ip, "url", v)
            # 5) HOSTNAME từ field có cấu trúc
            for fld in ["http.hostname", "hostname"]:
                for val in many(s.get(fld)):
                    if not val:
                        continue
                    h = normalize_domain(str(val))
                    if "." in h and " " not in h:
                        add_row(ts, src_ip, "hostname", h)
            # 6) DOMAIN từ field có cấu trúc
            for fld in ["domain", "url.domain"]:
                for val in many(s.get(fld)):
                    if not val:
                        continue
                    d = normalize_domain(str(val))
                    if "." in d and " " not in d:
                        add_row(ts, src_ip, "domain", d)
            # 7) Hostname/Domain phát hiện trong message (regex)
            for val in many(s.get("message")):
                if not val:
                    continue
                for d in DOMAIN_RE.findall(str(val)):
                    d2 = normalize_domain(d)
                    if d2 and "." in d2 and " " not in d2:
                        # Heuristic: >=3 label → hostname, =2 label → domain
                        if d2.count(".") >= 2:
                            add_row(ts, src_ip, "hostname", d2)
                        else:
                            add_row(ts, src_ip, "domain", d2)
        search_after = hits[-1]["sort"]
        if len(hits) < page_size:
            break
    if not rows:
        return pd.DataFrame()
    return pd.DataFrame(rows, columns=["timestamp", "src_ip", "ioc_type", "value"])
###@@@@
def fetch_eve_iocs(es):
    """
    Trích xuất IP nguồn và alert signature từ EVE, có phân trang elasticsearch bằng search_after.
    """

    now = datetime.now(timezone.utc)
    start = (now - timedelta(hours=HOURS_LOOKBACK)).isoformat()

    base_query = {
        "_source": True,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"range": {"@timestamp": {"gte": start}}},
        "track_total_hits": False
    }

    page_size = 3000              # giữ nguyên LIMIT của bạn
    search_after = None
    all_hits = []

    # ---------------------------
    #   LẶP LẤY TỪNG TRANG
    # ---------------------------
    while True:
        body = dict(base_query)
        body["size"] = page_size
        if search_after:
            body["search_after"] = search_after

        resp = es.search(index=ES_INDEX2, body=body)
        hits = resp.get("hits", {}).get("hits", [])

        if not hits:
            break

        all_hits.extend(hits)

        # cập nhật search_after
        search_after = hits[-1]["sort"]

        # nếu số lượng < page_size → hết dữ liệu
        if len(hits) < page_size:
            break

    # ---------------------------
    #   KHÔNG CÓ LOG → TRẢ VỀ RỖNG
    # ---------------------------
    if not all_hits:
        return pd.DataFrame(columns=["timestamp", "src_ip", "ioc_type", "value", "alert_signature"])

    # ---------------------------
    #   PHẦN DƯỚI GIỮ NGUYÊN LOGIC CỦA BẠN
    # ---------------------------
    rows = []

    for h in all_hits:
        s = h.get("_source", {})
        ts = s.get("@timestamp")

        alert_sig = s.get("suricata", {}).get("eve", {}).get("alert", {}).get("signature")
        if not alert_sig:
            alert_flat = s.get("alert", {})
            if isinstance(alert_flat, dict):
                alert_sig = alert_flat.get("signature")
        if not alert_sig:
            continue

        src_ip = s.get("source", {}).get("ip") or s.get("src_ip")
        if src_ip and src_ip != "192.168.2.13":
            rows.append({
                "timestamp": ts,
                "src_ip": src_ip,
                "ioc_type": "ip",
                "value": src_ip,
                "alert_signature": alert_sig
            })

            payload_printable = (
                s.get("payload_printable") or
                s.get("suricata", {}).get("eve", {}).get("payload_printable", "")
            ).strip()

            # --- giữ nguyên toàn bộ logic SSH/NMAP ---
            # (tôi chỉ copy nguyên xi từ code của bạn)
            if "ssh" in payload_printable.lower():
                def process_payload(payload):
                    try:
                        decoded = payload.encode('utf-8').decode('unicode_escape')
                    except Exception:
                        decoded = payload

                    cleaned = re.sub(r'[^ -~]+', '.', decoded)
                    parts = re.split(r'\.{2,}|\|+|\s{2,}', cleaned)
                    parts = [p.strip(" .,\r\n\t") for p in parts if p and p.strip(" .,\r\n\t")]

                    banner = next((re.search(r'(SSH-[^\s,;]+)', p).group(1)
                                   for p in parts if re.search(r'(SSH-[^\s,;]+)', p)), "")

                    candidates = [p for p in parts if ',' in p or re.search(r'\bnone\b', p)]

                    def score_segment(seg):
                        seg_l = seg.lower()
                        score = {'kex':0,'hostkey':0,'cipher':0,'mac':0,'compress':0}
                        if any(k in seg_l for k in ['curve25519','diffie-hellman','ecdh-','kex','kex_strict']):
                            score['kex'] += 2
                        if any(k in seg_l for k in ['ssh-ed25519','ecdsa-','rsa-','ssh-rsa','ssh-dss']):
                            score['hostkey'] += 2
                        if any(k in seg_l for k in ['aes','chacha','3des','gcm','ctr','cbc','arc4']):
                            score['cipher'] += 2
                        if any(k in seg_l for k in ['hmac','sha1','sha2','umac','poly1305']):
                            score['mac'] += 2
                        if 'none' in seg_l or 'zlib' in seg_l or 'compress' in seg_l:
                            score['compress'] += 2
                        comma_count = seg.count(',')
                        for k in score:
                            score[k] += comma_count * 0.1
                        return score

                    results = {
                        'SSH Banner': banner,
                        'KEX': '', 'HOSTKEY': '',
                        'CIPHER': '', 'MAC': '', 'COMPRESSION': ''
                    }
                    cat_map = {
                        'kex':'KEX','hostkey':'HOSTKEY',
                        'cipher':'CIPHER','mac':'MAC','compress':'COMPRESSION'
                    }

                    for seg in candidates:
                        sc = score_segment(seg)
                        cat = max(sc, key=lambda k: sc[k])
                        if sc[cat] > 0:
                            key = cat_map[cat]
                            if results[key]:
                                if seg not in results[key]:
                                    results[key] += ',' + seg
                            else:
                                results[key] = seg

                    for k in ['KEX','HOSTKEY','CIPHER','MAC','COMPRESSION']:
                        if not results[k]:
                            for p in parts:
                                if k == 'KEX' and re.search(r'curve25519|diffie-hellman|ecdh-', p, re.I):
                                    results[k] = p; break
                                if k == 'HOSTKEY' and re.search(r'ssh-ed25519|ecdsa-|rsa-|ssh-rsa|ssh-dss', p, re.I):
                                    results[k] = p; break
                                if k == 'CIPHER' and re.search(r'aes|chacha|3des|gcm|ctr|cbc', p, re.I):
                                    results[k] = p; break
                                if k == 'MAC' and re.search(r'hmac|sha1|sha2|umac|poly1305', p, re.I):
                                    results[k] = p; break
                                if k == 'COMPRESSION' and re.search(r'\bnone\b|zlib', p, re.I):
                                    results[k] = p; break

                    return results

                ssh_info = process_payload(payload_printable)
                ssh_summary = (
                    f"SSH Banner: {ssh_info['SSH Banner']}\n"
                    f"KEX: {ssh_info['KEX']}\n"
                    f"HOSTKEY: {ssh_info['HOSTKEY']}\n"
                    f"CIPHER: {ssh_info['CIPHER']}\n"
                    f"MAC: {ssh_info['MAC']}\n"
                    f"COMPRESSION: {ssh_info['COMPRESSION']}"
                )

                rows.append({
                    "timestamp": ts,
                    "src_ip": src_ip,
                    "ioc_type": "protocol-fingerprint",
                    "value": ssh_summary,
                    "alert_signature": alert_sig
                })

            elif "nmap" in payload_printable.lower():
                match = re.search(r'User-Agent:\s*([^\r\n]+)', payload_printable, re.I)
                ua_fingerprint = match.group(1).strip() if match else "Unknown User-Agent"

                rows.append({
                    "timestamp": ts,
                    "src_ip": src_ip,
                    "ioc_type": "user-agent",
                    "value": ua_fingerprint,
                    "alert_signature": alert_sig
                })

    df = pd.DataFrame(rows, columns=["timestamp", "src_ip", "ioc_type", "value", "alert_signature"])

    if not df.empty:
        df = df.sort_values("timestamp", ascending=False)
        df = df.drop_duplicates(subset=["src_ip", "ioc_type", "value", "alert_signature"], keep="first")

    return df

# Lấy (src_ip, dest_port) từ ES để phục vụ Nmap/DDoS.
def fetch_conn_tuples_from_es():
    """
    Lấy (src_ip, dst_port) trong khoảng HOURS_LOOKBACK để phục vụ heuristics Nmap/DDoS.
    """
    es = es_client()
    esq = es.options(request_timeout=60)

    now = datetime.now(timezone.utc)
    start = (now - relativedelta(hours=HOURS_LOOKBACK)).isoformat()

    body = {
        "_source": ["@timestamp", "source.ip", "src_ip", "destination.port", "dest_port"],
        "query": {"range": {"@timestamp": {"gte": start}}},
        "size": 5000,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "track_total_hits": False
    }
    resp = with_retry(lambda: esq.search(index=ES_INDEX, body=body), who="es.search_conn")

    rows = []
    for h in resp.get("hits", {}).get("hits", []):
        s = h.get("_source", {}) or {}
        ip = first(s.get("source.ip")) or first(s.get("src_ip"))
        dp = first(s.get("destination.port")) or first(s.get("dest_port"))
        if ip and dp:
            rows.append((str(ip), str(dp)))
    return rows


# Lấy log Cowrie từ ES (login, command, file download).
def fetch_cowrie_events():
    """Lấy log Cowrie trong khung thời gian HOURS_LOOKBACK."""
    es = es_client()
    body = {
        "_source": [
            "@timestamp","eventid","session",
            "src_ip","source.ip",
            "username","user.name","password",
            "message","args",
            "url","shasum",
            "path","type"
        ],
        "query": {
            "bool": {
                "must": [ time_range_clause(HOURS_LOOKBACK) ],
                "should": [
                    {"terms": {"eventid.keyword": [
                        "cowrie.login.success",
                        "cowrie.command.input",
                        "cowrie.session.file_download"
                    ]}},
                    {"term": {"type.keyword": "Cowrie"}},
                    {"wildcard": {"path.keyword": "*cowrie*"}}
                ],
                "minimum_should_match": 1
            }
        },
        "size": 10000,
        "sort": [{"@timestamp": {"order": "asc"}}]
    }
    resp = es.search(index=ES_INDEX, body=body)
    hits = resp.get("hits", {}).get("hits", [])
    return [h.get("_source", {}) for h in hits]
