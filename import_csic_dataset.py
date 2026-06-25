"""
import_csic_dataset.py

يحمّل CSIC 2010 HTTP Dataset ويستورده مباشرة في قاعدة البيانات
كـ RequestSecurityFeatures جاهزة للتدريب.

CSIC 2010: مجموعة بيانات HTTP requests من Universidad de Zaragoza
تحتوي على:
  - normalTrafficTraining.txt  ← 36,000 طلب طبيعي ← نريده فقط
  - anomalousTrafficTest.txt   ← هجمات (نتجاهله)

الرابط: http://www.isi.csic.es/dataset/
أو من Kaggle: https://www.kaggle.com/datasets/shawon10/web-log-dataset-csic-http-2010

الاستخدام:
    1. حمّل الملف normalTrafficTraining.txt
    2. ضعه في نفس مجلد هذا السكريبت
    3. شغّل: python import_csic_dataset.py
"""

import os
import sys
import django
import uuid
import re
import math
from datetime import datetime, timedelta
import random

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from django.utils import timezone
from detection.models import (
    Entity, Request, RequestSecurityFeatures,
    TimeWindow, WindowFeatures
)


# ── Config ─────────────────────────────────────────────────────────
DATASET_FILE = 'normalTrafficTraining.txt'
MAX_IMPORT   = 5000   # نستورد أول 5000 request طبيعي
BATCH_SIZE   = 100    # نحفظ كل 100 دفعة

# Entity وهمية للـ dataset
DATASET_IP   = '10.100.0.1'
DATASET_UA   = 'CSIC2010-Dataset-Import'


# ── Helpers ────────────────────────────────────────────────────────

def calculate_entropy(text):
    """Shannon entropy للنص."""
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    length = len(text)
    return -sum((f/length) * math.log2(f/length) for f in freq.values())


def count_special_chars(text):
    specials = set("!@#$%^&*()[]{}|;:',.<>?/\\`~\"")
    return sum(1 for c in text if c in specials)


def extract_security_features(method, path, query, body, content_type):
    """
    يستخرج نفس الـ features التي يستخدمها FeatureExtractor
    من الـ CSIC request.
    """
    full_text = f"{path} {query} {body}".lower()

    # SQL keywords
    sql_words = ['select', 'insert', 'update', 'delete', 'drop', 'union',
                 'where', 'from', 'table', 'exec', 'cast', 'convert']
    sql_count = sum(1 for w in sql_words if w in full_text)

    # XSS keywords
    xss_words = ['script', 'alert', 'onerror', 'onload', 'javascript',
                 'iframe', 'img src', 'svg']
    xss_count = sum(1 for w in xss_words if w in full_text)

    # Traversal
    traversal_count = full_text.count('../') + full_text.count('..\\')

    # Command injection
    cmd_words = ['cmd', 'exec', '|', ';ls', ';cat', '/bin/', '/etc/']
    cmd_count = sum(1 for w in cmd_words if w in full_text)

    # Suspicious tokens
    susp_tokens = sum(1 for c in full_text if c in "'\";<>|&")

    full_payload = query + body
    total_len    = max(len(full_payload), 1)

    # Ratios
    special_chars  = count_special_chars(full_payload)
    encoded_chars  = full_payload.count('%')
    digit_chars    = sum(1 for c in full_payload if c.isdigit())
    upper_chars    = sum(1 for c in full_payload if c.isupper())
    entropy        = calculate_entropy(full_payload) if full_payload else 0.0

    # Flags
    union_select = 'union' in full_text and 'select' in full_text
    or_true      = bool(re.search(r"or\s+['\"0-9].*=", full_text))
    comment_seq  = '--' in full_text or '/*' in full_text or '#' in full_text
    script_tag   = '<script' in full_text
    long_token   = any(len(t) > 50 for t in re.split(r'\s+', full_payload))
    susp_ua      = False
    missing_hdrs = False
    ct_mismatch  = method == 'POST' and not content_type
    repeat_param = bool(re.search(r'(\w+)=.*&\1=', query))

    params = [p for p in query.split('&') if '=' in p]

    return {
        'entropy_score'          : round(min(entropy / 8.0, 1.0), 6),
        'special_char_ratio'     : round(special_chars / total_len, 6),
        'encoded_char_ratio'     : round(encoded_chars / total_len, 6),
        'digit_ratio'            : round(digit_chars / total_len, 6),
        'uppercase_ratio'        : round(upper_chars / total_len, 6),
        'parameter_count'        : len(params),
        'sql_keyword_count'      : sql_count,
        'xss_keyword_count'      : xss_count,
        'traversal_keyword_count': traversal_count,
        'command_keyword_count'  : cmd_count,
        'suspicious_token_count' : susp_tokens,
        'json_depth'             : 0,
        'repeated_parameter_flag': repeat_param,
        'sql_keyword_flag'       : sql_count > 0,
        'union_select_flag'      : union_select,
        'or_true_flag'           : or_true,
        'comment_sequence_flag'  : comment_seq,
        'long_token_flag'        : long_token,
        'suspicious_user_agent_flag': susp_ua,
        'missing_common_headers_flag': missing_hdrs,
        'content_type_mismatch_flag' : ct_mismatch,
        'script_tag_flag'        : script_tag,
        'normalized_payload_hash': str(hash(full_payload))[:16],
    }


def parse_csic_file(filepath):
    """
    يقرأ ملف CSIC 2010 ويحوّله لقائمة من الـ requests.

    Format:
        GET /tienda1/index.jsp HTTP/1.1
        Host: localhost
        ...
        (blank line separates requests)
    """
    requests_list = []
    current = {}

    with open(filepath, 'r', encoding='latin-1', errors='replace') as f:
        lines = f.readlines()

    i = 0
    while i < len(lines):
        line = lines[i].strip()

        # Request line
        m = re.match(r'^(GET|POST|PUT|DELETE|HEAD)\s+(\S+)\s+HTTP', line)
        if m:
            current = {
                'method'      : m.group(1),
                'path'        : m.group(2).split('?')[0],
                'query'       : m.group(2).split('?')[1] if '?' in m.group(2) else '',
                'content_type': '',
                'body'        : '',
                'headers'     : 0,
            }
            i += 1
            # Read headers
            while i < len(lines) and lines[i].strip():
                h = lines[i].strip()
                if h.lower().startswith('content-type:'):
                    current['content_type'] = h.split(':', 1)[1].strip()
                current['headers'] += 1
                i += 1
            # Skip blank line
            i += 1
            # Read body (next non-empty lines until blank)
            body_lines = []
            while i < len(lines) and lines[i].strip():
                body_lines.append(lines[i].strip())
                i += 1
            current['body'] = ' '.join(body_lines)
            requests_list.append(current)
        else:
            i += 1

    return requests_list


def import_dataset():
    """الدالة الرئيسية للاستيراد."""

    if not os.path.exists(DATASET_FILE):
        print(f"\n❌ File not found: {DATASET_FILE}")
        print(f"\nSteps to get it:")
        print(f"  1. Go to: https://www.kaggle.com/datasets/shawon10/web-log-dataset-csic-http-2010")
        print(f"  2. Download and extract")
        print(f"  3. Copy 'normalTrafficTraining.txt' to: {os.getcwd()}")
        print(f"  4. Run this script again\n")
        return

    print(f"\n{'='*55}")
    print(f"  CSIC 2010 Dataset Import")
    print(f"{'='*55}")
    print(f"  File    : {DATASET_FILE}")
    print(f"  Max     : {MAX_IMPORT} normal requests")
    print(f"{'='*55}\n")

    # ── Parse file ────────────────────────────────────────────────
    print("[1/5] Parsing CSIC file...")
    all_requests = parse_csic_file(DATASET_FILE)
    normal_reqs  = [r for r in all_requests if r['method'] in ['GET','POST']][:MAX_IMPORT]
    print(f"      Found {len(all_requests)} total | Using {len(normal_reqs)} normal requests")

    # ── Get or create entity ──────────────────────────────────────
    print("[2/5] Setting up dataset entity...")
    import hashlib
    ua_hash = hashlib.md5(DATASET_UA.encode()).hexdigest()[:16]
    entity, created = Entity.objects.get_or_create(
        primary_ip=DATASET_IP,
        defaults={
            'entity_id'      : str(uuid.uuid4()),
            'user_agent_hash': ua_hash,
            'entity_type'    : 'human',
            'notes'          : 'CSIC 2010 Dataset — imported for training baseline',
        }
    )
    if not created:
        entity.entity_type = 'human'
        entity.save(update_fields=['entity_type'])
    print(f"      Entity: {DATASET_IP} ({'created' if created else 'exists'})")

    # ── Create time window ────────────────────────────────────────
    print("[3/5] Creating time window...")
    now        = timezone.now()
    window_start = now - timedelta(hours=2)
    window_end   = now - timedelta(hours=1)

    window, _ = TimeWindow.objects.get_or_create(
        start_time=window_start,
        defaults={
            'window_id'    : str(uuid.uuid4()),
            'end_time'     : window_end,
            'request_count': len(normal_reqs),
            'entity_count' : 1,
        }
    )

    # ── Import requests ───────────────────────────────────────────
    print(f"[4/5] Importing {len(normal_reqs)} requests...")

    imported = 0
    skipped  = 0
    req_batch = []
    sf_batch  = []

    for i, r in enumerate(normal_reqs):

        # Timestamp موزّع على الـ window
        offset = timedelta(seconds=i * (3600 / len(normal_reqs)))
        ts     = window_start + offset

        # Request object
        req = Request(
            request_id         = str(uuid.uuid4()),
            entity             = entity,
            window             = window,
            ip_address         = DATASET_IP,
            method             = r['method'],
            path               = r['path'][:500],
            query_length       = len(r['query']),
            body_length        = len(r['body']),
            content_type       = r['content_type'][:200],
            status_code        = 200,
            response_time_ms   = random.randint(50, 300),
            has_referer        = random.random() > 0.3,
            header_count       = r['headers'],
            user_agent_hash    = ua_hash,
            normalized_path    = r['path'][:500].lower(),
            request_size_bytes = len(r['query']) + len(r['body']),
            timestamp          = ts,
        )
        req_batch.append(req)

        if len(req_batch) >= BATCH_SIZE:
            created_reqs = Request.objects.bulk_create(req_batch)
            # Security features لكل request
            for j, created_req in enumerate(created_reqs):
                orig = normal_reqs[i - BATCH_SIZE + j + 1] if i >= BATCH_SIZE else normal_reqs[j]
                try:
                    sf_data = extract_security_features(
                        orig['method'], orig['path'],
                        orig['query'], orig['body'], orig['content_type']
                    )
                    sf_batch.append(RequestSecurityFeatures(
                        request=created_req, **sf_data
                    ))
                except Exception:
                    pass

            RequestSecurityFeatures.objects.bulk_create(sf_batch, ignore_conflicts=True)
            imported += len(req_batch)
            req_batch = []
            sf_batch  = []

            pct = imported / len(normal_reqs) * 100
            print(f"      Progress: {imported}/{len(normal_reqs)} ({pct:.1f}%)", end='\r')

    # Remaining batch
    if req_batch:
        created_reqs = Request.objects.bulk_create(req_batch)
        for j, created_req in enumerate(created_reqs):
            idx = len(normal_reqs) - len(req_batch) + j
            try:
                sf_data = extract_security_features(
                    normal_reqs[idx]['method'], normal_reqs[idx]['path'],
                    normal_reqs[idx]['query'], normal_reqs[idx]['body'],
                    normal_reqs[idx]['content_type']
                )
                sf_batch.append(RequestSecurityFeatures(
                    request=created_req, **sf_data
                ))
            except Exception:
                pass
        RequestSecurityFeatures.objects.bulk_create(sf_batch, ignore_conflicts=True)
        imported += len(req_batch)

    # ── Window features ───────────────────────────────────────────
    print(f"\n[5/5] Computing window features...")
    from detection.services.window_aggregator import WindowAggregator
    agg = WindowAggregator()
    wf  = agg.compute_window_features(window)

    # ── Summary ───────────────────────────────────────────────────
    total_sf = RequestSecurityFeatures.objects.filter(request__entity=entity).count()
    total_db = RequestSecurityFeatures.objects.count()

    print(f"\n{'='*55}")
    print(f"  ✅ Import Complete!")
    print(f"{'='*55}")
    print(f"  Imported requests : {imported}")
    print(f"  Security features : {total_sf}")
    print(f"  Total in DB now   : {total_db}")
    print(f"  Entity IP         : {DATASET_IP}")
    print(f"{'='*55}")
    print(f"\nNext step: python train.py")
    print(f"The model will now train on {total_db} samples (CSIC + your traffic)\n")


if __name__ == '__main__':
    import_dataset()