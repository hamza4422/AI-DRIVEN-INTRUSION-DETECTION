# check_attack.py — Full attack pipeline diagnostic
# Usage: python check_attack.py [minutes]
import os, sys, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from django.db.models import Count
from django.db.models.functions import TruncMinute
from django.utils import timezone
from datetime import timedelta

minutes = int(sys.argv[1]) if len(sys.argv) > 1 else 10
since   = timezone.now() - timedelta(minutes=minutes)

print(f"\n{'='*60}")
print(f"  ATTACK PIPELINE DIAGNOSTIC — last {minutes} min")
print(f"{'='*60}\n")

# ── 1. Requests ──────────────────────────────────────────────
from detection.models import Request, Entity, TimeWindow

requests_qs = Request.objects.filter(timestamp__gte=since)
print(f"[1] Requests saved      : {requests_qs.count()}")

# Per-method breakdown
print(f"    By method:")
for r in requests_qs.values('method').annotate(c=Count('request_id')).order_by('-c'):
    print(f"      {r['method']:<8} {r['c']}")

# Top paths
print(f"    Top paths:")
for r in requests_qs.values('path').annotate(c=Count('request_id')).order_by('-c')[:5]:
    print(f"      {r['c']:>4}  {r['path'][:60]}")

# Top IPs
print(f"    Top IPs:")
for r in requests_qs.values('ip_address').annotate(c=Count('request_id')).order_by('-c')[:5]:
    print(f"      {r['c']:>4}  {r['ip_address']}")

# ── 2. Entities ──────────────────────────────────────────────
entities_qs = Entity.objects.filter(last_seen__gte=since)
print(f"\n[2] Entities active     : {entities_qs.count()}")
for e in entities_qs[:5]:
    req_count = Request.objects.filter(entity=e, timestamp__gte=since).count()
    print(f"      {e.primary_ip:<20} | type={e.entity_type:<10} | reqs={req_count}")

# ── 3. Time Windows ──────────────────────────────────────────
windows_qs = TimeWindow.objects.filter(created_at__gte=since)
print(f"\n[3] Time windows        : {windows_qs.count()}")
for w in windows_qs.order_by('-created_at')[:3]:
    try:
        wf = w.features
        print(f"      Window {str(w.window_id)[:8]} | "
              f"reqs={wf.request_count} | "
              f"uniq_paths={wf.unique_paths} | "
              f"top_ratio={wf.top_entity_ratio:.2f} | "
              f"post_ratio={wf.post_ratio:.2f}")
    except Exception as ex:
        print(f"      Window {str(w.window_id)[:8]} | NO FEATURES ({ex})")

# ── 4. Alerts ────────────────────────────────────────────────
from cases.models import Alert
alerts_qs = Alert.objects.filter(created_at__gte=since)
print(f"\n[4] Alerts generated    : {alerts_qs.count()}")
for r in alerts_qs.values('suspected_attack_type', 'risk_level').annotate(c=Count('alert_id')).order_by('-c'):
    atk  = r['suspected_attack_type'] or 'unknown'
    risk = r['risk_level'] or '-'
    print(f"      {atk:<25} {r['c']:>4}  {risk}")

# ── 5. ML Engine Status ──────────────────────────────────────
print(f"\n[5] ML Engine status:")
try:
    from detection.services.ml_engine import get_ml_engine
    engine = get_ml_engine()
    print(f"      Model loaded    : {getattr(engine, 'is_loaded', 'unknown')}")
    print(f"      Model version   : {getattr(engine, 'model_version', 'unknown')}")
    print(f"      Threshold       : {getattr(engine, 'threshold', 'unknown')}")
    print(f"      Device          : {getattr(engine, 'device', 'unknown')}")
except Exception as ex:
    print(f"      ERROR: {ex}")

# ── 6. Diagnosis ─────────────────────────────────────────────
print(f"\n{'='*60}")
print(f"  DIAGNOSIS")
print(f"{'='*60}")

req_count   = requests_qs.count()
alert_count = alerts_qs.count()

if req_count == 0:
    print("  ❌ NO REQUESTS SAVED")
    print("     → Django might not be running")
    print("     → OR middleware not intercepting")
    print("     → OR requests went to wrong port")
elif req_count > 0 and alert_count == 0:
    print(f"  ⚠️  {req_count} requests saved, 0 alerts generated")
    print("     → ML threshold too high (model sees Hydra requests as normal)")
    print("     → Rule-based brute force not triggering")
    print("     → Check window features above — do they show high request_count?")
else:
    print(f"  ✅ {req_count} requests → {alert_count} alerts")
    sqli  = alerts_qs.filter(suspected_attack_type='sql_injection').count()
    brute = alerts_qs.filter(suspected_attack_type='brute_force').count()
    if sqli > brute and brute < 5:
        print(f"     ⚠️  Misclassification confirmed: {sqli} SQLi vs {brute} brute_force")
    elif brute > sqli:
        print(f"     ✅ Brute force correctly dominant: {brute} vs {sqli} SQLi")

print()