# verify_attacks.py — Verify all attack types were detected & classified correctly
# Usage: python verify_attacks.py [minutes]
import os, sys, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from django.db.models import Count
from django.utils import timezone
from datetime import timedelta
from cases.models import Alert
from detection.models import Request

minutes = int(sys.argv[1]) if len(sys.argv) > 1 else 10
since   = timezone.now() - timedelta(minutes=minutes)

# Expected detections (from run_attack_suite.sh)
EXPECTED = [
    ('ssrf',             'exploitation',    'critical'),
    ('xxe',              'exfiltration',    'critical'),
    ('ssti',             'exploitation',    'critical'),
    ('business_logic',   'exploitation',    'high'),
    ('open_redirect',    'reconnaissance',  'high'),
    ('malicious_upload', 'exploitation',    'high'),
    ('csrf',             'exploitation',    'high'),
    ('brute_force',      'reconnaissance',  'critical'),
]

print(f"\n{'═'*70}")
print(f"  ATTACK SUITE VERIFICATION — last {minutes} min")
print(f"{'═'*70}\n")

# Total stats
total_reqs   = Request.objects.filter(timestamp__gte=since).count()
total_alerts = Alert.objects.filter(created_at__gte=since).count()
print(f"  Requests intercepted: {total_reqs}")
print(f"  Alerts generated   : {total_alerts}")

# Detection rate
print(f"\n  {'Attack Type':<20} {'Expected Stage':<18} {'Found':<6} {'Stage Match':<12} {'Risk Match':<10}")
print(f"  {'-'*20} {'-'*18} {'-'*6} {'-'*12} {'-'*10}")

results = []
for attack_type, expected_stage, expected_risk in EXPECTED:
    found = Alert.objects.filter(
        created_at__gte=since,
        suspected_attack_type=attack_type
    )
    count = found.count()
    
    # Get most common stage and risk for this attack type
    if count > 0:
        actual_stage = found.values('attack_stage').annotate(c=Count('alert_id')).order_by('-c').first()
        actual_risk  = found.values('risk_level').annotate(c=Count('alert_id')).order_by('-c').first()
        stage_str = actual_stage['attack_stage'] if actual_stage else '-'
        risk_str  = actual_risk['risk_level'] if actual_risk else '-'
        stage_match = '✅' if stage_str == expected_stage else f'❌ ({stage_str})'
        risk_match  = '✅' if risk_str == expected_risk else f'❌ ({risk_str})'
        status      = '✅'
    else:
        stage_match = 'N/A'
        risk_match  = 'N/A'
        status      = '❌'
    
    results.append((attack_type, count, stage_match, risk_match))
    print(f"  {attack_type:<20} {expected_stage:<18} {count:<6} {stage_match:<12} {risk_match:<10}")

# Summary
print(f"\n{'═'*70}")
print(f"  SUMMARY")
print(f"{'═'*70}")

detected = sum(1 for _, c, _, _ in results if c > 0)
total    = len(results)
print(f"  Detection rate: {detected}/{total} ({detected*100//total}%)")

# Unexpected alerts (other types not in expected list)
expected_types = set(t for t, _, _ in EXPECTED)
unexpected = Alert.objects.filter(
    created_at__gte=since
).exclude(
    suspected_attack_type__in=expected_types
).values('suspected_attack_type').annotate(c=Count('alert_id')).order_by('-c')

if unexpected.exists():
    print(f"\n  Other alerts (not expected from test suite):")
    for r in unexpected:
        print(f"    {r['suspected_attack_type']:<25} {r['c']}")

# Model version breakdown — which detection layer fired?
print(f"\n  Detection layer distribution:")
layers = Alert.objects.filter(
    created_at__gte=since
).values('model_version').annotate(c=Count('alert_id')).order_by('-c')
for r in layers:
    mv = r['model_version'] or 'unknown'
    print(f"    {mv:<35} {r['c']}")

# Missing tests
missing = [t for t, c, _, _ in results if c == 0]
if missing:
    print(f"\n  ⚠️  NOT DETECTED:")
    for m in missing:
        print(f"    - {m}")
    print(f"\n  Possible reasons:")
    print(f"    - feature_extractor doesn't have rules for these flags yet")
    print(f"    - The attack pattern needs custom endpoints (e.g. /upload.php)")
    print(f"    - The test was too fast (run with --delay)")

print()