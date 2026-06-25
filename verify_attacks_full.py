# verify_attacks_full.py — Multi-scenario detection verification
# Usage: python verify_attacks_full.py [minutes]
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

# attack_type -> (scenarios_sent, expected_stage, expected_risk)
EXPECTED = {
    'sql_injection':    (5, 'reconnaissance/exfiltration', 'critical'),
    'xss':              (5, 'exploitation/reconnaissance', 'high'),
    'path_traversal':   (4, 'exfiltration',  'high'),
    'command_injection':(4, 'exploitation',  'critical'),
    'ssrf':             (4, 'exploitation',  'critical'),
    'xxe':              (3, 'exfiltration',  'critical'),
    'ssti':             (4, 'exploitation',  'critical'),
    'business_logic':   (3, 'exploitation',  'high'),
    'csrf':             (2, 'exploitation',  'high'),
    'open_redirect':    (3, 'reconnaissance','high'),
    'malicious_upload': (3, 'exploitation',  'critical'),
    'brute_force':      (1, 'reconnaissance','critical'),  # Hydra = many, counts as 1 type
}

print(f"\n{'═'*72}")
print(f"  MULTI-SCENARIO VERIFICATION — last {minutes} min")
print(f"{'═'*72}\n")

total_reqs   = Request.objects.filter(timestamp__gte=since).count()
total_alerts = Alert.objects.filter(created_at__gte=since).count()
print(f"  Requests intercepted : {total_reqs}")
print(f"  Alerts generated     : {total_alerts}\n")

print(f"  {'Attack Type':<20} {'Sent':>5} {'Detected':>9} {'Coverage':>9}  {'Risk':<10}")
print(f"  {'-'*20} {'-'*5} {'-'*9} {'-'*9}  {'-'*10}")

types_covered = 0
for atype, (sent, exp_stage, exp_risk) in EXPECTED.items():
    found = Alert.objects.filter(created_at__gte=since, suspected_attack_type=atype)
    detected = found.count()

    if atype == 'brute_force':
        # Hydra fires many — just need >= 1
        coverage = '✅' if detected >= 1 else '❌'
        cov_str  = f"{detected} hits"
    else:
        # Coverage = detected scenarios (capped at sent)
        cov_pct  = min(detected, sent) * 100 // sent if sent else 0
        coverage = '✅' if detected >= sent else (f'⚠️ {cov_pct}%' if detected > 0 else '❌')
        cov_str  = f"{min(detected,sent)}/{sent}"

    if detected >= 1:
        types_covered += 1
        risk = found.values('risk_level').annotate(c=Count('alert_id')).order_by('-c').first()
        risk_str = risk['risk_level'] if risk else '-'
    else:
        risk_str = '-'

    print(f"  {atype:<20} {sent:>5} {detected:>9} {cov_str:>9}  {risk_str:<10} {coverage}")

print(f"\n{'═'*72}")
print(f"  SUMMARY")
print(f"{'═'*72}")
print(f"  Attack TYPES covered : {types_covered}/{len(EXPECTED)} ({types_covered*100//len(EXPECTED)}%)")

# Per-scenario coverage (excluding brute_force which is volume-based)
scenario_types = {k: v for k, v in EXPECTED.items() if k != 'brute_force'}
total_scenarios = sum(v[0] for v in scenario_types.values())
detected_scenarios = sum(
    min(Alert.objects.filter(created_at__gte=since, suspected_attack_type=k).count(), v[0])
    for k, v in scenario_types.items()
)
print(f"  SCENARIOS covered    : {detected_scenarios}/{total_scenarios} ({detected_scenarios*100//total_scenarios}%)")

# Unexpected classifications
expected_types = set(EXPECTED.keys())
unexpected = Alert.objects.filter(
    created_at__gte=since
).exclude(suspected_attack_type__in=expected_types).values(
    'suspected_attack_type'
).annotate(c=Count('alert_id')).order_by('-c')

if unexpected.exists():
    print(f"\n  Unexpected types (investigate):")
    for r in unexpected:
        print(f"    {r['suspected_attack_type']:<25} {r['c']}")

# Detection layer breakdown
print(f"\n  Detection layer distribution:")
for r in Alert.objects.filter(created_at__gte=since).values(
    'model_version'
).annotate(c=Count('alert_id')).order_by('-c'):
    print(f"    {(r['model_version'] or 'unknown'):<35} {r['c']}")

# Missed types
missed = [k for k in EXPECTED if Alert.objects.filter(
    created_at__gte=since, suspected_attack_type=k).count() == 0]
if missed:
    print(f"\n  ⚠️  TYPES NOT DETECTED: {', '.join(missed)}")

print()