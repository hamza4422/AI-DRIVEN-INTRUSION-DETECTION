# check_alerts.py — Quick attack classification diagnostic
# Usage: python check_alerts.py [minutes]
import os, sys, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from cases.models import Alert
from django.db.models import Count
from django.utils import timezone
from datetime import timedelta

minutes = int(sys.argv[1]) if len(sys.argv) > 1 else 10

recent = Alert.objects.filter(
    created_at__gte=timezone.now() - timedelta(minutes=minutes)
)

print(f"\n{'='*55}")
print(f"  Alerts in last {minutes} minutes")
print(f"{'='*55}")
print(f"  Total alerts: {recent.count()}\n")

# Breakdown by attack type
print(f"  {'Attack Type':<25} {'Count':>6}  {'Risk':<10}")
print(f"  {'-'*25} {'-'*6}  {'-'*10}")

rows = (recent.values('suspected_attack_type', 'risk_level')
              .annotate(count=Count('alert_id'))
              .order_by('-count'))

for r in rows:
    atk  = r['suspected_attack_type'] or 'unknown'
    risk = r['risk_level'] or '-'
    print(f"  {atk:<25} {r['count']:>6}  {risk:<10}")

# Top source IPs
print(f"\n  Top source IPs:")
for r in (recent.values('entity__primary_ip')
                .annotate(count=Count('alert_id'))
                .order_by('-count')[:5]):
    ip = r['entity__primary_ip'] or 'unknown'
    print(f"    {ip:<20} {r['count']} alerts")

# Timeline (per-minute alert rate)
print(f"\n  Alert timeline (per minute):")
from django.db.models.functions import TruncMinute
timeline = (recent.annotate(minute=TruncMinute('created_at'))
                  .values('minute')
                  .annotate(count=Count('alert_id'))
                  .order_by('minute'))
for r in timeline:
    bar = '█' * min(r['count'], 40)
    print(f"    {r['minute'].strftime('%H:%M')}  {r['count']:>4}  {bar}")

print()