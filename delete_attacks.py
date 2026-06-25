import os, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from detection.models import Request, RequestSecurityFeatures
from cases.models import Alert, AlertEvidence, Case, CaseAlert
import datetime
from django.utils import timezone

# ── حذف كل بيانات يوم 22 مايو (يوم الهجمات) ──────────────────────
attack_date_start = timezone.make_aware(datetime.datetime(2026, 6, 5, 0, 0, 0))
attack_date_end   = timezone.make_aware(datetime.datetime(2026, 6, 5, 23, 59, 59))

# احذف الـ alerts والـ cases أولاً
attack_requests = Request.objects.filter(
    timestamp__gte=attack_date_start,
    timestamp__lte=attack_date_end
)
print(f"Attack requests to delete: {attack_requests.count()}")

# احذف الـ alerts المرتبطة
alert_ids = Alert.objects.filter(
    entity__requests__timestamp__gte=attack_date_start,
    entity__requests__timestamp__lte=attack_date_end
).values_list('alert_id', flat=True)

CaseAlert.objects.filter(alert_id__in=alert_ids).delete()
AlertEvidence.objects.filter(alert_id__in=alert_ids).delete()
Alert.objects.filter(alert_id__in=alert_ids).delete()
Case.objects.all().delete()  # احذف كل الـ cases

# احذف الـ requests
deleted = attack_requests.delete()
print(f"Deleted: {deleted}")

# ── احذف أيضاً الـ Kali IPs من الـ entities ───────────────────────
attack_ips = ['192.168.10.58', '10.0.5.1', '10.0.5.2',
              '10.0.5.3', '172.16.0.1', '172.16.0.2']

for ip in attack_ips:
    from detection.models import Entity
    entity = Entity.objects.filter(primary_ip=ip).first()
    if entity:
        Request.objects.filter(entity=entity).delete()
        entity.delete()
        print(f"Deleted entity: {ip}")

print("\nDone! Now run: python train.py")

# تحقق من الوضع الحالي
from django.db.models import Count
from django.db.models.functions import TruncDate
print("\nRemaining requests by date:")
daily = Request.objects.annotate(
    day=TruncDate('timestamp')
).values('day').annotate(count=Count('request_id')).order_by('day')
for d in daily:
    print(f"  {d['day']} : {d['count']} requests")