import os, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from detection.models import Request
from django.db.models import Count
from django.db.models.functions import TruncDate

first = Request.objects.order_by('timestamp').first()
last  = Request.objects.order_by('-timestamp').first()
print('First request:', first.timestamp if first else 'None')
print('Last request: ', last.timestamp if last else 'None')
print()

daily = Request.objects.annotate(
    day=TruncDate('timestamp')
).values('day').annotate(
    count=Count('request_id')
).order_by('day')

for d in daily:
    print(f"  {d['day']} : {d['count']} requests")