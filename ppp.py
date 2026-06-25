import os, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from detection.models import Entity, Request

# شوف الـ IPs المكررة
from django.db.models import Count
duplicates = Entity.objects.values('primary_ip').annotate(
    count=Count('entity_id')
).filter(count__gt=1)

print(f"Duplicate IPs found: {duplicates.count()}")

for dup in duplicates:
    ip = dup['primary_ip']
    print(f"\nFixing: {ip} ({dup['count']} entities)")

    entities = Entity.objects.filter(primary_ip=ip).order_by('first_seen')
    keep    = entities.first()   # احتفظ بالأقدم
    remove  = entities.exclude(entity_id=keep.entity_id)

    # انقل الـ requests للـ entity الأقدم
    for e in remove:
        moved = Request.objects.filter(entity=e).update(entity=keep)
        print(f"  Moved {moved} requests from {e.entity_id[:8]} to {keep.entity_id[:8]}")
        e.delete()

    print(f"  Kept: {keep.entity_id[:8]}")

print("\nDone! No more duplicates.")

# تحقق
remaining = Entity.objects.values('primary_ip').annotate(
    count=Count('entity_id')
).filter(count__gt=1)
print(f"Remaining duplicates: {remaining.count()}")