import os
import django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from cases.models import Alert, AlertEvidence, Case, CaseAlert

ca = CaseAlert.objects.all().delete()
ae = AlertEvidence.objects.all().delete()
c  = Case.objects.all().delete()
a  = Alert.objects.all().delete()

print("✅ Deleted:")
print(f"   CaseAlerts     : {ca[0]}")
print(f"   AlertEvidence  : {ae[0]}")
print(f"   Cases          : {c[0]}")
print(f"   Alerts         : {a[0]}")