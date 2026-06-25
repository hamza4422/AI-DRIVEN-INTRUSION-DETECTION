# debug_misses.py — Why are upload/open_redirect/ssti partially missed?
# Usage: python debug_misses.py
import os, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from django.utils import timezone
from datetime import timedelta
from detection.models import Request
from cases.models import Alert

since = timezone.now() - timedelta(minutes=10)

def check(label, path_filter, flag_name):
    print(f"\n{'='*64}")
    print(f"  {label}")
    print(f"{'='*64}")
    reqs = Request.objects.filter(
        timestamp__gte=since, path__icontains=path_filter
    ).order_by('-timestamp')[:6]

    if not reqs:
        print(f"  ⚠️ No requests found for path containing '{path_filter}'")
        return

    for r in reqs:
        try:
            sf = r.security_features
            flag_val = getattr(sf, flag_name, 'N/A')
            # Find alert for this request's entity around its time
            a = Alert.objects.filter(
                entity=r.entity,
                created_at__gte=r.timestamp - timedelta(seconds=2),
                created_at__lte=r.timestamp + timedelta(seconds=5),
            ).order_by('created_at').first()
            alert_info = f"{a.suspected_attack_type} (model={a.model_version})" if a else "NO ALERT"
            print(f"  {flag_name}={flag_val} | {r.method} {r.path[:45]}")
            print(f"      → alert: {alert_info}")
        except Exception as e:
            print(f"  ERROR reading {r.path}: {e}")

# ── Malicious Upload ──────────────────────────────────────
check("MALICIOUS UPLOAD", "upload", "malicious_upload_flag")

# ── Open Redirect ─────────────────────────────────────────
for pf in ['go.php', 'out.php', 'link.php']:
    check(f"OPEN REDIRECT ({pf})", pf, "open_redirect_flag")

# ── SSTI ──────────────────────────────────────────────────
for pf in ['search.php', 'page.php', 'tpl.php', 'render.php']:
    check(f"SSTI ({pf})", pf, "ssti_flag")

print(f"\n{'='*64}")
print("  Reading: flag=True + NO ALERT  → classification ate it")
print("           flag=True + wrong type → ordering/ML issue")
print("           flag=False             → feature_extractor rule gap")
print(f"{'='*64}\n")