import os
from django.utils import timezone
import django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

# ── Colors للـ terminal ────────────────────────────────────────────
R  = "\033[91m"   # Red
G  = "\033[92m"   # Green
Y  = "\033[93m"   # Yellow
B  = "\033[94m"   # Blue
M  = "\033[95m"   # Magenta
C  = "\033[96m"   # Cyan
W  = "\033[97m"   # White
DIM = "\033[2m"
RESET = "\033[0m"
BOLD  = "\033[1m"

def hr(char="─", color=DIM, width=60):
    print(f"{color}{char * width}{RESET}")

def section(title, color=B):
    print()
    hr("═", color)
    print(f"{color}{BOLD}  {title}{RESET}")
    hr("═", color)

def row(label, value, color=W, label_width=28):
    print(f"  {DIM}{label:<{label_width}}{RESET}{color}{value}{RESET}")

def badge(value, thresholds):
    """يلوّن القيمة بناءً على thresholds: {color: min_value}"""
    for color, minimum in sorted(thresholds.items(), key=lambda x: -x[1]):
        if value >= minimum:
            return f"{color}{value}{RESET}"
    return str(value)


# ══════════════════════════════════════════════════════════════════
# 1. ML ENGINE STATUS
# ══════════════════════════════════════════════════════════════════
section("🤖  ML ENGINE STATUS", M)

try:
    from detection.services.ml_engine import get_ml_engine
    engine = get_ml_engine()

    trained_color = G if engine.is_trained else R
    trained_text  = "✅ TRAINED" if engine.is_trained else "❌ NOT TRAINED"

    row("Status",          trained_text,          trained_color)
    row("Model Version",   engine.model_version,  C)
    row("Threshold (P95)", f"{engine.threshold:.6f}", Y)
    row("Device",          str(engine.device),    W)

    # حجم الـ model
    total_params = sum(p.numel() for p in engine.model.parameters())
    row("Model Parameters", f"{total_params:,}", DIM)

except Exception as e:
    print(f"  {R}Could not load ML Engine: {e}{RESET}")


# ══════════════════════════════════════════════════════════════════
# 2. DATABASE OVERVIEW
# ══════════════════════════════════════════════════════════════════
section("🗄️   DATABASE OVERVIEW", B)

try:
    from detection.models import (
        Entity, Request, RequestSecurityFeatures,
        TimeWindow, WindowFeatures
    )
    from cases.models import Alert, AlertEvidence, Case, CaseAlert

    tables = [
        ("Entities",                Entity.objects.count()),
        ("Requests",                Request.objects.count()),
        ("Request Security Feats",  RequestSecurityFeatures.objects.count()),
        ("Time Windows",            TimeWindow.objects.count()),
        ("Window Features",         WindowFeatures.objects.count()),
        ("Alerts",                  Alert.objects.count()),
        ("Alert Evidence",          AlertEvidence.objects.count()),
        ("Cases",                   Case.objects.count()),
        ("Case Alerts (links)",     CaseAlert.objects.count()),
    ]

    for name, count in tables:
        color = G if count > 0 else DIM
        bar   = "█" * min(count, 30) if count > 0 else "░"
        print(f"  {DIM}{name:<28}{RESET}{color}{count:>6}  {bar}{RESET}")

except Exception as e:
    print(f"  {R}Error: {e}{RESET}")


# ══════════════════════════════════════════════════════════════════
# 3. REQUESTS STATS
# ══════════════════════════════════════════════════════════════════
section("🌐  REQUESTS", C)

try:
    total_req = Request.objects.count()
    if total_req == 0:
        print(f"  {DIM}No requests yet.{RESET}")
    else:
        from django.db.models import Count, Avg

        # Methods
        methods = Request.objects.values('method').annotate(
            c=Count('request_id')
        ).order_by('-c')
        print(f"  {BOLD}By Method:{RESET}")
        for m in methods:
            pct = m['c'] / total_req * 100
            print(f"    {Y}{m['method']:<8}{RESET} {m['c']:>5}  ({pct:.1f}%)")

        # Status codes
        print(f"\n  {BOLD}By Status Code:{RESET}")
        statuses = Request.objects.values('status_code').annotate(
            c=Count('request_id')
        ).order_by('-c')[:6]
        for s in statuses:
            code  = s['status_code']
            color = G if code < 400 else (Y if code < 500 else R)
            pct   = s['c'] / total_req * 100
            print(f"    {color}{code}{RESET}  {s['c']:>5}  ({pct:.1f}%)")

        # Top IPs
        print(f"\n  {BOLD}Top 5 IPs:{RESET}")
        top_ips = Request.objects.values('ip_address').annotate(
            c=Count('request_id')
        ).order_by('-c')[:5]
        for ip in top_ips:
            print(f"    {C}{ip['ip_address']:<18}{RESET} {ip['c']} requests")

        # Avg response time
        avg_rt = Request.objects.aggregate(a=Avg('response_time_ms'))['a'] or 0
        row("\nAvg Response Time", f"{avg_rt:.1f} ms", Y)

        # Latest request
        latest = Request.objects.first()
        if latest:
            row("Latest Request",
                f"{latest.method} {latest.path[:40]} @ {latest.timestamp.strftime('%H:%M:%S')}",
                DIM)

except Exception as e:
    print(f"  {R}Error: {e}{RESET}")


# ══════════════════════════════════════════════════════════════════
# 4. ALERTS
# ══════════════════════════════════════════════════════════════════
section("🚨  ALERTS", R)

try:
    total_alerts = Alert.objects.count()
    if total_alerts == 0:
        print(f"  {DIM}No alerts yet.{RESET}")
    else:
        # By risk level
        risk_colors = {'critical': R, 'high': Y, 'medium': M, 'low': G}
        print(f"  {BOLD}By Risk Level:{RESET}")
        for level, color in risk_colors.items():
            count = Alert.objects.filter(risk_level=level).count()
            bar   = "█" * count if count <= 30 else "█" * 30 + "+"
            print(f"    {color}{level.upper():<10}{RESET} {count:>4}  {color}{bar}{RESET}")

        # By attack type
        print(f"\n  {BOLD}By Attack Type:{RESET}")
        attack_types = Alert.objects.values('suspected_attack_type').annotate(
            c=Count('alert_id')
        ).order_by('-c')
        for at in attack_types:
            pct = at['c'] / total_alerts * 100
            print(f"    {Y}{at['suspected_attack_type']:<22}{RESET} {at['c']:>4}  ({pct:.1f}%)")

        # By status
        print(f"\n  {BOLD}By Status:{RESET}")
        statuses = Alert.objects.values('status').annotate(
            c=Count('alert_id')
        ).order_by('-c')
        status_colors = {
            'open': R, 'investigating': Y,
            'resolved': G, 'false_positive': DIM
        }
        for s in statuses:
            color = status_colors.get(s['status'], W)
            print(f"    {color}{s['status']:<20}{RESET} {s['c']}")

        # Latest 5 alerts
        print(f"\n  {BOLD}Latest 5 Alerts:{RESET}")
        hr("─", DIM, 58)
        latest_alerts = Alert.objects.select_related('entity').order_by(
            '-created_at'
        )[:5]
        for a in latest_alerts:
            risk_color = risk_colors.get(a.risk_level, W)
            score_color = R if a.anomaly_score > 0.7 else (Y if a.anomaly_score > 0.4 else G)
            print(
                f"  {DIM}{a.created_at.strftime('%m/%d %H:%M')}{RESET}  "
                f"{risk_color}{a.risk_level.upper():<8}{RESET}  "
                f"{Y}{a.suspected_attack_type:<20}{RESET}  "
                f"score={score_color}{a.anomaly_score:.2f}{RESET}  "
                f"{DIM}{a.entity.primary_ip}{RESET}"
            )

except Exception as e:
    print(f"  {R}Error: {e}{RESET}")


# ══════════════════════════════════════════════════════════════════
# 5. CASES
# ══════════════════════════════════════════════════════════════════
section("📁  CASES", Y)

try:
    total_cases = Case.objects.count()
    if total_cases == 0:
        print(f"  {DIM}No cases yet.{RESET}")
    else:
        # By status
        print(f"  {BOLD}By Status:{RESET}")
        case_statuses = Case.objects.values('case_status').annotate(
            c=Count('case_id')
        ).order_by('-c')
        cs_colors = {
            'open': R, 'investigating': Y,
            'closed': G, 'escalated': M
        }
        for cs in case_statuses:
            color = cs_colors.get(cs['case_status'], W)
            print(f"    {color}{cs['case_status']:<16}{RESET} {cs['c']}")

        # By risk
        print(f"\n  {BOLD}By Risk Level:{RESET}")
        risk_colors = {'critical': R, 'high': Y, 'medium': M, 'low': G}
        for level, color in risk_colors.items():
            count = Case.objects.filter(risk_level=level).count()
            if count:
                print(f"    {color}{level.upper():<10}{RESET} {count}")

        # Latest 5 cases
        print(f"\n  {BOLD}Latest 5 Cases:{RESET}")
        hr("─", DIM, 58)
        latest_cases = Case.objects.select_related('entity').order_by(
            '-opened_at'
        )[:5]
        for c in latest_cases:
            risk_color = risk_colors.get(c.risk_level, W)
            alerts_in_case = c.case_alerts.count()
            print(
                f"  {DIM}{c.opened_at.strftime('%m/%d %H:%M')}{RESET}  "
                f"{risk_color}{c.risk_level.upper():<8}{RESET}  "
                f"{C}{c.case_status:<14}{RESET}  "
                f"alerts={Y}{alerts_in_case}{RESET}  "
                f"{DIM}{c.entity.primary_ip}{RESET}"
            )

except Exception as e:
    print(f"  {R}Error: {e}{RESET}")


# ══════════════════════════════════════════════════════════════════
# 6. ENTITIES
# ══════════════════════════════════════════════════════════════════
section("👤  ENTITIES", G)

try:
    total_entities = Entity.objects.count()
    if total_entities == 0:
        print(f"  {DIM}No entities yet.{RESET}")
    else:
        # By type
        print(f"  {BOLD}By Type:{RESET}")
        entity_types = Entity.objects.values('entity_type').annotate(
            c=Count('entity_id')
        ).order_by('-c')
        et_colors = {
            'scanner': R, 'bot': Y, 'human': G, 'unknown': DIM
        }
        for et in entity_types:
            color = et_colors.get(et['entity_type'], W)
            print(f"    {color}{et['entity_type']:<12}{RESET} {et['c']}")

        # Most active
        print(f"\n  {BOLD}Most Active Entities:{RESET}")
        active = Entity.objects.annotate(
            req_count=Count('requests')
        ).order_by('-req_count')[:5]
        for e in active:
            type_color = et_colors.get(e.entity_type, W)
            print(
                f"    {C}{e.primary_ip:<18}{RESET}"
                f"{type_color}{e.entity_type:<10}{RESET}"
                f"requests={Y}{e.req_count}{RESET}"
            )

except Exception as e:
    print(f"  {R}Error: {e}{RESET}")


# ══════════════════════════════════════════════════════════════════
# 7. TIME WINDOWS
# ══════════════════════════════════════════════════════════════════
section("⏱️   TIME WINDOWS", DIM)

try:
    total_windows = TimeWindow.objects.count()
    if total_windows == 0:
        print(f"  {DIM}No time windows yet.{RESET}")
    else:
        row("Total Windows", str(total_windows), W)

        latest_w = TimeWindow.objects.first()
        if latest_w:
            row("Latest Window",
                f"{latest_w.start_time.strftime('%H:%M:%S')} → "
                f"{latest_w.end_time.strftime('%H:%M:%S')}",
                C)
            row("Requests in window", str(latest_w.request_count), Y)

        # Windows with features
        with_features = TimeWindow.objects.filter(
            features__isnull=False
        ).count()
        row("Windows with features", str(with_features), G)

except Exception as e:
    print(f"  {R}Error: {e}{RESET}")


# ══════════════════════════════════════════════════════════════════
# FOOTER
# ══════════════════════════════════════════════════════════════════
print()
hr("═", B)
print(
    f"{B}{BOLD}  Generated at: "
    f"{timezone.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}"
)
hr("═", B)
print()