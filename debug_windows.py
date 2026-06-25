# debug_windows.py — Find why WindowFeatures aren't being created
# Usage: python debug_windows.py
import os, sys, traceback, django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'core.settings')
django.setup()

from django.utils import timezone
from datetime import timedelta
from detection.models import TimeWindow, WindowFeatures, Request, RequestSecurityFeatures
from detection.services.window_aggregator import WindowAggregator

print(f"\n{'='*60}")
print(f"  WINDOW FEATURES DEEP DIAGNOSTIC")
print(f"{'='*60}\n")

# Get recent windows
recent = TimeWindow.objects.filter(
    created_at__gte=timezone.now() - timedelta(minutes=15)
).order_by('-created_at')[:5]

print(f"Found {recent.count()} recent windows\n")

aggregator = WindowAggregator()

for window in recent:
    print(f"─" * 60)
    print(f"Window: {window.window_id[:8]}")
    print(f"  start_time : {window.start_time}")
    print(f"  end_time   : {window.end_time}")
    print(f"  duration   : {window.window_duration_sec}s")
    print(f"  req_count  : {window.request_count}")

    # How many requests fall inside this window?
    reqs_in_window = Request.objects.filter(
        timestamp__gte=window.start_time,
        timestamp__lte=window.end_time
    )
    print(f"  Requests matching time range: {reqs_in_window.count()}")

    # First/last request timestamps in window
    first_req = reqs_in_window.order_by('timestamp').first()
    last_req  = reqs_in_window.order_by('-timestamp').first()
    if first_req:
        print(f"  First req timestamp: {first_req.timestamp}")
        print(f"  Last  req timestamp: {last_req.timestamp}")
    
    # Are there requests OUTSIDE this window's range that should be in it?
    all_reqs = Request.objects.filter(window=window)
    print(f"  Requests with window FK = this window: {all_reqs.count()}")
    
    if all_reqs.count() > reqs_in_window.count():
        outside = all_reqs.exclude(
            timestamp__gte=window.start_time,
            timestamp__lte=window.end_time
        )
        print(f"  ⚠️  {outside.count()} requests have FK=this window but timestamp OUTSIDE range!")
        first_out = outside.order_by('timestamp').first()
        last_out  = outside.order_by('-timestamp').first()
        if first_out:
            print(f"     Outside range example: {first_out.timestamp} (window starts {window.start_time})")
    
    # Does WindowFeatures exist?
    try:
        wf = window.features
        print(f"  ✅ WindowFeatures EXISTS: req_count={wf.request_count}")
    except WindowFeatures.DoesNotExist:
        print(f"  ❌ WindowFeatures DOES NOT EXIST")
        
        # Try to manually create — capture the exception
        print(f"  → Attempting manual compute_window_features()...")
        try:
            result = aggregator.compute_window_features(window)
            if result:
                print(f"  ✅ Manual computation SUCCEEDED")
                print(f"     request_count: {result.request_count}")
                print(f"     post_ratio   : {result.post_ratio:.3f}")
                print(f"     top_entity_ratio: {result.top_entity_ratio:.3f}")
            else:
                print(f"  ⚠️  Manual computation returned None (no requests in time range)")
        except Exception as ex:
            print(f"  ❌ EXCEPTION during compute:")
            print(f"     {type(ex).__name__}: {ex}")
            traceback.print_exc()
    except Exception as ex:
        print(f"  ❌ Unexpected error accessing .features: {ex}")
    
    print()

print(f"{'='*60}")
print(f"  Summary")
print(f"{'='*60}")
total_windows = TimeWindow.objects.count()
windows_with_features = WindowFeatures.objects.count()
print(f"  Total windows in DB     : {total_windows}")
print(f"  Windows WITH features   : {windows_with_features}")
print(f"  Windows MISSING features: {total_windows - windows_with_features}")
print()