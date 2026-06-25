import uuid
from django.utils import timezone
from django.conf import settings
from datetime import timedelta


class WindowAggregator:
   

    def __init__(self):
        self.window_duration = getattr(
            settings, 'DETECTION_WINDOW_DURATION', 60
        )

    def get_or_create_current_window(self):
       
        from detection.models import TimeWindow

        now = timezone.now()

        current_window = TimeWindow.objects.filter(
            end_time__gte=now,
            start_time__lte=now
        ).first()

        if current_window:
            return current_window

        start_time = now
        end_time   = now + timedelta(seconds=self.window_duration)

        window = TimeWindow.objects.create(
            window_id           = str(uuid.uuid4()),
            start_time          = start_time,
            end_time            = end_time,
            window_duration_sec = self.window_duration,
        )
        return window

    def compute_window_features(self, window):
       
        from detection.models import (
            Request, RequestSecurityFeatures, WindowFeatures
        )

        requests = Request.objects.filter(
            timestamp__gte=window.start_time,
            timestamp__lte=window.end_time
        ).select_related('security_features', 'entity')

        count = requests.count()
        if count == 0:
            return None


        unique_paths    = requests.values('normalized_path').distinct().count()
        unique_entities = requests.values('entity_id').distinct().count()
        post_count      = requests.filter(method='POST').count()
        error_count     = requests.filter(status_code__gte=400).count()

        response_times = list(
            requests.values_list('response_time_ms', flat=True)
        )
        avg_response = (
            sum(response_times) / len(response_times)
            if response_times else 0
        )

        query_lengths = list(
            requests.values_list('query_length', flat=True)
        )
        body_lengths = list(
            requests.values_list('body_length', flat=True)
        )
        avg_query = sum(query_lengths) / max(len(query_lengths), 1)
        avg_body  = sum(body_lengths)  / max(len(body_lengths), 1)

        top_entity_count = 0
        if unique_entities > 0:
            from django.db.models import Count
            top = (
                requests.values('entity_id')
                .annotate(cnt=Count('request_id'))
                .order_by('-cnt')
                .first()
            )
            if top:
                top_entity_count = top['cnt']

        sec_features = RequestSecurityFeatures.objects.filter(
            request__in=requests
        )

        sec_count = sec_features.count()

        avg_entropy = 0.0
        avg_params  = 0.0
        high_risk   = 0
        susp_rate   = 0.0

        if sec_count > 0:
            entropies = list(
                sec_features.values_list('entropy_score', flat=True)
            )
            params = list(
                sec_features.values_list('parameter_count', flat=True)
            )
            avg_entropy = sum(entropies) / len(entropies)
            avg_params  = sum(params) / len(params)

            high_risk = sec_features.filter(
                sql_keyword_flag=True
            ).count() + sec_features.filter(
                script_tag_flag=True
            ).count()

            susp_keywords = sum(
                sec_features.values_list(
                    'suspicious_token_count', flat=True
                )
            )
            susp_rate = susp_keywords / max(sec_count, 1)

        burstiness = self._calc_burstiness(requests)

        wf, created = WindowFeatures.objects.update_or_create(
            window=window,
            defaults={
                'request_count'         : count,
                'unique_paths'          : unique_paths,
                'unique_entities'       : unique_entities,
                'post_ratio'            : post_count / max(count, 1),
                'error_rate'            : error_count / max(count, 1),
                'top_entity_ratio'      : (
                    top_entity_count / max(count, 1)
                ),
                'avg_response_time_ms'  : avg_response,
                'burstiness_score'      : burstiness,
                'query_mean'            : avg_query,
                'body_mean'             : avg_body,
                'avg_entropy'           : avg_entropy,
                'avg_parameter_count'   : avg_params,
                'high_risk_request_ratio': high_risk / max(count, 1),
                'suspicious_keyword_rate': susp_rate,
            }
        )

        window.request_count = count
        window.entity_count  = unique_entities
        window.save(update_fields=['request_count', 'entity_count'])

        return wf

    def _calc_burstiness(self, requests):
        
        timestamps = list(
            requests.order_by('timestamp')
            .values_list('timestamp', flat=True)
        )

        if len(timestamps) < 2:
            return 0.0

        intervals = []
        for i in range(1, len(timestamps)):
            diff = (
                timestamps[i] - timestamps[i-1]
            ).total_seconds()
            intervals.append(diff)

        if not intervals:
            return 0.0

        mean = sum(intervals) / len(intervals)
        if mean == 0:
            return 1.0

        variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
        std = variance ** 0.5

        burstiness = (std - mean) / (std + mean + 1e-9)
        return round(max(-1.0, min(1.0, burstiness)), 4)

    def finalize_expired_windows(self):
        
        from detection.models import TimeWindow, WindowFeatures

        now = timezone.now()

        expired = TimeWindow.objects.filter(
            end_time__lt=now
        ).exclude(
            window_id__in=WindowFeatures.objects.values('window_id')
        )

        results = []
        for window in expired:
            wf = self.compute_window_features(window)
            if wf:
                results.append(wf)

        return results