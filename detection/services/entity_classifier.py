

from django.db.models import Count
from django.utils import timezone
from datetime import timedelta


class EntityClassifier:

    SCANNER_UA_PATTERNS = [
        'sqlmap', 'nikto', 'nmap', 'masscan', 'nessus',
        'openvas', 'burpsuite', 'burp', 'zaproxy', 'owasp',
        'dirbuster', 'gobuster', 'wfuzz', 'hydra', 'metasploit',
        'python-requests', 'curl', 'wget', 'go-http-client',
        'libwww-perl', 'scanner', 'crawler', 'spider', 'acunetix',
    ]

    BOT_THRESHOLDS = {
        'requests_per_minute': 20,
        'unique_paths_ratio' : 0.9,
        'error_rate'         : 0.5,
        'post_ratio'         : 0.8,
    }

    def classify(self, entity):
       
        from detection.models import Request

        requests_qs = Request.objects.filter(entity=entity)
        total       = requests_qs.count()

        if total < 3:
            self._update(entity, 'unknown', 0.1)
            return 'unknown'


        last_reqs = requests_qs.order_by('-timestamp')[:5]
        ua_scanner_count = 0
        for req in last_reqs:
            try:
                sf = req.security_features
                if sf.suspicious_user_agent_flag:
                    ua_scanner_count += 1
            except Exception:
                pass

        if ua_scanner_count >= 2:
            confidence = min(0.7 + (ua_scanner_count * 0.1), 0.99)
            self._update(entity, 'scanner', confidence)
            return 'scanner'

        first_req = requests_qs.order_by('timestamp').first()
        last_req  = requests_qs.order_by('-timestamp').first()
        requests_per_min = 0

        if first_req and last_req:
            duration_sec     = max((last_req.timestamp - first_req.timestamp).total_seconds(), 1)
            requests_per_min = total / max(duration_sec / 60, 1)

            if requests_per_min > self.BOT_THRESHOLDS['requests_per_minute']:
                confidence = min(0.6 + (requests_per_min / 100), 0.99)
                self._update(entity, 'scanner', round(confidence, 2))
                return 'scanner'

        unique_paths = requests_qs.values('normalized_path').distinct().count()
        unique_ratio = unique_paths / max(total, 1)

        if unique_ratio > self.BOT_THRESHOLDS['unique_paths_ratio']:
            confidence = min(0.5 + unique_ratio * 0.4, 0.95)
            self._update(entity, 'scanner', round(confidence, 2))
            return 'scanner'

        error_count = requests_qs.filter(status_code__gte=400).count()
        error_rate  = error_count / max(total, 1)

        if error_rate > self.BOT_THRESHOLDS['error_rate']:
            confidence = min(0.5 + error_rate * 0.5, 0.95)
            self._update(entity, 'scanner', round(confidence, 2))
            return 'scanner'

        alerts_count = entity.alerts.count()
        post_count   = requests_qs.filter(method='POST').count()
        post_ratio   = post_count / max(total, 1)

        if alerts_count > 0:
            # كلما زاد عدد الـ alerts → confidence أعلى أنه scanner
            alert_confidence = min(0.6 + (alerts_count / 50), 0.99)
            if post_ratio > 0.5 or error_rate > 0.3:
                self._update(entity, 'scanner', round(alert_confidence, 2))
                return 'scanner'
            self._update(entity, 'bot', round(alert_confidence * 0.8, 2))
            return 'bot'

        has_referer_count = requests_qs.filter(has_referer=True).count()
        has_referer_ratio = has_referer_count / max(total, 1)


        human_score = 0.0
        if requests_per_min < 5:    human_score += 0.3
        if error_rate < 0.1:        human_score += 0.2
        if has_referer_ratio > 0.4: human_score += 0.3
        if 0.1 < post_ratio < 0.6:  human_score += 0.2  # مزيج GET/POST طبيعي

        if human_score >= 0.5:
            self._update(entity, 'human', round(min(human_score, 0.95), 2))
            return 'human'

        if requests_per_min < 10 and error_rate < 0.3:
            confidence = 0.3 + (0.3 - error_rate) + (0.1 * has_referer_ratio)
            self._update(entity, 'human', round(min(confidence, 0.85), 2))
            return 'human'

        self._update(entity, 'bot', 0.45)
        return 'bot'

    def classify_on_alert(self, entity):
      
        from detection.models import Request
        total = Request.objects.filter(entity=entity).count()

        # بمجرد alert واحد → scanner بثقة متوسطة
        base_confidence = min(0.65 + (entity.alerts.count() * 0.03), 0.98)
        self._update(entity, 'scanner', round(base_confidence, 2))
        return 'scanner'

    def classify_all(self):
        from detection.models import Entity
        entities = Entity.objects.all()
        results  = {'human': 0, 'bot': 0, 'scanner': 0, 'unknown': 0}
        for entity in entities:
            entity_type = self.classify(entity)
            results[entity_type] += 1
        print("\n[EntityClassifier] Classification complete:")
        for etype, count in results.items():
            print(f"  {etype:<10} : {count}")
        return results

    def _update(self, entity, entity_type, confidence):
        entity.entity_type       = entity_type
        entity.entity_confidence = confidence
        entity.save(update_fields=['entity_type', 'entity_confidence'])