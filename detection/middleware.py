import uuid
import time
import hashlib
import re
from django.utils import timezone
from django.conf import settings
from django.http import HttpResponse


class RequestLoggingMiddleware:

    IGNORED_PATHS = [
        '/admin/', '/static/', '/favicon.ico', '/api/', '/ws/',
    ]

    CLASSIFY_EVERY = 10


    SENSITIVE_PATHS = [
        'phpinfo.php', '/info.php', '/test.php', 'server-status', 'server-info',
        '.env', 'credentials', 'secret', 'id_rsa', '/.ssh/',
        '/.git/', '/.svn/', '/.hg/', '.gitconfig',
        'wp-config.php', 'config.php', 'configuration.php',
        'web.config', '.htaccess', '.htpasswd', 'settings.py',
        '.bak', '.backup', '.old', '.swp', '.sql', '.dump', '.tar.gz',
        'phpmyadmin', 'adminer.php', '/pma/',
        '.ds_store', 'composer.json', 'package.json', '.dockerenv',
    ]

    def __init__(self, get_response):
        self.get_response = get_response
        self.bf_rate_threshold = getattr(settings, 'BRUTE_FORCE_RATE_THRESHOLD', 5)
        self.bf_rate_window    = getattr(settings, 'BRUTE_FORCE_RATE_WINDOW', 60)
        self.fb_404_threshold  = getattr(settings, 'FORCED_BROWSING_404_THRESHOLD', 10)

    def __call__(self, request):
        if self._should_ignore(request.path):
            return self.get_response(request)

        ip = self._get_client_ip(request)

        if self._is_blocked(ip):
            return HttpResponse(
                '{"error": "Access denied"}',
                content_type='application/json',
                status=403
            )

        start_time   = time.time()
        request_data = self._extract_request_data(request, ip)
        response     = self.get_response(request)
        response_time_ms = int((time.time() - start_time) * 1000)

        self._save_request(request_data, response, response_time_ms)

        return response

    def _is_blocked(self, ip):
        try:
            from cases.models import BlockedIP
            return BlockedIP.is_blocked(ip)
        except Exception:
            return False

    def _should_ignore(self, path):
        return any(path.startswith(p) for p in self.IGNORED_PATHS)

    def _extract_request_data(self, request, ip=None):
        if ip is None:
            ip = self._get_client_ip(request)

        user_agent      = request.META.get('HTTP_USER_AGENT', '')
        user_agent_hash = hashlib.md5(user_agent.encode()).hexdigest()[:16]
        query_string    = request.META.get('QUERY_STRING', '')

        body = b''
        try:
            body = request.body
        except Exception:
            pass

        return {
            'request_id'        : str(uuid.uuid4()),
            'ip_address'        : ip,
            'method'            : request.method,
            'path'              : request.path,
            'query_length'      : len(query_string),
            'body_length'       : len(body),
            'content_type'      : request.content_type or '',
            'has_referer'       : bool(request.META.get('HTTP_REFERER')),
            'header_count'      : len([k for k in request.META if k.startswith('HTTP_')]),
            'user_agent_hash'   : user_agent_hash,
            'normalized_path'   : self._normalize_path(request.path),
            'request_size_bytes': len(body) + len(query_string),
            'raw_query'         : query_string,
            'raw_body'          : body[:500],
            'timestamp'         : timezone.now(),
            'raw_user_agent'    : user_agent,
        }

    def _get_client_ip(self, request):
        x_forwarded = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded:
            return x_forwarded.split(',')[0].strip()
        return request.META.get('REMOTE_ADDR', '0.0.0.0')

    def _normalize_path(self, path):
        path = re.sub(r'/\d+', '/{id}', path)
        path = re.sub(
            r'/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            '/{uuid}', path
        )
        return path.lower()

    def _save_request(self, request_data, response, response_time_ms):
        try:
            from detection.models import Entity, Request
            from detection.services.feature_extractor import FeatureExtractor
            from detection.services.window_aggregator import WindowAggregator
            from detection.services.ml_engine import get_ml_engine
            from detection.services.alert_manager import AlertManager
            from detection.services.entity_classifier import EntityClassifier

            entities = Entity.objects.filter(primary_ip=request_data['ip_address'])
            if entities.exists():
                entity = entities.order_by('first_seen').first()
            else:
                entity = Entity.objects.create(
                    entity_id        = str(uuid.uuid4()),
                    primary_ip       = request_data['ip_address'],
                    user_agent_hash  = request_data['user_agent_hash'],
                    entity_type      = 'unknown',
                    entity_confidence= 0.0,
                )
            entity.user_agent_hash = request_data['user_agent_hash']
            entity.last_seen       = request_data['timestamp']
            entity.save(update_fields=['user_agent_hash', 'last_seen'])

            aggregator = WindowAggregator()
            window     = aggregator.get_or_create_current_window()

            req = Request.objects.create(
                request_id         = request_data['request_id'],
                entity             = entity,
                window             = window,
                ip_address         = request_data['ip_address'],
                method             = request_data['method'],
                path               = request_data['path'],
                query_length       = request_data['query_length'],
                body_length        = request_data['body_length'],
                content_type       = request_data['content_type'],
                status_code        = response.status_code,
                response_time_ms   = response_time_ms,
                has_referer        = request_data['has_referer'],
                header_count       = request_data['header_count'],
                user_agent_hash    = request_data['user_agent_hash'],
                normalized_path    = request_data['normalized_path'],
                request_size_bytes = request_data['request_size_bytes'],
                timestamp          = request_data['timestamp'],
            )

            extractor = FeatureExtractor()
            sf        = extractor.extract_and_save(req, request_data)

            wf = None
            try:
                wf = aggregator.compute_window_features(window)
            except Exception as e:
                import traceback
                print(f"[WindowFeatures FAILED] window={window.window_id[:8]} | "
                      f"{type(e).__name__}: {e}")
                traceback.print_exc()

           
            alert_fired = False
            manager     = AlertManager()
            classifier  = EntityClassifier()

            # ── Layer 1: Cache-based Brute Force ──────────────────
            if self._is_rate_brute_force(req):
                f_ml = self._build_ml(0.95, 'cache_rate_brute_force')
                alert = manager.process_request(req, sf, f_ml)
                if alert:
                    print(f"[L1 CACHE BF] IP: {entity.primary_ip} | path: {req.path[:50]}")
                    classifier.classify_on_alert(entity)
                    self._auto_block_if_needed(entity, alert)
                    alert_fired = True

            # ── Layer 2: Window-based Brute Force ─────────────────
            if not alert_fired and wf and self._is_brute_force(wf, req):
                f_ml = self._build_ml(0.95, 'rule_based_brute_force')
                alert = manager.process_request(req, sf, f_ml)
                if alert:
                    print(f"[L2 WINDOW BF] IP: {entity.primary_ip}")
                    classifier.classify_on_alert(entity)
                    self._auto_block_if_needed(entity, alert)
                    alert_fired = True

            # ── Layer 3: ML Autoencoder ───────────────────────────
            if not alert_fired and wf:
                engine    = get_ml_engine()
                ml_result = engine.predict(sf, wf)
                if ml_result.get('is_anomaly'):
                    alert = manager.process_request(req, sf, ml_result)
                    if alert:
                        print(
                            f"[L3 ML] {alert.suspected_attack_type} "
                            f"| Risk: {alert.risk_level} "
                            f"| Score: {alert.anomaly_score:.3f} "
                            f"| IP: {entity.primary_ip}"
                        )
                        classifier.classify_on_alert(entity)
                        self._auto_block_if_needed(entity, alert)
                        alert_fired = True

            # ── Layer 4: Payload-based Rules ──────────────────────
            if not alert_fired:
                attack_type, conf = self._payload_based_attack_check(sf)
                if attack_type:
                    f_ml = self._build_ml(conf, f'payload_rule_{attack_type}')
                    alert = manager.process_request(req, sf, f_ml)
                    if alert:
                        print(f"[L4 PAYLOAD] {attack_type} | conf: {conf:.2f} | IP: {entity.primary_ip}")
                        classifier.classify_on_alert(entity)
                        alert_fired = True

            # ── Layer 5: Sensitive Path Access ────────────────────
            # info disclosure / recon — path-based، بدون payload
            if not alert_fired and self._is_sensitive_path(req):
                f_ml = self._build_ml(0.70, 'sensitive_path_access')
                alert = manager.process_request(req, sf, f_ml)
                if alert:
                    print(f"[L5 SENSITIVE PATH] {req.path[:50]} | IP: {entity.primary_ip}")
                    classifier.classify_on_alert(entity)
                    alert_fired = True

            # ── Layer 6: Forced Browsing / File Enumeration ───────
            if not alert_fired and self._is_forced_browsing(req):
                f_ml = self._build_ml(0.75, 'forced_browsing_404')
                alert = manager.process_request(req, sf, f_ml)
                if alert:
                    print(f"[L6 FORCED BROWSING] {entity.primary_ip} | enumerating paths (404 flood)")
                    classifier.classify_on_alert(entity)
                    alert_fired = True

            # ── Entity Classification  ──────────────────────
            entity_req_count = Request.objects.filter(entity=entity).count()
            if entity_req_count % self.CLASSIFY_EVERY == 0:
                new_type = classifier.classify(entity)
                if new_type != entity.entity_type:
                    print(f"[Entity] {entity.primary_ip}: {entity.entity_type} → {new_type}")

        except Exception as e:
            import traceback
            print(f"[Middleware Error] {e}")
            traceback.print_exc()

    def _build_ml(self, score, model_version):
        return {
            'is_anomaly'          : True,
            'anomaly_score'       : score,
            'reconstruction_error': score,
            'threshold'           : 0.006,
            'model_version'       : model_version,
            'status'              : 'ok',
        }

    def _is_rate_brute_force(self, req):
        """Cache-based Brute Force (MITRE T1110), independent of WindowFeatures."""
        if req.method != 'POST':
            return False

        path = req.path.lower()
        auth_keywords = [
            '/login', '/signin', '/auth', '/admin',
            '/log-in', '/sign-in', '/authenticate'
        ]
        if not any(kw in path for kw in auth_keywords):
            return False

        from django.core.cache import cache
        cache_key = f"bf_rate:{req.entity_id}:{path}"
        count     = cache.get(cache_key, 0) + 1
        cache.set(cache_key, count, timeout=self.bf_rate_window)

        return count >= self.bf_rate_threshold

    def _is_sensitive_path(self, req):
        path = req.path.lower()
        return any(sp in path for sp in self.SENSITIVE_PATHS)

    def _is_forced_browsing(self, req):
       
        if req.status_code != 404:
            return False

        from django.core.cache import cache
        cache_key = f"fb_404:{req.entity_id}"
        count     = cache.get(cache_key, 0) + 1
        cache.set(cache_key, count, timeout=60)  # 60-second window

        return count >= self.fb_404_threshold

    def _payload_based_attack_check(self, sf):
       
        if sf.union_select_flag:
            return ('sql_injection', 0.92)
        if sf.or_true_flag and sf.comment_sequence_flag:
            return ('sql_injection', 0.88)
        if sf.command_keyword_count >= 1:
            return ('command_injection', 0.90)

        # Specific new types before generic traversal
        if getattr(sf, 'xxe_flag', False):
            return ('xxe', 0.88)
        if getattr(sf, 'ssrf_flag', False):
            return ('ssrf', 0.88)
        if getattr(sf, 'ssti_flag', False):
            return ('ssti', 0.88)
        if getattr(sf, 'malicious_upload_flag', False):
            return ('malicious_upload', 0.85)

        # Generic indicators
        if sf.traversal_keyword_count >= 1:
            return ('path_traversal', 0.87)
        if sf.script_tag_flag:
            return ('xss', 0.85)
        if sf.xss_keyword_count >= 2:
            return ('xss', 0.80)

        # Business / auth attacks
        if getattr(sf, 'negative_amount_flag', False):
            return ('business_logic', 0.82)
        if getattr(sf, 'business_logic_flag', False):
            return ('business_logic', 0.80)
        if getattr(sf, 'csrf_suspicious_flag', False):
            return ('csrf', 0.80)
        if getattr(sf, 'open_redirect_flag', False):
            return ('open_redirect', 0.75)

        return (None, 0.0)

    def _is_brute_force(self, wf, req):
        """Window-based Brute Force (legacy rule)."""
        return (
            wf.request_count >= 8 and
            wf.unique_paths <= 2 and
            wf.top_entity_ratio >= 0.7 and
            wf.post_ratio >= 0.6 and
            req.method == 'POST' and
            'login' in req.path.lower()
        )

    def _auto_block_if_needed(self, entity, alert):
        try:
            from django.core.cache import cache
            cached_val = cache.get('ids_auto_block_enabled')
            if cached_val is None:
                auto_block_enabled = getattr(settings, 'AUTO_BLOCK_ENABLED', False)
            else:
                auto_block_enabled = bool(cached_val)
            auto_block_threshold = getattr(settings, 'AUTO_BLOCK_SCORE_THRESHOLD', 0.95)

            if not auto_block_enabled:
                return
            if alert.anomaly_score < auto_block_threshold:
                return

            from cases.models import BlockedIP
            if BlockedIP.is_blocked(entity.primary_ip):
                return

            BlockedIP.objects.update_or_create(
                ip_address=entity.primary_ip,
                defaults={
                    'reason'    : f"Auto-blocked: {alert.suspected_attack_type} score={alert.anomaly_score:.3f}",
                    'blocked_by': 'auto',
                    'is_active' : True,
                }
            )
            print(f"[AutoBlock] {entity.primary_ip} blocked (score={alert.anomaly_score:.3f})")

            from cases.views import _log
            _log('ip_blocked', f"Auto-blocked {entity.primary_ip} (score={alert.anomaly_score:.3f})", entity, alert.risk_level)

        except Exception as e:
            print(f"[AutoBlock Error] {e}")