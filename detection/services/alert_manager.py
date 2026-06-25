import uuid
from django.utils import timezone


class AlertManager:

    def process_request(self, request_obj, security_features, ml_result):
        if not ml_result.get('is_anomaly'):
            return None

        model_version = ml_result.get('model_version', '')
        forced_type   = None
        if 'brute_force' in model_version:
            forced_type = 'brute_force'
        elif model_version == 'sensitive_path_access':
            forced_type = 'info_disclosure'
        elif model_version == 'forced_browsing_404':
            forced_type = 'forced_browsing'
        elif model_version.startswith('payload_rule_'):
            forced_type = model_version[len('payload_rule_'):]

        attack_type  = forced_type or self._classify_attack(security_features, request_obj)
        attack_stage = self._classify_stage(security_features, attack_type)
        risk_level   = self._calculate_risk(ml_result['anomaly_score'], attack_type)
        explanation  = self._generate_explanation(
            request_obj, security_features, ml_result, attack_type, risk_level
        )

        from cases.models import Alert, AlertEvidence
        from detection.models import TimeWindow

        window = TimeWindow.objects.filter(
            start_time__lte=request_obj.timestamp,
            end_time__gte=request_obj.timestamp
        ).first()

        alert = Alert.objects.create(
            alert_id              = str(uuid.uuid4()),
            entity                = request_obj.entity,
            window                = window,
            anomaly_score         = ml_result['anomaly_score'],
            confidence_score      = ml_result['anomaly_score'],
            risk_level            = risk_level,
            suspected_attack_type = attack_type,
            attack_stage          = attack_stage,
            status                = 'open',
            explanation_summary   = explanation,
            model_version         = ml_result.get('model_version', 'unknown'),
        )

        AlertEvidence.objects.create(
            evidence_id            = str(uuid.uuid4()),
            alert                  = alert,
            sanitized_query_sample = self._sanitize(
                f"{request_obj.path}?{request_obj.query_length}"[:200]
            ),
            matched_patterns       = attack_type,
            evidence_source        = 'middleware',
            retention_level        = 'medium',
        )

        from cases.services.case_correlator import CaseCorrelator
        correlator = CaseCorrelator()
        case       = correlator.correlate_alert(alert)
        print(f"[CASE] {case.case_id[:8]} | {case.case_status} | {case.risk_level}")

        self._broadcast_alert(alert)
        return alert

    def _broadcast_alert(self, alert):
        try:
            from asgiref.sync import async_to_sync
            from channels.layers import get_channel_layer

            channel_layer = get_channel_layer()
            if not channel_layer:
                return

            async_to_sync(channel_layer.group_send)(
                'alerts',
                {
                    'type': 'alert_message',
                    'data': {
                        'type'         : 'new_alert',
                        'alert_id'     : str(alert.alert_id),
                        'risk_level'   : alert.risk_level,
                        'attack_type'  : alert.suspected_attack_type,
                        'attack_stage' : alert.attack_stage,
                        'anomaly_score': round(alert.anomaly_score, 4),
                        'entity_ip'    : alert.entity.primary_ip,
                        'created_at'   : alert.created_at.isoformat(),
                        'status'       : alert.status,
                        'model_version': alert.model_version,
                    }
                }
            )
        except Exception as e:
            print(f"[WebSocket] Broadcast failed: {e}")

    def _classify_attack(self, sf, request_obj=None):


        # ════════════════════════════════════════════════════════
        # PRIORITY 1: Specific boolean flags (highest precision)
        # ════════════════════════════════════════════════════════
        if getattr(sf, 'xxe_flag', False):
            return 'xxe'
        if getattr(sf, 'ssti_flag', False):
            return 'ssti'
        if getattr(sf, 'ssrf_flag', False):
            return 'ssrf'
        if getattr(sf, 'malicious_upload_flag', False):
            return 'malicious_upload'
        if getattr(sf, 'negative_amount_flag', False):
            return 'business_logic'
        if getattr(sf, 'business_logic_flag', False):
            return 'business_logic'
        if getattr(sf, 'csrf_suspicious_flag', False):
            return 'csrf'
        if getattr(sf, 'open_redirect_flag', False):
            return 'open_redirect'

        # ════════════════════════════════════════════════════════
        # PRIORITY 2: Specific pattern signatures (high precision)
        # ════════════════════════════════════════════════════════
        if sf.union_select_flag:
            return 'sql_injection'
        if sf.or_true_flag and sf.comment_sequence_flag:
            return 'sql_injection'
        if sf.script_tag_flag:
            return 'xss'
        if sf.command_keyword_count >= 1:
            return 'command_injection'
        if sf.traversal_keyword_count >= 1:
            return 'path_traversal'
        if sf.xss_keyword_count >= 2:
            return 'xss'
        if sf.sql_keyword_count >= 3:
            return 'sql_injection'

        # ════════════════════════════════════════════════════════
        # PRIORITY 3: Window-level patterns (statistical fallback)
        # ════════════════════════════════════════════════════════
        try:
            wf = sf.request.window.features
            if wf:
                is_brute = (
                    wf.request_count >= 8 and
                    wf.top_entity_ratio >= 0.6 and
                    wf.unique_paths <= 3 and
                    request_obj and request_obj.method == 'POST'
                )
                if is_brute:
                    return 'brute_force'

                if (wf.request_count >= 10 and
                        wf.top_entity_ratio >= 0.7 and
                        wf.error_rate >= 0.2 and
                        request_obj and request_obj.method == 'POST'):
                    return 'brute_force'

                if (wf.request_count >= 20 and
                        wf.unique_paths >= 15 and
                        wf.top_entity_ratio >= 0.7):
                    return 'scanning'
        except Exception:
            pass

        # ════════════════════════════════════════════════════════
        # PRIORITY 4: IDOR heuristic
        # ════════════════════════════════════════════════════════
        if request_obj:
            path = request_obj.path.lower()
            sensitive = ['/profile', '/account', '/user', '/statement',
                         '/dashboard', '/transfer', '/transaction']
            if (request_obj.method == 'GET' and
                    any(p in path for p in sensitive) and
                    sf.parameter_count <= 3 and
                    sf.entropy_score < 3.0):
                return 'idor'

        # ════════════════════════════════════════════════════════
        # PRIORITY 5: Weak generic fallbacks
        # ════════════════════════════════════════════════════════
        if sf.or_true_flag or sf.comment_sequence_flag:
            return 'sql_injection'
        if sf.sql_keyword_flag:
            return 'sql_injection'
        if sf.xss_keyword_count >= 1:
            return 'xss'

        return 'anomaly'

    def _classify_stage(self, sf, attack_type=''):
      
        if attack_type == 'idor':
            return 'exfiltration'
        if attack_type == 'brute_force':
            return 'reconnaissance'
        if attack_type == 'scanning':
            return 'scanning'
        if attack_type == 'info_disclosure':
            return 'reconnaissance'
        if attack_type == 'forced_browsing':
            return 'reconnaissance'

        if attack_type == 'sql_injection':
            if sf.union_select_flag:
                return 'exfiltration'
            if sf.command_keyword_count >= 1:
                return 'exploitation'
            return 'reconnaissance'

        if attack_type == 'xss':
            if sf.script_tag_flag:
                return 'exploitation'
            return 'reconnaissance'

        if attack_type == 'command_injection':
            return 'exploitation'
        if attack_type == 'ssti':
            return 'exploitation'
        if attack_type == 'xxe':
            return 'exfiltration'
        if attack_type == 'ssrf':
            return 'exploitation'
        if attack_type == 'path_traversal':
            return 'exfiltration'
        if attack_type == 'malicious_upload':
            return 'exploitation'
        if attack_type == 'business_logic':
            return 'exploitation'
        if attack_type == 'open_redirect':
            return 'reconnaissance'
        if attack_type == 'csrf':
            return 'exploitation'

        if sf.union_select_flag or sf.command_keyword_count >= 1:
            return 'exploitation'
        if sf.traversal_keyword_count >= 1:
            return 'exfiltration'
        if sf.sql_keyword_count <= 2 and not sf.union_select_flag:
            return 'reconnaissance'
        return 'scanning'

    def _calculate_risk(self, anomaly_score, attack_type):
        # Critical: RCE / data-theft capable
        critical_types = ['sql_injection', 'command_injection', 'idor',
                          'brute_force', 'xxe', 'ssti', 'ssrf', 'malicious_upload']
        # High: serious but not direct RCE (capped at 'high')
        high_types     = ['xss', 'path_traversal', 'csrf',
                          'business_logic', 'open_redirect', 'scanning',
                          'info_disclosure', 'forced_browsing']

        if attack_type in critical_types:
            return 'critical' if anomaly_score >= 0.8 else 'high'
        if attack_type in high_types:
            return 'high' if anomaly_score >= 0.6 else 'medium'
        # Unknown types — score-based
        if anomaly_score >= 0.9:
            return 'critical'
        if anomaly_score >= 0.7:
            return 'high'
        if anomaly_score >= 0.5:
            return 'medium'
        return 'low'

    def _generate_explanation(self, req, sf, ml_result, attack_type, risk_level):
        lines = [
            f"ALERT: {attack_type.upper().replace('_', ' ')} detected",
            f"Risk Level: {risk_level.upper()}",
            f"",
            f"Source IP : {req.ip_address}",
            f"Target    : {req.method} {req.path[:100]}",
            f"Timestamp : {req.timestamp}",
            f"",
            f"ML Analysis:",
            f"  Anomaly Score       : {ml_result['anomaly_score']:.4f}",
            f"  Reconstruction Error: {ml_result.get('reconstruction_error', 0):.6f}",
            f"  Threshold           : {ml_result.get('threshold', 0):.6f}",
            f"",
            f"Security Indicators:",
        ]

        indicators = [
            (sf.sql_keyword_count > 0,       f"SQL keywords: {sf.sql_keyword_count}"),
            (sf.union_select_flag,            "UNION SELECT detected"),
            (sf.or_true_flag,                 "OR TRUE bypass detected"),
            (sf.comment_sequence_flag,        "SQL comment detected (-- / #)"),
            (sf.script_tag_flag,              "Script tag injection detected"),
            (sf.xss_keyword_count > 0,        f"XSS keywords: {sf.xss_keyword_count}"),
            (sf.traversal_keyword_count > 0,  "Path traversal detected"),
            (sf.command_keyword_count > 0,    "Command injection detected"),
            (sf.suspicious_user_agent_flag,   "Suspicious User-Agent (scanner/tool)"),
            (sf.entropy_score > 4.0,          f"High entropy: {sf.entropy_score:.3f}"),
            (sf.encoded_char_ratio > 0.15,    f"Encoded chars ratio: {sf.encoded_char_ratio:.3f}"),
            (getattr(sf, 'ssrf_flag', False),         "SSRF indicator detected"),
            (getattr(sf, 'xxe_flag', False),          "XXE indicator detected"),
            (getattr(sf, 'ssti_flag', False),         "SSTI template syntax detected"),
            (getattr(sf, 'malicious_upload_flag', False), "Suspicious file upload detected"),
            (getattr(sf, 'negative_amount_flag', False),  "Negative amount detected"),
            (getattr(sf, 'open_redirect_flag', False),    "Open redirect detected"),
            (getattr(sf, 'csrf_suspicious_flag', False),  "CSRF (sensitive POST without referer)"),
        ]

        for condition, msg in indicators:
            if condition:
                lines.append(f"  - {msg}")

        if attack_type == 'idor':
            lines.append(f"  - Suspicious sequential ID access pattern")
            lines.append(f"  - Accessing sensitive resource without expected payload")

        return '\n'.join(lines)

    def _sanitize(self, text):
        return text.encode('ascii', errors='replace').decode()