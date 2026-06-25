import uuid
from datetime import timedelta
from django.utils import timezone
from django.conf import settings
from django.db.models import Q


class CaseCorrelator:
    
    CORRELATION_WINDOW_MINUTES = 10

    MIN_CORRELATION_SCORE = 0.6

    def correlate_alert(self, alert):
        from cases.models import Case, CaseAlert

        candidate_case = self._find_matching_case(alert)

        if candidate_case:
            score = self._calculate_correlation_score(alert, candidate_case)

            if score >= self.MIN_CORRELATION_SCORE:
                CaseAlert.objects.create(
                    case            = candidate_case,
                    alert           = alert,
                    link_reason     = self._build_link_reason(
                        alert, candidate_case
                    ),
                    link_confidence = score,
                )
                self._update_case_metadata(candidate_case)
                self._broadcast_alert(alert, candidate_case)
                return candidate_case
        new_case=self._create_new_case(alert)
        self._broadcast_alert(alert, new_case)
        return new_case
    
    def _broadcast_alert(self, alert, case):
        try:
            from channels.layers import get_channel_layer
            from asgiref.sync import async_to_sync
            
            channel_layer = get_channel_layer()
            
            alert_data= {
                'alert_id'             : alert.alert_id,
                'created_at'           : alert.created_at.isoformat(),
                'entity_ip'            : alert.entity.primary_ip,
                'risk_level'           : alert.risk_level,
                'suspected_attack_type': alert.suspected_attack_type,
                'attack_stage'         : alert.attack_stage,
                'anomaly_score'        : alert.anomaly_score,
                'case_id'              : case.case_id,
                'case_alerts_count'    : case.case_alerts.count(),
            }
            async_to_sync(channel_layer.group_send)(
                'alerts',
                {
                    "type": 'alert_message',
                    "data": alert_data,
                }
            )
            from cases.models import Alert, Case
            stats={
                'alerts_total' : Alert.objects.count(),
                'cases_total'  : Case.objects.count(),
                'cases_open'   : Case.objects.filter(
                    case_status__in=['open', 'investigating']
                ).count(),
                'cases_critical': Case.objects.filter(
                    risk_level='critical'
                ).count(),
            }
            async_to_sync(channel_layer.group_send)(
                'dashboard',
                {
                    "type": 'stats_update',
                    "data": stats,
                }
            )
        except Exception as e:
            print(f"[WebSacket Broadcast Error]: {e}")

    def _find_matching_case(self, alert):
        
        from cases.models import Case

        cutoff = timezone.now() - timedelta(
            minutes=self.CORRELATION_WINDOW_MINUTES
        )

        candidate = Case.objects.filter(
            entity     = alert.entity,
            case_status__in = ['open', 'investigating'],
            opened_at__gte = cutoff,
        ).order_by('-opened_at').first()

        return candidate

    def _calculate_correlation_score(self, alert, case):
       
        score = 0.0

        score += 0.5

        from cases.models import Alert
        case_alerts = Alert.objects.filter(
            case_alerts__case=case
        ).order_by('-created_at')

        if case_alerts.exists():
            latest_attack_type = case_alerts.first().suspected_attack_type
            if alert.suspected_attack_type == latest_attack_type:
                score += 0.3
            elif self._are_related_attacks(
                alert.suspected_attack_type, latest_attack_type
            ):
                score += 0.15

        time_diff = (timezone.now() - case.opened_at).total_seconds()
        max_diff  = self.CORRELATION_WINDOW_MINUTES * 60

        proximity_score = 1.0 - (time_diff / max_diff)
        score += 0.2 * max(0.0, proximity_score)

        return round(min(score, 1.0), 4)

    def _are_related_attacks(self, type1, type2):
        
        injection_types = {
            'sql_injection', 'xss',
            'command_injection', 'path_traversal'
        }
        return (
            type1 in injection_types
            and type2 in injection_types
        )

    def _build_link_reason(self, alert, case):
        reasons = [f"Same entity ({alert.entity.primary_ip})"]

        from cases.models import Alert
        latest = Alert.objects.filter(
            case_alerts__case=case
        ).order_by('-created_at').first()

        if latest and latest.suspected_attack_type == alert.suspected_attack_type:
            reasons.append(
                f"Same attack type ({alert.suspected_attack_type})"
            )

        time_diff_min = (
            (timezone.now() - case.opened_at).total_seconds() / 60
        )
        reasons.append(f"Within {time_diff_min:.1f} minutes")

        return " | ".join(reasons)

    def _create_new_case(self, alert):
        from cases.models import Case, CaseAlert

        case = Case.objects.create(
            case_id           = str(uuid.uuid4()),
            entity            = alert.entity,
            case_status       = 'open',
            risk_level        = alert.risk_level,
            incident_type     = self._classify_incident(alert),
            correlation_score = 1.0,
            case_summary      = self._generate_summary(alert),
        )

        CaseAlert.objects.create(
            case            = case,
            alert           = alert,
            link_reason     = "Initial alert — case opened",
            link_confidence = 1.0,
        )

        return case

    def _classify_incident(self, alert):
        attack_type = alert.suspected_attack_type
        mapping = {
            'sql_injection'    : 'SQL Injection Attempt',
            'xss'              : 'Cross-Site Scripting',
            'path_traversal'   : 'Path Traversal Attack',
            'command_injection': 'Command Injection',
            'brute_force'      : 'Brute Force Attempt',
            'anomaly'          : 'Anomalous Activity',
            'unknown'          : 'Unknown Threat',
        }
        return mapping.get(attack_type, 'Security Incident')

    def _update_case_metadata(self, case):
        
        from cases.models import Alert, CaseAlert

        case_alerts = Alert.objects.filter(
            case_alerts__case=case
        )

        risk_priority = {
            'low': 1, 'medium': 2, 'high': 3, 'critical': 4
        }
        max_risk = max(
            (a.risk_level for a in case_alerts),
            key=lambda r: risk_priority.get(r, 0)
        )

        link_scores = CaseAlert.objects.filter(
            case=case
        ).values_list('link_confidence', flat=True)
        avg_correlation = (
            sum(link_scores) / len(link_scores)
            if link_scores else 1.0
        )

        case.risk_level        = max_risk
        case.correlation_score = round(avg_correlation, 4)
        case.case_summary      = self._generate_case_summary(
            case, case_alerts
        )
        case.save()

    def _generate_summary(self, alert):
        return (
            f"Case opened for entity {alert.entity.primary_ip}. "
            f"Initial threat: {alert.suspected_attack_type} "
            f"(Risk: {alert.risk_level}, "
            f"Score: {alert.anomaly_score:.2f})."
        )

    def _generate_case_summary(self, case, alerts):
        attack_types = list(set(
            a.suspected_attack_type for a in alerts
        ))
        alerts_count = alerts.count()
        first_seen = alerts.order_by('created_at').first().created_at
        last_seen  = alerts.order_by('-created_at').first().created_at
        duration   = (last_seen - first_seen).total_seconds() / 60

        summary = (
            f"Entity {case.entity.primary_ip} conducted "
            f"{alerts_count} suspicious activities "
            f"over {duration:.1f} minutes. "
            f"Attack types detected: {', '.join(attack_types)}. "
            f"Highest risk level: {case.risk_level.upper()}."
        )

        if alerts_count >= 5:
            summary += " Pattern suggests coordinated attack."

        return summary