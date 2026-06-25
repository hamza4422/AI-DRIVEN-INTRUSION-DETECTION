from rest_framework import serializers
from cases.models import Alert, Case, CaseAlert, AlertEvidence
from detection.models import Entity, Request


class EntitySerializer(serializers.ModelSerializer):
    request_count = serializers.SerializerMethodField()
    alert_count   = serializers.SerializerMethodField()
    is_blocked    = serializers.SerializerMethodField()

    class Meta:
        model  = Entity
        fields = [
            'entity_id', 'primary_ip', 'entity_type',
            'first_seen', 'last_seen', 'entity_confidence',
            'user_agent_hash', 'notes',
            'request_count', 'alert_count', 'is_blocked',
        ]

    def get_request_count(self, obj):
        return obj.requests.count()

    def get_alert_count(self, obj):
        return obj.alerts.count()

    def get_is_blocked(self, obj):
        from cases.models import BlockedIP
        return BlockedIP.is_blocked(obj.primary_ip)


class AlertEvidenceSerializer(serializers.ModelSerializer):
    class Meta:
        model  = AlertEvidence
        fields = [
            'evidence_id', 'sanitized_query_sample',
            'sanitized_body_sample', 'matched_patterns',
            'evidence_source', 'retention_level', 'created_at'
        ]


class AlertListSerializer(serializers.ModelSerializer):
    entity_ip = serializers.CharField(
        source='entity.primary_ip', read_only=True
    )

    class Meta:
        model  = Alert
        fields = [
            'alert_id', 'created_at', 'entity_ip',
            'risk_level', 'suspected_attack_type',
            'attack_stage', 'anomaly_score',
            'confidence_score', 'status', 'model_version',
        ]


class AlertDetailSerializer(serializers.ModelSerializer):
    entity   = EntitySerializer(read_only=True)
    evidence = AlertEvidenceSerializer(many=True, read_only=True)
    entity_ip = serializers.CharField(
        source='entity.primary_ip', read_only=True
    )

    class Meta:
        model  = Alert
        fields = [
            'alert_id', 'created_at', 'entity', 'entity_ip',
            'evidence', 'risk_level', 'suspected_attack_type',
            'attack_stage', 'anomaly_score', 'confidence_score',
            'status', 'explanation_summary', 'model_version',
        ]


class AlertUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model  = Alert
        fields = ['status']


class CaseListSerializer(serializers.ModelSerializer):
    entity_ip   = serializers.CharField(
        source='entity.primary_ip', read_only=True
    )
    alert_count = serializers.SerializerMethodField()

    class Meta:
        model  = Case
        fields = [
            'case_id', 'opened_at', 'closed_at',
            'entity_ip', 'case_status', 'risk_level',
            'incident_type', 'correlation_score',
            'alert_count', 'case_summary',
        ]

    def get_alert_count(self, obj):
        return obj.case_alerts.count()


class CaseDetailSerializer(serializers.ModelSerializer):
    entity      = EntitySerializer(read_only=True)
    alerts      = serializers.SerializerMethodField()
    alert_count = serializers.SerializerMethodField()
    entity_ip   = serializers.CharField(
        source='entity.primary_ip', read_only=True
    )

    class Meta:
        model  = Case
        fields = [
            'case_id', 'opened_at', 'closed_at',
            'entity', 'entity_ip', 'case_status', 'risk_level',
            'incident_type', 'correlation_score',
            'case_summary', 'timeline_notes',
            'alerts', 'alert_count',
        ]

    def get_alerts(self, obj):
        alerts = Alert.objects.filter(
            case_alerts__case=obj
        ).order_by('-created_at')
        return AlertListSerializer(alerts, many=True).data

    def get_alert_count(self, obj):
        return obj.case_alerts.count()


class CaseUpdateSerializer(serializers.ModelSerializer):
    class Meta:
        model  = Case
        fields = ['case_status', 'timeline_notes']