import uuid
from django.db import models


class Alert(models.Model):

    RISK_LEVELS = [
        ('low', 'Low'), ('medium', 'Medium'),
        ('high', 'High'), ('critical', 'Critical'),
    ]
    ATTACK_TYPES = [
        ('sql_injection', 'SQL Injection'),
        ('xss', 'Cross-Site Scripting'),
        ('path_traversal', 'Path Traversal'),
        ('command_injection', 'Command Injection'),
        ('brute_force', 'Brute Force'),
        ('idor', 'Insecure Direct Object Reference'),
        ('anomaly', 'General Anomaly'),
        ('unknown', 'Unknown'),
    ]
    ATTACK_STAGES = [
        ('reconnaissance', 'Reconnaissance'),
        ('scanning', 'Scanning'),
        ('exploitation', 'Exploitation'),
        ('exfiltration', 'Exfiltration'),
        ('unknown', 'Unknown'),
    ]

    alert_id    = models.CharField(max_length=36, primary_key=True, default=uuid.uuid4)
    entity      = models.ForeignKey('detection.Entity', on_delete=models.CASCADE, related_name='alerts')
    window      = models.ForeignKey('detection.TimeWindow', on_delete=models.SET_NULL, null=True, related_name='alerts')
    created_at  = models.DateTimeField(auto_now_add=True)

    anomaly_score         = models.FloatField(default=0.0)
    confidence_score      = models.FloatField(default=0.0)
    risk_level            = models.CharField(max_length=20, choices=RISK_LEVELS, default='low')
    suspected_attack_type = models.CharField(max_length=50, choices=ATTACK_TYPES, default='unknown')
    attack_stage          = models.CharField(max_length=50, choices=ATTACK_STAGES, default='unknown')
    status                = models.CharField(max_length=20, choices=[
        ('open', 'Open'), ('investigating', 'Investigating'),
        ('resolved', 'Resolved'), ('false_positive', 'False Positive'),
    ], default='open')
    explanation_summary = models.TextField(blank=True)
    model_version       = models.CharField(max_length=50, blank=True)

    class Meta:
        db_table = 'alerts'
        ordering = ['-created_at']

    def __str__(self):
        return f"Alert({self.suspected_attack_type} - {self.risk_level})"


class AlertEvidence(models.Model):
    evidence_id            = models.CharField(max_length=36, primary_key=True, default=uuid.uuid4)
    alert                  = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name='evidence')
    sanitized_query_sample = models.TextField(blank=True)
    sanitized_body_sample  = models.TextField(blank=True)
    matched_patterns       = models.TextField(blank=True)
    payload_hash           = models.CharField(max_length=64, blank=True)
    evidence_source        = models.CharField(max_length=100, blank=True)
    retention_level        = models.CharField(max_length=20, choices=[
        ('short', 'Short (7 days)'), ('medium', 'Medium (30 days)'), ('long', 'Long (90 days)'),
    ], default='medium')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'alert_evidence'


class Case(models.Model):
    case_id     = models.CharField(max_length=36, primary_key=True, default=uuid.uuid4)
    entity      = models.ForeignKey('detection.Entity', on_delete=models.CASCADE, related_name='cases')
    opened_at   = models.DateTimeField(auto_now_add=True)
    closed_at   = models.DateTimeField(null=True, blank=True)
    case_status = models.CharField(max_length=20, choices=[
        ('open', 'Open'), ('investigating', 'Investigating'),
        ('closed', 'Closed'), ('escalated', 'Escalated'),
    ], default='open')
    risk_level        = models.CharField(max_length=20, choices=[
        ('low', 'Low'), ('medium', 'Medium'), ('high', 'High'), ('critical', 'Critical'),
    ], default='low')
    incident_type     = models.CharField(max_length=100, blank=True)
    correlation_score = models.FloatField(default=0.0)
    case_summary      = models.TextField(blank=True)
    timeline_notes    = models.TextField(blank=True)

    class Meta:
        db_table = 'cases'
        ordering = ['-opened_at']

    def __str__(self):
        return f"Case({self.case_id[:8]} - {self.case_status})"


class CaseAlert(models.Model):
    case            = models.ForeignKey(Case, on_delete=models.CASCADE, related_name='case_alerts')
    alert           = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name='case_alerts')
    linked_at       = models.DateTimeField(auto_now_add=True)
    link_reason     = models.TextField(blank=True)
    link_confidence = models.FloatField(default=0.0)

    class Meta:
        db_table       = 'case_alerts'
        unique_together = [['case', 'alert']]



class BlockedIP(models.Model):
   
    ip_address  = models.CharField(max_length=45, unique=True)
    reason      = models.TextField(blank=True)
    blocked_at  = models.DateTimeField(auto_now_add=True)
    blocked_by  = models.CharField(max_length=20, choices=[
        ('manual', 'Manual'),       # حجب يدوي من الـ Dashboard
        ('auto', 'Automatic'),      # حجب تلقائي من الـ ML
        ('rule', 'Rule-Based'),     # حجب بناءً على قاعدة
    ], default='manual')
    is_active   = models.BooleanField(default=True)
    expires_at  = models.DateTimeField(null=True, blank=True)  # None = دائم

    class Meta:
        db_table = 'blocked_ips'
        ordering = ['-blocked_at']

    def __str__(self):
        return f"BlockedIP({self.ip_address} - {self.blocked_by})"

    @classmethod
    def is_blocked(cls, ip):
        """يتحقق إذا كان الـ IP محجوباً."""
        from django.utils import timezone
        return cls.objects.filter(
            ip_address=ip,
            is_active=True,
        ).filter(
            models.Q(expires_at__isnull=True) |
            models.Q(expires_at__gt=timezone.now())
        ).exists()


class ActivityLog(models.Model):
  
    ACTION_TYPES = [
        ('alert_created',    'Alert Created'),
        ('alert_deleted',    'Alert Deleted'),
        ('case_opened',      'Case Opened'),
        ('case_deleted',     'Case Deleted'),
        ('entity_blocked',   'Entity Blocked'),
        ('entity_unblocked', 'Entity Unblocked'),
        ('model_trained',    'Model Trained'),
        ('threshold_changed','Threshold Changed'),
        ('note_added',       'Note Added'),
        ('status_changed',   'Status Changed'),
        ('ip_blocked',       'IP Blocked'),
        ('ip_unblocked',     'IP Unblocked'),
    ]

    action_type = models.CharField(max_length=30, choices=ACTION_TYPES)
    description = models.TextField()
    entity_ip   = models.CharField(max_length=45, blank=True)
    risk_level  = models.CharField(max_length=20, blank=True)
    created_at  = models.DateTimeField(auto_now_add=True)
    extra_data  = models.JSONField(default=dict, blank=True)

    class Meta:
        db_table = 'activity_logs'
        ordering = ['-created_at']

    def __str__(self):
        return f"ActivityLog({self.action_type} @ {self.created_at})"