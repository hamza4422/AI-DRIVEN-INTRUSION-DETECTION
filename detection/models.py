import uuid
from django.db import models


class Entity(models.Model):

    entity_id = models.CharField(
        max_length=36,
        primary_key=True,
        default=uuid.uuid4
    )
    client_id       = models.CharField(max_length=255, blank=True)
    primary_ip      = models.GenericIPAddressField()
    user_agent_hash = models.CharField(max_length=64, blank=True)
    first_seen      = models.DateTimeField(auto_now_add=True)
    last_seen       = models.DateTimeField(auto_now=True)
    entity_confidence = models.FloatField(default=0.0)
    entity_type     = models.CharField(
        max_length=50,
        choices=[
            ('human', 'Human'),
            ('bot', 'Bot'),
            ('scanner', 'Scanner'),
            ('unknown', 'Unknown'),
        ],
        default='unknown'
    )
    notes = models.TextField(blank=True)

    class Meta:
        db_table = 'entities'
        verbose_name_plural = 'Entities'

    def __str__(self):
        return f"Entity({self.primary_ip})"


class Request(models.Model):

    request_id  = models.CharField(
        max_length=36,
        primary_key=True,
        default=uuid.uuid4
    )
    entity      = models.ForeignKey(
        Entity,
        on_delete=models.CASCADE,
        related_name='requests'
    )
    timestamp   = models.DateTimeField(auto_now_add=True)
    ip_address  = models.GenericIPAddressField()
    method      = models.CharField(max_length=10)
    path        = models.TextField()
    query_length    = models.IntegerField(default=0)
    body_length     = models.IntegerField(default=0)
    content_type    = models.CharField(max_length=255, blank=True)
    status_code     = models.IntegerField(default=0)
    response_time_ms = models.IntegerField(default=0)
    has_referer     = models.BooleanField(default=False)
    header_count    = models.IntegerField(default=0)
    user_agent_hash = models.CharField(max_length=64, blank=True)
    normalized_path = models.TextField(blank=True)
    request_size_bytes = models.IntegerField(default=0)
    window      = models.ForeignKey(
        'TimeWindow',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='requests'
    )

    class Meta:
        db_table = 'requests'
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.method} {self.path} ({self.status_code})"


class RequestSecurityFeatures(models.Model):
 
    security_feature_id = models.CharField(
        max_length=36,
        primary_key=True,
        default=uuid.uuid4
    )
    request = models.OneToOneField(
        Request,
        on_delete=models.CASCADE,
        related_name='security_features'
    )

    # ═══════════════════════════════════════════════════════
    # Numeric features
    # ═══════════════════════════════════════════════════════
    entropy_score       = models.FloatField(default=0.0)
    special_char_ratio  = models.FloatField(default=0.0)
    encoded_char_ratio  = models.FloatField(default=0.0)
    digit_ratio         = models.FloatField(default=0.0)
    uppercase_ratio     = models.FloatField(default=0.0)

    parameter_count         = models.IntegerField(default=0)
    sql_keyword_count       = models.IntegerField(default=0)
    xss_keyword_count       = models.IntegerField(default=0)
    traversal_keyword_count = models.IntegerField(default=0)
    command_keyword_count   = models.IntegerField(default=0)
    suspicious_token_count  = models.IntegerField(default=0)
    json_depth              = models.IntegerField(default=0)

    # ═══════════════════════════════════════════════════════
    # Original Boolean Flags (migration 0001)
    # ═══════════════════════════════════════════════════════
    repeated_parameter_flag     = models.BooleanField(default=False)
    sql_keyword_flag            = models.BooleanField(default=False)
    union_select_flag           = models.BooleanField(default=False)
    or_true_flag                = models.BooleanField(default=False)
    comment_sequence_flag       = models.BooleanField(default=False)
    long_token_flag             = models.BooleanField(default=False)
    suspicious_user_agent_flag  = models.BooleanField(default=False)
    missing_common_headers_flag = models.BooleanField(default=False)
    content_type_mismatch_flag  = models.BooleanField(default=False)
    script_tag_flag             = models.BooleanField(default=False)
    normalized_payload_hash     = models.CharField(
        max_length=64, blank=True
    )

    # ═══════════════════════════════════════════════════════
    # NEW Boolean Flags (migration 0002_new_security_features)
    # ═══════════════════════════════════════════════════════

    # ── CSRF ──────────────────────────────────────────────
    csrf_suspicious_flag    = models.BooleanField(default=False)
    missing_referer_on_post = models.BooleanField(default=False)

    # ── SSRF (Server-Side Request Forgery) ────────────────
    ssrf_flag = models.BooleanField(default=False)

    # ── XXE (XML External Entity) ─────────────────────────
    xxe_flag = models.BooleanField(default=False)

    # ── SSTI (Server-Side Template Injection) ─────────────
    ssti_flag = models.BooleanField(default=False)

    # ── File Upload Bypass ────────────────────────────────
    malicious_upload_flag = models.BooleanField(default=False)

    # ── Business Logic ────────────────────────────────────
    negative_amount_flag = models.BooleanField(default=False)
    business_logic_flag  = models.BooleanField(default=False)

    # ── Clickjacking ──────────────────────────────────────
    clickjacking_flag = models.BooleanField(default=False)

    # ── Open Redirect ─────────────────────────────────────
    open_redirect_flag = models.BooleanField(default=False)

    class Meta:
        db_table = 'request_security_features'

    def __str__(self):
        return f"Features({self.request_id})"


class TimeWindow(models.Model):
  
    window_id   = models.CharField(
        max_length=36,
        primary_key=True,
        default=uuid.uuid4
    )
    start_time  = models.DateTimeField()
    end_time    = models.DateTimeField()
    window_duration_sec = models.IntegerField(default=60)
    request_count = models.IntegerField(default=0)
    entity_count  = models.IntegerField(default=0)
    created_at    = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'time_windows'
        ordering = ['-start_time']

    def __str__(self):
        return f"Window({self.start_time} → {self.end_time})"


class WindowFeatures(models.Model):
  
    window_feature_id = models.CharField(
        max_length=36,
        primary_key=True,
        default=uuid.uuid4
    )
    window = models.OneToOneField(
        TimeWindow,
        on_delete=models.CASCADE,
        related_name='features'
    )

    request_count       = models.IntegerField(default=0)
    unique_paths        = models.IntegerField(default=0)
    unique_entities     = models.IntegerField(default=0)
    post_ratio          = models.FloatField(default=0.0)
    error_rate          = models.FloatField(default=0.0)
    top_entity_ratio    = models.FloatField(default=0.0)

    avg_response_time_ms = models.FloatField(default=0.0)
    burstiness_score     = models.FloatField(default=0.0)

    query_mean  = models.FloatField(default=0.0)
    body_mean   = models.FloatField(default=0.0)
    special_mean = models.FloatField(default=0.0)

    avg_entropy             = models.FloatField(default=0.0)
    avg_parameter_count     = models.FloatField(default=0.0)
    high_risk_request_ratio = models.FloatField(default=0.0)
    suspicious_keyword_rate = models.FloatField(default=0.0)

    class Meta:
        db_table = 'window_features'

    def __str__(self):
        return f"WindowFeatures({self.window_id})"