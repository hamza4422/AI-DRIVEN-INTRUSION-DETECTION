from django.db import migrations, models


class Migration(migrations.Migration):
    """
    إضافة fields جديدة لـ RequestSecurityFeatures
    لكشف: CSRF, SSRF, XXE, SSTI, File Upload, Business Logic, Clickjacking
    """

    dependencies = [
        ('detection', '0001_initial'),
    ]

    operations = [
        # ── CSRF ──────────────────────────────────────────────────
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='csrf_suspicious_flag',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='missing_referer_on_post',
            field=models.BooleanField(default=False),
        ),

        # ── SSRF ──────────────────────────────────────────────────
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='ssrf_flag',
            field=models.BooleanField(default=False),
        ),

        # ── XXE ───────────────────────────────────────────────────
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='xxe_flag',
            field=models.BooleanField(default=False),
        ),

        # ── SSTI ──────────────────────────────────────────────────
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='ssti_flag',
            field=models.BooleanField(default=False),
        ),

        # ── File Upload ───────────────────────────────────────────
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='malicious_upload_flag',
            field=models.BooleanField(default=False),
        ),

        # ── Business Logic ────────────────────────────────────────
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='negative_amount_flag',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='business_logic_flag',
            field=models.BooleanField(default=False),
        ),

        # ── Clickjacking ──────────────────────────────────────────
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='clickjacking_flag',
            field=models.BooleanField(default=False),
        ),

        # ── Open Redirect ─────────────────────────────────────────
        migrations.AddField(
            model_name='requestsecurityfeatures',
            name='open_redirect_flag',
            field=models.BooleanField(default=False),
        ),
    ]