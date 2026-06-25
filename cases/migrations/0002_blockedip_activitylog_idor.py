from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('cases', '0001_initial'),
    ]

    operations = [

        # ── BlockedIP ──────────────────────────────────────────────
        migrations.CreateModel(
            name='BlockedIP',
            fields=[
                ('id',         models.AutoField(primary_key=True)),
                ('ip_address', models.CharField(max_length=45, unique=True)),
                ('reason',     models.TextField(blank=True)),
                ('blocked_at', models.DateTimeField(auto_now_add=True)),
                ('blocked_by', models.CharField(max_length=20, default='manual', choices=[
                    ('manual','Manual'), ('auto','Automatic'), ('rule','Rule-Based')
                ])),
                ('is_active',  models.BooleanField(default=True)),
                ('expires_at', models.DateTimeField(null=True, blank=True)),
            ],
            options={'db_table': 'blocked_ips', 'ordering': ['-blocked_at']},
        ),

        # ── ActivityLog ────────────────────────────────────────────
        migrations.CreateModel(
            name='ActivityLog',
            fields=[
                ('id',          models.AutoField(primary_key=True)),
                ('action_type', models.CharField(max_length=30)),
                ('description', models.TextField()),
                ('entity_ip',   models.CharField(max_length=45, blank=True)),
                ('risk_level',  models.CharField(max_length=20, blank=True)),
                ('created_at',  models.DateTimeField(auto_now_add=True)),
                ('extra_data',  models.JSONField(default=dict, blank=True)),
            ],
            options={'db_table': 'activity_logs', 'ordering': ['-created_at']},
        ),

        # ── Alert: إضافة IDOR ──────────────────────────────────────
        migrations.AlterField(
            model_name='alert',
            name='suspected_attack_type',
            field=models.CharField(max_length=50, default='unknown', choices=[
                ('sql_injection',   'SQL Injection'),
                ('xss',             'Cross-Site Scripting'),
                ('path_traversal',  'Path Traversal'),
                ('command_injection','Command Injection'),
                ('brute_force',     'Brute Force'),
                ('idor',            'Insecure Direct Object Reference'),
                ('anomaly',         'General Anomaly'),
                ('unknown',         'Unknown'),
            ]),
        ),
    ]