from datetime import timedelta
from django.utils import timezone
from django.db.models import Count, Avg, Q
from django.http import HttpResponse
from rest_framework.views import APIView
from rest_framework import generics
from rest_framework.response import Response
import csv, threading

from cases.models import Alert, Case, CaseAlert, BlockedIP, ActivityLog
from cases.serializers import (
    AlertListSerializer, AlertDetailSerializer, AlertUpdateSerializer,
    CaseListSerializer, CaseDetailSerializer, CaseUpdateSerializer,
    EntitySerializer,
)
from detection.models import Entity, Request


def _log(action_type, description, entity=None, risk_level='', extra=None):
    try:
        ActivityLog.objects.create(
            action_type = action_type,
            description = description,
            entity_ip   = entity.primary_ip if entity else '',
            risk_level  = risk_level or '',
            extra_data  = extra or {},
        )
    except Exception as e:
        print(f"[ActivityLog] Failed: {e}")


class AlertListView(generics.ListAPIView):
    serializer_class = AlertListSerializer
    pagination_class  = None  # frontend handles its own display pagination

    def get_queryset(self):
        qs = Alert.objects.select_related('entity').all()
        p  = self.request.query_params
        if p.get('risk_level'):            qs = qs.filter(risk_level=p['risk_level'])
        if p.get('status'):                qs = qs.filter(status=p['status'])
        if p.get('suspected_attack_type'): qs = qs.filter(suspected_attack_type=p['suspected_attack_type'])
        if p.get('entity_ip'):             qs = qs.filter(entity__primary_ip=p['entity_ip'])
        if p.get('created_after'):         qs = qs.filter(created_at__gte=p['created_after'])
        if p.get('created_before'):        qs = qs.filter(created_at__lte=p['created_before'])
        qs = qs.order_by(p.get('ordering', '-created_at'))
        limit = p.get('limit')
        if limit:
            try: qs = qs[:int(limit)]
            except: pass
        return qs


class AlertDetailView(generics.RetrieveUpdateDestroyAPIView):
    queryset     = Alert.objects.select_related('entity')
    lookup_field = 'alert_id'

    def get_serializer_class(self):
        if self.request.method in ['PATCH', 'PUT']:
            return AlertUpdateSerializer
        return AlertDetailSerializer

    def partial_update(self, request, *args, **kwargs):
        alert = self.get_object()
        old_status = alert.status
        resp = super().partial_update(request, *args, **kwargs)
        new_status = request.data.get('status', old_status)
        if old_status != new_status:
            _log('status_changed', f"Alert {kwargs['alert_id'][:8]} status: {old_status} → {new_status}", alert.entity)
        return resp

    def destroy(self, request, *args, **kwargs):
        alert = self.get_object()
        alert.evidence.all().delete()
        CaseAlert.objects.filter(alert=alert).delete()
        _log('alert_deleted', f"Alert {kwargs['alert_id'][:8]} deleted", alert.entity)
        alert.delete()
        return Response({'success': True}, status=204)


class AlertNoteView(APIView):
    def post(self, request, alert_id):
        try:
            alert = Alert.objects.get(alert_id=alert_id)
        except Alert.DoesNotExist:
            return Response({'error': 'Not found'}, status=404)
        note = request.data.get('note', '').strip()
        if not note:
            return Response({'error': 'Note required'}, status=400)
        ts      = timezone.now().strftime('%Y-%m-%d %H:%M')
        current = alert.explanation_summary or ''
        alert.explanation_summary = f"{current}\n\n📝 [{ts}] {note}".strip()
        alert.save(update_fields=['explanation_summary'])
        _log('note_added', f"Note added to alert {alert_id[:8]}", alert.entity)
        return Response({'success': True})


class CaseListView(generics.ListAPIView):
    serializer_class = CaseListSerializer
    pagination_class  = None

    def get_queryset(self):
        qs = Case.objects.select_related('entity').all()
        p  = self.request.query_params
        if p.get('case_status'): qs = qs.filter(case_status=p['case_status'])
        if p.get('risk_level'):  qs = qs.filter(risk_level=p['risk_level'])
        return qs.order_by('-opened_at')


class CaseDetailView(generics.RetrieveUpdateDestroyAPIView):
    queryset     = Case.objects.select_related('entity')
    lookup_field = 'case_id'

    def get_serializer_class(self):
        if self.request.method in ['PATCH', 'PUT']:
            return CaseUpdateSerializer
        return CaseDetailSerializer

    def destroy(self, request, *args, **kwargs):
        case = self.get_object()
        CaseAlert.objects.filter(case=case).delete()
        _log('case_deleted', f"Case {kwargs['case_id'][:8]} deleted", case.entity)
        case.delete()
        return Response({'success': True}, status=204)


class CaseNoteView(APIView):
    def post(self, request, case_id):
        try:
            case = Case.objects.get(case_id=case_id)
        except Case.DoesNotExist:
            return Response({'error': 'Not found'}, status=404)
        note = request.data.get('note', '').strip()
        if not note:
            return Response({'error': 'Note required'}, status=400)
        ts      = timezone.now().strftime('%Y-%m-%d %H:%M')
        current = case.timeline_notes or ''
        case.timeline_notes = f"{current}\n\n📝 [{ts}] {note}".strip()
        case.save(update_fields=['timeline_notes'])
        _log('note_added', f"Note added to case {case_id[:8]}", case.entity)
        return Response({'success': True})


class EntityListView(generics.ListAPIView):
    serializer_class = EntitySerializer
    pagination_class  = None

    def get_queryset(self):
        qs = Entity.objects.all()
        p  = self.request.query_params
        if p.get('entity_type'): qs = qs.filter(entity_type=p['entity_type'])
        return qs.order_by('-last_seen')


class EntityDetailView(generics.RetrieveAPIView):
    queryset         = Entity.objects.all()
    serializer_class = EntitySerializer
    lookup_field     = 'entity_id'

    def retrieve(self, request, *args, **kwargs):
        entity = self.get_object()
        data   = EntitySerializer(entity).data
        now    = timezone.now()
        hourly = []
        for i in range(23, -1, -1):
            h_start = now - timedelta(hours=i+1)
            h_end   = now - timedelta(hours=i)
            hourly.append({
                'hour' : h_start.strftime('%H:00'),
                'count': Request.objects.filter(entity=entity, timestamp__gte=h_start, timestamp__lt=h_end).count(),
            })
        data['hourly_activity'] = hourly
        data['is_blocked']      = BlockedIP.is_blocked(entity.primary_ip)
        return Response(data)


class EntityBlockView(APIView):
    def post(self, request, entity_id):
        try:
            entity = Entity.objects.get(entity_id=entity_id)
        except Entity.DoesNotExist:
            return Response({'error': 'Not found'}, status=404)
        reason = request.data.get('reason', 'Blocked from Dashboard')
        BlockedIP.objects.update_or_create(
            ip_address=entity.primary_ip,
            defaults={'reason': reason, 'blocked_by': 'manual', 'is_active': True}
        )
        _log('entity_blocked', f"Entity {entity.primary_ip} blocked", entity, 'high')
        return Response({'success': True, 'blocked': True})


class EntityUnblockView(APIView):
    def post(self, request, entity_id):
        try:
            entity = Entity.objects.get(entity_id=entity_id)
        except Entity.DoesNotExist:
            return Response({'error': 'Not found'}, status=404)
        BlockedIP.objects.filter(ip_address=entity.primary_ip).update(is_active=False)
        _log('entity_unblocked', f"Entity {entity.primary_ip} unblocked", entity)
        return Response({'success': True, 'blocked': False})


class BlockedIPListView(APIView):
    def get(self, request):
        ips = BlockedIP.objects.filter(is_active=True).values(
            'ip_address', 'reason', 'blocked_at', 'blocked_by'
        )
        return Response(list(ips))


class BlockedIPManageView(APIView):
    def post(self, request):
        ip     = request.data.get('ip_address', '').strip()
        reason = request.data.get('reason', '').strip()
        if not ip:
            return Response({'error': 'IP address required'}, status=400)
        BlockedIP.objects.update_or_create(
            ip_address=ip,
            defaults={'reason': reason, 'blocked_by': 'manual', 'is_active': True}
        )
        _log('ip_blocked', f"IP {ip} manually blocked. Reason: {reason}")
        return Response({'success': True, 'ip': ip})

    def delete(self, request):
        ip = request.data.get('ip_address', '').strip()
        if not ip:
            return Response({'error': 'IP address required'}, status=400)
        BlockedIP.objects.filter(ip_address=ip).update(is_active=False)
        _log('ip_unblocked', f"IP {ip} unblocked")
        return Response({'success': True, 'ip': ip})


class DashboardStatsView(APIView):
    def get(self, request):
        ml = self._ml_info()
        return Response({
            'total_requests'   : Request.objects.count(),
            'active_alerts'    : Alert.objects.filter(status__in=['open','investigating']).count(),
            'critical_alerts'  : Alert.objects.filter(risk_level='critical', status='open').count(),
            'open_cases'       : Case.objects.filter(case_status__in=['open','investigating']).count(),
            'total_entities'   : Entity.objects.count(),
            'scanner_count'    : Entity.objects.filter(entity_type='scanner').count(),
            'blocked_count'    : BlockedIP.objects.filter(is_active=True).count(),
            'avg_anomaly_score': round(Alert.objects.aggregate(a=Avg('anomaly_score'))['a'] or 0, 4),
            'avg_response_ms'  : round(Request.objects.aggregate(a=Avg('response_time_ms'))['a'] or 0, 1),
            'ml_threshold'     : ml.get('threshold'),
            'model_version'    : ml.get('version'),
            'is_trained'       : ml.get('is_trained', False),
        })

    def _ml_info(self):
        try:
            from detection.services.ml_engine import get_ml_engine
            e = get_ml_engine()
            return {'is_trained': e.is_trained, 'version': e.model_version, 'threshold': e.threshold}
        except Exception:
            return {}


class DashboardHourlyView(APIView):
    def get(self, request):
        now  = timezone.now()
        data = []
        for i in range(23, -1, -1):
            h_start = now - timedelta(hours=i+1)
            h_end   = now - timedelta(hours=i)
            data.append({
                'hour'    : h_start.strftime('%H:00'),
                'requests': Request.objects.filter(timestamp__gte=h_start, timestamp__lt=h_end).count(),
                'alerts'  : Alert.objects.filter(created_at__gte=h_start, created_at__lt=h_end).count(),
            })
        return Response(data)


class DashboardAttackTypesView(APIView):
    def get(self, request):
        return Response([
            {'attack_type': d['suspected_attack_type'], 'count': d['count']}
            for d in Alert.objects.values('suspected_attack_type')
            .annotate(count=Count('alert_id')).order_by('-count')
        ])


class DashboardEntityTypesView(APIView):
    def get(self, request):
        data = {}
        for row in Entity.objects.values('entity_type').annotate(count=Count('entity_id')):
            data[row['entity_type']] = row['count']
        return Response(data)


class DashboardTrafficView(APIView):
    def get(self, request):
        interval = request.query_params.get('interval', '1D')
        now = timezone.now()

        if interval == '1D':
            buckets = []
            for i in range(23, -1, -1):
                h_start = now - timedelta(hours=i + 1)
                h_end   = now - timedelta(hours=i)
                buckets.append({
                    'label'   : h_start.strftime('%H:00'),
                    'requests': Request.objects.filter(timestamp__gte=h_start, timestamp__lt=h_end).count(),
                    'alerts'  : Alert.objects.filter(created_at__gte=h_start, created_at__lt=h_end).count(),
                })

        elif interval == '1W':
            buckets = []
            for i in range(6, -1, -1):
                d_start = now - timedelta(days=i + 1)
                d_end   = now - timedelta(days=i)
                buckets.append({
                    'label'   : d_start.strftime('%a'),
                    'requests': Request.objects.filter(timestamp__gte=d_start, timestamp__lt=d_end).count(),
                    'alerts'  : Alert.objects.filter(created_at__gte=d_start, created_at__lt=d_end).count(),
                })

        elif interval == '1M':
            buckets = []
            for i in range(5, -1, -1):
                d_start = now - timedelta(days=(i + 1) * 5)
                d_end   = now - timedelta(days=i * 5)
                buckets.append({
                    'label'   : d_start.strftime('%b %d'),
                    'requests': Request.objects.filter(timestamp__gte=d_start, timestamp__lt=d_end).count(),
                    'alerts'  : Alert.objects.filter(created_at__gte=d_start, created_at__lt=d_end).count(),
                })

        elif interval == '1Y':
            buckets = []
            for i in range(11, -1, -1):
                m_end   = now.replace(day=1) - timedelta(days=i * 30 - 1)
                m_start = m_end - timedelta(days=30)
                buckets.append({
                    'label'   : m_start.strftime('%b'),
                    'requests': Request.objects.filter(timestamp__gte=m_start, timestamp__lt=m_end).count(),
                    'alerts'  : Alert.objects.filter(created_at__gte=m_start, created_at__lt=m_end).count(),
                })

        else:
            return Response({'error': 'Invalid interval. Use 1D, 1W, 1M, or 1Y'}, status=400)

        return Response(buckets)


class DashboardStatsIntervalView(APIView):
    def get(self, request):
        interval = request.query_params.get('interval', '1D')
        now = timezone.now()

        intervals = {
            '1D': timedelta(days=1),
            '1W': timedelta(weeks=1),
            '1M': timedelta(days=30),
            '1Y': timedelta(days=365),
        }
        delta = intervals.get(interval, timedelta(days=1))
        since = now - delta

        req_qs   = Request.objects.filter(timestamp__gte=since)
        alert_qs = Alert.objects.filter(created_at__gte=since)

        max_risk   = 'low'
        max_attack = ''
        for risk in ['critical', 'high', 'medium', 'low']:
            a = alert_qs.filter(risk_level=risk).first()
            if a:
                max_risk   = risk
                max_attack = a.suspected_attack_type or ''
                break

        ml_info = self._ml_info()

        return Response({
            'total_requests' : Request.objects.count(),
            'active_alerts'  : alert_qs.filter(status__in=['open', 'investigating']).count(),
            'critical_alerts': alert_qs.filter(risk_level='critical').count(),
            'open_cases'     : Case.objects.filter(case_status__in=['open', 'investigating']).count(),
            'total_entities' : Entity.objects.count(),
            'scanner_count'  : Entity.objects.filter(entity_type='scanner').count(),
            'blocked_count'  : BlockedIP.objects.filter(is_active=True).count(),
            'max_risk'       : max_risk,
            'max_attack_type': max_attack,
            'model_version'  : ml_info.get('version'),
            'is_trained'     : ml_info.get('is_trained', False),
        })

    def _ml_info(self):
        try:
            from detection.services.ml_engine import get_ml_engine
            e = get_ml_engine()
            return {'is_trained': e.is_trained, 'version': e.model_version}
        except Exception:
            return {}


class AutoBlockToggleView(APIView):
    CACHE_KEY = 'ids_auto_block_enabled'

    def get(self, request):
        from django.core.cache import cache
        from django.conf import settings as django_settings
        val = cache.get(self.CACHE_KEY)
        if val is None:
            val = getattr(django_settings, 'AUTO_BLOCK_ENABLED', False)
        return Response({'enabled': bool(val)})

    def post(self, request):
        from django.core.cache import cache
        from django.conf import settings as django_settings
        enabled = bool(request.data.get('enabled', False))
        cache.set(self.CACHE_KEY, enabled, timeout=None)
        django_settings.AUTO_BLOCK_ENABLED = enabled
        _log('settings_change', f"AUTO_BLOCK_ENABLED set to {enabled}")
        return Response({'enabled': enabled})


class BulkDeleteAlertsView(APIView):
    def delete(self, request):
        scope = request.data.get('scope', 'all')

        if scope == 'all':
            count, _ = Alert.objects.all().delete()
            _log('bulk_delete', f"Bulk deleted {count} alerts (all)")
            return Response({'deleted': count})

        elif scope == 'attack':
            attack_type = request.data.get('attack_type', '')
            if not attack_type:
                return Response({'error': 'attack_type required'}, status=400)
            count, _ = Alert.objects.filter(suspected_attack_type=attack_type).delete()
            _log('bulk_delete', f"Bulk deleted {count} alerts of type {attack_type}")
            return Response({'deleted': count, 'attack_type': attack_type})

        return Response({'error': 'Invalid scope'}, status=400)


class SystemResetView(APIView):
    def delete(self, request):
        alert_count, _ = Alert.objects.all().delete()
        case_count,  _ = Case.objects.all().delete()
        BlockedIP.objects.all().update(is_active=False)
        _log('system_reset', f"System reset: {alert_count} alerts, {case_count} cases deleted")
        return Response({
            'success'       : True,
            'deleted_alerts': alert_count,
            'deleted_cases' : case_count,
        })


class MLStatusView(APIView):
    def get(self, request):
        try:
            from detection.services.ml_engine import get_ml_engine
            e = get_ml_engine()
            return Response({
                'is_trained'   : e.is_trained,
                'model_version': e.model_version,
                'threshold'    : e.threshold,
                'device'       : str(e.device),
                'parameters'   : sum(p.numel() for p in e.model.parameters()),
            })
        except Exception as ex:
            return Response({'error': str(ex)}, status=500)


_training_status = {'running': False, 'log': [], 'result': None}


def _run_training_thread(epochs, max_contamination):
    global _training_status
    _training_status = {
        'running': True,
        'log'    : [
            '[INFO] Connecting to training engine…',
            f'[INFO] Starting training ({epochs} epochs, max contamination: {max_contamination*100:.0f}%)…',
        ],
        'result': None,
    }
    try:
        import detection.services.ml_engine as ml_module
        ml_module._ml_engine_instance = None
        from detection.services.ml_engine import get_ml_engine
        engine = get_ml_engine()
        _training_status['log'].append(f'[INFO] Device: {engine.device}')

        result = engine.train(epochs=epochs)

        if result:
            _training_status['log'] += [
                f'[RESULT] New threshold (P99×5): {engine.threshold:.6f}',
                f'[RESULT] Model version: {engine.model_version}',
                '[SUCCESS] Model saved ✅',
            ]
            _training_status['result'] = {
                'success'      : True,
                'threshold'    : engine.threshold,
                'model_version': engine.model_version,
            }
            _log('model_trained', f"Model trained: {engine.model_version} | threshold: {engine.threshold:.6f}")
        else:
            _training_status['log'].append('[ERROR] Not enough clean samples')
            _training_status['result'] = {'success': False, 'message': 'Not enough samples'}
    except Exception as ex:
        _training_status['log'].append(f'[ERROR] {str(ex)}')
        _training_status['result'] = {'success': False, 'error': str(ex)}
    finally:
        _training_status['running'] = False


class MLTrainView(APIView):
    def post(self, request):
        global _training_status
        if _training_status.get('running'):
            return Response({'success': False, 'message': 'Training already in progress'}, status=400)

        epochs            = max(50, min(int(request.data.get('epochs', 100)), 300))
        max_contamination = float(request.data.get('max_contamination', 0.20))

        t = threading.Thread(target=_run_training_thread, args=(epochs, max_contamination), daemon=True)
        t.start()

        return Response({'success': True, 'message': f'Training started ({epochs} epochs)'})


class MLTrainStatusView(APIView):
    def get(self, request):
        global _training_status
        return Response({
            'running': _training_status.get('running', False),
            'log'    : _training_status.get('log', []),
            'result' : _training_status.get('result'),
        })


class MLThresholdView(APIView):
    def post(self, request):
        try:
            t = float(request.data.get('threshold', 0))
            if not (0 < t < 1):
                return Response({'error': 'Threshold must be between 0 and 1'}, status=400)
        except (ValueError, TypeError):
            return Response({'error': 'Invalid value'}, status=400)
        try:
            import os, torch
            from django.conf import settings
            from detection.services.ml_engine import get_ml_engine
            engine = get_ml_engine()
            engine.threshold = t
            path = os.path.join(settings.ML_MODELS_PATH, 'unified_autoencoder.pt')
            torch.save({
                'model_state'  : engine.model.state_dict(),
                'threshold'    : engine.threshold,
                'model_version': engine.model_version,
                'is_trained'   : engine.is_trained,
            }, path)
            _log('threshold_changed', f"Threshold updated to {t:.6f}")
            return Response({'success': True, 'threshold': t})
        except Exception as ex:
            return Response({'error': str(ex)}, status=500)


class ActivityLogView(APIView):
    def get(self, request):
        logs = ActivityLog.objects.all()[:150]
        data = [{
            'id'         : l.id,
            'action_type': l.action_type,
            'description': l.description,
            'entity_ip'  : l.entity_ip,
            'risk_level' : l.risk_level,
            'created_at' : l.created_at.isoformat(),
        } for l in logs]
        return Response(data)




class ProxyConfigView(APIView):

    def get(self, request):
        from django.core.cache import cache
        from detection.proxy import DEFAULT_TARGET_URL, DEFAULT_PROXY_URL, _read_config

        file_cfg = _read_config()
        target   = cache.get('ids_target_url') or file_cfg.get('target_url') or DEFAULT_TARGET_URL
        proxy    = cache.get('ids_proxy_url')  or f"http://{request.get_host()}/proxy"

        return Response({
            'target_url'    : target.rstrip('/'),
            'proxy_url'     : proxy,
            'default_target': DEFAULT_TARGET_URL,
        })

    def post(self, request):
        from django.core.cache import cache
        from detection.proxy import _write_config

        target = request.data.get('target_url', '').strip().rstrip('/')
        proxy  = request.data.get('proxy_url',  '').strip().rstrip('/')

        if not target:
            return Response({'error': 'target_url required'}, status=400)
        if not target.startswith('http://') and not target.startswith('https://'):
            return Response({'error': 'target_url must start with http:// or https://'}, status=400)

        cache.set('ids_target_url', target, timeout=None)
        _write_config({'target_url': target})

        if proxy:
            cache.set('ids_proxy_url', proxy, timeout=None)
            _write_config({'proxy_url': proxy})

        _log('settings_change', f"Proxy target changed to: {target}")
        return Response({'success': True, 'target_url': target})

    def delete(self, request):
        from django.core.cache import cache
        from detection.proxy import _write_config

        cache.delete('ids_target_url')
        cache.delete('ids_proxy_url')
        _write_config({'target_url': None, 'proxy_url': None})
        _log('settings_change', 'Proxy config reset to default')
        return Response({'success': True, 'message': 'Reset to default'})


class ProxyTestView(APIView):
 
    def post(self, request):
        import requests as req_lib
        target = request.data.get('target_url', '').strip().rstrip('/')
        if not target:
            return Response({'error': 'target_url required'}, status=400)
        try:
            r = req_lib.get(target, timeout=5, allow_redirects=True)
            return Response({
                'reachable': True,
                'status'   : f"HTTP {r.status_code}",
                'target'   : target,
            })
        except req_lib.exceptions.ConnectionError:
            return Response({'reachable': False, 'error': 'Connection refused'}, status=200)
        except req_lib.exceptions.Timeout:
            return Response({'reachable': False, 'error': 'Timeout after 5s'}, status=200)
        except Exception as ex:
            return Response({'reachable': False, 'error': str(ex)}, status=200)

class ExportCSVView(APIView):
    def get(self, request):
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="ids_alerts.csv"'
        writer = csv.writer(response)
        writer.writerow(['Alert ID','Created At','IP','Risk','Attack Type','Stage','Score','Status','Model'])
        for a in Alert.objects.select_related('entity').order_by('-created_at'):
            writer.writerow([
                a.alert_id, a.created_at.strftime('%Y-%m-%d %H:%M:%S'),
                a.entity.primary_ip, a.risk_level, a.suspected_attack_type,
                a.attack_stage, round(a.anomaly_score, 4), a.status, a.model_version,
            ])
        return response