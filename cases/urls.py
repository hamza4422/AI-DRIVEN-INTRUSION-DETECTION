from django.urls import path
from cases.views import (
    AlertListView, AlertDetailView, AlertNoteView,
    CaseListView, CaseDetailView, CaseNoteView,
    EntityListView, EntityDetailView, EntityBlockView, EntityUnblockView,
    BlockedIPListView, BlockedIPManageView,
    DashboardStatsView, DashboardHourlyView,
    DashboardAttackTypesView, DashboardEntityTypesView,
    DashboardTrafficView, DashboardStatsIntervalView,
    AutoBlockToggleView, BulkDeleteAlertsView, SystemResetView,
    MLStatusView, MLTrainView, MLTrainStatusView, MLThresholdView,
    ActivityLogView, ExportCSVView, ProxyConfigView, ProxyTestView,
)


urlpatterns = [
    path('alerts/',                     AlertListView.as_view()),
    path('alerts/bulk-delete/',         BulkDeleteAlertsView.as_view()),
    path('alerts/<str:alert_id>/',      AlertDetailView.as_view()),
    path('alerts/<str:alert_id>/note/', AlertNoteView.as_view()),

    path('cases/',                      CaseListView.as_view()),
    path('cases/<str:case_id>/',        CaseDetailView.as_view()),
    path('cases/<str:case_id>/note/',   CaseNoteView.as_view()),

    path('entities/',                          EntityListView.as_view()),
    path('entities/<str:entity_id>/',          EntityDetailView.as_view()),
    path('entities/<str:entity_id>/block/',    EntityBlockView.as_view()),
    path('entities/<str:entity_id>/unblock/',  EntityUnblockView.as_view()),

    path('blocked-ips/',     BlockedIPListView.as_view()),
    path('blocked-ips/add/', BlockedIPManageView.as_view()),

    path('dashboard/stats/',          DashboardStatsView.as_view()),
    path('dashboard/stats-interval/', DashboardStatsIntervalView.as_view()),
    path('dashboard/hourly/',         DashboardHourlyView.as_view()),
    path('dashboard/traffic/',        DashboardTrafficView.as_view()),
    path('dashboard/attack-types/',   DashboardAttackTypesView.as_view()),
    path('dashboard/entity-types/',   DashboardEntityTypesView.as_view()),

    path('settings/auto-block/', AutoBlockToggleView.as_view()),
    path('system/reset/',        SystemResetView.as_view()),

    path('ml/status/',       MLStatusView.as_view()),
    path('ml/train/',        MLTrainView.as_view()),
    path('ml/train/status/', MLTrainStatusView.as_view()),
    path('ml/threshold/',    MLThresholdView.as_view()),

    path('activity/',   ActivityLogView.as_view()),
    path('export/csv/', ExportCSVView.as_view()),
    path('proxy/config/', ProxyConfigView.as_view()),
    path('proxy/test/',   ProxyTestView.as_view()),
]