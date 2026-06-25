from django.urls import path
from cases.consumers import AlertConsumer, DashboardConsumer


websocket_urlpatterns = [
    path('ws/alerts/',    AlertConsumer.as_asgi()),
    path('ws/dashboard/', DashboardConsumer.as_asgi()),
]