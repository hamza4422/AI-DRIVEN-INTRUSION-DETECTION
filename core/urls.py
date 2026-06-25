from django.contrib import admin
from django.urls import path, include, re_path
from detection.proxy import proxy_view, assets_proxy

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/', include('cases.urls')),
    
    
    re_path(r'^securebank/(?P<path>.*)$', assets_proxy, name='assets-proxy'),
    re_path(r'^proxy/(?P<path>.*)$', proxy_view, name='proxy'),
]