import requests
import urllib3
import os, json
from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.core.cache import cache
from django.conf import settings as django_settings

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

CONFIG_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'proxy_config.json')

def _read_config():
    try:
        with open(CONFIG_FILE, 'r') as f:
            return json.load(f)
    except Exception:
        return {}

def _write_config(data):
    try:
        existing = _read_config()
        existing.update(data)
        with open(CONFIG_FILE, 'w') as f:
            json.dump(existing, f, indent=2)
    except Exception as e:
        print(f"[ProxyConfig] Failed to write config: {e}")


DEFAULT_TARGET_URL = 'http://13.60.32.23/securebank/'
DEFAULT_PROXY_URL  = 'http://192.168.10.244:8000/proxy'

EXCLUDED_REQUEST_HEADERS = [
    'host', 'content-length', 'connection',
]

EXCLUDED_RESPONSE_HEADERS = [
    'content-encoding', 'content-length', 'transfer-encoding',
    'connection', 'keep-alive', 'proxy-authenticate',
    'proxy-authorization', 'te', 'trailers', 'upgrade',
]


def get_target_url():
    cached = cache.get('ids_target_url')
    if cached:
        return cached
    file_val = _read_config().get('target_url')
    if file_val:
        cache.set('ids_target_url', file_val, timeout=None)
        return file_val
    return getattr(django_settings, 'TARGET_BASE_URL', DEFAULT_TARGET_URL)

def get_proxy_url(request=None):
    cached = cache.get('ids_proxy_url')
    if cached:
        return cached
    if request:

        forwarded_proto = request.META.get('HTTP_X_FORWARDED_PROTO')
        forwarded_host  = request.META.get('HTTP_X_FORWARDED_HOST')
        scheme = forwarded_proto if forwarded_proto in ('http', 'https') else 'http'
        host   = forwarded_host or request.get_host()
        return f"{scheme}://{host}/proxy"
    return getattr(django_settings, 'PROXY_BASE_URL', DEFAULT_PROXY_URL)


@csrf_exempt
def proxy_view(request, path=''):
    TARGET_BASE_URL = get_target_url()
    PROXY_BASE_URL  = get_proxy_url(request)

    target_url = f"{TARGET_BASE_URL}/{path}"
    if request.META.get('QUERY_STRING'):
        target_url += f"?{request.META['QUERY_STRING']}"

    headers = {}
    for key, value in request.META.items():
        if key.startswith('HTTP_'):
            header_name = key[5:].replace('_', '-').lower()
            if header_name not in EXCLUDED_REQUEST_HEADERS:
                headers[header_name] = value

    if request.content_type:
        headers['content-type'] = request.content_type

    try:
        response = requests.request(
            method          = request.method,
            url             = target_url,
            headers         = headers,
            data            = request.body,
            cookies         = request.COOKIES,
            allow_redirects = False,
            timeout         = 30,
            stream          = True,
            verify          = False,
        )

        content_type = response.headers.get('content-type', 'text/html')

        if 'text/html' in content_type or 'text/css' in content_type or 'javascript' in content_type:
            raw = response.content.decode('utf-8', errors='replace')
            # Rewrite both http and https variants of the target
            target_https = TARGET_BASE_URL.replace('http://', 'https://')
            target_http  = TARGET_BASE_URL.replace('https://', 'http://')
            raw = raw.replace(target_https, PROXY_BASE_URL)
            raw = raw.replace(target_http,  PROXY_BASE_URL)
            raw = raw.replace(TARGET_BASE_URL, PROXY_BASE_URL)
            content = raw.encode('utf-8')
        else:
            content = response.content

        django_response = HttpResponse(
            content      = content,
            status       = response.status_code,
            content_type = content_type,
        )

        for header, value in response.headers.items():
            if header.lower() not in EXCLUDED_RESPONSE_HEADERS:
                if header.lower() == 'location':
                    target_https = TARGET_BASE_URL.replace('http://', 'https://')
                    target_http  = TARGET_BASE_URL.replace('https://', 'http://')
                    value = value.replace(target_https, PROXY_BASE_URL)
                    value = value.replace(target_http,  PROXY_BASE_URL)
                    value = value.replace(TARGET_BASE_URL, PROXY_BASE_URL)
                django_response[header] = value

        for cookie_name, cookie_value in response.cookies.items():
            django_response.set_cookie(cookie_name, cookie_value)

        return django_response

    except requests.exceptions.ConnectionError:
        return HttpResponse(
            f"Target site unreachable: {TARGET_BASE_URL}. Check VM is running.",
            status=502
        )
    except requests.exceptions.Timeout:
        return HttpResponse("Target site timed out.", status=504)
    except Exception as e:
        return HttpResponse(f"Proxy error: {str(e)}", status=500)


@csrf_exempt
def assets_proxy(request, path):
    TARGET_BASE_URL = get_target_url()
    target_url = f"{TARGET_BASE_URL}/{path}"
    if request.META.get('QUERY_STRING'):
        target_url += f"?{request.META['QUERY_STRING']}"

    try:
        response = requests.get(target_url, timeout=10, verify=False)
        return HttpResponse(
            content      = response.content,
            status       = response.status_code,
            content_type = response.headers.get('content-type', 'application/octet-stream'),
        )
    except Exception as e:
        return HttpResponse(f"Asset proxy error: {e}", status=500)