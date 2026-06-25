import re
import math
import hashlib
from urllib.parse import unquote


class FeatureExtractor:

    SQL_KEYWORDS = [
        'select', 'insert', 'update', 'delete', 'drop',
        'union', 'where', 'from', 'having', 'order',
        'group', 'exec', 'execute', 'cast', 'convert',
        'declare', 'table', 'database', 'schema',
        'information_schema', 'sysobjects', 'syscolumns',
        'or', 'and', 'not', 'null', 'like', 'in',
        'between', 'exists', 'case', 'when', 'then',
    ]

    XSS_KEYWORDS = [
        '<script', '</script>', 'javascript:', 'vbscript:',
        'data:text/html', 'onerror=', 'onload=', 'onclick=',
        'onmouseover=', 'onfocus=', 'alert(', 'confirm(',
        'prompt(', 'eval(', 'document.cookie', 'document.write',
        'innerhtml', 'fromcharcode', 'expression(',
        '&#x3c;script', '&lt;script', '<svg', '<iframe',
    ]

    XSS_PATTERNS = [
        r'<\s*script', r'javascript\s*:', r'on\w+\s*=',
        r'&#\d+;', r'&#x[0-9a-f]+;', r'%3cscript',
        r'data\s*:\s*text/html',
    ]

    TRAVERSAL_KEYWORDS = [
        '../', '..\\', '%2e%2e', '%252e%252e',
        '/etc/passwd', '/etc/shadow', 'c:\\windows',
        'boot.ini', 'win.ini', '/proc/self', '..../',
    ]

    COMMAND_KEYWORDS = [
        ';ls', ';cat', ';pwd', ';id', ';whoami',
        '|ls', '|cat', '|id', '`ls`', '`id`',
        '$(', '&&', '||', ';wget', ';curl',
        '/bin/bash', '/bin/sh', 'cmd.exe', ';nc ',
    ]

    SSTI_PATTERNS = [
        r'\{\{.*\}\}', r'\$\{.*\}', r'<%.*%>',
        r'#\{.*\}', r'__class__', r'__mro__',
        r'__subclasses__', r'\{\{7\*7\}\}', r'\$\{7\*7\}',
    ]

    XXE_PATTERNS = [
        r'<!doctype', r'<!entity', r'system\s+["\']',
        r'public\s+["\']', r'file://', r'expect://',
        r'php://filter', r'data://text',
    ]

    SSRF_PATTERNS = [
        r'http://localhost', r'http://127\.0\.0\.1',
        r'http://0\.0\.0\.0', r'http://169\.254\.169\.254',
        r'http://192\.168\.', r'http://10\.',
        r'file://', r'gopher://', r'dict://',
    ]

    MALICIOUS_EXTENSIONS = [
        '.php', '.php3', '.php4', '.php5', '.phtml',
        '.asp', '.aspx', '.jsp', '.sh', '.bash',
        '.py', '.pl', '.exe', '.bat', '.ps1',
        '.htaccess',
    ]

    SUSPICIOUS_UA_PATTERNS = [
        'sqlmap', 'nikto', 'nmap', 'masscan', 'nessus',
        'openvas', 'burpsuite', 'burp', 'zaproxy',
        'dirbuster', 'gobuster', 'wfuzz', 'hydra',
        'metasploit', 'python-requests', 'go-http-client',
        'libwww-perl', 'scanner', 'acunetix',
    ]

    def extract_and_save(self, request_obj, request_data):
        from detection.models import RequestSecurityFeatures

        raw_query = request_data.get('raw_query', '')
        raw_body  = request_data.get('raw_body', b'')
        raw_ua    = request_data.get('raw_user_agent', '')

        try:
            body_str = raw_body.decode('utf-8', errors='ignore')
        except Exception:
            body_str = ''

        full_text    = f"{request_obj.path} {raw_query} {body_str}".lower()
        decoded_once = unquote(full_text).lower()
        decoded_text = unquote(decoded_once).lower()
        decoded_text = self._decode_html(decoded_text)

        # Build feature dict
        extra = self._extract_new_features(
            request_obj, request_data, decoded_text, body_str, raw_query
        )

        features = RequestSecurityFeatures(
            request=request_obj,

            entropy_score      = self._entropy(decoded_text),
            special_char_ratio = self._special_ratio(decoded_text),
            encoded_char_ratio = self._encoded_ratio(full_text),
            digit_ratio        = self._digit_ratio(decoded_text),
            uppercase_ratio    = self._upper_ratio(f"{request_obj.path} {raw_query} {body_str}"),

            parameter_count         = len([p for p in raw_query.split('&') if p]),
            sql_keyword_count       = self._count(decoded_text, self.SQL_KEYWORDS),
            xss_keyword_count       = self._count_xss(decoded_text),
            traversal_keyword_count = self._count(decoded_text, self.TRAVERSAL_KEYWORDS),
            command_keyword_count   = self._count(decoded_text, self.COMMAND_KEYWORDS),
            suspicious_token_count  = sum(decoded_text.count(s) for s in ['--', ';', "'", '"', '<', '>', '`', '|', '\\']),
            json_depth              = self._json_depth(body_str),

            repeated_parameter_flag     = self._repeated_params(raw_query),
            sql_keyword_flag            = self._count(decoded_text, self.SQL_KEYWORDS) > 0,
            union_select_flag           = bool(re.search(r'union\s+select', decoded_text)),
            or_true_flag                = bool(re.search(r"or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?", decoded_text)),
            comment_sequence_flag       = bool(re.search(r'(--|#|/\*)', decoded_text)),
            long_token_flag             = any(len(t) > 100 for t in decoded_text.split()),
            suspicious_user_agent_flag  = any(p in raw_ua.lower() for p in self.SUSPICIOUS_UA_PATTERNS),
            missing_common_headers_flag = (request_obj.header_count < 3),
            content_type_mismatch_flag  = (request_obj.method == 'POST' and not request_obj.content_type and request_obj.body_length > 100),
            script_tag_flag             = bool(re.search(r'<\s*script', decoded_text, re.IGNORECASE)),
            normalized_payload_hash     = hashlib.md5(decoded_text.encode()).hexdigest()[:16],

            **extra
        )

        features.save()
        return features

    def _extract_new_features(self, req, req_data, text, body_str, query):
        return {
            # CSRF
            'csrf_suspicious_flag': self._detect_csrf(req, req_data),
            'missing_referer_on_post': (
                req.method == 'POST' and
                not req_data.get('has_referer', False) and
                'login' not in req.path.lower()
            ),

            # SSRF
            'ssrf_flag': any(
                re.search(p, text, re.IGNORECASE)
                for p in self.SSRF_PATTERNS
            ),

            # XXE
            'xxe_flag': any(
                re.search(p, body_str.lower(), re.IGNORECASE)
                for p in self.XXE_PATTERNS
            ) if body_str else False,

            # SSTI
            'ssti_flag': any(
                re.search(p, text, re.IGNORECASE)
                for p in self.SSTI_PATTERNS
            ),

            # File Upload
            'malicious_upload_flag': self._detect_upload(req, body_str, query),

            # Business Logic
            'negative_amount_flag': bool(re.search(
                r'(amount|price|quantity|total|balance)\s*=\s*-\d+', text
            )),
            'business_logic_flag': self._detect_business_logic(req, text),

            # Clickjacking (placeholder)
            'clickjacking_flag': False,

            # Open Redirect
            'open_redirect_flag': self._detect_redirect(text),
        }

    def _detect_csrf(self, req, req_data):
        if req.method != 'POST':
            return False
        sensitive = ['transfer', 'payment', 'withdraw', 'send', 'delete', 'update']
        if any(s in req.path.lower() for s in sensitive):
            if not req_data.get('has_referer', False):
                return True
        return False

    def _detect_upload(self, req, body_str, query):
        if 'multipart' not in (req.content_type or '').lower():
            return False
        full = f"{body_str} {query}".lower()
        for ext in self.MALICIOUS_EXTENSIONS:
            if re.search(rf'filename\s*=\s*["\'][^"\']*{re.escape(ext)}["\']', full):
                return True
        return False

    def _detect_business_logic(self, req, text):
        suspicious = [
            'is_admin=1', 'is_admin=true', 'role=admin',
            'admin=1', 'privilege=admin', 'debug=1', 'bypass=1',
        ]
        for s in suspicious:
            if s in text:
                return True
        if req.method == 'POST':
            if re.search(r'price\s*=\s*0\.?0*\b', text):
                return True
        return False

    def _detect_redirect(self, text):
        params = ['redirect=', 'url=', 'next=', 'return=', 'goto=']
        external = ['http://', 'https://', '//', '\\\\']
        for param in params:
            idx = text.find(param)
            if idx != -1:
                val = text[idx + len(param):idx + len(param) + 100]
                if any(val.startswith(e) for e in external):
                    return True
        return False

    def _count_xss(self, text):
        count = self._count(text, self.XSS_KEYWORDS)
        for p in self.XSS_PATTERNS:
            if re.search(p, text, re.IGNORECASE):
                count += 1
        return count

    def _decode_html(self, text):
        import html
        try:
            return html.unescape(text)
        except Exception:
            return text

    def _entropy(self, text):
        if not text:
            return 0.0
        freq = {}
        for c in text:
            freq[c] = freq.get(c, 0) + 1
        n = len(text)
        return round(-sum((f/n) * math.log2(f/n) for f in freq.values()), 4)

    def _special_ratio(self, text):
        if not text:
            return 0.0
        return round(sum(1 for c in text if not c.isalnum() and c not in ' \t\n/') / max(len(text), 1), 4)

    def _encoded_ratio(self, text):
        if not text:
            return 0.0
        return round(len(re.findall(r'%[0-9a-fA-F]{2}', text)) / max(len(text), 1), 4)

    def _digit_ratio(self, text):
        if not text:
            return 0.0
        return round(sum(1 for c in text if c.isdigit()) / max(len(text), 1), 4)

    def _upper_ratio(self, text):
        if not text:
            return 0.0
        return round(sum(1 for c in text if c.isupper()) / max(len(text), 1), 4)

    def _json_depth(self, body_str):
        if not body_str:
            return 0
        max_d = d = 0
        for c in body_str:
            if c in '{[':
                d += 1
                max_d = max(max_d, d)
            elif c in '}]':
                d = max(0, d - 1)
        return max_d

    def _repeated_params(self, query_string):
        if not query_string:
            return False
        params = [p.split('=')[0] for p in query_string.split('&') if p]
        return len(params) != len(set(params))

    def _count(self, text, keywords):
        return sum(1 for kw in keywords if kw in text)