#!/usr/bin/env python3
"""Backend for the GUI: login sessions, the blocking on/off switch, per-rule switches and settings.

Listens on localhost inside the container; nginx proxies /api/ to it and asks
/api/check before serving the GUI page or the audit log.

The first start creates the login from GUI_USER (default admin) and GUI_PASSWORD; with no
GUI_PASSWORD a random one is generated and printed to the container log. After that the
login lives in a file, so a password changed on the profile page survives a restart.
"""
import glob
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer

CONF = '/etc/nginx/modsec/engine.conf'
MODES = ('On', 'DetectionOnly')
LOGIN = '/etc/nginx/gui.login'
DISABLED = '/etc/nginx/modsec/disabled.conf'
SETTINGS_CONF = '/etc/nginx/modsec/settings.conf'
# Core Rule Set tuning variables: name -> (min, max, default). The defaults are the rule set's own.
SETTINGS = {
    'blocking_paranoia_level': (1, 4, 1),
    'inbound_anomaly_score_threshold': (1, 1000, 5),
    'outbound_anomaly_score_threshold': (1, 1000, 4),
}
# These two turn the anomaly score into a block; switching them off would silently stop all
# blocking, which is what the Blocking switch is for.
LOCKED = {'949110', '959100'}
RULE_FILES = ['/etc/nginx/modsec/modsecurity.conf'] + sorted(glob.glob('/etc/nginx/modsec/crs/rules/*.conf'))
SESSION_SECONDS = 12 * 3600
sessions = {}  # token -> expiry time. In memory: a container restart logs everyone out.


def digest(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), 200_000).hex()


def save_login(login, password):
    login['salt'] = secrets.token_hex(16)
    login['hash'] = digest(password, login['salt'])
    with os.fdopen(os.open(LOGIN, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
        json.dump(login, f)


def load_login():
    if os.path.exists(LOGIN):
        with open(LOGIN) as f:
            return json.load(f)
    login = {'user': os.environ.get('GUI_USER', 'admin')}
    password = os.environ.get('GUI_PASSWORD')
    generated = not password
    if generated:
        password = secrets.token_hex(12)
    save_login(login, password)
    if generated:
        print(f"GUI login: {login['user']} / {password}", flush=True)
    return login


def password_ok(login, user, password):
    if not isinstance(user, str) or not isinstance(password, str):
        return False
    # compare both, in constant time, so a wrong user and a wrong password look the same
    a = hmac.compare_digest(user.encode(), login['user'].encode())
    b = hmac.compare_digest(digest(password, login['salt']), login['hash'])
    return a and b


def parse_rules(text, file):
    """Rules that carry a message, from one SecRules file. Rules without one are plumbing
    (paranoia-level gates, score bookkeeping, parts of a chain) and are left out."""
    rules = []
    for line in text.replace('\\\n', ' ').splitlines():  # a trailing backslash continues the rule
        line = line.strip()
        rule_id = re.search(r"\bid:'?(\d+)", line)  # some files quote the id
        msg = re.search(r"msg:'((?:[^'\\]|\\.)*)'", line)
        if not line.startswith(('SecRule ', 'SecAction ')) or not rule_id or not msg:
            continue
        severity = re.search(r"severity:'?(\w+)", line)
        level = re.search(r'paranoia-level/(\d)', line)
        rules.append({'id': rule_id.group(1), 'msg': msg.group(1), 'file': file,
                      'severity': severity.group(1) if severity else '',
                      'level': int(level.group(1)) if level else None})
    return rules


# self-check: continuation lines are joined, commented-out and message-less rules are skipped
assert parse_rules("""SecRule ARGS "@detectXSS" \\
    "id:941100,\\
    msg:'XSS it\\'s',\\
    tag:'paranoia-level/2',\\
    severity:'CRITICAL'"
#SecRule ARGS "@rx x" "id:1,msg:'off'"
SecRule TX:LEVEL "@lt 1" "id:941011,pass,skipAfter:END"
""", 'f') == [{'id': '941100', 'msg': "XSS it\\'s", 'file': 'f', 'severity': 'CRITICAL', 'level': 2}]


def load_rules():
    rules = []
    for path in RULE_FILES:
        with open(path, encoding='utf-8', errors='replace') as f:
            rules += parse_rules(f.read(), os.path.basename(path))
    return rules


def read_disabled():
    with open(DISABLED) as f:
        return set(re.findall(r'^SecRuleRemoveById (\d+)$', f.read(), re.M))


def write_disabled(ids):
    with open(DISABLED, 'w') as f:
        f.write('# rules switched off in the GUI (written by api.py)\n')
        f.writelines(f'SecRuleRemoveById {i}\n' for i in sorted(ids))


def read_settings():
    with open(SETTINGS_CONF) as f:
        found = dict(re.findall(r'setvar:tx\.(\w+)=(\d+)', f.read()))
    return {name: int(found.get(name, default)) for name, (_, _, default) in SETTINGS.items()}


def write_settings(values):
    # Runs before the rule set, which only fills in a default for variables that are still unset.
    setvars = ','.join(f'setvar:tx.{name}={values[name]}' for name in SETTINGS)
    with open(SETTINGS_CONF, 'w') as f:
        f.write('# Core Rule Set settings from the GUI (written by api.py)\n'
                f'SecAction "id:900000,phase:1,pass,t:none,nolog,{setvars}"\n')


def reload_nginx():
    return subprocess.run(['nginx', '-s', 'reload']).returncode == 0


def current():
    with open(CONF) as f:
        return f.read().split()[1]


def write(mode):
    with open(CONF, 'w') as f:
        f.write(f'SecRuleEngine {mode}\n')


class Handler(BaseHTTPRequestHandler):
    login = None
    rules = []

    def log_message(self, *args):  # the GUI polls every few seconds; keep the container log readable
        pass

    def reply(self, code, body=None, cookie=None):
        data = json.dumps(body).encode() if body is not None else b''
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        if cookie is not None:
            self.send_header('Set-Cookie', f'sid={cookie}; Path=/; HttpOnly; SameSite=Strict; '
                             f'Max-Age={SESSION_SECONDS if cookie else 0}')
        self.end_headers()
        self.wfile.write(data)

    def session(self):
        try:
            morsel = SimpleCookie(self.headers.get('Cookie', '')).get('sid')
        except CookieError:
            return None
        token = morsel.value if morsel else None
        if sessions.get(token, 0) > time.time():
            return token
        sessions.pop(token, None)
        return None

    def do_GET(self):
        token = self.session()
        if not token:
            return self.reply(401, {'error': 'login required'})
        if self.path == '/api/profile':
            return self.reply(200, {'user': self.login['user'], 'expires': sessions[token]})
        if self.path == '/api/rules':
            off = read_disabled()
            return self.reply(200, [{**r, 'enabled': r['id'] not in off, 'locked': r['id'] in LOCKED}
                                    for r in self.rules])
        if self.path == '/api/settings':
            return self.reply(200, read_settings())
        if self.path == '/api/check':
            return self.reply(204)
        if self.path == '/api/mode':
            return self.reply(200, {'mode': current()})
        self.reply(404, {'error': 'not found'})

    def do_POST(self):
        # CSRF guard: another site cannot send a custom header without a CORS
        # preflight, and no preflight is ever answered.
        if self.headers.get('X-ModSec-GUI') != '1':
            return self.reply(403, {'error': 'forbidden'})
        try:
            size = min(int(self.headers.get('Content-Length', 0)), 1000)
            body = json.loads(self.rfile.read(size) or b'{}')
            assert isinstance(body, dict)
        except Exception:
            return self.reply(400, {'error': 'bad request'})

        if self.path == '/api/login':
            if not password_ok(self.login, body.get('user'), body.get('password')):
                # shortcut: this server handles one request at a time, so the pause limits password
                # guessing to 1 per second but also stalls the GUI meanwhile; use a real rate
                # limiter if the GUI is ever exposed beyond localhost
                time.sleep(1)
                return self.reply(401, {'error': 'wrong user name or password'})
            token = secrets.token_urlsafe(32)
            sessions[token] = time.time() + SESSION_SECONDS
            return self.reply(200, {'ok': True}, cookie=token)

        token = self.session()
        if not token:
            return self.reply(401, {'error': 'login required'})
        if self.path == '/api/logout':
            del sessions[token]
            return self.reply(200, {'ok': True}, cookie='')
        if self.path == '/api/password':
            new = body.get('new')
            if not password_ok(self.login, self.login['user'], body.get('current')):
                time.sleep(1)  # same guessing limit as login
                return self.reply(403, {'error': 'The current password is wrong.'})
            if not isinstance(new, str) or len(new) < 8:
                return self.reply(400, {'error': 'The new password needs at least 8 characters.'})
            save_login(self.login, new)
            for other in [t for t in sessions if t != token]:  # sign out every other browser
                del sessions[other]
            return self.reply(200, {'ok': True})
        if self.path == '/api/mode':
            mode = body.get('mode')
            if mode not in MODES:
                return self.reply(400, {'error': 'mode must be On or DetectionOnly'})
            old = current()
            write(mode)
            if not reload_nginx():
                write(old)
                return self.reply(500, {'error': 'nginx reload failed', 'mode': old})
            return self.reply(200, {'mode': mode})
        if self.path == '/api/settings':
            old = read_settings()
            new = {name: body.get(name, old[name]) for name in SETTINGS}
            for name, (low, high, _) in SETTINGS.items():
                if type(new[name]) is not int or not low <= new[name] <= high:
                    return self.reply(400, {'error': f'{name} must be a whole number from {low} to {high}'})
            write_settings(new)
            if not reload_nginx():
                write_settings(old)
                return self.reply(500, {'error': 'nginx reload failed'})
            return self.reply(200, new)
        if self.path == '/api/rule':
            rule_id, enabled = body.get('id'), body.get('enabled')
            # only ids of rules that are actually loaded ever reach the config file
            if rule_id in LOCKED or not any(r['id'] == rule_id for r in self.rules) or not isinstance(enabled, bool):
                return self.reply(400, {'error': 'unknown or locked rule'})
            old = read_disabled()
            write_disabled(old - {rule_id} if enabled else old | {rule_id})
            if not reload_nginx():
                write_disabled(old)
                return self.reply(500, {'error': 'nginx reload failed'})
            return self.reply(200, {'id': rule_id, 'enabled': enabled})
        self.reply(404, {'error': 'not found'})


if __name__ == '__main__':
    Handler.login = load_login()
    Handler.rules = load_rules()
    HTTPServer(('127.0.0.1', 9000), Handler).serve_forever()
