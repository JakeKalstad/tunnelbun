#!/usr/bin/env python3
"""Disposable real-process restart and state-loss checks (no root or host changes).
Usage: python3 tests/storage_smoke.py --new bin/tunnelbun
"""
import argparse
import base64
import contextlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def exercise(new):
    with tempfile.TemporaryDirectory(prefix='tunnelbun-upgrade-') as tmp:
        root = Path(tmp)
        pw = root/'pw'
        password = 'disposable-test-password-123'
        pw.write_text(password)
        pw.chmod(0o600)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        base = f'http://127.0.0.1:{port}'
        env = dict(os.environ, LOCAL_MODE='false', BASE_URL=base, LISTEN_ADDR=f'127.0.0.1:{port}', STATE_FILE=str(
            root/'state.sqlite3'), BOOTSTRAP_USER='admin', BOOTSTRAP_PASSWORD_FILE=str(pw), TLS_CERT_FILE='', TLS_KEY_FILE='', TURN_CONFIG_FILE='')
        for key in ('DATABASE_FORMAT', 'DATABASE_DSN_FILE', 'DATABASE_INITIALIZE'):
            env.pop(key, None)
        env['DATABASE_DRIVER'] = 'sqlite'
        env.pop('HTTP_PROXY', None)
        env.pop('HTTPS_PROXY', None)

        @contextlib.contextmanager
        def server(binary):
            with (root/'server.log').open('w+') as log:
                p = subprocess.Popen(
                    [str(binary)], env=env, stdout=log, stderr=log, cwd=root)
                try:
                    for _ in range(100):
                        if p.poll() is not None:
                            log.seek(0)
                            raise AssertionError(log.read())
                        try:
                            with urllib.request.urlopen(base+'/healthz', timeout=.2) as r:
                                if r.status == 200:
                                    break
                        except OSError:
                            time.sleep(.1)
                    else:
                        raise AssertionError('server not ready')
                    yield
                finally:
                    if p.poll() is None:
                        p.terminate()
                        p.wait(timeout=15)

        def call(opener, path, data=None, headers=None):
            req = urllib.request.Request(
                base+path, data=data, headers=headers or {})
            with opener.open(req, timeout=5) as r:
                return r.read().decode(), r.headers

        def login():
            opener = urllib.request.build_opener(urllib.request.ProxyHandler(
                {}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            page, _ = call(opener, '/login')
            csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
            page, _ = call(opener, '/login', urllib.parse.urlencode(
                {'username': 'admin', 'password': password, 'csrf': csrf}).encode())
            assert 'Overview' in page
            return opener, re.search(r'name="csrf" value="([^"]+)"', page)[1]
        with server(new):
            client, csrf = login()
            call(client, '/networks/create', urllib.parse.urlencode({'id': 'home', 'name': 'Home', 'csrf': csrf}).encode())
            jwks, _ = call(client, '/oidc/jwks')
            discovery, _ = call(client, '/.well-known/openid-configuration')
            page, _ = call(
                client, '/invites', urllib.parse.urlencode({'network': 'home', 'csrf': csrf}).encode())
            token = re.search(r'<code\s+class="secret">([^<]+)</code>', page)[1]
            pub = base64.b64encode(bytes(range(1, 33))).decode()
            node, _ = call(client, '/api/v1/join', json.dumps({'Name': 'upgrade-fixture', 'PublicKey': pub, 'Endpoint': ''}).encode(), {
                           'Authorization': 'Bearer '+token, 'Content-Type': 'application/json'})
            node = json.loads(node)
            auth = {'Authorization': 'Bearer '+node['Token']}
            config, _ = call(client, '/api/v1/nodes/' +
                             node['ID']+'/config', headers=auth)

        def snapshot(tables):
            with contextlib.closing(sqlite3.connect(root/'state.sqlite3')) as db:
                assert db.execute('SELECT version FROM tunnelbun_schema').fetchall() == [(5,)], 'unexpected controller schema version'
                assert db.execute("SELECT name FROM sqlite_master WHERE name='registries'").fetchall() == []
                return {table: db.execute(f'SELECT * FROM {table} ORDER BY 1').fetchall() for table in tables}
        network_tables = ('networks', 'devices')
        identity_tables = ('users', 'signing_keys', 'groups', 'group_memberships', 'mfa_credentials', 'recovery_codes')
        state, identity = snapshot(network_tables), snapshot(identity_tables)
        env.pop('BOOTSTRAP_PASSWORD_FILE')
        with server(new):
            client, csrf = login()
            assert json.loads(call(client, '/oidc/jwks')
                              [0]) == json.loads(jwks)
            assert json.loads(
                call(client, '/.well-known/openid-configuration')[0]) == json.loads(discovery)
            updated, _ = call(client, '/api/v1/nodes/' +
                              node['ID']+'/config', headers=auth)
            a, b = json.loads(config), json.loads(updated)
            a.pop('ControllerVersion')
            b.pop('ControllerVersion')
            assert a == b, 'device configuration changed'
            for path in ('/', '/login', '/networks', '/devices', '/identity', '/onboarding', '/connect', '/docs', '/automation', '/access-policy', '/dns', '/clusters', '/relay', '/rtc'):
                page, headers = call(client, path)
                assert 'Tunnelbun' in page, path
                assert headers.get('X-Robots-Tag') == 'noindex, nofollow', path
            for path in ('/brand/bun-icon.svg', '/brand/favicon.svg', '/style.css'):
                _, headers = call(client, path)
                assert headers.get('ETag'), path
        assert snapshot(identity_tables) == identity, 'identity rows changed on restart'
        assert snapshot(network_tables) == state, 'network/device rows changed on restart'
        marker = json.loads((root/'state.sqlite3.relational-installation').read_text())
        assert marker['version'] == 1 and marker['driver'] == 'sqlite' and marker['instance']
        # Offline rotation is a real command; old key remains discoverable.
        result = subprocess.run([str(new), 'rotate-oidc-key', '--confirm'],
                                env=env, cwd=root, capture_output=True, text=True, timeout=15)
        assert result.returncode == 0, result.stderr
        with server(new):
            keys = json.loads(call(urllib.request.build_opener(
                urllib.request.ProxyHandler({})), '/oidc/jwks')[0])['keys']
            prior = json.loads(jwks)['keys'][0]
            assert len(
                keys) == 2 and keys[1] == prior and keys[0]['kid'] != prior['kid']
            login()
        # Even if a bootstrap password is supplied, missing state must not be recreated.
        env['BOOTSTRAP_PASSWORD_FILE'] = str(pw)
        (root/'state.sqlite3').unlink()
        result = subprocess.run(
            [str(new)], env=env, cwd=root, capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and 'relational SQLite database missing' in result.stderr, result.stderr
        assert not (root/'state.sqlite3').exists()
    print('Real-process SQLite restart: login, JWKS/issuer, device token/config, branded routes, key rotation and database-loss refusal passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--new', type=Path, default=Path('bin/tunnelbun'))
    args = parser.parse_args()
    exercise(args.new.resolve())
