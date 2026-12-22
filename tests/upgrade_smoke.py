#!/usr/bin/env python3
"""Disposable real-process upgrade and state-loss checks (no root or host changes).
Usage: python3 tests/upgrade_smoke.py --old /path/to/rc3/tunnelbun --new bin/tunnelbun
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
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def exercise(old, new):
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
        env = dict(os.environ, LOCAL_MODE='false', BASE_URL=base, LISTEN_ADDR=f'127.0.0.1:{port}', STATE_FILE=str(root/'state.json'), IDENTITY_FILE=str(
            root/'identity.json'), BOOTSTRAP_USER='admin', BOOTSTRAP_PASSWORD_FILE=str(pw), TLS_CERT_FILE='', TLS_KEY_FILE='', TURN_CONFIG_FILE='')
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
        with server(old):
            client, csrf = login()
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
        state = (root/'state.json').read_bytes()
        identity = (root/'identity.json').read_bytes()
        assert not (root/'state.json.initialized').exists()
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
        assert (
            root/'identity.json').read_bytes() == identity, 'identity file changed on upgrade'
        # Config fetch updates LastSeen; confirm stable network and device identity instead of bytes.
        prev, current = json.loads(state), json.loads(
            (root/'state.json').read_bytes())
        assert prev['Networks'] == current['Networks']
        for key in ('ID', 'Network', 'Name', 'PublicKey', 'TokenHash', 'IP', 'Owner'):
            assert prev['Nodes'][node['ID']
                                 ][key] == current['Nodes'][node['ID']][key], key
        assert json.loads(
            (root/'state.json.initialized').read_text()) == {'version': 1}
        # Even if a bootstrap password is supplied, missing state must not be recreated.
        env['BOOTSTRAP_PASSWORD_FILE'] = str(pw)
        (root/'identity.json').unlink()
        result = subprocess.run(
            [str(new)], env=env, cwd=root, capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and 'incomplete controller state' in result.stderr
        assert not (root/'identity.json').exists()
        (root/'state.json').unlink()
        result = subprocess.run(
            [str(new)], env=env, cwd=root, capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and 'incomplete controller state' in result.stderr
        assert not (root/'state.json').exists()
    print('Real-process RC3 → RC4 upgrade: login, JWKS/issuer, device token/config, branded routes and registry-loss refusal passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--old', type=Path, required=True)
    parser.add_argument('--new', type=Path, default=Path('bin/tunnelbun'))
    args = parser.parse_args()
    exercise(args.old.resolve(), args.new.resolve())
