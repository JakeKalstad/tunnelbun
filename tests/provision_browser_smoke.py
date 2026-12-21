#!/usr/bin/env python3
"""Exercise native HTML setup submission in a disposable local assistant.

Requires Playwright and a working Chromium executable. Never invokes the
provisioning worker, Docker, Kubernetes, or the controller.
"""
import argparse
import importlib.util
from http.server import ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
from unittest.mock import patch
from playwright.sync_api import sync_playwright


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--chromium', default=None,
                   help='Path to Chromium; omit to use Playwright-managed Chromium')
    args = p.parse_args()
    spec = importlib.util.spec_from_file_location(
        'provision_local', Path(__file__).resolve().parents[1] / 'deploy/provision-local.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    with tempfile.TemporaryDirectory() as directory:
        app = m.Provisioner(Path(directory), 'gpu')
        server = ThreadingHTTPServer(('127.0.0.1', 0), m.BaseHTTPRequestHandler)
        host = '127.0.0.1:' + str(server.server_port)
        base = 'http://' + host
        server.RequestHandlerClass = app.handler(host)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch.object(app, 'discover', return_value={'gpu':None,'contexts':None,'profiles':None}), sync_playwright() as pw:
                launch = {'headless':True}
                if args.chromium:
                    launch['executable_path'] = args.chromium
                browser = pw.chromium.launch(**launch)
                try:
                    context = browser.new_context(java_script_enabled=False)
                    page = context.new_page()
                    key = app.bootstrap
                    response = page.goto(base+'/authorize?key='+key)
                    assert response.status == 200
                    assert key not in page.url
                    assert response.headers['referrer-policy'] == 'same-origin'
                    # A real native form submission, never an API request that
                    # manually sets Origin and therefore masks browser behavior.
                    with page.expect_response(lambda r: r.request.method == 'POST') as posted:
                        page.get_by_role('button', name='Lock local assistant').click()
                    assert posted.value.status == 303, posted.value.status
                    assert posted.value.request.all_headers()['origin'] == base
                    assert page.get_by_role('heading', name='Authorise this browser').is_visible()
                    assert app.session is None
                    assert app.job['status'] == 'idle'
                    print('Native browser authorisation and form submission passed.')
                finally:
                    browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == '__main__':
    main()
