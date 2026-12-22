#!/usr/bin/env python3
"""Optional browser smoke test against a disposable local Tunnelbun instance.
Requires playwright and Chromium; no JS enabled. Never run against production.
"""
import argparse
from pathlib import Path
from playwright.sync_api import sync_playwright

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--base', default='http://127.0.0.1:18765')
p.add_argument('--password', required=True,
               help='Path to disposable bootstrap password file')
p.add_argument('--chromium', default=None)
p.add_argument('--screenshots', type=Path)
a = p.parse_args()
with sync_playwright() as pw:
    launch = {'args': ['--no-sandbox'], 'headless': True}
    if a.chromium:
        launch['executable_path'] = a.chromium
    browser = pw.chromium.launch(**launch)
    context = browser.new_context(java_script_enabled=False, viewport={
                                  'width': 1440, 'height': 1000}, color_scheme='light')
    page = context.new_page()
    errors = []
    page.on('pageerror', lambda err: errors.append(str(err)))

    def visit(path):
        response = page.goto(a.base+path, wait_until='load')
        assert response.status == 200, (path, response.status)
        assert page.locator('h1').count() == 1, path
        assert page.locator('script:not([src="/copy-command.js"])').count() == 0, path
        assert page.evaluate(
            'document.documentElement.scrollWidth <= innerWidth+1'), (path, 'horizontal page overflow')

    def shot(name):
        if a.screenshots:
            a.screenshots.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(a.screenshots/name), full_page=False)
    visit('/login')
    page.get_by_label('Username').fill('admin')
    page.get_by_label('Password').fill(Path(a.password).read_text().strip())
    page.get_by_role('button', name='Sign in').click()
    page.wait_for_url(a.base+'/')
    assert page.get_by_role('heading', name='Overview').is_visible()
    shot('overview.png')
    page.locator('.sidebar').get_by_role('link', name='Security', exact=True).click()
    assert page.get_by_role('heading', name='Account security').is_visible()
    assert page.locator('.sidebar a[aria-current=page]').inner_text() == 'Security'
    assert page.get_by_text('Not enabled', exact=True).is_visible()
    page.get_by_label('Current password').fill(Path(a.password).read_text().strip())
    page.get_by_role('button', name='Set up authenticator').click()
    assert page.get_by_text('Setup in progress', exact=True).is_visible()
    assert page.get_by_label('Authenticator code').is_visible()
    page.get_by_role('link', name='Back to security').click()
    shot('security.png')
    visit('/networks')
    page.get_by_text('Create a network', exact=True).click()
    page.get_by_label('Network ID').fill('browser-office')
    page.get_by_label('Display name').fill('Browser office')
    page.get_by_role('button', name='Create network', exact=True).click()
    page.wait_for_url('**/networks/browser-office?saved=network')
    assert page.get_by_text('Network changes saved.').is_visible()
    shot('network.png')
    page.get_by_text('Manage access group').click()
    assert page.get_by_label(
        'Name', exact=True).input_value() == 'tunnelbun-browser-office'
    page.get_by_role('button', name='Create group').click()
    assert page.get_by_text('Identity changes saved.').is_visible()
    visit('/onboarding?network=browser-office')
    assert '/connect?network=browser-office' in page.get_by_label(
        'Shareable link').input_value()
    page.get_by_label('Restrict to username (optional)').fill('browser-user')
    page.get_by_role('button', name='Create invitation', exact=True).click()
    invite_url = page.get_by_label('Shareable link').input_value()
    invite_context = browser.new_context(java_script_enabled=False, viewport={
                                         'width': 360, 'height': 820})
    invite_page = invite_context.new_page()
    response = invite_page.goto(invite_url)
    assert response.status == 200 and invite_page.get_by_role(
        'heading', name='Join Browser office').is_visible()
    invite_page.get_by_label('Password', exact=True).fill(
        'a-long-browser-test-password')
    invite_page.get_by_label('Confirm password').fill(
        'a-long-browser-test-password')
    invite_page.get_by_role('button', name='Create account & connect').click()
    invite_page.wait_for_url('**/connect?network=browser-office')
    assert invite_page.locator('script').count() == 0
    invite_context.close()
    for path in ['/devices', '/audit', '/identity', '/identity?tab=groups', '/identity?tab=clients', '/identity?tab=ldap', '/identity?tab=audit', '/account/security', '/my-devices', '/activate', '/connect', '/onboarding', '/docs', '/docs/onboarding', '/networks/browser-office/setup', '/docs/chromecast', '/docs/private-ai', '/docs/troubleshoot', '/clusters', '/rtc']:
        visit(path)
    visit('/docs')
    shot('documentation.png')
    page.get_by_label('Find a guide').fill('Android')
    page.get_by_role('button', name='Search').click()
    assert page.locator('.doc-links').get_by_role('link',
                                                  name='Connect a device', exact=True).count() == 1
    visit('/docs/connect')
    visit('/docs/private-ai')
    assert page.get_by_role('navigation', name='On this page').is_visible()
    assert page.get_by_role('link', name='4. Use Pipkin').is_visible()
    assert page.locator('textarea.copy-command').count() > 0
    for width in (360, 768):
        page.set_viewport_size({'width': width, 'height': 820})
        for path in ['/', '/networks', '/networks/browser-office', '/devices', '/identity', '/identity?tab=ldap', '/account/security', '/connect', '/activate', '/onboarding', '/docs', '/docs/gateway', '/docs/onboarding', '/networks/browser-office/setup', '/docs/chromecast', '/docs/private-ai', '/docs/troubleshoot', '/clusters', '/rtc']:
            visit(path)
        if width == 360:
            visit('/account/security')
            page.locator('.mobile-menu summary').click()
            assert page.locator('.mobile-menu a[aria-current=page]').inner_text() == 'Security'
            page.locator('.mobile-menu summary').click()
            shot('mobile-security.png')
            visit('/connect')
            shot('mobile-connect.png')
    context.close()
    # check dark theme with the same test server, no credentials in screenshots
    dark = browser.new_context(java_script_enabled=False, color_scheme='dark', viewport={
                               'width': 1440, 'height': 1000})
    page = dark.new_page()
    visit('/docs')
    shot('documentation-dark.png')
    assert not errors, errors
    browser.close()
print('Browser smoke test passed (JavaScript disabled; desktop, tablet, mobile and dark theme).')
