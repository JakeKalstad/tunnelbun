#!/usr/bin/env python3
"""Optional real Chromium test against a disposable local controller (loopback HTTP or trusted HTTPS).
Requires playwright and Chromium. Uses fake media, not real cameras/microphones.
"""
import argparse
from pathlib import Path
from playwright.sync_api import sync_playwright
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--base', default='http://127.0.0.1:18765')
p.add_argument('--password', type=Path, required=True)
p.add_argument('--chromium', default='/usr/bin/chromium')
a = p.parse_args()
base = a.base.rstrip('/')
with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path=a.chromium, args=[
                           '--no-sandbox', '--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'])

    def login(page):
        page.get_by_label('Username').fill('admin')
        page.get_by_label('Password').fill(a.password.read_text().strip())
        page.get_by_role('button', name='Sign in').click()
    for media in (False, True):
        c1 = b.new_context(permissions=['camera', 'microphone'])
        c2 = b.new_context(permissions=['camera', 'microphone'])
        x = c1.new_page()
        y = c2.new_page()
        x.goto(base+'/login')
        login(x)
        x.wait_for_url(base+'/')
        x.goto(base+'/rtc')
        if x.locator('select[name=network] option').count() == 0:
            x.goto(base+'/start?goal=peer')
            x.get_by_label('Network name').fill('RTC smoke test')
            x.get_by_role('button', name='Create network & continue').click()
            x.goto(base+'/rtc')
        x.get_by_role('button', name='Create room').click()
        x.wait_for_url('**/rtc/*')
        room = x.url
        y.goto(room)
        login(y)
        y.wait_for_url(room)
        if media:
            for page in (x, y):
                page.locator('#rtc-audio').check()
                page.locator('#rtc-video').check()
        x.get_by_role('button', name='Join room').click()
        y.get_by_role('button', name='Join room').click()
        for page in (x, y):
            page.wait_for_function(
                "!document.getElementById('rtc-send').disabled", timeout=30000)
        for sender, receiver, message in ((x, y, 'hello from device one'), (y, x, 'reply from device two')):
            sender.locator('#rtc-text').fill(message)
            sender.locator('#rtc-send').click()
            receiver.get_by_text(
                'Peer: '+message, exact=True).wait_for(timeout=5000)
        if media:
            for page in (x, y):
                page.wait_for_function(
                    "document.querySelector('#rtc-remote').srcObject?.getTracks().length === 2", timeout=10000)
        x.get_by_role('button', name='Leave').click()
        y.get_by_text('Signaling (404)', exact=False).wait_for(timeout=10000)
        c1.close()
        c2.close()
    b.close()
print('Two-session WebRTC chat and fake media test passed')
