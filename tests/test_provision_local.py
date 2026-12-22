import importlib.util
from pathlib import Path
import tempfile
import json
import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace
import threading
import http.client
from http.server import ThreadingHTTPServer
from urllib.parse import urlencode

spec = importlib.util.spec_from_file_location('provision_local', Path(__file__).resolve().parents[1]/'deploy/provision-local.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)/'state'
        self.app = m.Provisioner(self.path)
    def tearDown(self):
        self.tmp.cleanup()
    def test_checkpoint_allowlist(self):
        self.app.job = {'action':'prepare','status':'failed','stages':{'prepare':'secret','verify':'succeeded'},'token':'secret','output':'secret'}
        self.app.save()
        self.assertNotIn('secret',self.app.path.read_text())
        self.assertEqual(m.Provisioner(self.path).job['stages'],{'prepare':'failed','verify':'succeeded'})

    def test_restore_scrubs_invalid_status(self):
        self.app.path.write_text('{"action":"prepare","status":"secret","stages":[],"output":"secret"}')
        self.app.path.chmod(0o600)
        restored = m.Provisioner(self.path)
        self.assertEqual(restored.job['status'],'interrupted')
        self.assertNotIn('secret',self.app.path.read_text())

    def test_checkpoint_symlink_rejected(self):
        target = Path(self.tmp.name)/'outside'
        target.write_text('untouched')
        self.app.path.symlink_to(target)
        with self.assertRaises(RuntimeError):
            m.Provisioner(self.path)
        self.assertEqual(target.read_text(),'untouched')

    def test_allowlist_and_busy(self):
        self.assertFalse(self.app.request('shell'))
        self.assertTrue(self.app.request('prepare'))
        self.assertFalse(self.app.request('create'))
    def test_interrupted(self):
        self.app.request('create')
        self.assertEqual(m.Provisioner(self.path).job['status'],'interrupted')
    def test_authorisation_consumed_and_expired(self):
        key = self.app.bootstrap
        self.assertFalse(self.app.authorized(None))
        session = self.app.claim(key)
        self.assertIsNotNone(session)
        self.assertIsNone(self.app.claim(key))
        self.assertTrue(self.app.authorized('tb_local='+session))
        self.app.session_deadline -= m.SESSION_TTL + 1
        self.assertFalse(self.app.authorized('tb_local='+session))
        self.app.revoke()
        self.assertFalse(self.app.authorized('tb_local='+session))

    def test_approved_fixed_worker(self):
        self.assertTrue(self.app.request('prepare'))
        process = Mock(returncode=0)
        with patch('builtins.input',side_effect=AssertionError('prompt')), patch.object(m.subprocess,'Popen',return_value=process) as run:
            self.app.process()
            self.assertEqual(run.call_args.args[0],['/usr/bin/python3','-I',str(m.ROOT/'provision-worker.py')])
            self.assertEqual(json.loads(process.communicate.call_args.args[0])['action'],'prepare')
            self.assertTrue(run.call_args.kwargs['start_new_session'])
        self.assertEqual(self.app.job['status'],'succeeded')

    def test_terminal_preflight_is_memory_only_and_scoped_to_create(self):
        self.app.bpf_preflight = {"hardened": False, "checked_at": 123}
        self.assertTrue(self.app.request('create'))
        self.assertEqual(self.app.payload['bpf_preflight'],self.app.bpf_preflight)
        self.assertNotIn('bpf_preflight',self.app.path.read_text())
        with patch.object(m.subprocess,'Popen',return_value=Mock(returncode=15)):
            self.app.process()
        self.assertEqual(self.app.result,15)
        self.assertTrue(self.app.request('prepare'))
        self.assertNotIn('bpf_preflight',self.app.payload)

    def test_secure_legacy_config_parent(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path,'home',return_value=Path(tmp)):
            parent = Path(tmp)/'.config/tunnelbun'
            parent.mkdir(parents=True)
            parent.chmod(0o775)
            self.assertEqual(m.private_provisioning_directory(), parent/'provisioning')
            self.assertEqual(parent.stat().st_mode & 0o777,0o700)
            parent.rmdir()
            self.assertEqual(m.private_provisioning_directory(), parent/'provisioning')
            self.assertEqual(parent.stat().st_mode & 0o777,0o700)
            parent.rmdir()
            dest = Path(tmp)/'outside'
            dest.mkdir()
            parent.symlink_to(dest)
            with self.assertRaises(OSError):
                m.private_provisioning_directory()

    def test_stage_history(self):
        self.app.request('prepare')
        with patch.object(m.subprocess,'Popen',return_value=Mock(returncode=0)):
            self.app.process()
        self.app.request('verify')
        restored = m.Provisioner(self.path)
        self.assertEqual(restored.job['stages']['prepare'],'succeeded')
        self.assertEqual(restored.job['stages']['verify'],'interrupted')

    def test_existing_cluster_uses_discovered_context_and_private_stdin(self):
        coords = ('a'*43, 'https://controller.local')
        token = 'b'*43
        self.assertTrue(self.app.request('connect-cluster', coords, 'kind-dev', True, token, '/trusted/ca.crt'))
        process = Mock(returncode=0)
        with patch('builtins.input',side_effect=AssertionError('prompt')), patch.object(m,'inventory', return_value={'contexts':['kind-dev']}), patch.object(m.subprocess,'Popen',return_value=process) as run:
            self.app.process()
            args = str(run.call_args)
            for secret in (token,'kind-dev',coords[1],'/trusted/ca.crt'):
                self.assertNotIn(secret,args)
                self.assertNotIn(secret,self.app.path.read_text())
            payload = json.loads(process.communicate.call_args.args[0])
            self.assertEqual(payload['token'],token)
            self.assertEqual(payload['context'],'kind-dev')
            self.assertTrue(payload['gpu'])
        self.assertIsNone(self.app.payload)
        self.assertEqual(self.app.job['status'],'succeeded')

    def test_removed_context_refused_after_approval(self):
        self.app.request('connect-cluster', ('a'*43, 'https://controller.local'), 'kind-dev')
        with patch.object(m,'inventory',return_value={'contexts':[]}), patch.object(m.subprocess,'Popen') as run:
            self.app.process()
            run.assert_not_called()
        self.assertEqual(self.app.job['status'],'failed')

    def test_cluster_mode_discovery_and_post_validation(self):
        host = '127.0.0.1:8765'
        cookie = 'tb_local='+self.app.claim(self.app.bootstrap)
        coords = {'connector':'a'*43,'controller':'https://controller.local','mode':'cluster'}
        server = ThreadingHTTPServer(('127.0.0.1',0), self.app.handler(host))
        t = threading.Thread(target=server.serve_forever, daemon=True); t.start()
        try:
            def request(method, path, form=None):
                c = http.client.HTTPConnection('127.0.0.1', server.server_port)
                c.request(method, path, None if form is None else urlencode(form),
                          {'Host':host,'Cookie':cookie,'Origin':'http://'+host,'Content-Type':'application/x-www-form-urlencoded'})
                r = c.getresponse(); answer = (r.status, r.read().decode(), r.getheader('Location')); c.close()
                return answer
            with patch.object(self.app, 'discover', return_value={'gpu':None,'contexts':['kind-dev','<unsafe>'],'profiles':None}):
                status, body, _ = request('GET', '/?'+urlencode(coords))
                self.assertEqual(status, 200)
                self.assertIn('name="context"',body)
                self.assertIn('kind-dev',body)
                self.assertIn('&lt;unsafe&gt;', body)
                self.assertNotIn('<unsafe>', body)
                self.assertIn('name="gpu"',body)
                self.assertNotIn('name="gpu" value="1" checked',body)
                ai_status, ai_body, _ = request('GET', '/?'+urlencode(dict(coords, mode='ai-cluster')))
                self.assertEqual(ai_status, 200)
                self.assertIn('name="gpu" value="1" checked', ai_body)
                self.assertIn('<option value="" disabled selected>', body)
                self.assertNotIn('__tb_resume__', body)
                self.assertEqual(request('POST', '/', dict(coords, csrf=self.app.token, action='connect-cluster', context='__tb_resume__', token='b'*43))[0], 400)
                form = dict(coords, csrf=self.app.token, action='connect-cluster', context='missing')
                self.assertEqual(request('POST', '/', form)[0], 400)
                form['context'] = 'kind-dev'
                self.assertEqual(request('POST', '/', dict(form, token='b'*43, bpf_preflight='{"hardened":false,"checked_at":1}'))[0], 403)
                self.assertEqual(request('POST', '/', dict(form, mode='gpu'))[0], 400)
                self.assertEqual(request('POST', '/', dict(form, gpu='1'))[0], 400)
                status, _, location = request('POST', '/', dict(form, gpu='1', token='b'*43))
                self.assertEqual(status, 303)
                self.assertIn('mode=cluster', location)
                self.assertNotIn('kind-dev', location)
                self.assertEqual(self.app.payload['context'], 'kind-dev')
        finally:
            server.shutdown(); server.server_close(); t.join()

    def test_connection_completion_is_not_reused_across_registrations(self):
        job = {'action':'connect', 'status':'succeeded', 'stages':{'connect':'succeeded','prepare':'succeeded'}}
        scope = ('a'*43, 'https://controller.local')
        self.assertEqual(m.visible_job(job,scope,scope)['status'],'succeeded')
        other = m.visible_job(job,scope,('b'*43,'https://controller.local'))
        self.assertEqual(other['status'],'idle')
        self.assertNotIn('connect',other['stages'])
        self.assertEqual(other['stages']['prepare'],'succeeded')

    def test_connect_invalid_origin(self):
        self.assertFalse(self.app.request('connect',('a'*43,'http://controller.local')))
        self.assertFalse(self.app.request('connect'))

    def test_http_guards(self):
        host='127.0.0.1:8765'
        server=ThreadingHTTPServer(('127.0.0.1',0), self.app.handler(host))
        t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
        try:
            def request(method='POST', path='/', origin='http://'+host, csrf=None, action='prepare', hostname=host, cookie=''):
                c=http.client.HTTPConnection('127.0.0.1',server.server_port)
                form=urlencode({'csrf':csrf or self.app.token,'action':action,'mode':'gpu'}) if method=='POST' else None
                c.request(method,path,form,{'Host':hostname,'Cookie':cookie,'Origin':origin,'Content-Type':'application/x-www-form-urlencoded'})
                r=c.getresponse(); result=(r.status,r.getheader('Set-Cookie'),r.getheader('Location')); r.read(); c.close(); return result
            with patch.object(self.app,'discover') as discover:
                self.assertEqual(request('GET')[0],403)
                self.assertEqual(request()[0],403)
                discover.assert_not_called()
            url='/authorize?key='+self.app.bootstrap
            status,cookie,location=request('GET',url)
            self.assertEqual(status,303)
            self.assertNotIn('key',location)
            self.assertIn('HttpOnly',cookie)
            cookie=cookie.split(';')[0]
            self.assertEqual(request('GET',url)[0],403)
            self.assertEqual(request(origin='https://evil.test',cookie=cookie)[0],403)
            self.assertEqual(request(csrf='bad',cookie=cookie)[0],403)
            self.assertEqual(request(hostname='evil.test',cookie=cookie)[0],403)
            self.assertEqual(request(action='shell',cookie=cookie)[0],400)
            with patch.object(self.app,'discover',return_value={'local_gpu_absent':False,'gpu':None,'contexts':None,'profiles':None,'current':None}):
                self.assertEqual(request(cookie=cookie)[0],303)
            self.assertEqual(request(action='lock',cookie=cookie)[0],303)
            self.assertEqual(request(cookie=cookie)[0],403)
        finally:
            server.shutdown(); server.server_close(); t.join()

    def test_native_form_referrer_policy_and_recovery(self):
        # No-referrer on an HTML form document causes native browser POSTs
        # to use Origin: null, which our strict origin check must reject.
        # The bootstrap redirect must still withhold the one-use secret URL.
        server=ThreadingHTTPServer(('127.0.0.1',0),self.app.handler('unused'))
        host='127.0.0.1:'+str(server.server_port)
        server.RequestHandlerClass=self.app.handler(host)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            def request(method,path,headers=None,form=None):
                c=http.client.HTTPConnection('127.0.0.1',server.server_port)
                c.request(method,path,urlencode(form) if form is not None else None,headers or {})
                r=c.getresponse()
                result=(r.status,dict(r.getheaders()),r.read().decode())
                c.close()
                return result
            key=self.app.bootstrap
            status,headers,_=request('GET','/authorize?key='+key)
            self.assertEqual(status,303)
            self.assertEqual(headers['Referrer-Policy'],'no-referrer')
            self.assertNotIn(key,headers['Location'])
            cookie=headers['Set-Cookie'].split(';')[0]
            with patch.object(self.app,'discover',return_value={'local_gpu_absent':False,'gpu':None,'contexts':None,'profiles':None}):
                status,headers,body=request('GET','/?mode=gpu',{'Cookie':cookie})
                self.assertEqual(status,200)
                self.assertEqual(headers['Referrer-Policy'],'same-origin')
                self.assertNotIn(key,body)
                self.assertEqual(headers['Cache-Control'],'no-store')
                post={'Cookie':cookie,'Content-Type':'application/x-www-form-urlencoded'}
                form={'csrf':self.app.token,'action':'prepare','mode':'gpu'}
                for origin in (None,'null','https://other.example'):
                    h=dict(post)
                    if origin is not None:
                        h['Origin']=origin
                    status,headers,body=request('POST','/',h,form)
                    self.assertEqual(status,403)
                    self.assertIn('Setup request not accepted',body)
                    self.assertIn('No changes were made',body)
                    self.assertEqual(self.app.job['status'],'idle')
                post['Origin']='http://'+host
                status,_,body=request('POST','/',post,dict(form,csrf='stale'))
                self.assertEqual(status,403)
                self.assertIn('out of date',body)
                self.assertEqual(self.app.job['status'],'idle')
                status,_,_=request('POST','/',post,form)
                self.assertEqual(status,303)
                self.assertEqual(self.app.job['status'],'pending')
                self.app.session_deadline=0
                status,_,body=request('POST','/',post,form)
                self.assertEqual(status,403)
                self.assertIn('Authorise this browser',body)
        finally:
            server.shutdown(); server.server_close(); thread.join()

    def test_local_stylesheet_security(self):
        host = '127.0.0.1:8765'
        server = ThreadingHTTPServer(('127.0.0.1', 0), self.app.handler(host))
        t = threading.Thread(target=server.serve_forever, daemon=True); t.start()
        try:
            c = http.client.HTTPConnection('127.0.0.1', server.server_port)
            c.request('GET', '/style.css', headers={'Host': host})
            r = c.getresponse()
            self.assertEqual(r.status, 200)
            self.assertIn('text/css', r.getheader('Content-Type'))
            self.assertEqual(r.getheader('Cache-Control'), 'no-store')
            self.assertIn("style-src 'self'", r.getheader('Content-Security-Policy'))
            self.assertIn(b':focus-visible', r.read())
            c.close()
        finally:
            server.shutdown(); server.server_close(); t.join()

    def test_inventory_discovery(self):
        results = [SimpleNamespace(returncode=0, stdout='RTX 3070, 8192\n'), SimpleNamespace(returncode=0, stdout='kind-dev\n'), SimpleNamespace(returncode=0, stdout='{"valid":[{"Name":"tunnelbun-gpu"}]}'), SimpleNamespace(returncode=0, stdout='kind-dev\n')]
        with patch.object(m.subprocess,'run',side_effect=results):
            self.assertEqual(m.inventory(), {'local_gpu_absent':False,'gpu':['RTX 3070, 8192'], 'contexts':['kind-dev'], 'profiles':['tunnelbun-gpu'], 'current':'kind-dev'})
    def test_inventory_missing_tools(self):
        with patch.object(m.subprocess,'run',side_effect=FileNotFoundError):
            self.assertEqual(m.inventory(), {'local_gpu_absent':False,'gpu':None,'contexts':None,'profiles':None,'current':None})
    def test_invalid_profiles_are_discovered(self):
        results = [SimpleNamespace(returncode=0, stdout=''), SimpleNamespace(returncode=0, stdout=''), SimpleNamespace(returncode=0, stdout='{"valid":null,"Invalid":[{"Name":"tunnelbun-gpu"}]}'), SimpleNamespace(returncode=1, stdout='')]
        with patch.object(m.subprocess,'run',side_effect=results):
            self.assertEqual(m.inventory()['profiles'], ['tunnelbun-gpu'])

    def test_inventory_cache(self):
        with patch.object(m,'inventory',return_value={'gpu':None}) as discover:
            self.assertEqual(self.app.discover(),self.app.discover())
            discover.assert_called_once()
            self.app.inventory_time -= 16
            self.app.discover()
            self.assertEqual(discover.call_count,2)

    def test_registration_link_read_only(self):
        cookie='tb_local='+self.app.claim(self.app.bootstrap)
        host = '127.0.0.1:8765'
        server = ThreadingHTTPServer(('127.0.0.1',0),self.app.handler(host))
        t = threading.Thread(target=server.serve_forever,daemon=True); t.start()
        try:
            def get(query):
                c = http.client.HTTPConnection('127.0.0.1',server.server_port)
                c.request('GET','/?'+urlencode(query),headers={'Host':host,'Cookie':cookie})
                r = c.getresponse(); result = (r.status,r.read().decode()); c.close(); return result
            with patch.object(self.app,'discover',return_value={'local_gpu_absent':False,'gpu':None,'contexts':None,'profiles':None}):
                status, body = get({'connector':'a'*43,'controller':'https://controller.local:8443'})
                self.assertEqual(status,200)
                self.assertIn('value="https://controller.local:8443"',body)
                self.assertEqual(self.app.job['status'],'idle')
                self.assertEqual(get({'connector':'a'*43,'controller':'https://user@controller.local'})[0],400)
                self.assertEqual(get({'connector':'a'*43,'controller':'https://controller.local','token':'secret'})[0],400)
        finally:
            server.shutdown(); server.server_close(); t.join()

    def test_gpu_launch_handoff_direct_and_private(self):
        coords = ('a'*43, 'https://controller.local:8443')
        token = 'b'*43
        home = Path(self.tmp.name)/'home'
        kube = home/'.kube'
        kube.mkdir(parents=True)
        (kube/'tunnelbun-tunnelbun-gpu.config').touch()
        app = m.Provisioner(Path(self.tmp.name)/'paired', 'gpu', coords, token)
        server = ThreadingHTTPServer(('127.0.0.1',0), app.handler('127.0.0.1:8765'))
        thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        host = '127.0.0.1:8765'
        def request(method, path, form=None, cookie='', origin='http://'+host):
            c = http.client.HTTPConnection('127.0.0.1',server.server_port)
            c.request(method,path,None if form is None else urlencode(form),
                      {'Host':host,'Cookie':cookie,'Origin':origin,'Content-Type':'application/x-www-form-urlencoded'})
            r=c.getresponse(); result=(r.status,dict(r.getheaders()),r.read().decode());c.close();return result
        try:
            with patch.object(m.Path,'home',return_value=home), patch.object(app,'discover',return_value={'gpu':['GPU'],'contexts':['tunnelbun-gpu'],'profiles':['tunnelbun-gpu']}):
                code, headers, _ = request('GET','/authorize?key='+app.bootstrap)
                self.assertEqual(code,303)
                loc=headers['Location']; cookie=headers['Set-Cookie'].split(';')[0]
                self.assertIn(coords[0],loc)
                self.assertIn('mode=gpu',loc)
                self.assertNotIn(token,loc)
                code,_,body=request('GET',loc,cookie=cookie)
                self.assertEqual(code,200)
                self.assertIn('Registration token supplied privately',body)
                self.assertIn('value="'+coords[1]+'"',body)
                self.assertNotIn(token,body)
                self.assertNotIn('name="token"',body)
                other = '/?'+urlencode({'mode':'gpu','connector':'c'*43,'controller':coords[1]})
                code,_,body=request('GET',other,cookie=cookie)
                self.assertEqual(code,200)
                self.assertIn('name="token"',body)
                self.assertNotIn('supplied privately',body)
                form={'connector':coords[0],'controller':coords[1],'mode':'gpu','action':'connect','csrf':app.token,'ca':'/trusted/ca.crt'}
                self.assertEqual(request('POST','/',dict(form,connector='c'*43),cookie)[0],400)
                self.assertEqual(request('POST','/',form,cookie,origin='https://evil.test')[0],403)
                self.assertEqual(request('POST','/',form,cookie)[0],303)
                self.assertEqual(app.payload['token'],token)
                code,_,body=request('GET',loc,cookie=cookie)
                self.assertIn('http-equiv="refresh"',body)
                self.assertNotIn(token,body)
                self.assertNotIn(token,app.path.read_text())
                process=Mock(returncode=0)
                with patch.object(m.subprocess,'Popen',return_value=process) as run:
                    app.process()
                    self.assertNotIn(token,str(run.call_args))
                    self.assertEqual(json.loads(process.communicate.call_args.args[0])['token'],token)
                self.assertEqual(app.registration_token,'')
                code,_,body=request('GET',loc,cookie=cookie)
                self.assertIn('Check connection and continue',body)
                self.assertNotIn('http-equiv="refresh"',body)
                self.assertNotIn(token,app.path.read_text())
        finally:
            server.shutdown(); server.server_close(); thread.join()

    def test_bare_launch_points_back_to_registration(self):
        host='127.0.0.1:8765'
        cookie='tb_local='+self.app.claim(self.app.bootstrap)
        server=ThreadingHTTPServer(('127.0.0.1',0),self.app.handler(host))
        thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        try:
            c=http.client.HTTPConnection('127.0.0.1',server.server_port)
            c.request('GET','/?mode=gpu',headers={'Host':host,'Cookie':cookie})
            r=c.getresponse(); body=r.read().decode(); c.close()
            self.assertEqual(r.status,200)
            self.assertIn('Choose your Tunnelbun registration',body)
            self.assertNotIn('Approve and connect',body)
        finally:
            server.shutdown(); server.server_close(); thread.join()

class RecommendationTests(unittest.TestCase):
    def test_new_workspace(self):
        job = {'status':'idle','stages':{}}
        self.assertEqual(m.recommended_step(job,False,False)[0],'create')
        job['stages']['prepare']='succeeded'
        self.assertEqual(m.recommended_step(job,False,False)[0],'create')
    def test_existing_workspace(self):
        job = {'status':'idle','stages':{}}
        self.assertIsNone(m.recommended_step(job,True,False)[0])
        self.assertEqual(m.recommended_step(job,True,True)[0],'connect')
        job['stages']['verify']='succeeded'
        self.assertEqual(m.recommended_step(job,True,True)[0],'connect')
    def test_busy(self):
        self.assertIsNone(m.recommended_step({'status':'running'},False,False)[0])

class WorkspaceTests(unittest.TestCase):
    def test_context_without_config_blocks_create_and_connect(self):
        with tempfile.TemporaryDirectory() as d:
            existing, ready = m.workspace_state({'contexts':['tunnelbun-gpu'], 'profiles':None}, Path(d)/'config')
            self.assertTrue(existing)
            self.assertFalse(ready)
            for action in ('create','verify','connect'):
                self.assertFalse(m.action_allowed(action,existing,ready))

    def test_ready_workspace_allows_verify_and_connect(self):
        with tempfile.TemporaryDirectory() as d:
            config = Path(d)/'config'
            config.touch()
            existing, ready = m.workspace_state({},config)
            self.assertTrue(m.action_allowed('verify',existing,ready))
            self.assertTrue(m.action_allowed('connect',existing,ready))
            self.assertFalse(m.action_allowed('create',existing,ready))

    def test_symlink_is_not_ready(self):
        with tempfile.TemporaryDirectory() as d:
            config = Path(d)/'config'
            target = Path(d)/'other'
            target.touch()
            config.symlink_to(target)
            self.assertEqual(m.workspace_state({},config),(True,False))

class RecoveryTests(unittest.TestCase):
    def test_recovery_requires_existing_context_and_missing_file(self):
        with tempfile.TemporaryDirectory() as d:
            config = Path(d)/'config'
            discovered = {'contexts':['tunnelbun-gpu']}
            self.assertTrue(m.can_recover(discovered, config))
            self.assertTrue(m.action_allowed('recover', True, False, True))
            self.assertEqual(m.recommended_step({'status':'idle'}, True, False, True)[0], 'recover')
            config.touch()
            self.assertFalse(m.can_recover(discovered, config))
            self.assertTrue(m.action_allowed('recover', True, True, False))
    def test_profile_alone_does_not_authorize_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(m.can_recover({'profiles':['tunnelbun-gpu']}, Path(d)/'config'))
