import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

spec=importlib.util.spec_from_file_location('remove_resource',Path(__file__).resolve().parents[1]/'deploy/remove-resource.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class RemovalTests(unittest.TestCase):
    def setUp(self):
        self.args=SimpleNamespace(kind='workspace',connector='A'*43,context='ctx',endpoint='https://localhost:8443',namespace='ai-test',name='',uid='')
        self.calls=[]
        self.obj={'metadata':{'uid':'uid','resourceVersion':'42','labels':{'tunnelbun.io/ai-managed':'true','tunnelbun.io/ai-retention':'zdr'}}}
    def run_cmd(self, cmd, **kw):
        self.calls.append((cmd,kw))
        if 'ai-kubeconfig.py' in cmd[1]: return '/tmp/config\n'
        if 'get' in cmd: return json.dumps(self.obj)
        return '{}'
    def test_workspace_preconditions(self):
        m.remove(self.args,self.run_cmd,lambda _: 'DELETE-ai-test')
        cmd,kw=self.calls[-1]
        self.assertIn('/api/v1/namespaces/ai-test',cmd)
        self.assertEqual(json.loads(kw['input'])['preconditions'],{'uid':'uid','resourceVersion':'42'})
    def test_cancel(self):
        with self.assertRaises(ValueError): m.remove(self.args,self.run_cmd,lambda _: 'no')
        self.assertFalse(any('delete' in c for c,_ in self.calls))
    def test_unmanaged(self):
        self.obj['metadata']['labels']={}
        with self.assertRaises(ValueError): m.remove(self.args,self.run_cmd,lambda _: 'DELETE-ai-test')
        self.assertFalse(any('delete' in c for c,_ in self.calls))
    def test_reserved(self):
        self.args.namespace='kube-system'
        with self.assertRaises(ValueError): m.remove(self.args,self.run_cmd)
        self.assertEqual(self.calls,[])
    def test_application_wrong_uid(self):
        self.args.kind='application';self.args.namespace='tb-test';self.args.name='db';self.args.uid='wrong'
        self.obj['metadata'].update(namespace='tb-test',name='tb-db',labels={'app.kubernetes.io/managed-by':'tunnelbun','tunnelbun.io/connector':m.hashlib.sha256(self.args.connector.encode()).hexdigest()[:32],'tunnelbun.io/application':'db'})
        with self.assertRaises(ValueError): m.remove(self.args,self.run_cmd)
        self.assertFalse(any('delete' in c for c,_ in self.calls))
    def test_application_retains_storage(self):
        self.args.kind='application';self.args.namespace='tb-test';self.args.name='db';self.args.uid='uid'
        self.obj['metadata'].update(namespace='tb-test',name='tb-db',labels={'app.kubernetes.io/managed-by':'tunnelbun','tunnelbun.io/connector':m.hashlib.sha256(self.args.connector.encode()).hexdigest()[:32],'tunnelbun.io/application':'db'})
        m.remove(self.args,self.run_cmd,lambda _: 'DELETE-db')
        paths=[c[c.index('--raw')+1] for c,_ in self.calls if 'delete' in c]
        self.assertEqual(paths,['/api/v1/namespaces/tb-test/services/tb-db','/apis/apps/v1/namespaces/tb-test/deployments/tb-db'])

    def test_absent_workspace_is_idempotent(self):
        def run(cmd, **kw):
            if 'ai-kubeconfig.py' in cmd[1]: return '/tmp/config'
            self.calls.append((cmd,kw))
            return ''
        m.remove(self.args,run,lambda _: self.fail('Unexpected confirmation'))
        self.assertFalse(any('delete' in c for c,_ in self.calls))

    def test_binding_failure_blocks_delete(self):
        def reject(*_): raise ValueError('wrong connector')
        with self.assertRaisesRegex(ValueError,'wrong connector'):
            m.remove(self.args,self.run_cmd,lambda _: 'DELETE-ai-test',verify_binding=reject)
        self.assertFalse(any('delete' in c for c,_ in self.calls))

    def test_pending_namespace_not_deleted_again(self):
        self.obj['metadata']['deletionTimestamp']='2026-12-22T00:00:00Z'
        m.remove(self.args,self.run_cmd,lambda _: self.fail('Unexpected confirmation'))
        self.assertFalse(any('delete' in c for c,_ in self.calls))

    def test_wait_rejects_replacement(self):
        def run(cmd, **kw):
            result=self.run_cmd(cmd,**kw)
            if 'get' in cmd and any('delete' in c for c,_ in self.calls):
                obj=json.loads(result); obj['metadata']['uid']='replacement'; return json.dumps(obj)
            return result
        with self.assertRaisesRegex(ValueError,'replacement'):
            m.remove(self.args,run,lambda _: 'DELETE-ai-test',wait=True)

    def test_wait_confirms_absence(self):
        def run(cmd, **kw):
            result=self.run_cmd(cmd,**kw)
            if 'get' in cmd and any('delete' in c for c,_ in self.calls): return ''
            return result
        m.remove(self.args,run,lambda _: 'DELETE-ai-test',wait=True)
