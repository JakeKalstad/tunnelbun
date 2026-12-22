import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

root = Path(__file__).resolve().parents[1] / 'deploy'
spec = importlib.util.spec_from_file_location('worker',root/'provision-worker.py')
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


def payload(action='connect-cluster', **changes):
    result = dict(action=action,connector='a'*43,controller='https://controller.local:8443',
                  context='kind-dev',gpu=False,token='b'*43,ca='/trusted/ca.crt')
    result.update(changes)
    return result


class WorkerTests(unittest.TestCase):
    def test_strict_schema(self):
        self.assertEqual(worker.validate(payload()),payload())
        for changes in ({'action':'shell'}, {'command':'whoami'}, {'action':[]},
                        {'controller':'http://controller.local'}, {'controller':'https://user@controller.local'},
                        {'controller':'https://controller.local/evil'}, {'token':'wrong'},
                        {'context':'--kubeconfig=/etc/shadow'}, {'gpu':1},
                        {'ca':'a\npath'}, {'action':'stop'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                worker.validate(payload(**changes))

    def test_root_refused(self):
        with patch.object(worker.os,'geteuid',return_value=0), patch.object(worker,'execute') as execute:
            self.assertEqual(worker.main(),2)
            execute.assert_not_called()

    def test_gpu_check_only_without_terminal(self):
        request = payload('prepare',connector='',controller='',context='',token='',ca='')
        gpu = Mock()
        with patch.object(worker,'load',return_value=gpu), patch('builtins.input',side_effect=AssertionError('prompt')):
            self.assertEqual(worker.execute(request),0)
        gpu.prepare_host.assert_called_once_with(check_only=True)

    def test_bpf_metadata_validated_only_for_create_and_fixed_error_codes(self):
        from types import SimpleNamespace
        request = payload('create',connector='',controller='',context='',token='',ca='',
                          bpf_preflight={"hardened":False,"checked_at":100})
        self.assertEqual(worker.validate(request), request)
        for check in ({"hardened":0,"checked_at":100}, {"hardened":False,"checked_at":-1},
                      {"hardened":False,"checked_at":True}, {"hardened":False,"checked_at":100,"command":"sudo"}):
            with self.assertRaises(ValueError):
                worker.validate(dict(request,bpf_preflight=check))
        with self.assertRaises(ValueError):
            worker.validate(dict(request,action='prepare'))
        class Unavailable(Exception): pass
        class Incompatible(Exception): pass
        gpu = SimpleNamespace(WorkspaceRepairError=type("WorkspaceRepairError", (Exception,), {}), BPFCheckUnavailable=Unavailable, BPFIncompatible=Incompatible, SetupError=RuntimeError,
                              create=Mock(side_effect=Unavailable))
        with patch.object(worker,'load',return_value=gpu):
            self.assertEqual(worker.execute(request),15)
            gpu.create.assert_called_once_with(worker.PROFILE,browser_approved=True,bpf_preflight=request["bpf_preflight"])
            gpu.create.side_effect=Incompatible
            self.assertEqual(worker.execute(request),16)

    def test_existing_registration_mismatch_refused(self):
        apps = Mock()
        apps.resolve_config.return_value=Path('/unused/config')
        apps.read_config.return_value=dict(controller='https://another.local',admin_context='kind-dev')
        apps.origin.side_effect=lambda value:value
        with patch.object(worker,'load',return_value=apps):
            self.assertEqual(worker.execute(payload()),8)
        apps.setup.assert_not_called()
        apps.service.install.assert_not_called()

    def test_invalid_ca_never_bootstraps_cluster(self):
        apps = Mock()
        apps.resolve_config.return_value=None
        with patch.object(worker,'load',return_value=apps), patch.object(worker,'verify_ca',side_effect=ValueError):
            self.assertEqual(worker.execute(payload()),11)
        apps.setup.assert_not_called()

    def test_new_registration_is_typed_and_noninteractive(self):
        apps = Mock()
        apps.resolve_config.return_value=None
        config=Path('/unused/config')
        apps.setup.return_value=config
        c=dict(id='a'*43,controller='https://controller.local:8443',admin_context='kind-dev',token='b'*43)
        apps.read_config.return_value=c
        apps.doctor_code.return_value=''
        with patch.object(worker,'load',return_value=apps), patch.object(worker,'verify_ca',return_value='/trusted/ca.crt'), patch.object(worker,'start_service',return_value=0) as start, patch('builtins.input',side_effect=AssertionError('prompt')):
            self.assertEqual(worker.execute(payload()),0)
        apps.setup.assert_called_once_with(context_hint='kind-dev',kubeconfig='',gpu_inventory=False,connector_id=c['id'],controller_hint=c['controller'],guided=True,browser_token=c['token'],browser_ca='/trusted/ca.crt')
        start.assert_called_once_with(apps,config,c)

    def test_service_ownership_guard(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path,'home',return_value=Path(tmp)):
            unit=Path(tmp)/'.config/systemd/user/owned.service'
            unit.parent.mkdir(parents=True)
            unit.write_text('unrelated unit')
            apps=Mock()
            apps.service.unit_name.return_value='owned.service'
            apps.service.unit_text.return_value='expected'
            with self.assertRaises(RuntimeError):
                worker.stop_owned(apps,Path('/unused/config'),{'id':'a'*43})
            apps.service.stop.assert_not_called()
            unit.write_text('expected')
            worker.stop_owned(apps,Path('/unused/config'),{'id':'a'*43})
            apps.service.stop.assert_called_once_with('a'*43)


if __name__=='__main__':
    unittest.main()
