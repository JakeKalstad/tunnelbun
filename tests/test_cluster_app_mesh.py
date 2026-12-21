"""Offline checks of the mesh publication permission and lease boundaries."""
import importlib.util
import os
import subprocess
import sys
import pathlib
import socket
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

PATH = pathlib.Path(__file__).resolve().parents[1] / "deploy" / "cluster_app_mesh.py"
spec = importlib.util.spec_from_file_location("cluster_app_mesh", PATH)
mesh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mesh)

CONFIG = {"mesh_node":"A"*22, "mesh_ip":"10.203.2.1", "mesh_interface":"bun0",
          "api":"https://127.0.0.1:6443", "api_ca":"demo", "api_token":"secret", "namespace":"tb-apps"}
LEASE = {"id":"B"*43, "name":"db", "uid":"deployment-123", "ip":CONFIG["mesh_ip"], "port":15432, "target":5432,
         "allow":["10.203.2.2"]}
APPS = [{"name":"db", "uid":"deployment-123", "port":5432, "service":True,"ready":1,"replicas":1}]


class MeshTests(unittest.TestCase):
    def test_lease_requires_current_owned_application_and_local_ip(self):
        self.assertEqual(mesh.validate_lease(LEASE, CONFIG, APPS),LEASE)
        for change in ({"ip":"10.203.2.9"},{"uid":"other"},{"target":22},{"allow":[]},
                       {"allow":["127.0.0.1"]},{"allow":["1.1.1.1"]},{"allow":["10.203.2.1"]},
                       {"allow":["10.203.2.2","10.203.2.2"]},{"port":53},{"name":"../x"},
                       {"backend":"192.168.1.1"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                mesh.validate_lease(dict(LEASE,**change),CONFIG,APPS)
        with self.assertRaises(ValueError):
            mesh.validate_lease(LEASE,CONFIG,[dict(APPS[0],ready=0)])
        with self.assertRaises(ValueError):
            mesh.validate_lease(LEASE,CONFIG,[dict(APPS[0],service=False)])

    def test_role_is_opt_in_and_namespace_scoped(self):
        role,binding = mesh.mesh_role_objects("tb-apps")
        self.assertEqual(role["kind"],"Role")
        self.assertEqual(role["metadata"]["namespace"],"tb-apps")
        self.assertEqual(binding["subjects"][0]["namespace"],"tb-apps-control")
        self.assertEqual(set(role["rules"][1]["resources"]),{"pods/portforward"})
        self.assertNotIn("secrets",str(role))
        self.assertNotIn("pods/exec",str(role))

    @patch.object(mesh,"interface_index",return_value=11)
    @patch.object(mesh.socket,"socket")
    def test_bind_to_wireguard_without_fallback(self, sock, idx):
        listener=sock.return_value
        self.assertEqual(mesh.restricted_listener(CONFIG,15432),(listener,11))
        listener.setsockopt.assert_any_call(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"bun0\0")
        listener.setsockopt.assert_any_call(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind.assert_called_once_with(("10.203.2.1",15432))
        listener.reset_mock()
        listener.setsockopt.side_effect=PermissionError()
        with self.assertRaises(PermissionError):
            mesh.restricted_listener(CONFIG,15432)
        listener.bind.assert_not_called()
        listener.close.assert_called_once()

    @patch.object(mesh.subprocess,"check_output")
    def test_interface_kind_and_ip(self, run):
        run.side_effect=[b'[{"linkinfo":{"info_kind":"wireguard"},"flags":["UP"],"ifindex":11}]',
                         b'[{"ifindex":11,"addr_info":[{"family":"inet","local":"10.203.2.1"}]}]']
        self.assertEqual(mesh.interface_index("bun0",CONFIG["mesh_ip"]),11)
        run.side_effect=[b'[{"linkinfo":{"info_kind":"dummy"},"flags":["UP"],"ifindex":11}]']
        with self.assertRaises(ValueError):
            mesh.interface_index("bun0",CONFIG["mesh_ip"])

    @patch.object(mesh,"Publication")
    def test_renew_and_revoke_and_expired_reply(self, pub):
        workers=[]
        def create(c,l,deadline):
            w=MagicMock()
            w.lease=l
            w.renew.return_value=True
            workers.append(w)
            return w
        pub.side_effect=create
        r=mesh.MeshRuntime(CONFIG)
        response={"mesh_leases":[LEASE],"mesh_lease_seconds":20}
        r.sync(response,APPS,time.monotonic())
        self.assertEqual(len(workers),1)
        r.sync(response,APPS,time.monotonic())
        self.assertEqual(len(workers),1)
        workers[0].renew.assert_called_once()
        r.sync(dict(response,mesh_leases=[dict(LEASE,allow=["10.203.2.3"])]),APPS,time.monotonic())
        workers[0].close.assert_called_once()
        self.assertEqual(len(workers),2)
        r.sync(dict(response,mesh_leases=[]),APPS,time.monotonic())
        workers[1].close.assert_called_once()
        self.assertEqual(r.workers,{})
        r.sync(response,APPS,time.monotonic()-21)
        self.assertEqual(len(workers),2)

    def test_tcp_relay_rejects_other_source_and_closes_at_expiry(self):
        # Mock only the OS-specific WireGuard bind and Kubernetes process;
        # exercise the actual TCP listener, source check and relay on loopback.
        listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        listener.bind(("127.0.0.1",0))
        listener.listen(8)
        listener.settimeout(.2)
        port=listener.getsockname()[1]
        code="""import socket
s=socket.socket()
s.bind(('127.0.0.1',0))
s.listen(8)
p=s.getsockname()[1]
print(f'Forwarding from 127.0.0.1:{p} -> 5432',flush=True)
while True:
 c,_=s.accept()
 with c:
  while True:
   b=c.recv(65536)
   if not b: break
   c.sendall(b)
"""
        def backend(*args):
            proc=subprocess.Popen([sys.executable,"-c",code],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            os.set_blocking(proc.stdout.fileno(),False)
            return proc
        with patch.object(mesh,"restricted_listener",return_value=(listener,11)), patch.object(mesh,"interface_index",return_value=11), patch.object(mesh,"port_forward",side_effect=backend):
            p=mesh.Publication(CONFIG,dict(LEASE,allow=["127.0.0.1"]),time.monotonic()+5)
            try:
                until=time.monotonic()+3
                while not p.reported_ready() and time.monotonic()<until:
                    time.sleep(.02)
                self.assertTrue(p.reported_ready())
                with socket.create_connection(("127.0.0.1",port),timeout=2,source_address=("127.0.0.2",0)) as denied:
                    denied.sendall(b"no")
                    try:
                        self.assertEqual(denied.recv(10),b"")
                    except ConnectionResetError:
                        pass
                with socket.create_connection(("127.0.0.1",port),timeout=2) as allowed:
                    allowed.sendall(b"yes")
                    self.assertEqual(allowed.recv(3),b"yes")
                    with p.lock:
                        p.deadline=time.monotonic()-1
                    self.assertEqual(allowed.recv(10),b"")
                self.assertFalse(p.reported_ready())
            finally:
                p.close()
    def test_expired_lease_cannot_be_renewed(self):
        p=mesh.Publication.__new__(mesh.Publication)
        p.stop=threading.Event()
        p.lock=threading.Lock()
        p.deadline=time.monotonic()-1
        self.assertFalse(p.renew(time.monotonic()+20))

    @patch.object(mesh.subprocess,"Popen")
    @patch.object(mesh.os,"set_blocking")
    def test_port_forward_uses_scoped_token_and_loopback(self, blocking, spawn):
        def inspect(args,**kwargs):
            fd=kwargs["pass_fds"][0]
            with open("/proc/self/fd/"+str(fd),"rb") as config:
                raw=config.read()
            self.assertIn(b'"token": "secret"',raw)
            self.assertNotIn("secret"," ".join(args))
            self.assertIn("127.0.0.1",args)
            self.assertIn("service/tb-db",args)
            self.assertIn(":5432",args)
            self.assertEqual(args[1],"--kubeconfig")
            return MagicMock()
        spawn.side_effect=inspect
        mesh.port_forward(CONFIG,LEASE)
        spawn.assert_called_once()


if __name__ == "__main__":
    unittest.main()
