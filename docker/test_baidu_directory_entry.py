import importlib.util
import pathlib
import socket
import subprocess
import sys
import threading
import unittest

p=pathlib.Path(__file__).parent/"baidu-directory-enroll.py"
spec=importlib.util.spec_from_file_location("owned_entry",p)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class CallbackTest(unittest.TestCase):
    def test_capture_real_subprocess_limits_stdin_reply_and_timeout(self):
        child=[sys.executable,"-IBS","-c","import sys;print(len(sys.stdin.buffer.read()))"]
        self.assertEqual(m.capture(child,b"x"*16655),b"16655\n")
        child=[sys.executable,"-IBS","-c","print('x'*1024)"]
        with self.assertRaises(ValueError):
            m.capture(child,limit=128)
        child=[sys.executable,"-IBS","-c","import time;time.sleep(2)"]
        with self.assertRaises((OSError,subprocess.SubprocessError)):
            m.capture(child,timeout=.1)

    def test_app_material_kept_out_of_both_backup_roots(self):
        mounts=[
            {"Type":"volume","Destination":"/var/lib/happy","Source":"/owned/app","RW":True},
            {"Type":"bind","Destination":"/var/lib/happy-storage","Source":"/owned/media","RW":True},
            {"Type":"tmpfs","Destination":"/tmp","Source":"","RW":True},
        ]
        self.assertEqual(len(m.check_private_inputs_outside_mounts(mounts,("/owned/private/key",))),2)
        for root in ("/owned/app", "/owned/media"):
            with self.subTest(root=root), self.assertRaises(ValueError):
                m.check_private_inputs_outside_mounts(mounts,(root+"/key",))
        with self.assertRaises(ValueError):
            m.check_private_inputs_outside_mounts(mounts[:1],("/owned/private/key",))

    def test_real_ipv4_loopback_canonical_callback_and_no_echo(self):
        called=[]
        server=m.CallbackServer(("127.0.0.1",0),m.http.server.BaseHTTPRequestHandler)
        hostport="127.0.0.1:"+str(server.server_port)
        handler=m.callback_handler(hostport,"/owned/baidu",
                                   lambda raw: called.append(raw) or "received")
        server.RequestHandlerClass=handler
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            def request(method_and_path, host=hostport, extra=""):
                raw=(method_and_path+" HTTP/1.1\r\nHost: "+host+"\r\n"+extra+"Connection: close\r\n\r\n").encode()
                with socket.create_connection(server.server_address,1) as c:
                    c.settimeout(1)
                    c.sendall(raw)
                    with c.makefile("rb") as response:
                        return response.read(4096)
            query=b"state=owned&code=synthetic-callback"
            original="GET /owned/baidu?"+query.decode()
            for invalid in ["GET //owned/baidu?"+query.decode(), "GET /owned/else?"+query.decode(),
                            "POST /owned/baidu?"+query.decode(), "GET  /owned/baidu?"+query.decode()]:
                reply=request(invalid)
                self.assertNotIn(query,reply)
                self.assertTrue(reply.startswith(b"HTTP/1.0 400"),reply)
            self.assertTrue(request(original,host="localhost:9000").startswith(b"HTTP/1.0 400"))
            self.assertTrue(request(original,extra="Host: "+hostport+"\r\n").startswith(b"HTTP/1.0 400"))
            self.assertTrue(request(original,extra="Content-Length: 1\r\n").startswith(b"HTTP/1.0 400"))
            self.assertEqual(called,[])
            reply=request(original)
            self.assertNotIn(query,reply)
            self.assertTrue(reply.startswith(b"HTTP/1.0 200"))
            self.assertIn(b"Cache-Control: no-store",reply)
            self.assertEqual(called,[query])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(1)
