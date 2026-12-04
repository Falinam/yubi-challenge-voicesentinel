import unittest,tempfile,json
from pathlib import Path
from threading import Thread
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from src.persistence import Store
from src.security import Security
from src.secure_live import SecureServer

class TestSecurity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.store=Store(Path(cls.tmp.name)/'test.db');cls.now=0;cls.sec=Security(cls.store,clock=lambda:cls.now)
        for name,role,account in [('alice','customer','A'),('bob','customer','B'),('agent','agent','A'),('audit','auditor','A')]:cls.sec.add_user(name,'test-password-123',role,account)
        cls.server=SecureServer(('127.0.0.1',0),cls.sec);cls.thread=Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
    @classmethod
    def tearDownClass(cls):cls.server.shutdown();cls.thread.join();cls.server.server_close();cls.tmp.cleanup()
    def post(self,path,body,token=None):
        headers={'Content-Type':'application/json'}
        if token:headers['Authorization']='Bearer '+token
        try:
            with urlopen(Request(f'http://127.0.0.1:{self.server.server_port}'+path,json.dumps(body).encode(),headers)) as r:return r.status,json.load(r)
        except HTTPError as e:return e.code,json.load(e)
    def login(self,name):return self.post('/login',{'username':name,'password':'test-password-123'})[1]['token']
    def test_unauthenticated(self):self.assertEqual(self.post('/session',{})[0],401)
    def test_bad_password(self):self.assertEqual(self.post('/login',{'username':'alice','password':'wrong'})[0],401)
    def test_role_denial(self):
        t=self.login('agent');k=self.post('/session',{},t)[1]['session'];self.assertEqual(self.post('/action',{'session':k,'kind':'auth'},t)[0],403)
    def test_owner_and_account(self):
        a=self.login('alice');b=self.login('bob');k=self.post('/session',{},a)[1]['session'];self.assertEqual(self.post('/state',{'session':k},b)[0],403);self.assertEqual(self.post('/action',{'session':k,'kind':'auth','account':'B'},a)[0],403)
    def test_customer_flow_and_auditor(self):
        t=self.login('alice');k=self.post('/session',{},t)[1]['session'];base={'session':k,'account':'A','amount':500,'request':'security-test'}
        for kind in ['auth','consent','transfer']:self.assertEqual(self.post('/action',dict(base,kind=kind),t)[1]['decision'],'ALLOW')
        u=self.login('audit');self.assertEqual(self.post('/evidence',{'session':k},u)[0],200);self.assertEqual(self.post('/action',dict(base,kind='auth'),u)[0],403)
    def test_logout(self):
        t=self.login('bob');self.assertEqual(self.post('/logout',{},t)[0],200);self.assertEqual(self.post('/session',{},t)[0],401)
    def test_expiry(self):
        t=self.login('bob');type(self).now+=901;self.assertEqual(self.post('/session',{},t)[0],401)
    def test_no_plaintext(self):
        with self.store.connection() as c:r=c.execute('SELECT password,salt FROM users WHERE name=?',('alice',)).fetchone();self.assertNotEqual(r[0],b'test-password-123');self.assertEqual(len(r[1]),16)
