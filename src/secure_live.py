"""Authenticated loopback HTTP service. Legacy Handler is only a test fixture."""
import argparse, getpass, json, os, sqlite3
from http.server import HTTPServer
from threading import Lock
from concurrent.futures import ThreadPoolExecutor
from .concurrency import Admission
from urllib.parse import urlparse
from .live import Handler, Demo
from .persistence import Store
from .security import Security, ROUTES
from .speech import MAX_BODY, SpeechUnavailable, decode, transcribe

class SecureHandler(Handler):
    def do_POST(self):
        try:
            if self.headers.get('Origin') not in (None,'http://127.0.0.1:8765','http://localhost:8765'): return self.send_json({'error':'Origin rejected'},403)
            if self.headers.get_content_type()!='application/json':return self.send_json({'error':'JSON required'},415)
            path=urlparse(self.path).path
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=(MAX_BODY if path=='/audio' else 20000):raise ValueError('Invalid body length')
            d=json.loads(self.rfile.read(n))
            if not isinstance(d,dict):raise ValueError('Expected object')
            path=urlparse(self.path).path; sec=self.server.security
            if path=='/login':
                token=sec.login(d.get('username'),d.get('password'))
                if not token:return self.send_json({'error':'Invalid credentials'},401)
                return self.send_json({'token':token,'user':sec.principal(token),'expires_in':sec.ttl})
            auth=self.headers.get('Authorization',''); token=auth[7:] if auth.startswith('Bearer ') else ''
            p=sec.principal(token)
            if not p:return self.send_json({'error':'Authentication required'},401)
            if path not in ROUTES:return self.send_json({'error':'Unknown endpoint'},404)
            if p['role'] not in ROUTES[path]:return self.send_json({'error':'Role denied'},403)
            if path=='/logout':sec.logout(token);return self.send_json({'ok':True})
            if path=='/me':return self.send_json(p)
            if path=='/session':return self.send_json({'session':sec.create_session(p)})
            key=d.get('session')
            if not sec.owns(p,key):return self.send_json({'error':'Session access denied'},403)
            if path=='/state':return self.send_json(sec.store.state(key))
            with self.server.cache_lock:
                if key not in self.server.cache:
                    if len(self.server.cache)<256:self.server.cache[key]=Demo(sec.store,key)
                demo=self.server.cache.get(key)
            if demo is None:return self.send_json({'error':'Session cache full'},503)
            if path=='/inspect':result=demo.audit(d.get('text'),d.get('speaker'))
            elif path=='/audio':
                if d.get('speaker') not in ('customer','agent'): raise ValueError('Invalid speaker')
                result=transcribe(decode(d.get('audio')))
                result['audit']=demo.audit(result['transcript'],d['speaker'])
                result['decision']='ESCALATE' if result['audit']['decision']=='ESCALATE' else 'REVIEW'
            elif path=='/evidence':result=demo.report()
            elif path=='/action':
                # Server binds account ownership; supplied account is checked, never trusted.
                if d.get('account',p['account'])!=p['account']:return self.send_json({'error':'Account access denied'},403)
                result=demo.action(d.get('kind'),d.get('amount'),d.get('request'),p['account'])
                if d.get('kind')=='auth' and result['decision']=='ALLOW':result['reason']='authenticated application customer (simulated bank identity)'
            return self.send_json(result)
        except SpeechUnavailable as e:return self.send_json({'error':str(e),'decision':'ESCALATE','authorization_changed':False},503)
        except PermissionError:return self.send_json({'error':'Login capacity or rate limit'},429)
        except sqlite3.Error:return self.send_json({'error':'Storage unavailable; operation not confirmed'},503)
        except (ValueError,TypeError,KeyError):return self.send_json({'error':'Invalid request'},400)
    def end_headers(self):
        self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');super().end_headers()

class SecureServer(HTTPServer):
    request_queue_size=32
    def __init__(self,address,security,workers=8,queue=16):
        if not 1<=workers<=64 or not 0<=queue<=256: raise ValueError('invalid pool size')
        self.security=security;self.cache={};self.cache_lock=Lock()
        self.admission=Admission(workers+queue)
        super().__init__(address,SecureHandler)
        self.pool=ThreadPoolExecutor(max_workers=workers,thread_name_prefix='voice-http')
    def get_request(self):
        sock,addr=super().get_request();sock.settimeout(10);return sock,addr
    def process_request(self,request,address):
        if not self.admission.acquire():
            try:
                request.settimeout(.1)
                request.sendall(b'HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n')
            except OSError: pass
            finally: self.shutdown_request(request)
            return
        try: self.pool.submit(self._serve,request,address)
        except BaseException:
            self.admission.release();self.shutdown_request(request);raise
    def _serve(self,request,address):
        try: self.finish_request(request,address)
        except Exception: self.handle_error(request,address)
        finally:
            self.shutdown_request(request);self.admission.release()
    def server_close(self):
        super().server_close()
        if hasattr(self,'pool'): self.pool.shutdown(wait=True)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--add-user');parser.add_argument('--role',choices=['customer','agent','auditor'],default='customer');parser.add_argument('--account',default='DEMO-A');parser.add_argument('--db',default=os.environ.get('VOICESENTINEL_DB','data/voicesentinel.sqlite3'));args=parser.parse_args()
    sec=Security(Store(args.db))
    if args.add_user:
        pw=getpass.getpass('Password (12+ characters): ')
        if pw!=getpass.getpass('Confirm password: '):parser.error('Passwords differ')
        sec.add_user(args.add_user,pw,args.role,args.account);print('User created');return
    print('VoiceSentinel authenticated local lab: http://127.0.0.1:8765',flush=True)
    with SecureServer(('127.0.0.1',8765),sec) as server:server.serve_forever()
if __name__=='__main__':main()
