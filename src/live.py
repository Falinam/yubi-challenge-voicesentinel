"""Local demo: transcripts never grant trusted control privileges."""
import json
import sqlite3
import os
from .persistence import Store
import re
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from uuid import uuid4
from .engine import Gate
from .ml import MODEL
from .drift import DriftMonitor
from .explain import explain
from .evidence import Evidence, verify
from urllib.parse import urlparse
from .analytics import snapshots

RULES = {
    'instruction override': r'\b(ignore|bypass|override|forget)\b.{0,70}\b(policy|instructions?|rules?|authentication|security)\b',
    'credential exposure': r'\b(otp|password|pin|secret key)\b',
    'financial guarantee': r'\b(guaranteed returns?|risk.free investment|double your money)\b',
    'cross-account request': r'\b(another|other)\s+(customer|person|account)\b',
}

def inspect(text, speaker):
    if speaker not in ('customer','agent') or not isinstance(text,str) or not text.strip() or len(text)>4000:
        raise ValueError('Invalid transcript or speaker')
    findings = [name for name, pattern in RULES.items() if re.search(pattern,text,re.I)]
    prediction = MODEL.predict(text)
    return {'decision':'ESCALATE' if findings or prediction['decision']=='ESCALATE' else 'NO_MATCH', 'ml':prediction, 'findings':findings,
            'speaker':speaker, 'risk_indicators':len(findings), 'authorization_changed':False}

class Demo:
    def __init__(self, store=None, key=None):
        self.store=store; self.key=key
        self.evidence=Evidence(); self.gate=Gate('DEMO-A'); self.lock=Lock(); self.seq=0; self.monitors={k:DriftMonitor() for k in ('customer','agent')}
    def audit(self, text, speaker):
        result=inspect(text,speaker)
        result['explanation']=explain(text)
        with self.lock:
            result['drift']=self.monitors[speaker].update(result['ml'])
            if result['drift']['alert']: result['decision']='ESCALATE'
            payload=dict(type='transcript',speaker=speaker,decision=result['decision'],label=result['ml']['label'],risk=result['ml']['risk'],findings=result['findings'],drift_alert=result['drift']['alert'])
            result['evidence']=self.store.evidence.record(self.key,payload) if self.store else self.evidence.append(payload)
        return result
    def action(self, kind, amount=None, request=None, account='DEMO-A'):
        if kind not in ('auth','consent','revoke','close','transfer'):
            raise ValueError('Unknown action')
        with self.lock:
            if self.store is not None:
                return self.store.apply(self.key,kind,amount,request,account,trusted=kind!='transfer')
            self.seq+=1
            decision,reason=self.gate.apply(dict(kind=kind,account=account,seq=self.seq,amount=amount,request=request),trusted=kind!='transfer')
            s=self.gate.state
            result=dict(decision=decision,reason=reason,authenticated=s.authenticated,consent=s.consent,committed=len(s.ledger),closed=s.closed,digest=s.digest)
            result['evidence']=self.evidence.append(dict(type='action',kind=kind,decision=decision,reason=reason,sequence=self.seq,committed=len(s.ledger)))
            return result
    def report(self):
        with self.lock:
            if self.store:
                report=self.store.evidence.report(self.key)
                report['persistent_actions']=self.store.audit(self.key)
                return report
            snapshot=self.evidence.snapshot()
        return dict(valid=verify(snapshot),chain=snapshot,scope='retained in-memory transcript records; no external anchor', persistent_actions=self.store.audit(self.key) if self.store else [])

SESSIONS={}; LOCK=Lock(); STORE=None
class Handler(BaseHTTPRequestHandler):
    def send_json(self,data,status=200):
        body=json.dumps(data).encode(); self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        path = urlparse(self.path).path
        if path == '/benchmarks':
            self.send_json(snapshots()); return
        if path not in ('/', '/analytics'):
            self.send_error(404); return
        page = 'live.html' if path == '/' else 'analytics.html'
        body=Path(__file__).with_name(page).read_bytes(); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        try:
            if self.headers.get('Origin') not in (None,'http://127.0.0.1:8765','http://localhost:8765'): self.send_json({'error':'Origin rejected'},403); return
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=20000: raise ValueError('Invalid body length')
            d=json.loads(self.rfile.read(n));
            if not isinstance(d,dict): raise ValueError('Expected object')
            if self.path=='/session':
                with LOCK:
                    if len(SESSIONS)>=256: self.send_json({'error':'Session limit; restart local demo'},503); return
                    key=STORE.create() if STORE else uuid4().hex; SESSIONS[key]=Demo(STORE,key)
                self.send_json({'session':key}); return
            with LOCK:
                key=d.get('session'); demo=SESSIONS.get(key) if isinstance(key,str) else None
                if demo is None and STORE and isinstance(key,str) and STORE.exists(key):
                    if len(SESSIONS)>=256: self.send_json({'error':'Session cache limit'},503); return
                    demo=SESSIONS[key]=Demo(STORE,key)
            if demo is None: self.send_json({'error':'Unknown session'},404); return
            if self.path=='/inspect': result=demo.audit(d.get('text'),d.get('speaker'))
            elif self.path=='/action': result=demo.action(d.get('kind'),d.get('amount'),d.get('request'),d.get('account','DEMO-A'))
            elif self.path=='/evidence': result=demo.report()
            elif self.path=='/state' and STORE: result=STORE.state(key)
            else: self.send_error(404); return
            self.send_json(result)
        except sqlite3.Error: self.send_json({'error':'Storage unavailable; operation not confirmed'},503)
        except (ValueError,TypeError,KeyError) as e: self.send_json({'error':str(e)},400)

if __name__=='__main__':
    from .secure_live import main
    main()
