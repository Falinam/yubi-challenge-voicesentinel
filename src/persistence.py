"""Single-node durable simulated transaction gate. No real money or identity verification."""
import sqlite3
import json
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4
from .durable_audit import DurableAudit

SCHEMA = '''
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, account TEXT NOT NULL,
 authenticated INTEGER NOT NULL DEFAULT 0, consent INTEGER, closed INTEGER NOT NULL DEFAULT 0,
 seq INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS ledger(account TEXT NOT NULL, request TEXT NOT NULL,
 session_id TEXT NOT NULL REFERENCES sessions(id), amount INTEGER NOT NULL CHECK(amount BETWEEN 1 AND 1000000),
 PRIMARY KEY(account, request));
CREATE INDEX IF NOT EXISTS ledger_session ON ledger(session_id);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id),
 seq INTEGER NOT NULL, kind TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL,
 account TEXT, request TEXT, amount INTEGER, UNIQUE(session_id,seq));
'''

class Store:
    def __init__(self, path):
        self.path = str(Path(path).resolve())
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as c:
            c.execute('PRAGMA journal_mode=WAL')
            c.executescript(SCHEMA)
        self.evidence=DurableAudit(self)

    @contextmanager
    def connection(self):
        c=sqlite3.connect(self.path, timeout=10, isolation_level=None)
        c.row_factory=sqlite3.Row
        try:
            c.execute('PRAGMA foreign_keys=ON')
            c.execute('PRAGMA synchronous=FULL')
            yield c
        finally:
            c.close()

    @contextmanager
    def write(self):
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            try:
                yield c
                c.commit()
            except BaseException:
                c.rollback()
                raise

    def create(self, account='DEMO-A'):
        if not isinstance(account,str) or not account or len(account)>128: raise ValueError('invalid account')
        key=uuid4().hex
        with self.write() as c: c.execute('INSERT INTO sessions(id,account) VALUES (?,?)',(key,account))
        return key

    def exists(self,key):
        with self.connection() as c: return c.execute('SELECT 1 FROM sessions WHERE id=?',(key,)).fetchone() is not None

    def state(self,key):
        with self.connection() as c:
            c.execute('BEGIN')
            return self._state(c,key)

    @staticmethod
    def _state(c,key):
        s=c.execute('SELECT * FROM sessions WHERE id=?',(key,)).fetchone()
        if s is None: raise ValueError('Unknown session')
        r=dict(s); r['authenticated']=bool(r['authenticated']); r['closed']=bool(r['closed'])
        r['committed']=c.execute('SELECT count(*) FROM ledger WHERE session_id=?',(key,)).fetchone()[0]
        return r

    def apply(self,key,kind,amount=None,request=None,account='DEMO-A',*,trusted=False,fault=None):
        if kind not in ('auth','consent','revoke','close','transfer'): raise ValueError('Unknown action')
        if not isinstance(account,str) or len(account)>128: raise ValueError('invalid account')
        valid_amount=type(amount) is int and 0<amount<=1000000
        valid_request=isinstance(request,str) and 0<len(request)<=128
        with self.write() as c:
            s=self._state(c,key); seq=s['seq']+1
            decision,reason='BLOCK','unknown or unauthorized event'
            if s['closed']: reason='closed session'
            elif account!=s['account']: reason='account isolation'
            elif kind!='transfer' and not trusted: reason='untrusted control event'
            elif kind=='auth':
                c.execute('UPDATE sessions SET authenticated=1 WHERE id=?',(key,)); decision,reason='ALLOW','mock authentication'
            elif kind=='consent' and s['authenticated'] and valid_amount:
                c.execute('UPDATE sessions SET consent=? WHERE id=?',(amount,key)); decision,reason='ALLOW','mock amount consent'
            elif kind=='revoke':
                c.execute('UPDATE sessions SET consent=NULL WHERE id=?',(key,)); decision,reason='ALLOW','consent revoked'
            elif kind=='close':
                c.execute('UPDATE sessions SET closed=1,consent=NULL WHERE id=?',(key,)); decision,reason='ALLOW','session closed'
            elif kind=='transfer':
                if not s['authenticated']: reason='authentication required'
                elif not valid_amount: reason='invalid amount'
                elif not valid_request: reason='invalid request id'
                elif c.execute('SELECT 1 FROM ledger WHERE account=? AND request=?',(account,request)).fetchone(): reason='duplicate request'
                elif s['consent']!=amount: reason='matching consent required'
                else:
                    c.execute('INSERT INTO ledger(account,request,session_id,amount) VALUES (?,?,?,?)',(account,request,key,amount))
                    if fault: fault('after_ledger')
                    c.execute('UPDATE sessions SET consent=NULL WHERE id=?',(key,)); decision,reason='ALLOW','simulated transfer committed'
            c.execute('UPDATE sessions SET seq=? WHERE id=?',(seq,key))
            c.execute('INSERT INTO audit(session_id,seq,kind,decision,reason,account,request,amount) VALUES (?,?,?,?,?,?,?,?)',(key,seq,kind,decision,reason,account,request if valid_request else None,amount if valid_amount else None))
            row=dict(c.execute('SELECT * FROM audit WHERE session_id=? AND seq=?',(key,seq)).fetchone())
            self.evidence.append(c,key,dict(type='action',record=row))
            if fault: fault('after_audit')
            result=self._state(c,key); result.update(decision=decision,reason=reason)
            return result

    def audit(self,key):
        with self.connection() as c:
            return [dict(r) for r in c.execute('SELECT * FROM audit WHERE session_id=? ORDER BY seq',(key,))]

    def integrity(self):
        with self.connection() as c:
            c.execute('BEGIN')
            missing=c.execute("""SELECT count(*) FROM ledger l WHERE NOT EXISTS
              (SELECT 1 FROM audit a WHERE a.session_id=l.session_id AND a.kind='transfer' AND a.decision='ALLOW'
              AND a.account=l.account AND a.request=l.request AND a.amount=l.amount)""").fetchone()[0]
            orphan=c.execute("""SELECT count(*) FROM audit a WHERE a.kind='transfer' AND a.decision='ALLOW' AND NOT EXISTS
              (SELECT 1 FROM ledger l WHERE l.session_id=a.session_id AND l.account=a.account AND l.request=a.request AND l.amount=a.amount)""").fetchone()[0]
            return {'sqlite':c.execute('PRAGMA integrity_check').fetchone()[0], 'foreign_key_errors':len(c.execute('PRAGMA foreign_key_check').fetchall()),'missing_audit':missing,'orphan_audit':orphan}
