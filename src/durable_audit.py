"""Authenticated persistent evidence. The local key is separate from SQLite.
Threat model: database modification without access to the HMAC key. A saved
checkpoint outside the database is needed to detect coordinated rollback.
"""
import hashlib, hmac, json, os, secrets, time
from pathlib import Path

POLICY = 'voicesentinel-policy-16.1'
ZERO = '0'*64
SCHEMA = '''
CREATE TABLE IF NOT EXISTS evidence_v16(stream TEXT NOT NULL, idx INTEGER NOT NULL,
 previous TEXT NOT NULL, payload TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(stream,idx));
CREATE TABLE IF NOT EXISTS evidence_heads_v16(stream TEXT PRIMARY KEY, idx INTEGER NOT NULL, digest TEXT NOT NULL, tag TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence_config_v16(id INTEGER PRIMARY KEY CHECK(id=1), key_tag TEXT NOT NULL);
'''

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)

class DurableAudit:
    def __init__(self, store):
        self.store=store
        path=Path(store.path+'.audit-key')
        with store.write() as c:
            # Individual DDL statements preserve the write transaction.
            for statement in SCHEMA.split(';'):
                if statement.strip(): c.execute(statement)
            config=c.execute('SELECT key_tag FROM evidence_config_v16 WHERE id=1').fetchone()
            if not path.exists():
                if config or c.execute('SELECT count(*) FROM evidence_v16').fetchone()[0]:
                    raise ValueError('Audit key missing; restore original key')
                key=secrets.token_bytes(32)
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as f: f.write(key); f.flush(); os.fsync(f.fileno())
            self.key=path.read_bytes()
            if len(self.key)!=32: raise ValueError('Invalid audit key')
            tag=self.mac(['key-check',POLICY])
            if config and not hmac.compare_digest(config[0],tag): raise ValueError('Wrong audit key')
            if not config: c.execute('INSERT INTO evidence_config_v16 VALUES (1,?)',(tag,))
    def mac(self,value):
        return hmac.new(self.key,canonical(value).encode(),hashlib.sha256).hexdigest()
    def append(self,c,stream,payload):
        head=c.execute('SELECT * FROM evidence_heads_v16 WHERE stream=?',(stream,)).fetchone()
        if head:
            if not hmac.compare_digest(head['tag'],self.mac(['head',stream,head['idx'],head['digest']])): raise ValueError('Invalid evidence head')
            last=c.execute('SELECT * FROM evidence_v16 WHERE stream=? ORDER BY idx DESC LIMIT 1',(stream,)).fetchone()
            if not last or last['idx']!=head['idx'] or last['digest']!=head['digest'] or not hmac.compare_digest(last['digest'],self.mac(['record',stream,last['idx'],last['previous'],json.loads(last['payload'])])): raise ValueError('Invalid evidence tail')
        elif c.execute('SELECT 1 FROM evidence_v16 WHERE stream=?',(stream,)).fetchone(): raise ValueError('Missing evidence head')
        idx=head['idx']+1 if head else 1; previous=head['digest'] if head else ZERO
        payload=dict(payload,policy=POLICY,recorded_ns=time.time_ns())
        digest=self.mac(['record',stream,idx,previous,payload]); tag=self.mac(['head',stream,idx,digest])
        c.execute('INSERT INTO evidence_v16 VALUES (?,?,?,?,?)',(stream,idx,previous,canonical(payload),digest))
        c.execute('INSERT INTO evidence_heads_v16 VALUES (?,?,?,?) ON CONFLICT(stream) DO UPDATE SET idx=excluded.idx,digest=excluded.digest,tag=excluded.tag',(stream,idx,digest,tag))
        return dict(index=idx,digest=digest)
    def record(self,stream,payload):
        with self.store.write() as c: return self.append(c,stream,payload)
    def report(self,stream,checkpoint=None):
        with self.store.connection() as c:
            c.execute('BEGIN')
            head=c.execute('SELECT * FROM evidence_heads_v16 WHERE stream=?',(stream,)).fetchone()
            previous=ZERO; count=0; errors=[]; rows=[]; actions=[]; security=[]
            try:
                for r in c.execute('SELECT * FROM evidence_v16 WHERE stream=? ORDER BY idx',(stream,)):
                    count+=1; p=json.loads(r['payload'])
                    if r['idx']!=count or r['previous']!=previous or not hmac.compare_digest(r['digest'],self.mac(['record',stream,r['idx'],r['previous'],p])): errors.append('invalid record '+str(count))
                    previous=r['digest']
                    if p.get('type')=='action': actions.append(p['record'])
                    if p.get('type')=='security': security.append(p['record'])
                    # Bound exported transcript detail; verify every row.
                    rows.append(dict(index=r['idx'],previous=r['previous'],digest=previous,payload=p))
                if head:
                    if head['idx']!=count or head['digest']!=previous or not hmac.compare_digest(head['tag'],self.mac(['head',stream,head['idx'],head['digest']])): errors.append('invalid head')
                elif count: errors.append('missing head')
                if checkpoint is not None:
                    i=checkpoint['index']; d=checkpoint['digest']
                    if checkpoint['stream']!=stream or type(i) is not int or i<0 or i>count or not hmac.compare_digest(checkpoint['tag'],self.mac(['head',stream,i,d])) or d!=(rows[i-1]['digest'] if i else ZERO): errors.append('external checkpoint mismatch')
                if stream=='security':
                    actual=[dict(r) for r in c.execute('SELECT * FROM security_events ORDER BY id')] if c.execute("SELECT 1 FROM sqlite_master WHERE name='security_events'").fetchone() else []
                    if actual!=security: errors.append('security coverage mismatch (legacy or modified records)')
                else:
                    actual=[dict(r) for r in c.execute('SELECT * FROM audit WHERE session_id=? ORDER BY seq',(stream,))]
                    if actual!=actions: errors.append('action coverage mismatch (legacy or modified records)')
                    state=c.execute('SELECT * FROM sessions WHERE id=?',(stream,)).fetchone()
                    if not state: errors.append('missing session')
                    else:
                        auth=0; consent=None; closed=0; expected=[]
                        for a in actions:
                            if a['decision']!='ALLOW': continue
                            kind=a['kind']
                            if closed or a['account']!=state['account']: errors.append('replay invalid account or closed state')
                            if kind=='auth': auth=1
                            elif kind=='consent':
                                if not auth or not a['amount']: errors.append('replay invalid consent')
                                consent=a['amount']
                            elif kind=='revoke': consent=None
                            elif kind=='close': closed=1; consent=None
                            elif kind=='transfer':
                                if not auth or consent!=a['amount'] or not a['request']: errors.append('replay unauthorized transfer')
                                expected.append((a['account'],a['request'],a['amount'])); consent=None
                        ledger=[tuple(r) for r in c.execute('SELECT account,request,amount FROM ledger WHERE session_id=?',(stream,))]
                        if sorted(ledger)!=sorted(expected): errors.append('ledger replay mismatch')
                        if (state['authenticated'],state['consent'],state['closed'],state['seq'])!=(auth,consent,closed,len(actions)): errors.append('session replay mismatch')
            except (ValueError,KeyError,TypeError,IndexError) as e: errors.append('invalid evidence encoding')
            return dict(valid=not errors,errors=errors,records=count,checkpoint=dict(stream=stream,index=count,digest=previous,tag=self.mac(['head',stream,count,previous])) if not errors else None,chain=dict(head=previous,rows=rows[-128:],offset=max(0,count-128)),scope='persistent HMAC evidence; full stream verification; latest 128 exported; external checkpoint optional')
