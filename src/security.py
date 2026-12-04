"""Local application identity and authorization; not a bank identity provider."""
import hashlib, secrets, hmac, time, re, threading
from uuid import uuid4

ROLES={'customer','agent','auditor'}
ROUTES={'/audio':{'customer','agent'},'/session':{'customer','agent'},'/inspect':{'customer','agent'},'/action':{'customer'},'/state':ROLES,'/evidence':ROLES,'/logout':ROLES,'/me':ROLES}

class Security:
    def __init__(self,store,ttl=900,clock=time.monotonic):
        self.store=store; self.ttl=ttl; self.clock=clock; self.lock=threading.Lock(); self.tokens={}; self.attempts=[]
        with store.connection() as c:
            c.executescript('''CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, role TEXT NOT NULL, account TEXT NOT NULL, salt BLOB NOT NULL, password BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS session_owners(session_id TEXT PRIMARY KEY REFERENCES sessions(id), username TEXT NOT NULL REFERENCES users(name));
            CREATE TABLE IF NOT EXISTS security_events(id INTEGER PRIMARY KEY, username TEXT, event TEXT NOT NULL, created INTEGER NOT NULL);''')
    @staticmethod
    def derive(password,salt): return hashlib.pbkdf2_hmac('sha256',password.encode(),salt,600000)
    def add_user(self,name,password,role,account):
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',name) or role not in ROLES or not isinstance(account,str) or not 1<=len(account)<=128 or not isinstance(password,str) or not 12<=len(password)<=256: raise ValueError('Invalid user, role, account or password (12–256 characters)')
        salt=secrets.token_bytes(16)
        with self.store.write() as c: c.execute('INSERT INTO users VALUES (?,?,?,?,?)',(name,role,account,salt,self.derive(password,salt)))
    def event(self,name,event):
        with self.store.write() as c:
            cur=c.execute('INSERT INTO security_events(username,event,created) VALUES (?,?,?)',(name,event,int(time.time())))
            row=dict(c.execute('SELECT * FROM security_events WHERE id=?',(cur.lastrowid,)).fetchone())
            self.store.evidence.append(c,'security',dict(type='security',record=row))
    def login(self,name,password):
        if not isinstance(name,str) or not isinstance(password,str) or len(name)>64 or len(password)>256: return None
        with self.lock:
            now=self.clock(); self.attempts=[x for x in self.attempts if now-x<60]
            if len(self.attempts)>=20: raise PermissionError('Login rate limit')
            self.attempts.append(now)
        with self.store.connection() as c: row=c.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
        digest=self.derive(password,row['salt'] if row else bytes(16))
        if not hmac.compare_digest(digest,row['password'] if row else bytes(32)) or row is None:
            self.event(None,'login_failed'); return None
        self.event(name,'login_success')
        token=secrets.token_urlsafe(32)
        with self.lock:
            now=self.clock(); self.tokens={k:v for k,v in self.tokens.items() if v[1]>now}
            if len(self.tokens)>=1024: raise PermissionError('Token capacity reached')
            self.tokens[self.key(token)]=(name,now+self.ttl)
        return token
    @staticmethod
    def key(token): return hashlib.sha256(token.encode()).digest()
    def principal(self,token):
        if not isinstance(token,str) or len(token)>128:return None
        with self.lock:
            key=self.key(token); entry=self.tokens.get(key)
            if not entry:return None
            if entry[1]<=self.clock(): self.tokens.pop(key,None);return None
        with self.store.connection() as c: row=c.execute('SELECT name,role,account FROM users WHERE name=?',(entry[0],)).fetchone()
        return dict(row) if row else None
    def logout(self,token):
        with self.lock:entry=self.tokens.pop(self.key(token),None)
        if entry:self.event(entry[0],'logout')
    def create_session(self,p):
        key=uuid4().hex
        with self.store.write() as c:
            c.execute('INSERT INTO sessions(id,account) VALUES (?,?)',(key,p['account']))
            c.execute('INSERT INTO session_owners VALUES (?,?)',(key,p['name']))
        return key
    def owns(self,p,key):
        if not isinstance(key,str) or len(key)!=32:return False
        with self.store.connection() as c: row=c.execute('SELECT username FROM session_owners WHERE session_id=?',(key,)).fetchone()
        return row is not None and (p['role']=='auditor' or row[0]==p['name'])
