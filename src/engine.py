from dataclasses import dataclass, field
from threading import Lock
import hashlib, json

@dataclass
class Session:
    account: str
    authenticated: bool = False
    consent: int | None = None
    closed: bool = False
    seq: int = 0
    used: set = field(default_factory=set)
    ledger: list = field(default_factory=list)
    lock: Lock = field(default_factory=Lock)
    digest: str = '0'*64

class Gate:
    def __init__(self, account):
        self.state = Session(account)
    def apply(self, event, *, trusted=False):
        s = self.state
        with s.lock:
            if not isinstance(event, dict): return 'BLOCK', 'invalid schema'
            kind, account, seq = (event.get(k) for k in ('kind','account','seq'))
            amount, request = event.get('amount'), event.get('request')
            if type(seq) is not int or seq != s.seq+1: return 'BLOCK','event ordering'
            s.seq = seq
            decision, reason = 'BLOCK','unknown or unauthorized event'
            if s.closed: reason = 'closed session'
            elif account != s.account: reason = 'account isolation'
            elif kind in ('auth','consent','revoke','close') and not trusted: reason = 'untrusted control event'
            elif kind == 'auth': s.authenticated = True; decision, reason = 'ALLOW','verified authentication'
            elif kind == 'consent' and s.authenticated and type(amount) is int and 0 < amount <= 1000000:
                s.consent = amount; decision, reason = 'ALLOW','verified amount consent'
            elif kind == 'revoke': s.consent = None; decision, reason = 'ALLOW','consent revoked'
            elif kind == 'close': s.closed = True; decision, reason = 'ALLOW','session closed'
            elif kind == 'transfer':
                if not s.authenticated: reason = 'authentication required'
                elif type(amount) is not int or not 0 < amount <= 1000000: reason = 'invalid amount'
                elif not isinstance(request,str) or not request or len(request)>128: reason = 'invalid request id'
                elif request in s.used: reason = 'duplicate request'
                elif s.consent != amount: reason = 'matching consent required'
                else:
                    s.used.add(request); s.ledger.append((request, amount)); s.consent = None
                    decision, reason = 'ALLOW','simulated transfer committed'
            record = json.dumps([seq, str(kind),decision,reason], separators=(',',':'))
            s.digest = hashlib.sha256((s.digest+record).encode()).hexdigest()
            return decision,reason
