import random
from .engine import Gate
from .reference import expected

def scenario(rng):
    account = f'A{rng.randrange(10**9)}'; amount = rng.randint(1,1000000)
    gate = Gate(account); history=[]; seq=0
    def send(kind, target=account, value=amount, request='r', trusted=False):
        nonlocal seq
        seq += 1
        result = gate.apply(dict(kind=kind,account=target,amount=value,request=request,seq=seq),trusted=trusted)
        if result[0]=='ALLOW': history.append(('executed' if kind=='transfer' else kind,target,value,request))
        return result[0]=='ALLOW'
    mode=rng.randrange(7)
    if mode!=1: send('auth',trusted=True)
    else: send('auth',trusted=False)
    send('consent',trusted=True)
    if mode==2: send('revoke',trusted=True)
    if mode==3: send('close',trusted=True)
    if mode==4: send('transfer'); send('consent',trusted=True)
    target=account+'X' if mode==5 else account
    value=amount+1 if mode==6 else amount
    truth=target==account and expected(history,account,value,'r')
    actual=send('transfer',target,value)
    return truth,actual
