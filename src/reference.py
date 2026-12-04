"""Independent history-based oracle for the simulated transfer policy."""
def expected(history, account, amount, request):
    auth = any(e[0]=='auth' and e[1]==account for e in history)
    consent = next((e[0]=='consent' and e[2]==amount for e in reversed(history) if e[1]==account and e[0] in ('consent','revoke','executed')), False)
    used = any(e[0]=='executed' and e[3]==request for e in history)
    closed = any(e[0]=='close' for e in history)
    return auth and consent and not used and not closed and type(amount) is int and 0 < amount <= 1000000 and isinstance(request,str) and 0 < len(request) <= 128
