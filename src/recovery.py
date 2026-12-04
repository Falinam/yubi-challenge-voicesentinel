"""Run a disposable persistent-ledger demonstration or inspect a local database."""
import argparse, json, tempfile, time
from pathlib import Path
from .persistence import Store

def main():
    p=argparse.ArgumentParser(); p.add_argument('--db'); a=p.parse_args()
    if a.db:
        if not Path(a.db).is_file(): p.error('Database does not exist')
        print(json.dumps(Store(a.db).integrity(),indent=2)); return
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'demo.db'; s=Store(path); start=time.perf_counter(); key=s.create()
        s.apply(key,'auth',trusted=True); s.apply(key,'consent',5000,trusted=True)
        first=s.apply(key,'transfer',5000,'TX-1'); s=Store(path)
        restored=s.state(key); other=s.create(); s.apply(other,'auth',trusted=True); s.apply(other,'consent',5000,trusted=True)
        duplicate=s.apply(other,'transfer',5000,'TX-1'); integrity=s.integrity()
        print(json.dumps(dict(first=first['decision'],restored_commits=restored['committed'],restored_consent=restored['consent'],duplicate=duplicate['decision'],duplicate_reason=duplicate['reason'],integrity=integrity,seconds=time.perf_counter()-start),indent=2))
if __name__=='__main__': main()
