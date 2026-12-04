"""Offline operator verification; never export the HMAC key."""
import argparse,json
from pathlib import Path
from .persistence import Store

def main():
    p=argparse.ArgumentParser();p.add_argument('--db',default='data/voicesentinel.sqlite3');p.add_argument('--stream');p.add_argument('--checkpoint');p.add_argument('--save-checkpoint');a=p.parse_args()
    if not Path(a.db).is_file():p.error('Database not found')
    if (a.checkpoint or a.save_checkpoint) and not a.stream:p.error('Specify --stream for checkpoints')
    store=Store(a.db)
    with store.connection() as c:
        streams=[r[0] for r in c.execute('SELECT id FROM sessions')]+['security']
        streams=sorted(set(streams)|{r[0] for r in c.execute('SELECT stream FROM evidence_heads_v16 UNION SELECT stream FROM evidence_v16')})
    cp=json.loads(Path(a.checkpoint).read_text()) if a.checkpoint else None
    reports=[dict(stream=s,**store.evidence.report(s,cp)) for s in ([a.stream] if a.stream else streams)]
    integrity=store.integrity(); valid=all(r['valid'] for r in reports) and integrity==dict(sqlite='ok',foreign_key_errors=0,missing_audit=0,orphan_audit=0)
    if a.save_checkpoint and valid:Path(a.save_checkpoint).write_text(json.dumps(reports[0]['checkpoint'],indent=2))
    print(json.dumps(dict(valid=valid,integrity=integrity,streams=[{k:v for k,v in r.items() if k!='chain'} for r in reports]),indent=2));return 0 if valid else 1
if __name__=='__main__':raise SystemExit(main())
