"""Bounded in-memory evidence chain. Caller serializes access with session lock."""
import hashlib, json
from collections import deque

def digest(previous, index, payload):
    raw=json.dumps([previous,index,payload],sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()

class Evidence:
    def __init__(self, capacity=128):
        if capacity<1: raise ValueError('capacity must be positive')
        self.rows=deque(); self.capacity=capacity; self.anchor='0'*64; self.offset=0; self.head=self.anchor
    def append(self,payload):
        payload=json.loads(json.dumps(payload,allow_nan=False))
        index=self.offset+len(self.rows)+1
        row=dict(index=index,previous=self.head,payload=payload,digest=digest(self.head,index,payload))
        self.head=row['digest']; self.rows.append(row)
        if len(self.rows)>self.capacity:
            old=self.rows.popleft(); self.anchor=old['digest']; self.offset=old['index']
        return {'index':index,'digest':self.head}
    def snapshot(self):
        return json.loads(json.dumps(dict(anchor=self.anchor,offset=self.offset,head=self.head,rows=list(self.rows))))

def verify(snapshot):
    try:
        previous=snapshot['anchor']; index=snapshot['offset']
        for row in snapshot['rows']:
            index+=1
            if row['index']!=index or row['previous']!=previous or row['digest']!=digest(previous,index,row['payload']): return False
            previous=row['digest']
        return previous==snapshot['head']
    except (KeyError,TypeError,ValueError): return False
