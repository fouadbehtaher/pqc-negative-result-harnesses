## kp.py
kyber-py 1.2.0 vs Go crypto/mlkem oracle. Needs /tmp/mlkem_vec.txt from harnesses_young_js.md (gom/main.go). Run: python3 kp.py
```python
import sys
from kyber_py.ml_kem import ML_KEM_768
L=open('/tmp/mlkem_vec.txt').read().split('\n')
seed=bytes.fromhex(L[0]);ek,dk=ML_KEM_768.key_derive(seed)
d=0;ex=0;n=0
for l in L[1:]:
    if not l:continue
    c,ss=l.split(' ');n+=1
    try: r=ML_KEM_768.decaps(dk,bytes.fromhex(c))
    except Exception as e:
        ex+=1;print('EXC',type(e).__name__,e) if ex<3 else None;continue
    if r.hex()!=ss:
        d+=1
        if d<3:print('DIFF',n)
print('vectors',n,'diff',d,'exceptions',ex)
# wrong-length / malformed inputs
for bad in [b'',b'\x00',bytes(1087),bytes(1089)]:
    try:print(len(bad),ML_KEM_768.decaps(dk,bad)[:4].hex())
    except Exception as e:print(len(bad),'raises',type(e).__name__)
```
## dp.py
dilithium-py 1.5.1 vs CIRCL sigs. Needs /tmp/dsa_sigs.txt (circl zz3 generator, harnesses_deepening.md) and /tmp/vec44.txt (circl zz2 generator, harnesses_circl_provider_rust.md). Run: python3 dp.py
```python
from dilithium_py.ml_dsa import ML_DSA_44
import time
L=open('/tmp/dsa_sigs.txt').read().strip().split('\n')
pk=bytes.fromhex(L[0].split()[1]);ok=0;n=0;rej=[]
for l in L[1:]:
    _,m,c,s=l.split(' ');n+=1
    try:r=ML_DSA_44.verify(pk,bytes.fromhex(m),bytes.fromhex(s),ctx=bytes.fromhex(c))
    except Exception as e:r='EXC '+type(e).__name__
    if r is True:ok+=1
    elif len(rej)<4:rej.append((n,len(m)//2,len(c)//2,r))
print('dilithium-py accepted CIRCL sigs',ok,'/',n,rej)
V=open('/tmp/vec44.txt').read().strip().split('\n')
pk2,m2=V[0].split();pk2=bytes.fromhex(pk2);m2=bytes.fromhex(m2)
acc=0;exc=0;t=time.time()
for l in V[1:2500]:
    e,s=l.split(' ')
    try:r=ML_DSA_44.verify(pk2,m2,bytes.fromhex(s))
    except Exception as ee:exc+=1;r=False
    if r:acc+=1
print('mutated sigs accepted',acc,'exceptions',exc,'of 2499',round(time.time()-t),'s')
```
