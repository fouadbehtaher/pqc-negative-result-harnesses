## drv.c
Coverage-feedback mutation driver (gcc -fsanitize-coverage=trace-pc, no clang/AFL available). Compile WITHOUT coverage flag: gcc -g -O1 -c drv.c
```
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#define MAP (1<<16)
static uint8_t seen[MAP],cur[MAP];static uintptr_t prev;
void __sanitizer_cov_trace_pc(void){uintptr_t p=(uintptr_t)__builtin_return_address(0);uintptr_t h=(p>>2)^(p>>14)^(prev<<1);cur[h&(MAP-1)]=1;prev=p>>3;}
extern int fuzz_one(const uint8_t*d,size_t n);
extern size_t seed_len; extern const uint8_t* seed_buf(void);
typedef struct{uint8_t*d;size_t n;}E;
static E*corp;static int nc;
static unsigned long long rs=88172645463325252ULL;
static unsigned long long rnd(void){rs^=rs<<13;rs^=rs>>7;rs^=rs<<17;return rs;}
static int newcov(void){int nw=0;for(int i=0;i<MAP;i++)if(cur[i]&&!seen[i]){seen[i]=1;nw++;}return nw;}
static void add(const uint8_t*d,size_t n){corp=realloc(corp,sizeof(E)*(nc+1));corp[nc].d=malloc(n?n:1);memcpy(corp[nc].d,d,n);corp[nc].n=n;nc++;}
int main(int argc,char**argv){
 int secs=atoi(argv[1]);const uint8_t*s=seed_buf();size_t maxlen=seed_len*2+64;memset(cur,0,MAP);fuzz_one(s,seed_len);newcov();add(s,seed_len);
 uint8_t*buf=malloc(maxlen+16);time_t t0=time(0);unsigned long execs=0;
 while(time(0)-t0<secs){
  E*e=&corp[rnd()%nc];size_t n=e->n;memcpy(buf,e->d,n);
  int k=1+rnd()%4;
  for(int i=0;i<k;i++){int m=rnd()%9;
   if(m==0&&n)buf[rnd()%n]^=1<<(rnd()%8);
   else if(m==1&&n)buf[rnd()%n]=rnd();
   else if(m==2&&n){buf[rnd()%n]+=(int)(rnd()%35)-17;}
   else if(m==3&&n>1){size_t p=rnd()%n;memmove(buf+p,buf+p+1,n-p-1);n--;}
   else if(m==4&&n<maxlen){size_t p=rnd()%(n+1);memmove(buf+p+1,buf+p,n-p);buf[p]=rnd();n++;}
   else if(m==5&&n>4){size_t p=rnd()%(n-3);buf[p]=0xff;buf[p+1]=0xff;}
   else if(m==6&&n>4){size_t p=rnd()%(n-3);buf[p]=0;buf[p+1]=0;}
   else if(m==7&&nc>1){E*o=&corp[rnd()%nc];if(o->n&&n){size_t p=rnd()%n,q=rnd()%o->n;size_t l=1+rnd()%16;for(size_t j=0;j<l&&p+j<n&&q+j<o->n;j++)buf[p+j]=o->d[q+j];}}
   else if(m==8&&n){size_t p=rnd()%n;size_t l=1+rnd()%32;for(size_t j=0;j<l&&p+j<n;j++)buf[p+j]=rnd();}
  }
  memset(cur,0,MAP);prev=0;
  /* exact-size heap copy so ASan catches OOB */
  uint8_t*x=malloc(n?n:1);memcpy(x,buf,n);fuzz_one(x,n);free(x);execs++;
  if(newcov()){add(buf,n);if(nc%50==0)fprintf(stderr,"corpus %d execs %lu\n",nc,execs);}
 }
 int edges=0;for(int i=0;i<MAP;i++)edges+=seen[i];
 printf("done execs=%lu corpus=%d edges=%d\n",execs,nc,edges);return 0;}
```
## mk.py
Generates per-scheme target (sig verify / kem decaps) for PQClean 0586a824
```
import re,sys,os
d=sys.argv[1];kind=sys.argv[2]  # sig-verify | kem-dec
pre=re.search(r'#define (PQCLEAN_\w+?_CLEAN)_CRYPTO_ALGNAME',open(f'{d}/clean/api.h').read()).group(1)
hdr='''#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#define CAT2(a,b) a##b
#define CAT(a,b) CAT2(a,b)
#define F(n) CAT(PREFIX,CAT(_,n))
#define C(n) CAT(PREFIX,CAT(_CRYPTO_,n))
'''
if kind=='sig':
    body='''
static uint8_t pk[C(PUBLICKEYBYTES)],sk[C(SECRETKEYBYTES)],sg[C(BYTES)+8],M[]="coverage";static size_t sl;
size_t seed_len;
const uint8_t*seed_buf(void){F(crypto_sign_keypair)(pk,sk);sl=C(BYTES);F(crypto_sign_signature)(sg,&sl,M,8,sk);seed_len=sl;return sg;}
int fuzz_one(const uint8_t*d,size_t n){return F(crypto_sign_verify)(d,n,M,8,pk);}
int fuzz_open(const uint8_t*d,size_t n){uint8_t*o=malloc(n+1);size_t ol;int r=F(crypto_sign_open)(o,&ol,d,n,pk);free(o);return r;}
'''
else:
    body='''
static uint8_t pk[C(PUBLICKEYBYTES)],sk[C(SECRETKEYBYTES)],ct[C(CIPHERTEXTBYTES)],ss[C(BYTES)];
size_t seed_len;
const uint8_t*seed_buf(void){F(crypto_kem_keypair)(pk,sk);F(crypto_kem_enc)(ct,ss,pk);seed_len=C(CIPHERTEXTBYTES);return ct;}
int fuzz_one(const uint8_t*d,size_t n){uint8_t o[C(BYTES)];if(n!=C(CIPHERTEXTBYTES))return -1;return F(crypto_kem_dec)(o,d,sk);}
'''
open(f'target_{os.path.basename(d)}.c','w').write(hdr+body)
print(pre)
```
## build.sh
Builds fz_<scheme>. Run: ASAN_OPTIONS=detect_leaks=0:quarantine_size_mb=1 ./fz_falcon-512 40
```
#!/bin/bash
# build.sh <scheme dir rel to PQClean> <sig|kem>  -> ~/w/cf/fz_<name>
d=$1; n=$(basename $d); cd ~/w/cf
pre=$(cd ~/w/PQClean && python3 ~/w/cf/mk.py $d $2 | tail -1); mv ~/w/PQClean/target_$n.c ~/w/cf/
[ -f drv.o ] || gcc -g -O1 -c drv.c -o drv.o
cd ~/w/PQClean
gcc -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -DPREFIX=$pre -I$d/clean -Icommon \
 -fsanitize-coverage=trace-pc ~/w/cf/target_$n.c $d/clean/*.c common/fips202.c common/sha2.c common/randombytes.c common/aes.c common/nistseedexpander.c common/sp800-185.c ~/w/cf/drv.o -o ~/w/cf/fz_$n 2>&1 | grep -E 'error|undefined' | head
```
