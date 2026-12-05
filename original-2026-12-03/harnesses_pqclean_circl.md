## gen.py
Generates ASan harness for a PQClean scheme dir. Target: PQClean 0586a824. Run: cd PQClean; ASAN_OPTIONS=detect_leaks=0:quarantine_size_mb=1 ~/w/run.sh crypto_sign/falcon-512 60 90
```
import re,sys,os,subprocess
d=sys.argv[1]  # e.g. crypto_sign/falcon-512
kind='kem' if 'crypto_kem' in d else 'sign'
api=open(f'{d}/clean/api.h').read()
pre=re.search(r'#define (PQCLEAN_\w+?_CLEAN)_CRYPTO_ALGNAME',api).group(1)
common='''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"
#include "randombytes.h"
static uint8_t *A(size_t n){uint8_t*p=malloc(n?n:1);if(!p)abort();return p;}
static unsigned long long rs=88172645463325252ULL;
static unsigned long long rnd(void){rs^=rs<<13;rs^=rs>>7;rs^=rs<<17;return rs;}
#define P PREFIX
#define CAT2(a,b) a##b
#define CAT(a,b) CAT2(a,b)
#define F(n) CAT(P,CAT(_,n))
#define C(n) CAT(P,CAT(_CRYPTO_,n))
'''
if kind=='kem':
    body='''
int main(int argc,char**argv){
 int iters=argc>1?atoi(argv[1]):200;
 size_t PK=C(PUBLICKEYBYTES),SK=C(SECRETKEYBYTES),CT=C(CIPHERTEXTBYTES),SS=C(BYTES);
 uint8_t*pk=A(PK),*sk=A(SK),*ct=A(CT),*ss=A(SS),*ss2=A(SS);
 if(F(crypto_kem_keypair)(pk,sk)){puts("keypair fail");return 1;}
 if(F(crypto_kem_enc)(ct,ss,pk)){puts("enc fail");return 1;}
 if(F(crypto_kem_dec)(ss2,ct,sk)||memcmp(ss,ss2,SS)){puts("ROUNDTRIP FAIL");return 2;}
 uint8_t*c2=A(CT);
 for(int i=0;i<iters;i++){
  memcpy(c2,ct,CT);
  int m=i%4;
  if(m==0){for(size_t j=0;j<CT;j++)c2[j]=rnd();}
  else if(m==1){c2[rnd()%CT]^=1<<(rnd()%8);}
  else if(m==2){for(size_t j=0;j<CT;j++)c2[j]=(i&4)?0xff:0;}
  else {for(int k=0;k<8;k++)c2[rnd()%CT]=rnd();}
  F(crypto_kem_dec)(ss2,c2,sk);
 }
 /* random / extreme public keys into enc */
 uint8_t*p2=A(PK);
 for(int i=0;i<iters/4+4;i++){
  int m=i%3;
  for(size_t j=0;j<PK;j++)p2[j]=m==0?rnd():(m==1?0xff:0);
  F(crypto_kem_enc)(ct,ss,p2);
 }
 /* random secret keys into dec (exact-size buffer) */
 uint8_t*s2=A(SK);
 for(int i=0;i<iters/4+4;i++){
  int m=i%3;
  for(size_t j=0;j<SK;j++)s2[j]=m==0?rnd():(m==1?0xff:0);
  F(crypto_kem_dec)(ss2,ct,s2);
 }
 puts("OK");return 0;}
'''
else:
    body='''
int main(int argc,char**argv){
 int iters=argc>1?atoi(argv[1]):200;
 size_t PK=C(PUBLICKEYBYTES),SK=C(SECRETKEYBYTES),SG=C(BYTES);
 uint8_t*pk=A(PK),*sk=A(SK);
 if(F(crypto_sign_keypair)(pk,sk)){puts("keypair fail");return 1;}
 size_t ML=33;uint8_t msg[64];for(int i=0;i<64;i++)msg[i]=i;
 uint8_t*m=A(ML);memcpy(m,msg,ML);
 uint8_t*sig=A(SG);size_t sl=SG;
 if(F(crypto_sign_signature)(sig,&sl,m,ML,sk)){puts("sign fail");return 1;}
 if(F(crypto_sign_verify)(sig,sl,m,ML,pk)){puts("VERIFY FAIL");return 2;}
 /* exact-size heap copies with every length */
 for(size_t l=0;l<=SG+3;l++){
  uint8_t*s=A(l);for(size_t j=0;j<l;j++)s[j]=j<sl?sig[j]:rnd();
  F(crypto_sign_verify)(s,l,m,ML,pk);
  free(s);
 }
 /* mutated sigs */
 uint8_t*s=A(sl);
 for(int i=0;i<iters;i++){
  memcpy(s,sig,sl);int mo=i%4;
  if(mo==0){for(size_t j=0;j<sl;j++)s[j]=rnd();}
  else if(mo==1){s[rnd()%sl]^=1<<(rnd()%8);}
  else if(mo==2){for(size_t j=0;j<sl;j++)s[j]=(i&4)?0xff:0;}
  else {for(int k=0;k<8;k++)s[rnd()%sl]=rnd();}
  if(!F(crypto_sign_verify)(s,sl,m,ML,pk)&&memcmp(s,sig,sl)){printf("FORGERY ACCEPTED iter %d mode %d\\n",i,mo);return 3;}
 }
 /* zero length message, NULL-ish */
 F(crypto_sign_verify)(sig,sl,m,0,pk);
 /* sign_open with all smlen small, exact heap buffers */
 for(size_t l=0;l<=40;l++){
  uint8_t*sm=A(l);memset(sm,0x5a,l);uint8_t*mm=A(l+SG);size_t mlen=0;
  F(crypto_sign_open)(mm,&mlen,sm,l,pk);free(sm);free(mm);
 }
 /* proper sm, then mutated lengths */
 {size_t smmax=ML+SG;uint8_t*sm=A(smmax);size_t smlen;
  if(F(crypto_sign)(sm,&smlen,m,ML,sk)){puts("sign2 fail");return 1;}
  uint8_t*mm=A(smlen);size_t mlen;
  if(F(crypto_sign_open)(mm,&mlen,sm,smlen,pk)||mlen!=ML||memcmp(mm,m,ML)){puts("OPEN FAIL");return 2;}
  for(size_t l=0;l<smlen;l+=(l<SG+3?1:7)){
   uint8_t*x=A(l);memcpy(x,sm,l);uint8_t*o=A(l?l:1);F(crypto_sign_open)(o,&mlen,x,l,pk);free(x);free(o);}
  free(sm);free(mm);}
 /* random pk */
 uint8_t*p2=A(PK);
 for(int i=0;i<iters/4+4;i++){
  for(size_t j=0;j<PK;j++)p2[j]=i%3==0?rnd():(i%3==1?0xff:0);
  F(crypto_sign_verify)(sig,sl,m,ML,p2);}
 /* random sk into signing */
 uint8_t*s2=A(SK);
 for(int i=0;i<4;i++){
  for(size_t j=0;j<SK;j++)s2[j]=i%3==0?rnd():(i%3==1?0xff:0);
  size_t l2=SG;uint8_t*g=A(SG);F(crypto_sign_signature)(g,&l2,m,ML,s2);free(g);}
 puts("OK");return 0;}
'''
open(f'/tmp/h_{os.path.basename(d)}.c','w').write(common+body)
print(pre)
```

## run.sh
Build+run wrapper (gcc -fsanitize=address,undefined) used with gen.py: ./run.sh <scheme dir> <iters> <timeout>
```
#!/bin/bash
# usage: run.sh dir iters
d=$1; n=$(basename $d)
pre=$(python3 ~/w/gen.py $d) || exit 1
out=/tmp/h_$n
gcc -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -DPREFIX=$pre -I$d/clean -Icommon \
  /tmp/h_$n.c $d/clean/*.c common/fips202.c common/sha2.c common/randombytes.c common/aes.c common/nistseedexpander.c common/sp800-185.c -o $out 2>&1 | grep -E 'error' | head -5
timeout ${3:-100} $out ${2:-100} 2>&1 | head -15
```

## dud.py
Generates dudect-style timing harness (KEM decaps valid vs random ct). Run: python3 dud.py crypto_kem/ml-kem-768; gcc -O2 -DPREFIX=<printed prefix> -I<dir>/clean -Icommon /tmp/d_ml-kem-768.c <dir>/clean/*.c common/*.c -lm; ./d_ml-kem-768 200000
```
import re,sys,os
d=sys.argv[1]
api=open(f'{d}/clean/api.h').read()
pre=re.search(r'#define (PQCLEAN_\w+?_CLEAN)_CRYPTO_ALGNAME',api).group(1)
src='''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <time.h>
#include <x86intrin.h>
#include "api.h"
#define P PREFIX
#define CAT2(a,b) a##b
#define CAT(a,b) CAT2(a,b)
#define F(n) CAT(P,CAT(_,n))
#define C(n) CAT(P,CAT(_CRYPTO_,n))
typedef struct{double n,m,s;}W;
static void up(W*w,double x){w->n++;double d=x-w->m;w->m+=d/w->n;w->s+=d*(x-w->m);}
static int cmpu(const void*a,const void*b){uint64_t x=*(uint64_t*)a,y=*(uint64_t*)b;return x<y?-1:x>y;}
int main(int argc,char**argv){
 int N=atoi(argv[1]);
 size_t PK=C(PUBLICKEYBYTES),SK=C(SECRETKEYBYTES),CT=C(CIPHERTEXTBYTES),SS=C(BYTES);
 uint8_t*pk=malloc(PK),*sk=malloc(SK),*ct=malloc(CT),*ss=malloc(SS),*ss2=malloc(SS);
 F(crypto_kem_keypair)(pk,sk);F(crypto_kem_enc)(ct,ss,pk);
 uint8_t*cts[2];cts[0]=ct;cts[1]=malloc(CT);for(size_t i=0;i<CT;i++)cts[1][i]=rand();
 uint64_t*t=malloc(sizeof(uint64_t)*N);int*cl=malloc(sizeof(int)*N);
 for(int i=0;i<N;i++){cl[i]=rand()&1;uint64_t a=__rdtsc();F(crypto_kem_dec)(ss2,cts[cl[i]],sk);uint64_t b=__rdtsc();t[i]=b-a;}
 uint64_t*s=malloc(sizeof(uint64_t)*N);memcpy(s,t,sizeof(uint64_t)*N);qsort(s,N,8,cmpu);
 double maxt=0;
 for(int pc=0;pc<6;pc++){ double q=pc==0?1.0:(pc==1?0.9:(pc==2?0.5:(pc==3?0.25:(pc==4?0.1:0.99))));
  uint64_t th=s[(int)((N-1)*q)];W w[2]={{0,0,0},{0,0,0}};
  for(int i=0;i<N;i++)if(t[i]<=th)up(&w[cl[i]],(double)t[i]);
  double v=w[0].s/(w[0].n-1)/w[0].n+w[1].s/(w[1].n-1)/w[1].n;double tt=(w[0].m-w[1].m)/sqrt(v);
  printf("crop q=%.2f meanvalid=%.0f meanrandom=%.0f t=%.1f\\n",q,w[0].m,w[1].m,tt);}
 return 0;}
'''
open(f'/tmp/d_{os.path.basename(d)}.c','w').write(src)
print(pre)
```

## /tmp/diff.c
Differential ML-DSA-44 checker (reads vectors from CIRCL generator). Run: ./diff < vec44.txt
```
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"
static int hx(const char*s,uint8_t*o){int n=0;while(s[0]&&s[1]&&s[0]!='\n'){unsigned v;sscanf(s,"%2x",&v);o[n++]=v;s+=2;}return n;}
int main(){static char line[20000];static uint8_t pk[3000],msg[100],sig[3000];
 fgets(line,sizeof line,stdin);char*sp=strchr(line,' ');*sp=0;hx(line,pk);int ml=hx(sp+1,msg);
 int n=0,acc=0;
 while(fgets(line,sizeof line,stdin)){int exp=line[0]-'0';int sl=hx(line+2,sig);
  uint8_t*s=malloc(sl);memcpy(s,sig,sl);
  int r=PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(s,sl,msg,ml,pk)==0;free(s);
  if(r!=exp){acc++;if(acc<4)printf("DISAGREE line %d circl=%d pqclean=%d\n",n,exp,r);}n++;}
 printf("vectors=%d disagreements=%d\n",n,acc);return 0;}
```

## /tmp/fal.c
Falcon-512 canonical encoding (-0, padding bit, trailing byte). Target PQClean 0586a824. Build with falcon-512/clean/*.c + common/fips202.c + randombytes.c
```
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"
#define S(n) PQCLEAN_FALCON512_CLEAN_##n
/* bit reader/writer */
typedef struct{uint8_t*b;size_t pos;}BS;
static int rb(BS*s){int v=(s->b[s->pos>>3]>>(7-(s->pos&7)))&1;s->pos++;return v;}
static void wb(BS*s,int v){if(!(s->pos&7))s->b[s->pos>>3]=0;if(v)s->b[s->pos>>3]|=1<<(7-(s->pos&7));s->pos++;}
int main(){
 uint8_t pk[S(CRYPTO_PUBLICKEYBYTES)],sk[S(CRYPTO_SECRETKEYBYTES)];S(crypto_sign_keypair)(pk,sk);
 int tested=0,acc_negzero=0,acc_pad=0,acc_trail=0,acc_dup=0,found=0;
 for(int it=0;it<3000&&found<6;it++){
  uint8_t m[8];memcpy(m,&it,4);memset(m+4,7,4);
  uint8_t sig[S(CRYPTO_BYTES)+16];size_t sl=S(CRYPTO_BYTES);S(crypto_sign_signature)(sig,&sl,m,8,sk);
  if(S(crypto_sign_verify)(sig,sl,m,8,pk)){puts("valid sig fails");return 1;}
  /* decode */
  BS r={sig+41,0};int val[512];int zeroidx=-1;
  for(int i=0;i<512;i++){int sgn=rb(&r);int lo=0;for(int j=0;j<7;j++)lo=(lo<<1)|rb(&r);int hi=0;while(!rb(&r))hi++;val[i]=lo+(hi<<7);if(sgn)val[i]=-val[i];if(val[i]==0&&zeroidx<0)zeroidx=i;}
  size_t used=r.pos;
  /* verify trailing bits zero in original & length */
  if(zeroidx>=0){found++;
   uint8_t t[S(CRYPTO_BYTES)+16];memcpy(t,sig,41);memset(t+41,0,sizeof t-41);
   BS w={t+41,0};
   for(int i=0;i<512;i++){int v=val[i];int neg=(v<0)||(i==zeroidx);int a=v<0?-v:v;wb(&w,neg);for(int j=6;j>=0;j--)wb(&w,(a>>j)&1);for(int k=0;k<(a>>7);k++)wb(&w,0);wb(&w,1);}
   size_t nl=41+((w.pos+7)>>3);
   int r1=S(crypto_sign_verify)(t,nl,m,8,pk)==0;
   printf("sig#%d zero at %d len=%zu newlen=%zu used_bits=%zu: -0 encoding accepted=%d\n",it,zeroidx,sl,nl,used,r1);acc_negzero+=r1;tested++;
   /* trailing pad bit set */
   if(used&7){uint8_t u[S(CRYPTO_BYTES)+16];memcpy(u,sig,sl);u[41+(used>>3)]|=1<<(7-(used&7));
     int r2=S(crypto_sign_verify)(u,sl,m,8,pk)==0;printf("  padding bit set accepted=%d\n",r2);acc_pad+=r2;}
   /* extra trailing zero byte */
   {uint8_t u[S(CRYPTO_BYTES)+16];memcpy(u,sig,sl);u[sl]=0;int r3=S(crypto_sign_verify)(u,sl+1,m,8,pk)==0;printf("  extra zero byte accepted=%d\n",r3);acc_trail+=r3;}
  }
 }
 printf("tested=%d negzero_acc=%d pad_acc=%d trail_acc=%d\n",tested,acc_negzero,acc_pad,acc_trail);return 0;}
```

