## gom/main.go
Go generator of ML-KEM-768 implicit-rejection vectors (go1.26.6 crypto/mlkem oracle). Run: go run . > mlkem_vec.txt
```
package main
import ("crypto/mlkem";"crypto/rand";"encoding/hex";"fmt";"math/big")
func ri(n int)int{x,_:=rand.Int(rand.Reader,big.NewInt(int64(n)));return int(x.Int64())}
func main(){
 seed:=make([]byte,64);rand.Read(seed)
 dk,_:=mlkem.NewDecapsulationKey768(seed)
 _,ct:=dk.EncapsulationKey().Encapsulate()
 fmt.Println(hex.EncodeToString(seed))
 for i:=0;i<3000;i++{
  c:=append([]byte{},ct...)
  switch i%4{case 0:rand.Read(c);case 1:c[ri(len(c))]^=byte(1<<uint(ri(8)));case 2:for j:=0;j<6;j++{c[ri(len(c))]=byte(ri(256))};default:for j:=range c{c[j]=byte(ri(2)*255)}}
  ss,err:=dk.Decapsulate(c);if err!=nil{panic(err)}
  fmt.Println(hex.EncodeToString(c),hex.EncodeToString(ss))}
}
```
## js/t.mjs
Differential: @noble/post-quantum 0.7.1 ml_kem768 and mlkem (npm) vs Go oracle. Run: node t.mjs
```
import fs from 'fs';
import {ml_kem768} from '@noble/post-quantum/ml-kem.js';
import {MlKem768} from 'mlkem';
const L=fs.readFileSync('vec.txt','utf8').trim().split('\n');
const seed=Uint8Array.from(Buffer.from(L[0],'hex'));
const h=s=>Buffer.from(s).toString('hex');
const nk=ml_kem768.keygen(seed); 
const mk=new MlKem768(); const [pk2,sk2]=await mk.deriveKeyPair(seed);
let d1=0,d2=0,n=0;
for(const l of L.slice(1)){const [c,ss]=l.split(' ');const ct=Uint8Array.from(Buffer.from(c,'hex'));
 let r1,r2; try{r1=h(ml_kem768.decapsulate(ct,nk.secretKey));}catch(e){r1='ERR '+e.message}
 try{r2=h(await mk.decap(ct,sk2));}catch(e){r2='ERR '+e.message}
 if(r1!==ss){d1++;if(d1<3)console.log('noble differs',n,r1.slice(0,30))}
 if(r2!==ss){d2++;if(d2<3)console.log('mlkem differs',n,r2.slice(0,30))}
 n++}
console.log('vectors',n,'noble diff',d1,'mlkem diff',d2);
```
## /tmp/falgen.c
PQClean 0586a824 falcon-512 vector generator (valid + mutated sigs with PQClean verdict). Build with falcon-512/clean/*.c common/fips202.c common/randombytes.c
```
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"
#define S(n) PQCLEAN_FALCON512_CLEAN_##n
static unsigned long long rs=88172645463325252ULL;
static unsigned long long rnd(void){rs^=rs<<13;rs^=rs>>7;rs^=rs<<17;return rs;}
static void hx(const uint8_t*b,size_t n){for(size_t i=0;i<n;i++)printf("%02x",b[i]);}
int main(){uint8_t pk[S(CRYPTO_PUBLICKEYBYTES)],sk[S(CRYPTO_SECRETKEYBYTES)];S(crypto_sign_keypair)(pk,sk);
 printf("K ");hx(pk,sizeof pk);printf(" ");hx(sk,sizeof sk);printf("\n");
 for(int i=0;i<150;i++){uint8_t m[16];for(int j=0;j<16;j++)m[j]=rnd();size_t ml=1+i%16;
  uint8_t sig[S(CRYPTO_BYTES)];size_t sl=sizeof sig;S(crypto_sign_signature)(sig,&sl,m,ml,sk);
  printf("V 1 ");hx(m,ml);printf(" ");hx(sig,sl);printf("\n");
  for(int k=0;k<20;k++){uint8_t s2[S(CRYPTO_BYTES)+8];memcpy(s2,sig,sl);size_t l2=sl;int mo=k%5;
   if(mo==0)s2[rnd()%sl]^=1<<(rnd()%8);else if(mo==1){for(int j=0;j<3;j++)s2[41+rnd()%(sl-41)]=rnd();}
   else if(mo==2){l2=sl-1-rnd()%20;} else if(mo==3){s2[sl]=0;l2=sl+1;} else {s2[0]=0x30+(rnd()%12);}
   int ok=S(crypto_sign_verify)(s2,l2,m,ml,pk)==0;printf("V %d ",ok);hx(m,ml);printf(" ");hx(s2,l2);printf("\n");}}
 return 0;}
```
## js/f.mjs
Differential: noble falcon512 verify vs PQClean verdicts; also writes noble sigs. Run: node f.mjs
```
import fs from 'fs';
import {falcon512} from '@noble/post-quantum/falcon.js';
const L=fs.readFileSync('falvec.txt','utf8').trim().split('\n');
const u=h=>Uint8Array.from(Buffer.from(h,'hex'));
const [,pkh,skh]=L[0].split(' ');const pk=u(pkh),sk=u(skh);
let n=0,dis=0,ex=0,ex2=0;
for(const l of L.slice(1)){const [,e,mh,sh]=l.split(' ');n++;let r;
 try{r=falcon512.verify(u(sh),u(mh),pk)?1:0}catch(err){r=-1;ex++;if(ex<3)console.log('throws',err.message)}
 if(r!==+e){dis++;if(dis<5)console.log('DISAGREE line',n,'pqclean',e,'noble',r,'siglen',sh.length/2)}}
console.log('vectors',n,'disagree',dis,'throws',ex);
// noble signs -> pqclean verify
const out=[];for(let i=0;i<20;i++){const m=new Uint8Array([i,i+1,i+2]);const s=falcon512.sign(m,sk);out.push(`${Buffer.from(m).toString('hex')} ${Buffer.from(s).toString('hex')}`)}
fs.writeFileSync('noble_sigs.txt',out.join('\n')+'\n');
console.log('noble sig lens',out.map(x=>x.split(' ')[1].length/2).slice(0,5));
// keygen compat
const kp=falcon512.keygen();console.log('noble pk',kp.publicKey.length,'sk',kp.secretKey.length);
```
## js/g.mjs
noble falcon512 sign 600 sigs (fixed key), checked by PQClean
```
import fs from 'fs';
import {falcon512} from '@noble/post-quantum/falcon.js';
const u=h=>Uint8Array.from(Buffer.from(h,'hex'));
const sk=u(fs.readFileSync('falvec.txt','utf8').split('\n')[0].split(' ')[2]);
const out=[];const t=Date.now();
for(let i=0;i<600&&Date.now()-t<60000;i++){const m=new Uint8Array(12);crypto.getRandomValues(m);const s=falcon512.sign(m,sk);out.push(`${Buffer.from(m).toString('hex')} ${Buffer.from(s).toString('hex')}`)}
fs.writeFileSync('noble_sigs.txt',out.join('\n')+'\n');console.log('signed',out.length,'in',Date.now()-t,'ms');
```
## js/k.mjs
noble falcon512 keygen+sign (150 keys), checked by PQClean (falchk2.c)
```
import fs from 'fs';
import {falcon512} from '@noble/post-quantum/falcon.js';
const out=[];const t=Date.now();let nk=0;
while(Date.now()-t<50000&&nk<150){const kp=falcon512.keygen();nk++;for(let j=0;j<3;j++){const m=new Uint8Array(9);crypto.getRandomValues(m);const s=falcon512.sign(m,kp.secretKey);
 out.push([kp.publicKey,m,s].map(x=>Buffer.from(x).toString('hex')).join(' '))}}
fs.writeFileSync('noble_keys.txt',out.join('\n')+'\n');console.log('keys',nk,'sigs',out.length);
```
## /tmp/falchk2.c
PQClean verifier for noble keys/sigs file noble_keys.txt
```
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"
#define S(n) PQCLEAN_FALCON512_CLEAN_##n
static int hx(const char*s,uint8_t*o){int n=0;while(s[0]&&s[1]&&s[0]!='\n'&&s[0]!=' '){unsigned v;sscanf(s,"%2x",&v);o[n++]=v;s+=2;}return n;}
int main(){static char l[8000];uint8_t pk[900],m[64],sig[800];
 FILE*g=fopen("noble_keys.txt","r");int ok=0,n=0;
 while(fgets(l,8000,g)){char*a=strchr(l,0x20);*a=0;hx(l,pk);char*b=strchr(a+1,0x20);*b=0;int ml=hx(a+1,m);int sl=hx(b+1,sig);n++;ok+=S(crypto_sign_verify)(sig,sl,m,ml,pk)==0;}
 printf("noble sigs verified by PQClean: %d/%d\n",ok,n);return 0;}
```
## js/d.mjs
noble ml_dsa44 verify on the 30000 mutated-sig vectors (vec44.txt)
```
import fs from 'fs';
import {ml_dsa44} from '@noble/post-quantum/ml-dsa.js';
const L=fs.readFileSync('vec44.txt','utf8').trim().split('\n');
const u=h=>Uint8Array.from(Buffer.from(h,'hex'));
const [pkh,mh]=L[0].split(' ');const pk=u(pkh),m=u(mh);
let acc=0,th=0,n=0;
for(const l of L.slice(1)){const [e,sh]=l.split(' ');n++;let r;try{r=ml_dsa44.verify(u(sh),m,pk)}catch(x){th++;if(th<3)console.log('throw',x.message);r=false}
 if(r){acc++;if(acc<3)console.log('noble ACCEPTS mutated sig line',n)}}
console.log('vectors',n,'accepted',acc,'throws',th);
```
