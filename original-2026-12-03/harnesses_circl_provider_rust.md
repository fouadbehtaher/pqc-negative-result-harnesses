## circl/zz/fuzz_test.go
CIRCL 31be93db: place in circl/zz/, run: go test ./zz/ -run . -v
```
package zz

import (
	"crypto/rand"
	"fmt"
	"testing"

	kschemes "github.com/cloudflare/circl/kem/schemes"
	sschemes "github.com/cloudflare/circl/sign/schemes"
)

func try(name string, f func()) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("PANIC %s: %v\n", name, r)
		}
	}()
	f()
}

func fill(n, mode int) []byte {
	b := make([]byte, n)
	switch mode {
	case 0:
		rand.Read(b)
	case 1:
		for i := range b {
			b[i] = 0xff
		}
	}
	return b
}

func lens(n int) []int { return []int{0, 1, n - 1, n, n + 1, 2 * n} }

func TestKEM(t *testing.T) {
	for _, sc := range kschemes.All() {
		n := sc.Name()
		pk0, sk0, err := sc.GenerateKeyPair()
		if err != nil {
			continue
		}
		pkb, _ := pk0.MarshalBinary()
		skb, _ := sk0.MarshalBinary()
		ct0, _, _ := sc.Encapsulate(pk0)
		for mode := 0; mode < 3; mode++ {
			for _, l := range lens(len(pkb)) {
				if l < 0 {
					continue
				}
				b := fill(l, mode)
				try(n+" UnmarshalPK/Encap", func() {
					pk, e := sc.UnmarshalBinaryPublicKey(b)
					if e == nil {
						sc.Encapsulate(pk)
					}
				})
				try(n+" DerivePK", func() { sc.DeriveKeyPair(b) })
			}
			for _, l := range lens(len(skb)) {
				b := fill(l, mode)
				try(n+" UnmarshalSK", func() {
					sk, e := sc.UnmarshalBinaryPrivateKey(b)
					if e == nil {
						sc.Decapsulate(sk, ct0)
						sk.Public()
					}
				})
			}
			for _, l := range lens(len(ct0)) {
				b := fill(l, mode)
				try(n+" Decaps", func() { sc.Decapsulate(sk0, b) })
			}
		}
		fmt.Println("done KEM", n)
	}
}

func TestSign(t *testing.T) {
	for _, sc := range sschemes.All() {
		n := sc.Name()
		pk0, sk0, err := sc.GenerateKey()
		if err != nil {
			continue
		}
		pkb, _ := pk0.MarshalBinary()
		skb, _ := sk0.MarshalBinary()
		msg := []byte("hello")
		sig0 := sc.Sign(sk0, msg, nil)
		for mode := 0; mode < 3; mode++ {
			for _, l := range lens(len(pkb)) {
				b := fill(l, mode)
				try(n+" UnmarshalPK/Verify", func() {
					pk, e := sc.UnmarshalBinaryPublicKey(b)
					if e == nil {
						sc.Verify(pk, msg, sig0, nil)
					}
				})
			}
			for _, l := range lens(len(skb)) {
				b := fill(l, mode)
				try(n+" UnmarshalSK/Sign", func() {
					sk, e := sc.UnmarshalBinaryPrivateKey(b)
					if e == nil {
						sc.Sign(sk, msg, nil)
						sk.Public()
					}
				})
			}
			for _, l := range lens(len(sig0)) {
				b := fill(l, mode)
				try(n+" VerifySig", func() { sc.Verify(pk0, msg, b, nil) })
				try(n+" VerifySigEmptyMsg", func() { sc.Verify(pk0, nil, b, nil) })
			}
			try(n+" SignEmpty", func() { sc.Sign(sk0, nil, nil) })
			try(n+" DeriveKey", func() {
				for _, l := range []int{0, 1, 31, 32, 33, 64} {
					sc.DeriveKey(fill(l, mode))
				}
			})
		}
		fmt.Println("done SIGN", n)
	}
}
```

## circl/zz2/main.go
CIRCL ML-DSA-44 vector generator for differential test. Run: go run ./zz2 > vec44.txt
```
package main
import ("bufio";"crypto/rand";"encoding/hex";"fmt";"math/big";"os"
 "github.com/cloudflare/circl/sign/mldsa/mldsa44")
func ri(n int) int { x,_:=rand.Int(rand.Reader,big.NewInt(int64(n))); return int(x.Int64()) }
func main(){
 pk,sk,_:=mldsa44.GenerateKey(rand.Reader)
 msg:=[]byte("differential")
 sig:=make([]byte,mldsa44.SignatureSize)
 mldsa44.SignTo(sk,msg,nil,false,sig)
 pkb:=pk.Bytes()
 w:=bufio.NewWriter(os.Stdout);defer w.Flush()
 fmt.Fprintf(w,"%s %s\n",hex.EncodeToString(pkb),hex.EncodeToString(msg))
 hs:=len(sig)-84 // hint section start
 for i:=0;i<30000;i++{
  s:=append([]byte{},sig...)
  switch i%6{
  case 0: s[ri(len(s))]^=byte(1<<uint(ri(8)))
  case 1: for j:=0;j<3;j++{ s[hs+ri(84)]=byte(ri(256)) }
  case 2: // hint index counters (last 4 bytes) random
    for j:=0;j<4;j++{ s[len(s)-4+j]=byte(ri(90)) }
  case 3: // hint positions: sort-order violations / dups
    k:=ri(40);s[hs+k]=byte(ri(256));s[hs+k+1]=s[hs+k]
  case 4: // z region: set coefficient bytes to extremes
    o:=32+ri(2304-40);for j:=0;j<4;j++{s[o+j]=[]byte{0,0xff,0x7f,0x80}[ri(4)]}
  case 5: for j:=0;j<8;j++{ s[hs+ri(84)]=byte(ri(256)) }; s[ri(32)]^=1
  }
  v:=mldsa44.Verify(pk,msg,nil,s)
  r:=0;if v{r=1}
  fmt.Fprintf(w,"%d %s\n",r,hex.EncodeToString(s))
 }
}
```

## h.c
oqs-provider DER decode/sign/KEM harness. gcc -g -O1 -fsanitize=address,undefined h.c -I ossl/include -L ossl/lib -lssl -lcrypto; run ./h <alg> <kem 0/1> <iters> with OPENSSL_MODULES pointing at oqsprovider.so
```
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/decoder.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned long long rs=88172645463325252ULL;
static unsigned long long rnd(void){rs^=rs<<13;rs^=rs>>7;rs^=rs<<17;return rs;}
static void use_pub(EVP_PKEY*k,const char*alg,int kem){
 if(!k)return;
 EVP_PKEY_CTX*c=EVP_PKEY_CTX_new_from_pkey(NULL,k,NULL);
 if(c){ if(kem){ if(EVP_PKEY_encapsulate_init(c,NULL)>0){size_t cl=0,sl=0;
   if(EVP_PKEY_encapsulate(c,NULL,&cl,NULL,&sl)>0){unsigned char*ct=malloc(cl),*ss=malloc(sl);EVP_PKEY_encapsulate(c,ct,&cl,ss,&sl);free(ct);free(ss);}}}
  EVP_PKEY_CTX_free(c);}
 size_t l=0; EVP_PKEY_get_raw_public_key(k,NULL,&l);
 unsigned char*b=NULL;int n=i2d_PUBKEY(k,&b);if(n>0)OPENSSL_free(b);
}
static void use_priv(EVP_PKEY*k,int kem,const unsigned char*ct,size_t ctl){
 if(!k)return;
 EVP_PKEY_CTX*c=EVP_PKEY_CTX_new_from_pkey(NULL,k,NULL);
 if(c){ if(kem){ if(EVP_PKEY_decapsulate_init(c,NULL)>0){size_t sl=0;
   if(EVP_PKEY_decapsulate(c,NULL,&sl,ct,ctl)>0){unsigned char*ss=malloc(sl);EVP_PKEY_decapsulate(c,ss,&sl,ct,ctl);free(ss);}}}
  else { EVP_MD_CTX*m=EVP_MD_CTX_new();
   if(EVP_DigestSignInit_ex(m,NULL,NULL,NULL,NULL,k,NULL)>0){size_t sl=0;if(EVP_DigestSign(m,NULL,&sl,(unsigned char*)"hi",2)>0){unsigned char*s=malloc(sl);EVP_DigestSign(m,s,&sl,(unsigned char*)"hi",2);free(s);}}
   EVP_MD_CTX_free(m);}
  EVP_PKEY_CTX_free(c);}
 unsigned char*b=NULL;int n=i2d_PrivateKey(k,&b);if(n>0)OPENSSL_free(b);

}
int main(int argc,char**argv){
 const char*alg=argv[1];int kem=atoi(argv[2]);int iters=atoi(argv[3]);
 OSSL_PROVIDER*p=OSSL_PROVIDER_load(NULL,"oqsprovider");OSSL_PROVIDER*d=OSSL_PROVIDER_load(NULL,"default");
 if(!p){ERR_print_errors_fp(stderr);return 1;}
 EVP_PKEY*k=NULL;EVP_PKEY_CTX*g=EVP_PKEY_CTX_new_from_name(NULL,alg,NULL);
 if(!g||EVP_PKEY_keygen_init(g)<=0||EVP_PKEY_generate(g,&k)<=0){printf("keygen fail %s\n",alg);ERR_print_errors_fp(stderr);return 1;}
 unsigned char*pub=NULL,*prv=NULL;int pl=i2d_PUBKEY(k,&pub),vl=i2d_PrivateKey(k,&prv);
 if(pl<=0||vl<=0){printf("encode fail %d %d\n",pl,vl);return 1;}
 /* valid ct */
 unsigned char*ct0=NULL;size_t ctl=0;
 if(kem){EVP_PKEY_CTX*c=EVP_PKEY_CTX_new_from_pkey(NULL,k,NULL);size_t sl;EVP_PKEY_encapsulate_init(c,NULL);EVP_PKEY_encapsulate(c,NULL,&ctl,NULL,&sl);ct0=malloc(ctl);unsigned char*ss=malloc(sl);EVP_PKEY_encapsulate(c,ct0,&ctl,ss,&sl);}
 printf("%s pub=%d priv=%d ct=%zu\n",alg,pl,vl,ctl);
 for(int i=0;i<iters;i++){
  int m=i%5;
  size_t L=pl; unsigned char*b=malloc(pl);memcpy(b,pub,pl);
  if(m==0){b[rnd()%L]^=1<<(rnd()%8);} else if(m==1){for(int j=0;j<3;j++)b[rnd()%L]=rnd();}
  else if(m==2){L=rnd()%pl; } else if(m==3){for(int j=0;j<8&&j<(int)L;j++)b[j]=rnd();} else {b[rnd()%(L<40?L:40)]=rnd();}
  unsigned char*e=malloc(L?L:1);memcpy(e,b,L);free(b);
  const unsigned char*q=e;EVP_PKEY*x=d2i_PUBKEY(NULL,&q,L);use_pub(x,alg,kem);EVP_PKEY_free(x);free(e);
  L=vl;b=malloc(vl);memcpy(b,prv,vl);
  if(m==0){b[rnd()%L]^=1<<(rnd()%8);} else if(m==1){for(int j=0;j<3;j++)b[rnd()%L]=rnd();}
  else if(m==2){L=rnd()%vl;} else if(m==3){for(int j=0;j<8;j++)b[j]=rnd();} else {b[rnd()%(L<40?L:40)]=rnd();}
  e=malloc(L?L:1);memcpy(e,b,L);free(b);
  q=e;x=d2i_AutoPrivateKey(NULL,&q,L);use_priv(x,kem,ct0,ctl);EVP_PKEY_free(x);
  q=e;x=d2i_PrivateKey(EVP_PKEY_id(k),NULL,&q,L);EVP_PKEY_free(x);
  free(e);
  if(kem){ /* bad ct lengths */
   size_t cl=(i%3==0)?0:(i%3==1)?ctl-1:ctl+1; unsigned char*c2=malloc(cl?cl:1);for(size_t j=0;j<cl;j++)c2[j]=rnd();
   use_priv(k,1,c2,cl);free(c2);}
  else{ /* verify garbage sigs */
   EVP_MD_CTX*mc=EVP_MD_CTX_new();EVP_DigestVerifyInit_ex(mc,NULL,NULL,NULL,NULL,k,NULL);
   size_t sl=rnd()%5000;unsigned char*s=malloc(sl?sl:1);for(size_t j=0;j<sl;j++)s[j]=rnd();
   EVP_DigestVerify(mc,s,sl,(unsigned char*)"hi",2);free(s);EVP_MD_CTX_free(mc);}
 }
 puts("DONE");return 0;}
```

## h2.c
oqs-provider fromdata raw-key blob fuzz for KEMs. Run ./h2 X25519MLKEM768 3000
```
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned long long rs=88172645463325252ULL;
static unsigned long long rnd(void){rs^=rs<<13;rs^=rs>>7;rs^=rs<<17;return rs;}
static EVP_PKEY*imp(const char*alg,const char*name,int sel,unsigned char*b,size_t l){
 OSSL_PARAM prm[2];prm[0]=OSSL_PARAM_construct_octet_string(name,b,l);prm[1]=OSSL_PARAM_construct_end();
 EVP_PKEY_CTX*c=EVP_PKEY_CTX_new_from_name(NULL,alg,NULL);EVP_PKEY*k=NULL;
 if(c&&EVP_PKEY_fromdata_init(c)>0)EVP_PKEY_fromdata(c,&k,sel,prm);
 EVP_PKEY_CTX_free(c);return k;}
int main(int argc,char**argv){
 const char*alg=argv[1];int iters=atoi(argv[2]);
 OSSL_PROVIDER_load(NULL,"oqsprovider");OSSL_PROVIDER_load(NULL,"default");
 EVP_PKEY*k=NULL;EVP_PKEY_CTX*g=EVP_PKEY_CTX_new_from_name(NULL,alg,NULL);
 if(!g||EVP_PKEY_keygen_init(g)<=0||EVP_PKEY_generate(g,&k)<=0){puts("keygen fail");return 1;}
 unsigned char pub[8000],prv[16000];size_t pl=0,vl=0;
 if(EVP_PKEY_get_octet_string_param(k,OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,pub,sizeof pub,&pl)<=0){puts("no encoded pub");ERR_print_errors_fp(stderr);return 1;}
 if(EVP_PKEY_get_octet_string_param(k,OSSL_PKEY_PARAM_PRIV_KEY,prv,sizeof prv,&vl)<=0){puts("no priv");ERR_print_errors_fp(stderr);vl=0;}
 EVP_PKEY_CTX*c0=EVP_PKEY_CTX_new_from_pkey(NULL,k,NULL);size_t ctl,sl;EVP_PKEY_encapsulate_init(c0,NULL);EVP_PKEY_encapsulate(c0,NULL,&ctl,NULL,&sl);
 unsigned char*ct0=malloc(ctl),*ss=malloc(sl);EVP_PKEY_encapsulate(c0,ct0,&ctl,ss,&sl);
 printf("%s pub=%zu priv=%zu ct=%zu ss=%zu\n",alg,pl,vl,ctl,sl);
 for(int i=0;i<iters;i++){
  int m=i%6;size_t L=pl;unsigned char*b=malloc(pl+8);memcpy(b,pub,pl);
  if(m==0)b[rnd()%L]^=1<<(rnd()%8);else if(m==1){for(int j=0;j<4;j++)b[rnd()%L]=rnd();}
  else if(m==2)L=rnd()%pl;else if(m==3){L=pl+1+rnd()%7;for(size_t j=pl;j<L;j++)b[j]=rnd();}
  else if(m==4){for(int j=0;j<4;j++)b[j]=rnd();} else {for(int j=0;j<4;j++)b[j]=(i&1)?0xff:0;}
  unsigned char*e=malloc(L?L:1);memcpy(e,b,L);free(b);
  EVP_PKEY*x=imp(alg,OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,EVP_PKEY_PUBLIC_KEY,e,L);
  if(x){EVP_PKEY_CTX*c=EVP_PKEY_CTX_new_from_pkey(NULL,x,NULL);size_t a,bb;
   if(c&&EVP_PKEY_encapsulate_init(c,NULL)>0&&EVP_PKEY_encapsulate(c,NULL,&a,NULL,&bb)>0){unsigned char*cc=malloc(a),*s=malloc(bb);EVP_PKEY_encapsulate(c,cc,&a,s,&bb);free(cc);free(s);}
   EVP_PKEY_CTX_free(c);EVP_PKEY_free(x);}
  free(e);
  if(vl){L=vl;b=malloc(vl+8);memcpy(b,prv,vl);
   if(m==0)b[rnd()%L]^=1<<(rnd()%8);else if(m==1){for(int j=0;j<4;j++)b[rnd()%L]=rnd();}
   else if(m==2)L=rnd()%vl;else if(m==3){L=vl+1+rnd()%7;for(size_t j=vl;j<L;j++)b[j]=rnd();}
   else if(m==4){for(int j=0;j<4;j++)b[j]=rnd();} else {for(int j=0;j<4;j++)b[j]=(i&1)?0xff:0;}
   e=malloc(L?L:1);memcpy(e,b,L);free(b);
   x=imp(alg,OSSL_PKEY_PARAM_PRIV_KEY,EVP_PKEY_KEYPAIR,e,L);
   if(x){EVP_PKEY_CTX*c=EVP_PKEY_CTX_new_from_pkey(NULL,x,NULL);size_t a;
    if(c&&EVP_PKEY_decapsulate_init(c,NULL)>0){size_t sl2=0;
     for(int t=0;t<3;t++){size_t cl=t==0?ctl:(t==1?ctl-1:ctl+3);unsigned char*cc=malloc(cl);for(size_t j=0;j<cl;j++)cc[j]=j<ctl?ct0[j]:rnd();if(t==0&&(i&1))cc[rnd()%cl]^=1;
      sl2=0;if(EVP_PKEY_decapsulate(c,NULL,&sl2,cc,cl)>0){unsigned char*s=malloc(sl2);EVP_PKEY_decapsulate(c,s,&sl2,cc,cl);free(s);}free(cc);}}
    (void)a;EVP_PKEY_CTX_free(c);EVP_PKEY_free(x);}
   free(e);}
 }
 puts("DONE");return 0;}
```

## h3.c
oqs-provider ciphertext length / non-canonical ML-KEM pk check. Run ./h3 mlkem768
```
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc,char**argv){const char*alg=argv[1];
 OSSL_PROVIDER_load(NULL,"oqsprovider");OSSL_PROVIDER_load(NULL,"default");
 EVP_PKEY*k=NULL;EVP_PKEY_CTX*g=EVP_PKEY_CTX_new_from_name(NULL,alg,NULL);EVP_PKEY_keygen_init(g);EVP_PKEY_generate(g,&k);
 unsigned char pub[4000];size_t pl;EVP_PKEY_get_octet_string_param(k,OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,pub,sizeof pub,&pl);
 EVP_PKEY_CTX*c=EVP_PKEY_CTX_new_from_pkey(NULL,k,NULL);size_t cl,sl;EVP_PKEY_encapsulate_init(c,NULL);EVP_PKEY_encapsulate(c,NULL,&cl,NULL,&sl);
 unsigned char*ct=malloc(cl+8),*ss=malloc(sl);EVP_PKEY_encapsulate(c,ct,&cl,ss,&sl);
 EVP_PKEY_CTX*d=EVP_PKEY_CTX_new_from_pkey(NULL,k,NULL);EVP_PKEY_decapsulate_init(d,NULL);
 size_t o=sl;unsigned char*s2=malloc(sl);
 printf("valid ct: %d\n",EVP_PKEY_decapsulate(d,s2,&o,ct,cl));
 o=sl;printf("ct len-1: %d\n",EVP_PKEY_decapsulate(d,s2,&o,ct,cl-1));
 o=sl;printf("ct len+1: %d\n",EVP_PKEY_decapsulate(d,s2,&o,ct,cl+1));
 /* noncanonical pk: set first 12-bit coeffs to 0xfff */
 unsigned char bad[4000];memcpy(bad,pub,pl);size_t off=(strstr(alg,"x25519")?0:0);
 for(int i=0;i<3;i++)bad[off+i]=0xff;
 OSSL_PARAM p[2]={OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,bad,pl),OSSL_PARAM_construct_end()};
 EVP_PKEY_CTX*f=EVP_PKEY_CTX_new_from_name(NULL,alg,NULL);EVP_PKEY*x=NULL;EVP_PKEY_fromdata_init(f);
 int r=EVP_PKEY_fromdata(f,&x,EVP_PKEY_PUBLIC_KEY,p);printf("fromdata noncanonical pk: %d\n",r);
 if(x){EVP_PKEY_CTX*e=EVP_PKEY_CTX_new_from_pkey(NULL,x,NULL);EVP_PKEY_encapsulate_init(e,NULL);size_t a,b;EVP_PKEY_encapsulate(e,NULL,&a,NULL,&b);
  unsigned char*cc=malloc(a),*s=malloc(b);printf("encap with noncanonical pk: %d\n",EVP_PKEY_encapsulate(e,cc,&a,s,&b));}
 return 0;}
```

## tls.c
OpenSSL 3.5.0 ASan TLS1.3 hybrid key_share ClientHello mutation. Run ./tls X25519MLKEM768 4000
```
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned long long rs=88172645463325252ULL;
static unsigned long long rnd(void){rs^=rs<<13;rs^=rs>>7;rs^=rs<<17;return rs;}
int main(int argc,char**argv){
 const char*groups=argv[1];int iters=atoi(argv[2]);
 SSL_CTX*cc=SSL_CTX_new(TLS_client_method());SSL_CTX_set_min_proto_version(cc,TLS1_3_VERSION);
 if(!SSL_CTX_set1_groups_list(cc,groups)){puts("groups fail");return 1;}
 SSL_CTX*sc=SSL_CTX_new(TLS_server_method());SSL_CTX_set1_groups_list(sc,groups);
 /* capture ClientHello */
 SSL*c=SSL_new(cc);BIO*rb=BIO_new(BIO_s_mem()),*wb=BIO_new(BIO_s_mem());SSL_set_bio(c,rb,wb);SSL_set_connect_state(c);
 SSL_do_handshake(c);
 char ch[20000];int n=BIO_read(wb,ch,sizeof ch);printf("CH len %d\n",n);SSL_free(c);
 int ok=0,fail=0;
 for(int i=0;i<iters;i++){
  unsigned char b[20000];memcpy(b,ch,n);int L=n;int m=i%5;
  if(m==0){b[5+rnd()%(n-5)]^=1<<(rnd()%8);} else if(m==1){for(int j=0;j<4;j++)b[5+rnd()%(n-5)]=rnd();}
  else if(m==2){int off=n-1-(int)(rnd()%1300);if(off<5)off=5;for(int j=0;j<6;j++)b[off+rnd()%(n-off)]=rnd();}
  else if(m==3){L=5+rnd()%(n-5);} else {int off=n-1300;if(off<5)off=5;for(int j=off;j<n;j++)b[j]=rnd();}
  SSL*s=SSL_new(sc);BIO*r=BIO_new(BIO_s_mem()),*w=BIO_new(BIO_s_mem());SSL_set_bio(s,r,w);SSL_set_accept_state(s);
  BIO_write(r,b,L);SSL_do_handshake(s);
  ERR_clear_error();SSL_free(s);
 }
 puts("DONE");return 0;}
```

## gom/main.go
Go crypto/mlkem edge cases. Run: go run .
```
package main
import ("crypto/mlkem";"crypto/rand";"fmt")
func try(n string,f func()){defer func(){if r:=recover();r!=nil{fmt.Println("PANIC",n,r)}}();f()}
func main(){
 for _,k:=range []struct{n string;gen func()(any,[]byte,[]byte,[]byte)}{}{_=k}
 dk,_:=mlkem.GenerateKey768();ek:=dk.EncapsulationKey().Bytes();ss,ct:=dk.EncapsulationKey().Encapsulate();_=ss
 for _,l:=range []int{0,1,len(ek)-1,len(ek),len(ek)+1}{for m:=0;m<3;m++{b:=make([]byte,l);if m==0{rand.Read(b)};if m==1{for i:=range b{b[i]=0xff}}
  try("ek",func(){e,err:=mlkem.NewEncapsulationKey768(b);if err==nil{e.Encapsulate()}})}}
 for _,l:=range []int{0,1,63,64,65,len(ct)-1,len(ct),len(ct)+1}{b:=make([]byte,l);rand.Read(b);try("dec",func(){dk.Decapsulate(b)})}
 for _,l:=range []int{0,63,64,65,2400}{b:=make([]byte,l);rand.Read(b);try("dk",func(){mlkem.NewDecapsulationKey768(b)})}
 fmt.Println("done")}
```

## rfz/src/main.rs
fips205 0.4.1 fuzz (Cargo deps: fips205=0.4, rand=0.8; [profile.release] overflow-checks=true, debug-assertions=true). Run: cargo run --release. The earlier fips203/fips204/ml-kem variants used the same mutate() pattern with try_from_bytes/from_bytes + catch_unwind.
```
use fips205::traits::{SerDes, KeyGen, Signer, Verifier};
use rand::{thread_rng, RngCore};
use std::panic::{catch_unwind, AssertUnwindSafe};
fn mutate(src:&[u8],i:usize)->Vec<u8>{let mut b=src.to_vec();let mut r=thread_rng();let n=b.len();
 match i%5{0=>r.fill_bytes(&mut b),1=>{b[(r.next_u32() as usize)%n]^=1<<(r.next_u32()%8);},2=>b.iter_mut().for_each(|x|*x=0xff),3=>b.iter_mut().for_each(|x|*x=0),
 _=>{for _ in 0..8{b[(r.next_u32() as usize)%n]=r.next_u32() as u8;}}}b}
macro_rules! slh{($m:ident,$name:expr,$n:expr)=>{{use fips205::$m as m;
 let (pk,sk)=m::try_keygen().unwrap();let pkb=pk.clone().into_bytes();let skb=sk.clone().into_bytes();
 let sig=sk.try_sign(b"hi",&[],true).unwrap();let mut bad=0;let mut forg=0;
 for i in 0..$n{let p=mutate(&pkb,i);let s=mutate(&skb,i);let g=mutate(&sig,i);
  let r=catch_unwind(AssertUnwindSafe(||{let mut f=0;
   if let Ok(k)=m::PublicKey::try_from_bytes(&p.clone().try_into().unwrap()){let _=k.verify(b"hi",&sig,&[]);}
   if let Ok(k)=m::PrivateKey::try_from_bytes(&s.clone().try_into().unwrap()){if i%10==0{let _=k.try_sign(b"hi",&[],false);}}
   let gg:[u8;m::SIG_LEN]=g.clone().try_into().unwrap();
   if pk.verify(b"hi",&gg,&[])&&gg[..]!=sig[..]{f=1;}
   if pk.verify(b"hi",&gg,&[0u8;256]){f=1;}f}));
  match r{Err(_)=>{bad+=1;if bad<3{println!("PANIC {} iter {}",$name,i);}},Ok(1)=>forg+=1,_=>{}}}
 println!("done {} panics={} forgeries={}",$name,bad,forg);}}}
fn main(){slh!(slh_dsa_shake_128f,"fips205 shake_128f",1500);slh!(slh_dsa_sha2_128f,"fips205 sha2_128f",1500);slh!(slh_dsa_shake_256f,"fips205 shake_256f",800);}
```
