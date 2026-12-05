## circl/zz/fz_test.go
CIRCL 31be93db native Go coverage-guided fuzz targets. Run: go test ./zz -run XXX -fuzz FuzzMLKEM -fuzztime 40s (also FuzzXwing, FuzzMLDSAUnpack). FuzzMLDSAVerify stalls the Go fuzz engine on this 1-vCPU box (2 execs), so verify was covered by hang_test and structured mutation instead
```
package zz

import (
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/kem/xwing"
)

var pk44, sk44 = func() (*mldsa44.PublicKey, *mldsa44.PrivateKey) { var seed [32]byte; p, s := mldsa44.NewKeyFromSeed(&seed); return p, s }()
var msg = []byte("m")
var sig44 = func() []byte { s := make([]byte, mldsa44.SignatureSize); mldsa44.SignTo(sk44, msg, nil, false, s); return s }()

func FuzzMLDSAVerify(f *testing.F) {
	f.Add(sig44)
	f.Fuzz(func(t *testing.T, s []byte) {
		if mldsa44.Verify(pk44, msg, nil, s) && string(s) != string(sig44) {
			t.Fatalf("accepted non-original signature (malleability/forgery)")
		}
	})
}

func FuzzMLDSAUnpack(f *testing.F) {
	f.Add(pk44.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		var p mldsa44.PublicKey
		if p.UnmarshalBinary(b) == nil {
			if string(p.Bytes()) != string(b) {
				t.Fatalf("pk roundtrip mismatch")
			}
		}
		var s mldsa44.PrivateKey
		if s.UnmarshalBinary(b) == nil {
			s.Public()
			s.Sign(nil, msg, nil)
		}
	})
}

var dk768, _, _ = mlkem768.GenerateKeyPair(nil)

func FuzzMLKEM(f *testing.F) {
	pk, sk := dk768, func() *mlkem768.PrivateKey { _, s, _ := mlkem768.GenerateKeyPair(nil); return s }()
	_ = pk
	f.Add(make([]byte, mlkem768.CiphertextSize))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == mlkem768.CiphertextSize {
			ss := make([]byte, mlkem768.SharedKeySize)
			sk.DecapsulateTo(ss, b)
		}
		var p mlkem768.PublicKey
		if len(b) == mlkem768.PublicKeySize && p.Unpack(b) == nil {
			ct := make([]byte, mlkem768.CiphertextSize)
			ss := make([]byte, mlkem768.SharedKeySize)
			p.EncapsulateTo(ct, ss, nil)
		}
		var s mlkem768.PrivateKey
		if len(b) == mlkem768.PrivateKeySize {
			s.Unpack(b)
			s.Public()
			s.DecapsulateTo(make([]byte, mlkem768.SharedKeySize), make([]byte, mlkem768.CiphertextSize))
		}
	})
}

func FuzzXwing(f *testing.F) {
	f.Add(make([]byte, 1120))
	f.Fuzz(func(t *testing.T, b []byte) {
		var p xwing.PublicKey
		if len(b) == xwing.PublicKeySize && p.Unpack(b) == nil {
			ct := make([]byte, xwing.CiphertextSize)
			ss := make([]byte, xwing.SharedKeySize)
			p.EncapsulateTo(ct, ss, nil)
		}
		var s xwing.PrivateKey
		if len(b) == xwing.PrivateKeySize {
			s.Unpack(b)
		}
		if len(b) == xwing.CiphertextSize {
			var s2 xwing.PrivateKey
			s2.Unpack(make([]byte, xwing.PrivateKeySize))
			s2.DecapsulateTo(make([]byte, xwing.SharedKeySize), b)
		}
	})
}

```
## circl/zz3/main.go
CIRCL ML-DSA-44 accept-side generator: 400 valid sigs with varied msg length (0..1000), ctx length (0..255), hedged/deterministic. Run: go run ./zz3 > dsa_sigs.txt
```
package main
import ("crypto/rand";"encoding/hex";"fmt";"math/big"
 "github.com/cloudflare/circl/sign/mldsa/mldsa44")
func ri(n int)int{x,_:=rand.Int(rand.Reader,big.NewInt(int64(n)));return int(x.Int64())}
func main(){
 var seed [32]byte;rand.Read(seed[:])
 pk,sk:=mldsa44.NewKeyFromSeed(&seed)
 fmt.Printf("K %s %s\n",hex.EncodeToString(pk.Bytes()),hex.EncodeToString(sk.Bytes()))
 for i:=0;i<400;i++{
  ml:=[]int{0,1,2,31,32,33,64,255,256,1000}[i%10]; m:=make([]byte,ml);rand.Read(m)
  cl:=[]int{0,1,2,64,254,255}[ri(6)]; c:=make([]byte,cl);rand.Read(c)
  s:=make([]byte,mldsa44.SignatureSize)
  if err:=mldsa44.SignTo(sk,m,c,i%2==0,s);err!=nil{panic(err)}
  fmt.Printf("S %s %s %s\n",hex.EncodeToString(m),hex.EncodeToString(c),hex.EncodeToString(s))
 }
}
```
## /tmp/dsachk.c
PQClean ml-dsa-44 verify_ctx checker for dsa_sigs.txt (K line then S lines). Run: ./dsachk < dsa_sigs.txt
```
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "api.h"
static int hx(const char*s,uint8_t*o){int n=0;while(s[0]&&s[1]&&s[0]!='\n'&&s[0]!=' '){unsigned v;sscanf(s,"%2x",&v);o[n++]=v;s+=2;}return n;}
int main(){static char l[20000];static uint8_t pk[2000],m[2000],c[300],sig[3000];int ok=0,n=0;
 while(fgets(l,sizeof l,stdin)){if(l[0]=='K'){char*a=l+2;char*b=strchr(a,' ');*b=0;hx(a,pk);continue;}
  char*a=l+2;char*b=strchr(a,' ');*b=0;int ml=hx(a,m);char*cc=b+1;char*d=strchr(cc,' ');*d=0;int cl=hx(cc,c);int sl=hx(d+1,sig);
  n++;ok+=PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_ctx(sig,sl,m,ml,c,cl,pk)==0;}
 printf("PQClean verified CIRCL sigs: %d/%d\n",ok,n);return 0;}
```
## rfz/src/main.rs
fips204 0.4.6 verifies CIRCL sigs from dsa_sigs.txt, and re-signs the same (msg,ctx) writing fips_sigs.txt for PQClean/CIRCL to verify. Run: cargo run --release
```
use fips204::ml_dsa_44 as m;
use fips204::traits::{SerDes, Signer, Verifier};
use std::io::BufRead;
fn hx(s:&str)->Vec<u8>{(0..s.len()/2).map(|i|u8::from_str_radix(&s[2*i..2*i+2],16).unwrap()).collect()}
fn h(b:&[u8])->String{b.iter().map(|x|format!("{:02x}",x)).collect()}
fn main(){
 let f=std::io::BufReader::new(std::fs::File::open("dsa_sigs.txt").unwrap());
 let mut pk=None;let mut sk=None;let (mut ok,mut n)=(0,0);
 let mut out=String::new();
 for l in f.lines(){let l=l.unwrap();let p:Vec<&str>=l.split(' ').collect();
  if p[0]=="K"{pk=Some(m::PublicKey::try_from_bytes(hx(p[1]).try_into().unwrap()).unwrap());
    sk=Some(m::PrivateKey::try_from_bytes(hx(p[2]).try_into().unwrap()).unwrap());continue;}
  let msg=hx(p[1]);let c=hx(p[2]);let sig:[u8;m::SIG_LEN]=hx(p[3]).try_into().unwrap();n+=1;
  if pk.as_ref().unwrap().verify(&msg,&sig,&c){ok+=1}else{println!("fips204 REJECTS valid CIRCL sig #{} msglen {} ctxlen {}",n,msg.len(),c.len());}
  // fips204 signs the same -> output for others
  if let Ok(s2)=sk.as_ref().unwrap().try_sign(&msg,&c){out.push_str(&format!("S {} {} {}\n",p[1],p[2],h(&s2)));}else{println!("fips204 sign fails ctxlen {}",c.len());}
 }
 println!("fips204 verified CIRCL sigs: {}/{}",ok,n);
 let pkb=pk.unwrap().into_bytes();
 std::fs::write("fips_sigs.txt",format!("K {} x\n{}",h(&pkb),out)).unwrap();
}
```
