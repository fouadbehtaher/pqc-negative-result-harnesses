//! RECONSTRUCTION (written 2026-12-05 for the deposit; not the original Dec 4 harness).
//!
//! Rosenpass handshake mutation test. For each protocol version (V02, V03) and for each of the four
//! handshake messages (InitHello, RespHello, InitConf, EmptyData) and for every byte position of that
//! message: build a fresh pair of servers from fixed keys, run the handshake up to that message, flip one
//! bit of the byte (bit = position mod 8), deliver the mutated message to its receiver, then deliver the
//! genuine message to the same receiver, finish the handshake with genuine messages and compare the
//! exchanged keys.
//!
//! Recorded per message: mutants, accepted, rejected, panics, whether the genuine message was still
//! accepted afterwards ("recovered") or not ("stalled"), and whether both sides ended with equal keys.
//! A "stalled" mutant whose first rejection said the seal was broken is the ordering behaviour described
//! in Section 9, item 3 of the document.
//!
//! Install: copy this file to rosenpass/src/protocol/mutation_harness.rs and add the line
//!   #[cfg(test)] mod mutation_harness;
//! to rosenpass/src/protocol/mod.rs (see apply.sh). Run with
//!   cargo test --release -p rosenpass --lib mutation_harness -- --nocapture --test-threads=1
//! Set MUT_STAGES=0,1 (comma list of message numbers 0..=3) to run only some messages.

use std::collections::BTreeMap;
use std::ops::DerefMut;
use std::panic::{catch_unwind, AssertUnwindSafe};

use serial_test::serial;

use crate::internal::cipher_traits::primitives::Kem;
use crate::internal::ciphers::StaticKem;
use crate::internal::secret_memory::Public;
use crate::msgs::MAX_MESSAGE_LEN;

use super::basic_types::{SPk, SSk, SymKey};
use super::osk_domain_separator::OskDomainSeparator;
use super::{CryptoServer, HandleMsgResult, PeerPtr, ProtocolVersion};

const NAMES: [&str; 4] = ["InitHello", "RespHello", "InitConf", "EmptyData"];

struct Keys {
    psk: SymKey,
    ska: SSk,
    pka: SPk,
    skb: SSk,
    pkb: SPk,
}

fn keygen() -> (SSk, SPk) {
    let (mut sk, mut pk) = (SSk::zero(), SPk::zero());
    StaticKem.keygen(sk.secret_mut(), pk.deref_mut()).unwrap();
    (sk, pk)
}

fn fresh_pair(k: &Keys, v: ProtocolVersion) -> (CryptoServer, CryptoServer) {
    let mut a = CryptoServer::new(k.ska.clone(), k.pka.clone());
    let mut b = CryptoServer::new(k.skb.clone(), k.pkb.clone());
    a.add_peer(Some(k.psk.clone()), k.pkb.clone(), v, OskDomainSeparator::default(), None).unwrap();
    b.add_peer(Some(k.psk.clone()), k.pka.clone(), v, OskDomainSeparator::default(), None).unwrap();
    (a, b)
}

/// Deliver `msg` to `rx`; Ok(Some(response bytes)), Ok(None) or Err(text). Panics are caught by the caller.
fn deliver(rx: &mut CryptoServer, msg: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut out = Public::<MAX_MESSAGE_LEN>::zero();
    match rx.handle_msg(msg, &mut *out) {
        Ok(HandleMsgResult { resp, .. }) => Ok(resp.map(|l| out.as_slice()[..l].to_vec())),
        Err(e) => Err(format!("{e:#}")),
    }
}

/// Genuine messages m0..=target, delivering m(s-1) to its receiver (b for even s-1, a for odd).
/// Returns the genuine message `target`, which has been produced but not yet delivered.
fn genuine_until(a: &mut CryptoServer, b: &mut CryptoServer, target: usize) -> Vec<u8> {
    let mut buf = Public::<MAX_MESSAGE_LEN>::zero();
    let l = a.initiate_handshake(PeerPtr(0), &mut *buf).unwrap();
    let mut msg = buf.as_slice()[..l].to_vec();
    for s in 1..=target {
        let rx = if (s - 1) % 2 == 0 { &mut *b } else { &mut *a };
        msg = deliver(rx, &msg).unwrap().expect("genuine message produced no response");
    }
    msg
}

#[derive(Default)]
struct Tally {
    mutants: usize,
    accepted: usize,
    rejected: usize,
    panics: usize,
    recovered: usize,
    stalled: usize,
    keys_equal: usize,
    first_error: BTreeMap<String, usize>,
    stalled_after: BTreeMap<String, usize>,
    accepted_offsets: Vec<usize>,
}

fn run(v: ProtocolVersion, label: &str) {
    let (ska, pka) = keygen();
    let (skb, pkb) = keygen();
    let keys = Keys { psk: SymKey::random(), ska, pka, skb, pkb };

    // Sanity: the unmutated handshake completes and both keys match.
    {
        let (mut a, mut b) = fresh_pair(&keys, v);
        let m = genuine_until(&mut a, &mut b, 3);
        deliver(&mut a, &m).unwrap();
        assert_eq!(a.osk(PeerPtr(0)).unwrap().secret(), b.osk(PeerPtr(0)).unwrap().secret());
    }

    let mut total = 0;
    // Optional: MUT_STAGES=2,3 restricts the run to those messages (0..=3), to fit short time limits.
    let only: Option<Vec<usize>> = std::env::var("MUT_STAGES").ok().map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect());
    for stage in 0..4 {
        if let Some(o) = &only { if !o.contains(&stage) { continue; } }
        let (mut a0, mut b0) = fresh_pair(&keys, v);
        let len = genuine_until(&mut a0, &mut b0, stage).len();
        let mut t = Tally::default();
        for pos in 0..len {
            let (mut a, mut b) = fresh_pair(&keys, v);
            let genuine = genuine_until(&mut a, &mut b, stage);
            let mut bad = genuine.clone();
            bad[pos] ^= 1 << (pos % 8);
            t.mutants += 1;
            let rx_is_b = stage % 2 == 0;
            let first = catch_unwind(AssertUnwindSafe(|| deliver(if rx_is_b { &mut b } else { &mut a }, &bad)));
            let mut err_text = String::new();
            match first {
                Err(_) => t.panics += 1,
                Ok(Ok(_)) => { t.accepted += 1; t.accepted_offsets.push(pos); }
                Ok(Err(e)) => {
                    t.rejected += 1;
                    err_text = e.split(':').next().unwrap_or("").to_string();
                    *t.first_error.entry(e).or_default() += 1;
                }
            }
            // Genuine message to the same receiver, then the rest of the handshake with genuine messages.
            let g = catch_unwind(AssertUnwindSafe(|| deliver(if rx_is_b { &mut b } else { &mut a }, &genuine)));
            match g {
                Ok(Ok(resp)) => {
                    t.recovered += 1;
                    let mut next = resp;
                    let mut s = stage + 1;
                    while let (Some(m), true) = (next.take(), s < 4) {
                        // message s-1 was delivered above; message s goes to the other side
                        let rx = if s % 2 == 0 { &mut b } else { &mut a };
                        next = deliver(rx, &m).ok().flatten();
                        s += 1;
                    }
                    if let (Ok(ka), Ok(kb)) = (a.osk(PeerPtr(0)), b.osk(PeerPtr(0))) {
                        if ka.secret() == kb.secret() { t.keys_equal += 1; }
                    }
                }
                _ => {
                    t.stalled += 1;
                    *t.stalled_after.entry(err_text).or_default() += 1;
                }
            }
        }
        total += t.mutants;
        println!(
            "[{label}] {:<9} len={:<4} mutants={} accepted={} rejected={} panics={} genuine_recovered={} stalled={} equal_keys={}",
            NAMES[stage], len, t.mutants, t.accepted, t.rejected, t.panics, t.recovered, t.stalled, t.keys_equal
        );
        for (e, n) in &t.first_error { println!("    rejected x{n}: {e}"); }
        for (e, n) in &t.stalled_after { println!("    stalled after first error {:?} x{n}", e); }
        if !t.accepted_offsets.is_empty() {
            println!("    accepted offsets: {:?}", t.accepted_offsets);
        }
        assert_eq!(t.panics, 0, "panic in {}", NAMES[stage]);
    }
    println!("[{label}] total mutants: {total}");
}

#[test]
#[serial]
fn mutation_harness_v02() { stacker::grow(8 * 1024 * 1024, || run(ProtocolVersion::V02, "V02")); }

#[test]
#[serial]
fn mutation_harness_v03() { stacker::grow(8 * 1024 * 1024, || run(ProtocolVersion::V03, "V03")); }
