//! ETO acceptance criteria for the super wallet user share on threshold
//! ECDSA (cggmp24), on a 5-of-7 committee reshared to 5-of-9. Not audited;
//! never use with real funds.
//!
//! Every test here is `#[ignore]`d, because the run is long: every
//! per-user aux run over 8 to 10 parties proves Paillier and ring-Pedersen
//! parameters to everyone (about 40 minutes on a 2-core orb, in dev or
//! release: the bignum and cggmp24 crates are optimized in every profile).
//! Run them with
//! `cargo test --release --locked -p oic-crypto-provider-cggmp24-secp256k1 --test user_share_ac -- --ignored --test-threads 2`,
//! as the CI job "ECDSA user-share acceptance" in `.github/workflows/rust.yml` does.
//!
//! The stages share keys and state, so [`life`] runs them once, in order:
//! AC1, AC28 (EVM and P2WPKH), validator-only witness, exit sweep, rotation
//! (AC7), reshare (AC6/AC26). Each stage records `Ok` or its failure, and
//! each `acNN_*` test asserts its own stage, so ETO can trace them 1:1.
//! Independent checks: `k256` (ECDSA), `alloy` (EIP-155 recovery), the
//! `bitcoin` crate (addresses, `nLockTime` finality) and libbitcoinconsensus
//! from Bitcoin Core 26.0 (`bitcoinconsensus` 0.106.0+26.0, script
//! verification with all pre-taproot flags).

mod common;

use alloy_consensus::{SignableTransaction, TxLegacy};
use alloy_primitives::{Address, Signature as AlloySignature, TxKind, U256};
use common::*;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::ProjectivePoint;
use oic_adapter_api::ChainAdapter;
use oic_adapter_bitcoin::exit::{exit_lock_time, ExitSweep, ExitUtxo, DEFAULT_EXIT_DELAY_SECONDS};
use oic_adapter_bitcoin::psbt::Psbt;
use oic_adapter_bitcoin::tx::OutPoint;
use oic_adapter_bitcoin::BitcoinAdapter;
use oic_crypto_provider::*;
use oic_crypto_provider_cggmp24_secp256k1::user_share::*;
use oic_crypto_provider_cggmp24_secp256k1::*;
use oic_domain_types::*;
use std::collections::{BTreeMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;

const EVM_NET: &str = "net-evm-5of7";
const BTC_NET: &str = "net-btc-5of7";
const REGTEST: &str = "bitcoin-regtest";

/// Each stage's outcome: `Ok` or the panic message.
struct Life {
    stages: BTreeMap<&'static str, Result<(), String>>,
}

fn life() -> &'static Life {
    static LIFE: OnceLock<Life> = OnceLock::new();
    LIFE.get_or_init(run_life)
}

fn assert_stage(name: &str) {
    match life().stages.get(name) {
        Some(Ok(())) => {}
        Some(Err(e)) => panic!("stage {name} failed: {e}"),
        None => panic!("stage {name} did not run"),
    }
}

fn stage(stages: &mut BTreeMap<&'static str, Result<(), String>>, name: &'static str, f: impl FnOnce()) {
    let out = catch_unwind(AssertUnwindSafe(f)).map_err(|e| e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default());
    eprintln!("stage {name}: {}", if out.is_ok() { "ok" } else { "FAILED" });
    stages.insert(name, out);
}

fn net_id(s: &str) -> KeyId {
    KeyId::unchecked(s)
}

/// Sign every digest of one Bitcoin transaction (input `i` spends
/// `outpoints[i]`); `exit` selects the exit sweep's slot namespace.
#[allow(clippy::too_many_arguments)]
fn sign_inputs(net: &KeyId, vs: &[&Cggmp24Secp256k1Provider], user: &Cggmp24UserSigner, tag: &str, digests: &[[u8; 32]], outpoints: &[OutPoint], exit: bool, operation: &str, ledgers: &mut Ledgers) -> OicResult<Vec<SignatureBytes>> {
    let mut out = Vec::new();
    for (i, (d, o)) in digests.iter().zip(outpoints).enumerate() {
        let party_of = if exit { exit_utxo_party } else { utxo_party };
        let p = party_of(UserKeyId::new(root(), BTC), &NetworkId::unchecked(REGTEST), &o.txid, o.vout, &op(operation))?;
        let sig = sign(net, vs, Some(user), &format!("{tag}-{i}"), &payload(BTC, *d), &p, ledgers)?;
        assert!(k256_verify(user.view().address_key.as_slice(), d, &sig));
        out.push(compact(&sig));
    }
    Ok(out)
}

/// Build the adapter's P2WPKH spend under `view`, sign it with `vs` + `user`,
/// assemble it with the adapter, and check every input with libbitcoinconsensus.
fn p2wpkh_spend(net: &KeyId, vs: &[&Cggmp24Secp256k1Provider], user: &Cggmp24UserSigner, tag: &str, operation: &str, ledgers: &mut Ledgers) -> Vec<u8> {
    let fx = btc_fixture(user.view(), 100_000);
    let candidate = fx.build();
    let tx = Psbt::decode_canonical(candidate.native_unsigned_bytes.as_slice()).unwrap().tx;
    let digests: Vec<[u8; 32]> = candidate.signing_payloads.iter().map(|p| p.message_or_digest.as_slice().try_into().unwrap()).collect();
    assert!(candidate.signing_payloads.iter().all(|p| p.scheme_id == BTC));
    let outpoints: Vec<OutPoint> = tx.inputs.iter().map(|i| i.prevout).collect();
    let sigs = sign_inputs(net, vs, user, tag, &digests, &outpoints, false, operation, ledgers).unwrap();
    let signed = BitcoinAdapter.assemble_signed_transaction(&candidate, &fx.key, &sigs).unwrap();
    let bytes = signed.signed_bytes.as_slice().to_vec();
    let script = p2wpkh_script(user.view().address_key.as_slice());
    for i in 0..tx.inputs.len() {
        consensus_verify(&bytes, i, &script, fx.input_value(&tx, i)).unwrap_or_else(|e| panic!("input {i} fails script verification: {e}"));
    }
    bytes
}

/// Plain (validator-only) cggmp24 signature of `d` with the network key.
fn network_only_signature(net: &KeyId, vs: &[&Cggmp24Secp256k1Provider], d: [u8; 32], scheme: SchemeId, ledgers: &mut Ledgers) -> SignatureBytes {
    let set: Vec<ParticipantId> = vs.iter().map(|v| v.participant().clone()).collect();
    let plain = NativeSigningPayload { required_key_id: net.clone(), ..payload(scheme, d) };
    let session = SigningSessionId::unchecked("validators-only");
    let mut queue = VecDeque::new();
    let mut shares = Vec::new();
    for v in vs {
        if let ProtocolStep::Send(m) = v.start_signing_session(&session, net, &plain, &set, ledgers.of(v.participant()), Epoch(1)).unwrap() {
            queue.extend(m);
        }
    }
    while let Some(m) = queue.pop_front() {
        for v in vs.iter().filter(|v| *v.participant() != m.from && m.to.as_ref().is_none_or(|t| t == v.participant())) {
            match v.advance_protocol(&session, &m, ledgers.of(v.participant())).unwrap() {
                ProtocolStep::Send(out) => queue.extend(out),
                ProtocolStep::Share(s) => shares.push((v.participant().clone(), s)),
                _ => {}
            }
        }
    }
    vs[0].aggregate(&session, &shares).unwrap()
}

fn run_life() -> Life {
    let mut stages = BTreeMap::new();
    let p = more_primes();
    let v_names = names("v", 7);
    let vp: Vec<Primes> = p[..7].to_vec();
    let (evm_net, btc_net) = (net_id(EVM_NET), net_id(BTC_NET));

    // Setup: one 5-of-7 network key per scheme, the user enrolled on both,
    // and one per-user aux run per scheme (user + 7 validators).
    let evm = Net::new(EVM, EVM_NET, &v_names, 5, vp.clone(), 300);
    let btc = Net::new(BTC, BTC_NET, &v_names, 5, vp.clone(), 400);
    let evm_view = enroll(&evm.refs(), &evm_net, &share_key(EVM, 1));
    let btc_view = enroll(&btc.refs(), &btc_net, &share_key(BTC, 1));
    let evm_user = user_with_aux(&evm.refs(), share_key(EVM, 1), &evm_view, 1, vp.clone(), p[11].clone());
    let btc_user = user_with_aux(&btc.refs(), share_key(BTC, 1), &btc_view, 1, vp.clone(), p[12].clone());
    let mut ledgers = Ledgers::default();

    stage(&mut stages, "ac01", || {
        // The same share secret, derived again, and the network shares
        // loaded into fresh instances, give the same keys and addresses.
        for (scheme, net, view, seed) in [(EVM, &evm, &evm_view, 300), (BTC, &btc, &btc_view, 400)] {
            assert_eq!(share_key(scheme, 1).user_point(), view.user_point);
            let fresh: Vec<Cggmp24Secp256k1Provider> = v_names
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    let v = provider(scheme, n, seed + i as u64);
                    v.load_share(&net.dkg.descriptor, &pid(n), &net.dkg.sealed_shares[i].1).unwrap();
                    v
                })
                .collect();
            let again = enroll(&fresh.iter().collect::<Vec<_>>(), &net.key_id, &share_key(scheme, 1));
            assert_eq!(again.address_key, view.address_key, "{scheme:?} address key is reproducible");
            assert_eq!(view.address_key.as_slice(), expected_address(scheme, 1, net.dkg.descriptor.public_key.bytes.as_slice()).as_slice());
        }
        let evm_addr = evm_address(evm_view.address_key.as_slice());
        let btc_addr = p2wpkh_address(btc_view.address_key.as_slice());
        let (adapter_script, display) = BitcoinAdapter.derive_address(&btc_view.address_public_key()).unwrap();
        assert_eq!(adapter_script.as_slice(), p2wpkh_script(btc_view.address_key.as_slice()).as_slice(), "the adapter's P2WPKH script matches the bitcoin crate");
        eprintln!("ac01: EVM 0x{} ; P2WPKH {btc_addr} ; descriptor {display}", alloy_primitives::hex::encode(evm_addr));
    });

    stage(&mut stages, "ac28_evm", || {
        let tx = TxLegacy {
            chain_id: Some(1),
            nonce: 7,
            gas_price: 20_000_000_000,
            gas_limit: 21_000,
            to: TxKind::Call(Address::repeat_byte(0x35)),
            value: U256::from(1_000_000_000_000_000u64),
            input: Default::default(),
        };
        let hash = tx.signature_hash();
        let quorum = evm.by_name(&["v2", "v3", "v5", "v6", "v7"]);
        let sig = sign(&evm_net, &quorum, Some(&evm_user), "ac28-evm", &payload(EVM, hash.0), &party(EVM, &slot("evm-mainnet", 7), &op("op-evm")), &mut ledgers).unwrap();
        assert!(k256_verify(evm_view.address_key.as_slice(), &hash.0, &sig), "low-s, verifies and recovers under X_u (k256)");
        let b = sig.bytes.as_slice();
        let recid = b[64];
        let chain_id = 1u64;
        let v = chain_id * 2 + 35 + u64::from(recid);
        assert!(v == 37 || v == 38, "EIP-155 v for chain 1");
        let alloy_sig = AlloySignature::from_bytes_and_parity(&b[..64], recid == 1);
        let recovered = alloy_sig.recover_address_from_prehash(&hash).unwrap();
        assert_eq!(recovered.0 .0, evm_address(evm_view.address_key.as_slice()), "alloy recovers the super-wallet address");
        let signed = tx.into_signed(alloy_sig);
        assert_eq!(signed.recover_signer().unwrap().0 .0, evm_address(evm_view.address_key.as_slice()));
    });

    stage(&mut stages, "ac28_p2wpkh", || {
        let quorum = btc.by_name(&["v1", "v3", "v4", "v6", "v7"]);
        p2wpkh_spend(&btc_net, &quorum, &btc_user, "ac28-btc", "op-spend", &mut ledgers);
    });

    stage(&mut stages, "validators_alone_produce_no_valid_witness", || {
        let fx = btc_fixture(&btc_view, 100_000);
        let candidate = fx.build();
        let d: [u8; 32] = candidate.signing_payloads[0].message_or_digest.as_slice().try_into().unwrap();
        let quorum = btc.by_name(&["v1", "v2", "v3", "v4", "v5"]);
        let mut l = Ledgers::default();
        let alone = network_only_signature(&btc_net, &quorum, d, BTC, &mut l);
        let n = candidate.signing_payloads.len();
        let err = BitcoinAdapter.assemble_signed_transaction(&candidate, &fx.key, &vec![compact(&alone); n]).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidSignature);
        // Put the validator-only signature into the witness by hand, with
        // either public key: the script interpreter refuses both.
        let mut tx = Psbt::decode_canonical(candidate.native_unsigned_bytes.as_slice()).unwrap().tx;
        let der = {
            let s = k256::ecdsa::Signature::from_slice(&alone.bytes.as_slice()[..64]).unwrap();
            let mut der = s.to_der().as_bytes().to_vec();
            der.push(0x01);
            der
        };
        let script = p2wpkh_script(btc_view.address_key.as_slice());
        for key in [btc_view.address_key.clone(), btc.dkg.descriptor.public_key.bytes.clone()] {
            for input in tx.inputs.iter_mut() {
                input.witness = vec![der.clone(), key.as_slice().to_vec()];
            }
            let bytes = tx.encode();
            assert!(consensus_verify(&bytes, 0, &script, fx.input_value(&tx, 0)).is_err(), "a validator-only witness must fail script verification");
        }
    });

    stage(&mut stages, "exit_sweep_is_valid_only_after_the_24h_lock_time", || {
        assert_eq!(DEFAULT_EXIT_DELAY_SECONDS, 86_400);
        let now = OBSERVED_AT as u32;
        let lock = exit_lock_time(now, DEFAULT_EXIT_DELAY_SECONDS).unwrap();
        assert_eq!(lock, now + 86_400);
        let utxos = [ExitUtxo { outpoint: outpoint_a(), value: UTXO_A }, ExitUtxo { outpoint: outpoint_b(), value: UTXO_B }];
        let sweep = ExitSweep::build(btc_view.address_key.as_slice(), &utxos, &exit_script(), 1_000, lock).unwrap();
        let outpoints: Vec<OutPoint> = utxos.iter().map(|u| u.outpoint).collect();
        let quorum = btc.by_name(&["v2", "v3", "v4", "v5", "v6"]);
        let sigs = sign_inputs(&btc_net, &quorum, &btc_user, "exit", &sweep.digests().unwrap(), &outpoints, true, "op-exit", &mut ledgers).unwrap();
        let bytes = sweep.assemble(&sigs).unwrap();
        let script = p2wpkh_script(btc_view.address_key.as_slice());
        for (i, u) in utxos.iter().enumerate() {
            consensus_verify(&bytes, i, &script, u.value).unwrap_or_else(|e| panic!("exit input {i}: {e}"));
        }
        // Finality (IsFinalTx with BIP-113 median time past), checked with the bitcoin crate.
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
        assert!(tx.is_lock_time_enabled());
        assert_eq!(tx.lock_time.to_consensus_u32(), lock);
        let height = bitcoin::absolute::Height::from_consensus(HEAD as u32).unwrap();
        let before = bitcoin::absolute::Time::from_consensus(lock - 1).unwrap();
        let after = bitcoin::absolute::Time::from_consensus(lock + 1).unwrap();
        assert!(!tx.is_absolute_timelock_satisfied(height, before), "not final before the lock time");
        assert!(tx.is_absolute_timelock_satisfied(height, after), "final after the lock time");
        // Pre-signing the exit did not block an ordinary spend of the same UTXOs.
        p2wpkh_spend(&btc_net, &quorum, &btc_user, "after-exit", "op-spend", &mut ledgers);
    });

    // Rotation W -> W2 on the Bitcoin key.
    let before_address = btc.vs[0].user_view(&btc_net, &root()).unwrap().address_key;
    let deal = share_key(BTC, 1).rotation_deal(&share_key(BTC, 2), &btc_view, &mut rng(77)).unwrap();
    stage(&mut stages, "rotation_deal_tampering_is_refused", || {
        let v1 = &btc.vs[0];
        // Another member's share.
        let err = v1.accept_user_deal(&btc_net, &deal.public, &deal.shares[&pid("v2")]).unwrap_err();
        assert_eq!(err.code, ErrorCode::ScopeMismatch);
        // A commitment whose constant term is not A_old - A_new (re-signed would need a_old).
        let mut bad = deal.public.clone();
        bad.commitment.swap(0, 1);
        assert_eq!(v1.accept_user_deal(&btc_net, &bad, &deal.shares[&pid("v1")]).unwrap_err().code, ErrorCode::InvalidSignature);
        // A deal authorized by the new share instead of the old one.
        let forged = share_key(BTC, 2).rotation_deal(&share_key(BTC, 3), &btc_view, &mut rng(78)).unwrap();
        assert_eq!(v1.accept_user_deal(&btc_net, &forged.public, &forged.shares[&pid("v1")]).unwrap_err().code, ErrorCode::InvalidSignature);
        assert_eq!(v1.user_view(&btc_net, &root()).unwrap(), btc_view, "nothing changed");
    });
    let views: Vec<UserKeyView> = btc.vs.iter().map(|v| v.accept_user_deal(&btc_net, &deal.public, &deal.shares[v.participant()]).unwrap()).collect();
    let rotated_view = views[0].clone();
    let rotated_user = btc_user.rotated(share_key(BTC, 2), rotated_view.clone(), Box::new(rng(79))).unwrap();

    stage(&mut stages, "rotation_keeps_x_u_and_the_p2wpkh_address", || {
        assert!(views.windows(2).all(|w| w[0] == w[1]));
        assert_eq!(rotated_view.address_key.as_slice(), before_address.as_slice(), "X_u byte-identical");
        assert_eq!(p2wpkh_script(rotated_view.address_key.as_slice()), p2wpkh_script(before_address.as_slice()));
        assert_eq!(p2wpkh_address(rotated_view.address_key.as_slice()), p2wpkh_address(before_address.as_slice()), "P2WPKH address byte-identical");
        // Validators absorb d = a_old - a_new: their addend commits to A_old - A_new.
        let a_old = h_c("SW/share/v1", curve_tag(BTC), &[root().as_bytes(), &[1; 32]]);
        let a_new = h_c("SW/share/v1", curve_tag(BTC), &[root().as_bytes(), &[2; 32]]);
        let d = (ProjectivePoint::GENERATOR * (a_old - a_new)).to_affine().to_encoded_point(true).as_bytes().to_vec();
        assert_eq!(rotated_view.addend_commitment[0].as_slice(), d.as_slice());
        assert_eq!(rotated_view.user_point.as_slice(), (ProjectivePoint::GENERATOR * a_new).to_affine().to_encoded_point(true).as_bytes());
        // tau_u is unchanged: it hashes the first point A_old, which the
        // rotated view still gives as A_new + D. Recomputed independently.
        let a_old_point = (ProjectivePoint::GENERATOR * a_old).to_affine().to_encoded_point(true).as_bytes().to_vec();
        assert_eq!(rotated_view.first_user_point().unwrap().as_slice(), a_old_point.as_slice());
        let tau = tweak_v2(&a_old);
        let tau_point = (ProjectivePoint::GENERATOR * tau).to_affine().to_encoded_point(true).as_bytes().to_vec();
        assert_eq!(public_tweak_point(BTC, &root(), &a_old_point).unwrap().as_slice(), tau_point.as_slice());
        let x_net = k256::PublicKey::from_sec1_bytes(rotated_view.network_public_key.as_slice()).unwrap().to_projective();
        let x_u = (ProjectivePoint::GENERATOR * a_old + x_net + ProjectivePoint::GENERATOR * tau).to_affine().to_encoded_point(true).as_bytes().to_vec();
        assert_eq!(rotated_view.address_key.as_slice(), x_u.as_slice());
        // The new share signs a P2WPKH spend under the same address.
        let quorum = btc.by_name(&["v1", "v2", "v5", "v6", "v7"]);
        p2wpkh_spend(&btc_net, &quorum, &rotated_user, "after-rotation", "op-spend", &mut ledgers);
    });

    stage(&mut stages, "ac07_old_user_share_plus_quorum_cannot_sign_after_rotation", || {
        assert_eq!(Cggmp24UserSigner::new(share_key(BTC, 1), rotated_view.clone(), Box::new(rng(80))).err().unwrap().code, ErrorCode::ScopeMismatch);
        // The old signer still holds the old view and aux; the quorum refuses to produce a signature with it.
        let quorum = btc.by_name(&["v1", "v2", "v3", "v4", "v5"]);
        let d = digest("old share after rotation");
        let p = utxo_party(UserKeyId::new(root(), BTC), &NetworkId::unchecked(REGTEST), &[0xaa; 32], 0, &op("op-old")).unwrap();
        let mut l = Ledgers::default();
        let out = sign(&btc_net, &quorum, Some(&btc_user), "ac07-old", &payload(BTC, d), &p, &mut l);
        assert!(out.is_err(), "the old share plus the quorum produced a signature");
    });

    // Committee change: 5-of-7 {v1..v7} -> 5-of-9 {v3..v7, w1..w4}; dealers v1..v5.
    let new_names: Vec<String> = ["v3", "v4", "v5", "v6", "v7", "w1", "w2", "w3", "w4"].iter().map(|s| s.to_string()).collect();
    let new_primes: Vec<Primes> = new_names
        .iter()
        .map(|n| match n.strip_prefix('v') {
            Some(k) => vp[k.parse::<usize>().unwrap() - 1].clone(),
            None => p[6 + n[1..].parse::<usize>().unwrap()].clone(),
        })
        .collect();
    stage(&mut stages, "ac06_ac26_reshare_to_5_of_9_keeps_addresses", || {
        let members: Vec<Cggmp24Secp256k1Provider> = new_names.iter().enumerate().map(|(i, n)| provider(BTC, n, 700 + i as u64)).collect();
        let dealers = btc.by_name(&["v1", "v2", "v3", "v4", "v5"]);
        let old = btc.vs[0].network_public(&btc_net).unwrap();
        let c = ceremony(BTC_NET, &new_names, 5, 2);
        let result = run_reshare(&dealers, &members.iter().collect::<Vec<_>>(), &c, &old, new_primes.clone()).unwrap();
        assert_eq!(result.descriptor.public_key, btc.dkg.descriptor.public_key, "X_net unchanged");
        assert_eq!((result.descriptor.threshold, result.descriptor.participants.len()), (5, 9));
        let new_views: Vec<UserKeyView> = members.iter().map(|m| m.user_view(&btc_net, &root()).unwrap()).collect();
        assert!(new_views.windows(2).all(|w| w[0] == w[1]));
        let nv = &new_views[0];
        assert_eq!(nv.address_key, before_address, "X_u unchanged by the reshare");
        assert_eq!(p2wpkh_address(nv.address_key.as_slice()), p2wpkh_address(before_address.as_slice()));
        assert_eq!(nv.user_point, rotated_view.user_point);
        assert_eq!(nv.addend_commitment[0], rotated_view.addend_commitment[0], "the rotation offset was reshared");
        assert_ne!(nv.addend_commitment, rotated_view.addend_commitment, "under a new polynomial");
        // Departing and replaced instances erase the old epoch.
        for v in &btc.vs {
            v.erase_key(&btc_net).unwrap();
        }
        // The user runs a new aux generation with the new committee and signs with any 5 of 9.
        let member_refs: Vec<&Cggmp24Secp256k1Provider> = members.iter().collect();
        let user9 = user_with_aux(&member_refs, share_key(BTC, 2), nv, 1, new_primes.clone(), p[13].clone());
        let quorum: Vec<&Cggmp24Secp256k1Provider> = ["v3", "w1", "w2", "w3", "w4"].iter().map(|n| members.iter().find(|m| m.participant().as_str() == *n).unwrap()).collect();
        p2wpkh_spend(&btc_net, &quorum, &user9, "after-reshare", "op-spend", &mut ledgers);
        // The old t shares plus the user share no longer sign: the old
        // instances erased them, so every validator refuses the session.
        let old_quorum = btc.by_name(&["v1", "v2", "v3", "v4", "v5"]);
        let d = digest("old committee");
        let pty = utxo_party(UserKeyId::new(root(), BTC), &NetworkId::unchecked(REGTEST), &[0xbb; 32], 0, &op("op-old-committee")).unwrap();
        let err = sign(&btc_net, &old_quorum, Some(&rotated_user), "old-committee", &payload(BTC, d), &pty, &mut Ledgers::default()).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound, "{}", err.detail);
        // The user's old-committee signer refuses the new committee's members.
        let mixed: Vec<ParticipantId> = ["v3", "w1", "w2", "w3", "w4"].iter().map(|n| pid(n)).chain([rotated_user.participant().clone()]).collect();
        assert_eq!(rotated_user.start_session(&SigningSessionId::unchecked("mixed"), &payload(BTC, d), &mixed, &pty.nonce_slot, &pty.operation).unwrap_err().code, ErrorCode::ScopeMismatch);
    });

    Life { stages }
}

#[test]
#[ignore = "about 40 minutes; CI runs it in the \"ECDSA user-share acceptance\" job with --release -- --ignored"]
fn ac01_same_share_secret_gives_identical_evm_and_p2wpkh_addresses() {
    assert_stage("ac01");
}

#[test]
#[ignore = "about 40 minutes; CI runs it in the \"ECDSA user-share acceptance\" job with --release -- --ignored"]
fn ac28_user_plus_5_of_7_sign_an_eip155_transaction_recovering_to_the_super_wallet_address() {
    assert_stage("ac28_evm");
}

#[test]
#[ignore = "about 40 minutes; CI runs it in the \"ECDSA user-share acceptance\" job with --release -- --ignored"]
fn ac28_user_plus_5_of_7_sign_a_p2wpkh_spend_that_passes_script_verification() {
    assert_stage("ac28_p2wpkh");
}

#[test]
#[ignore = "about 40 minutes; CI runs it in the \"ECDSA user-share acceptance\" job with --release -- --ignored"]
fn validators_alone_cannot_produce_a_valid_p2wpkh_witness() {
    assert_stage("validators_alone_produce_no_valid_witness");
}

#[test]
#[ignore = "about 40 minutes; CI runs it in the \"ECDSA user-share acceptance\" job with --release -- --ignored"]
fn exit_sweep_is_valid_only_after_the_24h_lock_time() {
    assert_stage("exit_sweep_is_valid_only_after_the_24h_lock_time");
}

#[test]
#[ignore = "about 40 minutes; CI runs it in the \"ECDSA user-share acceptance\" job with --release -- --ignored"]
fn rotation_deal_tampering_is_refused() {
    assert_stage("rotation_deal_tampering_is_refused");
}

#[test]
#[ignore = "about 40 minutes; CI runs it in the \"ECDSA user-share acceptance\" job with --release -- --ignored"]
fn rotation_keeps_x_u_and_the_p2wpkh_address_byte_identical() {
    assert_stage("rotation_keeps_x_u_and_the_p2wpkh_address");
}

#[test]
#[ignore = "about 40 minutes; CI runs it in the \"ECDSA user-share acceptance\" job with --release -- --ignored"]
fn ac07_old_user_share_plus_quorum_cannot_sign_after_rotation() {
    assert_stage("ac07_old_user_share_plus_quorum_cannot_sign_after_rotation");
}

#[test]
#[ignore = "about 40 minutes; CI runs it in the \"ECDSA user-share acceptance\" job with --release -- --ignored"]
fn ac06_ac26_reshare_to_5_of_9_keeps_addresses_reshares_offsets_and_retires_old_shares() {
    assert_stage("ac06_ac26_reshare_to_5_of_9_keeps_addresses");
}
