//! vodozemac's own pickle format, JSON sealed under a 32-byte key, between
//! vodozemac and olm's Zig API (`pickleJson` and `unpickleJson`), each way,
//! for the account, both group sessions and the Olm session: what one side
//! writes, the other reads, writes back byte for byte, and goes on using.
//! An Olm session from libolm's pickle is read on both sides and kept in
//! step, and both write the same pickle after each message, until a sixth
//! chain, where they drop different chains.

use vodozemac::megolm::{
    GroupSession, GroupSessionPickle, InboundGroupSession, InboundGroupSessionPickle, MegolmMessage, SessionConfig as MegolmConfig,
};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, PreKeyMessage, Session, SessionConfig, SessionPickle};
use vodozemac::{Curve25519PublicKey, base64_encode};

use crate::Check;
use crate::zig;

pub const CHECKS: &[Check] = &[
    ("json pickles: our account reads in vodozemac, which writes it back unchanged and answers a pre-key message to its one-time key", account_ours_to_vodozemac),
    ("json pickles: vodozemac's account reads here, writes back unchanged, and answers a pre-key message to its one-time key", account_vodozemac_to_ours),
    ("json pickles: our group sessions of either version read in vodozemac, which writes them back unchanged, encrypts as ours and decrypts", megolm_ours_to_vodozemac),
    ("json pickles: vodozemac's group sessions of either version read here, write back unchanged, encrypt as vodozemac's and decrypt", megolm_vodozemac_to_ours),
    ("json pickles: our Olm sessions of either version, after an exchange, read in vodozemac, which writes them back unchanged, decrypts what was left and goes on", olm_ours_to_vodozemac),
    ("json pickles: vodozemac's Olm sessions of either version, after an exchange, read here, write back unchanged, decrypt what was left and go on", olm_vodozemac_to_ours),
    ("json pickles: an Olm session from libolm's pickle writes what vodozemac's from_libolm_pickle writes, as messages and chains arrive, up to a sixth chain", olm_from_libolm),
];

/// The key each pickle here is sealed under.
const KEY: [u8; 32] = [0x5c; 32];

fn session_config(version: u8) -> SessionConfig {
    if version == 1 { SessionConfig::version_1() } else { SessionConfig::version_2() }
}

fn megolm_config(version: u8) -> MegolmConfig {
    if version == 1 { MegolmConfig::version_1() } else { MegolmConfig::version_2() }
}

fn to_vodozemac((message_type, bytes): &(usize, Vec<u8>)) -> OlmMessage {
    OlmMessage::from_parts(*message_type, bytes).unwrap()
}

fn account_ours_to_vodozemac() {
    let mut ours = zig::Account::generate([0x81; 64]);
    let one_time_key = ours.generate_one_time_key([0x82; 32]);
    let pickled = ours.pickle_json(&KEY).unwrap();
    let mut theirs = Account::from_pickle(AccountPickle::from_encrypted(&pickled, &KEY).unwrap());
    assert_eq!(theirs.pickle().encrypt(&KEY), pickled);
    assert_eq!(theirs.curve25519_key().to_bytes(), ours.identity_key());
    assert_eq!(theirs.ed25519_key().as_bytes(), &ours.ed25519_key());
    assert!(theirs.one_time_keys().values().any(|key| key.to_bytes() == one_time_key));

    // A session of ours to that one-time key starts in vodozemac.
    let alice = zig::Account::generate([0x83; 64]);
    let mut alice_session = zig::Session::create_outbound(&alice, ours.identity_key(), one_time_key, None, 1).unwrap();
    let (message_type, first) = alice_session.encrypt(b"to an account from a pickle", None);
    assert_eq!(message_type, 0);
    let alice_identity = Curve25519PublicKey::from_bytes(alice.identity_key());
    let created = theirs.create_inbound_session(SessionConfig::version_1(), alice_identity, &PreKeyMessage::from_bytes(&first).unwrap()).unwrap();
    assert_eq!(created.plaintext, b"to an account from a pickle");
}

fn account_vodozemac_to_ours() {
    let mut theirs = Account::new();
    theirs.generate_one_time_keys(2);
    theirs.mark_keys_as_published();
    theirs.generate_fallback_key();
    theirs.generate_one_time_keys(3);
    let pickled = theirs.pickle().encrypt(&KEY);
    let ours = zig::Account::unpickle_json(&KEY, &pickled).unwrap();
    assert_eq!(ours.pickle_json(&KEY).unwrap(), pickled);
    assert_eq!(ours.identity_key(), theirs.curve25519_key().to_bytes());
    assert_eq!(&ours.ed25519_key(), theirs.ed25519_key().as_bytes());

    // A session of vodozemac's to one of its one-time keys starts here.
    let one_time_key = *theirs.one_time_keys().values().next().unwrap();
    let alice = Account::new();
    let mut alice_session = alice.create_outbound_session(SessionConfig::version_1(), theirs.curve25519_key(), one_time_key).unwrap();
    let (message_type, first) = alice_session.encrypt("to an account from vodozemac").unwrap().to_parts();
    let mut bob = zig::Session::create_inbound(&ours, Some(alice.curve25519_key().to_bytes()), &first, 1).unwrap();
    assert_eq!(bob.decrypt(message_type, &first).unwrap(), b"to an account from vodozemac");
}

fn megolm_ours_to_vodozemac() {
    for version in [1u8, 2] {
        let mut ours = zig::OutboundSession::generate(Some([0x84 + version; 160]), version);
        let session_key = ours.session_key();
        let messages: Vec<Vec<u8>> = (0..4).map(|i| ours.encrypt(format!("group message {i}").as_bytes())).collect();
        let pickled = ours.pickle_json(&KEY).unwrap();
        let mut theirs = GroupSession::from_pickle(GroupSessionPickle::from_encrypted(&pickled, &KEY).unwrap());
        assert_eq!(theirs.pickle().encrypt(&KEY), pickled);
        assert_eq!(theirs.session_key().to_bytes(), ours.session_key());
        assert_eq!(theirs.encrypt("the same message").to_bytes(), ours.encrypt(b"the same message"));

        // Our inbound session, after two messages, keeps its first index.
        let mut our_inbound = zig::InboundSession::init(&session_key, version).unwrap();
        for i in [1usize, 2] {
            assert_eq!(our_inbound.decrypt(&messages[i]).unwrap().1, i as u32);
        }
        let pickled = our_inbound.pickle_json(&KEY).unwrap();
        let mut their_inbound = InboundGroupSession::from_pickle(InboundGroupSessionPickle::from_encrypted(&pickled, &KEY).unwrap());
        // The same bytes carry the same config: InboundGroupSession has no getter for it.
        assert_eq!(their_inbound.pickle().encrypt(&KEY), pickled);
        for i in [3usize, 0] {
            let decrypted = their_inbound.decrypt(&MegolmMessage::from_bytes(&messages[i]).unwrap()).unwrap();
            assert_eq!((decrypted.plaintext, decrypted.message_index), (format!("group message {i}").into_bytes(), i as u32));
        }
    }
}

fn megolm_vodozemac_to_ours() {
    for version in [1u8, 2] {
        let mut theirs = GroupSession::new(megolm_config(version));
        let session_key = theirs.session_key();
        let messages: Vec<Vec<u8>> = (0..4).map(|i| theirs.encrypt(format!("group message {i}")).to_bytes()).collect();
        let pickled = theirs.pickle().encrypt(&KEY);
        let mut ours = zig::OutboundSession::unpickle_json(&KEY, &pickled).unwrap();
        assert_eq!(ours.pickle_json(&KEY).unwrap(), pickled);
        assert_eq!(ours.session_key(), theirs.session_key().to_bytes());
        assert_eq!(ours.encrypt(b"the same message"), theirs.encrypt("the same message").to_bytes());

        let mut their_inbound = InboundGroupSession::new(&session_key, megolm_config(version));
        for i in [1usize, 2] {
            assert_eq!(their_inbound.decrypt(&MegolmMessage::from_bytes(&messages[i]).unwrap()).unwrap().message_index, i as u32);
        }
        let pickled = their_inbound.pickle().encrypt(&KEY);
        let mut our_inbound = zig::InboundSession::unpickle_json(&KEY, &pickled).unwrap();
        assert_eq!(our_inbound.pickle_json(&KEY).unwrap(), pickled);
        for i in [3usize, 0] {
            assert_eq!(our_inbound.decrypt(&messages[i]).unwrap(), (format!("group message {i}").into_bytes(), i as u32));
        }
    }
}

/// The messages an exchange left unread, each with its text.
struct Withheld {
    to_alice: Vec<((usize, Vec<u8>), String)>,
    to_bob: Vec<((usize, Vec<u8>), String)>,
}

/// The exchange of `src/Session.zig`'s tests between two sessions of
/// ours: Alice sends a0 to a2, and Bob's session starts from a2; Bob sends
/// b0 to b2, and Alice reads b2 and b0; Alice sends c0 to c4, and Bob reads
/// c4 and c1; Bob sends d0 to d2, and Alice reads d2. Each side is left
/// with two receiving chains, each with keys skipped, Alice's ratchet
/// inactive and Bob's active.
fn our_exchange(version: u8) -> (zig::Session, zig::Session, Withheld) {
    let alice_account = zig::Account::generate([0x91; 64]);
    let mut bob_account = zig::Account::generate([0x92; 64]);
    let one_time_key = bob_account.generate_one_time_key([0x93; 32]);
    let mut alice = zig::Session::create_outbound(&alice_account, bob_account.identity_key(), one_time_key, Some([0x94; 64]), version).unwrap();
    let send = |session: &mut zig::Session, prefix: char, count: usize, seed: u8| -> Vec<(usize, Vec<u8>)> {
        (0..count).map(|i| session.encrypt(format!("{prefix}{i}").as_bytes(), Some([seed; 32]))).collect()
    };
    let a = send(&mut alice, 'a', 3, 0);
    let mut bob = zig::Session::create_inbound(&bob_account, Some(alice_account.identity_key()), &a[2].1, version).unwrap();
    assert_eq!(bob.decrypt(a[2].0, &a[2].1).unwrap(), b"a2");
    let b = send(&mut bob, 'b', 3, 0x95);
    for i in [2, 0] {
        assert_eq!(alice.decrypt(b[i].0, &b[i].1).unwrap(), format!("b{i}").as_bytes());
    }
    let c = send(&mut alice, 'c', 5, 0x96);
    for i in [4, 1] {
        assert_eq!(bob.decrypt(c[i].0, &c[i].1).unwrap(), format!("c{i}").as_bytes());
    }
    let d = send(&mut bob, 'd', 3, 0x97);
    assert_eq!(alice.decrypt(d[2].0, &d[2].1).unwrap(), b"d2");
    let pick = |messages: &[(usize, Vec<u8>)], prefix: char, indexes: &[usize]| -> Vec<((usize, Vec<u8>), String)> {
        indexes.iter().map(|&i| (messages[i].clone(), format!("{prefix}{i}"))).collect()
    };
    let mut to_bob = pick(&a, 'a', &[0, 1]);
    to_bob.extend(pick(&c, 'c', &[0, 2, 3]));
    let mut to_alice = pick(&b, 'b', &[1]);
    to_alice.extend(pick(&d, 'd', &[0, 1]));
    (alice, bob, Withheld { to_alice, to_bob })
}

/// The same exchange between two sessions of vodozemac's.
fn their_exchange(version: u8) -> (Session, Session, Withheld) {
    let alice_account = Account::new();
    let mut bob_account = Account::new();
    bob_account.generate_one_time_keys(1);
    let one_time_key = *bob_account.one_time_keys().values().next().unwrap();
    let mut alice = alice_account.create_outbound_session(session_config(version), bob_account.curve25519_key(), one_time_key).unwrap();
    let send = |session: &mut Session, prefix: char, count: usize| -> Vec<(usize, Vec<u8>)> {
        (0..count).map(|i| session.encrypt(format!("{prefix}{i}")).unwrap().to_parts()).collect()
    };
    let a = send(&mut alice, 'a', 3);
    let OlmMessage::PreKey(first) = to_vodozemac(&a[2]) else { panic!("a2 is no pre-key message") };
    let created = bob_account.create_inbound_session(session_config(version), alice_account.curve25519_key(), &first).unwrap();
    assert_eq!(created.plaintext, b"a2");
    let mut bob = created.session;
    let b = send(&mut bob, 'b', 3);
    for i in [2, 0] {
        assert_eq!(alice.decrypt(&to_vodozemac(&b[i])).unwrap(), format!("b{i}").as_bytes());
    }
    let c = send(&mut alice, 'c', 5);
    for i in [4, 1] {
        assert_eq!(bob.decrypt(&to_vodozemac(&c[i])).unwrap(), format!("c{i}").as_bytes());
    }
    let d = send(&mut bob, 'd', 3);
    assert_eq!(alice.decrypt(&to_vodozemac(&d[2])).unwrap(), b"d2");
    let pick = |messages: &[(usize, Vec<u8>)], prefix: char, indexes: &[usize]| -> Vec<((usize, Vec<u8>), String)> {
        indexes.iter().map(|&i| (messages[i].clone(), format!("{prefix}{i}"))).collect()
    };
    let mut to_bob = pick(&a, 'a', &[0, 1]);
    to_bob.extend(pick(&c, 'c', &[0, 2, 3]));
    let mut to_alice = pick(&b, 'b', &[1]);
    to_alice.extend(pick(&d, 'd', &[0, 1]));
    (alice, bob, Withheld { to_alice, to_bob })
}

fn olm_ours_to_vodozemac() {
    for version in [1u8, 2] {
        let (mut our_alice, mut our_bob, withheld) = our_exchange(version);
        let read = |ours: &zig::Session| {
            let pickled = ours.pickle_json(&KEY).unwrap();
            let theirs = Session::from_pickle(SessionPickle::from_encrypted(&pickled, &KEY).unwrap());
            assert_eq!(theirs.pickle().encrypt(&KEY), pickled);
            theirs
        };
        let mut alice = read(&our_alice);
        let mut bob = read(&our_bob);
        assert_eq!(bob.session_config(), session_config(version));
        assert_eq!(alice.session_id(), base64_encode(our_alice.id()));
        for (message, text) in &withheld.to_bob {
            assert_eq!(bob.decrypt(&to_vodozemac(message)).unwrap(), text.as_bytes());
        }
        for (message, text) in &withheld.to_alice {
            assert_eq!(alice.decrypt(&to_vodozemac(message)).unwrap(), text.as_bytes());
        }
        // Bob's ratchet is active, so both copies write the same message.
        let next = bob.encrypt("e0").unwrap().to_parts();
        assert_eq!(our_bob.encrypt(b"e0", None), next);
        assert_eq!(our_alice.decrypt(next.0, &next.1).unwrap(), b"e0");
        // Alice's starts a new chain, which both copies of Bob read.
        let reply = alice.encrypt("f0").unwrap().to_parts();
        assert_eq!(our_bob.decrypt(reply.0, &reply.1).unwrap(), b"f0");
        assert_eq!(bob.decrypt(&to_vodozemac(&reply)).unwrap(), b"f0");
    }
}

fn olm_vodozemac_to_ours() {
    for version in [1u8, 2] {
        let (mut their_alice, mut their_bob, withheld) = their_exchange(version);
        let read = |theirs: &Session| {
            let pickled = theirs.pickle().encrypt(&KEY);
            let ours = zig::Session::unpickle_json(&KEY, &pickled).unwrap();
            assert_eq!(ours.pickle_json(&KEY).unwrap(), pickled);
            ours
        };
        let mut alice = read(&their_alice);
        let mut bob = read(&their_bob);
        assert_eq!(base64_encode(bob.id()), their_bob.session_id());
        for (message, text) in &withheld.to_bob {
            assert_eq!(bob.decrypt(message.0, &message.1).unwrap(), text.as_bytes());
        }
        for (message, text) in &withheld.to_alice {
            assert_eq!(alice.decrypt(message.0, &message.1).unwrap(), text.as_bytes());
        }
        let next = bob.encrypt(b"e0", None);
        assert_eq!(their_bob.encrypt("e0").unwrap().to_parts(), next);
        assert_eq!(their_alice.decrypt(&to_vodozemac(&next)).unwrap(), b"e0");
        // Alice's new chain, from random bytes of an `std.Io`.
        let reply = alice.encrypt(b"f0", None);
        assert_eq!(their_bob.decrypt(&to_vodozemac(&reply)).unwrap(), b"f0");
        assert_eq!(bob.decrypt(reply.0, &reply.1).unwrap(), b"f0");
    }
}

/// The ratchet key that `session` drew when its last `encrypt` began a new
/// chain, from its pickle, for ours to take as its seed.
fn drawn_ratchet_key(session: &Session) -> [u8; 32] {
    let pickle = serde_json::to_value(session.pickle()).unwrap();
    serde_json::from_value(pickle["sending_ratchet"]["active_ratchet"]["ratchet_key"].clone()).unwrap()
}

/// The ratchet keys of a session's receiving chains, in vodozemac's order.
fn chain_keys(session: &Session) -> Vec<[u8; 32]> {
    let pickle = serde_json::to_value(session.pickle()).unwrap();
    pickle["receiving_chains"]["inner"]
        .as_array()
        .unwrap()
        .iter()
        .map(|chain| serde_json::from_value(chain["ratchet_key"].clone()).unwrap())
        .collect()
}

fn olm_from_libolm() {
    // Alice's session of the exchange, through libolm's pickle into both
    // sides: vodozemac keeps libolm's order of its chains and keys.
    let (our_alice, mut bob, withheld) = our_exchange(1);
    let libolm = our_alice.pickle(b"libolm-key").unwrap();
    let mut theirs = Session::from_libolm_pickle(&libolm, b"libolm-key").unwrap();
    let mut ours = zig::Session::unpickle(b"libolm-key", &libolm).unwrap();
    let same = |ours: &zig::Session, theirs: &Session| assert_eq!(ours.pickle_json(&KEY).unwrap(), theirs.pickle().encrypt(&KEY));
    same(&ours, &theirs);
    let [b2, b1] = <[[u8; 32]; 2]>::try_from(chain_keys(&theirs)).unwrap();

    // More of Bob's messages on the newer chain, two of three skipped: the
    // new keys go after libolm's. A key of libolm's goes when its message
    // arrives.
    let more: Vec<(usize, Vec<u8>)> = (3..6).map(|i| bob.encrypt(format!("d{i}").as_bytes(), None)).collect();
    for message in [&more[2], &withheld.to_alice[1].0] {
        let text = theirs.decrypt(&to_vodozemac(message)).unwrap();
        assert_eq!(ours.decrypt(message.0, &message.1).unwrap(), text);
        same(&ours, &theirs);
    }

    // Four new chains of Bob's, each after a reply of Alice's that starts
    // a new chain of hers, drawn by vodozemac and taken by ours.
    for round in 0..4u8 {
        let text = format!("reply {round}");
        let reply = theirs.encrypt(&text).unwrap().to_parts();
        assert_eq!(ours.encrypt(text.as_bytes(), Some(drawn_ratchet_key(&theirs))), reply);
        assert_eq!(bob.decrypt(reply.0, &reply.1).unwrap(), text.as_bytes());
        let next: Vec<(usize, Vec<u8>)> = (0..3).map(|i| bob.encrypt(format!("next {round} {i}").as_bytes(), Some([0xa0 + round; 32]))).collect();
        assert_eq!(theirs.decrypt(&to_vodozemac(&next[2])).unwrap(), format!("next {round} 2").as_bytes());
        assert_eq!(ours.decrypt(next[2].0, &next[2].1).unwrap(), format!("next {round} 2").as_bytes());
        if round < 3 {
            same(&ours, &theirs);
        }
    }

    // A sixth chain: ours drops B1, the oldest, as libolm does, and
    // vodozemac the first in its order, B2, the newer of libolm's.
    assert_ne!(ours.pickle_json(&KEY).unwrap(), theirs.pickle().encrypt(&KEY));
    let their_chains = chain_keys(&theirs);
    assert_eq!((their_chains.len(), their_chains[0]), (5, b1));
    assert!(!their_chains.contains(&b2));
    let our_chains = chain_keys(&Session::from_pickle(SessionPickle::from_encrypted(&ours.pickle_json(&KEY).unwrap(), &KEY).unwrap()));
    assert_eq!((our_chains.len(), our_chains[0]), (5, b2));
    assert!(!our_chains.contains(&b1));

    // So a message withheld on B2 reads only here, and one on B1 only
    // there. vodozemac, whose ratchet is inactive, makes a sender chain
    // for the message on a chain it no longer has, and keeps it when the
    // message fails; ours refuses the message and stays as it was.
    let (on_b1, text_b1) = &withheld.to_alice[0];
    let (on_b2, text_b2) = &withheld.to_alice[2];
    let before = ours.pickle_json(&KEY).unwrap();
    assert_eq!(ours.decrypt(on_b1.0, &on_b1.1).unwrap_err(), "AuthenticationFailed");
    assert_eq!(ours.pickle_json(&KEY).unwrap(), before);
    assert_eq!(ours.decrypt(on_b2.0, &on_b2.1).unwrap(), text_b2.as_bytes());
    let state = |session: &Session| serde_json::to_value(session.pickle()).unwrap()["sending_ratchet"]["type"].clone();
    assert_eq!(state(&theirs), "inactive");
    assert!(theirs.decrypt(&to_vodozemac(on_b2)).is_err());
    assert_eq!(state(&theirs), "active");
    assert_eq!(theirs.decrypt(&to_vodozemac(on_b1)).unwrap(), text_b1.as_bytes());
}
