//! Version 2 of Olm and Megolm, which vodozemac keeps behind its feature
//! `experimental-session-config`, between vodozemac and olm's Zig API
//! (`message.Version`), each way: a session of version 2 that either side
//! starts carries messages both ways, the two write the same messages from
//! the same state, and each refuses a message of the other version.

use vodozemac::megolm::{
    DecryptionError as MegolmDecryptionError, ExportedSessionKey, GroupSession, InboundGroupSession, MegolmMessage, SessionConfig as MegolmConfig,
    SessionKey,
};
use vodozemac::olm::{Account, DecryptionError, OlmMessage, PreKeyMessage, Session, SessionConfig, SessionCreationError};
use vodozemac::{Curve25519PublicKey, base64_encode};

use crate::Check;
use crate::zig;

pub const CHECKS: &[Check] = &[
    ("olm v2: vodozemac's pre-key messages start a session of ours, out of order, and the replies cross", olm_vodozemac_to_ours),
    ("olm v2: our pre-key messages start a session in vodozemac, and the replies cross", olm_ours_to_vodozemac),
    ("olm v2: from the same state, ours and vodozemac write the same messages", olm_same_bytes),
    ("olm versions: each side refuses a pre-key or a normal message of the other version", olm_versions_cross),
    ("megolm v2: vodozemac's messages decrypt in ours at several indexes, and our export imports in vodozemac", megolm_vodozemac_to_ours),
    ("megolm v2: our messages decrypt in vodozemac at several indexes, and its export imports in ours", megolm_ours_to_vodozemac),
    ("megolm v2: from the same state, ours and vodozemac write the same keys, messages and exports", megolm_same_bytes),
    ("megolm versions: each side refuses a message of the other version", megolm_versions_cross),
];

/// The version byte that starts each Olm or Megolm message of `version`.
fn version_byte(version: u8) -> u8 {
    version + 2
}

/// The version byte of the message inside an Olm message's parts.
fn inner_version(message_type: usize, bytes: &[u8]) -> u8 {
    match OlmMessage::from_parts(message_type, bytes).unwrap() {
        OlmMessage::PreKey(m) => m.message().version(),
        OlmMessage::Normal(m) => m.version(),
    }
}

fn to_vodozemac((message_type, bytes): &(usize, Vec<u8>)) -> OlmMessage {
    OlmMessage::from_parts(*message_type, bytes).unwrap()
}

fn pre_key((message_type, bytes): &(usize, Vec<u8>)) -> PreKeyMessage {
    assert_eq!(*message_type, 0, "not a pre-key message");
    PreKeyMessage::from_bytes(bytes).unwrap()
}

/// `session` with its configuration set to `config` through vodozemac's
/// own pickle, which is JSON: a session of vodozemac's of either version
/// in any state that a libolm pickle can give it.
fn olm_with_config(session: &Session, config: SessionConfig) -> Session {
    let mut pickle = serde_json::to_value(session.pickle()).unwrap();
    pickle["config"] = serde_json::to_value(config).unwrap();
    Session::from_pickle(serde_json::from_value(pickle).unwrap())
}

fn megolm_with_config(session: &GroupSession, config: MegolmConfig) -> GroupSession {
    let mut pickle = serde_json::to_value(session.pickle()).unwrap();
    pickle["config"] = serde_json::to_value(config).unwrap();
    GroupSession::from_pickle(serde_json::from_value(pickle).unwrap())
}

fn olm_vodozemac_to_ours() {
    let alice = Account::new();
    let mut bob = zig::Account::generate([0x61; 64]);
    let bob_one_time_key = bob.generate_one_time_key([0x62; 32]);
    let mut theirs = alice
        .create_outbound_session(
            SessionConfig::version_2(),
            Curve25519PublicKey::from_bytes(bob.identity_key()),
            Curve25519PublicKey::from_bytes(bob_one_time_key),
        )
        .unwrap();
    // Two pre-key messages, the second delivered first.
    let first = theirs.encrypt(b"first").unwrap().to_parts();
    let second = theirs.encrypt(b"second").unwrap().to_parts();
    assert_eq!((first.0, second.0), (0, 0));
    assert_eq!((first.1[0], inner_version(first.0, &first.1)), (3, version_byte(2)));
    let alice_identity = alice.curve25519_key().to_bytes();
    let mut ours = zig::Session::create_inbound(&bob, Some(alice_identity), &second.1, 2).unwrap();
    assert_eq!(ours.decrypt(0, &second.1).unwrap(), b"second");
    assert_eq!(ours.decrypt(0, &first.1).unwrap(), b"first");
    assert_eq!(base64_encode(ours.id()), theirs.session_id());

    for round in 0..3u8 {
        // Our reply starts a new chain with random bytes from an `std.Io`.
        let reply = ours.encrypt(format!("reply {round}").as_bytes(), None);
        assert_eq!((reply.0, inner_version(reply.0, &reply.1)), (1, version_byte(2)));
        assert_eq!(theirs.decrypt(&to_vodozemac(&reply)).unwrap(), format!("reply {round}").as_bytes());
        let next = theirs.encrypt(b"next").unwrap().to_parts();
        assert_eq!(next.0, 1);
        assert_eq!(ours.decrypt(next.0, &next.1).unwrap(), b"next");
    }
}

fn olm_ours_to_vodozemac() {
    let mut bob = Account::new();
    bob.generate_one_time_keys(1);
    let bob_one_time_key = *bob.one_time_keys().values().next().unwrap();
    let alice = zig::Account::generate([0x63; 64]);
    // `createOutboundWithVersion`, with random bytes from an `std.Io`.
    let mut ours = zig::Session::create_outbound(&alice, bob.curve25519_key().to_bytes(), bob_one_time_key.to_bytes(), None, 2).unwrap();
    let alice_identity = Curve25519PublicKey::from_bytes(alice.identity_key());

    let mut theirs: Option<Session> = None;
    for round in 0..3u8 {
        let text = format!("from Zig, round {round}");
        let message = ours.encrypt(text.as_bytes(), None);
        assert_eq!(message.0, if round == 0 { 0 } else { 1 });
        assert_eq!(inner_version(message.0, &message.1), version_byte(2));
        let plaintext = match theirs.as_mut() {
            None => {
                let created = bob.create_inbound_session(SessionConfig::version_2(), alice_identity, &pre_key(&message)).unwrap();
                assert_eq!(created.session.session_config(), SessionConfig::version_2());
                theirs = Some(created.session);
                created.plaintext
            }
            Some(session) => session.decrypt(&to_vodozemac(&message)).unwrap(),
        };
        assert_eq!(plaintext, text.as_bytes());

        let session = theirs.as_mut().unwrap();
        let reply = format!("from vodozemac, round {round}");
        let reply_parts = session.encrypt(reply.as_bytes()).unwrap().to_parts();
        assert_eq!((reply_parts.0, inner_version(reply_parts.0, &reply_parts.1)), (1, version_byte(2)));
        assert_eq!(ours.decrypt(reply_parts.0, &reply_parts.1).unwrap(), reply.as_bytes());
    }
    assert_eq!(base64_encode(ours.id()), theirs.unwrap().session_id());
}

fn olm_same_bytes() {
    // Two sessions of ours from the same random bytes, of each version.
    // The first's libolm pickle, made version 2, gives vodozemac the
    // second's state.
    let alice = zig::Account::generate([0x64; 64]);
    let peer = Account::new();
    let one_time_key = Curve25519PublicKey::from_bytes([0x42; 32]).to_bytes();
    let identity_key = peer.curve25519_key().to_bytes();
    let v1 = zig::Session::create_outbound(&alice, identity_key, one_time_key, Some([0x65; 64]), 1).unwrap();
    let mut ours = zig::Session::create_outbound(&alice, identity_key, one_time_key, Some([0x65; 64]), 2).unwrap();
    // libolm's pickle has no room for a version.
    assert_eq!(ours.pickle(b"k").unwrap_err(), "UnsupportedVersion");
    let mut theirs = olm_with_config(&Session::from_libolm_pickle(&v1.pickle(b"k").unwrap(), b"k").unwrap(), SessionConfig::version_2());
    assert_eq!(theirs.session_config(), SessionConfig::version_2());
    assert_eq!(base64_encode(ours.id()), theirs.session_id());
    for text in [&b"one"[..], b"two, a little longer than one block of AES", b"three"] {
        assert_eq!(theirs.encrypt(text).unwrap().to_parts(), ours.encrypt(text, None));
    }
}

/// An Olm session between vodozemac's Bob and our Alice, of `version`,
/// that has carried a message each way, so that both send normal messages.
fn olm_established(version: u8) -> (zig::Session, Session) {
    let config = if version == 1 { SessionConfig::version_1() } else { SessionConfig::version_2() };
    let mut bob = Account::new();
    bob.generate_one_time_keys(1);
    let bob_one_time_key = *bob.one_time_keys().values().next().unwrap();
    let alice = zig::Account::generate([0x66; 64]);
    let mut ours = zig::Session::create_outbound(&alice, bob.curve25519_key().to_bytes(), bob_one_time_key.to_bytes(), None, version).unwrap();
    let first = ours.encrypt(b"first", None);
    let mut theirs = bob.create_inbound_session(config, Curve25519PublicKey::from_bytes(alice.identity_key()), &pre_key(&first)).unwrap().session;
    let reply = theirs.encrypt(b"reply").unwrap().to_parts();
    assert_eq!(ours.decrypt(reply.0, &reply.1).unwrap(), b"reply");
    (ours, theirs)
}

/// How our side refuses `message`, a pre-key message of the other version
/// than `version`: a session made from it refuses it in `decrypt` as
/// `BadMessageVersion`, or none is made, as `BadMessageFormat`, when reading
/// the message with the MAC of the session's version cuts off its ratchet
/// key. `src/Session.zig`'s own test of versions takes either; vodozemac
/// refuses to make the session.
fn refused_by_ours(bob: &zig::Account, alice_identity: [u8; 32], message: &[u8], version: u8) -> &'static str {
    match zig::Session::create_inbound(bob, Some(alice_identity), message, version) {
        Ok(mut session) => {
            let error = session.decrypt(0, message).unwrap_err();
            assert_eq!(error, "BadMessageVersion");
            error
        }
        Err(error) => {
            assert_eq!(error, "BadMessageFormat");
            error
        }
    }
}

fn olm_versions_cross() {
    // Pre-key messages of vodozemac's into ours, short and long. Our side
    // refuses each in a session of the other version, and the one-time key
    // stays for a session of the right one. A short message of version 1
    // loses its ratchet key under version 2's MAC, and a long one does not,
    // so both ways of refusing are reached.
    let mut bob = zig::Account::generate([0x67; 64]);
    for (theirs_version, ours_version) in [(1u8, 2u8), (2, 1)] {
        for text in [&b"hello"[..], &[0x5a; 100]] {
            let config = if theirs_version == 1 { SessionConfig::version_1() } else { SessionConfig::version_2() };
            let one_time_key = bob.generate_one_time_key([0x68 + theirs_version + text.len() as u8; 32]);
            let alice = Account::new();
            let mut theirs = alice
                .create_outbound_session(config, Curve25519PublicKey::from_bytes(bob.identity_key()), Curve25519PublicKey::from_bytes(one_time_key))
                .unwrap();
            let message = theirs.encrypt(text).unwrap().to_parts();
            let alice_identity = alice.curve25519_key().to_bytes();
            let refusal = refused_by_ours(&bob, alice_identity, &message.1, ours_version);
            if (theirs_version, text.len()) == (1, 5) {
                assert_eq!(refusal, "BadMessageFormat");
            } else if theirs_version == 1 {
                assert_eq!(refusal, "BadMessageVersion");
            }
            let mut right = zig::Session::create_inbound(&bob, Some(alice_identity), &message.1, theirs_version).unwrap();
            assert_eq!(right.decrypt(message.0, &message.1).unwrap(), text);
        }
    }

    // Pre-key messages of ours into vodozemac, which refuses to make a
    // session of the other version, and keeps the one-time key for one of
    // the right version.
    for (ours_version, theirs_version) in [(1u8, 2u8), (2, 1)] {
        let config = |version| if version == 1 { SessionConfig::version_1() } else { SessionConfig::version_2() };
        let mut bob = Account::new();
        bob.generate_one_time_keys(1);
        let one_time_key = *bob.one_time_keys().values().next().unwrap();
        let alice = zig::Account::generate([0x6a + ours_version; 64]);
        let mut ours = zig::Session::create_outbound(&alice, bob.curve25519_key().to_bytes(), one_time_key.to_bytes(), None, ours_version).unwrap();
        let message = pre_key(&ours.encrypt(b"hello", None));
        let alice_identity = Curve25519PublicKey::from_bytes(alice.identity_key());
        match bob.create_inbound_session(config(theirs_version), alice_identity, &message) {
            Err(SessionCreationError::MismatchedSessionConfig { expected, got }) => {
                assert_eq!((expected, got), (config(theirs_version), Some(config(ours_version))));
            }
            other => panic!("vodozemac made a session of version {theirs_version} from a message of version {ours_version}: {:?}", other.err()),
        }
        assert_eq!(bob.create_inbound_session(config(ours_version), alice_identity, &message).unwrap().plaintext, b"hello");
    }

    // Normal messages within a session that each side holds, written under
    // the same keys but the other version: a copy of our session, with its
    // version changed. Each side refuses them, and the session it holds
    // then takes the message of the right version.
    for (version, other) in [(1u8, 2u8), (2, 1)] {
        let (mut ours, mut theirs) = olm_established(version);
        let mut copy = ours.clone();
        copy.set_version(other);
        let crossed = copy.encrypt(b"crossed", None);
        let (expected, got) = (if version == 1 { 8 } else { 32 }, if other == 1 { 8 } else { 32 });
        match theirs.decrypt(&to_vodozemac(&crossed)) {
            Err(DecryptionError::InvalidMACLength(e, g)) => assert_eq!((e, g), (expected, got)),
            result => panic!("vodozemac's session of version {version} took a message of version {other}: {result:?}"),
        }
        let right = ours.encrypt(b"right", None);
        assert_eq!(theirs.decrypt(&to_vodozemac(&right)).unwrap(), b"right");

        let next = theirs.encrypt(b"next").unwrap().to_parts();
        assert_eq!(copy.decrypt(next.0, &next.1).unwrap_err(), "BadMessageVersion");
        assert_eq!(ours.decrypt(next.0, &next.1).unwrap(), b"next");
    }
}

fn megolm_config(version: u8) -> MegolmConfig {
    if version == 1 { MegolmConfig::version_1() } else { MegolmConfig::version_2() }
}

fn megolm_vodozemac_to_ours() {
    let mut theirs = GroupSession::new(MegolmConfig::version_2());
    let mut ours = zig::InboundSession::init(&theirs.session_key().to_bytes(), 2).unwrap();
    let messages: Vec<Vec<u8>> = (0..6).map(|i| theirs.encrypt(format!("group message {i}")).to_bytes()).collect();
    assert_eq!(messages[0][0], version_byte(2));
    for i in [3u32, 0, 5, 1, 4, 2] {
        assert_eq!(ours.decrypt(&messages[i as usize]).unwrap(), (format!("group message {i}").into_bytes(), i));
    }
    // Our export at 2 imports in vodozemac, which decrypts 2 but not 1.
    let exported = ExportedSessionKey::from_bytes(&ours.export_at(2).unwrap()).unwrap();
    let mut imported = InboundGroupSession::import(&exported, MegolmConfig::version_2());
    assert_eq!(imported.decrypt(&MegolmMessage::from_bytes(&messages[2]).unwrap()).unwrap().message_index, 2);
    assert!(matches!(
        imported.decrypt(&MegolmMessage::from_bytes(&messages[1]).unwrap()),
        Err(MegolmDecryptionError::UnknownMessageIndex(2, 1))
    ));
}

fn megolm_ours_to_vodozemac() {
    // `generateDeterministicWithVersion`.
    let mut ours = zig::OutboundSession::generate(Some([0x71; 160]), 2);
    let key = SessionKey::from_bytes(&ours.session_key()).unwrap();
    let mut theirs = InboundGroupSession::new(&key, MegolmConfig::version_2());
    assert_eq!(base64_encode(ours.id()), theirs.session_id());
    let messages: Vec<Vec<u8>> = (0..6).map(|i| ours.encrypt(format!("group message {i}").as_bytes())).collect();
    assert_eq!(messages[0][0], version_byte(2));
    for i in [0u32, 4, 2, 5, 1] {
        let decrypted = theirs.decrypt(&MegolmMessage::from_bytes(&messages[i as usize]).unwrap()).unwrap();
        assert_eq!((decrypted.plaintext, decrypted.message_index), (format!("group message {i}").into_bytes(), i));
    }
    // vodozemac's export at 3 imports in ours, which decrypts 3 but not 2.
    let mut imported = zig::InboundSession::import(&theirs.export_at(3).unwrap().to_bytes(), 2).unwrap();
    assert_eq!(imported.decrypt(&messages[3]).unwrap(), (b"group message 3".to_vec(), 3));
    assert_eq!(imported.decrypt(&messages[2]).unwrap_err(), "UnknownMessageIndex");

    // `generateWithVersion`, with random bytes from an `std.Io`.
    let mut random = zig::OutboundSession::generate(None, 2);
    let mut theirs = InboundGroupSession::new(&SessionKey::from_bytes(&random.session_key()).unwrap(), MegolmConfig::version_2());
    let message = MegolmMessage::from_bytes(&random.encrypt(b"from an std.Io")).unwrap();
    assert_eq!(theirs.decrypt(&message).unwrap().plaintext, b"from an std.Io");
}

fn megolm_same_bytes() {
    // Two outbound sessions of ours from the same random bytes, of each
    // version. The first's libolm pickle, made version 2, gives vodozemac
    // the second's state.
    let v1 = zig::OutboundSession::generate(Some([0x72; 160]), 1);
    let mut ours = zig::OutboundSession::generate(Some([0x72; 160]), 2);
    assert_eq!(ours.pickle(b"k").unwrap_err(), "UnsupportedVersion");
    let mut theirs = megolm_with_config(&GroupSession::from_libolm_pickle(&v1.pickle(b"k").unwrap(), b"k").unwrap(), MegolmConfig::version_2());
    assert_eq!(theirs.session_config(), MegolmConfig::version_2());
    assert_eq!(theirs.session_key().to_bytes(), ours.session_key());

    // Both sides' inbound sessions from that key.
    let mut our_inbound = zig::InboundSession::init(&ours.session_key(), 2).unwrap();
    let mut their_inbound = InboundGroupSession::new(&theirs.session_key(), MegolmConfig::version_2());
    for text in [&b"one"[..], b"two", b"three, which is longer than a block"] {
        let message = ours.encrypt(text);
        assert_eq!(theirs.encrypt(text).to_bytes(), message);
        let decrypted = their_inbound.decrypt(&MegolmMessage::from_bytes(&message).unwrap()).unwrap();
        assert_eq!(our_inbound.decrypt(&message).unwrap(), (decrypted.plaintext, decrypted.message_index));
    }
    for index in [0, 1, 3, 10] {
        assert_eq!(our_inbound.export_at(index).unwrap(), their_inbound.export_at(index).unwrap().to_bytes());
    }
}

fn megolm_versions_cross() {
    for (version, other) in [(1u8, 2u8), (2, 1)] {
        // vodozemac's messages into our session of the other version.
        let mut theirs = GroupSession::new(megolm_config(version));
        let key = theirs.session_key().to_bytes();
        let message = theirs.encrypt(b"hello").to_bytes();
        assert_eq!(message[0], version_byte(version));
        let mut wrong = zig::InboundSession::init(&key, other).unwrap();
        assert_eq!(wrong.decrypt(&message).unwrap_err(), "BadMessageVersion");
        let mut right = zig::InboundSession::init(&key, version).unwrap();
        assert_eq!(right.decrypt(&message).unwrap(), (b"hello".to_vec(), 0));

        // Our messages into vodozemac's session of the other version.
        let mut ours = zig::OutboundSession::generate(None, version);
        let key = SessionKey::from_bytes(&ours.session_key()).unwrap();
        let message = MegolmMessage::from_bytes(&ours.encrypt(b"hello")).unwrap();
        let (expected, got) = (if other == 1 { 8 } else { 32 }, if version == 1 { 8 } else { 32 });
        match InboundGroupSession::new(&key, megolm_config(other)).decrypt(&message) {
            Err(MegolmDecryptionError::InvalidMACLength(e, g)) => assert_eq!((e, g), (expected, got)),
            result => panic!("vodozemac's session of version {other} took a message of version {version}: {:?}", result.map(|d| d.plaintext)),
        }
        assert_eq!(InboundGroupSession::new(&key, megolm_config(version)).decrypt(&message).unwrap().plaintext, b"hello");
    }
}
