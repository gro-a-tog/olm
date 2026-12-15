//! Runs one measure of the benchmark on vodozemac, as `bench/olm.zig` runs
//! it on this library and with the same arguments:
//!
//!     bench <measure> <count> <measured>
//!
//! vodozemac takes its random bytes from rand's thread-local CSPRNG, seeded
//! once by the system, as the Zig harnesses take theirs from `std.Io`.
//! Pickles are vodozemac's own, since it writes libolm's only for accounts.
//! vodozemac has no PK signing of its own; cross-signing in matrix-rust-sdk
//! signs with its `Ed25519SecretKey`, made from the seed, which `pk-sign`
//! measures.
//!
//! The measures of version 2, which end in `-v2`, need vodozemac's feature
//! `experimental-session-config`, which matrix-rust-sdk leaves off. This
//! program, built as `bench` without it, prints `none` for them, as a
//! program does for a measure it lacks, and `bench-v2.rs` builds it with
//! the feature for those measures alone (`bench/run.sh`).
//!
//! The measures that end in `-json` pickle in vodozemac's format, as
//! `pickle-account` and the others here already do, so that in them
//! `bench/olm.zig` writes the same format.
//!
//! vodozemac's HPKE draws each of its random keys and nonces from the
//! system, three in each establishment, and its dehydration each nonce;
//! its ECIES and everything else take theirs from rand's CSPRNG.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::time::Instant;

use vodozemac::ecies::{Ecies, EstablishedEcies, InboundCreationResult, OutboundCreationResult};
use vodozemac::hpke::{
    BidirectionalCreationResult, EstablishedHpkeChannel, HpkeRecipientChannel, HpkeSenderChannel,
    RecipientCreationResult, SenderCreationResult,
};
use vodozemac::megolm::{
    GroupSession, GroupSessionPickle, InboundGroupSession, InboundGroupSessionPickle, MegolmMessage,
    SessionConfig as MegolmConfig,
};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle};
use vodozemac::pk_encryption::{PkDecryption, PkEncryption};
use vodozemac::sas::Sas;
use vodozemac::Ed25519SecretKey;

/// Counts the bytes allocated and not yet freed, only while `memory` runs,
/// so that the other measures pay one load and branch for each allocation.
struct Counting;

static COUNTING: AtomicBool = AtomicBool::new(false);
static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if COUNTING.load(Ordering::Relaxed) {
            LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        }
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            LIVE.fetch_add(new_size as isize - layout.size() as isize, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const PLAINTEXT: [u8; 1024] = [b'x'; 1024];
const PICKLE_KEY: [u8; 32] = [0x5a; 32];

/// The strings, room key and signed bytes of `bench/olm.zig`.
const SAS_INFO: &str = "MATRIX_KEY_VERIFICATION_SAS|@alice:example.org|ALICEDEVICE|hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo|@bob:example.org|BOBDEVICE|3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08|txn";
const SAS_KEY_INFO: &str = "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgALICEDEVICE@bob:example.orgBOBDEVICEtxned25519:ALICEDEVICE";
const SAS_KEY_IDS_INFO: &str = "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgALICEDEVICE@bob:example.orgBOBDEVICEtxnKEY_IDS";
const SAS_DEVICE_KEY: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo";
const SAS_KEY_IDS: &str = "ed25519:ALICEDEVICE";
const ROOM_KEY: [u8; 449] = [b'k'; 449];
const SIGNED: [u8; 300] = [b's'; 300];

/// The dehydration key, the gap between the copies `megolm-merge` merges,
/// and the messages of a QR login's secure channel of `bench/olm.zig`.
const DEHYDRATION_KEY: [u8; 32] = [0x3c; 32];
const MERGE_GAP: u32 = 4;
const LOGIN_INITIATE: &[u8] = b"MATRIX_QR_CODE_LOGIN_INITIATE";
const LOGIN_OK: &[u8] = b"MATRIX_QR_CODE_LOGIN_OK";
const LOGIN_SECRETS: [u8; 370] = [b'q'; 370];

struct Bench {
    count: usize,
    measured: bool,
    start: Option<Instant>,
}

impl Bench {
    fn begin(&mut self) -> bool {
        if self.measured {
            self.start = Some(Instant::now());
        }
        self.measured
    }

    /// Nanoseconds of one operation since `begin`.
    fn end(&self) -> Option<f64> {
        Some(self.start.unwrap().elapsed().as_nanos() as f64 / self.count as f64)
    }
}

/// Two sessions of `config` after one message each way and one more from
/// Alice, so that each has a sending and a receiving chain, as in
/// `bench/olm.zig`.
fn pair(config: SessionConfig) -> (Session, Session) {
    let alice_account = Account::new();
    let mut bob_account = Account::new();
    bob_account.generate_one_time_keys(1);
    let one_time_key = *bob_account.one_time_keys().values().next().unwrap();
    let mut alice = alice_account.create_outbound_session(config, bob_account.curve25519_key(), one_time_key).unwrap();
    let OlmMessage::PreKey(first) = alice.encrypt(b"hello").unwrap() else { panic!("not a pre-key message") };
    let mut bob = bob_account.create_inbound_session(config, alice_account.curve25519_key(), &first).unwrap().session;
    alice.decrypt(&bob.encrypt(b"reply").unwrap()).unwrap();
    let next = alice.encrypt(b"next").unwrap();
    let OlmMessage::Normal(ref message) = next else { panic!("not a normal message") };
    assert_eq!(message.version(), version_byte(config.version()));
    assert_eq!(bob.decrypt(&next).unwrap(), b"next");
    (alice, bob)
}

/// The byte that starts each message of the version, of Olm and Megolm.
fn version_byte(version: u8) -> u8 {
    version + 2
}

/// The program prints `none` for a measure it lacks.
#[cfg_attr(feature = "session-v2", allow(dead_code))]
fn lacking() -> Option<f64> {
    println!("none");
    None
}

fn account(b: &mut Bench) -> Option<f64> {
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(Account::new());
    }
    b.end()
}

fn otk50(b: &mut Bench) -> Option<f64> {
    let mut account = Account::new();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(account.generate_one_time_keys(50));
    }
    b.end()
}

fn outbound(b: &mut Bench) -> Option<f64> {
    let alice = Account::new();
    let mut bob = Account::new();
    bob.generate_one_time_keys(1);
    let one_time_key = *bob.one_time_keys().values().next().unwrap();
    let identity_key = bob.curve25519_key();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(alice.create_outbound_session(SessionConfig::version_1(), identity_key, one_time_key).unwrap());
    }
    b.end()
}

/// A first message to each of `count` accounts, which each receives: the
/// call makes the session, decrypts the message and forgets the one-time
/// key.
fn inbound(b: &mut Bench) -> Option<f64> {
    let alice = Account::new();
    let alice_key = alice.curve25519_key();
    let mut bobs: Vec<(Account, _)> = (0..b.count)
        .map(|_| {
            let mut bob = Account::new();
            bob.generate_one_time_keys(1);
            let one_time_key = *bob.one_time_keys().values().next().unwrap();
            let mut session =
                alice.create_outbound_session(SessionConfig::version_1(), bob.curve25519_key(), one_time_key).unwrap();
            let OlmMessage::PreKey(message) = session.encrypt(b"hello").unwrap() else { panic!("not a pre-key message") };
            (bob, message)
        })
        .collect();
    if !b.begin() {
        return None;
    }
    for (bob, message) in &mut bobs {
        black_box(bob.create_inbound_session(SessionConfig::version_1(), alice_key, message).unwrap());
    }
    b.end()
}

fn olm_encrypt(b: &mut Bench, config: SessionConfig) -> Option<f64> {
    let (mut alice, _bob) = pair(config);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(alice.encrypt(PLAINTEXT).unwrap());
    }
    b.end()
}

fn olm_decrypt(b: &mut Bench, config: SessionConfig) -> Option<f64> {
    let (mut alice, mut bob) = pair(config);
    let messages: Vec<OlmMessage> = (0..b.count).map(|_| alice.encrypt(PLAINTEXT).unwrap()).collect();
    if !b.begin() {
        return None;
    }
    for message in &messages {
        black_box(bob.decrypt(message).unwrap());
    }
    b.end()
}

fn megolm_encrypt(b: &mut Bench, config: MegolmConfig) -> Option<f64> {
    let mut session = GroupSession::new(config);
    assert_eq!(session.encrypt(PLAINTEXT).to_bytes()[0], version_byte(config.version()));
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(session.encrypt(PLAINTEXT));
    }
    b.end()
}

fn megolm_decrypt(b: &mut Bench, config: MegolmConfig) -> Option<f64> {
    let mut outbound = GroupSession::new(config);
    let session_key = outbound.session_key();
    let mut session = InboundGroupSession::new(&session_key, config);
    let messages: Vec<MegolmMessage> = (0..b.count).map(|_| outbound.encrypt(PLAINTEXT)).collect();
    // Another session of the key, so that the measured one starts where it
    // did, decrypts the first message back.
    let mut copy = InboundGroupSession::new(&session_key, config);
    assert_eq!(copy.decrypt(&messages[0]).unwrap().plaintext, PLAINTEXT);
    if !b.begin() {
        return None;
    }
    for message in &messages {
        black_box(session.decrypt(message).unwrap());
    }
    b.end()
}

/// `count` operations of `n` messages each, all of one session, decrypted
/// one by one: vodozemac has no batch call, so `megolm-each-<n>` and
/// `megolm-batch-<n>` both take this, as libolm's do.
fn megolm_decrypt_many(b: &mut Bench, n: usize) -> Option<f64> {
    let mut outbound = GroupSession::new(MegolmConfig::version_1());
    let mut session = InboundGroupSession::new(&outbound.session_key(), MegolmConfig::version_1());
    let messages: Vec<MegolmMessage> = (0..b.count * n).map(|_| outbound.encrypt(PLAINTEXT)).collect();
    if !b.begin() {
        return None;
    }
    for message in &messages {
        black_box(session.decrypt(message).unwrap());
    }
    b.end()
}

/// Imports a session at index 0 and exports it at `index`, so that the
/// ratchet advances by `index`; importing checks no signature.
fn advance(b: &mut Bench, index: u32) -> Option<f64> {
    let outbound = GroupSession::new(MegolmConfig::version_1());
    let exported =
        InboundGroupSession::new(&outbound.session_key(), MegolmConfig::version_1()).export_at_first_known_index();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        let mut session = InboundGroupSession::import(&exported, MegolmConfig::version_1());
        black_box(session.export_at(index).unwrap());
    }
    b.end()
}

fn pickle_session(b: &mut Bench) -> Option<f64> {
    let (alice, _bob) = pair(SessionConfig::version_1());
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(alice.pickle().encrypt(&PICKLE_KEY));
    }
    b.end()
}

fn unpickle_session(b: &mut Bench) -> Option<f64> {
    let (alice, _bob) = pair(SessionConfig::version_1());
    let pickled = alice.pickle().encrypt(&PICKLE_KEY);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(Session::from_pickle(SessionPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap()));
    }
    b.end()
}

/// Fails unless the session's pickle reads back with its ID.
fn check_session_pickle(session: &Session) {
    let pickled = session.pickle().encrypt(&PICKLE_KEY);
    let restored = Session::from_pickle(SessionPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap());
    assert_eq!(restored.session_id(), session.session_id());
}

/// The same work as `pickle-session`, which is also vodozemac's format.
fn pickle_session_json(b: &mut Bench) -> Option<f64> {
    let (alice, _bob) = pair(SessionConfig::version_1());
    check_session_pickle(&alice);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(alice.pickle().encrypt(&PICKLE_KEY));
    }
    b.end()
}

fn unpickle_session_json(b: &mut Bench) -> Option<f64> {
    let (alice, _bob) = pair(SessionConfig::version_1());
    check_session_pickle(&alice);
    let pickled = alice.pickle().encrypt(&PICKLE_KEY);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(Session::from_pickle(SessionPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap()));
    }
    b.end()
}

/// An account with fifty unpublished one-time keys.
fn account_with_keys() -> Account {
    let mut account = Account::new();
    account.generate_one_time_keys(50);
    account
}

fn pickle_account(b: &mut Bench) -> Option<f64> {
    let account = account_with_keys();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(account.pickle().encrypt(&PICKLE_KEY));
    }
    b.end()
}

fn unpickle_account(b: &mut Bench) -> Option<f64> {
    let pickled = account_with_keys().pickle().encrypt(&PICKLE_KEY);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(Account::from_pickle(AccountPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap()));
    }
    b.end()
}

/// One side of a verification by emoji, as `bench/olm.zig` measures it:
/// the key pair, the secret agreed with the other side's key, the six bytes
/// of the emoji, and both MACs in hkdf-hmac-sha256.v2.
fn sas(b: &mut Bench) -> Option<f64> {
    let peer_key = Sas::new().public_key();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        let ours = Sas::new();
        black_box(ours.public_key());
        let established = ours.diffie_hellman(peer_key).unwrap();
        black_box(established.bytes(SAS_INFO));
        black_box(established.calculate_mac(SAS_DEVICE_KEY, SAS_KEY_INFO).to_base64());
        black_box(established.calculate_mac(SAS_KEY_IDS, SAS_KEY_IDS_INFO).to_base64());
    }
    b.end()
}

fn pk_encrypt(b: &mut Bench) -> Option<f64> {
    let encryption = PkEncryption::from_key(PkDecryption::new().public_key());
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(encryption.encrypt(&ROOM_KEY).unwrap());
    }
    b.end()
}

fn pk_decrypt(b: &mut Bench) -> Option<f64> {
    let recipient = PkDecryption::new();
    let encryption = PkEncryption::from_key(recipient.public_key());
    let messages: Vec<_> = (0..b.count).map(|_| encryption.encrypt(&ROOM_KEY).unwrap()).collect();
    if !b.begin() {
        return None;
    }
    for message in &messages {
        black_box(recipient.decrypt(message).unwrap());
    }
    b.end()
}

fn pk_sign(b: &mut Bench) -> Option<f64> {
    let signing = Ed25519SecretKey::new();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(signing.sign(&SIGNED));
    }
    b.end()
}

/// Fails unless the account's pickle reads back with its identity and its
/// one-time keys.
fn check_account_pickle(account: &Account) {
    let pickled = account.pickle().encrypt(&PICKLE_KEY);
    let restored = Account::from_pickle(AccountPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap());
    assert_eq!(restored.identity_keys(), account.identity_keys());
    assert_eq!(restored.one_time_keys(), account.one_time_keys());
}

/// The same work as `pickle-account`, which is also vodozemac's format.
fn pickle_account_json(b: &mut Bench) -> Option<f64> {
    let account = account_with_keys();
    check_account_pickle(&account);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(account.pickle().encrypt(&PICKLE_KEY));
    }
    b.end()
}

fn unpickle_account_json(b: &mut Bench) -> Option<f64> {
    let account = account_with_keys();
    check_account_pickle(&account);
    let pickled = account.pickle().encrypt(&PICKLE_KEY);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(Account::from_pickle(AccountPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap()));
    }
    b.end()
}

/// Fails unless the session's pickle reads back with its key.
fn check_group_session_pickle(session: &GroupSession) {
    let pickled = session.pickle().encrypt(&PICKLE_KEY);
    let restored = GroupSession::from_pickle(GroupSessionPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap());
    assert_eq!(restored.session_key().to_base64(), session.session_key().to_base64());
}

fn pickle_megolm_outbound_json(b: &mut Bench) -> Option<f64> {
    let session = GroupSession::new(MegolmConfig::version_1());
    check_group_session_pickle(&session);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(session.pickle().encrypt(&PICKLE_KEY));
    }
    b.end()
}

fn unpickle_megolm_outbound_json(b: &mut Bench) -> Option<f64> {
    let session = GroupSession::new(MegolmConfig::version_1());
    check_group_session_pickle(&session);
    let pickled = session.pickle().encrypt(&PICKLE_KEY);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(GroupSession::from_pickle(GroupSessionPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap()));
    }
    b.end()
}

/// A session from a new outbound session's key, verified.
fn inbound_group_session() -> InboundGroupSession {
    InboundGroupSession::new(&GroupSession::new(MegolmConfig::version_1()).session_key(), MegolmConfig::version_1())
}

/// Fails unless the session's pickle reads back with its key.
fn check_inbound_group_session_pickle(session: &InboundGroupSession) {
    let pickled = session.pickle().encrypt(&PICKLE_KEY);
    let restored =
        InboundGroupSession::from_pickle(InboundGroupSessionPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap());
    assert_eq!(restored.export_at_first_known_index().to_base64(), session.export_at_first_known_index().to_base64());
}

fn pickle_megolm_inbound_json(b: &mut Bench) -> Option<f64> {
    let session = inbound_group_session();
    check_inbound_group_session_pickle(&session);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(session.pickle().encrypt(&PICKLE_KEY));
    }
    b.end()
}

fn unpickle_megolm_inbound_json(b: &mut Bench) -> Option<f64> {
    let session = inbound_group_session();
    check_inbound_group_session_pickle(&session);
    let pickled = session.pickle().encrypt(&PICKLE_KEY);
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(InboundGroupSession::from_pickle(
            InboundGroupSessionPickle::from_encrypted(&pickled, &PICKLE_KEY).unwrap(),
        ));
    }
    b.end()
}

fn dehydrate(b: &mut Bench) -> Option<f64> {
    let account = account_with_keys();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(account.to_dehydrated_device(&DEHYDRATION_KEY).unwrap());
    }
    b.end()
}

fn rehydrate(b: &mut Bench) -> Option<f64> {
    let account = account_with_keys();
    let device = account.to_dehydrated_device(&DEHYDRATION_KEY).unwrap();
    // The device holds the account's identity; vodozemac marks its one-time
    // keys published, so its calls show no count of them.
    let restored = Account::from_dehydrated_device(&device.ciphertext, &device.nonce, &DEHYDRATION_KEY).unwrap();
    assert_eq!(restored.identity_keys(), account.identity_keys());
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(Account::from_dehydrated_device(&device.ciphertext, &device.nonce, &DEHYDRATION_KEY).unwrap());
    }
    b.end()
}

/// Merges a copy of one session from its key at index `MERGE_GAP`,
/// verified, with each of `count` copies imported at index 0, as
/// `bench/olm.zig` does. Each merge moves the imported copy's latest
/// ratchet on, so each is merged once.
fn megolm_merge(b: &mut Bench) -> Option<f64> {
    let config = MegolmConfig::version_1();
    let mut outbound = GroupSession::new(config);
    let exported = InboundGroupSession::new(&outbound.session_key(), config).export_at(0).unwrap();
    for _ in 0..MERGE_GAP {
        outbound.encrypt(PLAINTEXT);
    }
    let mut verified = InboundGroupSession::new(&outbound.session_key(), config);
    let mut imported: Vec<_> = (0..b.count).map(|_| InboundGroupSession::import(&exported, config)).collect();
    let merged = verified.merge(&mut InboundGroupSession::import(&exported, config)).unwrap();
    assert_eq!(merged.first_known_index(), 0);
    if !b.begin() {
        return None;
    }
    for copy in &mut imported {
        black_box(verified.merge(copy).unwrap());
    }
    b.end()
}

/// Both ends of the ECIES channel of a QR login as one establishment opens
/// them, as in `bench/olm.zig`, and what device G decrypted of device S's
/// first message.
fn establish_ecies() -> (EstablishedEcies, EstablishedEcies, Vec<u8>) {
    let g = Ecies::new();
    let g_public_key = g.public_key();
    let OutboundCreationResult { ecies: s, message } =
        Ecies::new().establish_outbound_channel(g_public_key, LOGIN_INITIATE).unwrap();
    let InboundCreationResult { ecies: g, message: initiate } = g.establish_inbound_channel(&message).unwrap();
    (s, g, initiate)
}

/// Both ends, after the checks of `bench/olm.zig`.
fn checked_ecies() -> (EstablishedEcies, EstablishedEcies) {
    let (mut s, mut g, initiate) = establish_ecies();
    assert_eq!(initiate, LOGIN_INITIATE);
    assert_eq!(s.check_code(), g.check_code());
    assert_eq!(g.decrypt(&s.encrypt(&LOGIN_SECRETS)).unwrap(), LOGIN_SECRETS);
    (s, g)
}

fn ecies_establish(b: &mut Bench) -> Option<f64> {
    checked_ecies();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(establish_ecies());
    }
    b.end()
}

fn ecies_encrypt(b: &mut Bench) -> Option<f64> {
    let (mut s, _g) = checked_ecies();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(s.encrypt(&LOGIN_SECRETS));
    }
    b.end()
}

fn ecies_decrypt(b: &mut Bench) -> Option<f64> {
    let (mut s, mut g) = checked_ecies();
    let messages: Vec<_> = (0..b.count).map(|_| s.encrypt(&LOGIN_SECRETS)).collect();
    if !b.begin() {
        return None;
    }
    for message in &messages {
        black_box(g.decrypt(message).unwrap());
    }
    b.end()
}

/// Both ends of the HPKE channel of a QR login as one establishment opens
/// them both ways, as in `bench/olm.zig`, and what each opened of the
/// other's first message.
fn establish_hpke() -> (EstablishedHpkeChannel, EstablishedHpkeChannel, Vec<u8>, Vec<u8>) {
    let g = HpkeRecipientChannel::new();
    let SenderCreationResult { channel: s, message } =
        HpkeSenderChannel::new().establish_channel(g.public_key(), LOGIN_INITIATE, &[]).unwrap();
    let RecipientCreationResult { channel: g, message: initiate } = g.establish_channel(&message, &[]).unwrap();
    let BidirectionalCreationResult { channel: g, message: response } =
        g.establish_bidirectional_channel(LOGIN_OK, &[]);
    let BidirectionalCreationResult { channel: s, message: ok } =
        s.establish_bidirectional_channel(&response, &[]).unwrap();
    (s, g, initiate, ok)
}

/// Both ends, after the checks of `bench/olm.zig`.
fn checked_hpke() -> (EstablishedHpkeChannel, EstablishedHpkeChannel) {
    let (mut s, mut g, initiate, ok) = establish_hpke();
    assert_eq!(initiate, LOGIN_INITIATE);
    assert_eq!(ok, LOGIN_OK);
    assert_eq!(s.check_code(), g.check_code());
    assert_eq!(g.open(&s.seal(&LOGIN_SECRETS, &[]), &[]).unwrap(), LOGIN_SECRETS);
    (s, g)
}

fn hpke_establish(b: &mut Bench) -> Option<f64> {
    checked_hpke();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(establish_hpke());
    }
    b.end()
}

fn hpke_seal(b: &mut Bench) -> Option<f64> {
    let (mut s, _g) = checked_hpke();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(s.seal(&LOGIN_SECRETS, &[]));
    }
    b.end()
}

fn hpke_open(b: &mut Bench) -> Option<f64> {
    let (mut s, mut g) = checked_hpke();
    let messages: Vec<_> = (0..b.count).map(|_| s.seal(&LOGIN_SECRETS, &[])).collect();
    if !b.begin() {
        return None;
    }
    for message in &messages {
        black_box(g.open(message, &[]).unwrap());
    }
    b.end()
}

/// The bytes Alice's session keeps: its own size and what it holds on the
/// heap, which dropping it frees.
fn session_bytes(alice: Session) -> isize {
    let before = LIVE.load(Ordering::Relaxed);
    drop(alice);
    std::mem::size_of::<Session>() as isize + before - LIVE.load(Ordering::Relaxed)
}

/// An established session, and one whose five receiving chains each keep
/// forty skipped message keys, vodozemac's most.
fn memory() {
    COUNTING.store(true, Ordering::Relaxed);
    let (alice, _bob) = pair(SessionConfig::version_1());
    println!("established {}", session_bytes(alice));

    let (mut alice, mut bob) = pair(SessionConfig::version_1());
    for _ in 0..5 {
        let mut last = None;
        for _ in 0..41 {
            last = Some(bob.encrypt(b"skipped").unwrap());
        }
        alice.decrypt(&last.unwrap()).unwrap();
        bob.decrypt(&alice.encrypt(b"reply").unwrap()).unwrap();
    }
    println!("full {}", session_bytes(alice));
}

/// Public so that `bench-v2.rs` can run it.
pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: {} <measure> <count> <measured 0|1>", args[0]);
        std::process::exit(1);
    }
    let mut b = Bench { count: args[2].parse().expect("a count"), measured: args[3] == "1", start: None };
    let many = args[1].strip_prefix("megolm-each-").or_else(|| args[1].strip_prefix("megolm-batch-"));
    let ns = if let Some(n) = many {
        megolm_decrypt_many(&mut b, n.parse().expect("a count of messages"))
    } else {
        measure(&mut b, &args[1])
    };
    if let Some(ns) = ns {
        println!("{ns:.1}");
    }
}

fn measure(b: &mut Bench, name: &str) -> Option<f64> {
    match name {
        "account" => account(b),
        "otk50" => otk50(b),
        "outbound" => outbound(b),
        "inbound" => inbound(b),
        "olm-encrypt" => olm_encrypt(b, SessionConfig::version_1()),
        "olm-decrypt" => olm_decrypt(b, SessionConfig::version_1()),
        "megolm-encrypt" => megolm_encrypt(b, MegolmConfig::version_1()),
        "megolm-decrypt" => megolm_decrypt(b, MegolmConfig::version_1()),
        "advance-20" => advance(b, 1 << 20),
        "advance-24" => advance(b, 1 << 24),
        "pickle-session" => pickle_session(b),
        "unpickle-session" => unpickle_session(b),
        "pickle-account" => pickle_account(b),
        "unpickle-account" => unpickle_account(b),
        "sas" => sas(b),
        "pk-encrypt" => pk_encrypt(b),
        "pk-decrypt" => pk_decrypt(b),
        "pk-sign" => pk_sign(b),
        #[cfg(feature = "session-v2")]
        "olm-encrypt-v2" => olm_encrypt(b, SessionConfig::version_2()),
        #[cfg(feature = "session-v2")]
        "olm-decrypt-v2" => olm_decrypt(b, SessionConfig::version_2()),
        #[cfg(feature = "session-v2")]
        "megolm-encrypt-v2" => megolm_encrypt(b, MegolmConfig::version_2()),
        #[cfg(feature = "session-v2")]
        "megolm-decrypt-v2" => megolm_decrypt(b, MegolmConfig::version_2()),
        #[cfg(not(feature = "session-v2"))]
        "olm-encrypt-v2" | "olm-decrypt-v2" | "megolm-encrypt-v2" | "megolm-decrypt-v2" => lacking(),
        "pickle-account-json" => pickle_account_json(b),
        "unpickle-account-json" => unpickle_account_json(b),
        "pickle-megolm-outbound-json" => pickle_megolm_outbound_json(b),
        "unpickle-megolm-outbound-json" => unpickle_megolm_outbound_json(b),
        "pickle-megolm-inbound-json" => pickle_megolm_inbound_json(b),
        "unpickle-megolm-inbound-json" => unpickle_megolm_inbound_json(b),
        "pickle-session-json" => pickle_session_json(b),
        "unpickle-session-json" => unpickle_session_json(b),
        "dehydrate" => dehydrate(b),
        "rehydrate" => rehydrate(b),
        "megolm-merge" => megolm_merge(b),
        "ecies-establish" => ecies_establish(b),
        "ecies-encrypt" => ecies_encrypt(b),
        "ecies-decrypt" => ecies_decrypt(b),
        "hpke-establish" => hpke_establish(b),
        "hpke-seal" => hpke_seal(b),
        "hpke-open" => hpke_open(b),
        "memory" => {
            memory();
            None
        }
        other => {
            eprintln!("no measure {other}");
            std::process::exit(1);
        }
    }
}
