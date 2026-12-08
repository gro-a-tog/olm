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

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::time::Instant;

use vodozemac::megolm::{GroupSession, InboundGroupSession, MegolmMessage, SessionConfig as MegolmConfig};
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

/// Two sessions after one message each way and one more from Alice, so
/// that each has a sending and a receiving chain, as in `bench/olm.zig`.
fn pair() -> (Session, Session) {
    let alice_account = Account::new();
    let mut bob_account = Account::new();
    bob_account.generate_one_time_keys(1);
    let one_time_key = *bob_account.one_time_keys().values().next().unwrap();
    let mut alice = alice_account
        .create_outbound_session(SessionConfig::version_1(), bob_account.curve25519_key(), one_time_key)
        .unwrap();
    let OlmMessage::PreKey(first) = alice.encrypt(b"hello").unwrap() else { panic!("not a pre-key message") };
    let mut bob = bob_account
        .create_inbound_session(SessionConfig::version_1(), alice_account.curve25519_key(), &first)
        .unwrap()
        .session;
    alice.decrypt(&bob.encrypt(b"reply").unwrap()).unwrap();
    bob.decrypt(&alice.encrypt(b"next").unwrap()).unwrap();
    (alice, bob)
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

fn olm_encrypt(b: &mut Bench) -> Option<f64> {
    let (mut alice, _bob) = pair();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(alice.encrypt(PLAINTEXT).unwrap());
    }
    b.end()
}

fn olm_decrypt(b: &mut Bench) -> Option<f64> {
    let (mut alice, mut bob) = pair();
    let messages: Vec<OlmMessage> = (0..b.count).map(|_| alice.encrypt(PLAINTEXT).unwrap()).collect();
    if !b.begin() {
        return None;
    }
    for message in &messages {
        black_box(bob.decrypt(message).unwrap());
    }
    b.end()
}

fn megolm_encrypt(b: &mut Bench) -> Option<f64> {
    let mut session = GroupSession::new(MegolmConfig::version_1());
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(session.encrypt(PLAINTEXT));
    }
    b.end()
}

fn megolm_decrypt(b: &mut Bench) -> Option<f64> {
    let mut outbound = GroupSession::new(MegolmConfig::version_1());
    let mut session = InboundGroupSession::new(&outbound.session_key(), MegolmConfig::version_1());
    let messages: Vec<MegolmMessage> = (0..b.count).map(|_| outbound.encrypt(PLAINTEXT)).collect();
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
    let (alice, _bob) = pair();
    if !b.begin() {
        return None;
    }
    for _ in 0..b.count {
        black_box(alice.pickle().encrypt(&PICKLE_KEY));
    }
    b.end()
}

fn unpickle_session(b: &mut Bench) -> Option<f64> {
    let (alice, _bob) = pair();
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
    let (alice, _bob) = pair();
    println!("established {}", session_bytes(alice));

    let (mut alice, mut bob) = pair();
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

fn main() {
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
        "olm-encrypt" => olm_encrypt(b),
        "olm-decrypt" => olm_decrypt(b),
        "megolm-encrypt" => megolm_encrypt(b),
        "megolm-decrypt" => megolm_decrypt(b),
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
