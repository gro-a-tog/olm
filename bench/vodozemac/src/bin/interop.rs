//! Olm and Megolm between vodozemac and this library's C API, each way:
//! messages, keys and pickles that one writes, the other reads. Where a
//! pickle hands vodozemac the same state as ours, both must then write the
//! same bytes.
//!
//! `zig build interop-vodozemac` builds it against this library's static
//! library and runs it. It prints each check as it passes and panics on
//! the first that fails.

use std::ffi::{CStr, c_char, c_void};

use vodozemac::megolm::{
    ExportedSessionKey, GroupSession, InboundGroupSession, MegolmMessage, SessionConfig as MegolmConfig, SessionKey,
};
use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig};
use vodozemac::{Curve25519PublicKey, base64_decode, base64_encode};

unsafe extern "C" {
    fn olm_error() -> usize;

    fn olm_account_size() -> usize;
    fn olm_account(memory: *mut c_void) -> *mut c_void;
    fn olm_account_last_error(account: *const c_void) -> *const c_char;
    fn olm_create_account(account: *mut c_void, random: *mut u8, random_length: usize) -> usize;
    fn olm_account_identity_keys(account: *mut c_void, out: *mut u8, length: usize) -> usize;
    fn olm_account_generate_one_time_keys(account: *mut c_void, count: usize, random: *mut u8, random_length: usize) -> usize;
    fn olm_account_one_time_keys(account: *mut c_void, out: *mut u8, length: usize) -> usize;
    fn olm_account_sign(account: *mut c_void, message: *const u8, length: usize, out: *mut u8, out_length: usize) -> usize;
    fn olm_pickle_account_length(account: *const c_void) -> usize;
    fn olm_pickle_account(account: *mut c_void, key: *const u8, key_length: usize, out: *mut u8, length: usize) -> usize;
    fn olm_unpickle_account(account: *mut c_void, key: *const u8, key_length: usize, pickled: *mut u8, length: usize) -> usize;

    fn olm_session_size() -> usize;
    fn olm_session(memory: *mut c_void) -> *mut c_void;
    fn olm_session_last_error(session: *const c_void) -> *const c_char;
    fn olm_create_outbound_session(
        session: *mut c_void,
        account: *const c_void,
        identity_key: *const u8,
        identity_key_length: usize,
        one_time_key: *const u8,
        one_time_key_length: usize,
        random: *mut u8,
        random_length: usize,
    ) -> usize;
    fn olm_create_inbound_session_from(
        session: *mut c_void,
        account: *mut c_void,
        identity_key: *const u8,
        identity_key_length: usize,
        message: *mut u8,
        message_length: usize,
    ) -> usize;
    fn olm_session_id(session: *mut c_void, out: *mut u8, length: usize) -> usize;
    fn olm_encrypt_message_type(session: *const c_void) -> usize;
    fn olm_encrypt_random_length(session: *const c_void) -> usize;
    fn olm_encrypt_message_length(session: *const c_void, plaintext_length: usize) -> usize;
    fn olm_encrypt(
        session: *mut c_void,
        plaintext: *const u8,
        plaintext_length: usize,
        random: *mut u8,
        random_length: usize,
        message: *mut u8,
        message_length: usize,
    ) -> usize;
    fn olm_decrypt(
        session: *mut c_void,
        message_type: usize,
        message: *mut u8,
        message_length: usize,
        plaintext: *mut u8,
        max_plaintext_length: usize,
    ) -> usize;
    fn olm_pickle_session_length(session: *const c_void) -> usize;
    fn olm_pickle_session(session: *mut c_void, key: *const u8, key_length: usize, out: *mut u8, length: usize) -> usize;

    fn olm_outbound_group_session_size() -> usize;
    fn olm_outbound_group_session(memory: *mut c_void) -> *mut c_void;
    fn olm_outbound_group_session_last_error(session: *const c_void) -> *const c_char;
    fn olm_init_outbound_group_session(session: *mut c_void, random: *mut u8, random_length: usize) -> usize;
    fn olm_group_encrypt_message_length(session: *mut c_void, plaintext_length: usize) -> usize;
    fn olm_group_encrypt(session: *mut c_void, plaintext: *const u8, plaintext_length: usize, out: *mut u8, length: usize) -> usize;
    fn olm_outbound_group_session_key_length(session: *const c_void) -> usize;
    fn olm_outbound_group_session_key(session: *mut c_void, out: *mut u8, length: usize) -> usize;
    fn olm_pickle_outbound_group_session_length(session: *const c_void) -> usize;
    fn olm_pickle_outbound_group_session(session: *mut c_void, key: *const u8, key_length: usize, out: *mut u8, length: usize) -> usize;

    fn olm_inbound_group_session_size() -> usize;
    fn olm_inbound_group_session(memory: *mut c_void) -> *mut c_void;
    fn olm_inbound_group_session_last_error(session: *const c_void) -> *const c_char;
    fn olm_init_inbound_group_session(session: *mut c_void, key: *const u8, length: usize) -> usize;
    fn olm_import_inbound_group_session(session: *mut c_void, key: *const u8, length: usize) -> usize;
    fn olm_group_decrypt(
        session: *mut c_void,
        message: *mut u8,
        message_length: usize,
        plaintext: *mut u8,
        max_plaintext_length: usize,
        message_index: *mut u32,
    ) -> usize;
    fn olm_export_inbound_group_session_length(session: *const c_void) -> usize;
    fn olm_export_inbound_group_session(session: *mut c_void, out: *mut u8, length: usize, index: u32) -> usize;
    fn olm_pickle_inbound_group_session_length(session: *const c_void) -> usize;
    fn olm_pickle_inbound_group_session(session: *mut c_void, key: *const u8, key_length: usize, out: *mut u8, length: usize) -> usize;
}

/// An object of our C API in memory of its own.
struct Object {
    _memory: Vec<u64>,
    ptr: *mut c_void,
    last_error: unsafe extern "C" fn(*const c_void) -> *const c_char,
}

impl Object {
    fn new(
        size: usize,
        make: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        last_error: unsafe extern "C" fn(*const c_void) -> *const c_char,
    ) -> Object {
        let mut memory = vec![0u64; size.div_ceil(8)];
        let ptr = unsafe { make(memory.as_mut_ptr().cast()) };
        Object { _memory: memory, ptr, last_error }
    }

    /// Panics with the object's last error when `result` is the error value.
    fn check(&self, result: usize, what: &str) -> usize {
        if result == unsafe { olm_error() } {
            let reason = unsafe { CStr::from_ptr((self.last_error)(self.ptr)) };
            panic!("{what} failed: {}", reason.to_string_lossy());
        }
        result
    }
}

fn account() -> Object {
    Object::new(unsafe { olm_account_size() }, olm_account, olm_account_last_error)
}

fn session() -> Object {
    Object::new(unsafe { olm_session_size() }, olm_session, olm_session_last_error)
}

fn new_account(seed: u8) -> Object {
    let account = account();
    let mut random = [seed; 64];
    account.check(unsafe { olm_create_account(account.ptr, random.as_mut_ptr(), random.len()) }, "olm_create_account");
    account
}

fn identity_key(account: &Object) -> String {
    let mut json = [0u8; 256];
    let n = account.check(unsafe { olm_account_identity_keys(account.ptr, json.as_mut_ptr(), json.len()) }, "identity keys");
    String::from_utf8(json[15..15 + 43].to_vec()).unwrap_or_else(|_| panic!("{:?}", &json[..n]))
}

fn generate_one_time_key(account: &Object, seed: u8) -> String {
    let mut random = [seed; 32];
    account.check(unsafe { olm_account_generate_one_time_keys(account.ptr, 1, random.as_mut_ptr(), 32) }, "one-time keys");
    let mut json = [0u8; 256];
    account.check(unsafe { olm_account_one_time_keys(account.ptr, json.as_mut_ptr(), json.len()) }, "one-time keys");
    String::from_utf8(json[25..25 + 43].to_vec()).unwrap()
}

fn encrypt(session: &Object, plaintext: &[u8], seed: u8) -> (usize, String) {
    unsafe {
        let message_type = olm_encrypt_message_type(session.ptr);
        let mut random = vec![seed; olm_encrypt_random_length(session.ptr)];
        let mut out = vec![0u8; olm_encrypt_message_length(session.ptr, plaintext.len())];
        let n = session.check(
            olm_encrypt(session.ptr, plaintext.as_ptr(), plaintext.len(), random.as_mut_ptr(), random.len(), out.as_mut_ptr(), out.len()),
            "olm_encrypt",
        );
        out.truncate(n);
        (message_type, String::from_utf8(out).unwrap())
    }
}

fn decrypt(session: &Object, message_type: usize, message: &str) -> Vec<u8> {
    let mut copy = message.as_bytes().to_vec();
    let mut out = vec![0u8; copy.len()];
    let n = session.check(
        unsafe { olm_decrypt(session.ptr, message_type, copy.as_mut_ptr(), copy.len(), out.as_mut_ptr(), out.len()) },
        "olm_decrypt",
    );
    out.truncate(n);
    out
}

fn to_vodozemac(message_type: usize, message: &str) -> OlmMessage {
    OlmMessage::from_parts(message_type, &base64_decode(message).unwrap()).unwrap()
}

fn from_vodozemac(message: &OlmMessage) -> (usize, String) {
    let (message_type, bytes) = message.to_parts();
    (message_type, base64_encode(bytes))
}

fn pickle(object: &Object, length: unsafe extern "C" fn(*const c_void) -> usize, write: unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize) -> usize, key: &[u8]) -> String {
    let mut out = vec![0u8; unsafe { length(object.ptr) }];
    let n = object.check(unsafe { write(object.ptr, key.as_ptr(), key.len(), out.as_mut_ptr(), out.len()) }, "pickle");
    out.truncate(n);
    String::from_utf8(out).unwrap()
}

fn olm_ours_to_vodozemac() {
    let mut bob = Account::new();
    bob.generate_one_time_keys(1);
    let bob_one_time_key = *bob.one_time_keys().values().next().unwrap();
    let alice = new_account(1);
    let ours = session();
    let identity = bob.curve25519_key().to_base64();
    let one_time = bob_one_time_key.to_base64();
    let mut random = [2u8; 64];
    ours.check(
        unsafe { olm_create_outbound_session(ours.ptr, alice.ptr, identity.as_ptr(), 43, one_time.as_ptr(), 43, random.as_mut_ptr(), 64) },
        "olm_create_outbound_session",
    );
    let alice_identity = Curve25519PublicKey::from_base64(&identity_key(&alice)).unwrap();

    let mut theirs: Option<Session> = None;
    for round in 0..3u8 {
        let text = format!("from Zig, round {round}");
        let (message_type, message) = encrypt(&ours, text.as_bytes(), 10 + round);
        assert_eq!(message_type, if round == 0 { 0 } else { 1 });
        let plaintext = match (to_vodozemac(message_type, &message), theirs.as_mut()) {
            (OlmMessage::PreKey(pre_key), None) => {
                let created = bob.create_inbound_session(SessionConfig::version_1(), alice_identity, &pre_key).unwrap();
                theirs = Some(created.session);
                created.plaintext
            }
            (message, Some(session)) => session.decrypt(&message).unwrap(),
            _ => panic!("a pre-key message arrived after the session began"),
        };
        assert_eq!(plaintext, text.as_bytes());

        let session = theirs.as_mut().unwrap();
        let reply = format!("from vodozemac, round {round}");
        let (reply_type, reply_message) = from_vodozemac(&session.encrypt(reply.as_bytes()).unwrap());
        assert_eq!(reply_type, 1);
        assert_eq!(decrypt(&ours, reply_type, &reply_message), reply.as_bytes());
    }
    let mut id = [0u8; 64];
    let n = ours.check(unsafe { olm_session_id(ours.ptr, id.as_mut_ptr(), id.len()) }, "olm_session_id");
    assert_eq!(theirs.unwrap().session_id().as_bytes(), &id[..n]);
}

fn olm_vodozemac_to_ours() {
    let alice = Account::new();
    let bob = new_account(3);
    let bob_one_time_key = generate_one_time_key(&bob, 4);
    let mut theirs = alice
        .create_outbound_session(
            SessionConfig::version_1(),
            Curve25519PublicKey::from_base64(&identity_key(&bob)).unwrap(),
            Curve25519PublicKey::from_base64(&bob_one_time_key).unwrap(),
        )
        .unwrap();
    // Two pre-key messages, the second delivered first.
    let (first_type, first) = from_vodozemac(&theirs.encrypt(b"first").unwrap());
    let (second_type, second) = from_vodozemac(&theirs.encrypt(b"second").unwrap());
    assert_eq!((first_type, second_type), (0, 0));
    let ours = session();
    let alice_identity = alice.curve25519_key().to_base64();
    let mut copy = second.clone().into_bytes();
    ours.check(
        unsafe { olm_create_inbound_session_from(ours.ptr, bob.ptr, alice_identity.as_ptr(), 43, copy.as_mut_ptr(), copy.len()) },
        "olm_create_inbound_session_from",
    );
    assert_eq!(decrypt(&ours, 0, &second), b"second");
    assert_eq!(decrypt(&ours, 0, &first), b"first");

    for round in 0..3u8 {
        let (reply_type, reply) = encrypt(&ours, b"reply", 20 + round);
        assert_eq!(theirs.decrypt(&to_vodozemac(reply_type, &reply)).unwrap(), b"reply");
        let (next_type, next) = from_vodozemac(&theirs.encrypt(b"next").unwrap());
        assert_eq!(decrypt(&ours, next_type, &next), b"next");
    }
}

fn outbound_group_session(seed: u8) -> Object {
    let session = Object::new(
        unsafe { olm_outbound_group_session_size() },
        olm_outbound_group_session,
        olm_outbound_group_session_last_error,
    );
    let mut random = [seed; 160];
    session.check(unsafe { olm_init_outbound_group_session(session.ptr, random.as_mut_ptr(), random.len()) }, "init outbound");
    session
}

fn inbound_group_session() -> Object {
    Object::new(unsafe { olm_inbound_group_session_size() }, olm_inbound_group_session, olm_inbound_group_session_last_error)
}

fn group_encrypt(session: &Object, plaintext: &[u8]) -> String {
    let mut out = vec![0u8; unsafe { olm_group_encrypt_message_length(session.ptr, plaintext.len()) }];
    let n = session.check(
        unsafe { olm_group_encrypt(session.ptr, plaintext.as_ptr(), plaintext.len(), out.as_mut_ptr(), out.len()) },
        "olm_group_encrypt",
    );
    out.truncate(n);
    String::from_utf8(out).unwrap()
}

fn group_session_key(session: &Object) -> String {
    let mut out = vec![0u8; unsafe { olm_outbound_group_session_key_length(session.ptr) }];
    let n = session.check(unsafe { olm_outbound_group_session_key(session.ptr, out.as_mut_ptr(), out.len()) }, "session key");
    out.truncate(n);
    String::from_utf8(out).unwrap()
}

fn group_decrypt(session: &Object, message: &str) -> (Vec<u8>, u32) {
    let mut copy = message.as_bytes().to_vec();
    let mut out = vec![0u8; copy.len()];
    let mut index = 0u32;
    let n = session.check(
        unsafe { olm_group_decrypt(session.ptr, copy.as_mut_ptr(), copy.len(), out.as_mut_ptr(), out.len(), &mut index) },
        "olm_group_decrypt",
    );
    out.truncate(n);
    (out, index)
}

fn megolm_ours_to_vodozemac() {
    let ours = outbound_group_session(5);
    let key = SessionKey::from_base64(&group_session_key(&ours)).unwrap();
    let mut theirs = InboundGroupSession::new(&key, MegolmConfig::version_1());
    let messages: Vec<String> = (0..6).map(|i| group_encrypt(&ours, format!("group message {i}").as_bytes())).collect();
    for i in [0u32, 4, 2, 5, 1] {
        let decrypted = theirs.decrypt(&MegolmMessage::from_base64(&messages[i as usize]).unwrap()).unwrap();
        assert_eq!(decrypted.message_index, i);
        assert_eq!(decrypted.plaintext, format!("group message {i}").as_bytes());
    }
    // vodozemac exports at 3; ours imports and decrypts from there on.
    let exported = theirs.export_at(3).unwrap().to_base64();
    let imported = inbound_group_session();
    imported.check(unsafe { olm_import_inbound_group_session(imported.ptr, exported.as_ptr(), exported.len()) }, "import");
    let (plaintext, index) = group_decrypt(&imported, &messages[3]);
    assert_eq!((plaintext.as_slice(), index), (&b"group message 3"[..], 3));
    let mut copy = messages[2].clone().into_bytes();
    let mut out = vec![0u8; copy.len()];
    let mut index = 0u32;
    let result = unsafe { olm_group_decrypt(imported.ptr, copy.as_mut_ptr(), copy.len(), out.as_mut_ptr(), out.len(), &mut index) };
    assert_eq!(result, unsafe { olm_error() });
    let reason = unsafe { CStr::from_ptr(olm_inbound_group_session_last_error(imported.ptr)) };
    assert_eq!(reason.to_str().unwrap(), "UNKNOWN_MESSAGE_INDEX");
}

fn megolm_vodozemac_to_ours() {
    let mut theirs = GroupSession::new(MegolmConfig::version_1());
    let key = theirs.session_key().to_base64();
    let ours = inbound_group_session();
    ours.check(unsafe { olm_init_inbound_group_session(ours.ptr, key.as_ptr(), key.len()) }, "init inbound");
    let messages: Vec<String> = (0..5).map(|_| theirs.encrypt(b"from vodozemac").to_base64()).collect();
    for i in [3u32, 0, 4, 1] {
        let (plaintext, index) = group_decrypt(&ours, &messages[i as usize]);
        assert_eq!((plaintext.as_slice(), index), (&b"from vodozemac"[..], i));
    }
    // Our export at 2 imports in vodozemac, which decrypts 2 but not 1.
    let mut out = vec![0u8; unsafe { olm_export_inbound_group_session_length(ours.ptr) }];
    let n = ours.check(unsafe { olm_export_inbound_group_session(ours.ptr, out.as_mut_ptr(), out.len(), 2) }, "export");
    let exported = ExportedSessionKey::from_base64(std::str::from_utf8(&out[..n]).unwrap()).unwrap();
    let mut imported = InboundGroupSession::import(&exported, MegolmConfig::version_1());
    assert_eq!(imported.decrypt(&MegolmMessage::from_base64(&messages[2]).unwrap()).unwrap().message_index, 2);
    assert!(imported.decrypt(&MegolmMessage::from_base64(&messages[1]).unwrap()).is_err());
}

fn pickles_both_ways() {
    // Accounts: ours into vodozemac, and vodozemac's libolm pickle into ours.
    let ours = new_account(6);
    let pickled = pickle(&ours, olm_pickle_account_length, olm_pickle_account, b"pickle key");
    let theirs = Account::from_libolm_pickle(&pickled, b"pickle key").unwrap();
    assert_eq!(theirs.curve25519_key().to_base64(), identity_key(&ours));
    let mut their_pickle = theirs.to_libolm_pickle(b"other key").unwrap().into_bytes();
    let restored = account();
    restored.check(
        unsafe { olm_unpickle_account(restored.ptr, b"other key".as_ptr(), 9, their_pickle.as_mut_ptr(), their_pickle.len()) },
        "olm_unpickle_account",
    );
    assert_eq!(identity_key(&restored), identity_key(&ours));

    // A session of ours with skipped keys into vodozemac, which goes on.
    let mut bob = Account::new();
    bob.generate_one_time_keys(1);
    let one_time = bob.one_time_keys().values().next().unwrap().to_base64();
    let identity = bob.curve25519_key().to_base64();
    let alice = session();
    let mut random = [7u8; 64];
    alice.check(
        unsafe { olm_create_outbound_session(alice.ptr, ours.ptr, identity.as_ptr(), 43, one_time.as_ptr(), 43, random.as_mut_ptr(), 64) },
        "olm_create_outbound_session",
    );
    let mut bob_session = {
        let (t, m) = encrypt(&alice, b"hello", 0);
        let OlmMessage::PreKey(pre_key) = to_vodozemac(t, &m) else { panic!("not a pre-key message") };
        let alice_identity = Curve25519PublicKey::from_base64(&identity_key(&ours)).unwrap();
        bob.create_inbound_session(SessionConfig::version_1(), alice_identity, &pre_key).unwrap().session
    };
    let (reply_type, reply) = from_vodozemac(&bob_session.encrypt(b"reply").unwrap());
    decrypt(&alice, reply_type, &reply);
    let (_, late) = from_vodozemac(&bob_session.encrypt(b"late").unwrap());
    let (third_type, third) = from_vodozemac(&bob_session.encrypt(b"third").unwrap());
    assert_eq!(decrypt(&alice, third_type, &third), b"third");
    let pickled = pickle(&alice, olm_pickle_session_length, olm_pickle_session, b"session key");
    let mut alice_theirs = Session::from_libolm_pickle(&pickled, b"session key").unwrap();
    assert_eq!(alice_theirs.decrypt(&to_vodozemac(1, &late)).unwrap(), b"late");
    let next = alice_theirs.encrypt(b"after the pickle").unwrap();
    assert_eq!(bob_session.decrypt(&next).unwrap(), b"after the pickle");

    // Group sessions of ours into vodozemac.
    let outbound = outbound_group_session(8);
    let inbound = inbound_group_session();
    let key = group_session_key(&outbound);
    inbound.check(unsafe { olm_init_inbound_group_session(inbound.ptr, key.as_ptr(), key.len()) }, "init inbound");
    let message = group_encrypt(&outbound, b"before the pickle");
    group_decrypt(&inbound, &message);
    let inbound_pickle = pickle(&inbound, olm_pickle_inbound_group_session_length, olm_pickle_inbound_group_session, b"k");
    let mut inbound_theirs = InboundGroupSession::from_libolm_pickle(&inbound_pickle, b"k").unwrap();
    let outbound_pickle = pickle(&outbound, olm_pickle_outbound_group_session_length, olm_pickle_outbound_group_session, b"k");
    let mut outbound_theirs = GroupSession::from_libolm_pickle(&outbound_pickle, b"k").unwrap();
    let after = outbound_theirs.encrypt(b"after the pickle");
    assert_eq!(inbound_theirs.decrypt(&after).unwrap().plaintext, b"after the pickle");
    assert_eq!(group_decrypt(&inbound, &after.to_base64()).0, b"after the pickle");
}

fn same_state_same_bytes() {
    // An account: the same key signs to the same signature.
    let ours = new_account(9);
    let theirs = Account::from_libolm_pickle(&pickle(&ours, olm_pickle_account_length, olm_pickle_account, b"k"), b"k").unwrap();
    let mut signature = [0u8; 128];
    let n = ours.check(unsafe { olm_account_sign(ours.ptr, b"a message".as_ptr(), 9, signature.as_mut_ptr(), signature.len()) }, "sign");
    assert_eq!(theirs.sign(b"a message").to_base64().as_bytes(), &signature[..n]);

    // An Olm session: the same state encrypts to the same messages.
    let peer = Account::new();
    let identity = peer.curve25519_key().to_base64();
    let one_time = Curve25519PublicKey::from_bytes([0x42; 32]).to_base64();
    let alice = session();
    let mut random = [10u8; 64];
    alice.check(
        unsafe { olm_create_outbound_session(alice.ptr, ours.ptr, identity.as_ptr(), 43, one_time.as_ptr(), 43, random.as_mut_ptr(), 64) },
        "olm_create_outbound_session",
    );
    let mut alice_theirs = Session::from_libolm_pickle(&pickle(&alice, olm_pickle_session_length, olm_pickle_session, b"k"), b"k").unwrap();
    for text in [&b"one"[..], b"two, a little longer than one block of AES", b"three"] {
        let (message_type, message) = encrypt(&alice, text, 0);
        assert_eq!(from_vodozemac(&alice_theirs.encrypt(text).unwrap()), (message_type, message));
    }

    // A Megolm session: the same session key and the same messages.
    let outbound = outbound_group_session(11);
    let mut outbound_theirs =
        GroupSession::from_libolm_pickle(&pickle(&outbound, olm_pickle_outbound_group_session_length, olm_pickle_outbound_group_session, b"k"), b"k").unwrap();
    assert_eq!(outbound_theirs.session_key().to_base64(), group_session_key(&outbound));
    for text in [&b"one"[..], b"two", b"three, which is longer than a block"] {
        assert_eq!(outbound_theirs.encrypt(text).to_base64(), group_encrypt(&outbound, text));
    }
}

fn main() {
    let checks: [(&str, fn()); 6] = [
        ("olm: our pre-key and normal messages decrypt in vodozemac, and its replies in ours", olm_ours_to_vodozemac),
        ("olm: vodozemac's pre-key messages start a session in ours, out of order, and the replies cross", olm_vodozemac_to_ours),
        ("megolm: our messages decrypt in vodozemac at several indexes, and its export imports in ours", megolm_ours_to_vodozemac),
        ("megolm: vodozemac's messages decrypt in ours at several indexes, and our export imports in vodozemac", megolm_vodozemac_to_ours),
        ("pickles: accounts both ways, and our Olm and group sessions into vodozemac, which go on", pickles_both_ways),
        ("same bytes: from the same state, ours and vodozemac sign, encrypt and share keys identically", same_state_same_bytes),
    ];
    for (name, check) in checks {
        check();
        println!("ok   {name}");
    }
    println!("{} checks passed against vodozemac {}", checks.len(), vodozemac::VERSION);
}
