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
use vodozemac::pk_encryption::{Message as PkMessage, PkDecryption, PkEncryption};
use vodozemac::sas::{Mac, Sas};
use vodozemac::{Curve25519PublicKey, Curve25519SecretKey, Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature, base64_decode, base64_encode};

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

    fn olm_utility_size() -> usize;
    fn olm_utility(memory: *mut c_void) -> *mut c_void;
    fn olm_utility_last_error(utility: *const c_void) -> *const c_char;
    fn olm_ed25519_verify(
        utility: *mut c_void,
        key: *const u8,
        key_length: usize,
        message: *const u8,
        message_length: usize,
        signature: *mut u8,
        signature_length: usize,
    ) -> usize;

    fn olm_sas_size() -> usize;
    fn olm_sas(memory: *mut c_void) -> *mut c_void;
    fn olm_sas_last_error(sas: *const c_void) -> *const c_char;
    fn olm_create_sas(sas: *mut c_void, random: *mut u8, random_length: usize) -> usize;
    fn olm_sas_get_pubkey(sas: *mut c_void, pubkey: *mut u8, pubkey_length: usize) -> usize;
    fn olm_sas_set_their_key(sas: *mut c_void, their_key: *mut u8, their_key_length: usize) -> usize;
    fn olm_sas_generate_bytes(sas: *mut c_void, info: *const u8, info_length: usize, out: *mut u8, out_length: usize) -> usize;
    fn olm_sas_calculate_mac(
        sas: *mut c_void,
        input: *const u8,
        input_length: usize,
        info: *const u8,
        info_length: usize,
        mac: *mut u8,
        mac_length: usize,
    ) -> usize;
    fn olm_sas_calculate_mac_fixed_base64(
        sas: *mut c_void,
        input: *const u8,
        input_length: usize,
        info: *const u8,
        info_length: usize,
        mac: *mut u8,
        mac_length: usize,
    ) -> usize;

    fn olm_pk_encryption_size() -> usize;
    fn olm_pk_encryption(memory: *mut c_void) -> *mut c_void;
    fn olm_pk_encryption_last_error(encryption: *const c_void) -> *const c_char;
    fn olm_pk_encryption_set_recipient_key(encryption: *mut c_void, key: *const u8, key_length: usize) -> usize;
    fn olm_pk_ciphertext_length(encryption: *const c_void, plaintext_length: usize) -> usize;
    fn olm_pk_encrypt(
        encryption: *mut c_void,
        plaintext: *const u8,
        plaintext_length: usize,
        ciphertext: *mut u8,
        ciphertext_length: usize,
        mac: *mut u8,
        mac_length: usize,
        ephemeral_key: *mut u8,
        ephemeral_key_size: usize,
        random: *const u8,
        random_length: usize,
    ) -> usize;
    fn olm_pk_decryption_size() -> usize;
    fn olm_pk_decryption(memory: *mut c_void) -> *mut c_void;
    fn olm_pk_decryption_last_error(decryption: *const c_void) -> *const c_char;
    fn olm_pk_key_from_private(decryption: *mut c_void, pubkey: *mut u8, pubkey_length: usize, privkey: *const u8, privkey_length: usize) -> usize;
    fn olm_pk_decrypt(
        decryption: *mut c_void,
        ephemeral_key: *const u8,
        ephemeral_key_length: usize,
        mac: *const u8,
        mac_length: usize,
        ciphertext: *mut u8,
        ciphertext_length: usize,
        plaintext: *mut u8,
        max_plaintext_length: usize,
    ) -> usize;
    fn olm_pickle_pk_decryption_length(decryption: *const c_void) -> usize;
    fn olm_pickle_pk_decryption(decryption: *mut c_void, key: *const u8, key_length: usize, out: *mut u8, length: usize) -> usize;
    fn olm_unpickle_pk_decryption(
        decryption: *mut c_void,
        key: *const u8,
        key_length: usize,
        pickled: *mut u8,
        pickled_length: usize,
        pubkey: *mut u8,
        pubkey_length: usize,
    ) -> usize;

    fn olm_pk_signing_size() -> usize;
    fn olm_pk_signing(memory: *mut c_void) -> *mut c_void;
    fn olm_pk_signing_last_error(signing: *const c_void) -> *const c_char;
    fn olm_pk_signing_key_from_seed(signing: *mut c_void, pubkey: *mut u8, pubkey_length: usize, seed: *const u8, seed_length: usize) -> usize;
    fn olm_pk_sign(signing: *mut c_void, message: *const u8, message_length: usize, signature: *mut u8, signature_length: usize) -> usize;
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

/// The info and input of each MAC, as m.sas.v1 shapes them, and an empty
/// pair.
const SAS_MACS: [(&str, &str); 3] = [
    ("", ""),
    ("ed25519:ALICEDEVICE", "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgALICEDEVICE@bob:example.orgBOBDEVICEtxnKEY_IDS"),
    (
        "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo",
        "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgALICEDEVICE@bob:example.orgBOBDEVICEtxned25519:ALICEDEVICE",
    ),
];

fn sas_mac(sas: &Object, calculate: unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize, *mut u8, usize) -> usize, input: &str, info: &str) -> String {
    let mut out = [0u8; 43];
    sas.check(
        unsafe { calculate(sas.ptr, input.as_ptr(), input.len(), info.as_ptr(), info.len(), out.as_mut_ptr(), out.len()) },
        "SAS MAC",
    );
    String::from_utf8(out.to_vec()).unwrap()
}

fn sas_both_ways() {
    for seed in [0x21u8, 0x22, 0xfe] {
        let ours = Object::new(unsafe { olm_sas_size() }, olm_sas, olm_sas_last_error);
        let mut random = [seed; 32];
        ours.check(unsafe { olm_create_sas(ours.ptr, random.as_mut_ptr(), random.len()) }, "olm_create_sas");
        let mut our_key = [0u8; 43];
        ours.check(unsafe { olm_sas_get_pubkey(ours.ptr, our_key.as_mut_ptr(), our_key.len()) }, "olm_sas_get_pubkey");
        let theirs = Sas::new();
        let mut their_key = theirs.public_key().to_base64().into_bytes();
        ours.check(unsafe { olm_sas_set_their_key(ours.ptr, their_key.as_mut_ptr(), their_key.len()) }, "olm_sas_set_their_key");
        let established = theirs.diffie_hellman_with_raw(std::str::from_utf8(&our_key).unwrap()).unwrap();

        let sas_info = "MATRIX_KEY_VERIFICATION_SAS|@alice:example.org|ALICEDEVICE|hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo|@bob:example.org|BOBDEVICE|3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08|txn";
        for count in [5usize, 6, 32, 33, 300] {
            let mut bytes = vec![0u8; count];
            ours.check(
                unsafe { olm_sas_generate_bytes(ours.ptr, sas_info.as_ptr(), sas_info.len(), bytes.as_mut_ptr(), count) },
                "olm_sas_generate_bytes",
            );
            assert_eq!(established.bytes_raw(sas_info, count).unwrap(), bytes);
        }
        let mut six = [0u8; 6];
        ours.check(unsafe { olm_sas_generate_bytes(ours.ptr, sas_info.as_ptr(), sas_info.len(), six.as_mut_ptr(), 6) }, "bytes");
        assert_eq!(established.bytes(sas_info).as_bytes(), &six);

        for (input, info) in SAS_MACS {
            // hkdf-hmac-sha256.v2: the same string, and each side accepts
            // the other's MAC.
            let fixed = sas_mac(&ours, olm_sas_calculate_mac_fixed_base64, input, info);
            assert_eq!(established.calculate_mac(input, info).to_base64(), fixed);
            established.verify_mac(input, info, &Mac::from_base64(&fixed).unwrap()).unwrap();
            // hkdf-hmac-sha256: libolm's base64, which vodozemac copies.
            let legacy = sas_mac(&ours, olm_sas_calculate_mac, input, info);
            assert_eq!(established.calculate_mac_invalid_base64(input, info), legacy);
        }
    }
}

fn pk_decryption(secret_key: [u8; 32]) -> (Object, String) {
    let ours = Object::new(unsafe { olm_pk_decryption_size() }, olm_pk_decryption, olm_pk_decryption_last_error);
    let mut public_key = [0u8; 43];
    ours.check(
        unsafe { olm_pk_key_from_private(ours.ptr, public_key.as_mut_ptr(), 43, secret_key.as_ptr(), 32) },
        "olm_pk_key_from_private",
    );
    (ours, String::from_utf8(public_key.to_vec()).unwrap())
}

fn pk_decrypt(ours: &Object, message: &PkMessage) -> Vec<u8> {
    let ephemeral_key = message.ephemeral_key.to_base64();
    let mac = base64_encode(&message.mac);
    let mut ciphertext = base64_encode(&message.ciphertext).into_bytes();
    let mut out = vec![0u8; ciphertext.len()];
    let n = ours.check(
        unsafe {
            olm_pk_decrypt(
                ours.ptr,
                ephemeral_key.as_ptr(),
                ephemeral_key.len(),
                mac.as_ptr(),
                mac.len(),
                ciphertext.as_mut_ptr(),
                ciphertext.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        },
        "olm_pk_decrypt",
    );
    out.truncate(n);
    out
}

fn pk_encrypt(recipient: &str, plaintext: &[u8], seed: u8) -> PkMessage {
    let encryption = Object::new(unsafe { olm_pk_encryption_size() }, olm_pk_encryption, olm_pk_encryption_last_error);
    encryption.check(
        unsafe { olm_pk_encryption_set_recipient_key(encryption.ptr, recipient.as_ptr(), recipient.len()) },
        "olm_pk_encryption_set_recipient_key",
    );
    let mut ciphertext = vec![0u8; unsafe { olm_pk_ciphertext_length(encryption.ptr, plaintext.len()) }];
    let mut mac = [0u8; 11];
    let mut ephemeral_key = [0u8; 43];
    let random = [seed; 32];
    encryption.check(
        unsafe {
            olm_pk_encrypt(
                encryption.ptr,
                plaintext.as_ptr(),
                plaintext.len(),
                ciphertext.as_mut_ptr(),
                ciphertext.len(),
                mac.as_mut_ptr(),
                mac.len(),
                ephemeral_key.as_mut_ptr(),
                ephemeral_key.len(),
                random.as_ptr(),
                random.len(),
            )
        },
        "olm_pk_encrypt",
    );
    PkMessage::from_base64(
        std::str::from_utf8(&ciphertext).unwrap(),
        std::str::from_utf8(&mac).unwrap(),
        std::str::from_utf8(&ephemeral_key).unwrap(),
    )
    .unwrap()
}

fn pk_both_ways() {
    let (ours, our_public_key) = pk_decryption([0x31; 32]);
    let theirs = PkDecryption::from_key(Curve25519SecretKey::from_slice(&[0x32; 32]));
    let their_public_key = theirs.public_key().to_base64();
    let encryption = PkEncryption::from_key(Curve25519PublicKey::from_base64(&our_public_key).unwrap());
    for (i, length) in [0usize, 1, 15, 16, 17, 449, 1000].into_iter().enumerate() {
        let plaintext: Vec<u8> = (0..length).map(|j| (j * 7 + 3) as u8).collect();
        // vodozemac's messages decrypt in ours.
        let message = encryption.encrypt(&plaintext).unwrap();
        assert_eq!(pk_decrypt(&ours, &message), plaintext);
        // Ours decrypt in vodozemac.
        let message = pk_encrypt(&their_public_key, &plaintext, 0x40 + i as u8);
        assert_eq!(theirs.decrypt(&message).unwrap(), plaintext);
    }

    // Pickles: vodozemac's into ours, and ours into vodozemac, the same
    // bytes for the same key under the same pickle key.
    let mut their_pickle = theirs.to_libolm_pickle(b"pickle key").unwrap().into_bytes();
    let restored = Object::new(unsafe { olm_pk_decryption_size() }, olm_pk_decryption, olm_pk_decryption_last_error);
    let mut public_key = [0u8; 43];
    restored.check(
        unsafe {
            olm_unpickle_pk_decryption(restored.ptr, b"pickle key".as_ptr(), 10, their_pickle.as_mut_ptr(), their_pickle.len(), public_key.as_mut_ptr(), 43)
        },
        "olm_unpickle_pk_decryption",
    );
    assert_eq!(public_key, their_public_key.as_bytes());
    let our_pickle = pickle(&restored, olm_pickle_pk_decryption_length, olm_pickle_pk_decryption, b"pickle key");
    assert_eq!(our_pickle, theirs.to_libolm_pickle(b"pickle key").unwrap());
    let ours_in_theirs = PkDecryption::from_libolm_pickle(&pickle(&ours, olm_pickle_pk_decryption_length, olm_pickle_pk_decryption, b"k"), b"k").unwrap();
    assert_eq!(ours_in_theirs.public_key().to_base64(), our_public_key);
    let message = pk_encrypt(&our_public_key, b"after the pickle", 0x50);
    assert_eq!(ours_in_theirs.decrypt(&message).unwrap(), b"after the pickle");
}

fn signing_both_ways() {
    let utility = Object::new(unsafe { olm_utility_size() }, olm_utility, olm_utility_last_error);
    let signing = Object::new(unsafe { olm_pk_signing_size() }, olm_pk_signing, olm_pk_signing_last_error);
    for seed in [[0x01u8; 32], [0x47; 32], [0xff; 32]] {
        let mut our_public = [0u8; 43];
        signing.check(unsafe { olm_pk_signing_key_from_seed(signing.ptr, our_public.as_mut_ptr(), 43, seed.as_ptr(), 32) }, "key from seed");
        let theirs = Ed25519SecretKey::from_slice(&seed);
        assert_eq!(theirs.public_key().to_base64().as_bytes(), &our_public);
        let our_key = Ed25519PublicKey::from_base64(std::str::from_utf8(&our_public).unwrap()).unwrap();
        for message in [&b""[..], b"a message", br#"{"keys":{"ed25519:abc":"abc"},"usage":["master"],"user_id":"@alice:example.org"}"#] {
            let mut signature = [0u8; 86];
            let n = signing.check(unsafe { olm_pk_sign(signing.ptr, message.as_ptr(), message.len(), signature.as_mut_ptr(), 86) }, "olm_pk_sign");
            assert_eq!(n, 86);
            // The same signature, which each side checks.
            let their_signature = theirs.sign(message);
            assert_eq!(their_signature.to_base64().as_bytes(), &signature);
            our_key.verify(message, &Ed25519Signature::from_base64(std::str::from_utf8(&signature).unwrap()).unwrap()).unwrap();
            let mut copy = their_signature.to_base64().into_bytes();
            utility.check(
                unsafe { olm_ed25519_verify(utility.ptr, our_public.as_ptr(), 43, message.as_ptr(), message.len(), copy.as_mut_ptr(), copy.len()) },
                "olm_ed25519_verify",
            );
        }
    }
}

fn main() {
    let checks: [(&str, fn()); 9] = [
        ("olm: our pre-key and normal messages decrypt in vodozemac, and its replies in ours", olm_ours_to_vodozemac),
        ("olm: vodozemac's pre-key messages start a session in ours, out of order, and the replies cross", olm_vodozemac_to_ours),
        ("megolm: our messages decrypt in vodozemac at several indexes, and its export imports in ours", megolm_ours_to_vodozemac),
        ("megolm: vodozemac's messages decrypt in ours at several indexes, and our export imports in vodozemac", megolm_vodozemac_to_ours),
        ("pickles: accounts both ways, and our Olm and group sessions into vodozemac, which go on", pickles_both_ways),
        ("same bytes: from the same state, ours and vodozemac sign, encrypt and share keys identically", same_state_same_bytes),
        ("sas: ours and vodozemac's Sas agree the bytes, and both forms of MAC, which each accepts", sas_both_ways),
        ("pk: messages of each decrypt in the other, and pickles cross both ways, byte for byte", pk_both_ways),
        ("pk signing: from one seed, ours and vodozemac make one key and one signature, which each checks", signing_both_ways),
    ];
    for (name, check) in checks {
        check();
        println!("ok   {name}");
    }
    println!("{} checks passed against vodozemac {}", checks.len(), vodozemac::VERSION);
}
