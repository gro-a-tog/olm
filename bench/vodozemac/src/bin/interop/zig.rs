//! The exports of `tests/interop/vodozemac.zig`, the parts of olm's Zig API
//! that libolm's C API lacks, declared for Rust, with a safe call over each.
//! Each type here holds one of olm's values in memory of its own, as
//! `c_api.rs` holds libolm's objects; the names are the Zig API's
//! (`olm.Account`, `olm.Session`, `olm.megolm.OutboundSession` and
//! `olm.megolm.InboundSession`). Keys and messages are bytes before base64,
//! as vodozemac's `to_bytes` gives them. A version is vodozemac's number,
//! `SessionConfig::version()`.

use std::cmp::Ordering;
use std::ffi::{CStr, c_char, c_void};

unsafe extern "C" {
    fn interop_account_size() -> usize;
    fn interop_account_copy(dest: *mut c_void, source: *const c_void);
    fn interop_account_deinit(account: *mut c_void);
    fn interop_account_generate(account: *mut c_void, seed: *const [u8; 64]);
    fn interop_account_identity_key(account: *const c_void, curve25519: *mut [u8; 32]);
    fn interop_account_ed25519_key(account: *const c_void, ed25519: *mut [u8; 32]);
    fn interop_account_generate_one_time_key(account: *mut c_void, seed: *const [u8; 32], public_key: *mut [u8; 32]);

    fn interop_session_size() -> usize;
    fn interop_session_copy(dest: *mut c_void, source: *const c_void);
    fn interop_session_deinit(session: *mut c_void);
    fn interop_session_create_outbound(
        session: *mut c_void,
        account: *const c_void,
        their_identity_key: *const [u8; 32],
        their_one_time_key: *const [u8; 32],
        seed: *const [u8; 64],
        version: u8,
    ) -> *const c_char;
    fn interop_session_create_inbound(
        session: *mut c_void,
        account: *const c_void,
        their_identity_key: *const [u8; 32],
        message: *const u8,
        message_length: usize,
        version: u8,
    ) -> *const c_char;
    fn interop_session_set_version(session: *mut c_void, version: u8);
    fn interop_session_id(session: *const c_void, id: *mut [u8; 32]);
    fn interop_session_encrypted_length(session: *const c_void, plaintext_length: usize) -> usize;
    fn interop_session_encrypt(
        session: *mut c_void,
        plaintext: *const u8,
        plaintext_length: usize,
        seed: *const [u8; 32],
        message: *mut u8,
        message_length: usize,
        message_type: *mut usize,
        written: *mut usize,
    ) -> *const c_char;
    fn interop_session_decrypt(
        session: *mut c_void,
        message_type: usize,
        message: *const u8,
        message_length: usize,
        plaintext: *mut u8,
        plaintext_length: usize,
        written: *mut usize,
    ) -> *const c_char;
    fn interop_session_pickled_length(session: *const c_void) -> usize;
    fn interop_session_pickle(
        session: *const c_void,
        key: *const u8,
        key_length: usize,
        pickled: *mut u8,
        pickled_length: usize,
        written: *mut usize,
    ) -> *const c_char;

    fn interop_megolm_session_key_length() -> usize;
    fn interop_megolm_export_length() -> usize;

    fn interop_megolm_outbound_size() -> usize;
    fn interop_megolm_outbound_copy(dest: *mut c_void, source: *const c_void);
    fn interop_megolm_outbound_deinit(session: *mut c_void);
    fn interop_megolm_outbound_generate(session: *mut c_void, seed: *const [u8; 160], version: u8);
    fn interop_megolm_outbound_id(session: *const c_void, id: *mut [u8; 32]);
    fn interop_megolm_outbound_session_key(session: *const c_void, key: *mut u8);
    fn interop_megolm_outbound_encrypted_length(session: *const c_void, plaintext_length: usize) -> usize;
    fn interop_megolm_outbound_encrypt(
        session: *mut c_void,
        plaintext: *const u8,
        plaintext_length: usize,
        message: *mut u8,
        message_length: usize,
        written: *mut usize,
    ) -> *const c_char;
    fn interop_megolm_outbound_pickled_length() -> usize;
    fn interop_megolm_outbound_pickle(
        session: *const c_void,
        key: *const u8,
        key_length: usize,
        pickled: *mut u8,
        pickled_length: usize,
        written: *mut usize,
    ) -> *const c_char;

    fn interop_megolm_inbound_size() -> usize;
    fn interop_megolm_inbound_copy(dest: *mut c_void, source: *const c_void);
    fn interop_megolm_inbound_deinit(session: *mut c_void);
    fn interop_megolm_inbound_init(session: *mut c_void, key: *const u8, version: u8) -> *const c_char;
    fn interop_megolm_inbound_import(session: *mut c_void, exported: *const u8, version: u8) -> *const c_char;
    fn interop_megolm_inbound_decrypt(
        session: *mut c_void,
        message: *const u8,
        message_length: usize,
        plaintext: *mut u8,
        plaintext_length: usize,
        written: *mut usize,
        message_index: *mut u32,
    ) -> *const c_char;
    fn interop_megolm_inbound_first_known_index(session: *const c_void) -> u32;
    fn interop_megolm_inbound_is_verified(session: *const c_void) -> bool;
    fn interop_megolm_inbound_export_at(session: *const c_void, index: u32, exported: *mut u8) -> *const c_char;
    fn interop_megolm_inbound_order(lhs: *const c_void, rhs: *const c_void) -> *const c_char;
    fn interop_megolm_inbound_merge(merged: *mut c_void, lhs: *const c_void, rhs: *const c_void) -> bool;
    fn interop_megolm_inbound_advance_to(session: *mut c_void, index: u32);

    fn interop_session_unpickle(session: *mut c_void, key: *const u8, key_length: usize, pickled: *mut u8, pickled_length: usize) -> *const c_char;

    fn interop_account_pickled_json_length(account: *const c_void) -> usize;
    fn interop_account_pickle_json(account: *const c_void, key: *const [u8; 32], pickled: *mut u8, pickled_length: usize, written: *mut usize) -> *const c_char;
    fn interop_account_unpickle_json(account: *mut c_void, key: *const [u8; 32], pickled: *mut u8, pickled_length: usize) -> *const c_char;
    fn interop_session_pickled_json_length(session: *const c_void) -> usize;
    fn interop_session_pickle_json(session: *const c_void, key: *const [u8; 32], pickled: *mut u8, pickled_length: usize, written: *mut usize) -> *const c_char;
    fn interop_session_unpickle_json(session: *mut c_void, key: *const [u8; 32], pickled: *mut u8, pickled_length: usize) -> *const c_char;
    fn interop_megolm_outbound_pickled_json_length(session: *const c_void) -> usize;
    fn interop_megolm_outbound_pickle_json(session: *const c_void, key: *const [u8; 32], pickled: *mut u8, pickled_length: usize, written: *mut usize) -> *const c_char;
    fn interop_megolm_outbound_unpickle_json(session: *mut c_void, key: *const [u8; 32], pickled: *mut u8, pickled_length: usize) -> *const c_char;
    fn interop_megolm_inbound_pickled_json_length(session: *const c_void) -> usize;
    fn interop_megolm_inbound_pickle_json(session: *const c_void, key: *const [u8; 32], pickled: *mut u8, pickled_length: usize, written: *mut usize) -> *const c_char;
    fn interop_megolm_inbound_unpickle_json(session: *mut c_void, key: *const [u8; 32], pickled: *mut u8, pickled_length: usize) -> *const c_char;
}

/// What a call that can fail gave: the value, or the name of olm's error.
pub type Result<T> = std::result::Result<T, &'static str>;

/// Reads what an export that can fail returned: null, or its error's name.
fn result(error: *const c_char) -> Result<()> {
    if error.is_null() {
        Ok(())
    } else {
        Err(unsafe { CStr::from_ptr(error) }.to_str().unwrap())
    }
}

/// The pointer the exports take for an optional value: null for none.
fn optional<T>(value: &Option<T>) -> *const T {
    value.as_ref().map_or(std::ptr::null(), |v| v as *const T)
}

/// Memory aligned as the exports require, to `value_alignment`.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Block([u8; 16]);

/// The exports every value has.
struct Kind {
    size: unsafe extern "C" fn() -> usize,
    copy: unsafe extern "C" fn(*mut c_void, *const c_void),
    deinit: unsafe extern "C" fn(*mut c_void),
    pickled_json_length: unsafe extern "C" fn(*const c_void) -> usize,
    pickle_json: unsafe extern "C" fn(*const c_void, *const [u8; 32], *mut u8, usize, *mut usize) -> *const c_char,
    unpickle_json: unsafe extern "C" fn(*mut c_void, *const [u8; 32], *mut u8, usize) -> *const c_char,
}

/// One of olm's values in memory of its own: zeroed until a call writes
/// it, copied as Zig copies it, and overwritten by its `deinit` when
/// dropped.
struct Value {
    memory: Vec<Block>,
    kind: &'static Kind,
}

impl Value {
    fn new(kind: &'static Kind) -> Value {
        let size = unsafe { (kind.size)() };
        Value { memory: vec![Block([0; 16]); size.div_ceil(16)], kind }
    }

    fn ptr(&self) -> *const c_void {
        self.memory.as_ptr().cast()
    }

    fn ptr_mut(&mut self) -> *mut c_void {
        self.memory.as_mut_ptr().cast()
    }

    /// `pickleJson`: vodozemac's pickle format, sealed under `key`.
    fn pickle_json(&self, key: &[u8; 32]) -> Result<String> {
        let mut pickled = vec![0; unsafe { (self.kind.pickled_json_length)(self.ptr()) }];
        let mut written = 0;
        result(unsafe { (self.kind.pickle_json)(self.ptr(), key, pickled.as_mut_ptr(), pickled.len(), &mut written) })?;
        pickled.truncate(written);
        Ok(String::from_utf8(pickled).unwrap())
    }

    /// `unpickleJson`, which reads a copy of `pickled`, since it decrypts
    /// in place.
    fn unpickle_json(kind: &'static Kind, key: &[u8; 32], pickled: &str) -> Result<Value> {
        let mut value = Value::new(kind);
        let mut copy = pickled.as_bytes().to_vec();
        result(unsafe { (kind.unpickle_json)(value.ptr_mut(), key, copy.as_mut_ptr(), copy.len()) })?;
        Ok(value)
    }
}

impl Clone for Value {
    fn clone(&self) -> Value {
        let mut copy = Value::new(self.kind);
        unsafe { (self.kind.copy)(copy.ptr_mut(), self.ptr()) };
        copy
    }
}

impl Drop for Value {
    fn drop(&mut self) {
        unsafe { (self.kind.deinit)(self.ptr_mut()) };
    }
}

static ACCOUNT: Kind = Kind {
    size: interop_account_size,
    copy: interop_account_copy,
    deinit: interop_account_deinit,
    pickled_json_length: interop_account_pickled_json_length,
    pickle_json: interop_account_pickle_json,
    unpickle_json: interop_account_unpickle_json,
};
static SESSION: Kind = Kind {
    size: interop_session_size,
    copy: interop_session_copy,
    deinit: interop_session_deinit,
    pickled_json_length: interop_session_pickled_json_length,
    pickle_json: interop_session_pickle_json,
    unpickle_json: interop_session_unpickle_json,
};
static OUTBOUND: Kind = Kind {
    size: interop_megolm_outbound_size,
    copy: interop_megolm_outbound_copy,
    deinit: interop_megolm_outbound_deinit,
    pickled_json_length: interop_megolm_outbound_pickled_json_length,
    pickle_json: interop_megolm_outbound_pickle_json,
    unpickle_json: interop_megolm_outbound_unpickle_json,
};
static INBOUND: Kind = Kind {
    size: interop_megolm_inbound_size,
    copy: interop_megolm_inbound_copy,
    deinit: interop_megolm_inbound_deinit,
    pickled_json_length: interop_megolm_inbound_pickled_json_length,
    pickle_json: interop_megolm_inbound_pickle_json,
    unpickle_json: interop_megolm_inbound_unpickle_json,
};

/// The calls of vodozemac's pickle format, which each of olm's values has:
/// `pickleJson` and `unpickleJson`, sealed under a 32-byte key.
macro_rules! json_pickle {
    ($type:ident, $kind:ident) => {
        impl $type {
            pub fn pickle_json(&self, key: &[u8; 32]) -> Result<String> {
                self.0.pickle_json(key)
            }

            pub fn unpickle_json(key: &[u8; 32], pickled: &str) -> Result<$type> {
                Ok($type(Value::unpickle_json(&$kind, key, pickled)?))
            }
        }
    };
}

json_pickle!(Account, ACCOUNT);
json_pickle!(Session, SESSION);
json_pickle!(OutboundSession, OUTBOUND);
json_pickle!(InboundSession, INBOUND);

/// `olm.Account`.
pub struct Account(Value);

impl Account {
    pub fn generate(seed: [u8; 64]) -> Account {
        let mut account = Account(Value::new(&ACCOUNT));
        unsafe { interop_account_generate(account.0.ptr_mut(), &seed) };
        account
    }

    /// The Curve25519 identity key.
    pub fn identity_key(&self) -> [u8; 32] {
        let mut key = [0; 32];
        unsafe { interop_account_identity_key(self.0.ptr(), &mut key) };
        key
    }

    /// The Ed25519 identity key.
    pub fn ed25519_key(&self) -> [u8; 32] {
        let mut key = [0; 32];
        unsafe { interop_account_ed25519_key(self.0.ptr(), &mut key) };
        key
    }

    /// Makes one one-time key and gives its public key.
    pub fn generate_one_time_key(&mut self, seed: [u8; 32]) -> [u8; 32] {
        let mut key = [0; 32];
        unsafe { interop_account_generate_one_time_key(self.0.ptr_mut(), &seed, &mut key) };
        key
    }
}

/// `olm.Session`, an Olm session of either version.
#[derive(Clone)]
pub struct Session(Value);

impl Session {
    /// `createOutboundDeterministicWithVersion` from `seed`, or
    /// `createOutboundWithVersion` with random bytes from an `std.Io` when it
    /// is none.
    pub fn create_outbound(account: &Account, their_identity_key: [u8; 32], their_one_time_key: [u8; 32], seed: Option<[u8; 64]>, version: u8) -> Result<Session> {
        let mut session = Session(Value::new(&SESSION));
        result(unsafe {
            interop_session_create_outbound(session.0.ptr_mut(), account.0.ptr(), &their_identity_key, &their_one_time_key, optional(&seed), version)
        })?;
        Ok(session)
    }

    /// `createInboundWithVersion`.
    pub fn create_inbound(account: &Account, their_identity_key: Option<[u8; 32]>, pre_key_message: &[u8], version: u8) -> Result<Session> {
        let mut session = Session(Value::new(&SESSION));
        result(unsafe {
            interop_session_create_inbound(
                session.0.ptr_mut(),
                account.0.ptr(),
                optional(&their_identity_key),
                pre_key_message.as_ptr(),
                pre_key_message.len(),
                version,
            )
        })?;
        Ok(session)
    }

    /// Sets the `version` field, as a Zig caller may.
    pub fn set_version(&mut self, version: u8) {
        unsafe { interop_session_set_version(self.0.ptr_mut(), version) };
    }

    pub fn id(&self) -> [u8; 32] {
        let mut id = [0; 32];
        unsafe { interop_session_id(self.0.ptr(), &mut id) };
        id
    }

    /// `encryptDeterministic` with `seed`, or `encrypt` with an `std.Io`
    /// when it is none: the message type, 0 for a pre-key message and 1
    /// for a normal one, and the message, as vodozemac's
    /// `OlmMessage::to_parts` gives them.
    pub fn encrypt(&mut self, plaintext: &[u8], seed: Option<[u8; 32]>) -> (usize, Vec<u8>) {
        let mut message = vec![0; unsafe { interop_session_encrypted_length(self.0.ptr(), plaintext.len()) }];
        let (mut message_type, mut written) = (0, 0);
        result(unsafe {
            interop_session_encrypt(
                self.0.ptr_mut(),
                plaintext.as_ptr(),
                plaintext.len(),
                optional(&seed),
                message.as_mut_ptr(),
                message.len(),
                &mut message_type,
                &mut written,
            )
        })
        .unwrap_or_else(|error| panic!("Session.encrypt failed: {error}"));
        message.truncate(written);
        (message_type, message)
    }

    pub fn decrypt(&mut self, message_type: usize, message: &[u8]) -> Result<Vec<u8>> {
        let mut plaintext = vec![0; message.len()];
        let mut written = 0;
        result(unsafe {
            interop_session_decrypt(self.0.ptr_mut(), message_type, message.as_ptr(), message.len(), plaintext.as_mut_ptr(), plaintext.len(), &mut written)
        })?;
        plaintext.truncate(written);
        Ok(plaintext)
    }

    /// Reads libolm's pickle.
    pub fn unpickle(key: &[u8], pickled: &str) -> Result<Session> {
        let mut session = Session(Value::new(&SESSION));
        let mut copy = pickled.as_bytes().to_vec();
        result(unsafe { interop_session_unpickle(session.0.ptr_mut(), key.as_ptr(), key.len(), copy.as_mut_ptr(), copy.len()) })?;
        Ok(session)
    }

    /// libolm's pickle, which holds only sessions of version 1.
    pub fn pickle(&self, key: &[u8]) -> Result<String> {
        let mut pickled = vec![0; unsafe { interop_session_pickled_length(self.0.ptr()) }];
        let mut written = 0;
        result(unsafe { interop_session_pickle(self.0.ptr(), key.as_ptr(), key.len(), pickled.as_mut_ptr(), pickled.len(), &mut written) })?;
        pickled.truncate(written);
        Ok(String::from_utf8(pickled).unwrap())
    }
}

/// The length of a Megolm session key before base64.
pub fn session_key_length() -> usize {
    unsafe { interop_megolm_session_key_length() }
}

/// The length of an exported Megolm key before base64.
pub fn export_length() -> usize {
    unsafe { interop_megolm_export_length() }
}

/// `olm.megolm.OutboundSession`, of either version.
pub struct OutboundSession(Value);

impl OutboundSession {
    /// `generateDeterministicWithVersion` from `seed`, or
    /// `generateWithVersion` with an `std.Io` when it is none.
    pub fn generate(seed: Option<[u8; 160]>, version: u8) -> OutboundSession {
        let mut session = OutboundSession(Value::new(&OUTBOUND));
        unsafe { interop_megolm_outbound_generate(session.0.ptr_mut(), optional(&seed), version) };
        session
    }

    pub fn id(&self) -> [u8; 32] {
        let mut id = [0; 32];
        unsafe { interop_megolm_outbound_id(self.0.ptr(), &mut id) };
        id
    }

    pub fn session_key(&self) -> Vec<u8> {
        let mut key = vec![0; session_key_length()];
        unsafe { interop_megolm_outbound_session_key(self.0.ptr(), key.as_mut_ptr()) };
        key
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut message = vec![0; unsafe { interop_megolm_outbound_encrypted_length(self.0.ptr(), plaintext.len()) }];
        let mut written = 0;
        result(unsafe {
            interop_megolm_outbound_encrypt(self.0.ptr_mut(), plaintext.as_ptr(), plaintext.len(), message.as_mut_ptr(), message.len(), &mut written)
        })
        .unwrap_or_else(|error| panic!("OutboundSession.encrypt failed: {error}"));
        message.truncate(written);
        message
    }

    /// libolm's pickle, which holds only sessions of version 1.
    pub fn pickle(&self, key: &[u8]) -> Result<String> {
        let mut pickled = vec![0; unsafe { interop_megolm_outbound_pickled_length() }];
        let mut written = 0;
        result(unsafe { interop_megolm_outbound_pickle(self.0.ptr(), key.as_ptr(), key.len(), pickled.as_mut_ptr(), pickled.len(), &mut written) })?;
        pickled.truncate(written);
        Ok(String::from_utf8(pickled).unwrap())
    }
}

/// `olm.megolm.InboundSession`, of either version.
#[derive(Clone)]
pub struct InboundSession(Value);

impl InboundSession {
    /// `initWithVersion`, from a session key.
    pub fn init(session_key: &[u8], version: u8) -> Result<InboundSession> {
        assert_eq!(session_key.len(), session_key_length());
        let mut session = InboundSession(Value::new(&INBOUND));
        result(unsafe { interop_megolm_inbound_init(session.0.ptr_mut(), session_key.as_ptr(), version) })?;
        Ok(session)
    }

    /// `importWithVersion`, from an exported key.
    pub fn import(exported: &[u8], version: u8) -> Result<InboundSession> {
        assert_eq!(exported.len(), export_length());
        let mut session = InboundSession(Value::new(&INBOUND));
        result(unsafe { interop_megolm_inbound_import(session.0.ptr_mut(), exported.as_ptr(), version) })?;
        Ok(session)
    }

    /// The plaintext and the message's index.
    pub fn decrypt(&mut self, message: &[u8]) -> Result<(Vec<u8>, u32)> {
        let mut plaintext = vec![0; message.len()];
        let (mut written, mut index) = (0, 0);
        result(unsafe {
            interop_megolm_inbound_decrypt(self.0.ptr_mut(), message.as_ptr(), message.len(), plaintext.as_mut_ptr(), plaintext.len(), &mut written, &mut index)
        })?;
        plaintext.truncate(written);
        Ok((plaintext, index))
    }

    pub fn first_known_index(&self) -> u32 {
        unsafe { interop_megolm_inbound_first_known_index(self.0.ptr()) }
    }

    pub fn is_verified(&self) -> bool {
        unsafe { interop_megolm_inbound_is_verified(self.0.ptr()) }
    }

    pub fn export_at(&self, index: u32) -> Result<Vec<u8>> {
        let mut exported = vec![0; export_length()];
        result(unsafe { interop_megolm_inbound_export_at(self.0.ptr(), index, exported.as_mut_ptr()) })?;
        Ok(exported)
    }

    /// `order`: `std.math.Order` as Rust's `Ordering`, `.lt` as `Less`, or
    /// none when the two are not copies of one session.
    pub fn order(&self, other: &InboundSession) -> Option<Ordering> {
        let order = unsafe { interop_megolm_inbound_order(self.0.ptr(), other.0.ptr()) };
        if order.is_null() {
            return None;
        }
        Some(match unsafe { CStr::from_ptr(order) }.to_bytes() {
            b"lt" => Ordering::Less,
            b"eq" => Ordering::Equal,
            b"gt" => Ordering::Greater,
            other => panic!("InboundSession.order gave {other:?}"),
        })
    }

    pub fn merge(&self, other: &InboundSession) -> Option<InboundSession> {
        let mut merged = InboundSession(Value::new(&INBOUND));
        unsafe { interop_megolm_inbound_merge(merged.0.ptr_mut(), self.0.ptr(), other.0.ptr()) }.then_some(merged)
    }

    pub fn advance_to(&mut self, index: u32) {
        unsafe { interop_megolm_inbound_advance_to(self.0.ptr_mut(), index) };
    }
}
