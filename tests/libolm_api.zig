//! libolm 3.2.16's C API, declared for Zig: `olm/olm.h`, the group
//! sessions, `olm/sas.h`, `olm/pk.h` and `olm/error.h`, which the
//! interoperation test and the benchmark call.
//!
//! Zig master took C translation out of its toolchain (pull request 37912),
//! and the package that now holds it would be a dependency of every
//! project that builds olm, since `build.zig` would import it. These
//! declarations stand in for the translated headers, as `std/c.zig`
//! declares libc's functions by hand. The build links them to libolm or to
//! this library's C library, which export the same names.

// zlinter-disable declaration_naming field_naming no_name_prefix no_c_outside_ffi - libolm's C declarations, under the names of its headers

pub const OlmAccount = opaque {};
pub const OlmSession = opaque {};
pub const OlmUtility = opaque {};
pub const OlmInboundGroupSession = opaque {};
pub const OlmOutboundGroupSession = opaque {};
pub const OlmSAS = opaque {};
pub const OlmPkEncryption = opaque {};
pub const OlmPkDecryption = opaque {};
pub const OlmPkSigning = opaque {};

pub const OLM_MESSAGE_TYPE_PRE_KEY: usize = 0;
pub const OLM_MESSAGE_TYPE_MESSAGE: usize = 1;

/// `enum OlmErrorCode` of `olm/error.h`.
pub const OlmErrorCode = enum(c_uint) {
    OLM_SUCCESS = 0,
    OLM_NOT_ENOUGH_RANDOM = 1,
    OLM_OUTPUT_BUFFER_TOO_SMALL = 2,
    OLM_BAD_MESSAGE_VERSION = 3,
    OLM_BAD_MESSAGE_FORMAT = 4,
    OLM_BAD_MESSAGE_MAC = 5,
    OLM_BAD_MESSAGE_KEY_ID = 6,
    OLM_INVALID_BASE64 = 7,
    OLM_BAD_ACCOUNT_KEY = 8,
    OLM_UNKNOWN_PICKLE_VERSION = 9,
    OLM_CORRUPTED_PICKLE = 10,
    OLM_BAD_SESSION_KEY = 11,
    OLM_UNKNOWN_MESSAGE_INDEX = 12,
    OLM_BAD_LEGACY_ACCOUNT_PICKLE = 13,
    OLM_BAD_SIGNATURE = 14,
    OLM_INPUT_BUFFER_TOO_SMALL = 15,
    OLM_SAS_THEIR_KEY_NOT_SET = 16,
    OLM_PICKLE_EXTRA_DATA = 17,
    _,
};

// olm/olm.h

pub extern "c" fn olm_get_library_version(major: *u8, minor: *u8, patch: *u8) void;
pub extern "c" fn olm_account_size() usize;
pub extern "c" fn olm_session_size() usize;
pub extern "c" fn olm_utility_size() usize;
pub extern "c" fn olm_account(memory: *anyopaque) ?*OlmAccount;
pub extern "c" fn olm_session(memory: *anyopaque) ?*OlmSession;
pub extern "c" fn olm_utility(memory: *anyopaque) ?*OlmUtility;
pub extern "c" fn olm_error() usize;
pub extern "c" fn olm_account_last_error(account: *const OlmAccount) [*:0]const u8;
pub extern "c" fn olm_account_last_error_code(account: *const OlmAccount) OlmErrorCode;
pub extern "c" fn olm_session_last_error(session: *const OlmSession) [*:0]const u8;
pub extern "c" fn olm_session_last_error_code(session: *const OlmSession) OlmErrorCode;
pub extern "c" fn olm_utility_last_error(utility: *const OlmUtility) [*:0]const u8;
pub extern "c" fn olm_utility_last_error_code(utility: *const OlmUtility) OlmErrorCode;
pub extern "c" fn olm_clear_account(account: *OlmAccount) usize;
pub extern "c" fn olm_clear_session(session: *OlmSession) usize;
pub extern "c" fn olm_clear_utility(utility: *OlmUtility) usize;
pub extern "c" fn olm_pickle_account_length(account: *const OlmAccount) usize;
pub extern "c" fn olm_pickle_session_length(session: *const OlmSession) usize;
pub extern "c" fn olm_pickle_account(account: *OlmAccount, key: ?*const anyopaque, key_length: usize, pickled: ?*anyopaque, pickled_length: usize) usize;
pub extern "c" fn olm_pickle_session(session: *OlmSession, key: ?*const anyopaque, key_length: usize, pickled: ?*anyopaque, pickled_length: usize) usize;
pub extern "c" fn olm_unpickle_account(account: *OlmAccount, key: ?*const anyopaque, key_length: usize, pickled: ?*anyopaque, pickled_length: usize) usize;
pub extern "c" fn olm_unpickle_session(session: *OlmSession, key: ?*const anyopaque, key_length: usize, pickled: ?*anyopaque, pickled_length: usize) usize;
pub extern "c" fn olm_create_account_random_length(account: *const OlmAccount) usize;
pub extern "c" fn olm_create_account(account: *OlmAccount, random: ?*anyopaque, random_length: usize) usize;
pub extern "c" fn olm_account_identity_keys_length(account: *const OlmAccount) usize;
pub extern "c" fn olm_account_identity_keys(account: *OlmAccount, identity_keys: ?*anyopaque, identity_key_length: usize) usize;
pub extern "c" fn olm_account_signature_length(account: *const OlmAccount) usize;
pub extern "c" fn olm_account_sign(account: *OlmAccount, message: ?*const anyopaque, message_length: usize, signature: ?*anyopaque, signature_length: usize) usize;
pub extern "c" fn olm_account_one_time_keys_length(account: *const OlmAccount) usize;
pub extern "c" fn olm_account_one_time_keys(account: *OlmAccount, one_time_keys: ?*anyopaque, one_time_keys_length: usize) usize;
pub extern "c" fn olm_account_mark_keys_as_published(account: *OlmAccount) usize;
pub extern "c" fn olm_account_max_number_of_one_time_keys(account: *const OlmAccount) usize;
pub extern "c" fn olm_account_generate_one_time_keys_random_length(account: *const OlmAccount, number_of_keys: usize) usize;
pub extern "c" fn olm_account_generate_one_time_keys(account: *OlmAccount, number_of_keys: usize, random: ?*anyopaque, random_length: usize) usize;
pub extern "c" fn olm_account_generate_fallback_key_random_length(account: *const OlmAccount) usize;
pub extern "c" fn olm_account_generate_fallback_key(account: *OlmAccount, random: ?*anyopaque, random_length: usize) usize;
pub extern "c" fn olm_account_fallback_key_length(account: *const OlmAccount) usize;
pub extern "c" fn olm_account_fallback_key(account: *OlmAccount, fallback_key: ?*anyopaque, fallback_key_size: usize) usize;
pub extern "c" fn olm_account_unpublished_fallback_key_length(account: *const OlmAccount) usize;
pub extern "c" fn olm_account_unpublished_fallback_key(account: *OlmAccount, fallback_key: ?*anyopaque, fallback_key_size: usize) usize;
pub extern "c" fn olm_account_forget_old_fallback_key(account: *OlmAccount) void;
pub extern "c" fn olm_create_outbound_session_random_length(session: *const OlmSession) usize;
pub extern "c" fn olm_create_outbound_session(
    session: *OlmSession,
    account: *const OlmAccount,
    their_identity_key: ?*const anyopaque,
    their_identity_key_length: usize,
    their_one_time_key: ?*const anyopaque,
    their_one_time_key_length: usize,
    random: ?*anyopaque,
    random_length: usize,
) usize;
pub extern "c" fn olm_create_inbound_session(session: *OlmSession, account: *OlmAccount, one_time_key_message: ?*anyopaque, message_length: usize) usize;
pub extern "c" fn olm_create_inbound_session_from(
    session: *OlmSession,
    account: *OlmAccount,
    their_identity_key: ?*const anyopaque,
    their_identity_key_length: usize,
    one_time_key_message: ?*anyopaque,
    message_length: usize,
) usize;
pub extern "c" fn olm_session_id_length(session: *const OlmSession) usize;
pub extern "c" fn olm_session_id(session: *OlmSession, id: ?*anyopaque, id_length: usize) usize;
pub extern "c" fn olm_session_has_received_message(session: *const OlmSession) c_int;
pub extern "c" fn olm_session_describe(session: *OlmSession, buf: [*]u8, buflen: usize) void;
pub extern "c" fn olm_matches_inbound_session(session: *OlmSession, one_time_key_message: ?*anyopaque, message_length: usize) usize;
pub extern "c" fn olm_matches_inbound_session_from(
    session: *OlmSession,
    their_identity_key: ?*const anyopaque,
    their_identity_key_length: usize,
    one_time_key_message: ?*anyopaque,
    message_length: usize,
) usize;
pub extern "c" fn olm_remove_one_time_keys(account: *OlmAccount, session: *OlmSession) usize;
pub extern "c" fn olm_encrypt_message_type(session: *const OlmSession) usize;
pub extern "c" fn olm_encrypt_random_length(session: *const OlmSession) usize;
pub extern "c" fn olm_encrypt_message_length(session: *const OlmSession, plaintext_length: usize) usize;
pub extern "c" fn olm_encrypt(
    session: *OlmSession,
    plaintext: ?*const anyopaque,
    plaintext_length: usize,
    random: ?*anyopaque,
    random_length: usize,
    message: ?*anyopaque,
    message_length: usize,
) usize;
pub extern "c" fn olm_decrypt_max_plaintext_length(session: *OlmSession, message_type: usize, message: ?*anyopaque, message_length: usize) usize;
pub extern "c" fn olm_decrypt(
    session: *OlmSession,
    message_type: usize,
    message: ?*anyopaque,
    message_length: usize,
    plaintext: ?*anyopaque,
    max_plaintext_length: usize,
) usize;
pub extern "c" fn olm_sha256_length(utility: *const OlmUtility) usize;
pub extern "c" fn olm_sha256(utility: *OlmUtility, input: ?*const anyopaque, input_length: usize, output: ?*anyopaque, output_length: usize) usize;
pub extern "c" fn olm_ed25519_verify(
    utility: *OlmUtility,
    key: ?*const anyopaque,
    key_length: usize,
    message: ?*const anyopaque,
    message_length: usize,
    signature: ?*anyopaque,
    signature_length: usize,
) usize;

// olm/inbound_group_session.h

pub extern "c" fn olm_inbound_group_session_size() usize;
pub extern "c" fn olm_inbound_group_session(memory: *anyopaque) ?*OlmInboundGroupSession;
pub extern "c" fn olm_inbound_group_session_last_error(session: *const OlmInboundGroupSession) [*:0]const u8;
pub extern "c" fn olm_inbound_group_session_last_error_code(session: *const OlmInboundGroupSession) OlmErrorCode;
pub extern "c" fn olm_clear_inbound_group_session(session: *OlmInboundGroupSession) usize;
pub extern "c" fn olm_pickle_inbound_group_session_length(session: *const OlmInboundGroupSession) usize;
pub extern "c" fn olm_pickle_inbound_group_session(session: *OlmInboundGroupSession, key: ?*const anyopaque, key_length: usize, pickled: ?*anyopaque, pickled_length: usize) usize;
pub extern "c" fn olm_unpickle_inbound_group_session(session: *OlmInboundGroupSession, key: ?*const anyopaque, key_length: usize, pickled: ?*anyopaque, pickled_length: usize) usize;
pub extern "c" fn olm_init_inbound_group_session(session: *OlmInboundGroupSession, session_key: [*]const u8, session_key_length: usize) usize;
pub extern "c" fn olm_import_inbound_group_session(session: *OlmInboundGroupSession, session_key: [*]const u8, session_key_length: usize) usize;
pub extern "c" fn olm_group_decrypt_max_plaintext_length(session: *OlmInboundGroupSession, message: [*]u8, message_length: usize) usize;
pub extern "c" fn olm_group_decrypt(
    session: *OlmInboundGroupSession,
    message: [*]u8,
    message_length: usize,
    plaintext: [*]u8,
    max_plaintext_length: usize,
    message_index: ?*u32,
) usize;
pub extern "c" fn olm_inbound_group_session_id_length(session: *const OlmInboundGroupSession) usize;
pub extern "c" fn olm_inbound_group_session_id(session: *OlmInboundGroupSession, id: [*]u8, id_length: usize) usize;
pub extern "c" fn olm_inbound_group_session_first_known_index(session: *const OlmInboundGroupSession) u32;
pub extern "c" fn olm_inbound_group_session_is_verified(session: *const OlmInboundGroupSession) c_int;
pub extern "c" fn olm_export_inbound_group_session_length(session: *const OlmInboundGroupSession) usize;
pub extern "c" fn olm_export_inbound_group_session(session: *OlmInboundGroupSession, key: [*]u8, key_length: usize, message_index: u32) usize;

// olm/outbound_group_session.h

pub extern "c" fn olm_outbound_group_session_size() usize;
pub extern "c" fn olm_outbound_group_session(memory: *anyopaque) ?*OlmOutboundGroupSession;
pub extern "c" fn olm_outbound_group_session_last_error(session: *const OlmOutboundGroupSession) [*:0]const u8;
pub extern "c" fn olm_outbound_group_session_last_error_code(session: *const OlmOutboundGroupSession) OlmErrorCode;
pub extern "c" fn olm_clear_outbound_group_session(session: *OlmOutboundGroupSession) usize;
pub extern "c" fn olm_pickle_outbound_group_session_length(session: *const OlmOutboundGroupSession) usize;
pub extern "c" fn olm_pickle_outbound_group_session(session: *OlmOutboundGroupSession, key: ?*const anyopaque, key_length: usize, pickled: ?*anyopaque, pickled_length: usize) usize;
pub extern "c" fn olm_unpickle_outbound_group_session(session: *OlmOutboundGroupSession, key: ?*const anyopaque, key_length: usize, pickled: ?*anyopaque, pickled_length: usize) usize;
pub extern "c" fn olm_init_outbound_group_session_random_length(session: *const OlmOutboundGroupSession) usize;
pub extern "c" fn olm_init_outbound_group_session(session: *OlmOutboundGroupSession, random: [*]u8, random_length: usize) usize;
pub extern "c" fn olm_group_encrypt_message_length(session: *OlmOutboundGroupSession, plaintext_length: usize) usize;
pub extern "c" fn olm_group_encrypt(session: *OlmOutboundGroupSession, plaintext: [*]const u8, plaintext_length: usize, message: [*]u8, message_length: usize) usize;
pub extern "c" fn olm_outbound_group_session_id_length(session: *const OlmOutboundGroupSession) usize;
pub extern "c" fn olm_outbound_group_session_id(session: *OlmOutboundGroupSession, id: [*]u8, id_length: usize) usize;
pub extern "c" fn olm_outbound_group_session_message_index(session: *OlmOutboundGroupSession) u32;
pub extern "c" fn olm_outbound_group_session_key_length(session: *const OlmOutboundGroupSession) usize;
pub extern "c" fn olm_outbound_group_session_key(session: *OlmOutboundGroupSession, key: [*]u8, key_length: usize) usize;

// olm/sas.h

pub extern "c" fn olm_sas_last_error(sas: *const OlmSAS) [*:0]const u8;
pub extern "c" fn olm_sas_last_error_code(sas: *const OlmSAS) OlmErrorCode;
pub extern "c" fn olm_sas_size() usize;
pub extern "c" fn olm_sas(memory: *anyopaque) ?*OlmSAS;
pub extern "c" fn olm_clear_sas(sas: *OlmSAS) usize;
pub extern "c" fn olm_create_sas_random_length(sas: *const OlmSAS) usize;
pub extern "c" fn olm_create_sas(sas: *OlmSAS, random: ?*anyopaque, random_length: usize) usize;
pub extern "c" fn olm_sas_pubkey_length(sas: *const OlmSAS) usize;
pub extern "c" fn olm_sas_get_pubkey(sas: *OlmSAS, pubkey: ?*anyopaque, pubkey_length: usize) usize;
pub extern "c" fn olm_sas_set_their_key(sas: *OlmSAS, their_key: ?*anyopaque, their_key_length: usize) usize;
pub extern "c" fn olm_sas_is_their_key_set(sas: *const OlmSAS) c_int;
pub extern "c" fn olm_sas_generate_bytes(sas: *OlmSAS, info: ?*const anyopaque, info_length: usize, output: ?*anyopaque, output_length: usize) usize;
pub extern "c" fn olm_sas_mac_length(sas: *const OlmSAS) usize;
pub extern "c" fn olm_sas_calculate_mac(
    sas: *OlmSAS,
    input: ?*const anyopaque,
    input_length: usize,
    info: ?*const anyopaque,
    info_length: usize,
    mac: ?*anyopaque,
    mac_length: usize,
) usize;
pub extern "c" fn olm_sas_calculate_mac_fixed_base64(
    sas: *OlmSAS,
    input: ?*const anyopaque,
    input_length: usize,
    info: ?*const anyopaque,
    info_length: usize,
    mac: ?*anyopaque,
    mac_length: usize,
) usize;
pub extern "c" fn olm_sas_calculate_mac_long_kdf(
    sas: *OlmSAS,
    input: ?*const anyopaque,
    input_length: usize,
    info: ?*const anyopaque,
    info_length: usize,
    mac: ?*anyopaque,
    mac_length: usize,
) usize;

// olm/pk.h

pub extern "c" fn olm_pk_encryption_size() usize;
pub extern "c" fn olm_pk_encryption(memory: *anyopaque) ?*OlmPkEncryption;
pub extern "c" fn olm_pk_encryption_last_error(encryption: *const OlmPkEncryption) [*:0]const u8;
pub extern "c" fn olm_pk_encryption_last_error_code(encryption: *const OlmPkEncryption) OlmErrorCode;
pub extern "c" fn olm_clear_pk_encryption(encryption: *OlmPkEncryption) usize;
pub extern "c" fn olm_pk_encryption_set_recipient_key(encryption: *OlmPkEncryption, public_key: ?*const anyopaque, public_key_length: usize) usize;
pub extern "c" fn olm_pk_ciphertext_length(encryption: *const OlmPkEncryption, plaintext_length: usize) usize;
pub extern "c" fn olm_pk_mac_length(encryption: *const OlmPkEncryption) usize;
pub extern "c" fn olm_pk_key_length() usize;
pub extern "c" fn olm_pk_encrypt_random_length(encryption: *const OlmPkEncryption) usize;
pub extern "c" fn olm_pk_encrypt(
    encryption: *OlmPkEncryption,
    plaintext: ?*const anyopaque,
    plaintext_length: usize,
    ciphertext: ?*anyopaque,
    ciphertext_length: usize,
    mac: ?*anyopaque,
    mac_length: usize,
    ephemeral_key: ?*anyopaque,
    ephemeral_key_size: usize,
    random: ?*const anyopaque,
    random_length: usize,
) usize;
pub extern "c" fn olm_pk_decryption_size() usize;
pub extern "c" fn olm_pk_decryption(memory: *anyopaque) ?*OlmPkDecryption;
pub extern "c" fn olm_pk_decryption_last_error(decryption: *const OlmPkDecryption) [*:0]const u8;
pub extern "c" fn olm_pk_decryption_last_error_code(decryption: *const OlmPkDecryption) OlmErrorCode;
pub extern "c" fn olm_clear_pk_decryption(decryption: *OlmPkDecryption) usize;
pub extern "c" fn olm_pk_private_key_length() usize;
pub extern "c" fn olm_pk_generate_key_random_length() usize;
pub extern "c" fn olm_pk_key_from_private(decryption: *OlmPkDecryption, pubkey: ?*anyopaque, pubkey_length: usize, privkey: ?*const anyopaque, privkey_length: usize) usize;
pub extern "c" fn olm_pk_generate_key(decryption: *OlmPkDecryption, pubkey: ?*anyopaque, pubkey_length: usize, privkey: ?*const anyopaque, privkey_length: usize) usize;
pub extern "c" fn olm_pickle_pk_decryption_length(decryption: *const OlmPkDecryption) usize;
pub extern "c" fn olm_pickle_pk_decryption(decryption: *OlmPkDecryption, key: ?*const anyopaque, key_length: usize, pickled: ?*anyopaque, pickled_length: usize) usize;
pub extern "c" fn olm_unpickle_pk_decryption(
    decryption: *OlmPkDecryption,
    key: ?*const anyopaque,
    key_length: usize,
    pickled: ?*anyopaque,
    pickled_length: usize,
    pubkey: ?*anyopaque,
    pubkey_length: usize,
) usize;
pub extern "c" fn olm_pk_max_plaintext_length(decryption: *const OlmPkDecryption, ciphertext_length: usize) usize;
pub extern "c" fn olm_pk_decrypt(
    decryption: *OlmPkDecryption,
    ephemeral_key: ?*const anyopaque,
    ephemeral_key_length: usize,
    mac: ?*const anyopaque,
    mac_length: usize,
    ciphertext: ?*anyopaque,
    ciphertext_length: usize,
    plaintext: ?*anyopaque,
    max_plaintext_length: usize,
) usize;
pub extern "c" fn olm_pk_get_private_key(decryption: *OlmPkDecryption, private_key: ?*anyopaque, private_key_length: usize) usize;
pub extern "c" fn olm_pk_signing_size() usize;
pub extern "c" fn olm_pk_signing(memory: *anyopaque) ?*OlmPkSigning;
pub extern "c" fn olm_pk_signing_last_error(sign: *const OlmPkSigning) [*:0]const u8;
pub extern "c" fn olm_pk_signing_last_error_code(sign: *const OlmPkSigning) OlmErrorCode;
pub extern "c" fn olm_clear_pk_signing(sign: *OlmPkSigning) usize;
pub extern "c" fn olm_pk_signing_key_from_seed(sign: *OlmPkSigning, pubkey: ?*anyopaque, pubkey_length: usize, seed: ?*const anyopaque, seed_length: usize) usize;
pub extern "c" fn olm_pk_signing_seed_length() usize;
pub extern "c" fn olm_pk_signing_public_key_length() usize;
pub extern "c" fn olm_pk_signature_length() usize;
pub extern "c" fn olm_pk_sign(sign: *OlmPkSigning, message: [*]const u8, message_length: usize, signature: [*]u8, signature_length: usize) usize;
