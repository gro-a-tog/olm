/* Olm and Megolm, Matrix's end-to-end encryption, through the C API of
 * libolm 3.2.16: the same functions, arguments, errors and formats.
 *
 * Every object lives in memory the caller provides: ask olm_*_size() for
 * the bytes, and make the object there with olm_account(), olm_session()
 * and their kin. A call that fails returns olm_error(), and the object's
 * *_last_error functions say why. A call that needs random bytes takes
 * them from the caller, as many as its *_random_length function says, and
 * zeroes them. Keys, messages and pickles are base64; an input buffer that
 * is not const is decoded in place, and its contents are lost. */
#ifndef OLM_H_
#define OLM_H_

#include <stddef.h>
#include <stdint.h>

#include "olm/error.h"
#include "olm/inbound_group_session.h"
#include "olm/outbound_group_session.h"
#include "olm/olm_export.h"

#ifdef __cplusplus
extern "C" {
#endif

static const size_t OLM_MESSAGE_TYPE_PRE_KEY = 0;
static const size_t OLM_MESSAGE_TYPE_MESSAGE = 1;

typedef struct OlmAccount OlmAccount;
typedef struct OlmSession OlmSession;
typedef struct OlmUtility OlmUtility;

/* The libolm release whose API this is: 3.2.16. Any pointer may be NULL. */
OLM_EXPORT void olm_get_library_version(uint8_t *major, uint8_t *minor, uint8_t *patch);

OLM_EXPORT size_t olm_account_size(void);
OLM_EXPORT size_t olm_session_size(void);
OLM_EXPORT size_t olm_utility_size(void);

/* Make an empty object in memory of the size above. */
OLM_EXPORT OlmAccount * olm_account(
    void * memory
);
OLM_EXPORT OlmSession * olm_session(
    void * memory
);
OLM_EXPORT OlmUtility * olm_utility(
    void * memory
);

/* The value a call returns when it fails. */
OLM_EXPORT size_t olm_error(void);

/* The name or the code of the last error a call on the object reported. */
OLM_EXPORT const char * olm_account_last_error(
    OlmAccount const * account
);
OLM_EXPORT enum OlmErrorCode olm_account_last_error_code(
    OlmAccount const * account
);
OLM_EXPORT const char * olm_session_last_error(
    OlmSession const * session
);
OLM_EXPORT enum OlmErrorCode olm_session_last_error_code(
    OlmSession const * session
);
OLM_EXPORT const char * olm_utility_last_error(
    OlmUtility const * utility
);
OLM_EXPORT enum OlmErrorCode olm_utility_last_error_code(
    OlmUtility const * utility
);

/* Overwrite the object's secrets and leave an empty object. Return its
 * size. */
OLM_EXPORT size_t olm_clear_account(
    OlmAccount * account
);
OLM_EXPORT size_t olm_clear_session(
    OlmSession * session
);
OLM_EXPORT size_t olm_clear_utility(
    OlmUtility * utility
);

OLM_EXPORT size_t olm_pickle_account_length(
    OlmAccount const * account
);
OLM_EXPORT size_t olm_pickle_session_length(
    OlmSession const * session
);

/* Write the object's pickle, encrypted under key and in base64, into
 * pickled. Return its length, or olm_error() with OUTPUT_BUFFER_TOO_SMALL. */
OLM_EXPORT size_t olm_pickle_account(
    OlmAccount * account,
    void const * key, size_t key_length,
    void * pickled, size_t pickled_length
);
OLM_EXPORT size_t olm_pickle_session(
    OlmSession * session,
    void const * key, size_t key_length,
    void * pickled, size_t pickled_length
);

/* Read the object from a pickle, decoding pickled in place. Fail with
 * BAD_ACCOUNT_KEY for a wrong key, INVALID_BASE64, UNKNOWN_PICKLE_VERSION,
 * CORRUPTED_PICKLE, OLM_PICKLE_EXTRA_DATA, or for an account pickled by
 * libolm's first version, BAD_LEGACY_ACCOUNT_PICKLE. */
OLM_EXPORT size_t olm_unpickle_account(
    OlmAccount * account,
    void const * key, size_t key_length,
    void * pickled, size_t pickled_length
);
OLM_EXPORT size_t olm_unpickle_session(
    OlmSession * session,
    void const * key, size_t key_length,
    void * pickled, size_t pickled_length
);

OLM_EXPORT size_t olm_create_account_random_length(
    OlmAccount const * account
);

/* Make the account's identity keys from random bytes. */
OLM_EXPORT size_t olm_create_account(
    OlmAccount * account,
    void * random, size_t random_length
);

OLM_EXPORT size_t olm_account_identity_keys_length(
    OlmAccount const * account
);

/* Write {"curve25519":"...","ed25519":"..."}. */
OLM_EXPORT size_t olm_account_identity_keys(
    OlmAccount * account,
    void * identity_keys, size_t identity_key_length
);

OLM_EXPORT size_t olm_account_signature_length(
    OlmAccount const * account
);

/* Sign a message with the account's Ed25519 key; write the signature in
 * base64. */
OLM_EXPORT size_t olm_account_sign(
    OlmAccount * account,
    void const * message, size_t message_length,
    void * signature, size_t signature_length
);

OLM_EXPORT size_t olm_account_one_time_keys_length(
    OlmAccount const * account
);

/* Write the unpublished one-time keys as {"curve25519":{"<id>":"<key>"}}. */
OLM_EXPORT size_t olm_account_one_time_keys(
    OlmAccount * account,
    void * one_time_keys, size_t one_time_keys_length
);

/* Mark the one-time keys and the fallback key as published. Return how
 * many one-time keys were not yet. */
OLM_EXPORT size_t olm_account_mark_keys_as_published(
    OlmAccount * account
);

/* The most one-time keys the account keeps; making more drops the oldest. */
OLM_EXPORT size_t olm_account_max_number_of_one_time_keys(
    OlmAccount const * account
);

OLM_EXPORT size_t olm_account_generate_one_time_keys_random_length(
    OlmAccount const * account,
    size_t number_of_keys
);

OLM_EXPORT size_t olm_account_generate_one_time_keys(
    OlmAccount * account,
    size_t number_of_keys,
    void * random, size_t random_length
);

OLM_EXPORT size_t olm_account_generate_fallback_key_random_length(
    OlmAccount const * account
);

/* Make a new fallback key; the current one becomes the previous one. */
OLM_EXPORT size_t olm_account_generate_fallback_key(
    OlmAccount * account,
    void * random, size_t random_length
);

OLM_EXPORT size_t olm_account_fallback_key_length(
    OlmAccount const * account
);

/* Deprecated by libolm for olm_account_unpublished_fallback_key. */
OLM_EXPORT size_t olm_account_fallback_key(
    OlmAccount * account,
    void * fallback_key, size_t fallback_key_size
);

OLM_EXPORT size_t olm_account_unpublished_fallback_key_length(
    OlmAccount const * account
);

/* Write the fallback key, if not yet published, as the one-time keys are
 * written. */
OLM_EXPORT size_t olm_account_unpublished_fallback_key(
    OlmAccount * account,
    void * fallback_key, size_t fallback_key_size
);

/* Forget the previous fallback key, once no session can need it. */
OLM_EXPORT void olm_account_forget_old_fallback_key(
    OlmAccount * account
);

OLM_EXPORT size_t olm_create_outbound_session_random_length(
    OlmSession const * session
);

/* Start a session with the owner of their_identity_key, using one of their
 * one-time keys, both in base64. Fail with INVALID_BASE64 or
 * NOT_ENOUGH_RANDOM. */
OLM_EXPORT size_t olm_create_outbound_session(
    OlmSession * session,
    OlmAccount const * account,
    void const * their_identity_key, size_t their_identity_key_length,
    void const * their_one_time_key, size_t their_one_time_key_length,
    void * random, size_t random_length
);

/* Start a session from a pre-key message received, decoding it in place.
 * Fail with INVALID_BASE64, BAD_MESSAGE_FORMAT or BAD_MESSAGE_KEY_ID. */
OLM_EXPORT size_t olm_create_inbound_session(
    OlmSession * session,
    OlmAccount * account,
    void * one_time_key_message, size_t message_length
);

/* As olm_create_inbound_session, for a message that must come from
 * their_identity_key. */
OLM_EXPORT size_t olm_create_inbound_session_from(
    OlmSession * session,
    OlmAccount * account,
    void const * their_identity_key, size_t their_identity_key_length,
    void * one_time_key_message, size_t message_length
);

OLM_EXPORT size_t olm_session_id_length(
    OlmSession const * session
);

/* Write the session's ID, the same on both sides, in base64. */
OLM_EXPORT size_t olm_session_id(
    OlmSession * session,
    void * id, size_t id_length
);

OLM_EXPORT int olm_session_has_received_message(
    OlmSession const *session
);

/* Write the session's chain indexes and skipped message keys, for
 * debugging, ending in "..." when they do not fit. */
OLM_EXPORT void olm_session_describe(OlmSession * session, char *buf, size_t buflen);

/* Return 1 when the pre-key message, decoded in place, began this session,
 * and 0 when it did not. */
OLM_EXPORT size_t olm_matches_inbound_session(
    OlmSession * session,
    void * one_time_key_message, size_t message_length
);

OLM_EXPORT size_t olm_matches_inbound_session_from(
    OlmSession * session,
    void const * their_identity_key, size_t their_identity_key_length,
    void * one_time_key_message, size_t message_length
);

/* Remove the one-time key the session used from the account. Fail with
 * BAD_MESSAGE_KEY_ID when the account has no such key. */
OLM_EXPORT size_t olm_remove_one_time_keys(
    OlmAccount * account,
    OlmSession * session
);

/* OLM_MESSAGE_TYPE_PRE_KEY until the session has received a message,
 * then OLM_MESSAGE_TYPE_MESSAGE. */
OLM_EXPORT size_t olm_encrypt_message_type(
    OlmSession const * session
);

OLM_EXPORT size_t olm_encrypt_random_length(
    OlmSession const * session
);

OLM_EXPORT size_t olm_encrypt_message_length(
    OlmSession const * session,
    size_t plaintext_length
);

/* Encrypt a message in base64. Return its length. */
OLM_EXPORT size_t olm_encrypt(
    OlmSession * session,
    void const * plaintext, size_t plaintext_length,
    void * random, size_t random_length,
    void * message, size_t message_length
);

/* The most bytes of plaintext the message can hold. Decodes the message
 * in place. */
OLM_EXPORT size_t olm_decrypt_max_plaintext_length(
    OlmSession * session,
    size_t message_type,
    void * message, size_t message_length
);

/* Decrypt a message, decoding it in place. Return the plaintext's length.
 * Fail with INVALID_BASE64, BAD_MESSAGE_VERSION, BAD_MESSAGE_FORMAT,
 * OUTPUT_BUFFER_TOO_SMALL or BAD_MESSAGE_MAC. */
OLM_EXPORT size_t olm_decrypt(
    OlmSession * session,
    size_t message_type,
    void * message, size_t message_length,
    void * plaintext, size_t max_plaintext_length
);

OLM_EXPORT size_t olm_sha256_length(
   OlmUtility const * utility
);

/* Write the SHA-256 of the input in base64. */
OLM_EXPORT size_t olm_sha256(
    OlmUtility * utility,
    void const * input, size_t input_length,
    void * output, size_t output_length
);

/* Check an Ed25519 signature in base64, decoded in place, by a key in
 * base64. Return 0, or olm_error() with BAD_MESSAGE_MAC. */
OLM_EXPORT size_t olm_ed25519_verify(
    OlmUtility * utility,
    void const * key, size_t key_length,
    void const * message, size_t message_length,
    void * signature, size_t signature_length
);

#ifdef __cplusplus
}
#endif

#endif /* OLM_H_ */
