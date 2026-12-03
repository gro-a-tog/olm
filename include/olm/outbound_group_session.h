/* The sending side of a Megolm group session. */
#ifndef OLM_OUTBOUND_GROUP_SESSION_H_
#define OLM_OUTBOUND_GROUP_SESSION_H_

#include <stddef.h>
#include <stdint.h>

#include "olm/error.h"
#include "olm/olm_export.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct OlmOutboundGroupSession OlmOutboundGroupSession;

/* The bytes a session needs; place it with olm_outbound_group_session. */
OLM_EXPORT size_t olm_outbound_group_session_size(void);

/* Makes an empty session in memory of olm_outbound_group_session_size()
 * bytes. */
OLM_EXPORT OlmOutboundGroupSession * olm_outbound_group_session(
    void *memory
);

/* The name of the last error a call on the session reported. */
OLM_EXPORT const char *olm_outbound_group_session_last_error(
    const OlmOutboundGroupSession *session
);

OLM_EXPORT enum OlmErrorCode olm_outbound_group_session_last_error_code(
    const OlmOutboundGroupSession *session
);

/* Overwrites the session's secrets and leaves an empty session. Returns
 * its size. */
OLM_EXPORT size_t olm_clear_outbound_group_session(
    OlmOutboundGroupSession *session
);

OLM_EXPORT size_t olm_pickle_outbound_group_session_length(
    const OlmOutboundGroupSession *session
);

/* Writes the session's pickle, encrypted under key, into pickled. Returns
 * its length, or olm_error() with OUTPUT_BUFFER_TOO_SMALL. */
OLM_EXPORT size_t olm_pickle_outbound_group_session(
    OlmOutboundGroupSession *session,
    void const * key, size_t key_length,
    void * pickled, size_t pickled_length
);

/* Reads the session from a pickle, decoding pickled in place. Fails with
 * BAD_ACCOUNT_KEY for a wrong key, INVALID_BASE64, UNKNOWN_PICKLE_VERSION,
 * CORRUPTED_PICKLE or OLM_PICKLE_EXTRA_DATA. */
OLM_EXPORT size_t olm_unpickle_outbound_group_session(
    OlmOutboundGroupSession *session,
    void const * key, size_t key_length,
    void * pickled, size_t pickled_length
);

OLM_EXPORT size_t olm_init_outbound_group_session_random_length(
    const OlmOutboundGroupSession *session
);

/* Starts the session from random bytes, which it then zeroes. Fails with
 * NOT_ENOUGH_RANDOM. */
OLM_EXPORT size_t olm_init_outbound_group_session(
    OlmOutboundGroupSession *session,
    uint8_t *random, size_t random_length
);

OLM_EXPORT size_t olm_group_encrypt_message_length(
    OlmOutboundGroupSession *session,
    size_t plaintext_length
);

/* Encrypts and signs a message in base64 and advances the ratchet.
 * Returns the message's length. */
OLM_EXPORT size_t olm_group_encrypt(
    OlmOutboundGroupSession *session,
    uint8_t const * plaintext, size_t plaintext_length,
    uint8_t * message, size_t message_length
);

OLM_EXPORT size_t olm_outbound_group_session_id_length(
    const OlmOutboundGroupSession *session
);

/* Writes the session's ID, its public signing key in base64. */
OLM_EXPORT size_t olm_outbound_group_session_id(
    OlmOutboundGroupSession *session,
    uint8_t * id, size_t id_length
);

/* The index the next message will have. */
OLM_EXPORT uint32_t olm_outbound_group_session_message_index(
    OlmOutboundGroupSession *session
);

OLM_EXPORT size_t olm_outbound_group_session_key_length(
    const OlmOutboundGroupSession *session
);

/* Writes the signed session key, in base64, from which others decrypt
 * from the next message on. */
OLM_EXPORT size_t olm_outbound_group_session_key(
    OlmOutboundGroupSession *session,
    uint8_t * key, size_t key_length
);

#ifdef __cplusplus
}
#endif

#endif /* OLM_OUTBOUND_GROUP_SESSION_H_ */
