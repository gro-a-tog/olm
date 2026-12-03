/* The receiving side of a Megolm group session. */
#ifndef OLM_INBOUND_GROUP_SESSION_H_
#define OLM_INBOUND_GROUP_SESSION_H_

#include <stddef.h>
#include <stdint.h>

#include "olm/error.h"
#include "olm/olm_export.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct OlmInboundGroupSession OlmInboundGroupSession;

/* The bytes a session needs; place it with olm_inbound_group_session. */
OLM_EXPORT size_t olm_inbound_group_session_size(void);

/* Makes an empty session in memory of olm_inbound_group_session_size()
 * bytes. */
OLM_EXPORT OlmInboundGroupSession * olm_inbound_group_session(
    void *memory
);

OLM_EXPORT const char *olm_inbound_group_session_last_error(
    const OlmInboundGroupSession *session
);

OLM_EXPORT enum OlmErrorCode olm_inbound_group_session_last_error_code(
    const OlmInboundGroupSession *session
);

/* Overwrites the session's secrets and leaves an empty session. Returns
 * its size. */
OLM_EXPORT size_t olm_clear_inbound_group_session(
    OlmInboundGroupSession *session
);

OLM_EXPORT size_t olm_pickle_inbound_group_session_length(
    const OlmInboundGroupSession *session
);

OLM_EXPORT size_t olm_pickle_inbound_group_session(
    OlmInboundGroupSession *session,
    void const * key, size_t key_length,
    void * pickled, size_t pickled_length
);

/* Reads the session from a pickle, decoding pickled in place. */
OLM_EXPORT size_t olm_unpickle_inbound_group_session(
    OlmInboundGroupSession *session,
    void const * key, size_t key_length,
    void * pickled, size_t pickled_length
);

/* Starts the session from a session key in base64, checking its
 * signature. Fails with INVALID_BASE64, BAD_SESSION_KEY or BAD_SIGNATURE. */
OLM_EXPORT size_t olm_init_inbound_group_session(
    OlmInboundGroupSession *session,
    uint8_t const * session_key, size_t session_key_length
);

/* Starts the session from a key that olm_export_inbound_group_session
 * wrote, which carries no signature. The session is unverified until a
 * message decrypts. */
OLM_EXPORT size_t olm_import_inbound_group_session(
    OlmInboundGroupSession *session,
    uint8_t const * session_key, size_t session_key_length
);

/* The most bytes of plaintext the message can hold. Decodes the message's
 * base64 in place. */
OLM_EXPORT size_t olm_group_decrypt_max_plaintext_length(
    OlmInboundGroupSession *session,
    uint8_t * message, size_t message_length
);

/* Decrypts a message, decoding its base64 in place, and sets
 * *message_index to its index when message_index is not NULL. Fails with
 * INVALID_BASE64, BAD_MESSAGE_VERSION, BAD_MESSAGE_FORMAT, BAD_SIGNATURE,
 * OUTPUT_BUFFER_TOO_SMALL, UNKNOWN_MESSAGE_INDEX or BAD_MESSAGE_MAC. */
OLM_EXPORT size_t olm_group_decrypt(
    OlmInboundGroupSession *session,
    uint8_t * message, size_t message_length,
    uint8_t * plaintext, size_t max_plaintext_length,
    uint32_t * message_index
);

OLM_EXPORT size_t olm_inbound_group_session_id_length(
    const OlmInboundGroupSession *session
);

/* Writes the session's ID, the sender's public signing key in base64. */
OLM_EXPORT size_t olm_inbound_group_session_id(
    OlmInboundGroupSession *session,
    uint8_t * id, size_t id_length
);

/* The first index the session can decrypt. */
OLM_EXPORT uint32_t olm_inbound_group_session_first_known_index(
    const OlmInboundGroupSession *session
);

/* Whether the session is known to be genuine: its key was signed, or a
 * message it decrypted was. */
OLM_EXPORT int olm_inbound_group_session_is_verified(
    const OlmInboundGroupSession *session
);

OLM_EXPORT size_t olm_export_inbound_group_session_length(
    const OlmInboundGroupSession *session
);

/* Writes the session's key from message_index on, in base64, unsigned.
 * Fails with UNKNOWN_MESSAGE_INDEX before the first known index. */
OLM_EXPORT size_t olm_export_inbound_group_session(
    OlmInboundGroupSession *session,
    uint8_t * key, size_t key_length, uint32_t message_index
);

#ifdef __cplusplus
}
#endif

#endif /* OLM_INBOUND_GROUP_SESSION_H_ */
