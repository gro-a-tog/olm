/* The short authentication string that Matrix's device verification,
 * m.sas.v1, compares: each side makes a key pair, takes the other's public
 * key, and from the secret they agree derives the bytes both show as emoji
 * or numbers and the MACs each sends over its own keys. */
#ifndef OLM_SAS_H_
#define OLM_SAS_H_

#include <stddef.h>

#include "olm/error.h"
#include "olm/olm_export.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct OlmSAS OlmSAS;

/* The name or the code of the last error a call on the object reported. */
OLM_EXPORT const char * olm_sas_last_error(
    const OlmSAS * sas
);
OLM_EXPORT enum OlmErrorCode olm_sas_last_error_code(
    const OlmSAS * sas
);

/* The bytes an object needs; place it with olm_sas. */
OLM_EXPORT size_t olm_sas_size(void);

/* Makes an empty object in memory of olm_sas_size() bytes. */
OLM_EXPORT OlmSAS * olm_sas(
    void * memory
);

/* Overwrites the object's secrets and leaves an empty one. Returns its
 * size. */
OLM_EXPORT size_t olm_clear_sas(
    OlmSAS * sas
);

OLM_EXPORT size_t olm_create_sas_random_length(
    const OlmSAS * sas
);

/* Makes the key pair from random bytes, which it then zeroes, and forgets
 * the other side's key. Fails with NOT_ENOUGH_RANDOM. */
OLM_EXPORT size_t olm_create_sas(
    OlmSAS * sas,
    void * random, size_t random_length
);

/* The length of the public key in base64. */
OLM_EXPORT size_t olm_sas_pubkey_length(const OlmSAS * sas);

/* Writes the public key in base64. Fails with OUTPUT_BUFFER_TOO_SMALL. */
OLM_EXPORT size_t olm_sas_get_pubkey(
    OlmSAS * sas,
    void * pubkey, size_t pubkey_length
);

/* Takes the other side's public key in base64, decoding their_key in
 * place, and agrees the secret. Fails with OLM_INPUT_BUFFER_TOO_SMALL,
 * INVALID_BASE64, or BAD_MESSAGE_KEY_ID for a key of small order, which
 * libolm accepts. */
OLM_EXPORT size_t olm_sas_set_their_key(
    OlmSAS *sas,
    void * their_key, size_t their_key_length
);

/* Whether olm_sas_set_their_key has succeeded since olm_create_sas. */
OLM_EXPORT int olm_sas_is_their_key_set(
    const OlmSAS *sas
);

/* Writes output_length bytes derived from the secret under info: six for
 * emoji, five for numbers. Fails with OLM_SAS_THEIR_KEY_NOT_SET. */
OLM_EXPORT size_t olm_sas_generate_bytes(
    OlmSAS * sas,
    const void * info, size_t info_length,
    void * output, size_t output_length
);

/* The length of a MAC in base64, in every form below. */
OLM_EXPORT size_t olm_sas_mac_length(
    const OlmSAS *sas
);

/* Writes the MAC of input under a key derived from info in libolm's base64,
 * which encodes the MAC over itself and keeps six of its bytes: Matrix's
 * hkdf-hmac-sha256. Fails with OUTPUT_BUFFER_TOO_SMALL or
 * OLM_SAS_THEIR_KEY_NOT_SET. */
OLM_EXPORT size_t olm_sas_calculate_mac(
    OlmSAS * sas,
    const void * input, size_t input_length,
    const void * info, size_t info_length,
    void * mac, size_t mac_length
);

/* The same MAC in standard base64: Matrix's hkdf-hmac-sha256.v2. */
OLM_EXPORT size_t olm_sas_calculate_mac_fixed_base64(
    OlmSAS * sas,
    const void * input, size_t input_length,
    const void * info, size_t info_length,
    void * mac, size_t mac_length
);

/* A MAC under 256 derived bytes, in libolm's base64, for an old version of
 * Riot. */
OLM_EXPORT size_t olm_sas_calculate_mac_long_kdf(
    OlmSAS * sas,
    const void * input, size_t input_length,
    const void * info, size_t info_length,
    void * mac, size_t mac_length
);

#ifdef __cplusplus
}
#endif

#endif /* OLM_SAS_H_ */
