/* libolm's PK encryption, with which Matrix's key backup encrypts room
 * keys to the backup's public key, and PK signing, with which
 * cross-signing signs.
 *
 * A message is encrypted to a fresh ephemeral key and arrives as three
 * fields in base64: the ciphertext, a MAC and the ephemeral key. The MAC is
 * libolm's, computed over an empty message, so it authenticates nothing;
 * this library keeps it so, since every stored backup carries one. */
#ifndef OLM_PK_H_
#define OLM_PK_H_

#include <stddef.h>
#include <stdint.h>

#include "olm/error.h"
#include "olm/olm_export.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct OlmPkEncryption OlmPkEncryption;

/* The bytes an encryption object needs; place it with olm_pk_encryption. */
OLM_EXPORT size_t olm_pk_encryption_size(void);

/* Makes an empty encryption object in memory of olm_pk_encryption_size()
 * bytes. */
OLM_EXPORT OlmPkEncryption *olm_pk_encryption(
    void * memory
);

/* The name or the code of the last error a call on the object reported. */
OLM_EXPORT const char * olm_pk_encryption_last_error(
    const OlmPkEncryption * encryption
);
OLM_EXPORT enum OlmErrorCode olm_pk_encryption_last_error_code(
    const OlmPkEncryption * encryption
);

/* Leaves an empty object. Returns its size. */
OLM_EXPORT size_t olm_clear_pk_encryption(
    OlmPkEncryption *encryption
);

/* Takes the recipient's public key from the first olm_pk_key_length()
 * characters of base64, decoded as laxly as libolm decodes them. Fails with
 * OLM_INPUT_BUFFER_TOO_SMALL. */
OLM_EXPORT size_t olm_pk_encryption_set_recipient_key(
    OlmPkEncryption *encryption,
    void const *public_key, size_t public_key_length
);

/* The length in base64 of the ciphertext of a plaintext. */
OLM_EXPORT size_t olm_pk_ciphertext_length(
    const OlmPkEncryption *encryption,
    size_t plaintext_length
);

/* The length of the MAC in base64. */
OLM_EXPORT size_t olm_pk_mac_length(
    const OlmPkEncryption *encryption
);

/* The length of a public or an ephemeral key in base64. */
OLM_EXPORT size_t olm_pk_key_length(void);

OLM_EXPORT size_t olm_pk_encrypt_random_length(
    const OlmPkEncryption *encryption
);

/* Encrypts plaintext to the recipient and writes the ciphertext, the MAC
 * and the ephemeral key, each in base64. Returns 8, the MAC's length before
 * base64, as libolm does. Fails with OUTPUT_BUFFER_TOO_SMALL, where the MAC's
 * buffer must hold olm_pk_mac_length() bytes, NOT_ENOUGH_RANDOM, or
 * BAD_MESSAGE_KEY_ID for a recipient key of small order, which libolm
 * accepts. */
OLM_EXPORT size_t olm_pk_encrypt(
    OlmPkEncryption *encryption,
    void const * plaintext, size_t plaintext_length,
    void * ciphertext, size_t ciphertext_length,
    void * mac, size_t mac_length,
    void * ephemeral_key, size_t ephemeral_key_size,
    const void * random, size_t random_length
);

typedef struct OlmPkDecryption OlmPkDecryption;

/* The bytes a decryption object needs; place it with olm_pk_decryption. */
OLM_EXPORT size_t olm_pk_decryption_size(void);

/* Makes an empty decryption object in memory of olm_pk_decryption_size()
 * bytes. */
OLM_EXPORT OlmPkDecryption *olm_pk_decryption(
    void * memory
);

/* The name or the code of the last error a call on the object reported. */
OLM_EXPORT const char * olm_pk_decryption_last_error(
    const OlmPkDecryption * decryption
);
OLM_EXPORT enum OlmErrorCode olm_pk_decryption_last_error_code(
    const OlmPkDecryption * decryption
);

/* Overwrites the object's private key and leaves an empty one. Returns its
 * size. */
OLM_EXPORT size_t olm_clear_pk_decryption(
    OlmPkDecryption *decryption
);

/* The length of a private key, raw. */
OLM_EXPORT size_t olm_pk_private_key_length(void);

/* Deprecated by libolm: olm_pk_private_key_length(). */
OLM_EXPORT size_t olm_pk_generate_key_random_length(void);

/* Takes the key pair of a private key, raw bytes such as
 * olm_pk_get_private_key gives, and writes its public key in base64. Fails
 * with OUTPUT_BUFFER_TOO_SMALL or OLM_INPUT_BUFFER_TOO_SMALL. */
OLM_EXPORT size_t olm_pk_key_from_private(
    OlmPkDecryption * decryption,
    void * pubkey, size_t pubkey_length,
    const void * privkey, size_t privkey_length
);

/* Deprecated by libolm: olm_pk_key_from_private(). */
OLM_EXPORT size_t olm_pk_generate_key(
    OlmPkDecryption * decryption,
    void * pubkey, size_t pubkey_length,
    const void * privkey, size_t privkey_length
);

OLM_EXPORT size_t olm_pickle_pk_decryption_length(
    const OlmPkDecryption * decryption
);

/* Writes the object's pickle, encrypted under key, into pickled. Returns
 * its length, or olm_error() with OUTPUT_BUFFER_TOO_SMALL. */
OLM_EXPORT size_t olm_pickle_pk_decryption(
    OlmPkDecryption * decryption,
    void const * key, size_t key_length,
    void *pickled, size_t pickled_length
);

/* Reads the object from a pickle, decoding pickled in place, and writes
 * its public key in base64 when pubkey is not NULL. Fails with
 * OUTPUT_BUFFER_TOO_SMALL, BAD_ACCOUNT_KEY for a wrong key, INVALID_BASE64,
 * UNKNOWN_PICKLE_VERSION, CORRUPTED_PICKLE or OLM_PICKLE_EXTRA_DATA. */
OLM_EXPORT size_t olm_unpickle_pk_decryption(
    OlmPkDecryption * decryption,
    void const * key, size_t key_length,
    void *pickled, size_t pickled_length,
    void *pubkey, size_t pubkey_length
);

/* The most bytes of plaintext a ciphertext of this length in base64 can
 * hold. */
OLM_EXPORT size_t olm_pk_max_plaintext_length(
    const OlmPkDecryption * decryption,
    size_t ciphertext_length
);

/* Decrypts a message, decoding the ciphertext in place, and returns the
 * plaintext's length. Fails with OUTPUT_BUFFER_TOO_SMALL, INVALID_BASE64,
 * BAD_MESSAGE_MAC for a wrong MAC or padding, or BAD_MESSAGE_KEY_ID for an
 * ephemeral key of small order, which libolm accepts. */
OLM_EXPORT size_t olm_pk_decrypt(
    OlmPkDecryption * decryption,
    void const * ephemeral_key, size_t ephemeral_key_length,
    void const * mac, size_t mac_length,
    void * ciphertext, size_t ciphertext_length,
    void * plaintext, size_t max_plaintext_length
);

/* Writes the private key, raw, and returns its length. Fails with
 * OUTPUT_BUFFER_TOO_SMALL. */
OLM_EXPORT size_t olm_pk_get_private_key(
    OlmPkDecryption * decryption,
    void *private_key, size_t private_key_length
);

typedef struct OlmPkSigning OlmPkSigning;

/* The bytes a signing object needs; place it with olm_pk_signing. */
OLM_EXPORT size_t olm_pk_signing_size(void);

/* Makes an empty signing object in memory of olm_pk_signing_size() bytes. */
OLM_EXPORT OlmPkSigning *olm_pk_signing(
    void * memory
);

/* The name or the code of the last error a call on the object reported. */
OLM_EXPORT const char * olm_pk_signing_last_error(
    const OlmPkSigning * sign
);
OLM_EXPORT enum OlmErrorCode olm_pk_signing_last_error_code(
    const OlmPkSigning * sign
);

/* Overwrites the object's key and leaves an empty one. Returns its size. */
OLM_EXPORT size_t olm_clear_pk_signing(
    OlmPkSigning *sign
);

/* Makes the Ed25519 key of a seed, which the caller keeps, and writes its
 * public key in base64. Fails with OUTPUT_BUFFER_TOO_SMALL or
 * OLM_INPUT_BUFFER_TOO_SMALL. */
OLM_EXPORT size_t olm_pk_signing_key_from_seed(
    OlmPkSigning * sign,
    void * pubkey, size_t pubkey_length,
    const void * seed, size_t seed_length
);

/* The length of a seed. */
OLM_EXPORT size_t olm_pk_signing_seed_length(void);

/* The length of the public key in base64. */
OLM_EXPORT size_t olm_pk_signing_public_key_length(void);

/* The length of a signature in base64. */
OLM_EXPORT size_t olm_pk_signature_length(void);

/* Signs message and writes the signature in base64. Returns its length.
 * Fails with OUTPUT_BUFFER_TOO_SMALL. */
OLM_EXPORT size_t olm_pk_sign(
    OlmPkSigning *sign,
    uint8_t const * message, size_t message_length,
    uint8_t * signature, size_t signature_length
);

#ifdef __cplusplus
}
#endif

#endif /* OLM_PK_H_ */
