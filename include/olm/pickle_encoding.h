/* The encryption around every pickle. libolm exports these for its own
 * tests, and so does this library; programs should not need them. */
#ifndef OLM_PICKLE_ENCODING_H_
#define OLM_PICKLE_ENCODING_H_

#include <stddef.h>
#include <stdint.h>

#include "olm/error.h"
#include "olm/olm_export.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The length of the pickle of raw_length bytes, encrypted and in base64. */
OLM_EXPORT size_t _olm_enc_output_length(size_t raw_length);

/* Where in a buffer of _olm_enc_output_length(raw_length) bytes to write
 * the raw pickle, so that _olm_enc_output can encrypt it in place. */
OLM_EXPORT uint8_t *_olm_enc_output_pos(uint8_t * output, size_t raw_length);

/* Encrypts and encodes in place the raw pickle written at
 * _olm_enc_output_pos(pickle, raw_length). Returns the pickle's length. */
OLM_EXPORT size_t _olm_enc_output(
    uint8_t const * key, size_t key_length,
    uint8_t *pickle, size_t raw_length
);

/* Decodes and decrypts a pickle in place. Returns the raw pickle's length,
 * or olm_error() with the reason in *last_error when it is not NULL. */
OLM_EXPORT size_t _olm_enc_input(
    uint8_t const * key, size_t key_length,
    uint8_t * input, size_t b64_length,
    enum OlmErrorCode * last_error
);

#ifdef __cplusplus
}
#endif

#endif /* OLM_PICKLE_ENCODING_H_ */
