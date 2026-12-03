/* The errors the library's functions report, with libolm's codes. */
#ifndef OLM_ERROR_H_
#define OLM_ERROR_H_

#include "olm/olm_export.h"

#ifdef __cplusplus
extern "C" {
#endif

enum OlmErrorCode {
    OLM_SUCCESS = 0,
    /* The caller gave fewer random bytes than the call needs. */
    OLM_NOT_ENOUGH_RANDOM = 1,
    /* The output buffer is shorter than the call's length function said. */
    OLM_OUTPUT_BUFFER_TOO_SMALL = 2,
    /* The message is of a protocol version the library does not speak. */
    OLM_BAD_MESSAGE_VERSION = 3,
    /* The message lacks a field, or a field has the wrong length. */
    OLM_BAD_MESSAGE_FORMAT = 4,
    /* The message's MAC is wrong, or no key for it is known. */
    OLM_BAD_MESSAGE_MAC = 5,
    /* The message names a key the account does not have. */
    OLM_BAD_MESSAGE_KEY_ID = 6,
    /* The input is not base64 of a length any encoding has. */
    OLM_INVALID_BASE64 = 7,
    /* The pickle key is wrong, or the pickle was changed. */
    OLM_BAD_ACCOUNT_KEY = 8,
    /* The pickle is of a version the library does not read. */
    OLM_UNKNOWN_PICKLE_VERSION = 9,
    /* The pickle ended early or holds a value no object has. */
    OLM_CORRUPTED_PICKLE = 10,
    /* The group session key has the wrong length or version. */
    OLM_BAD_SESSION_KEY = 11,
    /* The group message comes before the first index the session knows. */
    OLM_UNKNOWN_MESSAGE_INDEX = 12,
    /* The account pickle is of libolm's first version, which kept too
     * little of the signing key to read back. */
    OLM_BAD_LEGACY_ACCOUNT_PICKLE = 13,
    /* A signature did not verify. */
    OLM_BAD_SIGNATURE = 14,
    OLM_INPUT_BUFFER_TOO_SMALL = 15,
    OLM_SAS_THEIR_KEY_NOT_SET = 16,
    /* The pickle held bytes after the object. */
    OLM_PICKLE_EXTRA_DATA = 17,
};

/* The name of an error, as the *_last_error functions give it. */
OLM_EXPORT const char * _olm_error_to_string(enum OlmErrorCode error);

#ifdef __cplusplus
}
#endif

#endif /* OLM_ERROR_H_ */
