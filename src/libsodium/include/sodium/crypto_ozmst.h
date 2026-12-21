#ifndef crypto_ozmst_H

#define crypto_ozmst_H



#include <stddef.h>

#include <stdint.h>

#include "export.h"



#ifdef __cplusplus

extern "C" {

#endif



/* Experimental Ozmst compatibility APIs. Original core routines use 1 on success. */

/* Independent experimental O‘zMSt 270:2024 algorithm 1 core.
 * Explicit K/Kf only. Variable-time: not a production side-channel-reviewed implementation.
 * Schedule selection is mandatory because clause 5.4.5 and Annex A disagree.
 */
enum crypto_ozmst270_alg1_schedule {
    OZMST270_ALG1_ANNEX_A_LEFT83 = 1,
    OZMST270_ALG1_CLAUSE_RIGHT83 = 2
};
typedef struct {
    unsigned char round_keys[9][32];
    unsigned char sbox[2][256], inverse_sbox[2][256];
    unsigned char encrypt_matrix[2][16], decrypt_matrix[2][16];
    int initialized;
} OZMST270_ALG1_CTX;
SODIUM_EXPORT
int crypto_ozmst270_alg1_init(OZMST270_ALG1_CTX *ctx,
                       const unsigned char *key, size_t key_len,
                       const unsigned char *functional_key, size_t functional_key_len,
                       enum crypto_ozmst270_alg1_schedule schedule);
SODIUM_EXPORT
void crypto_ozmst270_alg1_clear(OZMST270_ALG1_CTX *ctx);
/* Disjoint buffers or exact in-place operation. No partial overlap. */
SODIUM_EXPORT
int crypto_ozmst270_alg1_encrypt(const OZMST270_ALG1_CTX *ctx, const unsigned char in[32], unsigned char out[32]);
SODIUM_EXPORT
int crypto_ozmst270_alg1_decrypt(const OZMST270_ALG1_CTX *ctx, const unsigned char in[32], unsigned char out[32]);
/* Complete blocks only, no padding, explicit 32-byte IV; leaves IV unchanged. */
SODIUM_EXPORT
int crypto_ozmst270_alg1_cbc(const OZMST270_ALG1_CTX *ctx, const unsigned char *in, unsigned char *out,
                      size_t len, const unsigned char iv[32], int encrypting);

/* Independent O'zMSt 270 algorithm 1 key-preparation plumbing.
 * Caller-supplied hash bindings only; no default algorithm, OID or refresh period.
 * Variable-time experimental API. Prepared material is K || Kf (64 bytes).
 */

/* Callbacks write at most capacity bytes and set written to exactly 32 on success.
 * Return exactly 1 on success. Inputs are private snapshots valid for this call.
 * Callback implementations must protect/erase their own retained secret copies.
 */
typedef int (*OZMST270_ALG1_INITIAL_HASH)(
    const unsigned char *input, size_t input_len,
    unsigned char *output, size_t capacity, size_t *written, void *arg);
typedef int (*OZMST270_ALG1_REFRESH_HASH)(
    const unsigned char *key, size_t key_len,
    const unsigned char *input, size_t input_len,
    unsigned char *output, size_t capacity, size_t *written, void *arg);

enum crypto_ozmst270_alg1_keys_status {
    OZMST270_ALG1_KEYS_OK = 1,
    OZMST270_ALG1_KEYS_INVALID = -1,
    OZMST270_ALG1_KEYS_HASH_FAILED = -2,
    OZMST270_ALG1_KEYS_HASH_LENGTH = -3
};
/* input_len=32: K=input and Kf=initial_hash(K).
 * input_len=64: copy explicit K || Kf; callback is not used.
 * out must have 64 writable bytes. Arbitrary input/out overlap is supported.
 * Failure clears all 64 out bytes (if non-NULL), including overlapping input.
 * Preparation does not validate cipher expansion: initialize the block/EVP core
 * separately and handle rejection of unsupported short expansion material.
 */
SODIUM_EXPORT
int crypto_ozmst270_alg1_prepare_keys(unsigned char out[64],
    const unsigned char *input, size_t input_len,
    OZMST270_ALG1_INITIAL_HASH initial_hash, void *arg);
/* Keep K, replace Kf by refresh_hash(K, previous_Kf). Explicit caller operation:
 * no implicit refresh, session counter, IV generation or peer synchronization.
 * Same overlap/failure contract as prepare. input_len must be exactly 64.
 */
SODIUM_EXPORT
int crypto_ozmst270_alg1_refresh_keys(unsigned char out[64],
    const unsigned char *input, size_t input_len,
    OZMST270_ALG1_REFRESH_HASH refresh_hash, void *arg);

enum crypto_ozmst285_alg1_r_source {
    OZMST285_ALG1_ANNEX_FIRST_R = 1,
    OZMST285_ALG1_CLAUSE_SECOND_R = 2
};

typedef struct {
    unsigned char key[32], compression[256], state[32], round_key[32];
    unsigned char checksum[32], bit_length[32], pending[32];
    size_t pending_length;
    int seeded, initialized;
    unsigned int r;
    enum crypto_ozmst285_alg1_r_source r_source;
} OZMST285_ALG1_CTX;

/* Legacy explicit prototype: Annex A first-byte R. New callers should select
 * the interpretation explicitly. Clause mode validates second-byte R in 10..120
 * and even; no complete original key-generation/matrix policy is inferred.
 * Failed initialization clears the context. Internal parameter aliases work.
 */
SODIUM_EXPORT
int crypto_ozmst285_alg1_init_ex(OZMST285_ALG1_CTX *ctx, const unsigned char key[32],
                        const unsigned char compression[256],
                        enum crypto_ozmst285_alg1_r_source source);
SODIUM_EXPORT
int crypto_ozmst285_alg1_init(OZMST285_ALG1_CTX *ctx, const unsigned char key[32],
                      const unsigned char compression[256]);
SODIUM_EXPORT
int crypto_ozmst285_alg1_update(OZMST285_ALG1_CTX *ctx, const unsigned char *data, size_t length);
SODIUM_EXPORT
int crypto_ozmst285_alg1_final(OZMST285_ALG1_CTX *ctx, unsigned char output[32]);

/*
 * Algorithm 1, 256-bit form, row-major state layout.
 * The caller supplies the 32-byte public hashing key and 256 four-bit
 * compression entries. This legacy alias uses Annex A first-byte R (even).
 * The _ex variant requires an explicit source interpretation.
 * Output is 32 bytes. Returns 1 on success.
 */
SODIUM_EXPORT
int crypto_ozmst285_alg1_256_ex(const unsigned char *message, size_t length,
                        const unsigned char key[32], const unsigned char compression[256],
                        enum crypto_ozmst285_alg1_r_source source, unsigned char output[32]);
SODIUM_EXPORT
int crypto_ozmst285_alg1_256(const unsigned char *message, size_t length,
                     const unsigned char key[32],
                     const unsigned char compression[256],
                     unsigned char output[32]);

/* Experimental O'z DSt 1106:2009 / supplied 285-named 128-bit transform.
 * Explicitly framed arithmetic only: no padding, length/checksum trailers,
 * complete hash/MAC, production OID, full original-key approval or constant-
 * time guarantee. Literal second-nibble R must be even and in 4..10.
 */
/* Each input is exactly 16 bytes, high nibble first, 4x8 row-major elements.
 * round_key is the current key state; key is the unchanged original key.
 * Output: next state[16] || next round_key[16], capacity at least 32 bytes.
 * Arbitrary input/output overlap is supported through owned snapshots.
 * On failure, min(out_size,32) output bytes are cleared if out is non-NULL;
 * this also clears overlapping input. Extra output capacity stays untouched.
 * All pointers must designate their declared readable/writable extents.
 */
SODIUM_EXPORT
int crypto_ozmst285_alg1_128_transform(
    const unsigned char *state, size_t state_len,
    const unsigned char *block, size_t block_len,
    const unsigned char *round_key, size_t round_key_len,
    const unsigned char *key, size_t key_len,
    unsigned char *out, size_t out_size);


/* Complete the explicit message chain, with caller-serialized trailers.
 * Zero-pad only a nonempty partial message block. Trailers are exactly 32 or
 * 64 bytes in caller-selected order. Seed from the first block of the combined
 * sequence; return only its final 16-byte state, never the sensitive round key.
 * No production framing is selected. Output may overlap the inputs; failure
 * clears min(out_size,16) bytes. The key must be exactly 16 bytes.
 */
SODIUM_EXPORT
int crypto_ozmst285_alg1_128_digest_framed(
    const unsigned char *message, size_t message_len,
    const unsigned char *trailers, size_t trailer_len,
    const unsigned char *key, size_t key_len,
    unsigned char *out, size_t out_size);

/* Experimental functional mixing-key policy for the supplied 285 algorithm 1.
 * Explicit 4/8-bit elements, literal SECOND-element R, and invertibility of
 * each actual section 6.2.3 mixing map over Z/(2^bits). This is not a complete
 * normative DIA interpretation, production key approval or side-channel claim.
 */
typedef struct {
    unsigned int r_in_range;
    unsigned int mixing_rank2[2];
} OZMST285_ALG1_KEY_REPORT;
/* Reports are key-derived information: do not log them for secret keys.
 * Report storage must not overlap input/output. Returns 1 for the functional
 * policy, 0 for a rejected key, -1 for invalid API input. Exact key length is
 * 16 for element_bits=4, 32 for element_bits=8. Invalid input clears report.
 */
SODIUM_EXPORT
int crypto_ozmst285_alg1_key_check(const unsigned char *key, size_t key_len,
    unsigned int element_bits, OZMST285_ALG1_KEY_REPORT *report);
/* Trusted cryptographic RNG must fill every byte and return exactly 1.
 * No implicit RNG/default entropy. Callback buffers are owned and scrubbed.
 */
typedef int (*OZMST285_ALG1_KEY_RNG)(void *arg, unsigned char *out, size_t length);
enum crypto_ozmst285_alg1_key_generation_status {
    OZMST285_ALG1_KEY_OK=1,
    OZMST285_ALG1_KEY_INVALID=-1,
    OZMST285_ALG1_KEY_RNG_FAILED=-2,
    OZMST285_ALG1_KEY_LIMIT=-3
};
/* max_attempts must be explicit in 1..65536. Every full-key entropy request,
 * including R-range rejection, counts as one attempt. Optional attempts reports
 * consumed requests, including a failed request; it must not alias key/output.
 * Successful output contains only 16/32 key bytes, with tail capacity untouched.
 * Failure clears min(capacity,key length) bytes; invalid width uses max 32.
 * The source does not prescribe this sampling method: uniform full candidates,
 * unbiased permitted R, reject until the actual mixing maps are invertible.
 */
SODIUM_EXPORT
int crypto_ozmst285_alg1_key_generate(unsigned int element_bits, size_t max_attempts,
    OZMST285_ALG1_KEY_RNG rng, void *arg, unsigned char *out, size_t capacity,
    size_t *attempts);

/* Explicit functional-key digest adapter, not normative DIA/production approval. */
/* Exact 32-byte key / 256 nibble entries. Snapshots support context aliases.
 * Requires the actual mixing maps to be invertible; always clause-second R.
 * Invalid input clears ctx. Existing stream/final APIs operate on success.
 */
SODIUM_EXPORT
int crypto_ozmst285_alg1_init_checked(OZMST285_ALG1_CTX *ctx,
    const unsigned char *key,size_t key_len,const unsigned char *compression,size_t table_len);
/* out designates at least 32 writable bytes; failures clear those bytes.
 * One-shot input/output aliases are supported after parameter snapshots.
 */
SODIUM_EXPORT
int crypto_ozmst285_alg1_256_checked(const unsigned char *message,size_t length,
    const unsigned char *key,size_t key_len,const unsigned char *compression,size_t table_len,
    unsigned char out[32]);



/* Mode 1=ECB, 2=gamma, 3=CFB64. Explicit K1..K8; no padding.
 * ECB whole blocks/no IV; gamma/CFB 8-byte IV. Exact in-place supported. */
SODIUM_EXPORT
int crypto_ozmst270_alg3_crypt(unsigned int mode, unsigned char *out,
    const unsigned char *in, size_t len, const unsigned char *key, size_t key_len,
    const unsigned char *sbox, size_t sbox_len, const unsigned char *iv,
    size_t iv_len, int encrypting);

/* 1..32 bits, minimum two blocks including a padded nonempty tail. */
SODIUM_EXPORT
int crypto_ozmst270_alg3_mac(unsigned char *out, size_t capacity,
    unsigned int bits, const unsigned char *in, size_t len,
    const unsigned char *key, size_t key_len,
    const unsigned char *sbox, size_t sbox_len);

/* AES: 1=ECB, 2=CBC, 3=CFB128. Key 16/24/32 bytes.
 * ECB/CBC whole blocks; ECB no IV; CBC/CFB 16-byte IV. */
SODIUM_EXPORT
int crypto_ozmst270_alg2_crypt(unsigned int mode, unsigned char *out,
    const unsigned char *in, size_t len, const unsigned char *key, size_t key_len,
    const unsigned char *iv, size_t iv_len, int encrypting);

#ifdef __cplusplus

}

#endif

#endif
