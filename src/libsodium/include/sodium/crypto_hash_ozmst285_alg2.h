#ifndef crypto_hash_ozmst285_alg2_H
#define crypto_hash_ozmst285_alg2_H

#include <stddef.h>
#include <stdint.h>

#include "export.h"

#ifdef __cplusplus
extern "C" {
#endif

#define crypto_hash_ozmst285_alg2_BYTES 32U
#define crypto_hash_ozmst285_alg2_SBOXBYTES 128U

/* Experimental interoperability API. See OZMST.md for scope and limits. */
typedef struct crypto_hash_ozmst285_alg2_state {
    uint64_t count;
    unsigned char hash[32];
    unsigned char checksum[32];
    unsigned char buffer[32];
    unsigned char sbox[128];
    unsigned int active;
} crypto_hash_ozmst285_alg2_state;

SODIUM_EXPORT
size_t crypto_hash_ozmst285_alg2_bytes(void);

SODIUM_EXPORT
size_t crypto_hash_ozmst285_alg2_sboxbytes(void);

SODIUM_EXPORT
size_t crypto_hash_ozmst285_alg2_statebytes(void);

SODIUM_EXPORT
int crypto_hash_ozmst285_alg2_init(crypto_hash_ozmst285_alg2_state *state,
                                   const unsigned char *sbox, size_t sboxlen);

SODIUM_EXPORT
int crypto_hash_ozmst285_alg2_update(crypto_hash_ozmst285_alg2_state *state,
                                     const unsigned char *in,
                                     unsigned long long inlen);

SODIUM_EXPORT
int crypto_hash_ozmst285_alg2_final(crypto_hash_ozmst285_alg2_state *state,
                                    unsigned char *out);

SODIUM_EXPORT
int crypto_hash_ozmst285_alg2(unsigned char *out, const unsigned char *in,
                             unsigned long long inlen,
                             const unsigned char *sbox, size_t sboxlen);

/* 0 selects the two-trailer legacy empty-message rule; 1 retains the original rule. */
SODIUM_EXPORT
int crypto_hash_ozmst285_alg2_final_ex(crypto_hash_ozmst285_alg2_state *state,
                                      unsigned char *out, int empty_message_block);

SODIUM_EXPORT
int crypto_hash_ozmst285_alg2_ex(unsigned char *out, const unsigned char *in,
                                unsigned long long inlen, const unsigned char *sbox,
                                size_t sboxlen, int empty_message_block);

#ifdef __cplusplus
}
#endif

#endif
