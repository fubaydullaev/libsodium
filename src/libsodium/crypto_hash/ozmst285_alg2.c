/* O'zMSt 285 algorithm 2 interoperability implementation.
 * The digest follows the hash construction and byte ordering exercised by
 * the publicly available Ozmst provider and BC/Botan test fixtures.
 */
#include <stdint.h>
#include <string.h>

#include "crypto_hash_ozmst285_alg2.h"
#include "utils.h"

#define OZMST_MAX_BYTES (UINT64_MAX / 8U)

static uint32_t
load_le32(const unsigned char x[4])
{
    return (uint32_t) x[0] | (uint32_t) x[1] << 8 |
           (uint32_t) x[2] << 16 | (uint32_t) x[3] << 24;
}

static void
store_le32(unsigned char x[4], uint32_t v)
{
    unsigned int i;

    for (i = 0; i < 4; i++) {
        x[i] = (unsigned char) (v >> (8 * i));
    }
}

/* Scan every table entry so memory indices do not depend on the word. */
static uint32_t
substitute(uint32_t word, const unsigned char sbox[128])
{
    const volatile unsigned char *table = sbox;
    uint32_t result = 0;
    unsigned int row, j;

    for (row = 0; row < 8; row++) {
        uint32_t nibble = (word >> (4 * row)) & 15U;
        uint32_t value = 0;

        for (j = 0; j < 16; j++) {
            uint32_t mask = 0U - (((nibble ^ j) - 1U) >> 31);
            value |= (uint32_t) table[16 * row + j] & mask;
        }
        result |= value << (4 * row);
    }
    return (result << 11) | (result >> 21);
}

static void
encipher(unsigned char out[8], const unsigned char in[8],
         const unsigned char key[32], const unsigned char sbox[128])
{
    uint32_t left = load_le32(in);
    uint32_t right = load_le32(in + 4);
    unsigned int round;

    for (round = 0; round < 32; round++) {
        unsigned int subkey = round < 24 ? round % 8 : 31 - round;
        uint32_t next = right ^ substitute(left + load_le32(key + 4 * subkey),
                                           sbox);
        right = left;
        left = next;
    }
    store_le32(out, right);
    store_le32(out + 4, left);
}

/* A: rotate by one 64-bit word and mix the two leading words. */
static void
advance(unsigned char x[32])
{
    unsigned char tail[8];
    unsigned int i;

    for (i = 0; i < 8; i++) {
        tail[i] = x[i] ^ x[i + 8];
    }
    memmove(x, x + 8, 24);
    memcpy(x + 24, tail, 8);
}

/* Psi: advance the 16-word linear feedback register. */
static void
feedback(unsigned char x[32])
{
    unsigned char lo = x[0] ^ x[2] ^ x[4] ^ x[6] ^ x[24] ^ x[30];
    unsigned char hi = x[1] ^ x[3] ^ x[5] ^ x[7] ^ x[25] ^ x[31];

    memmove(x, x + 2, 30);
    x[30] = lo;
    x[31] = hi;
}

static void
compress(crypto_hash_ozmst285_alg2_state *state, const unsigned char block[32])
{
    static const unsigned char invert_positions[] = {
        1, 3, 5, 7, 8, 10, 12, 14, 17, 18, 20, 23, 24, 28, 29, 31
    };
    unsigned char u[32], v[32], key[32], mixed[32];
    unsigned int part, i, j;

    memcpy(u, state->hash, 32);
    memcpy(v, block, 32);
    for (part = 0; part < 4; part++) {
        if (part != 0) {
            advance(u);
            advance(v);
            advance(v);
            if (part == 2) {
                for (i = 0; i < sizeof invert_positions; i++) {
                    u[invert_positions[i]] ^= 0xff;
                }
            }
        }
        for (i = 0; i < 4; i++) {
            for (j = 0; j < 8; j++) {
                key[4 * j + i] = u[8 * i + j] ^ v[8 * i + j];
            }
        }
        encipher(mixed + 8 * part, state->hash + 8 * part, key, state->sbox);
    }
    for (i = 0; i < 12; i++) {
        feedback(mixed);
    }
    for (i = 0; i < 32; i++) {
        mixed[i] ^= block[i];
    }
    feedback(mixed);
    for (i = 0; i < 32; i++) {
        mixed[i] ^= state->hash[i];
    }
    for (i = 0; i < 61; i++) {
        feedback(mixed);
    }
    memcpy(state->hash, mixed, 32);
    sodium_memzero(u, sizeof u);
    sodium_memzero(v, sizeof v);
    sodium_memzero(key, sizeof key);
    sodium_memzero(mixed, sizeof mixed);
}

static void
absorb(crypto_hash_ozmst285_alg2_state *state, const unsigned char block[32])
{
    unsigned int carry = 0;
    unsigned int i;

    compress(state, block);
    for (i = 0; i < 32; i++) {
        carry += state->checksum[i] + block[i];
        state->checksum[i] = (unsigned char) carry;
        carry >>= 8;
    }
}

size_t
crypto_hash_ozmst285_alg2_bytes(void)
{
    return crypto_hash_ozmst285_alg2_BYTES;
}

size_t
crypto_hash_ozmst285_alg2_sboxbytes(void)
{
    return crypto_hash_ozmst285_alg2_SBOXBYTES;
}

size_t
crypto_hash_ozmst285_alg2_statebytes(void)
{
    return sizeof(crypto_hash_ozmst285_alg2_state);
}

int
crypto_hash_ozmst285_alg2_init(crypto_hash_ozmst285_alg2_state *state,
                              const unsigned char *sbox, size_t sboxlen)
{
    size_t i;

    if (state == NULL) {
        return -1;
    }
    sodium_memzero(state, sizeof *state);
    if (sbox == NULL || sboxlen != crypto_hash_ozmst285_alg2_SBOXBYTES) {
        return -1;
    }
    for (i = 0; i < sboxlen; i++) {
        if (sbox[i] > 15U) {
            return -1;
        }
    }
    memcpy(state->sbox, sbox, sboxlen);
    state->active = 1;
    return 0;
}

int
crypto_hash_ozmst285_alg2_update(crypto_hash_ozmst285_alg2_state *state,
                                const unsigned char *in,
                                unsigned long long inlen)
{
    size_t used, take;

    if (state == NULL || state->active != 1 || (in == NULL && inlen != 0) ||
        state->count > OZMST_MAX_BYTES || inlen > OZMST_MAX_BYTES - state->count ||
        inlen > SIZE_MAX) {
        return -1;
    }
    while (inlen != 0) {
        used = (size_t) (state->count % 32);
        take = 32 - used;
        if (take > inlen) {
            take = (size_t) inlen;
        }
        memcpy(state->buffer + used, in, take);
        state->count += take;
        if (used + take == 32) {
            absorb(state, state->buffer);
        }
        in += take;
        inlen -= take;
    }
    return 0;
}

int
crypto_hash_ozmst285_alg2_final(crypto_hash_ozmst285_alg2_state *state,
                               unsigned char *out)
{
    unsigned char length_block[32] = { 0 };
    uint64_t bits;
    size_t used;
    unsigned int i;

    if (state == NULL || state->active != 1 || out == NULL ||
        state->count > OZMST_MAX_BYTES) {
        return -1;
    }
    used = (size_t) (state->count % 32);
    if (used != 0 || state->count == 0) {
        memset(state->buffer + used, 0, 32 - used);
        absorb(state, state->buffer);
    }
    bits = state->count * 8U;
    for (i = 0; i < 8; i++) {
        length_block[i] = (unsigned char) (bits >> (8 * i));
    }
    compress(state, length_block);
    compress(state, state->checksum);
    memcpy(out, state->hash, 32);
    sodium_memzero(state, sizeof *state);
    return 0;
}

int
crypto_hash_ozmst285_alg2(unsigned char *out, const unsigned char *in,
                         unsigned long long inlen, const unsigned char *sbox,
                         size_t sboxlen)
{
    crypto_hash_ozmst285_alg2_state state;
    int rc = -1;

    if (out == NULL) {
        return -1;
    }
    if (crypto_hash_ozmst285_alg2_init(&state, sbox, sboxlen) == 0 &&
        crypto_hash_ozmst285_alg2_update(&state, in, inlen) == 0) {
        rc = crypto_hash_ozmst285_alg2_final(&state, out);
    }
    sodium_memzero(&state, sizeof state);
    return rc;
}
