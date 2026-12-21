/* Adapted from the independently authored public Ozmst provider, commit c2d07799ddd639ca58b73e953a87875c0029bf16.
 * Apache-2.0; see LICENSE-OZMST-APACHE-2.0. Changes: sodium cleanup, export names. */
#include "crypto_ozmst.h"
/* Independent nibble arithmetic port of the source-defined transform.
 * The separately formulated Python reference uses literal modular inverses.
 */
#include "utils.h"
#include <string.h>

static unsigned int inverse(unsigned int value)
{
    unsigned int result = 1, i;
    for (i = 0; i < 3; ++i)
        result = (result * (2u - value * result)) & 15u;
    return result;
}

static unsigned int sum(const unsigned char state[32])
{
    unsigned int result = 0, i;
    for (i = 0; i < 32; ++i)
        result += state[i];
    return result & 15u;
}

static unsigned int product(const unsigned char state[32], unsigned int other_sum)
{
    unsigned int result = 1, i;
    for (i = 0; i < 32; ++i)
        result = (result * (state[i] | 1u)) & 15u;
    if (result == ((other_sum + 1u) & 15u)
        || result == ((0u - other_sum - 1u) & 15u))
        result = (result + 10u) & 15u;
    return result;
}

static void first_power(const unsigned char state[32], const unsigned char other[32],
                        unsigned int other_sum, unsigned int k, unsigned int r,
                        unsigned char out[32])
{
    unsigned int i, a, b;
    for (i = 0; i < 32; ++i) {
        a = (other_sum | 1u) + 2u * other[i];
        b = k + (r - 2u) * state[i];
        out[i] = (unsigned char)((0u - a * state[i] * inverse(b)) & 15u);
    }
}

static void next_powers(const unsigned char state[32], const unsigned char other[32],
                        unsigned int other_sum, unsigned int k, unsigned int r,
                        unsigned char out[32])
{
    unsigned int i, a, b, value;
    for (i = 0; i < 32; ++i) {
        a = ((other_sum | 1u) + 2u * other[i]) & 15u;
        b = (k - 2u * state[i]) & 15u;
        value = (0u - a * state[i] * inverse(b + r * state[i])) & 15u;
        if (value == 0)
            value = (a + b) & 15u;
        out[i] = (unsigned char)((0u - a * value * inverse(b + r * value)) & 15u);
    }
}

static void add_pair(unsigned char state[32], unsigned char other[32], unsigned int r)
{
    unsigned char first[32], second[32];
    unsigned int j1 = sum(state), jn1 = sum(other);
    unsigned int k1 = product(state, jn1), kn1 = product(other, j1);
    unsigned int j2, jn2, k2, kn2;

    first_power(state, other, jn1, k1, r, first);
    first_power(other, state, j1, kn1, r, second);
    j2 = sum(first);
    jn2 = sum(second);
    k2 = product(first, jn2);
    kn2 = product(second, j2);
    next_powers(first, second, (jn1 + jn2) & 15u, (k1 * k2) & 15u, r, state);
    next_powers(second, first, (j1 + j2) & 15u, (kn1 * kn2) & 15u, r, other);
    sodium_memzero(first, sizeof(first));
    sodium_memzero(second, sizeof(second));
}

static void compress(unsigned char state[32], const unsigned char other[32])
{
    unsigned int i;
    for (i = 0; i < 32; ++i) state[i] ^= other[i];
}

static void mix(unsigned char state[32], const unsigned char key[32])
{
    unsigned char out[32];
    int half, row, col, i, total, key_sum, state_sum;
    for (half = 0; half < 8; half += 4) {
        for (col = 0; col < 4; ++col) {
            key_sum = state_sum = 0;
            for (i = 0; i < 4; ++i) {
                key_sum += key[i * 8 + col + half];
                state_sum += state[i * 8 + col + half];
            }
            for (row = 0; row < 4; ++row) {
                int index = row * 8 + col + half;
                total = state[index] * key_sum;
                if (row == col) {
                    for (i = 0; i < 4; ++i)
                        if (i != col)
                            total -= state[i * 8 + i + half] * key[i * 8 + col + half];
                } else {
                    total += key[index] * state_sum;
                    for (i = 0; i < 4; ++i)
                        if (i != row && i != col)
                            total -= state[row * 8 + i + half] * key[i * 8 + col + half];
                }
                out[index] = (unsigned char)((unsigned int)total & 15u);
            }
        }
    }
    memcpy(state, out, sizeof(out));
    sodium_memzero(out, sizeof(out));
}

static void shift(unsigned char state[32], int key)
{
    unsigned char rows[32], out[32];
    int row, col, amount;
    for (row = 0; row < 4; ++row)
        for (col = 0; col < 8; ++col)
            rows[row * 8 + (col + (key ? 4 - row : row + 1)) % 8] = state[row * 8 + col];
    for (row = 0; row < 4; ++row) {
        for (col = 0; col < 8; ++col) {
            amount = key ? (col % 4 == 0 ? 0 : col % 4 - 4) : col % 4 + 1;
            out[((row + amount + 4) % 4) * 8 + col] = rows[row * 8 + col];
        }
    }
    memcpy(state, out, sizeof(out));
    sodium_memzero(rows, sizeof(rows)); sodium_memzero(out, sizeof(out));
}

static void process(unsigned char state[32], const unsigned char block[32],
                    unsigned char round_key[32], const unsigned char key[32],
                    unsigned int r)
{
    unsigned char other[32];
    unsigned int round, i;
    memcpy(other, block, 32);
    add_pair(state, other, r);
    compress(state, other);
    for (round = 1; round <= 10; ++round) {
        mix(state, round_key);
        add_pair(state, round_key, r);
        shift(state, 0);
        shift(round_key, 1);
        if (round == 8) {
            memcpy(other, block, 32);
            add_pair(state, other, r);
            compress(state, other);
        } else {
            add_pair(state, round_key, r);
        }
        for (i = 0; i < 32; ++i) {
            if (round_key[i] == 0 && (key[i] & 1) == 0)
                round_key[i] = 2;
            else if ((round_key[i] & 1) != (key[i] & 1))
                round_key[i] = (unsigned char)((round_key[i] - 1u) & 15u);
        }
        if (round == 9) {
            memcpy(other, block, 32);
            add_pair(state, other, r);
            compress(state, other);
        }
    }
    sodium_memzero(other, sizeof(other));
}


static void unpack(const unsigned char in[16], unsigned char out[32])
{
    unsigned int i;
    for (i = 0; i < 16; ++i) { out[2*i] = in[i] >> 4; out[2*i+1] = in[i] & 15u; }
}
static void pack(const unsigned char in[32], unsigned char out[16])
{
    unsigned int i;
    for (i = 0; i < 16; ++i) out[i] = (unsigned char)((in[2*i] << 4) | in[2*i+1]);
}
int crypto_ozmst285_alg1_128_transform(
    const unsigned char *state, size_t state_len,
    const unsigned char *block, size_t block_len,
    const unsigned char *round_key, size_t round_key_len,
    const unsigned char *key, size_t key_len,
    unsigned char *out, size_t out_size)
{
    unsigned char h[32], n[32], ke[32], original[32], result[32];
    unsigned int r;
    int ok = 0;
    memset(h,0,sizeof(h)); memset(n,0,sizeof(n)); memset(ke,0,sizeof(ke));
    memset(original,0,sizeof(original)); memset(result,0,sizeof(result));
    if (!state || !block || !round_key || !key || !out ||
        state_len != 16 || block_len != 16 || round_key_len != 16 || key_len != 16 || out_size < 32)
        goto done;
    unpack(state,h); unpack(block,n); unpack(round_key,ke); unpack(key,original);
    r = original[1];
    if ((r & 1u) != 0 || r < 4 || r > 10) goto done;
    process(h,n,ke,original,r); pack(h,result); pack(ke,result+16);
    memcpy(out,result,sizeof(result)); ok = 1;
done:
    if (!ok && out) sodium_memzero(out,out_size < 32 ? out_size : 32);
    sodium_memzero(h,sizeof(h)); sodium_memzero(n,sizeof(n)); sodium_memzero(ke,sizeof(ke));
    sodium_memzero(original,sizeof(original)); sodium_memzero(result,sizeof(result));
    return ok;
}


/* First block seeds the state; subsequent blocks advance both state and key. */
static int framed_absorb(unsigned char working[32], const unsigned char block[16],
                         const unsigned char key[16], int *seeded)
{
    if (!*seeded) {
        memcpy(working, block, 16);
        memcpy(working + 16, key, 16);
        *seeded = 1;
        return 1;
    }
    return crypto_ozmst285_alg1_128_transform(working, 16, block, 16,
                                      working + 16, 16, key, 16, working, 32);
}

int crypto_ozmst285_alg1_128_digest_framed(
    const unsigned char *message, size_t message_len,
    const unsigned char *trailers, size_t trailer_len,
    const unsigned char *key, size_t key_len,
    unsigned char *out, size_t out_size)
{
    unsigned char working[32] = {0}, block[16] = {0};
    size_t take;
    int seeded = 0, ok = 0;
    if (!out || out_size < 16 || !key || key_len != 16 ||
        (!message && message_len != 0) || !trailers ||
        (trailer_len != 32 && trailer_len != 64))
        goto done;
    if ((key[0] & 15u) < 4 || (key[0] & 15u) > 10 || (key[0] & 1u))
        goto done;
    while (message_len != 0) {
        take = message_len < 16 ? message_len : 16;
        memset(block, 0, sizeof block);
        memcpy(block, message, take);
        if (!framed_absorb(working, block, key, &seeded)) goto done;
        message += take;
        message_len -= take;
    }
    while (trailer_len != 0) {
        if (!framed_absorb(working, trailers, key, &seeded)) goto done;
        trailers += 16;
        trailer_len -= 16;
    }
    memcpy(out, working, 16);
    ok = 1;
done:
    if (!ok && out) sodium_memzero(out, out_size < 16 ? out_size : 16);
    sodium_memzero(working, sizeof working);
    sodium_memzero(block, sizeof block);
    return ok;
}
