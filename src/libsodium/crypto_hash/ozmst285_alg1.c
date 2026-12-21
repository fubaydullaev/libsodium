/* Adapted from the independently authored public Ozmst provider, commit c2d07799ddd639ca58b73e953a87875c0029bf16.
 * Apache-2.0; see LICENSE-OZMST-APACHE-2.0. Changes: sodium cleanup, export names. */
#include "crypto_ozmst.h"
/* Algorithm 1 from the supplied O'zMSt 285-named specification, sections 5-6.
 * This implementation uses the row-major layout demonstrated by Annex A.
 */
#include <string.h>
#include "utils.h"

static unsigned int inverse(unsigned int value)
{
    unsigned int result = 1, i;
    for (i = 0; i < 3; ++i)
        result = (result * (2u - value * result)) & 255u;
    return result;
}

static unsigned int sum(const unsigned char state[32])
{
    unsigned int result = 0, i;
    for (i = 0; i < 32; ++i)
        result += state[i];
    return result & 255u;
}

static unsigned int product(const unsigned char state[32], unsigned int other_sum)
{
    unsigned int result = 1, i;
    for (i = 0; i < 32; ++i)
        result = (result * (state[i] | 1u)) & 255u;
    if (result == ((other_sum + 1u) & 255u)
        || result == ((0u - other_sum - 1u) & 255u))
        result = (result + 10u) & 255u;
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
        out[i] = (unsigned char)(0u - a * state[i] * inverse(b));
    }
}

static void next_powers(const unsigned char state[32], const unsigned char other[32],
                        unsigned int other_sum, unsigned int k, unsigned int r,
                        unsigned char out[32])
{
    unsigned int i, a, b, value;
    for (i = 0; i < 32; ++i) {
        a = ((other_sum | 1u) + 2u * other[i]) & 255u;
        b = (k - 2u * state[i]) & 255u;
        value = (0u - a * state[i] * inverse(b + r * state[i])) & 255u;
        if (value == 0)
            value = (a + b) & 255u;
        out[i] = (unsigned char)(0u - a * value * inverse(b + r * value));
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
    next_powers(first, second, (jn1 + jn2) & 255u, (k1 * k2) & 255u, r, state);
    next_powers(second, first, (j1 + j2) & 255u, (kn1 * kn2) & 255u, r, other);
    sodium_memzero(first, sizeof(first));
    sodium_memzero(second, sizeof(second));
}

static void compress(unsigned char state[32], const unsigned char other[32],
                     const unsigned char table[256])
{
    unsigned int i;
    for (i = 0; i < 32; ++i)
        state[i] = (unsigned char)((table[state[i]] << 4) | table[other[i]]);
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
                out[index] = (unsigned char)total;
            }
        }
    }
    memcpy(state, out, sizeof(out));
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
}

static void process(unsigned char state[32], const unsigned char block[32],
                    unsigned char round_key[32], const unsigned char key[32],
                    const unsigned char table[256], unsigned int r)
{
    unsigned char other[32];
    unsigned int round, i;
    memcpy(other, block, 32);
    add_pair(state, other, r);
    compress(state, other, table);
    for (round = 1; round <= 10; ++round) {
        mix(state, round_key);
        add_pair(state, round_key, r);
        shift(state, 0);
        shift(round_key, 1);
        if (round == 8) {
            memcpy(other, block, 32);
            add_pair(state, other, r);
            compress(state, other, table);
        } else {
            add_pair(state, round_key, r);
        }
        for (i = 0; i < 32; ++i) {
            if (round_key[i] == 0 && (key[i] & 1) == 0)
                round_key[i] = 2;
            else if ((round_key[i] & 1) != (key[i] & 1))
                --round_key[i];
        }
        if (round == 9) {
            memcpy(other, block, 32);
            add_pair(state, other, r);
            compress(state, other, table);
        }
    }
    sodium_memzero(other, sizeof(other));
}

static void absorb(OZMST285_ALG1_CTX *ctx, const unsigned char block[32])
{
    unsigned int i, carry = 0;
    for (i = 32; i > 0; --i) {
        unsigned int added = ctx->checksum[i - 1] + block[i - 1] + carry;
        ctx->checksum[i - 1] = (unsigned char)added;
        carry = added >> 8;
    }
    if (ctx->seeded)
        process(ctx->state, block, ctx->round_key, ctx->key, ctx->compression, ctx->r);
    else {
        memcpy(ctx->state, block, 32);
        ctx->seeded = 1;
    }
}

int crypto_ozmst285_alg1_init_ex(OZMST285_ALG1_CTX *ctx, const unsigned char key[32],
                        const unsigned char compression[256],
                        enum crypto_ozmst285_alg1_r_source source)
{
    unsigned char saved_key[32], saved_table[256];
    unsigned int i, r = 0;
    int ok = 0;
    memset(saved_key, 0, sizeof(saved_key)); memset(saved_table, 0, sizeof(saved_table));
    if (ctx == NULL) goto done;
    if (key == NULL || compression == NULL ||
        (source != OZMST285_ALG1_ANNEX_FIRST_R && source != OZMST285_ALG1_CLAUSE_SECOND_R))
        goto done;
    memcpy(saved_key, key, sizeof(saved_key)); memcpy(saved_table, compression, sizeof(saved_table));
    r = saved_key[source == OZMST285_ALG1_ANNEX_FIRST_R ? 0 : 1];
    if ((r & 1u) != 0 || (source == OZMST285_ALG1_CLAUSE_SECOND_R && (r < 10 || r > 120)))
        goto done;
    for (i = 0; i < 256; ++i) if (saved_table[i] > 15) goto done;
    sodium_memzero(ctx, sizeof(*ctx));
    memcpy(ctx->key, saved_key, 32); memcpy(ctx->round_key, saved_key, 32);
    memcpy(ctx->compression, saved_table, 256);
    ctx->r = r; ctx->r_source = source; ctx->initialized = 1;
    ok = 1;
done:
    if (!ok && ctx != NULL) sodium_memzero(ctx, sizeof(*ctx));
    sodium_memzero(saved_key, sizeof(saved_key)); sodium_memzero(saved_table, sizeof(saved_table));
    return ok;
}

int crypto_ozmst285_alg1_init(OZMST285_ALG1_CTX *ctx, const unsigned char key[32],
                      const unsigned char compression[256])
{
    return crypto_ozmst285_alg1_init_ex(ctx, key, compression, OZMST285_ALG1_ANNEX_FIRST_R);
}

int crypto_ozmst285_alg1_update(OZMST285_ALG1_CTX *ctx, const unsigned char *data, size_t length)
{
    unsigned char added_length[32] = {0};
    size_t count, value = length;
    unsigned int i, carry = 0;
    if (ctx == NULL || !ctx->initialized || (data == NULL && length != 0))
        return 0;
    for (i = 32; i > 0 && value != 0; --i) {
        added_length[i - 1] = (unsigned char)value;
        value >>= 8;
    }
    for (i = 32; i > 0; --i) {
        unsigned int bits = added_length[i - 1] * 8u + carry;
        added_length[i - 1] = (unsigned char)bits;
        carry = bits >> 8;
    }
    carry = 0;
    for (i = 32; i > 0; --i) {
        unsigned int added = ctx->bit_length[i - 1] + added_length[i - 1] + carry;
        ctx->bit_length[i - 1] = (unsigned char)added;
        carry = added >> 8;
    }
    while (length != 0) {
        count = 32 - ctx->pending_length;
        if (count > length)
            count = length;
        memcpy(ctx->pending + ctx->pending_length, data, count);
        ctx->pending_length += count;
        data += count;
        length -= count;
        if (ctx->pending_length == 32) {
            absorb(ctx, ctx->pending);
            ctx->pending_length = 0;
        }
    }
    return 1;
}

int crypto_ozmst285_alg1_final(OZMST285_ALG1_CTX *ctx, unsigned char output[32])
{
    if (ctx == NULL || !ctx->initialized || output == NULL)
        return 0;
    if (ctx->pending_length != 0) {
        memset(ctx->pending + ctx->pending_length, 0, 32 - ctx->pending_length);
        absorb(ctx, ctx->pending);
    }
    if (ctx->seeded)
        process(ctx->state, ctx->bit_length, ctx->round_key, ctx->key, ctx->compression, ctx->r);
    else
        memcpy(ctx->state, ctx->bit_length, 32);
    process(ctx->state, ctx->checksum, ctx->round_key, ctx->key, ctx->compression, ctx->r);
    memcpy(output, ctx->state, 32);
    sodium_memzero(ctx, sizeof(*ctx));
    return 1;
}

int crypto_ozmst285_alg1_256_ex(const unsigned char *message, size_t length,
                     const unsigned char key[32],
                     const unsigned char compression[256],
                     enum crypto_ozmst285_alg1_r_source source, unsigned char output[32])
{
    OZMST285_ALG1_CTX ctx;
    int ok = crypto_ozmst285_alg1_init_ex(&ctx, key, compression, source)
        && crypto_ozmst285_alg1_update(&ctx, message, length)
        && crypto_ozmst285_alg1_final(&ctx, output);
    sodium_memzero(&ctx, sizeof(ctx));
    return ok;
}

int crypto_ozmst285_alg1_256(const unsigned char *message, size_t length,
                     const unsigned char key[32], const unsigned char compression[256],
                     unsigned char output[32])
{
    return crypto_ozmst285_alg1_256_ex(message, length, key, compression,
                              OZMST285_ALG1_ANNEX_FIRST_R, output);
}
