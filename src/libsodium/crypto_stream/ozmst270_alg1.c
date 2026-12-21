/* Adapted from the independently authored public Ozmst provider, commit c2d07799ddd639ca58b73e953a87875c0029bf16.
 * Apache-2.0; see LICENSE-OZMST-APACHE-2.0. Changes: sodium cleanup, export names, portable key expansion. */
#include "crypto_ozmst.h"
/* Independent explicit-session prototype from O‘zMSt 270:2024 sections 5.2-5.5.
 * Annex interpretation choices and variable-time limitations are documented separately.
 */
#include <string.h>
#include "utils.h"

void crypto_ozmst270_alg1_clear(OZMST270_ALG1_CTX *ctx)
{
    if (ctx != NULL) sodium_memzero(ctx, sizeof(*ctx));
}

static void phi(const unsigned char a[16], unsigned char out[16])
{
    unsigned int r, c, i, sum;
    for (r = 0; r < 4; ++r) for (c = 0; c < 4; ++c) {
        sum = 0;
        if (r == c) for (i = 0; i < 4; ++i) sum += a[4*i+c];
        else sum = 0u - a[4*r+c];
        out[4*r+c] = (unsigned char)sum;
    }
}

static int dia_inverse(const unsigned char a[16], unsigned char out[16])
{
    unsigned char converted[16], work[4][8], inverse[16];
    unsigned int c, r, j, pivot, factor, inv, k;
    int ok = 0;
    phi(a, converted);
    for (r = 0; r < 4; ++r) for (j = 0; j < 8; ++j)
        work[r][j] = j < 4 ? converted[4*r+j] : (unsigned char)(r == j-4);
    for (c = 0; c < 4; ++c) {
        for (pivot = c; pivot < 4 && !(work[pivot][c] & 1u); ++pivot) {}
        if (pivot == 4) goto done;
        for (j = 0; j < 8; ++j) {
            unsigned char temp = work[c][j]; work[c][j] = work[pivot][j]; work[pivot][j] = temp;
        }
        inv = 1;
        for (k = 0; k < 7; ++k) inv = (inv * inv * work[c][c]) & 255u;
        for (j = 0; j < 8; ++j) work[c][j] = (unsigned char)(work[c][j] * inv);
        for (r = 0; r < 4; ++r) if (r != c) {
            factor = work[r][c];
            for (j = 0; j < 8; ++j) work[r][j] = (unsigned char)(work[r][j] - factor * work[c][j]);
        }
    }
    for (r = 0; r < 4; ++r) for (c = 0; c < 4; ++c) inverse[4*r+c] = work[r][c+4];
    phi(inverse, out); ok = 1;
done:
    sodium_memzero(converted,sizeof(converted)); sodium_memzero(work,sizeof(work));
    sodium_memzero(inverse,sizeof(inverse)); return ok;
}

static void session_matrix(const unsigned char input[10], unsigned char out[16])
{
    unsigned char d[10];
    unsigned int i;
    for (i = 0; i < 10; ++i) d[i] = input[i] == 0 ? 255 : input[i];
    if (!(d[6] & 1u)) --d[6];
    if (!((d[6]+d[0]+d[8]+d[3]+d[5]) & 1u)) --d[8];
    if (!((d[6]+d[1]+d[3]+d[9]+d[4]) & 1u)) --d[9];
    if (!((d[6]+d[2]+d[3]+d[4]+d[7]) & 1u)) --d[7];
    out[0]=d[6]; out[1]=d[0]; out[2]=d[1]; out[3]=d[2];
    out[4]=d[3]; out[5]=d[6]; out[6]=d[3]; out[7]=d[3];
    out[8]=d[4]; out[9]=d[5]; out[10]=d[6]; out[11]=d[4];
    out[12]=d[7]; out[13]=d[8]; out[14]=d[9]; out[15]=d[6];
    sodium_memzero(d,sizeof(d));
}

static unsigned int param_multiply(unsigned int x, unsigned int y, unsigned int r)
{
    return (x + y + r*x*y) % 257u;
}
static void substitution(const unsigned char b[4], unsigned char out[256], unsigned char inverse[256])
{
    unsigned int d=b[0]<3 ? 3 : b[0], r=b[1]==0 ? 1 : b[1], l=b[2]==0 ? 1 : b[2];
    unsigned int distance=b[3]==0 ? 1 : b[3], i, bit, x, result, j;
    int delta;
    if (!(d & 1u)) d = d % 4u == 0 ? d-1 : d+1;
    if ((d-1) % 4u == 0) d -= 2;
    for (i = 0; i < 256; ++i) {
        x = (i+l)%256u+1; result = 0;
        for (bit = 8; bit > 0; --bit) {
            result = param_multiply(result,result,r);
            if ((d >> (bit-1)) & 1u) result = param_multiply(result,x,r);
        }
        out[i] = (unsigned char)(result%256u);
    }
    for (i = 1; i < 256; ++i) {
        delta = (int)out[i] - (int)out[i-1];
        if (out[i] == i || (delta > -8 && delta < 8)) {
            unsigned char temp;
            j = (i+256u-distance)%256u; temp=out[i]; out[i]=out[j]; out[j]=temp;
            distance=(distance+256u-5u)%256u;
        }
    }
    for (i = 0; i < 256; ++i) inverse[out[i]] = (unsigned char)i;
}


/* Fixed-size little-endian schoolbook multiplication. No external bigint API. */
static void multiply_bytes(unsigned char *out, size_t outlen,
                           const unsigned char *a, size_t alen,
                           const unsigned char *b, size_t blen)
{
    size_t i, j;
    memset(out, 0, outlen);
    for (i = 0; i < alen; ++i) {
        unsigned int carry = 0;
        for (j = 0; j < blen; ++j) {
            unsigned int v = out[i+j] + (unsigned int)a[i] * b[j] + carry;
            out[i+j] = (unsigned char)v;
            carry = v >> 8;
        }
        out[i+blen] = (unsigned char)carry;
    }
}

static void add_bytes(unsigned char *out, size_t len,
                      const unsigned char *in, size_t inlen)
{
    size_t i;
    unsigned int carry = 0;
    for (i = 0; i < len; ++i) {
        carry += out[i] + (i < inlen ? in[i] : 0);
        out[i] = (unsigned char)carry;
        carry >>= 8;
    }
}

static int expand_key(unsigned char out[84], const unsigned char key[32],
                      const unsigned char functional_key[32])
{
    unsigned char k[32], f[32], first[65], expanded[89], one = 1;
    size_t i, bits, offset;
    int ok = 0;
    for (i = 0; i < 32; ++i) {
        k[i] = key[31-i];
        f[i] = functional_key[31-i];
    }
    multiply_bytes(first, sizeof first, f, 32, k, 32);
    add_bytes(first, sizeof first, &one, 1);
    multiply_bytes(expanded, sizeof expanded, first, sizeof first, f, 24);
    add_bytes(expanded, sizeof expanded, k, 32);
    bits = sizeof expanded * 8;
    while (bits > 0 && !(expanded[(bits-1)/8] & (1u << ((bits-1)%8)))) {
        --bits;
    }
    if (bits >= 672) {
        memset(out, 0, 84);
        offset = bits - 672;
        for (i = 0; i < 672; ++i) {
            unsigned int bit = (expanded[(offset+i)/8] >> ((offset+i)%8)) & 1u;
            out[83-i/8] |= (unsigned char)(bit << (i%8));
        }
        ok = 1;
    }
    sodium_memzero(k, sizeof k);
    sodium_memzero(f, sizeof f);
    sodium_memzero(first, sizeof first);
    sodium_memzero(expanded, sizeof expanded);
    return ok;
}

int crypto_ozmst270_alg1_init(OZMST270_ALG1_CTX *ctx, const unsigned char *key, size_t key_len,
                       const unsigned char *functional_key, size_t functional_key_len,
                       enum crypto_ozmst270_alg1_schedule schedule)
{
    unsigned char bytes[84], rotated[84], k1[16], k2[16];
    unsigned int round, i, shift, byte_shift, bit_shift;
    int ok=0;
    if (ctx == NULL) return 0;
    crypto_ozmst270_alg1_clear(ctx);
    if (key == NULL || functional_key == NULL || key_len != 32 || functional_key_len != 32 ||
        (schedule != OZMST270_ALG1_ANNEX_A_LEFT83 && schedule != OZMST270_ALG1_CLAUSE_RIGHT83)) return 0;
    if (!expand_key(bytes,key,functional_key)) goto done;
    substitution(bytes+76,ctx->sbox[0],ctx->inverse_sbox[0]);
    substitution(bytes+80,ctx->sbox[1],ctx->inverse_sbox[1]);
    session_matrix(bytes+44,k1); session_matrix(bytes+54,k2);
    if (!dia_inverse(k1,ctx->encrypt_matrix[0]) || !dia_inverse(k2,ctx->decrypt_matrix[1])) goto done;
    memcpy(ctx->encrypt_matrix[1],k2,16); memcpy(ctx->decrypt_matrix[0],k1,16);
    shift = schedule == OZMST270_ALG1_ANNEX_A_LEFT83 ? 83u : 672u-83u;
    byte_shift=shift/8u; bit_shift=shift%8u;
    for (round = 0; round < 9; ++round) {
        memcpy(ctx->round_keys[round],bytes,32);
        for (i = 0; i < 84; ++i)
            rotated[i]=(unsigned char)((bytes[(i+byte_shift)%84u]<<bit_shift) |
                                       (bytes[(i+byte_shift+1u)%84u]>>(8u-bit_shift)));
        memcpy(bytes,rotated,84);
    }
    ctx->initialized=1; ok=1;
done:
    sodium_memzero(bytes,sizeof(bytes)); sodium_memzero(rotated,sizeof(rotated));
    sodium_memzero(k1,sizeof(k1)); sodium_memzero(k2,sizeof(k2));
    if (!ok) crypto_ozmst270_alg1_clear(ctx);
    return ok;
}

/* Expanded section 5.4.3 equations, independent of the reference's phi-matrix product. */
static void dia_product(const unsigned char h[16], const unsigned char k[16], unsigned char out[16])
{
    unsigned int r, c, i, sumk, sumh, value;
    for (r = 0; r < 4; ++r) for (c = 0; c < 4; ++c) {
        sumk=0; for (i = 0; i < 4; ++i) sumk += k[4*i+c];
        value = h[4*r+c] * sumk;
        if (r == c) {
            for (i = 0; i < 4; ++i) if (i != r) value -= h[4*i+i]*k[4*i+c];
        } else {
            sumh=0; for (i = 0; i < 4; ++i) sumh += h[4*i+r];
            value += k[4*r+c]*sumh;
            for (i = 0; i < 4; ++i) if (i != r && i != c) value -= h[4*r+i]*k[4*i+c];
        }
        out[4*r+c]=(unsigned char)value;
    }
}
static void mix(unsigned char h[32], const unsigned char matrices[2][16])
{
    unsigned char out[32];
    dia_product(h,matrices[0],out); dia_product(h+16,matrices[1],out+16);
    memcpy(h,out,32); sodium_memzero(out,sizeof(out));
}
static void shift_state(unsigned char h[32], int inverse)
{
    unsigned char temp[32], out[32];
    unsigned int r, c;
    for (r = 0; r < 8; ++r) for (c = 0; c < 4; ++c)
        temp[4*r+c]= inverse ? h[4*r+(c+r+1u)%4u] : h[4*((r+8u-c-1u)%8u)+c];
    for (r = 0; r < 8; ++r) for (c = 0; c < 4; ++c)
        out[4*r+c]= inverse ? temp[4*((r+c+1u)%8u)+c] : temp[4*r+(c+4u-(r+1u)%4u)%4u];
    memcpy(h,out,32); sodium_memzero(temp,sizeof(temp)); sodium_memzero(out,sizeof(out));
}
int crypto_ozmst270_alg1_encrypt(const OZMST270_ALG1_CTX *ctx, const unsigned char in[32], unsigned char out[32])
{
    unsigned char h[32]; unsigned int round, i;
    if (ctx == NULL || !ctx->initialized || in == NULL || out == NULL) return 0;
    memcpy(h,in,32);
    for (round = 0; round < 8; ++round) {
        for (i = 0; i < 32; ++i) h[i] ^= ctx->round_keys[round][i];
        mix(h,ctx->encrypt_matrix); shift_state(h,0);
        for (i = 0; i < 32; ++i) h[i]=ctx->sbox[round%2u][h[i]];
    }
    for (i = 0; i < 32; ++i) h[i] ^= ctx->round_keys[8][i];
    mix(h,ctx->encrypt_matrix); memcpy(out,h,32); sodium_memzero(h,sizeof(h)); return 1;
}
int crypto_ozmst270_alg1_decrypt(const OZMST270_ALG1_CTX *ctx, const unsigned char in[32], unsigned char out[32])
{
    unsigned char h[32]; int round; unsigned int i;
    if (ctx == NULL || !ctx->initialized || in == NULL || out == NULL) return 0;
    memcpy(h,in,32); mix(h,ctx->decrypt_matrix);
    for (i = 0; i < 32; ++i) h[i] ^= ctx->round_keys[8][i];
    for (round = 7; round >= 0; --round) {
        for (i = 0; i < 32; ++i) h[i]=ctx->inverse_sbox[round%2][h[i]];
        shift_state(h,1); mix(h,ctx->decrypt_matrix);
        for (i = 0; i < 32; ++i) h[i] ^= ctx->round_keys[round][i];
    }
    memcpy(out,h,32); sodium_memzero(h,sizeof(h)); return 1;
}
int crypto_ozmst270_alg1_cbc(const OZMST270_ALG1_CTX *ctx, const unsigned char *in, unsigned char *out,
                      size_t len, const unsigned char iv[32], int encrypting)
{
    unsigned char previous[32], block[32], result[32]; size_t offset; unsigned int i;
    if (ctx == NULL || !ctx->initialized || iv == NULL || len%32u != 0 ||
        (encrypting != 0 && encrypting != 1) || (len != 0 && (in == NULL || out == NULL))) return 0;
    memcpy(previous,iv,32);
    for (offset = 0; offset < len; offset += 32) {
        memcpy(block,in+offset,32);
        if (encrypting) {
            for (i = 0; i < 32; ++i) block[i] ^= previous[i];
            crypto_ozmst270_alg1_encrypt(ctx,block,result); memcpy(previous,result,32);
        } else {
            crypto_ozmst270_alg1_decrypt(ctx,block,result);
            for (i = 0; i < 32; ++i) result[i] ^= previous[i];
            memcpy(previous,block,32);
        }
        memcpy(out+offset,result,32);
    }
    sodium_memzero(previous,sizeof(previous)); sodium_memzero(block,sizeof(block));
    sodium_memzero(result,sizeof(result)); return 1;
}
