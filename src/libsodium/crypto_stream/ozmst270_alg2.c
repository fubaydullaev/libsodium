/* O'zMSt 270 algorithm 2 uses AES. Portable explicit-mode implementation. */
#include <stdint.h>
#include <string.h>
#include "crypto_ozmst.h"
#include "utils.h"

static unsigned char
gf_mul(unsigned char a, unsigned char b)
{
    unsigned int r = 0, x = a, y = b, i;
    for (i = 0; i < 8; ++i) {
        r ^= x & (0U - (y & 1U));
        x = ((x << 1) & 255U) ^ (0x1bU & (0U - (x >> 7)));
        y >>= 1;
    }
    return (unsigned char)r;
}

static unsigned char
gf_inverse(unsigned char a)
{
    unsigned char x = a, r = 1;
    unsigned int i;
    for (i = 0; i < 7; ++i) {
        x = gf_mul(x, x);
        r = gf_mul(r, x);
    }
    return r;
}

static unsigned char
rot8(unsigned char a, unsigned int n)
{
    return (unsigned char)((a << n) | (a >> (8 - n)));
}

static unsigned char
sub_byte(unsigned char a)
{
    unsigned char x = gf_inverse(a);
    return x ^ rot8(x,1) ^ rot8(x,2) ^ rot8(x,3) ^ rot8(x,4) ^ 0x63;
}

static unsigned char
inv_sub_byte(unsigned char a)
{
    return gf_inverse(rot8(a,1) ^ rot8(a,3) ^ rot8(a,6) ^ 0x05);
}

static void
expand(unsigned char schedule[240], unsigned int rounds,
       const unsigned char *key, size_t keylen)
{
    size_t i, j, total = 16 * (rounds + 1);
    unsigned char temp[4], rc = 1;
    memcpy(schedule, key, keylen);
    for (i = keylen; i < total; i += 4) {
        memcpy(temp, schedule + i - 4, 4);
        if (i % keylen == 0) {
            unsigned char a = temp[0];
            temp[0] = sub_byte(temp[1]) ^ rc;
            temp[1] = sub_byte(temp[2]);
            temp[2] = sub_byte(temp[3]);
            temp[3] = sub_byte(a);
            rc = gf_mul(rc, 2);
        } else if (keylen == 32 && i % keylen == 16) {
            for (j = 0; j < 4; ++j) temp[j] = sub_byte(temp[j]);
        }
        for (j = 0; j < 4; ++j) schedule[i+j] = schedule[i+j-keylen] ^ temp[j];
    }
    sodium_memzero(temp, sizeof temp);
}

static void
add_round(unsigned char state[16], const unsigned char roundkey[16])
{
    unsigned int i;
    for (i = 0; i < 16; ++i) state[i] ^= roundkey[i];
}

static void
shift_rows(unsigned char state[16], int decrypt)
{
    unsigned char copy[16];
    unsigned int r, c;
    memcpy(copy, state, 16);
    for (r = 0; r < 4; ++r) {
        for (c = 0; c < 4; ++c) {
            unsigned int index = (c + (decrypt ? 4-r : r)) % 4;
            state[4*c+r] = copy[4*index+r];
        }
    }
    sodium_memzero(copy, sizeof copy);
}

static void
mix_columns(unsigned char state[16], int decrypt)
{
    unsigned char m[4], out[4];
    unsigned int c, r;
    for (c = 0; c < 4; ++c) {
        memcpy(m, state + c*4, 4);
        for (r = 0; r < 4; ++r) {
            if (decrypt) {
                out[r]=gf_mul(m[r],14)^gf_mul(m[(r+1)%4],11)
                       ^gf_mul(m[(r+2)%4],13)^gf_mul(m[(r+3)%4],9);
            } else {
                out[r]=gf_mul(m[r],2)^gf_mul(m[(r+1)%4],3)
                       ^m[(r+2)%4]^m[(r+3)%4];
            }
        }
        memcpy(state+4*c,out,4);
    }
    sodium_memzero(m,sizeof m);
    sodium_memzero(out,sizeof out);
}

static void
aes_block(unsigned char out[16], const unsigned char in[16],
          const unsigned char schedule[240], unsigned int rounds, int decrypt)
{
    unsigned char state[16];
    unsigned int r,i;
    memcpy(state,in,16);
    if (!decrypt) {
        add_round(state,schedule);
        for (r=1; r<=rounds; ++r) {
            for (i=0;i<16;++i) state[i]=sub_byte(state[i]);
            shift_rows(state,0);
            if (r!=rounds) mix_columns(state,0);
            add_round(state,schedule+16*r);
        }
    } else {
        add_round(state,schedule+16*rounds);
        for (r=rounds; r>0; --r) {
            shift_rows(state,1);
            for (i=0;i<16;++i) state[i]=inv_sub_byte(state[i]);
            add_round(state,schedule+16*(r-1));
            if (r!=1) mix_columns(state,1);
        }
    }
    memcpy(out,state,16);
    sodium_memzero(state,sizeof state);
}

int
crypto_ozmst270_alg2_crypt(unsigned int mode, unsigned char *out,
    const unsigned char *in, size_t len, const unsigned char *key, size_t key_len,
    const unsigned char *iv, size_t iv_len, int encrypting)
{
    unsigned char schedule[240], feedback[16]={0}, block[16], stream[16];
    unsigned int rounds;
    size_t take, i;
    if (!key || (key_len!=16 && key_len!=24 && key_len!=32) ||
        mode<1 || mode>3 || (encrypting!=0 && encrypting!=1) ||
        (len && (!in || !out)) || (mode<3 && len%16) ||
        (mode==1 && iv_len) || (mode!=1 && (!iv || iv_len!=16))) {
        return 0;
    }
    rounds=(unsigned int)key_len/4+6;
    expand(schedule,rounds,key,key_len);
    if (mode!=1) memcpy(feedback,iv,16);
    while (len) {
        take=len<16?len:16;
        memcpy(block,in,take);
        if (mode==1) {
            aes_block(out,block,schedule,rounds,!encrypting);
        } else if (mode==2) {
            if (encrypting) {
                for (i=0;i<16;++i) block[i]^=feedback[i];
                aes_block(out,block,schedule,rounds,0);
                memcpy(feedback,out,16);
            } else {
                aes_block(stream,block,schedule,rounds,1);
                for (i=0;i<16;++i) out[i]=stream[i]^feedback[i];
                memcpy(feedback,block,16);
            }
        } else {
            aes_block(stream,feedback,schedule,rounds,0);
            for (i=0;i<take;++i) out[i]=block[i]^stream[i];
            if (take==16) memcpy(feedback,encrypting?out:block,16);
        }
        len-=take;
        in+=take;
        out+=take;
    }
    sodium_memzero(schedule,sizeof schedule);
    sodium_memzero(feedback,sizeof feedback);
    sodium_memzero(block,sizeof block);
    sodium_memzero(stream,sizeof stream);
    return 1;
}
