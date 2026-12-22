#define TEST_NAME "hash_ozmst285_alg2"
#include "cmptest.h"
#include "ozmst285_alg2_vectors.h"

static void
check_vector(const char *table_hex, const char *message_hex, const char *digest_hex)
{
    crypto_hash_ozmst285_alg2_state state, copy;
    unsigned char table[128], message[4096], expected[32], out[32];
    size_t size, split;

    assert(sodium_hex2bin(table, sizeof table, table_hex, strlen(table_hex),
                          NULL, NULL, NULL) == 0);
    assert(sodium_hex2bin(message, sizeof message, message_hex, strlen(message_hex),
                          NULL, &size, NULL) == 0);
    assert(sodium_hex2bin(expected, sizeof expected, digest_hex, strlen(digest_hex),
                          NULL, NULL, NULL) == 0);
    assert(crypto_hash_ozmst285_alg2(out, message, size, table, sizeof table) == 0);
    assert(memcmp(out, expected, sizeof out) == 0);
    for (split = 0; split <= size; split += (size > 128 ? 31 : 1)) {
        assert(crypto_hash_ozmst285_alg2_init(&state, table, sizeof table) == 0);
        assert(crypto_hash_ozmst285_alg2_update(&state, message, split) == 0);
        copy = state;
        assert(crypto_hash_ozmst285_alg2_update(&state, NULL, 0) == 0);
        assert(crypto_hash_ozmst285_alg2_update(&state, message + split,
                                               size - split) == 0);
        assert(crypto_hash_ozmst285_alg2_final(&state, out) == 0);
        assert(memcmp(out, expected, sizeof out) == 0);
        assert(sodium_is_zero((const unsigned char *) &state, sizeof state));
        assert(crypto_hash_ozmst285_alg2_update(&state, NULL, 0) == -1);
        assert(crypto_hash_ozmst285_alg2_update(&copy, message + split,
                                               size - split) == 0);
        assert(crypto_hash_ozmst285_alg2_final(&copy, out) == 0);
        assert(memcmp(out, expected, sizeof out) == 0);
    }
}

int
main(void)
{
    crypto_hash_ozmst285_alg2_state state;
    unsigned char table[128], invalid[128], out[32], expected[32];
    size_t i;

    assert(crypto_hash_ozmst285_alg2_bytes() == 32);
    assert(crypto_hash_ozmst285_alg2_sboxbytes() == 128);
    assert(crypto_hash_ozmst285_alg2_statebytes() == sizeof state);
    for (i = 0; i < sizeof vectors / sizeof vectors[0]; i++) {
        check_vector(vectors[i].table, vectors[i].message, vectors[i].digest);
    }
    assert(sodium_hex2bin(table, sizeof table, vectors[0].table,
                          strlen(vectors[0].table), NULL, NULL, NULL) == 0);
    memcpy(invalid, table, sizeof invalid);
    invalid[127] = 16;
    memset(&state, 0, sizeof state);
    assert(crypto_hash_ozmst285_alg2_init(NULL, table, sizeof table) == -1);
    assert(crypto_hash_ozmst285_alg2_init(&state, NULL, sizeof table) == -1);
    assert(crypto_hash_ozmst285_alg2_init(&state, table, sizeof table - 1) == -1);
    assert(crypto_hash_ozmst285_alg2_init(&state, table, sizeof table + 1) == -1);
    assert(crypto_hash_ozmst285_alg2_init(&state, invalid, sizeof invalid) == -1);
    assert(crypto_hash_ozmst285_alg2_final(&state, out) == -1);
    assert(crypto_hash_ozmst285_alg2_init(&state, table, sizeof table) == 0);
    assert(crypto_hash_ozmst285_alg2_update(&state, NULL, 1) == -1);
    assert(crypto_hash_ozmst285_alg2_update(&state, guard_page, UINT64_MAX) == -1);
    assert(crypto_hash_ozmst285_alg2_final(&state, NULL) == -1);
    assert(sodium_hex2bin(expected, sizeof expected, vectors[0].digest,
                          strlen(vectors[0].digest), NULL, NULL, NULL) == 0);
    memset(table, 0, sizeof table);
    assert(crypto_hash_ozmst285_alg2_final(&state, out) == 0);
    assert(memcmp(out, expected, sizeof out) == 0);
    assert(sodium_is_zero((const unsigned char *) &state, sizeof state));
    assert(crypto_hash_ozmst285_alg2_init(&state, table, sizeof table) == 0);
    state.count = UINT64_MAX / 8;
    assert(crypto_hash_ozmst285_alg2_update(&state, guard_page, 1) == -1);
    assert(state.count == UINT64_MAX / 8);
    assert(crypto_hash_ozmst285_alg2_init(&state, invalid, sizeof invalid) == -1);
    assert(sodium_is_zero((const unsigned char *) &state, sizeof state));
    assert(crypto_hash_ozmst285_alg2_final(&state, out) == -1);
    assert(crypto_hash_ozmst285_alg2(NULL, NULL, 0, table, sizeof table) == -1);
    assert(crypto_hash_ozmst285_alg2(out, NULL, 1, table, sizeof table) == -1);
    assert(sodium_hex2bin(table, sizeof table,
            "0a040506080103070d0c0e0009020b0f050f0400020d0b09010706030c0e0a08070f0c0e09040100030b0502060a080d040a070c000f02080e0106050d0b09030706040b090c020a0108000e0f0d0305070602040d090f000a01050b080e0c030d0e04010700050a030c080f0602090b01030a09050b040f0806070e0d00020c",
            256, NULL, NULL, NULL) == 0);
    assert(sodium_hex2bin(expected, sizeof expected,
            "981e5f3ca30c841487830f84fb433e13ac1101569b9c13584ac483234cd656c0",
            64, NULL, NULL, NULL) == 0);
    assert(crypto_hash_ozmst285_alg2_ex(out, NULL, 0, table, sizeof table, 0) == 0);
    assert(memcmp(out, expected, sizeof out) == 0);
    assert(crypto_hash_ozmst285_alg2_init(&state, table, sizeof table) == 0);
    assert(crypto_hash_ozmst285_alg2_update(&state, NULL, 0) == 0);
    assert(crypto_hash_ozmst285_alg2_final_ex(&state, out, 2) == -1);
    assert(crypto_hash_ozmst285_alg2_final_ex(&state, out, 0) == 0);
    assert(memcmp(out, expected, sizeof out) == 0);
    assert(sodium_is_zero((const unsigned char *) &state, sizeof state));
    assert(crypto_hash_ozmst285_alg2_ex(out, NULL, 0, table, sizeof table, 2) == -1);
    assert(sodium_hex2bin(expected, sizeof expected,
            "3f25bc1fbbce27ca10fb1958f319473ae7e17482c3b53ecf47a7e2de8aabe4c8",
            64, NULL, NULL, NULL) == 0);
    assert(crypto_hash_ozmst285_alg2_ex(out, NULL, 0, table, sizeof table, 1) == 0);
    assert(memcmp(out, expected, sizeof out) == 0);
    assert(crypto_hash_ozmst285_alg2_ex(out, (const unsigned char *)"abc", 3, table, sizeof table, 0) == 0);
    assert(sodium_hex2bin(expected, sizeof expected,
            "b285056dbf18d7392d7677369524dd14747459ed8143997e163b2986f92fd42c",
            64, NULL, NULL, NULL) == 0);
    assert(memcmp(out, expected, sizeof out) == 0);
    printf("Ozmst 285 algorithm 2: %zu vectors and lifecycle checks passed\n",
           sizeof vectors / sizeof vectors[0]);
    return 0;
}
