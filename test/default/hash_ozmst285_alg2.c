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
    printf("Ozmst 285 algorithm 2: %zu vectors and lifecycle checks passed\n",
           sizeof vectors / sizeof vectors[0]);
    return 0;
}
