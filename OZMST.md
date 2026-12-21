# Experimental O'zMSt 285 algorithm 2 digest

This independent, AI-assisted fork adds the explicitly named
`crypto_hash_ozmst285_alg2` API for interoperability experiments. It is not an
upstream libsodium contribution or a production cryptographic approval. See
upstream's AI-POLICY.md. Existing generic hash, signature and encryption
selection is unchanged.

The 32-byte digest requires a 128-byte substitution table in row order K1
through K8, 16 bytes per row with entries in the range 0..15. The caller
chooses the table; there is no default or production OID mapping. The API
checks shape and range, not cryptographic quality or profile suitability.
The complete 128-byte table is copied at initialization.

The one-shot function and init, update, final return 0 on success and -1
on invalid arguments or length overflow. Update accepts NULL only with
zero length. Each update is bounded by SIZE_MAX and the cumulative byte
length by UINT64_MAX / 8. The streaming state must be initialized before
use. It may be copied by value to branch a digest during hashing. Buffers
passed to streaming calls must not overlap the state. Final writes a
32-byte digest and clears the state; init resets the state even on an
invalid table. One-shot output can overlap the input because writing is
deferred until all input is absorbed.

The compression uses unsigned arithmetic, explicit little-endian bytes,
fixed table scans and the zero-block rule for empty messages. No OpenSSL
or Botan dependency is used at runtime. Fixed-address table access is
one precaution, not independent side-channel assurance.

Example (sbox must come from the caller's verified interoperability profile):

```c
#include <sodium.h>

int digest(unsigned char out[crypto_hash_ozmst285_alg2_BYTES],
           const unsigned char *message, size_t message_len,
           const unsigned char sbox[crypto_hash_ozmst285_alg2_SBOXBYTES])
{
    return crypto_hash_ozmst285_alg2(out, message, message_len, sbox,
                                    crypto_hash_ozmst285_alg2_SBOXBYTES);
}
```

The two Annex C examples and derived explicit-table fixtures were already
published with the independent [BC Java implementation](https://github.com/fubaydullaev/ozmst-bc-java).
The source supplied for 285 retains an internal O'z DSt 1106:2009
designation. These tests establish scoped compatibility with those
fixtures, not authoritative production parameter selection. No supplied
standard PDF, CNG implementation or proprietary Styx source is included.

Scope is algorithm 2 digest only. O'zMSt 270 cipher, 285 algorithm 1,
286 signatures, national PKI and production profile assignments require
separate implementation and validation. Use the existing libsodium
primitives for general-purpose cryptography.


## Validation in this fork

- Windows x64 Visual Studio 2022 Release DLL: full library build, 70 known
  and derived digest cases (including streaming, copied state, malformed
  parameters and overflow checks), plus 14 existing hash, signature, key
  exchange, secretbox, AEAD and verification test programs passed.
- Native Linux GCC: focused digest code and test harness linked against the
  installed sodium utility library; all 70 cases passed normally and with
  ASan/UBSan and leak detection. The full native source build was unavailable
  because the local environment lacks the required Autotools packages.
- The Windows library is built from the fork itself. The Linux focused run
  does not establish full-library Linux build or ABI compatibility.
