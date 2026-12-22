# Experimental O'zMSt cryptographic interoperability

## O'zMSt 285 algorithm 2 digest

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
fixed table scans and the original zero-block rule for empty messages. The
explicit `crypto_hash_ozmst285_alg2_ex` and streaming
`crypto_hash_ozmst285_alg2_final_ex` APIs accept mode 0 to use the legacy
two-trailer empty-message rule, or mode 1 for the original rule. No OpenSSL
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

The additional explicit arithmetic APIs and optional signature companion are
listed below. Use existing libsodium primitives for general-purpose cryptography.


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


## Additional portable primitives in libsodium

Include <sodium.h> or <sodium/crypto_ozmst.h>. The adapted core APIs retain
the reviewed source convention of 1 for success and 0 for failure (specific
key-preparation/generation status enums are in the public header). The earlier
algorithm 2 digest API retains 0 for success. No generic primitive registration,
standard default or production parameter is changed.

| Standard and variant | Public API |
| --- | --- |
| 270 algorithm 1 256-bit block | crypto_ozmst270_alg1_init / encrypt / decrypt / cbc / clear |
| 270 algorithm 1 functional key | crypto_ozmst270_alg1_prepare_keys / refresh_keys |
| 270 algorithm 2 AES | crypto_ozmst270_alg2_crypt (ECB, CBC, CFB128; 128/192/256-bit keys) |
| 270 algorithm 3 | crypto_ozmst270_alg3_crypt (ECB, gamma, CFB64) and crypto_ozmst270_alg3_mac (1..32 bits) |
| 285 algorithm 1 256-bit | crypto_ozmst285_alg1_init_ex / update / final / 256_ex; functional checked variant |
| 285 algorithm 1 raw128 | crypto_ozmst285_alg1_128_transform |
| 285 functional key policy | crypto_ozmst285_alg1_key_check / key_generate |

The 270 algorithm 1 caller explicitly chooses the Annex-A left-83 vs
clause right-83 key schedule. Key expansion is now a bounded native
base-256 multiplication routine, with no external bigint dependency.
The caller supplies K and Kf (32 bytes each); explicit hash callbacks can
prepare or refresh Kf. No session refresh schedule or production keyed-hash
binding is selected. The 285 algorithm 1 explicit form accepts the Annex-first
or clause-second R interpretation. Its checked form uses the previously
validated functional mixing-map policy. The 128-bit transform returns a
state and a round key; full-message framing and normative DIA rules remain
unresolved. The 270 modes require explicit IVs where applicable, whole blocks
for ECB/CBC, no padding and disjoint or exactly in-place data buffers. Key,
table, IV and context buffers must not overlap output. Raw modes and short
imitation tags are compatibility primitives, not authenticated encryption.

These low-level algorithms include variable-time operations and key-derived
table lookups. There is no independent timing or production security
assessment; the fixed scans in algorithm 3 and AES field arithmetic do not
establish constant-time behavior across toolchains.

## O'zMSt 286 signature companion

The reviewed numerical signature arithmetic is available in
contrib/ozmst286. It is built separately as a shared library so the ordinary
libsodium build remains dependency-free. The companion requires matching
OpenSSL 3 headers and a compatible static libcrypto.a at **build time**.
The tested Windows and Linux binaries have no runtime OpenSSL DLL/shared
library dependency. The source package does not include OpenSSL binaries
or headers. The public companion header uses byte buffers, not OpenSSL
types. Retain the matching OpenSSL license/notice when distributing a
statically linked binary.

- Algorithm 1: explicit p/q/R/g import, public-key derivation, random keypair,
  manual nonce signing, caller-hash callback/retry signing, optional session
  value/control, verification and bounded numerical domain generation.
  Field width is caller-selected up to 512 bytes. The core preserves its
  structural domain checks and variable-time limitations. Callback inputs
  are minimal unsigned big-endian integers, as described in the public
  header; supplying a particular nonce-hash profile is the caller's job.
- Algorithm 2: explicit 256-bit prime-field domain with 255/256-bit order,
  cofactors 1..4, Hasse/embedding and group checks, numerical public-key
  derivation and keypair, random signing and subgroup-checked verification.
  Digest, scalar and signature components use unsigned big-endian bytes.
  This is a numerical interface; no certificate or production OID profile
  is selected. Both algorithms' private scalar generation uses a bounded
  backend-private RNG sampler.

Build the companion with the compiler and static archive for your platform:

    python contrib/ozmst286/build.py --cc gcc --include /usr/include --crypto-archive /usr/lib/x86_64-linux-gnu/libcrypto.a --output build/libozmst286.so

On Windows with MinGW UCRT64, use the corresponding compiler and matching
include directory and libcrypto.a. Choose an output ending in .dll.
See contrib/ozmst286/crypto_ozmst286.h for exact buffer extents and status
codes. The normal libsodium DLL contains the 270 and 285 APIs; the
separately loaded companion exports the 286 APIs.

## Test reproduction and publication scope

With the normal source library built, and the optional companion built
using the command above:

    python test/ozmst/test_primitives.py path/to/libsodium.dll
    python test/ozmst/test_signatures.py path/to/ozmst286.dll

The same commands accept the corresponding Linux shared-library paths.
The primitive harness exercises a compiled library via its C ABI.
The signature harness additionally verifies randomized signatures using
independent Python short-Weierstrass arithmetic. The normal
hash_ozmst285_alg2 test remains part of the default C test targets.

The reproduced evidence includes:
- Windows x64 MSVC entire library build: 192 270 algorithm 1 cases,
  key preparation/refresh callback checks, 18 AES reference cases,
  153 algorithm 3 ECB/mode cases, 1848 MAC cases, 196 algorithm 1 digest
  cases, 96 raw128 records, 147 functional-key cases, the original
  70 algorithm 2 digest vectors, and 14 existing upstream regression tests.
- Native Linux GCC focused primitive shared library: the same expanded
  vector and callback corpus passed with UBSan; existing utility symbols
  were supplied by the installed libsodium library. The full native
  Autotools build was still unavailable.
- Windows MinGW and native Linux GCC static-backend companion: 40
  algorithm 1 raw/hash-callback/public/verify cases, both domain generation
  traces (203 and 138 draws), generated keypairs, Annex B verification,
  seven domain-admissibility input cases and 36 independently verified
  randomized algorithm 2 signatures per platform. Verification rejects
  out-of-range signatures. No complete timing, security or PKI certification.

The adapted portable and signature sources derive from the independently
authored public provider commit c2d07799ddd639ca58b73e953a87875c0029bf16;
the existing Apache-2.0 license is in LICENSE-OZMST-APACHE-2.0. The
explicit-table/mode/algorithm-1 fixture data comes from public BC Java
commit 7ca32c03629006c00df6ced58e4083f4060e2041 (MIT license included with
the data); other public derived fixtures are from the provider commit.
The AES multi-block references use independent OpenSSL command-line
outputs with public SP800-38A inputs. No standards PDFs, Styx code or CNG
implementation are in the contribution.

Remaining external specification gaps include complete 285 algorithm 1
128-bit message framing, conflicting schedule/R and normative DIA
interpretation, keyed-hash/session profiles, production curve/S-box/OID
mappings and ASN.1/PKI profiles. The fork is experimental and the work
does not establish complete O'zMSt conformance or upstream acceptance.


## Explicit-trailer message-chain API (2026-12-21)

The 128-bit digestFramed / DigestFramed / 128_digest_framed API processes
arbitrary byte messages, zero-pads a nonempty partial 16-byte final message
block, seeds state from the first block (or the first trailer if the message
is empty), and absorbs explicitly supplied 32- or 64-byte serialized trailers.
The caller supplies their bytes and order; there is no default trailer formula.
Only the 16-byte final state is returned. Intermediate round-key state is
cleared; managed-runtime erase limitations still apply. The interface does
not establish the definitive 128-bit framing or keyed-hash profile.

The 96 derived records cover 4 R values, 12 message lengths and both
trailer sizes, including empty and boundary messages. The fixtures follow
the independent raw-transform reference and represent two caller-selected
test encodings. Their shared SHA-256 is
75025868b495ed44a4d4e8f46b80074f643be086672123f45864d22ec4e81809.
All five focused source builds pass. See [profile evidence](contrib/ozmst-profile/README.md)
for explicit numerical and public DER checks; no national profile is inferred.
