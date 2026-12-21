#ifndef crypto_ozmst286_H
#define crypto_ozmst286_H
#include <stddef.h>
#ifdef _WIN32
# ifdef OZMST286_BUILD
#  define OZMST286_EXPORT __declspec(dllexport)
# else
#  define OZMST286_EXPORT __declspec(dllimport)
# endif
#else
# define OZMST286_EXPORT __attribute__((visibility("default")))
#endif
#ifdef __cplusplus
extern "C" {
#endif

/* Experimental integer profiles. All integers are unsigned big-endian.
 * Fixed extents are mandatory; buffers must not overlap each other.
 * Caller chooses the approved domain; no OID or PKI encoding is inferred.
 * Algorithm 1 uses variable-time arithmetic.
 */
typedef struct sodium_ozmst286_alg1_domain sodium_ozmst286_alg1_domain;
typedef struct sodium_ozmst286_alg2_domain sodium_ozmst286_alg2_domain;

OZMST286_EXPORT
sodium_ozmst286_alg1_domain *crypto_ozmst286_alg1_domain_new(
    const unsigned char *p, size_t field_bytes, const unsigned char q[32],
    const unsigned char parameter[32], const unsigned char *generator);
OZMST286_EXPORT
void crypto_ozmst286_alg1_domain_free(sodium_ozmst286_alg1_domain *domain);

/* public_key = y || z, each field_bytes. x and u are 32 bytes. */
OZMST286_EXPORT
int crypto_ozmst286_alg1_public(const sodium_ozmst286_alg1_domain *domain,
    const unsigned char x[32], const unsigned char u[32],
    unsigned char *public_key, size_t public_len);

/* Generate x || u (32 bytes each) and y || z (field width each).
 * Uses the static backend's private RNG; 128 candidate draws per scalar. */
OZMST286_EXPORT
int crypto_ozmst286_alg1_keypair(const sodium_ozmst286_alg1_domain *domain,
    unsigned char private_key[64], unsigned char *public_key, size_t public_len);

/* signature = r[field_bytes] || s[32].
 * nonce is field_bytes. control (32 bytes) and session (field_bytes) are
 * both absent or both present. -1 means nonce retry, 0 error, 1 success.
 * Failures clear valid output extents.
 */
OZMST286_EXPORT
int crypto_ozmst286_alg1_sign_nonce(const sodium_ozmst286_alg1_domain *domain,
    const unsigned char digest[32], const unsigned char x[32],
    const unsigned char u[32], const unsigned char *nonce,
    const unsigned char *control, unsigned char *signature, size_t signature_len,
    unsigned char *session, size_t session_len);

/* Callback encodes the unreduced nonnegative integer as minimal big-endian
 * bytes (zero as one zero byte); writes exactly 32 digest bytes, returns 1.
 * The callback/profile is chosen by the caller. It can be called repeatedly.
 */
typedef int (*crypto_ozmst286_hash)(const unsigned char *, size_t,
    unsigned char output[32], void *);
OZMST286_EXPORT
int crypto_ozmst286_alg1_sign(const sodium_ozmst286_alg1_domain *domain,
    const unsigned char digest[32], const unsigned char x[32],
    const unsigned char u[32], crypto_ozmst286_hash hash, void *arg,
    unsigned int max_attempts, const unsigned char *control,
    unsigned char *signature, size_t signature_len, unsigned char *session,
    size_t session_len);
OZMST286_EXPORT
int crypto_ozmst286_alg1_verify(const sodium_ozmst286_alg1_domain *domain,
    const unsigned char digest[32], const unsigned char *public_key, size_t public_len,
    const unsigned char *signature, size_t signature_len,
    const unsigned char *control, const unsigned char *session, size_t session_len);

/* Explicit bounded domain generation; module 1=software, 2=special hardware.
 * Output p || q || parameter || generator || h || cofactor, with 32-byte
 * q/parameter and the other four fields each ceil(p_bits/8).
 * RNG returns 1 and fills every requested byte. Return 0 for success,
 * 1 invalid, 2 RNG failure, 3 limit, 4 cancelled, 5 internal error.
 */
typedef int (*crypto_ozmst286_rng)(unsigned char *, size_t, void *);
typedef int (*crypto_ozmst286_progress)(unsigned int, unsigned int, void *);
OZMST286_EXPORT
int crypto_ozmst286_alg1_generate(int p_bits, int q_bits, int module,
    unsigned int max_candidates, unsigned int max_modulus_candidates,
    unsigned int max_random_draws, crypto_ozmst286_rng rng, void *rng_arg,
    crypto_ozmst286_progress progress, void *progress_arg,
    unsigned char *out, size_t out_len, unsigned int *candidates, unsigned int *draws);

/* Algorithm 2: fixed-width prime-field domain, cofactor 1..4. */
OZMST286_EXPORT
sodium_ozmst286_alg2_domain *crypto_ozmst286_alg2_domain_new(
    const unsigned char p[32], const unsigned char a[32], const unsigned char b[32],
    const unsigned char q[32], unsigned int h, const unsigned char gx[32],
    const unsigned char gy[32]);
OZMST286_EXPORT
void crypto_ozmst286_alg2_domain_free(sodium_ozmst286_alg2_domain *domain);
/* Public key = x || y; signature = r || s, both BE32 || BE32. */
OZMST286_EXPORT
int crypto_ozmst286_alg2_public(const sodium_ozmst286_alg2_domain *domain,
    const unsigned char private_key[32], unsigned char public_key[64]);
OZMST286_EXPORT
int crypto_ozmst286_alg2_keypair(const sodium_ozmst286_alg2_domain *domain,
    unsigned char private_key[32], unsigned char public_key[64]);
OZMST286_EXPORT
int crypto_ozmst286_alg2_sign(const sodium_ozmst286_alg2_domain *domain,
    const unsigned char digest[32], const unsigned char private_key[32],
    unsigned char signature[64]);
OZMST286_EXPORT
int crypto_ozmst286_alg2_verify(const sodium_ozmst286_alg2_domain *domain,
    const unsigned char digest[32], const unsigned char public_key[64],
    const unsigned char signature[64]);
#ifdef __cplusplus
}
#endif
#endif
