/* Public independent Ozmst provider source, c2d07799ddd639ca58b73e953a87875c0029bf16; Apache-2.0 (see LICENSE-OZMST-APACHE-2.0). */
#ifndef OZMST286_ALG1_H
#define OZMST286_ALG1_H
#include <openssl/bn.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Experimental integer-only API. Domain owns copies. Structural checks do not
 * certify prime parameters, exact subgroup order, strength or production OIDs.
 * Arithmetic is variable-time. No nonce-hash serialization is selected. */
typedef struct ozmst286_alg1_domain_st OZMST286_ALG1_DOMAIN;
typedef int (*OZMST286_ALG1_INTEGER_HASH)(BIGNUM *result,
    const BIGNUM *unreduced_integer, void *argument);
OZMST286_ALG1_DOMAIN *ozmst286_alg1_domain_new(const BIGNUM *p,
    const BIGNUM *q, const BIGNUM *parameter, const BIGNUM *generator);
void ozmst286_alg1_domain_free(OZMST286_ALG1_DOMAIN *domain);
int ozmst286_alg1_public_key(const OZMST286_ALG1_DOMAIN *domain,
    const BIGNUM *x, const BIGNUM *u, BIGNUM *y, BIGNUM *z);
int ozmst286_alg1_check_public(const OZMST286_ALG1_DOMAIN *domain,
    const BIGNUM *y, const BIGNUM *z);
/* Return 1 on success, -1 when this nonce needs retry, 0 on invalid input/error.
 * control and session must both be NULL (no session) or both non-NULL.
 * Writable outputs must be distinct and must not alias any input. Output-argument
 * rejection (NULL/aliased outputs) leaves all objects untouched; other failures
 * clear writable outputs. */
int ozmst286_alg1_sign_nonce(const OZMST286_ALG1_DOMAIN *domain,
    const BIGNUM *digest, const BIGNUM *x, const BIGNUM *u, const BIGNUM *nonce,
    const BIGNUM *control, BIGNUM *r, BIGNUM *s, BIGNUM *session);
/* Full integer hash/retry flow, with explicit finite attempt bound.
 * hash returns 1 and a nonnegative <=256-bit integer; no byte profile implied. */
int ozmst286_alg1_sign(const OZMST286_ALG1_DOMAIN *domain,
    const BIGNUM *digest, const BIGNUM *x, const BIGNUM *u,
    OZMST286_ALG1_INTEGER_HASH hash, void *argument, unsigned int max_attempts,
    const BIGNUM *control, BIGNUM *r, BIGNUM *s, BIGNUM *session);
int ozmst286_alg1_verify(const OZMST286_ALG1_DOMAIN *domain,
    const BIGNUM *digest, const BIGNUM *y, const BIGNUM *z,
    const BIGNUM *r, const BIGNUM *s, const BIGNUM *control,
    const BIGNUM *session);
#ifdef __cplusplus
}
#endif
#endif
