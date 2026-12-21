/* Public independent Ozmst provider source, c2d07799ddd639ca58b73e953a87875c0029bf16; Apache-2.0 (see LICENSE-OZMST-APACHE-2.0). */
#ifndef OZMST286_ALG2_H
#define OZMST286_ALG2_H

#include <openssl/bn.h>
#include <openssl/ec.h>

/*
 * O'zMSt 286:2024 algorithm 2 on an explicit prime-field EC_GROUP.
 * The caller selects and validates the domain parameters and supplies
 * the integer e derived from the chosen message digest.
 * r and s must be distinct writable BIGNUM objects, separate from the
 * private key and digest. Output-argument rejection leaves every object
 * unchanged; other signing failures clear the two writable outputs.
 */
int ozmst286_alg2_sign(const EC_GROUP *group, const BIGNUM *private_key,
                       const BIGNUM *e, BIGNUM *r, BIGNUM *s);
/* Select the private RNG and secure arithmetic context explicitly. NULL uses
 * the current-thread default, matching ozmst286_alg2_sign. Failure/alias rules
 * above apply equally to this form. No fallback to another library context. */
int ozmst286_alg2_sign_ex(const EC_GROUP *group, const BIGNUM *private_key,
                          const BIGNUM *e, BIGNUM *r, BIGNUM *s,
                          OSSL_LIB_CTX *libctx);
int ozmst286_alg2_verify(const EC_GROUP *group, const EC_POINT *public_key,
                         const BIGNUM *e, const BIGNUM *r, const BIGNUM *s);

#endif
