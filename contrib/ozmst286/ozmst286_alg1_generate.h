/* Public independent Ozmst provider source, c2d07799ddd639ca58b73e953a87875c0029bf16; Apache-2.0 (see LICENSE-OZMST-APACHE-2.0). */
#ifndef OZMST286_ALG1_GENERATE_H
#define OZMST286_ALG1_GENERATE_H
#include <stddef.h>
#include <openssl/bn.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Numerical prototype only: no hardware/hash/PKI profile or security approval. */
#define OZMST286_ALG1_MODULE_SOFTWARE 1
#define OZMST286_ALG1_MODULE_SPECIAL_HARDWARE 2
typedef struct {
    int p_bits, q_bits, module_policy;
    unsigned int max_candidates, max_modulus_candidates, max_random_draws;
} OZMST286_ALG1_GENERATION_CONFIG;
typedef enum {
    OZMST286_ALG1_GEN_SUCCESS=0, OZMST286_ALG1_GEN_INVALID_CONFIG=1,
    OZMST286_ALG1_GEN_RANDOM_ERROR=2, OZMST286_ALG1_GEN_LIMIT=3,
    OZMST286_ALG1_GEN_CANCELLED=4, OZMST286_ALG1_GEN_INTERNAL_ERROR=5
} OZMST286_ALG1_GENERATION_STATUS;
typedef int (*OZMST286_ALG1_RANDOM_BYTES)(unsigned char *bytes,size_t length,void *argument);
typedef int (*OZMST286_ALG1_GENERATION_PROGRESS)(unsigned int candidates,unsigned int random_draws,void *argument);
/* Owns every BIGNUM; h/R/g provenance may be sensitive. Clear-free with the API.
 * Arithmetic is variable-time; secure-requested allocation is not certification. */
typedef struct {
    BIGNUM *p,*q,*parameter,*generator,*h,*cofactor;
    unsigned int candidates,random_draws;
    int module_policy;
} OZMST286_ALG1_GENERATED;
int ozmst286_alg1_generation_config_valid(const OZMST286_ALG1_GENERATION_CONFIG *config);
/* Explicit byte RNG must return exactly 1 on success, all other results fail.
 * Progress can be NULL; a result other than 1 cancels. There is no implicit RNG.
 * Returns a newly owned complete result, or NULL; status is optional writable
 * storage and must not alias inputs. No partial result is returned on failure. */
OZMST286_ALG1_GENERATED *ozmst286_alg1_generate(const OZMST286_ALG1_GENERATION_CONFIG *config,
    OZMST286_ALG1_RANDOM_BYTES random_bytes,void *random_argument,
    OZMST286_ALG1_GENERATION_PROGRESS progress,void *progress_argument,
    OZMST286_ALG1_GENERATION_STATUS *status);
void ozmst286_alg1_generated_free(OZMST286_ALG1_GENERATED *result);
#ifdef __cplusplus
}
#endif
#endif
