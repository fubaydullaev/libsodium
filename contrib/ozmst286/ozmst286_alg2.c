/* Public independent Ozmst provider source, c2d07799ddd639ca58b73e953a87875c0029bf16; Apache-2.0 (see LICENSE-OZMST-APACHE-2.0). */
#include "ozmst286_alg2.h"

static int digest_scalar(BIGNUM *value, const BIGNUM *e, const BIGNUM *order,
                         BN_CTX *ctx)
{
    if (BN_is_negative(e) || !BN_nnmod(value, e, order, ctx))
        return 0;
    if (BN_is_zero(value))
        return BN_one(value);
    return 1;
}

int ozmst286_alg2_sign_ex(const EC_GROUP *group, const BIGNUM *private_key,
                          const BIGNUM *e, BIGNUM *r, BIGNUM *s,
                          OSSL_LIB_CTX *libctx)
{
    BN_CTX *ctx = NULL;
    BIGNUM *order = NULL, *k = NULL, *scalar = NULL, *x = NULL, *tmp = NULL;
    EC_POINT *point = NULL;
    int i, ok = 0;

    if (group == NULL || private_key == NULL || e == NULL
        || r == NULL || s == NULL || r == s
        || r == private_key || s == private_key || r == e || s == e)
        return 0;
    BN_zero(r);
    BN_zero(s);
    ctx = BN_CTX_secure_new_ex(libctx);
    order = BN_new();
    k = BN_secure_new();
    scalar = BN_new();
    x = BN_new();
    tmp = BN_secure_new();
    point = EC_POINT_new(group);
    if (ctx == NULL || order == NULL || k == NULL || scalar == NULL
        || x == NULL || tmp == NULL || point == NULL
        || !EC_GROUP_get_order(group, order, ctx)
        || BN_is_zero(order) || BN_is_one(order) || BN_is_negative(order)
        || BN_is_zero(private_key) || BN_is_negative(private_key)
        || BN_cmp(private_key, order) >= 0
        || !digest_scalar(scalar, e, order, ctx))
        goto done;

    for (i = 0; i < 128; ++i) {
        if (!BN_priv_rand_range_ex(k, order, 0, ctx))
            goto done;
        if (BN_is_zero(k))
            continue;
        if (!EC_POINT_mul(group, point, k, NULL, NULL, ctx)
            || !EC_POINT_get_affine_coordinates(group, point, x, NULL, ctx)
            || !BN_nnmod(r, x, order, ctx))
            goto done;
        if (BN_is_zero(r))
            continue;
        if (!BN_mod_mul(tmp, r, private_key, order, ctx)
            || !BN_mod_mul(s, k, scalar, order, ctx)
            || !BN_mod_add(s, s, tmp, order, ctx))
            goto done;
        if (!BN_is_zero(s)) {
            ok = 1;
            break;
        }
    }

done:
    if (!ok) {
        BN_zero(r);
        BN_zero(s);
    }
    EC_POINT_free(point);
    BN_free(order);
    BN_clear_free(k);
    BN_free(scalar);
    BN_free(x);
    BN_clear_free(tmp);
    BN_CTX_free(ctx);
    return ok;
}

/* Preserve the standalone core API's current-thread default context. */
int ozmst286_alg2_sign(const EC_GROUP *group, const BIGNUM *private_key,
                       const BIGNUM *e, BIGNUM *r, BIGNUM *s)
{
    return ozmst286_alg2_sign_ex(group, private_key, e, r, s, NULL);
}

int ozmst286_alg2_verify(const EC_GROUP *group, const EC_POINT *public_key,
                         const BIGNUM *e, const BIGNUM *r, const BIGNUM *s)
{
    BN_CTX *ctx = NULL;
    BIGNUM *order = NULL, *scalar = NULL, *inverse = NULL;
    BIGNUM *z1 = NULL, *z2 = NULL, *x = NULL;
    EC_POINT *point = NULL, *subgroup = NULL;
    int ok = 0;

    if (group == NULL || public_key == NULL || e == NULL
        || r == NULL || s == NULL || r == s)
        return 0;
    ctx = BN_CTX_new();
    order = BN_new();
    scalar = BN_new();
    inverse = BN_new();
    z1 = BN_new();
    z2 = BN_new();
    x = BN_new();
    point = EC_POINT_new(group);
    subgroup = EC_POINT_new(group);
    if (ctx == NULL || order == NULL || scalar == NULL || inverse == NULL
        || z1 == NULL || z2 == NULL || x == NULL
        || point == NULL || subgroup == NULL
        || !EC_GROUP_get_order(group, order, ctx)
        || BN_is_zero(order) || BN_is_one(order) || BN_is_negative(order)
        || BN_is_zero(r) || BN_is_negative(r) || BN_cmp(r, order) >= 0
        || BN_is_zero(s) || BN_is_negative(s) || BN_cmp(s, order) >= 0
        || EC_POINT_is_at_infinity(group, public_key) != 0
        || EC_POINT_is_on_curve(group, public_key, ctx) != 1
        || !EC_POINT_mul(group, subgroup, NULL, public_key, order, ctx)
        || EC_POINT_is_at_infinity(group, subgroup) != 1
        || !digest_scalar(scalar, e, order, ctx)
        || BN_mod_inverse(inverse, scalar, order, ctx) == NULL
        || !BN_mod_mul(z1, s, inverse, order, ctx)
        || !BN_mod_mul(z2, r, inverse, order, ctx)
        || !BN_sub(z2, order, z2)
        || !EC_POINT_mul(group, point, z1, public_key, z2, ctx)
        || EC_POINT_is_at_infinity(group, point) != 0
        || !EC_POINT_get_affine_coordinates(group, point, x, NULL, ctx)
        || !BN_nnmod(x, x, order, ctx))
        goto done;
    ok = BN_cmp(x, r) == 0;

done:
    EC_POINT_free(point);
    EC_POINT_free(subgroup);
    BN_free(order);
    BN_free(scalar);
    BN_free(inverse);
    BN_free(z1);
    BN_free(z2);
    BN_free(x);
    BN_CTX_free(ctx);
    return ok;
}
