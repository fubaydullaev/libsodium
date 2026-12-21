/* Public independent Ozmst provider source, c2d07799ddd639ca58b73e953a87875c0029bf16; Apache-2.0 (see LICENSE-OZMST-APACHE-2.0). */
#include "ozmst286_alg1.h"
#include <openssl/crypto.h>

struct ozmst286_alg1_domain_st {
    BIGNUM *p, *q, *parameter, *generator;
};

static int positive_below(const BIGNUM *value, const BIGNUM *upper)
{
    return value != NULL && !BN_is_negative(value) && !BN_is_zero(value)
        && BN_cmp(value, upper) < 0;
}

static int multiply(BIGNUM *out, const BIGNUM *a, const BIGNUM *b,
    const BIGNUM *par, const BIGNUM *p, BN_CTX *ctx)
{
    BIGNUM *tmp;
    int ok = 0;
    BN_CTX_start(ctx);
    tmp = BN_CTX_get(ctx);
    if (tmp != NULL && BN_mod_mul(tmp, a, par, p, ctx)
        && BN_add_word(tmp, 1) && BN_mod_mul(tmp, tmp, b, p, ctx)
        && BN_mod_add(out, a, tmp, p, ctx))
        ok = 1;
    BN_CTX_end(ctx);
    return ok;
}

static int power(BIGNUM *out, const BIGNUM *a, const BIGNUM *exponent,
    const BIGNUM *par, const BIGNUM *p, BN_CTX *ctx)
{
    BIGNUM *base, *e, *inverse;
    int ok = 0;
    BN_CTX_start(ctx);
    base = BN_CTX_get(ctx);
    e = BN_CTX_get(ctx);
    inverse = BN_CTX_get(ctx);
    if (inverse == NULL || !BN_mod_mul(base, par, a, p, ctx)
        || !BN_add_word(base, 1) || !BN_nnmod(base, base, p, ctx)
        || BN_copy(e, exponent) == NULL)
        goto done;
    if (BN_is_negative(e)) {
        BN_set_negative(e, 0);
        if (BN_mod_inverse(base, base, p, ctx) == NULL)
            goto done;
    }
    if (!BN_mod_exp(base, base, e, p, ctx) || !BN_sub_word(base, 1)
        || BN_mod_inverse(inverse, par, p, ctx) == NULL
        || !BN_mod_mul(out, base, inverse, p, ctx))
        goto done;
    ok = 1;
done:
    BN_CTX_end(ctx);
    return ok;
}

static int member(const OZMST286_ALG1_DOMAIN *d, const BIGNUM *a,
    const BIGNUM *par, BN_CTX *ctx)
{
    BIGNUM *tmp;
    int ok = 0;
    if (!positive_below(a, d->p))
        return 0;
    BN_CTX_start(ctx);
    tmp = BN_CTX_get(ctx);
    if (tmp != NULL && power(tmp, a, d->q, par, d->p, ctx) && BN_is_zero(tmp))
        ok = 1;
    BN_CTX_end(ctx);
    return ok;
}

int ozmst286_alg1_check_public(const OZMST286_ALG1_DOMAIN *d,
    const BIGNUM *y, const BIGNUM *z)
{
    BN_CTX *ctx;
    int ok;
    if (d == NULL)
        return 0;
    ctx = BN_CTX_secure_new();
    if (ctx == NULL)
        return 0;
    ok = member(d, y, d->parameter, ctx) && member(d, z, d->parameter, ctx);
    BN_CTX_free(ctx);
    return ok;
}

void ozmst286_alg1_domain_free(OZMST286_ALG1_DOMAIN *d)
{
    if (d == NULL)
        return;
    BN_free(d->p);
    BN_free(d->q);
    BN_clear_free(d->parameter);
    BN_clear_free(d->generator);
    OPENSSL_free(d);
}

OZMST286_ALG1_DOMAIN *ozmst286_alg1_domain_new(const BIGNUM *p,
    const BIGNUM *q, const BIGNUM *par, const BIGNUM *g)
{
    OZMST286_ALG1_DOMAIN *d = NULL;
    BN_CTX *ctx = NULL;
    BIGNUM *tmp;
    int ok = 0;
    if (p == NULL || q == NULL || BN_is_negative(p) || BN_num_bits(p) < 3
        || BN_is_negative(q) || BN_cmp(q, BN_value_one()) <= 0
        || BN_is_word(q, 2) || BN_cmp(q, p) >= 0
        || !positive_below(par, q) || !positive_below(g, p))
        return NULL;
    /* Domain construction also processes potentially secret R and g. */
    ctx = BN_CTX_secure_new();
    d = OPENSSL_zalloc(sizeof(*d));
    if (ctx == NULL || d == NULL)
        goto done;
    d->p = BN_dup(p);
    d->q = BN_dup(q);
    /* R and g may be secret in source-defined modes. */
    d->parameter = BN_secure_new();
    d->generator = BN_secure_new();
    BN_CTX_start(ctx);
    tmp = BN_CTX_get(ctx);
    if (d->p != NULL && d->q != NULL && d->parameter != NULL
        && d->generator != NULL && BN_copy(d->parameter, par) != NULL
        && BN_copy(d->generator, g) != NULL && tmp != NULL && BN_copy(tmp, p) != NULL
        && BN_sub_word(tmp, 1) && BN_nnmod(tmp, tmp, q, ctx) && BN_is_zero(tmp)
        && power(tmp, g, q, par, p, ctx) && BN_is_zero(tmp))
        ok = 1;
    BN_CTX_end(ctx);
done:
    BN_CTX_free(ctx);
    if (!ok) {
        ozmst286_alg1_domain_free(d);
        d = NULL;
    }
    return d;
}

static int private_valid(const OZMST286_ALG1_DOMAIN *d,
    const BIGNUM *x, const BIGNUM *u)
{
    return d != NULL && positive_below(x, d->q) && !BN_is_one(x)
        && positive_below(u, d->q);
}

static int digest_valid(const OZMST286_ALG1_DOMAIN *d, const BIGNUM *digest)
{
    return d != NULL && digest != NULL && !BN_is_negative(digest)
        && BN_num_bits(digest) <= 256 && BN_cmp(digest, d->p) < 0;
}

static int outputs_valid(BIGNUM *r, BIGNUM *s, BIGNUM *session,
    const BIGNUM *a, const BIGNUM *b, const BIGNUM *c,
    const BIGNUM *e, const BIGNUM *f)
{
    BIGNUM *out[3];
    const BIGNUM *in[5];
    int i, j;
    out[0] = r; out[1] = s; out[2] = session;
    in[0] = a; in[1] = b; in[2] = c; in[3] = e; in[4] = f;
    if (r == NULL || s == NULL || r == s || (session != NULL && (r == session || s == session)))
        return 0;
    for (i = 0; i < 3; ++i)
        for (j = 0; j < 5; ++j)
            if (out[i] != NULL && out[i] == in[j])
                return 0;
    return 1;
}

static void clear_outputs(BIGNUM *r, BIGNUM *s, BIGNUM *session)
{
    BN_clear(r);
    BN_clear(s);
    if (session != NULL)
        BN_clear(session);
}

int ozmst286_alg1_public_key(const OZMST286_ALG1_DOMAIN *d,
    const BIGNUM *x, const BIGNUM *u, BIGNUM *y, BIGNUM *z)
{
    BN_CTX *ctx;
    BIGNUM *yy, *zz;
    int ok = 0;
    if (!outputs_valid(y, z, NULL, x, u, NULL, NULL, NULL))
        return 0;
    clear_outputs(y, z, NULL);
    if (!private_valid(d, x, u))
        return 0;
    ctx = BN_CTX_secure_new();
    if (ctx == NULL)
        return 0;
    BN_CTX_start(ctx);
    yy = BN_CTX_get(ctx); zz = BN_CTX_get(ctx);
    if (zz != NULL && power(yy, d->generator, x, d->parameter, d->p, ctx)
        && power(zz, d->generator, u, d->parameter, d->p, ctx)
        && BN_copy(y, yy) != NULL && BN_copy(z, zz) != NULL)
        ok = 1;
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    if (!ok)
        clear_outputs(y, z, NULL);
    return ok;
}

/* Internal candidate includes k=0 after a modulo-p retry wrap. */
static int candidate(const OZMST286_ALG1_DOMAIN *d, const BIGNUM *m,
    const BIGNUM *x, const BIGNUM *u, const BIGNUM *k, const BIGNUM *control,
    BIGNUM *r, BIGNUM *s, BIGNUM *session, BN_CTX *ctx)
{
    BIGNUM *t, *rr, *ss, *s1, *r1, *x1, *par, *inverse, *tmp, *y1;
    int result = 0;
    BN_CTX_start(ctx);
    t = BN_CTX_get(ctx); rr = BN_CTX_get(ctx); ss = BN_CTX_get(ctx);
    s1 = BN_CTX_get(ctx); r1 = BN_CTX_get(ctx); x1 = BN_CTX_get(ctx);
    par = BN_CTX_get(ctx); inverse = BN_CTX_get(ctx); tmp = BN_CTX_get(ctx);
    y1 = BN_CTX_get(ctx);
    if (y1 == NULL || BN_copy(tmp, k) == NULL)
        goto done;
    BN_set_negative(tmp, !BN_is_zero(tmp));
    if (!power(t, d->generator, tmp, d->parameter, d->p, ctx)
        || !multiply(rr, m, t, d->parameter, d->p, ctx)
        || !BN_nnmod(tmp, rr, d->q, ctx)
        || !BN_mod_mul(s1, rr, x, d->q, ctx)
        || !BN_mod_sub(s1, k, s1, d->q, ctx))
        goto done;
    if (BN_is_zero(tmp) || BN_is_zero(s1)) {
        result = -1;
        goto done;
    }
    if (BN_mod_inverse(inverse, u, d->q, ctx) == NULL
        || !BN_mod_mul(ss, s1, inverse, d->q, ctx))
        goto done;
    if (control != NULL) {
        if (!BN_mul(par, d->parameter, control, ctx)
            || BN_copy(tmp, par) == NULL || !BN_add_word(tmp, 1)
            || !BN_mod_mul(r1, tmp, rr, d->q, ctx)
            || !BN_mod_add(r1, r1, control, d->q, ctx))
            goto done;
        if (BN_is_zero(r1)) {
            result = -1;
            goto done;
        }
        if (!BN_mod_mul(x1, ss, u, d->q, ctx)
            || !BN_mod_mul(x1, x1, control, d->q, ctx)
            || !BN_mod_sub(x1, k, x1, d->q, ctx)
            || BN_mod_inverse(inverse, r1, d->q, ctx) == NULL
            || !BN_mod_mul(x1, x1, inverse, d->q, ctx))
            goto done;
        if (BN_is_zero(x1)) {
            result = -1;
            goto done;
        }
        if (BN_mod_inverse(inverse, control, d->p, ctx) == NULL
            || !BN_mod_mul(tmp, d->generator, inverse, d->p, ctx)
            || !power(y1, tmp, x1, par, d->p, ctx))
            goto done;
    }
    if (BN_copy(r, rr) != NULL && BN_copy(s, ss) != NULL
        && (session == NULL || BN_copy(session, y1) != NULL))
        result = 1;
done:
    BN_CTX_end(ctx);
    if (result != 1)
        clear_outputs(r, s, session);
    return result;
}

static int signing_inputs(const OZMST286_ALG1_DOMAIN *d, const BIGNUM *m,
    const BIGNUM *x, const BIGNUM *u, const BIGNUM *control, const BIGNUM *session)
{
    return private_valid(d, x, u) && digest_valid(d, m)
        && ((control == NULL && session == NULL)
            || (control != NULL && session != NULL && positive_below(control, d->q)));
}

int ozmst286_alg1_sign_nonce(const OZMST286_ALG1_DOMAIN *d,
    const BIGNUM *m, const BIGNUM *x, const BIGNUM *u, const BIGNUM *k,
    const BIGNUM *control, BIGNUM *r, BIGNUM *s, BIGNUM *session)
{
    BN_CTX *ctx;
    int result;
    if (!outputs_valid(r, s, session, m, x, u, k, control))
        return 0;
    clear_outputs(r, s, session);
    if (!signing_inputs(d, m, x, u, control, session) || !positive_below(k, d->p))
        return 0;
    ctx = BN_CTX_secure_new();
    if (ctx == NULL)
        return 0;
    result = candidate(d, m, x, u, k, control, r, s, session, ctx);
    BN_CTX_free(ctx);
    return result;
}

int ozmst286_alg1_sign(const OZMST286_ALG1_DOMAIN *d,
    const BIGNUM *m, const BIGNUM *x, const BIGNUM *u,
    OZMST286_ALG1_INTEGER_HASH hash, void *argument, unsigned int max_attempts,
    const BIGNUM *control, BIGNUM *r, BIGNUM *s, BIGNUM *session)
{
    BN_CTX *ctx;
    BIGNUM *k, *c, *value;
    unsigned int i;
    int result = 0, derive = 1;
    if (!outputs_valid(r, s, session, m, x, u, control, NULL))
        return 0;
    clear_outputs(r, s, session);
    if (!signing_inputs(d, m, x, u, control, session) || hash == NULL || max_attempts == 0)
        return 0;
    ctx = BN_CTX_secure_new();
    if (ctx == NULL)
        return 0;
    BN_CTX_start(ctx);
    k = BN_CTX_get(ctx); c = BN_CTX_get(ctx); value = BN_CTX_get(ctx);
    if (value == NULL || BN_copy(c, x) == NULL)
        goto done;
    for (i = 0; i < max_attempts; ++i) {
        if (derive) {
            if (!BN_mul(value, m, d->parameter, ctx) || !BN_add_word(value, 1)
                || !BN_mul(value, value, c, ctx) || !BN_add(value, value, m)
                || hash(k, value, argument) != 1 || BN_is_negative(k) || BN_num_bits(k) > 256)
                goto done;
            if (BN_is_zero(k)) {
                if (!BN_add_word(c, 2))
                    goto done;
                continue;
            }
            if (BN_cmp(k, d->p) >= 0)
                goto done;
            derive = 0;
        }
        result = candidate(d, m, x, u, k, control, r, s, session, ctx);
        if (result != -1)
            goto done;
        if (!BN_add_word(k, 1) || !BN_nnmod(k, k, d->p, ctx))
            goto done;
    }
done:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    if (result != 1) {
        result = 0;
        clear_outputs(r, s, session);
    }
    return result;
}

int ozmst286_alg1_verify(const OZMST286_ALG1_DOMAIN *d,
    const BIGNUM *m, const BIGNUM *y, const BIGNUM *z,
    const BIGNUM *r, const BIGNUM *s, const BIGNUM *control, const BIGNUM *session)
{
    BN_CTX *ctx;
    BIGNUM *rp, *z0, *y2, *z1, *value, *inverse, *par, *r1, *s1, *g3;
    int ok = 0;
    if (!digest_valid(d, m) || !positive_below(r, d->p) || !positive_below(s, d->q)
        || ((control == NULL) != (session == NULL))
        || (control != NULL && !positive_below(control, d->q)))
        return 0;
    ctx = BN_CTX_new();
    if (ctx == NULL)
        return 0;
    BN_CTX_start(ctx);
    rp = BN_CTX_get(ctx); z0 = BN_CTX_get(ctx); y2 = BN_CTX_get(ctx);
    z1 = BN_CTX_get(ctx); value = BN_CTX_get(ctx); inverse = BN_CTX_get(ctx);
    par = BN_CTX_get(ctx); r1 = BN_CTX_get(ctx); s1 = BN_CTX_get(ctx); g3 = BN_CTX_get(ctx);
    if (g3 == NULL || !BN_nnmod(rp, r, d->q, ctx) || BN_is_zero(rp)
        || !member(d, y, d->parameter, ctx) || !member(d, z, d->parameter, ctx)
        || !power(z0, z, s, d->parameter, d->p, ctx)
        || !power(y2, y, rp, d->parameter, d->p, ctx)
        || !multiply(z1, z0, y2, d->parameter, d->p, ctx)
        || !multiply(value, z1, r, d->parameter, d->p, ctx) || BN_cmp(value, m) != 0)
        goto done;
    if (control == NULL) {
        ok = 1;
        goto done;
    }
    if (!BN_mul(par, d->parameter, control, ctx) || !member(d, session, par, ctx)
        || BN_mod_inverse(inverse, control, d->p, ctx) == NULL
        || !BN_mod_mul(g3, z1, inverse, d->p, ctx)
        || !BN_mod_mul(s1, s, control, d->q, ctx)
        || BN_copy(value, par) == NULL || !BN_add_word(value, 1)
        || !BN_mod_mul(r1, rp, value, d->q, ctx)
        || !BN_mod_add(r1, r1, control, d->q, ctx)
        || !BN_mod_mul(value, z, inverse, d->p, ctx)
        || !power(z0, value, s1, par, d->p, ctx)
        || !power(y2, session, r1, par, d->p, ctx)
        || !multiply(value, z0, y2, par, d->p, ctx))
        goto done;
    ok = BN_cmp(g3, value) == 0;
done:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ok;
}
