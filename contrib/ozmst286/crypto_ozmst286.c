/* Experimental fixed-width API over the reviewed Ozmst 286 arithmetic. */
#include <string.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include "crypto_ozmst286.h"
#include "ozmst286_alg1.h"
#include "ozmst286_alg1_generate.h"
#include "ozmst286_alg2.h"

struct sodium_ozmst286_alg1_domain {
    OZMST286_ALG1_DOMAIN *core;
    BIGNUM *order;
    size_t width;
};

struct sodium_ozmst286_alg2_domain {
    EC_GROUP *group;
};

static BIGNUM *
read_int(const unsigned char *bytes, size_t len, int secret)
{
    BIGNUM *n;
    if (!bytes || len == 0 || len > 512) return NULL;
    n = secret ? BN_secure_new() : BN_new();
    if (!n || !BN_bin2bn(bytes,(int)len,n)) {
        BN_clear_free(n);
        return NULL;
    }
    if (secret) BN_set_flags(n, BN_FLG_CONSTTIME);
    return n;
}

static int
write_int(const BIGNUM *n, unsigned char *out, size_t len)
{
    return n && !BN_is_negative(n) &&
           BN_bn2binpad(n,out,(int)len)==(int)len;
}

sodium_ozmst286_alg1_domain *
crypto_ozmst286_alg1_domain_new(const unsigned char *p, size_t width,
    const unsigned char q[32], const unsigned char par[32],
    const unsigned char *generator)
{
    BIGNUM *bp=read_int(p,width,0), *bq=read_int(q,32,0);
    BIGNUM *br=read_int(par,32,1), *bg=read_int(generator,width,1);
    sodium_ozmst286_alg1_domain *d=NULL;
    if (bp && bq && br && bg) {
        d=OPENSSL_zalloc(sizeof *d);
        if (d) {
            d->core=ozmst286_alg1_domain_new(bp,bq,br,bg);
            d->width=width;
            d->order=BN_dup(bq);
            if (!d->core || !d->order) {
                ozmst286_alg1_domain_free(d->core);
                BN_clear_free(d->order);
                OPENSSL_free(d);
                d=NULL;
            }
        }
    }
    BN_clear_free(bp); BN_clear_free(bq); BN_clear_free(br); BN_clear_free(bg);
    return d;
}

void
crypto_ozmst286_alg1_domain_free(sodium_ozmst286_alg1_domain *d)
{
    if (d) {
        ozmst286_alg1_domain_free(d->core);
        BN_clear_free(d->order);
        OPENSSL_clear_free(d,sizeof *d);
    }
}

int
crypto_ozmst286_alg1_public(const sodium_ozmst286_alg1_domain *d,
    const unsigned char x[32], const unsigned char u[32],
    unsigned char *pub, size_t pub_len)
{
    BIGNUM *xx=NULL,*uu=NULL,*y=NULL,*z=NULL;
    int ok=0;
    if (!d || !pub || pub_len!=2*d->width) return 0;
    xx=read_int(x,32,1); uu=read_int(u,32,1);
    y=BN_new(); z=BN_new();
    if (xx && uu && y && z &&
        ozmst286_alg1_public_key(d->core,xx,uu,y,z) &&
        write_int(y,pub,d->width) && write_int(z,pub+d->width,d->width))
        ok=1;
    if (!ok) OPENSSL_cleanse(pub,pub_len);
    BN_clear_free(xx); BN_clear_free(uu); BN_clear_free(y); BN_clear_free(z);
    return ok;
}

static int
sample_private(const BIGNUM *order, unsigned char out[32], int exclude_one)
{
    BN_CTX *ctx=BN_CTX_secure_new();
    BIGNUM *candidate=BN_secure_new();
    unsigned int i;
    int ok=0;
    if (ctx && candidate && order && BN_num_bits(order)<=256 &&
        BN_cmp(order,BN_value_one())>0) {
        for (i=0;i<128;++i) {
            if (!BN_priv_rand_range_ex(candidate,order,0,ctx)) break;
            if (!BN_is_zero(candidate) && (!exclude_one || !BN_is_one(candidate))) {
                ok=write_int(candidate,out,32);
                break;
            }
        }
    }
    if (!ok) OPENSSL_cleanse(out,32);
    BN_clear_free(candidate);
    BN_CTX_free(ctx);
    return ok;
}

int
crypto_ozmst286_alg1_keypair(const sodium_ozmst286_alg1_domain *d,
    unsigned char priv[64], unsigned char *pub, size_t pub_len)
{
    if (!d || !priv || !pub || pub_len!=2*d->width) return 0;
    if (sample_private(d->order,priv,1) &&
        sample_private(d->order,priv+32,0) &&
        crypto_ozmst286_alg1_public(d,priv,priv+32,pub,pub_len)) return 1;
    OPENSSL_cleanse(priv,64);
    OPENSSL_cleanse(pub,pub_len);
    return 0;
}

typedef struct {
    crypto_ozmst286_hash callback;
    void *argument;
} hash_adapter;

static int
hash_integer(BIGNUM *out, const BIGNUM *value, void *arg)
{
    hash_adapter *a=arg;
    unsigned char input[544], digest[32];
    int n=BN_num_bytes(value), ok=0;
    if (n<0 || n>(int)sizeof input) return 0;
    if (n==0) { input[0]=0; n=1; }
    else if (BN_bn2bin(value,input)!=n) return 0;
    if (a->callback(input,(size_t)n,digest,a->argument)==1 &&
        BN_bin2bn(digest,32,out)) ok=1;
    OPENSSL_cleanse(input,sizeof input); OPENSSL_cleanse(digest,sizeof digest);
    return ok;
}

static int
alg1_sign(const sodium_ozmst286_alg1_domain *d, const unsigned char *digest,
    const unsigned char *x, const unsigned char *u, const unsigned char *nonce,
    crypto_ozmst286_hash hash, void *arg, unsigned int attempts,
    const unsigned char *control, unsigned char *signature, size_t siglen,
    unsigned char *session, size_t session_len)
{
    BIGNUM *m=NULL,*xx=NULL,*uu=NULL,*k=NULL,*c=NULL,*r=NULL,*s=NULL,*ss=NULL;
    hash_adapter adapter={hash,arg};
    int rc=0;
    if (!d || !signature || siglen!=d->width+32 ||
        ((control==NULL)!=(session==NULL)) ||
        session_len!=(session?d->width:0)) return 0;
    m=read_int(digest,32,0); xx=read_int(x,32,1); uu=read_int(u,32,1);
    r=BN_new(); s=BN_new();
    if (control) { c=read_int(control,32,1); ss=BN_new(); }
    if (nonce) k=read_int(nonce,d->width,1);
    if (!m || !xx || !uu || !r || !s || (control && (!c || !ss))) goto done;
    if (nonce && k) rc=ozmst286_alg1_sign_nonce(d->core,m,xx,uu,k,c,r,s,ss);
    else if (!nonce && hash && attempts && attempts<=65536)
        rc=ozmst286_alg1_sign(d->core,m,xx,uu,hash_integer,&adapter,attempts,c,r,s,ss);
    if (rc==1 && (!write_int(r,signature,d->width) ||
        !write_int(s,signature+d->width,32) ||
        (session && !write_int(ss,session,d->width)))) rc=0;
done:
    if (rc!=1) {
        OPENSSL_cleanse(signature,siglen);
        if (session) OPENSSL_cleanse(session,session_len);
    }
    BN_clear_free(m); BN_clear_free(xx); BN_clear_free(uu); BN_clear_free(k);
    BN_clear_free(c); BN_clear_free(r); BN_clear_free(s); BN_clear_free(ss);
    return rc;
}

int
crypto_ozmst286_alg1_sign_nonce(const sodium_ozmst286_alg1_domain *d,
    const unsigned char digest[32], const unsigned char x[32],
    const unsigned char u[32], const unsigned char *nonce,
    const unsigned char *control, unsigned char *sig, size_t siglen,
    unsigned char *session, size_t session_len)
{
    return alg1_sign(d,digest,x,u,nonce,NULL,NULL,0,control,sig,siglen,session,session_len);
}

int
crypto_ozmst286_alg1_sign(const sodium_ozmst286_alg1_domain *d,
    const unsigned char digest[32], const unsigned char x[32],
    const unsigned char u[32], crypto_ozmst286_hash hash, void *arg,
    unsigned int attempts, const unsigned char *control, unsigned char *sig,
    size_t siglen, unsigned char *session, size_t session_len)
{
    return alg1_sign(d,digest,x,u,NULL,hash,arg,attempts,control,sig,siglen,session,session_len);
}

int
crypto_ozmst286_alg1_verify(const sodium_ozmst286_alg1_domain *d,
    const unsigned char digest[32], const unsigned char *pub, size_t publen,
    const unsigned char *sig, size_t siglen, const unsigned char *control,
    const unsigned char *session, size_t session_len)
{
    BIGNUM *m=NULL,*y=NULL,*z=NULL,*r=NULL,*s=NULL,*c=NULL,*ss=NULL;
    int ok=0;
    if (!d || !pub || publen!=2*d->width || !sig || siglen!=d->width+32 ||
        ((control==NULL)!=(session==NULL)) || session_len!=(session?d->width:0))
        return 0;
    m=read_int(digest,32,0); y=read_int(pub,d->width,0);
    z=read_int(pub+d->width,d->width,0); r=read_int(sig,d->width,0);
    s=read_int(sig+d->width,32,0);
    if (control) { c=read_int(control,32,1); ss=read_int(session,d->width,0); }
    if (m && y && z && r && s && (!control || (c && ss)))
        ok=ozmst286_alg1_verify(d->core,m,y,z,r,s,c,ss);
    BN_clear_free(m); BN_clear_free(y); BN_clear_free(z); BN_clear_free(r);
    BN_clear_free(s); BN_clear_free(c); BN_clear_free(ss);
    return ok;
}

int
crypto_ozmst286_alg1_generate(int pb,int qb,int module,
    unsigned int max_candidates,unsigned int max_modulus,unsigned int max_draws,
    crypto_ozmst286_rng rng,void *rng_arg,crypto_ozmst286_progress progress,
    void *progress_arg,unsigned char *out,size_t outlen,
    unsigned int *candidates,unsigned int *draws)
{
    OZMST286_ALG1_GENERATION_CONFIG cfg={pb,qb,module,max_candidates,max_modulus,max_draws};
    OZMST286_ALG1_GENERATION_STATUS status=OZMST286_ALG1_GEN_INVALID_CONFIG;
    OZMST286_ALG1_GENERATED *g=NULL;
    size_t w;
    if (candidates) *candidates=0;
    if (draws) *draws=0;
    if (!ozmst286_alg1_generation_config_valid(&cfg)) return (int)status;
    w=(size_t)(pb+7)/8;
    if (!out || outlen!=4*w+64 || !rng) return (int)status;
    g=ozmst286_alg1_generate(&cfg,rng,rng_arg,progress,progress_arg,&status);
    if (g) {
        if (!write_int(g->p,out,w) || !write_int(g->q,out+w,32) ||
            !write_int(g->parameter,out+w+32,32) ||
            !write_int(g->generator,out+w+64,w) ||
            !write_int(g->h,out+2*w+64,w) || !write_int(g->cofactor,out+3*w+64,w))
            status=OZMST286_ALG1_GEN_INTERNAL_ERROR;
        else {
            if (candidates) *candidates=g->candidates;
            if (draws) *draws=g->random_draws;
        }
    }
    if (status!=OZMST286_ALG1_GEN_SUCCESS) OPENSSL_cleanse(out,outlen);
    ozmst286_alg1_generated_free(g);
    return (int)status;
}

sodium_ozmst286_alg2_domain *
crypto_ozmst286_alg2_domain_new(const unsigned char p[32],
    const unsigned char a[32],const unsigned char b[32],const unsigned char q[32],
    unsigned int h,const unsigned char gx[32],const unsigned char gy[32])
{
    BN_CTX *ctx=BN_CTX_new();
    BIGNUM *bp=read_int(p,32,0), *ba=read_int(a,32,0), *bb=read_int(b,32,0);
    BIGNUM *bq=read_int(q,32,0), *x=read_int(gx,32,0), *y=read_int(gy,32,0);
    BIGNUM *cofactor=BN_new(),*cardinality=BN_new(),*delta=BN_new(),*bound=BN_new();
    BIGNUM *power=BN_new(), *base=BN_new();
    EC_GROUP *group=NULL;
    EC_POINT *g=NULL;
    sodium_ozmst286_alg2_domain *d=NULL;
    unsigned int i;
    if (!ctx || !bp || !ba || !bb || !bq || !x || !y || !cofactor ||
        !cardinality || !delta || !bound || !power || !base ||
        h<1 || h>4 || BN_num_bits(bp)!=256 || BN_num_bits(bq)<255 ||
        BN_is_zero(ba) || BN_is_zero(bb) || BN_cmp(ba,bp)>=0 || BN_cmp(bb,bp)>=0 ||
        BN_cmp(x,bp)>=0 || BN_cmp(y,bp)>=0 || BN_check_prime(bp,ctx,NULL)!=1 ||
        BN_check_prime(bq,ctx,NULL)!=1 || !BN_set_word(cofactor,h)) goto done;
    /* Same Hasse, anomalous/special-j and embedding checks as the public provider. */
    if (!BN_mul(cardinality,bq,cofactor,ctx) || BN_cmp(cardinality,bp)==0 ||
        !BN_copy(delta,bp) || !BN_add_word(delta,1) ||
        !BN_sub(delta,delta,cardinality) || !BN_sqr(delta,delta,ctx) ||
        !BN_lshift(bound,bp,2) || BN_cmp(delta,bound)>0 ||
        !BN_nnmod(base,bp,bq,ctx) || !BN_one(power)) goto done;
    for (i=1;i<=31;++i)
        if (!BN_mod_mul(power,power,base,bq,ctx) || BN_is_one(power)) goto done;
    group=EC_GROUP_new_curve_GFp(bp,ba,bb,ctx);
    if (!group || !(g=EC_POINT_new(group)) ||
        !EC_POINT_set_affine_coordinates(group,g,x,y,ctx) ||
        !EC_GROUP_set_generator(group,g,bq,cofactor) || EC_GROUP_check(group,ctx)!=1)
        goto done;
    d=OPENSSL_zalloc(sizeof *d);
    if (d) { d->group=group; group=NULL; }
done:
    EC_POINT_free(g); EC_GROUP_free(group); BN_CTX_free(ctx);
    BN_free(bp); BN_free(ba); BN_free(bb); BN_free(bq); BN_free(x); BN_free(y);
    BN_free(cofactor); BN_free(cardinality); BN_free(delta); BN_free(bound);
    BN_free(power); BN_free(base);
    return d;
}

void
crypto_ozmst286_alg2_domain_free(sodium_ozmst286_alg2_domain *d)
{
    if (d) { EC_GROUP_free(d->group); OPENSSL_free(d); }
}

int
crypto_ozmst286_alg2_public(const sodium_ozmst286_alg2_domain *d,
    const unsigned char priv[32],unsigned char pub[64])
{
    BN_CTX *ctx=NULL; BIGNUM *k=NULL,*x=NULL,*y=NULL; EC_POINT *point=NULL;
    int ok=0;
    if (!d || !pub) return 0;
    ctx=BN_CTX_secure_new(); k=read_int(priv,32,1);
    x=BN_new(); y=BN_new(); point=EC_POINT_new(d->group);
    if (ctx && k && x && y && point && !BN_is_zero(k) &&
        BN_cmp(k,EC_GROUP_get0_order(d->group))<0 &&
        EC_POINT_mul(d->group,point,k,NULL,NULL,ctx) &&
        EC_POINT_get_affine_coordinates(d->group,point,x,y,ctx) &&
        write_int(x,pub,32) && write_int(y,pub+32,32)) ok=1;
    if (!ok) OPENSSL_cleanse(pub,64);
    BN_CTX_free(ctx); BN_clear_free(k); BN_free(x); BN_free(y); EC_POINT_clear_free(point);
    return ok;
}

int
crypto_ozmst286_alg2_keypair(const sodium_ozmst286_alg2_domain *d,
    unsigned char priv[32], unsigned char pub[64])
{
    if (!d || !priv || !pub) return 0;
    if (sample_private(EC_GROUP_get0_order(d->group),priv,0) &&
        crypto_ozmst286_alg2_public(d,priv,pub)) return 1;
    OPENSSL_cleanse(priv,32);
    OPENSSL_cleanse(pub,64);
    return 0;
}

int
crypto_ozmst286_alg2_sign(const sodium_ozmst286_alg2_domain *d,
    const unsigned char digest[32],const unsigned char priv[32],unsigned char sig[64])
{
    BIGNUM *k=NULL,*e=NULL,*r=NULL,*s=NULL;
    int ok=0;
    if (!d || !sig) return 0;
    k=read_int(priv,32,1); e=read_int(digest,32,0); r=BN_new(); s=BN_new();
    if (k && e && r && s && ozmst286_alg2_sign(d->group,k,e,r,s) &&
        write_int(r,sig,32) && write_int(s,sig+32,32)) ok=1;
    if (!ok) OPENSSL_cleanse(sig,64);
    BN_clear_free(k); BN_clear_free(e); BN_clear_free(r); BN_clear_free(s);
    return ok;
}

int
crypto_ozmst286_alg2_verify(const sodium_ozmst286_alg2_domain *d,
    const unsigned char digest[32],const unsigned char pub[64],const unsigned char sig[64])
{
    BN_CTX *ctx=NULL; BIGNUM *x=NULL,*y=NULL,*e=NULL,*r=NULL,*s=NULL;
    EC_POINT *point=NULL;
    int ok=0;
    if (!d || !pub || !sig) return 0;
    ctx=BN_CTX_new(); x=read_int(pub,32,0); y=read_int(pub+32,32,0);
    e=read_int(digest,32,0); r=read_int(sig,32,0); s=read_int(sig+32,32,0);
    point=EC_POINT_new(d->group);
    if (ctx && x && y && e && r && s && point &&
        BN_cmp(x,EC_GROUP_get0_field(d->group))<0 &&
        BN_cmp(y,EC_GROUP_get0_field(d->group))<0 &&
        EC_POINT_set_affine_coordinates(d->group,point,x,y,ctx))
        ok=ozmst286_alg2_verify(d->group,point,e,r,s);
    BN_CTX_free(ctx); BN_free(x); BN_free(y); BN_free(e); BN_free(r); BN_free(s);
    EC_POINT_free(point);
    return ok;
}
