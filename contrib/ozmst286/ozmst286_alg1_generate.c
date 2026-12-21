/* Public independent Ozmst provider source, c2d07799ddd639ca58b73e953a87875c0029bf16; Apache-2.0 (see LICENSE-OZMST-APACHE-2.0). */
/* Bounded source 1092:2009 numerical construction, not a prescribed sampling algorithm. */
#include <string.h>
#include <openssl/crypto.h>
#include "ozmst286_alg1_generate.h"
typedef struct {
    const OZMST286_ALG1_GENERATION_CONFIG *config;
    OZMST286_ALG1_RANDOM_BYTES random;
    OZMST286_ALG1_GENERATION_PROGRESS progress;
    void *random_argument,*progress_argument;
    unsigned int candidates,draws;
    OZMST286_ALG1_GENERATION_STATUS status;
    BN_CTX *ctx;
} BUDGET;
int ozmst286_alg1_generation_config_valid(const OZMST286_ALG1_GENERATION_CONFIG *c)
{
    return c && (c->module_policy==OZMST286_ALG1_MODULE_SOFTWARE || c->module_policy==OZMST286_ALG1_MODULE_SPECIAL_HARDWARE)
        && (c->q_bits==255 || c->q_bits==256) && c->p_bits>c->q_bits && c->p_bits<=4096
        && c->p_bits>=(c->module_policy==OZMST286_ALG1_MODULE_SOFTWARE?1024:256)
        && c->max_candidates>0 && c->max_candidates<=65536
        && c->max_modulus_candidates>0 && c->max_modulus_candidates<=65536
        && c->max_random_draws>0 && c->max_random_draws<=4194304;
}
void ozmst286_alg1_generated_free(OZMST286_ALG1_GENERATED *r)
{
    if(r==NULL) return;
    BN_clear_free(r->p);BN_clear_free(r->q);BN_clear_free(r->parameter);
    BN_clear_free(r->generator);BN_clear_free(r->h);BN_clear_free(r->cofactor);
    OPENSSL_clear_free(r,sizeof(*r));
}
static int progress(BUDGET *b)
{
    if(b->progress && b->progress(b->candidates,b->draws,b->progress_argument)!=1) {
        b->status=OZMST286_ALG1_GEN_CANCELLED;return 0;
    }
    return 1;
}
static int candidate(BUDGET *b)
{
    if(b->candidates>=b->config->max_candidates) { b->status=OZMST286_ALG1_GEN_LIMIT;return 0; }
    ++b->candidates;return progress(b);
}
static int sample(BUDGET *b,BIGNUM *out,const BIGNUM *upper)
{
    unsigned char bytes[512];
    BIGNUM *bound=BN_secure_new();
    int bits,length,unused,ok=0;
    if(bound==NULL || !BN_copy(bound,upper) || !BN_sub_word(bound,1)) goto done;
    bits=BN_num_bits(bound);length=(bits+7)/8;if(length==0) length=1;
    if(length>(int)sizeof(bytes)) goto done;
    unused=length*8-bits;
    for(;;) {
        if(b->draws>=b->config->max_random_draws) { b->status=OZMST286_ALG1_GEN_LIMIT;goto done; }
        ++b->draws;
        if(b->random(bytes,(size_t)length,b->random_argument)!=1) { b->status=OZMST286_ALG1_GEN_RANDOM_ERROR;goto done; }
        bytes[0]&=(unsigned char)(255U>>unused);
        if(!BN_bin2bn(bytes,length,out)) goto done;
        if(BN_cmp(out,upper)<0) { ok=1;break; }
    }
done:
    OPENSSL_cleanse(bytes,sizeof(bytes));BN_clear_free(bound);
    if(!ok) BN_clear(out);
    return ok;
}
/* 64 caller-sampled MR bases after trial division. 1 probable / 0 composite / -1 error. */
static int probable_prime(BUDGET *b,const BIGNUM *n)
{
    static const unsigned int small[]={2,3,5,7,11,13,17,19,23,29,31,37,41,43,47};
    BIGNUM *minus=BN_secure_new(),*d=BN_secure_new(),*upper=BN_secure_new(),*base=BN_secure_new(),*x=BN_secure_new();
    BN_ULONG rem;
    int i,j,s=0,ok=-1;
    if(!minus || !d || !upper || !base || !x) goto done;
    for(i=0;i<(int)(sizeof(small)/sizeof(small[0]));++i) {
        rem=BN_mod_word(n,(BN_ULONG)small[i]);
        if(rem==(BN_ULONG)-1) goto done;
        if(rem==0) { ok=0;goto done; }
    }
    if(!BN_copy(minus,n) || !BN_sub_word(minus,1) || !BN_copy(d,minus)
        || !BN_copy(upper,n) || !BN_sub_word(upper,3)) goto done;
    while(!BN_is_odd(d)) { if(!BN_rshift1(d,d)) goto done;++s; }
    for(i=0;i<64;++i) {
        if(!sample(b,base,upper) || !BN_add_word(base,2) || !BN_mod_exp(x,base,d,n,b->ctx)) goto done;
        if(BN_is_one(x) || BN_cmp(x,minus)==0) continue;
        for(j=1;j<s;++j) {
            if(!BN_mod_sqr(x,x,n,b->ctx)) goto done;
            if(BN_cmp(x,minus)==0) break;
        }
        if(j==s) { ok=0;goto done; }
    }
    ok=1;
done:
    BN_clear_free(minus);BN_clear_free(d);BN_clear_free(upper);BN_clear_free(base);BN_clear_free(x);return ok;
}
OZMST286_ALG1_GENERATED *ozmst286_alg1_generate(const OZMST286_ALG1_GENERATION_CONFIG *config,
    OZMST286_ALG1_RANDOM_BYTES random_bytes,void *random_argument,
    OZMST286_ALG1_GENERATION_PROGRESS callback,void *callback_argument,
    OZMST286_ALG1_GENERATION_STATUS *status)
{
    OZMST286_ALG1_GENERATED *r=NULL;
    OZMST286_ALG1_GENERATION_CONFIG settings;
    BUDGET b;
    BIGNUM *tmp=NULL,*denominator=NULL,*low=NULL,*high=NULL,*size=NULL,*upper=NULL,*t=NULL,*inverse=NULL,*image=NULL;
    unsigned int available[128],remaining=0,trials,i,j,index;
    int prime,found,small;
    memset(&b,0,sizeof(b));b.status=OZMST286_ALG1_GEN_INVALID_CONFIG;
    if(!ozmst286_alg1_generation_config_valid(config) || random_bytes==NULL) goto done;
    settings=*config;config=&settings;
    b.config=config;b.random=random_bytes;b.random_argument=random_argument;b.progress=callback;b.progress_argument=callback_argument;
    b.status=OZMST286_ALG1_GEN_INTERNAL_ERROR;b.ctx=BN_CTX_secure_new();
    r=OPENSSL_zalloc(sizeof(*r));
    if(!r) goto done;
    r->p=BN_secure_new();r->q=BN_secure_new();r->parameter=BN_secure_new();r->generator=BN_secure_new();r->h=BN_secure_new();r->cofactor=BN_secure_new();
    tmp=BN_secure_new();denominator=BN_secure_new();low=BN_secure_new();high=BN_secure_new();size=BN_secure_new();upper=BN_secure_new();t=BN_secure_new();inverse=BN_secure_new();image=BN_secure_new();
    if(!b.ctx || !r->p || !r->q || !r->parameter || !r->generator || !r->h || !r->cofactor
        || !tmp || !denominator || !low || !high || !size || !upper || !t || !inverse || !image) goto done;
    for(;;) {
        if(!candidate(&b) || !BN_one(upper) || !BN_lshift(upper,upper,config->q_bits-2)
            || !sample(&b,r->q,upper) || !BN_lshift1(r->q,r->q) || !BN_one(tmp)
            || !BN_lshift(tmp,tmp,config->q_bits-1) || !BN_add(r->q,r->q,tmp) || !BN_add_word(r->q,1)) goto done;
        prime=probable_prime(&b,r->q);if(prime<0) goto done;if(!prime) continue;
        if(!BN_lshift1(denominator,r->q) || !BN_one(tmp) || !BN_lshift(tmp,tmp,config->p_bits-1)
            || !BN_sub_word(tmp,1) || !BN_add(tmp,tmp,denominator) || !BN_sub_word(tmp,1)
            || !BN_div(low,NULL,tmp,denominator,b.ctx) || !BN_one(tmp) || !BN_lshift(tmp,tmp,config->p_bits)
            || !BN_sub_word(tmp,2) || !BN_div(high,NULL,tmp,denominator,b.ctx)) goto done;
        if(BN_cmp(low,high)>0) continue;
        if(!BN_sub(size,high,low) || !BN_add_word(size,1)) goto done;
        trials=config->max_modulus_candidates;
        if(BN_num_bits(size)<=16 && BN_get_word(size)<trials) trials=(unsigned int)BN_get_word(size);
        small=BN_num_bits(size)<=8 && BN_get_word(size)<=128;
        if(small) { remaining=(unsigned int)BN_get_word(size);for(i=0;i<remaining;++i) available[i]=i; }
        found=0;
        for(i=0;i<trials;++i) {
            if(!candidate(&b)) goto done;
            if(small) { if(!BN_set_word(upper,remaining)) goto done; }
            else if(!BN_copy(upper,size)) goto done;
            if(!sample(&b,t,upper)) goto done;
            if(small) {
                index=(unsigned int)BN_get_word(t);
                if(index>=remaining || !BN_set_word(t,available[index])) goto done;
                for(j=index+1;j<remaining;++j) available[j-1]=available[j];
                --remaining;
            }
            if(!BN_add(t,t,low) || !BN_lshift1(r->cofactor,t) || !BN_mul(r->p,r->cofactor,r->q,b.ctx) || !BN_add_word(r->p,1)) goto done;
            prime=probable_prime(&b,r->p);if(prime<0) goto done;
            if(prime) { found=1;break; }
        }
        if(found) break;
    }
    if(!BN_copy(upper,r->q) || !BN_sub_word(upper,1) || !sample(&b,r->parameter,upper)
        || !BN_add_word(r->parameter,1) || !BN_mod_inverse(inverse,r->parameter,r->p,b.ctx)) goto done;
    for(;;) {
        if(!candidate(&b) || !BN_copy(upper,r->p) || !BN_sub_word(upper,1) || !sample(&b,r->h,upper)
            || !BN_add_word(r->h,1) || !BN_mod_mul(image,r->parameter,r->h,r->p,b.ctx)
            || !BN_add_word(image,1) || !BN_nnmod(image,image,r->p,b.ctx)) goto done;
        if(BN_is_zero(image)) continue;
        if(!BN_mod_exp(r->generator,image,r->cofactor,r->p,b.ctx) || !BN_sub_word(r->generator,1)
            || !BN_mod_mul(r->generator,r->generator,inverse,r->p,b.ctx)) goto done;
        if(BN_is_zero(r->generator)) continue;
        if(!BN_mod_mul(image,r->parameter,r->generator,r->p,b.ctx) || !BN_add_word(image,1)
            || !BN_nnmod(image,image,r->p,b.ctx) || !BN_mod_exp(tmp,image,r->q,r->p,b.ctx)) goto done;
        if(!BN_is_one(tmp)) continue;
        if(!progress(&b)) goto done;
        r->candidates=b.candidates;r->random_draws=b.draws;r->module_policy=config->module_policy;
        b.status=OZMST286_ALG1_GEN_SUCCESS;break;
    }
done:
    BN_clear_free(tmp);BN_clear_free(denominator);BN_clear_free(low);BN_clear_free(high);BN_clear_free(size);
    BN_clear_free(upper);BN_clear_free(t);BN_clear_free(inverse);BN_clear_free(image);BN_CTX_free(b.ctx);
    if(b.status!=OZMST286_ALG1_GEN_SUCCESS) { ozmst286_alg1_generated_free(r);r=NULL; }
    if(status) *status=b.status;
    return r;
}
