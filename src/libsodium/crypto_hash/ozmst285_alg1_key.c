/* Adapted from the independently authored public Ozmst provider, commit c2d07799ddd639ca58b73e953a87875c0029bf16.
 * Apache-2.0; see LICENSE-OZMST-APACHE-2.0. Changes: sodium cleanup, export names. */
#include "crypto_ozmst.h"
#include "utils.h"
#include <string.h>

static unsigned int mixing_rank(const unsigned char key[32],unsigned int half)
{
    unsigned long rows[16];
    unsigned int h[16],k[16],basis,r,c,i,column,rank=0,pivot;
    int value,key_sum,state_sum;
    memset(rows,0,sizeof(rows));memset(h,0,sizeof(h));
    for(r=0;r<4;++r)for(c=0;c<4;++c)k[4*r+c]=key[8*r+half+c]&1u;
    /* Basis-vector application, independent of the Python coefficient assembly. */
    for(basis=0;basis<16;++basis){
        memset(h,0,sizeof(h));h[basis]=1;
        for(r=0;r<4;++r)for(c=0;c<4;++c){
            key_sum=state_sum=0;
            for(i=0;i<4;++i){key_sum+=(int)k[4*i+c];state_sum+=(int)h[4*i+c];}
            value=(int)h[4*r+c]*key_sum;
            if(r==c){for(i=0;i<4;++i)if(i!=c)value-=(int)(h[4*i+i]*k[4*i+c]);}
            else {
                value+=(int)k[4*r+c]*state_sum;
                for(i=0;i<4;++i)if(i!=r&&i!=c)value-=(int)(h[4*r+i]*k[4*i+c]);
            }
            rows[4*r+c]|=((unsigned long)value&1UL)<<basis;
        }
    }
    for(column=0;column<16;++column){
        unsigned long swap;
        for(pivot=rank;pivot<16 && !(rows[pivot]&(1UL<<column));++pivot){}
        if(pivot==16)continue;
        swap=rows[rank];rows[rank]=rows[pivot];rows[pivot]=swap;
        for(i=rank+1;i<16;++i)if(rows[i]&(1UL<<column))rows[i]^=rows[rank];
        ++rank;
    }
    sodium_memzero(rows,sizeof(rows));sodium_memzero(h,sizeof(h));sodium_memzero(k,sizeof(k));
    return rank;
}

int crypto_ozmst285_alg1_key_check(const unsigned char *key,size_t key_len,
    unsigned int element_bits,OZMST285_ALG1_KEY_REPORT *report)
{
    unsigned char values[32];OZMST285_ALG1_KEY_REPORT local;
    unsigned int i,r;int result=-1;
    memset(values,0,sizeof(values));memset(&local,0,sizeof(local));
    if(!key || (element_bits!=4 && element_bits!=8) || key_len!=4u*element_bits)goto done;
    if(element_bits==8)memcpy(values,key,32);
    else for(i=0;i<16;++i){values[2*i]=key[i]>>4;values[2*i+1]=key[i]&15u;}
    r=values[1];local.r_in_range=(r&1u)==0 &&
        (element_bits==4 ? r>=4 && r<=10 : r>=10 && r<=120);
    local.mixing_rank2[0]=mixing_rank(values,0);local.mixing_rank2[1]=mixing_rank(values,4);
    result=local.r_in_range && local.mixing_rank2[0]==16 && local.mixing_rank2[1]==16;
done:
    if(report)memcpy(report,&local,sizeof(local));
    sodium_memzero(values,sizeof(values));sodium_memzero(&local,sizeof(local));
    return result;
}

int crypto_ozmst285_alg1_key_generate(unsigned int element_bits,size_t max_attempts,
    OZMST285_ALG1_KEY_RNG rng,void *arg,unsigned char *out,size_t capacity,size_t *attempts)
{
    unsigned char candidate[32];size_t length=element_bits==4?16:32,attempt;
    int status=OZMST285_ALG1_KEY_INVALID;
    memset(candidate,0,sizeof(candidate));if(attempts)*attempts=0;
    if((element_bits!=4&&element_bits!=8)||!rng||!out||capacity<length||max_attempts<1||max_attempts>65536)goto done;
    for(attempt=1;attempt<=max_attempts;++attempt){
        memset(candidate,0,sizeof(candidate));if(attempts)*attempts=attempt;
        if(rng(arg,candidate,length)!=1){status=OZMST285_ALG1_KEY_RNG_FAILED;goto done;}
        if(element_bits==4)candidate[0]=(unsigned char)((candidate[0]&240u)|(4u+2u*(candidate[0]&3u)));
        else {
            if(candidate[1]>=224)continue;
            candidate[1]=(unsigned char)(10u+2u*(candidate[1]%56u));
        }
        if(crypto_ozmst285_alg1_key_check(candidate,length,element_bits,NULL)==1){
            memcpy(out,candidate,length);status=OZMST285_ALG1_KEY_OK;goto done;
        }
    }
    status=OZMST285_ALG1_KEY_LIMIT;
done:
    if(status!=OZMST285_ALG1_KEY_OK&&out)sodium_memzero(out,capacity<length?capacity:length);
    sodium_memzero(candidate,sizeof(candidate));return status;
}
