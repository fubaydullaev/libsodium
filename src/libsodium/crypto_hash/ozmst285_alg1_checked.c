/* Adapted from the independently authored public Ozmst provider, commit c2d07799ddd639ca58b73e953a87875c0029bf16.
 * Apache-2.0; see LICENSE-OZMST-APACHE-2.0. Changes: sodium cleanup, export names. */
#include "crypto_ozmst.h"
#include "utils.h"
#include <string.h>
int crypto_ozmst285_alg1_init_checked(OZMST285_ALG1_CTX *ctx,const unsigned char *key,size_t key_len,
    const unsigned char *compression,size_t table_len)
{
    unsigned char saved_key[32],saved_table[256];int ok=0;
    memset(saved_key,0,sizeof(saved_key));memset(saved_table,0,sizeof(saved_table));
    if(!ctx || !key || key_len!=32 || !compression || table_len!=256)goto done;
    memcpy(saved_key,key,32);memcpy(saved_table,compression,256);
    if(crypto_ozmst285_alg1_key_check(saved_key,32,8,NULL)!=1)goto done;
    ok=crypto_ozmst285_alg1_init_ex(ctx,saved_key,saved_table,OZMST285_ALG1_CLAUSE_SECOND_R);
done:
    if(!ok && ctx)sodium_memzero(ctx,sizeof(*ctx));
    sodium_memzero(saved_key,sizeof(saved_key));sodium_memzero(saved_table,sizeof(saved_table));return ok;
}
int crypto_ozmst285_alg1_256_checked(const unsigned char *message,size_t length,const unsigned char *key,size_t key_len,
    const unsigned char *compression,size_t table_len,unsigned char out[32])
{
    OZMST285_ALG1_CTX ctx;int ok=0;memset(&ctx,0,sizeof(ctx));
    if(out && crypto_ozmst285_alg1_init_checked(&ctx,key,key_len,compression,table_len)
       && crypto_ozmst285_alg1_update(&ctx,message,length) && crypto_ozmst285_alg1_final(&ctx,out))ok=1;
    if(!ok && out)sodium_memzero(out,32);
    sodium_memzero(&ctx,sizeof(ctx));return ok;
}
