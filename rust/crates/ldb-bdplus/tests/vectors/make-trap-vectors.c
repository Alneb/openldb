/* Reference vectors for the PURE traps, from libbdplus's own trap.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "trap.h"
#include "util/macro.h"

uint32_t debug_mask = 0;
void bd_debug(const char *f, int l, uint32_t m, const char *fmt, ...) { (void)f;(void)l;(void)m;(void)fmt; }

#define MEM (4u*1024*1024)
static uint8_t *mem;
static uint32_t st;
static uint32_t rnd(void){ st^=st<<13; st^=st>>17; st^=st<<5; return st; }

static uint32_t hash(void){
    uint32_t h=2166136261u;
    for (uint32_t i=0;i<MEM;i++){ h^=mem[i]; h*=16777619u; }
    return h;
}

int main(int argc, char **argv){
    st = (uint32_t)strtoul(argv[1],0,0);
    int rounds = atoi(argv[2]);
    mem = calloc(1, MEM);
    for (uint32_t i=0;i<0x20000;i+=4) STORE4(&mem[0x10000+i], rnd());

    for (int n=0;n<rounds;n++){
        uint32_t which = rnd() % 6;
        /* word-aligned pointers well inside memory, short lengths */
        uint32_t dst = 0x10000 + ((rnd() % 0x4000) & ~3u);
        uint32_t src = 0x20000 + ((rnd() % 0x4000) & ~3u);
        uint32_t len = rnd() % 24;
        uint32_t rc = 0xEEEEEEEE;
        /* Mirror the VM's calling convention into memory: the Rust side reads
           its arguments from a word array at 0x400 (that is what R29 points
           at), so the C side must leave the same bytes there or the two
           whole-memory hashes differ for a reason that has nothing to do with
           the traps.  Always five words, zero-filled, so a short call does not
           leave a longer previous one's tail behind on one side only. */
        uint32_t A[5] = {0,0,0,0,0};
        switch(which){
        case 0: A[0]=dst; A[1]=src; A[2]=len;
                rc = TRAP_AddWithCarry((uint32_t*)&mem[dst],(uint32_t*)&mem[src],len); break;
        case 1: { uint32_t m = rnd(); A[0]=dst; A[1]=src; A[2]=len; A[3]=m;
                  rc = TRAP_MultiplyWithCarry((uint32_t*)&mem[dst],(uint32_t*)&mem[src],len,m); } break;
        case 2: A[0]=dst; A[1]=src; A[2]=len;
                rc = TRAP_XorBlock((uint32_t*)&mem[dst],(uint32_t*)&mem[src],len); break;
        case 3: A[0]=dst; A[1]=src; A[2]=len*4;
                rc = TRAP_Memmove(&mem[dst],&mem[src],len*4); break;
        case 4: { uint32_t d = src; /* the trap ADDS the offset to the region base */
                  A[0]=src; A[1]=len*4; A[2]=src+8; A[3]=(len?4:0); A[4]=dst;
                  rc = TRAP_MemSearch(&mem[src], len*4, &mem[src+8], (len?4:0), &d);
                  STORE4(&mem[dst], d); } break;
        case 5: { uint32_t fill = rnd()&0xFF; A[0]=dst; A[1]=fill; A[2]=len*4;
                  rc = TRAP_Memset(&mem[dst], fill&0xFF, len*4); } break;
        }
        for (int a = 0; a < 5; a++) STORE4(&mem[0x400 + a*4], A[a]);
        printf("%u %08X %08X %08X %u %08X %08X\n", which, dst, src, len, 0, rc, hash());
    }
    return 0;
}

/* The crypto and SHA-context symbols trap.c references but the six PURE traps
 * never call. Stubbed so the object links; if any of them were reachable from
 * this harness the abort() would say so immediately. */
#include <stdlib.h>
void free_sha_ctx(void *a, void *b){(void)a;(void)b;}
int gcry_cipher_close(void*a){(void)a;abort();}
int gcry_cipher_decrypt(void*a,void*b,size_t c,const void*d,size_t e){(void)a;(void)b;(void)c;(void)d;(void)e;abort();}
int gcry_cipher_encrypt(void*a,void*b,size_t c,const void*d,size_t e){(void)a;(void)b;(void)c;(void)d;(void)e;abort();}
int gcry_cipher_open(void*a,int b,int c,unsigned d){(void)a;(void)b;(void)c;(void)d;abort();}
int gcry_cipher_setkey(void*a,const void*b,size_t c){(void)a;(void)b;(void)c;abort();}
void gcry_free(void*a){(void)a;abort();}
void gcry_md_hash_buffer(int a,void*b,const void*c,size_t d){(void)a;(void)b;(void)c;(void)d;abort();}
void gcry_mpi_release(void*a){(void)a;abort();}
int gcry_mpi_scan(void*a,int b,const void*c,size_t d,size_t*e){(void)a;(void)b;(void)c;(void)d;(void)e;abort();}
int gcry_pk_sign(void*a,void*b,void*c){(void)a;(void)b;(void)c;abort();}
void gcry_randomize(void*a,size_t b,int c){(void)a;(void)b;(void)c;abort();}
int gcry_sexp_build(void*a,size_t*b,const char*c,...){(void)a;(void)b;(void)c;abort();}
void* gcry_sexp_find_token(void*a,const char*b,size_t c){(void)a;(void)b;(void)c;abort();}
char* gcry_sexp_nth_string(void*a,int b){(void)a;(void)b;abort();}
void gcry_sexp_release(void*a){(void)a;abort();}
void* get_sha_ctx(void*a,void*b,unsigned c){(void)a;(void)b;(void)c;abort();}
const char* gpg_strerror_r(int a,char*b,size_t c){(void)a;(void)b;(void)c;abort();}
void sha_SHA1_Final(void*a,void*b){(void)a;(void)b;abort();}
void sha_SHA1_Init(void*a){(void)a;abort();}
void sha_SHA1_Update(void*a,const void*b,size_t c){(void)a;(void)b;(void)c;abort();}
char* str_printf(const char*f,...){(void)f;abort();}
