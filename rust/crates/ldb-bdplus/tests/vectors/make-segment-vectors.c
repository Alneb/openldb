/* Emit reference vectors from libbdplus's own segment.c — the conversion
 * table: its parser, its entry sanity checks, its decrypt-by-key path, its
 * activate path, its save format and both patch drivers.
 *
 * Like make-vectors.c, this COMPILES the reference rather than linking it:
 * the interesting functions are BD_PRIVATE, so the installed .so does not
 * export them — and segment_validateTable is static besides.  segment.c is
 * therefore #included whole, and everything it references that the exercised
 * paths do not reach is stubbed with abort(), so a call that DID reach one
 * dies rather than quietly returning something.
 *
 * The xorshift is the same one make-vectors.c uses, and the Rust side
 * rebuilds the identical tables from the seed alone — the vectors carry no
 * table, only expectations.  Patch-driver buffer contents are reseeded per
 * chunk so the two sides need no shared consumption order.
 *
 * Lines, and what pins what:
 *
 *   R <fnv> <len>              the generated table itself — both sides must
 *                              build identical bytes from the seed
 *   N <rc>                     segment_setTable's return
 *   V <errors>                 segment_validateTable on the parsed table
 *   O <fnv> <len>              segment_save of the parsed (inactive) table
 *   P <chunk> <rc> <fnv>       aligned 192-byte reads over tableID 800
 *   U <chunk> <rc> <fnv>       unaligned 97-byte reads — the boundary cases
 *   A <fnv> <len>              segment_save AFTER activate (all entries live)
 *   D <tableID> <seg> <rc>     segment_decrypt per encrypted segment
 *   V2 <errors>                validate after all decryptions
 *   B <fnv> <len>              segment_save after the decryptions
 *   M <rc>                     segment_setMasks of a SEGK0200 file
 *   S <chunk> <rc> <fnv>       stream-fixup driver over the mask table
 *
 * The save digests are the load-bearing ones: save() re-serialises every
 * parsed field through the same 3-byte adjustment trick the parser reads, so
 * a parse divergence anywhere shows up as a different hash and length.
 *
 * Table shape (from the rng): 1..24 subtables; subtable 0 has tableID 800
 * and 1..4 segments of 1..24 entries (it is the patch target); the rest are
 * random: 0 segments, or segments of 0 entries, or entry-bearing segments.
 * Entries are sorted by offset0 (the reference requires it for validity),
 * except every seventh segment is left UNSORTED on purpose, so the
 * invalid-entry counter is honest instead of always zero.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "segment.h"
#include "util/macro.h"

/* --- stubs for everything the exercised paths must never reach ---------- */
void bd_debug(const char *file, int line, uint32_t mask, const char *format, ...)
{ (void)file; (void)line; (void)mask; (void)format; }
uint32_t debug_mask = 0; /* BD_DEBUG consults it before calling bd_debug */

/* str_print_hex IS reached: segment_decrypt's BD_DEBUG evaluates its
 * arguments even though bd_debug discards them.  A real hex writer, then. */
char *str_print_hex(char *out, const uint8_t *str, int count)
{
    static const char hex[] = "0123456789ABCDEF";
    char *p = out;
    for (int i = 0; i < count; i++) {
        *p++ = hex[str[i] >> 4];
        *p++ = hex[str[i] & 0x0F];
    }
    *p = 0;
    return out;
}

/* file_read is a static inline in file/file.h — it must NOT be redefined.
 * file_size is BD_PRIVATE in file/file.c and only segment_load (never
 * exercised here) calls it; a stub keeps the link honest and aborts if ever
 * reached. */
struct bdplus_file;
int64_t file_size(struct bdplus_file *fp) { (void)fp; abort(); }

/* the reference, whole */
#include "libbdplus/bdsvm/segment.c"

/* --- the shared xorshift ------------------------------------------------ */
static uint32_t st;
static uint32_t rnd(void) { st ^= st << 13; st ^= st >> 17; st ^= st << 5; return st; }
static void rreset(uint32_t seed) { st = seed; }

#define FNV_INIT 2166136261u
#define FNV_STEP(h, b) (h = (h ^ (uint8_t)(b)) * 16777619u)

/* --- table construction ------------------------------------------------- */
#define MAX_ENT 24

static uint8_t *build_table(uint32_t seed, uint32_t *out_len)
{
    rreset(seed);
    int ntables = 1 + (int)(rnd() % 24);
    uint8_t *buf = calloc(1 << 20, 1);
    uint32_t len = 0;
    buf[len++] = (uint8_t)(ntables >> 8); buf[len++] = (uint8_t)ntables;

    for (int t = 0; t < ntables; t++) {
        uint32_t tableID = (t == 0) ? 800 : rnd();
        int nseg = (t == 0) ? 1 + (int)(rnd() % 4) : (int)(rnd() % 7) - 1;
        if (nseg < 0) nseg = 0;
        buf[len++] = tableID >> 24; buf[len++] = tableID >> 16;
        buf[len++] = tableID >> 8;  buf[len++] = tableID;
        buf[len++] = (uint8_t)(nseg >> 8); buf[len++] = (uint8_t)nseg;
        uint32_t off_array = len;
        len += (uint32_t)nseg * 4;

        for (int s = 0; s < nseg; s++) {
            int nent = (t == 0) ? 1 + (int)(rnd() % MAX_ENT) : (int)(rnd() % 5) - 1;
            if (nent < 0) nent = 0;
            uint32_t block = len;
            buf[off_array + s*4 + 0] = block >> 24;
            buf[off_array + s*4 + 1] = block >> 16;
            buf[off_array + s*4 + 2] = block >> 8;
            buf[off_array + s*4 + 3] = block;
            buf[len++] = nent >> 24; buf[len++] = nent >> 16;
            buf[len++] = nent >> 8;  buf[len++] = nent;

            typedef struct { uint32_t index; uint8_t d[16]; uint64_t off0; } ent_t;
            static ent_t ents[MAX_ENT];
            for (int e = 0; e < nent; e++) {
                ents[e].index = rnd() % 0x300;
                uint32_t adj0 = rnd() % 0x40;
                uint32_t adj1 = rnd() % 0x40;
                uint8_t b0 = 8 + rnd() % 180;
                uint8_t b1 = 8 + rnd() % 180;
                uint32_t type = (uint32_t)(const int[]){1,1,1,2,2,0,3}[rnd() % 7];
                ents[e].d[0] = (uint8_t)((type << 6) | (rnd() & 0x3F));
                /* the 3-byte trick: the word's low byte is stored, then the
                   SAME byte is re-read as buffer_offset0 */
                uint32_t word = (adj0 << 20) | (adj1 << 8) | 0xAB;
                ents[e].d[1] = word >> 24; ents[e].d[2] = word >> 16;
                ents[e].d[3] = word >> 8;
                ents[e].d[4] = b0;      /* the re-read fourth byte */
                ents[e].d[5] = b1;
                for (int i = 0; i < 5; i++) ents[e].d[6 + i] = rnd();
                for (int i = 0; i < 5; i++) ents[e].d[11 + i] = rnd();
                ents[e].off0 = ((uint64_t)ents[e].index + adj0) * 0xC0 + b0;
            }
            if (((seed + (uint32_t)t * 31 + (uint32_t)s) % 7) != 3) {
                for (int i = 1; i < nent; i++) {         /* insertion sort */
                    ent_t key = ents[i]; int j = i - 1;
                    while (j >= 0 && ents[j].off0 > key.off0) { ents[j+1] = ents[j]; j--; }
                    ents[j+1] = key;
                }
            }
            for (int e = 0; e < nent; e++) {
                buf[len++] = ents[e].index >> 24; buf[len++] = ents[e].index >> 16;
                buf[len++] = ents[e].index >> 8;  buf[len++] = ents[e].index;
            }
            for (int e = 0; e < nent; e++)
                for (int i = 0; i < 16; i++) buf[len++] = ents[e].d[i];
        }
    }
    *out_len = len;
    return buf;
}

/* Largest offset any generated entry can reach: index<0x300, adj<0x40. */
#define DRIVE_LIMIT (((0x300u + 0x7Fu) * 0xC0u) + 188u)

/* --- patch drivers ------------------------------------------------------- */
static void driver(conv_table_t *ct, uint32_t chunk, uint32_t seed, const char *tag)
{
    bdplus_st_t *st = segment_set_m2ts(ct, 800);
    if (!st) { printf("X no %s stream\n", tag); return; }
    segment_patchseek(st, 0);
    uint64_t off = 0;
    uint32_t n = 0;
    while (off < DRIVE_LIMIT) {
        uint8_t buf[512];
        rreset(seed ^ (0x9E3779B9u * (n + 1)));
        for (uint32_t i = 0; i < chunk; i++) buf[i] = (uint8_t)rnd();
        int rc = segment_patch(st, (int)chunk, buf);
        uint32_t h = FNV_INIT;
        for (uint32_t i = 0; i < chunk; i++) FNV_STEP(h, buf[i]);
        printf("%c %u %d %08X\n", tag[0], n, rc, h);
        off += chunk;
        n++;
    }
    segment_close_m2ts(st);
}

static void emit_save(conv_table_t *ct, const char *tag)
{
    char *sbuf = NULL; size_t slen = 0;
    FILE *ms = open_memstream(&sbuf, &slen);
    segment_save(ct, ms);
    fclose(ms);
    uint32_t h = FNV_INIT;
    for (size_t i = 0; i < slen; i++) FNV_STEP(h, (uint8_t)sbuf[i]);
    printf("%s %08X %zu\n", tag, h, slen);
    free(sbuf);
}

/* --- stream-fixup phase -------------------------------------------------- */
static void stream_phase(uint32_t seed)
{
    rreset(seed);
    /* SEGK0200: header, then per record: tableID u32, subtableID u16,
       key 16, mask 8 — four segments of tableID 800. */
    static uint8_t mk[512];
    uint32_t mklen = 0;
    memcpy(mk, "SEGK0200", 8); mklen = 8;
    static uint8_t keys[4][16];
    for (int s = 0; s < 4; s++) {
        mk[mklen++] = 800 >> 24; mk[mklen++] = 800 >> 16;
        mk[mklen++] = 800 >> 8;  mk[mklen++] = 800;
        mk[mklen++] = 0;         mk[mklen++] = (uint8_t)s;
        for (int i = 0; i < 16; i++) { keys[s][i] = rnd(); mk[mklen++] = keys[s][i]; }
        for (int i = 0; i < 8; i++)  mk[mklen++] = rnd();
    }
    conv_table_t *ct = NULL;
    int rc = segment_setMasks(&ct, mk, mklen);
    printf("M %d\n", rc);

    bdplus_st_t *st = segment_set_m2ts(ct, 800);
    if (!st) { printf("X no mask stream\n"); segment_freeTable(&ct); return; }
    segment_patchseek(st, 0);
    for (uint32_t n = 0; n < 64; n++) {
        uint8_t chunk[192];
        memset(chunk, 0, sizeof(chunk));
        rreset(seed ^ (0x85EBCA6Bu * (n + 1)));
        chunk[4] = 0x47; chunk[5] = 0x41; chunk[6] = 0x00; chunk[7] = 0x10;
        if (n % 7 == 3) {
            /* a descriptor: tag 0x89, length 0x14, segment id, then the
               16 payload bytes the segment key unmasks.  Bytes 1..3 of the
               payload are forced to the key's own bytes 1..3 so the decoded
               adjustments are ZERO and the patch lands in THIS sector —
               random adjusts would park the patch thousands of sectors
               ahead and the driver would never apply anything. */
            chunk[21] = 0x89; chunk[22] = 0x14;
            uint32_t sp = rnd() % 4;
            chunk[23] = sp >> 8; chunk[24] = (uint8_t)sp;
            for (int i = 0; i < 16; i++) chunk[25 + i] = rnd();
            chunk[26] = keys[sp][1];
            chunk[27] = keys[sp][2];
            chunk[28] = keys[sp][3];
        } else {
            for (int i = 0; i < 12; i++) chunk[8 + i] = rnd();
        }
        int rc2 = segment_patch(st, 192, chunk);
        uint32_t h = FNV_INIT;
        for (int i = 0; i < 192; i++) FNV_STEP(h, chunk[i]);
        printf("S %u %d %08X\n", n, rc2, h);
    }
    segment_close_m2ts(st);
    segment_freeTable(&ct);
}

int main(int argc, char **argv)
{
    uint32_t seed = (argc > 1) ? strtoul(argv[1], 0, 0) : 1;

    /* --- phase 1: parse, validate, drive, save --------------------------- */
    uint32_t tlen = 0;
    uint8_t *tab = build_table(seed, &tlen);

    /* The construction itself, pinned: both sides must build IDENTICAL
       bytes from the seed, or everything after this line is noise. */
    {
        uint32_t h = FNV_INIT;
        for (uint32_t i = 0; i < tlen; i++) FNV_STEP(h, tab[i]);
        printf("R %08X %u\n", h, tlen);
    }

    conv_table_t *ct = NULL;
    int rc = segment_setTable(&ct, tab, tlen);
    printf("N %d\n", rc);
    if (ct) {
        printf("V %d\n", segment_validateTable(ct));
        emit_save(ct, "O");
        segment_activateTable(ct);
        driver(ct, 192, seed, "P");
        driver(ct, 97, seed, "U");
        emit_save(ct, "A");
        segment_freeTable(&ct);
    }
    free(tab);

    /* --- phase 2: decrypt every encrypted segment ------------------------ */
    tab = build_table(seed, &tlen);
    ct = NULL;
    if (segment_setTable(&ct, tab, tlen) >= 0 && ct) {
        rreset(seed ^ 0x5DEECE66u);
        uint32_t tableID, segment;
        while (segment_nextSegment(ct, &tableID, &segment)) {
            uint8_t key[16], mask[8];
            for (int i = 0; i < 16; i++) key[i] = rnd();
            for (int i = 0; i < 8; i++) mask[i] = rnd();
            segment_setSegment(ct, tableID, segment);
            printf("D %08X %u %d\n", tableID, segment, segment_decrypt(ct, key, mask));
        }
        printf("V2 %d\n", segment_validateTable(ct));
        emit_save(ct, "B");
        segment_freeTable(&ct);
    }
    free(tab);

    /* --- phase 3: stream fixup ------------------------------------------- */
    stream_phase(seed);

    /* --- phase 4: merge --------------------------------------------------- */
    /* Two tables parsed separately, merged, saved. Table 2 is built from a
       different seed, so its tableIDs differ — but subtable 0 is ALWAYS 800,
       a duplicate, and the reference's merge loop increments its WRITE index
       for SKIPPED subtables too, so an interleaved duplicate writes past its
       own array (AddressSanitizer: heap-buffer-overflow at segment.c:728).
       Undefined behaviour is not a vector source: subtable 0 is stripped
       from set2 first, leaving only new IDs, which is the merge path the
       reference actually survives.  The port's merge is the bounds-safe
       equivalent and says so in its doc comment. */
    {
        uint32_t l1 = 0, l2 = 0;
        uint8_t *t1 = build_table(seed, &l1);
        uint8_t *t2 = build_table(seed ^ 0x0BADC0DEu, &l2);
        conv_table_t *a = NULL, *b = NULL;
        if (segment_setTable(&a, t1, l1) >= 0 && a &&
            segment_setTable(&b, t2, l2) >= 0 && b) {
            for (uint32_t s = 0; s < b->Tables[0].numSegments; s++)
                free(b->Tables[0].Segments[s].Entries);
            free(b->Tables[0].Segments);
            memmove(&b->Tables[0], &b->Tables[1],
                    (b->numTables - 1) * sizeof(subtable_t));
            b->numTables--;
            printf("G %u\n", segment_mergeTables(a, b));
            emit_save(a, "H");
        }
        if (a) segment_freeTable(&a);
        if (b) segment_freeTable(&b);
        free(t1);
        free(t2);
    }
    return 0;
}
