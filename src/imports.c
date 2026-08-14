#include <stdio.h>
#include <string.h>
#include "imports.h"
#include "pe_util.h"


void parse_imports(FILE *fp, const IMAGE_SECTION_HEADER *sec,
                   uint16_t nsec, uint16_t magic, uint32_t imp_rva)
{
    if (imp_rva == 0) {
        printf("(no import table)\n");
        return;
    }

    uint32_t off = rva_to_offset(imp_rva, sec, nsec);
    if (off == 0) {
        printf("Error: import RVA 0x%X has no backing section\n", imp_rva);
        return;
    }

    if (fseek(fp, off, SEEK_SET) != 0) {
        printf("Error: fseek to import descriptors failed\n");
        return;
    }

    /* الثانك (thunk) حجمه 8 بايتات في PE32+ و4 في PE32؛ البت الأعلى
       يعني "استيراد بالترتيب" بدلاً من بالاسم */
    const unsigned thunk_size = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) ? 8 : 4;
    const uint64_t ordinal_flag = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
                                  ? 0x8000000000000000ULL : 0x80000000ULL;

    unsigned dll_idx = 0;

    for (;;) {
        /* مصفوفة IMAGE_IMPORT_DESCRIPTOR تنتهي بمدخل كله أصفار.
           ننتقل دائمًا بالضبط إلى خانة الواصف (حلقة الثانكات الداخلية
           تحرّك مؤشر الملف) */
        if (fseek(fp, off + (long)dll_idx * sizeof(IMAGE_IMPORT_DESCRIPTOR),
                  SEEK_SET) != 0)
            break;

        IMAGE_IMPORT_DESCRIPTOR desc;
        if (fread(&desc, 1, sizeof(desc), fp) != sizeof(desc)) {
            printf("... (descriptor list truncated)\n");
            break;
        }
        if (desc.Name == 0)
            break;

        /* قراءة سلسلة اسم الـ DLL */
        uint32_t noff = rva_to_offset(desc.Name, sec, nsec);
        char dllname[64];
        dllname[0] = '\0';
        if (noff != 0) {
            fseek(fp, noff, SEEK_SET);
            read_cstr(fp, dllname, sizeof(dllname));
        }

        printf("[%02u] %s\n", dll_idx, dllname);

        /* يحمل ILT قيم الاستيراد الأصلية؛ بعض الروابط تصفّره وتستخدم
           IAT بدلاً منه (استيرادات مربوطة/محسّنة) */
        uint32_t ilt_rva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk
                                                   : desc.FirstThunk;
        uint32_t ilt_off = rva_to_offset(ilt_rva, sec, nsec);
        if (ilt_off == 0) {
            dll_idx++;
            continue;
        }

        /* نسير في مصفوفة الثانكات حتى مدخل 0 */
        unsigned thunk_idx = 0;
        for (;;) {
            /* نعود دائمًا إلى خانة الثانك بالضبط: قراءة اسم الدالة
               أعلاه تحرّك مؤشر الملف */
            if (fseek(fp, ilt_off + (long)thunk_idx * thunk_size, SEEK_SET) != 0)
                break;

            uint8_t  buf[8];
            size_t   got = fread(buf, 1, thunk_size, fp);
            if (got == 0)
                break;
            if (got < thunk_size)
                memset(buf + got, 0, thunk_size - got);

            uint64_t thunk = 0;
            memcpy(&thunk, buf, thunk_size);
            thunk_idx++;

            if (thunk == 0)
                break;

            if (thunk & ordinal_flag) {
                printf("    #%u  <by ORDINAL>\n",
                       (uint32_t)(thunk & 0xFFFF));
            } else {
                /* الثانك هو RVA يشير إلى IMAGE_IMPORT_BY_NAME (تلميح + اسم) */
                uint32_t boff = rva_to_offset((uint32_t)thunk, sec, nsec);
                if (boff == 0) {
                    printf("    ?  <bad name RVA 0x%X>\n", (uint32_t)thunk);
                    continue;
                }
                fseek(fp, boff, SEEK_SET);
                uint8_t hint[2];
                fread(hint, 1, 2, fp);
                char fname[64];
                read_cstr(fp, fname, sizeof(fname));
                printf("    %s  (hint 0x%04X)\n", fname,
                       (uint16_t)(hint[0] | (hint[1] << 8)));
            }
        }
        dll_idx++;
    }
}