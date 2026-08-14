#include <stdio.h>
#include "relocs.h"
#include "pe_util.h"


static const char *reloc_type_str(unsigned t)
{
    switch (t) {
    case IMAGE_REL_BASED_ABSOLUTE: return "ABSOLUTE (pad)";
    case IMAGE_REL_BASED_HIGH:     return "HIGH";
    case IMAGE_REL_BASED_LOW:      return "LOW";
    case IMAGE_REL_BASED_HIGHLOW:  return "HIGHLOW (32-bit)";
    case IMAGE_REL_BASED_DIR64:    return "DIR64 (64-bit)";
    default:                       return "?";
    }
}


void parse_relocs(FILE *fp, const IMAGE_SECTION_HEADER *sec,
                  uint16_t nsec, uint32_t reloc_rva)
{
    if (reloc_rva == 0) {
        printf("(no relocation table)\n");
        return;
    }

    uint32_t off = rva_to_offset(reloc_rva, sec, nsec);
    if (off == 0) {
        printf("Error: reloc RVA 0x%X has no backing section\n", reloc_rva);
        return;
    }

    unsigned    block_idx = 0;
    uint64_t    total_entries = 0;
    uint64_t    counts[16] = {0};

    /* الكتل ذات أحجام متغيرة (كلٌّ = 8 + 2*مدخلات)، لذلك نتتبع
       إزاحة جارية بدلاً من افتراض خطوة ثابتة */
    uint32_t cur = off;

    for (;;) {
        if (fseek(fp, cur, SEEK_SET) != 0)
            break;

        IMAGE_BASE_RELOCATION blk;
        if (fread(&blk, 1, sizeof(blk), fp) != sizeof(blk))
            break;

        /* الكتلة المصفّرة بالكامل = نهاية مصفوفة إعادة التأسيس */
        if (blk.VirtualAddress == 0 && blk.SizeOfBlock == 0)
            break;

        unsigned nentries = (blk.SizeOfBlock - 8) / 2;
        total_entries += nentries;

        printf("Block %02u  RVA 0x%08X  Size 0x%X  (%u entries)\n",
               block_idx, blk.VirtualAddress, blk.SizeOfBlock, nentries);

        /* نسير على كل المدخلات؛ نطبع القليلة الأولى ونعدّ كلًّا */
        for (unsigned e = 0; e < nentries; e++) {
            uint16_t val;
            if (fread(&val, 1, sizeof(val), fp) != sizeof(val))
                break;

            unsigned type   = (val >> 12) & 0xF;
            unsigned offset = val & 0xFFF;
            counts[type]++;

            if (e < 5 && type != IMAGE_REL_BASED_ABSOLUTE)
                printf("      +0x%03X  %s\n", offset, reloc_type_str(type));
        }

        /* الحجم الكلي الفعلي لهذه الكتلة يحدد التالية */
        cur += blk.SizeOfBlock;
        block_idx++;
    }

    printf("  total entries: %lu over %u blocks\n",
           (unsigned long)total_entries, block_idx);
    printf("  types seen: ");
    int first = 1;
    for (int t = 0; t < 16; t++) {
        if (counts[t] > 0) {
            printf("%s%s x%lu", first ? "" : ", ",
                   reloc_type_str(t), (unsigned long)counts[t]);
            first = 0;
        }
    }
    printf("\n");
}