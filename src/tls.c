#include <stdio.h>
#include <string.h>
#include "tls.h"
#include "pe_util.h"


void parse_tls(FILE *fp, const IMAGE_SECTION_HEADER *sec,
               uint16_t nsec, uint16_t magic, uint64_t imagebase,
               uint32_t tls_rva)
{
    if (tls_rva == 0) {
        printf("(no TLS directory)\n");
        return;
    }

    uint32_t off = rva_to_offset(tls_rva, sec, nsec);
    if (off == 0) {
        printf("Error: TLS RVA 0x%X has no backing section\n", tls_rva);
        return;
    }
    fseek(fp, off, SEEK_SET);

    uint64_t start_va, end_va, index_va, cbs_va;
    uint32_t zerofill;

    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_TLS_DIRECTORY64 t;
        if (fread(&t, 1, sizeof(t), fp) != sizeof(t)) { printf("Error: TLS dir too small\n"); return; }
        start_va = t.StartAddressOfRawData;
        end_va   = t.EndAddressOfRawData;
        index_va = t.AddressOfIndex;
        cbs_va   = t.AddressOfCallBacks;
        zerofill = t.SizeOfZeroFill;
    } else {
        IMAGE_TLS_DIRECTORY32 t;
        if (fread(&t, 1, sizeof(t), fp) != sizeof(t)) { printf("Error: TLS dir too small\n"); return; }
        start_va = t.StartAddressOfRawData;
        end_va   = t.EndAddressOfRawData;
        index_va = t.AddressOfIndex;
        cbs_va   = t.AddressOfCallBacks;
        zerofill = t.SizeOfZeroFill;
    }

    printf("StartAddressOfRawData : ");
    print_hex64(start_va);
    printf("  (RVA 0x%X)\n",
           start_va >= imagebase ? (uint32_t)(start_va - imagebase) : 0);
    printf("EndAddressOfRawData   : ");
    print_hex64(end_va);
    printf("\n");
    printf("AddressOfIndex        : ");
    print_hex64(index_va);
    printf("\n");
    printf("AddressOfCallBacks    : ");
    print_hex64(cbs_va);
    printf("\n");
    printf("SizeOfZeroFill        : 0x%X bytes\n", zerofill);

    /* نسير في مصفوفة مؤشرات الدوال الاستدعائية (VAs)، منتهية بـ 0 */
    unsigned idx = 0;
    long stride = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) ? 8 : 4;
    uint32_t cbs_off = va_to_offset(cbs_va, imagebase, sec, nsec);

    if (cbs_off != 0) {
        printf("TLS Callbacks:\n");
        for (;;) {
            if (fseek(fp, cbs_off + (long)idx * stride, SEEK_SET) != 0)
                break;

            uint8_t  buf[8];
            size_t   got = fread(buf, 1, stride, fp);
            if (got < (size_t)stride)
                break;

            uint64_t cb = 0;
            memcpy(&cb, buf, stride);
            if (cb == 0)
                break;

            printf("  callback[%u] @ ", idx);
            print_hex64(cb);
            if (cb >= imagebase)
                printf("  (RVA 0x%X, file off 0x%X)",
                       (uint32_t)(cb - imagebase),
                       rva_to_offset((uint32_t)(cb - imagebase), sec, nsec));
            printf("\n");
            idx++;
        }
    }
}