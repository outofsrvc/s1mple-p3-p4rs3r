#include <stdio.h>
#include "exports.h"
#include "pe_util.h"


void parse_exports(FILE *fp, const IMAGE_SECTION_HEADER *sec,
                   uint16_t nsec, uint32_t exp_rva, uint32_t exp_size)
{
    if (exp_rva == 0) {
        printf("(no export table)\n");
        return;
    }

    uint32_t off = rva_to_offset(exp_rva, sec, nsec);
    if (off == 0) {
        printf("Error: export RVA 0x%X has no backing section\n", exp_rva);
        return;
    }

    fseek(fp, off, SEEK_SET);
    IMAGE_EXPORT_DIRECTORY ed;
    if (fread(&ed, 1, sizeof(ed), fp) != sizeof(ed)) {
        printf("Error: export directory too small\n");
        return;
    }

    char dllname[64];
    dllname[0] = '\0';
    uint32_t name_off = rva_to_offset(ed.Name, sec, nsec);
    if (name_off != 0) {
        fseek(fp, name_off, SEEK_SET);
        read_cstr(fp, dllname, sizeof(dllname));
    }

    printf("DLL name            : %s\n", dllname);
    printf("Base ordinal        : %u\n", ed.Base);
    printf("NumberOfFunctions   : %u (EAT entries)\n", ed.NumberOfFunctions);
    printf("NumberOfNames       : %u (named exports)\n", ed.NumberOfNames);

    uint32_t eat_off = rva_to_offset(ed.AddressOfFunctions, sec, nsec);
    uint32_t ent_off = rva_to_offset(ed.AddressOfNames, sec, nsec);
    uint32_t eot_off = rva_to_offset(ed.AddressOfNameOrdinals, sec, nsec);
    if (eat_off == 0 || ent_off == 0 || eot_off == 0) {
        printf("Error: bad export array RVAs\n");
        return;
    }

    /* مدخل في EAT يقع RVA داخل منطقة دليل التصدير
       ليس كودًا: بل سلسلة مُعاد توجيهها مثل "KERNEL32.Xxx" */
    int         fwd_count = 0;
    unsigned    shown = 0;
    char        fname[64];

    for (unsigned i = 0; i < ed.NumberOfNames; i++) {
        uint32_t name_rva;
        uint16_t ord_index;

        fseek(fp, ent_off + (long)i * 4, SEEK_SET);
        fread(&name_rva, 1, 4, fp);
        fseek(fp, eot_off + (long)i * 2, SEEK_SET);
        fread(&ord_index, 1, 2, fp);

        uint32_t ea;
        fseek(fp, eat_off + (long)ord_index * 4, SEEK_SET);
        fread(&ea, 1, 4, fp);

        uint32_t noff = rva_to_offset(name_rva, sec, nsec);
        fseek(fp, noff, SEEK_SET);
        read_cstr(fp, fname, sizeof(fname));

        int is_fwd = 0;
        if (ea == 0) {               /* خانة محجوزة، بلا عنوان */
            /* نتجاوزها بصمت، بلا طباعة */
        } else if (ea >= exp_rva && ea < exp_rva + exp_size) {   /* مُعاد توجيه! */
            fwd_count++;
            is_fwd = 1;
        }

        if (shown < 15) {
            if (is_fwd) {
                uint32_t fo = rva_to_offset(ea, sec, nsec);
                char fwd[64];
                fseek(fp, fo, SEEK_SET);
                read_cstr(fp, fwd, sizeof(fwd));
                printf("    %-40s  -> forwards to %s\n", fname, fwd);
            } else if (ea == 0) {
                printf("    %-40s  address = 0\n", fname);
            } else {
                printf("    %-40s  RVA 0x%08X\n", fname, ea);
            }
            shown++;
        }
    }

    printf("  ... (%u exports total, %u shown, %u forwarded)\n",
           ed.NumberOfNames, shown, fwd_count);
}