#include <stdio.h>
#include <string.h>
#include "pe.h"
#include "pe_util.h"
#include "headers.h"
#include "imports.h"
#include "exports.h"
#include "tls.h"
#include "relocs.h"


int main(int argc, char *argv[])
{
    if (argc < 2) {
        printf("Usage: %s <pe-file>\n", argv[0]);
        return 1;
    }

    const char *path = argv[1];
    FILE *fp = fopen(path, "rb");

    if(fp == NULL) {
        printf("Error: cannot open file.\n");
        return 1;
    }


    //1. رأس DOS
    IMAGE_DOS_HEADER dos;
    if (fread(&dos, 1, sizeof(dos), fp) != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        printf("Error: not a valid DOS header.\n");
        fclose(fp);
        return 1;
    }

    //2. الانتقال إلى توقيع NT
    if(fseek(fp, dos.e_lfanew, SEEK_SET) != 0) {
        printf("Error: fseek failed.\n");
        fclose(fp);
        return 1;
    }

    //3. قراءة توقيع PE
    uint32_t sig;
    if (fread(&sig, 1, sizeof(sig), fp) != sizeof(sig)) {
        printf("Error: file too small for NT signature\n");
        fclose(fp);
        return 1;
    }

    if (sig != IMAGE_NT_SIGNATURE) {
        printf("Error: bad PE signature (0x%08X, expected PE\\0\\0).\n", sig);
        fclose(fp);
        return 1;
    }

    //4. قراءة رأس الملف
    IMAGE_FILE_HEADER fh;
    if (fread(&fh, 1, sizeof(fh), fp) != sizeof(fh)) {
        printf("Error: file too small for file header\n");
        fclose(fp);
        return 1;
    }

    printf("\n");
    printf("[ DOS Header ] \n");

    printf("e_magic  : 0x%04X\n", dos.e_magic);
    printf("e_lfanew : 0x%08X (%u) \n", dos.e_lfanew, dos.e_lfanew);

    printf("--------------------\n\n");

    printf("[ PE Header ] \n");
    printf("Signature       : PE\\0\\0\n");
    printf("Machine         : 0x%04X (%s)\n", fh.Machine, machine_str(fh.Machine));
    printf("NumberOfSections: %u\n", fh.NumberOfSections);
    printf("TimeDateStamp   : 0x%08X\n", fh.TimeDateStamp);
    printf("SizeOfOptional  : %u bytes\n", fh.SizeOfOptionalHeader);
    printf("Characteristics : 0x%04X\n", fh.Characteristics);



    //5. قراءة الرأس الاختياري
    if (fh.SizeOfOptionalHeader == 0) {
        printf("Error: no optional header (object file?)\n");
        fclose(fp);
        return 1;
    }

    uint32_t import_rva = 0;   /* محفوظ من دليل بيانات الاستيراد */
    uint32_t reloc_rva  = 0;   /* محفوظ من دليل بيانات إعادة التأسيس */
    uint32_t export_rva = 0;   /* + الحجم، من دليل بيانات التصدير */
    uint32_t export_size = 0;
    uint32_t tls_rva    = 0;   /* محفوظ من دليل بيانات TLS */
    uint64_t imagebase  = 0;   /* لازمة لتحويل VAs الموجودة في TLS */

    //5a. ننظر إلى Magic أولًا: أول بايتين يخبراننا هل هو 32-بت أم 64-بت
    uint16_t opt_magic;
    if (fread(&opt_magic, 1, sizeof(opt_magic), fp) != sizeof(opt_magic)) {
        printf("Error: file too small for optional header\n");
        fclose(fp);
        return 1;
    }

    if (opt_magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
        opt_magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        printf("Error: bad optional magic 0x%04X\n", opt_magic);
        fclose(fp);
        return 1;
    }

    //5b. نرجع البايتين، ثم نقرأ التخطيط الصحيح
    if (fseek(fp, -2, SEEK_CUR) != 0) {
        printf("Error: fseek back failed\n");
        fclose(fp);
        return 1;
    }

    if (opt_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 opt;
        if (fread(&opt, 1, sizeof(opt), fp) != sizeof(opt)) {
            printf("Error: PE32+ optional header too small\n");
            fclose(fp);
            return 1;
        }
        print_optional(opt.Magic,
                       opt.AddressOfEntryPoint, opt.ImageBase,
                       opt.SectionAlignment, opt.FileAlignment,
                       opt.SizeOfImage, opt.SizeOfHeaders,
                       opt.Subsystem, opt.DllCharacteristics,
                       opt.NumberOfRvaAndSizes, opt.DataDirectory);
        import_rva = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        reloc_rva  = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        export_rva = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        export_size = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        imagebase = opt.ImageBase;
        tls_rva   = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    } else {
        IMAGE_OPTIONAL_HEADER32 opt;
        if (fread(&opt, 1, sizeof(opt), fp) != sizeof(opt)) {
            printf("Error: PE32 optional header too small\n");
            fclose(fp);
            return 1;
        }
        print_optional(opt.Magic,
                       opt.AddressOfEntryPoint, opt.ImageBase,
                       opt.SectionAlignment, opt.FileAlignment,
                       opt.SizeOfImage, opt.SizeOfHeaders,
                       opt.Subsystem, opt.DllCharacteristics,
                       opt.NumberOfRvaAndSizes, opt.DataDirectory);
        import_rva = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        reloc_rva  = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        export_rva = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        export_size = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
        imagebase = opt.ImageBase;
        tls_rva   = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    }

    //6. جدول الأقسام: مباشرة بعد الرأس الاختياري.
    //   الإزاحة = e_lfanew + 4 (توقيع PE) + sizeof(IMAGE_FILE_HEADER) + fh.SizeOfOptionalHeader
    //   نحسبها صراحةً بدلاً من الثقة بموضع الملف الحالي
    long sect_off = dos.e_lfanew + 4 + (long)sizeof(IMAGE_FILE_HEADER)
                  + (long)fh.SizeOfOptionalHeader;
    if (fseek(fp, sect_off, SEEK_SET) != 0) {
        printf("Error: fseek to section table failed\n");
        fclose(fp);
        return 1;
    }

    printf("--------------------\n\n");
    printf("[ Section Table ] (count = %u)\n", fh.NumberOfSections);

    IMAGE_SECTION_HEADER sections[32];
    if (fh.NumberOfSections > 32) {
        printf("Error: too many sections (%u)\n", fh.NumberOfSections);
        fclose(fp);
        return 1;
    }

    for (unsigned i = 0; i < fh.NumberOfSections; i++) {
        if (fread(&sections[i], 1, sizeof(sections[i]), fp) != sizeof(sections[i])) {
            printf("Error: file too small for section table\n");
            fclose(fp);
            return 1;
        }

        char name[9];
        memcpy(name, sections[i].Name, 8);
        name[8] = '\0';

        printf("%02u  %-8s  VA 0x%08X  VSize 0x%X  "
               "RawPtr 0x%08X  RawSize 0x%X  ",
               i, name, sections[i].VirtualAddress, sections[i].VirtualSize,
               sections[i].PointerToRawData, sections[i].SizeOfRawData);
        print_section_flags(sections[i].Characteristics);
        printf("\n");
    }

    printf("--------------------\n\n");
    printf("[ Import Table ]\n");
    parse_imports(fp, sections, fh.NumberOfSections, opt_magic, import_rva);

    printf("--------------------\n\n");
    printf("[ Export Table ]\n");
    parse_exports(fp, sections, fh.NumberOfSections, export_rva, export_size);

    printf("--------------------\n\n");
    printf("[ TLS Directory ]\n");
    parse_tls(fp, sections, fh.NumberOfSections, opt_magic, imagebase, tls_rva);

    printf("--------------------\n\n");
    printf("[ Relocations ]\n");
    parse_relocs(fp, sections, fh.NumberOfSections, reloc_rva);

    fclose(fp);
    return 0;
}