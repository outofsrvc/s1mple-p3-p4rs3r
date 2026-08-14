#include <stdio.h>
#include "headers.h"


const char *machine_str(uint16_t m)
{
    switch (m) {
    case IMAGE_FILE_MACHINE_I386: return "Intel 386 (x86)";
    case IMAGE_FILE_MACHINE_AMD64: return "AMD64 (x64)";
    case IMAGE_FILE_MACHINE_ARM64: return "ARM64";
    default: return "unknown";
    }
}


static const char *subsystem_str(uint16_t s)
{
    switch (s) {
    case IMAGE_SUBSYSTEM_WINDOWS_GUI: return "Windows GUI";
    case IMAGE_SUBSYSTEM_WINDOWS_CUI: return "Windows Console (CUI)";
    default: return "other";
    }
}


static const char *dllchar_str(uint16_t d)
{
    if (d & 0x0020) return "HIGH_ENTROPY_VA";
    if (d & 0x0040) return "DYNAMIC_BASE (ASLR)";
    if (d & 0x0100) return "NX_COMPAT (DEP)";
    if (d & 0x0400) return "NO_SEH";
    if (d & 0x8000) return "TERMINAL_SERVER_AWARE";
    return "none";
}


void print_section_flags(uint32_t c)
{
    printf("R");
    if (c & IMAGE_SCN_MEM_WRITE)   printf("W");
    else                           printf("-");
    if (c & IMAGE_SCN_MEM_EXECUTE) printf("X");
    else                           printf("-");

    if (c & IMAGE_SCN_CNT_CODE)              printf("  [code]");
    else if (c & IMAGE_SCN_CNT_INITIALIZED_DATA)   printf("  [data]");
    else if (c & IMAGE_SCN_CNT_UNINITIALIZED_DATA) printf("  [bss]");
}


void print_optional(uint16_t magic,
                    uint32_t entry, uint64_t imagebase,
                    uint32_t secalign, uint32_t filealign,
                    uint32_t sizeimg, uint32_t sizehdrs,
                    uint16_t subsystem, uint16_t dllchar,
                    uint32_t ndirs, const IMAGE_DATA_DIRECTORY dd[16])
{
    printf("--------------------\n\n");

    printf("[ Optional Header ]\n");
    printf("Magic             : 0x%04X -> %s\n",
           magic,
           magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? "PE32+ (64-bit)"
                                                  : "PE32 (32-bit)");
    printf("AddressOfEntry    : RVA 0x%08X\n", entry);
    printf("ImageBase         : 0x%08X%08X\n",
           (uint32_t)(imagebase >> 32), (uint32_t)imagebase);
    printf("SectionAlignment  : 0x%X\n", secalign);
    printf("FileAlignment     : 0x%X\n", filealign);
    printf("SizeOfImage       : 0x%X\n", sizeimg);
    printf("SizeOfHeaders     : 0x%X\n", sizehdrs);
    printf("Subsystem         : 0x%04X (%s)\n", subsystem, subsystem_str(subsystem));
    printf("DllCharacteristics: 0x%04X (%s)\n", dllchar, dllchar_str(dllchar));

    if (ndirs > 0 && dd != NULL) {
        printf("--------------------\n\n");
        printf("[ Data Directories ] (count = %u)\n", ndirs);
        printf(" %-2d Export : RVA 0x%08X  Size 0x%X\n",
               IMAGE_DIRECTORY_ENTRY_EXPORT,
               dd[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress,
               dd[IMAGE_DIRECTORY_ENTRY_EXPORT].Size);
        printf(" %-2d Import : RVA 0x%08X  Size 0x%X\n",
               IMAGE_DIRECTORY_ENTRY_IMPORT,
               dd[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress,
               dd[IMAGE_DIRECTORY_ENTRY_IMPORT].Size);
        printf(" %-2d Resource: RVA 0x%08X  Size 0x%X\n",
               IMAGE_DIRECTORY_ENTRY_RESOURCE,
               dd[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress,
               dd[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size);
        printf(" %-2d Reloc   : RVA 0x%08X  Size 0x%X\n",
               IMAGE_DIRECTORY_ENTRY_BASERELOC,
               dd[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress,
               dd[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);
    }
}