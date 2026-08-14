#include "pe_util.h"


/* RVA -> إزاحة الملف، باستخدام جدول الأقسام.
   كل قسم يربط مدىً من RVAs [VirtualAddress, VirtualAddress+VirtualSize)
   ببايتات الملف الخام بدءًا من PointerToRawData. */
uint32_t rva_to_offset(uint32_t rva,
                       const IMAGE_SECTION_HEADER *sec, uint16_t nsec)
{
    for (uint16_t i = 0; i < nsec; i++) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t vs = sec[i].VirtualSize;
        if (vs == 0)
            vs = sec[i].SizeOfRawData;
        if (rva >= va && rva < va + vs)
            return sec[i].PointerToRawData + (rva - va);
    }
    return 0;   /* غير موجود */
}


/* قراءة سلسلة ASCII منتهية بـ NUL عند موضع الملف الحالي */
size_t read_cstr(FILE *fp, char *buf, size_t max)
{
    size_t i;
    for (i = 0; i < max - 1; i++) {
        int c = fgetc(fp);
        if (c == EOF || c == '\0')
            break;
        buf[i] = (char)c;
    }
    buf[i] = '\0';
    return i;
}


/* طباعة محمولة لقيمة سداسية عشرية بـ 64-بت (MinGW القديم لا يدعم %llx) */
void print_hex64(uint64_t v)
{
    printf("0x%08X%08X", (uint32_t)(v >> 32), (uint32_t)v);
}


/* VA -> إزاحة الملف: أولاً VA-RVA ثم RVA -> إزاحة */
uint32_t va_to_offset(uint64_t va, uint64_t imagebase,
                      const IMAGE_SECTION_HEADER *sec, uint16_t nsec)
{
    if (va < imagebase)
        return 0;
    return rva_to_offset((uint32_t)(va - imagebase), sec, nsec);
}