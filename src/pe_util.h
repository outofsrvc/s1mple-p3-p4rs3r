#ifndef PE_UTIL_H
#define PE_UTIL_H

#include <stdio.h>
#include <stdint.h>
#include "pe.h"

/* RVA -> إزاحة الملف، باستخدام جدول الأقسام */
uint32_t rva_to_offset(uint32_t rva, const IMAGE_SECTION_HEADER *sec, uint16_t nsec);

/* VA -> إزاحة الملف: أولاً VA-RVA ثم RVA -> إزاحة */
uint32_t va_to_offset(uint64_t va, uint64_t imagebase,
                      const IMAGE_SECTION_HEADER *sec, uint16_t nsec);

/* قراءة سلسلة ASCII منتهية بـ NUL عند موضع الملف الحالي */
size_t read_cstr(FILE *fp, char *buf, size_t max);

/* طباعة محمولة لقيمة سداسية عشرية بـ 64-بت (MinGW القديم لا يدعم %llx) */
void print_hex64(uint64_t v);

#endif /* PE_UTIL_H */