#ifndef PE_H
#define PE_H

#include <stdio.h>
#include <stdint.h>


/* --- رأس DOS --- */
typedef struct _IMAGE_DOS_HEADER {
    uint16_t e_magic;      /* 0x00  رقم السحر: 0x5A4D ("MZ") */
    uint16_t e_cblp;       /* 0x02  بايتات في آخر صفحة من الملف */
    uint16_t e_cp;         /* 0x04  عدد الصفحات في الملف */
    uint16_t e_crlc;       /* 0x06  إعادة التأسيس (relocations) */
    uint16_t e_cparhdr;    /* 0x08  حجم الرأس بالفقار (16 بايت لكل فقرة) */
    uint16_t e_minalloc;   /* 0x0A  أدنى عدد فقرات إضافية مطلوبة */
    uint16_t e_maxalloc;   /* 0x0C  أقصى عدد فقرات إضافية مطلوبة */
    uint16_t e_ss;         /* 0x0E  قيمة SS الابتدائية (نسبية) */
    uint16_t e_sp;         /* 0x10  قيمة SP الابتدائية */
    uint16_t e_csum;       /* 0x12  المجموع الاختباري */
    uint16_t e_ip;         /* 0x14  قيمة IP الابتدائية */
    uint16_t e_cs;         /* 0x16  قيمة CS الابتدائية (نسبية) */
    uint16_t e_lfarlc;     /* 0x18  عنوان ملف جدول إعادة التأسيس */
    uint16_t e_ovno;       /* 0x1A  رقم الطبقة (overlay) */
    uint16_t e_res[4];     /* 0x1C  كلمات محجوزة */
    uint16_t e_oemid;      /* 0x24  معرّف OEM */
    uint16_t e_oeminfo;    /* 0x26  معلومات OEM */
    uint16_t e_res2[10];   /* 0x28  كلمات محجوزة */
    uint32_t e_lfanew;     /* 0x3C  عنوان ملف الرأس الجديد للـ exe */
} IMAGE_DOS_HEADER;

#define IMAGE_DOS_SIGNATURE 0x5A4D /* "MZ" */


/* --- توقيع NT --- */
#define IMAGE_NT_SIGNATURE 0x00004550 /* "PE\0\0" */


/* --- رأس الملف / COFF --- */
typedef struct _IMAGE_FILE_HEADER {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} IMAGE_FILE_HEADER;


#define IMAGE_FILE_MACHINE_I386     0x014C
#define IMAGE_FILE_MACHINE_AMD64    0X8664
#define IMAGE_FILE_MACHINE_ARM64    0xAA64


/* --- الرأس الاختياري --- */
typedef struct _IMAGE_DATA_DIRECTORY {
    uint32_t VirtualAddress;   /* RVA للجدول */
    uint32_t Size;             /* حجم الجدول  */
} IMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_OPTIONAL_HEADER64 {   /* تخطيط PE32+ (64-بت) */
    uint16_t Magic;                    /* 0x00  0x20B = PE32+، 0x10B = PE32 */
    uint8_t  MajorLinkerVersion;       /* 0x02 */
    uint8_t  MinorLinkerVersion;       /* 0x03 */
    uint32_t SizeOfCode;               /* 0x04 */
    uint32_t SizeOfInitializedData;    /* 0x08 */
    uint32_t SizeOfUninitializedData;  /* 0x0C */
    uint32_t AddressOfEntryPoint;      /* 0x10  RVA لنقطة الدخول */
    uint32_t BaseOfCode;               /* 0x14  RVA لبداية .text */
    uint64_t ImageBase;                /* 0x18  عنوان التحميل المفضل */
    uint32_t SectionAlignment;         /* 0x20 */
    uint32_t FileAlignment;            /* 0x24 */
    uint16_t MajorOperatingSystemVersion;  /* 0x28 */
    uint16_t MinorOperatingSystemVersion;  /* 0x2A */
    uint16_t MajorImageVersion;            /* 0x2C */
    uint16_t MinorImageVersion;            /* 0x2E */
    uint16_t MajorSubsystemVersion;        /* 0x30 */
    uint16_t MinorSubsystemVersion;        /* 0x32 */
    uint32_t Win32VersionValue;            /* 0x34 */
    uint32_t SizeOfImage;                  /* 0x38  الحجم الافتراضي للصورة كاملة */
    uint32_t SizeOfHeaders;                /* 0x3C */
    uint32_t CheckSum;                     /* 0x40 */
    uint16_t Subsystem;                    /* 0x44  GUI / CUI، إلخ */
    uint16_t DllCharacteristics;           /* 0x46  مصفّات التحصين */
    uint64_t SizeOfStackReserve;           /* 0x48 */
    uint64_t SizeOfStackCommit;            /* 0x50 */
    uint64_t SizeOfHeapReserve;            /* 0x58 */
    uint64_t SizeOfHeapCommit;             /* 0x60 */
    uint32_t LoaderFlags;                  /* 0x68 */
    uint32_t NumberOfRvaAndSizes;          /* 0x6C  عدد أدلة البيانات */
    IMAGE_DATA_DIRECTORY DataDirectory[16]; /* 0x70 */
} IMAGE_OPTIONAL_HEADER64;

typedef struct _IMAGE_OPTIONAL_HEADER32 {   /* تخطيط PE32 (32-بت) */
    uint16_t Magic;                    /* 0x00  0x10B */
    uint8_t  MajorLinkerVersion;       /* 0x02 */
    uint8_t  MinorLinkerVersion;       /* 0x03 */
    uint32_t SizeOfCode;               /* 0x04 */
    uint32_t SizeOfInitializedData;    /* 0x08 */
    uint32_t SizeOfUninitializedData;  /* 0x0C */
    uint32_t AddressOfEntryPoint;      /* 0x10  RVA لنقطة الدخول */
    uint32_t BaseOfCode;               /* 0x14  RVA لبداية .text */
    uint32_t BaseOfData;               /* 0x18  RVA لبداية .data (في PE32 فقط) */
    uint32_t ImageBase;                /* 0x1C  عنوان التحميل المفضل (4 بايتات!) */
    uint32_t SectionAlignment;         /* 0x20 */
    uint32_t FileAlignment;            /* 0x24 */
    uint16_t MajorOperatingSystemVersion;  /* 0x28 */
    uint16_t MinorOperatingSystemVersion;  /* 0x2A */
    uint16_t MajorImageVersion;            /* 0x2C */
    uint16_t MinorImageVersion;            /* 0x2E */
    uint16_t MajorSubsystemVersion;        /* 0x30 */
    uint16_t MinorSubsystemVersion;        /* 0x32 */
    uint32_t Win32VersionValue;            /* 0x34 */
    uint32_t SizeOfImage;                  /* 0x38 */
    uint32_t SizeOfHeaders;                /* 0x3C */
    uint32_t CheckSum;                     /* 0x40 */
    uint16_t Subsystem;                    /* 0x44 */
    uint16_t DllCharacteristics;           /* 0x46 */
    uint32_t SizeOfStackReserve;           /* 0x48 */
    uint32_t SizeOfStackCommit;            /* 0x4C */
    uint32_t SizeOfHeapReserve;            /* 0x50 */
    uint32_t SizeOfHeapCommit;             /* 0x54 */
    uint32_t LoaderFlags;                  /* 0x58 */
    uint32_t NumberOfRvaAndSizes;          /* 0x5C */
    IMAGE_DATA_DIRECTORY DataDirectory[16]; /* 0x60 */
} IMAGE_OPTIONAL_HEADER32;

#define IMAGE_NT_OPTIONAL_HDR32_MAGIC 0x10B
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC 0x20B


#define IMAGE_DIRECTORY_ENTRY_EXPORT     0
#define IMAGE_DIRECTORY_ENTRY_IMPORT     1
#define IMAGE_DIRECTORY_ENTRY_RESOURCE   2
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION  3
#define IMAGE_DIRECTORY_ENTRY_BASERELOC  5
#define IMAGE_DIRECTORY_ENTRY_TLS        9

#define IMAGE_SUBSYSTEM_WINDOWS_GUI     2
#define IMAGE_SUBSYSTEM_WINDOWS_CUI     3


/* --- جدول الأقسام --- */
typedef struct _IMAGE_SECTION_HEADER {
    uint8_t  Name[8];              /* 0x00  اسم القسم (8 محارف، غير منتهٍ بـ NUL) */
    uint32_t VirtualSize;          /* 0x08  حجم القسم عند تعيينه في الذاكرة */
    uint32_t VirtualAddress;       /* 0x0C  RVA للقسم في الذاكرة */
    uint32_t SizeOfRawData;        /* 0x10  حجم بيانات القسم على القرص */
    uint32_t PointerToRawData;     /* 0x14  إزاحة الملف حيث تبدأ البيانات الخام */
    uint32_t PointerToRelocations; /* 0x18  تُستخدم في ملفات الكائن (.obj) فقط */
    uint32_t PointerToLinenumbers; /* 0x1C  أرقام أسطر COFF (نادرة الاستخدام) */
    uint16_t NumberOfRelocations;  /* 0x20  ملفات الكائن فقط */
    uint16_t NumberOfLinenumbers;  /* 0x22 */
    uint32_t Characteristics;      /* 0x24  مصفّات: كود/بيانات + قراءة/كتابة/تنفيذ */
} IMAGE_SECTION_HEADER;            /* المجموع = 40 بايت */

#define IMAGE_SCN_CNT_CODE               0x00000020
#define IMAGE_SCN_CNT_INITIALIZED_DATA   0x00000040
#define IMAGE_SCN_CNT_UNINITIALIZED_DATA 0x00000080
#define IMAGE_SCN_MEM_EXECUTE            0x20000000
#define IMAGE_SCN_MEM_READ               0x40000000
#define IMAGE_SCN_MEM_WRITE              0x80000000


/* --- جدول الاستيراد --- */
typedef struct _IMAGE_IMPORT_DESCRIPTOR {
    uint32_t OriginalFirstThunk; /* 0x00  RVA لجدول ILT (جدول بحث الاستيراد) */
    uint32_t TimeDateStamp;      /* 0x04  معلومات الربط */
    uint32_t ForwarderChain;     /* 0x08  فهرس أول مُعاد توجيه (نادر) */
    uint32_t Name;               /* 0x0C  RVA لسلسلة اسم الـ DLL */
    uint32_t FirstThunk;         /* 0x10  RVA لجدول IAT (جدول عناوين الاستيراد) */
} IMAGE_IMPORT_DESCRIPTOR;       /* المجموع = 20 بايت */

typedef struct _IMAGE_IMPORT_BY_NAME {
    uint16_t Hint;              /* 0x00  فهرس تلميح داخل تصديرات الـ DLL */
    char     Name[1];           /* 0x02  اسم الدالة (منتهٍ بـ NUL) */
} IMAGE_IMPORT_BY_NAME;


/* --- إعادة التأسيس (.reloc) --- */
typedef struct _IMAGE_BASE_RELOCATION {
    uint32_t VirtualAddress;   /* 0x00  RVA حيث تُطبَّق مدخلات هذه الكتلة */
    uint32_t SizeOfBlock;      /* 0x04  الحجم الكلي: رأس (8) + مدخلات بايتين لكلٍّ */
} IMAGE_BASE_RELOCATION;       /* المجموع = 8 بايت */

/* كل مدخل تالٍ هو uint16_t: الربع الأعلى = النوع، و12 بتًا السفلى = الإزاحة */
#define IMAGE_REL_BASED_ABSOLUTE   0    /* حشْو فقط، يُتجاهل */
#define IMAGE_REL_BASED_HIGH       1
#define IMAGE_REL_BASED_LOW        2
#define IMAGE_REL_BASED_HIGHLOW    3    /* x86: عنوان مطلق (VA) بـ 32 بت يُرقَّع */
#define IMAGE_REL_BASED_DIR64      10   /* x64: عنوان مطلق (VA) بـ 64 بت يُرقَّع */


/* --- جدول التصدير (.edata) --- */
typedef struct _IMAGE_EXPORT_DIRECTORY {
    uint32_t Characteristics;      /* 0x00  محجوز، دائمًا 0 */
    uint32_t TimeDateStamp;        /* 0x04 */
    uint16_t MajorVersion;         /* 0x08 */
    uint16_t MinorVersion;         /* 0x0A */
    uint32_t Name;                 /* 0x0C  RVA لسلسلة اسم الـ DLL */
    uint32_t Base;                 /* 0x10  أول رقم ترتيبي */
    uint32_t NumberOfFunctions;    /* 0x14  حجم جدول EAT */
    uint32_t NumberOfNames;        /* 0x18  حجم جدول ENT (التصديرات المسماة) */
    uint32_t AddressOfFunctions;   /* 0x1C  RVA لجدول EAT (جدول عناوين التصدير) */
    uint32_t AddressOfNames;       /* 0x20  RVA لجدول ENT (جدول أسماء التصدير) */
    uint32_t AddressOfNameOrdinals;/* 0x24  RVA لجدول EOT (فهرس الترتيب -> EAT) */
} IMAGE_EXPORT_DIRECTORY;          /* المجموع = 40 بايت */


/* --- TLS (التخزين المحلي للخيط) ---
   ملاحظة: الدليل يستخدم عناوين مطلقة (VA) وليس RVAs! */
typedef struct _IMAGE_TLS_DIRECTORY64 {   /* PE32+ */
    uint64_t StartAddressOfRawData; /* 0x00  VA لبيانات قالب TLS */
    uint64_t EndAddressOfRawData;   /* 0x08  VA لنهاية القالب */
    uint64_t AddressOfIndex;        /* 0x10  VA لمعرّف TLS (dword) */
    uint64_t AddressOfCallBacks;    /* 0x18  VA لمصفوفة الدوال الاستدعائية (منتهية بـ 0) */
    uint32_t SizeOfZeroFill;        /* 0x20  بايتات صفرية تُضاف بعد القالب */
    uint32_t Characteristics;       /* 0x24  معلومات المحاذاة */
} IMAGE_TLS_DIRECTORY64;            /* المجموع = 40 بايت */

typedef struct _IMAGE_TLS_DIRECTORY32 {   /* PE32 */
    uint32_t StartAddressOfRawData;
    uint32_t EndAddressOfRawData;
    uint32_t AddressOfIndex;
    uint32_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    uint32_t Characteristics;
} IMAGE_TLS_DIRECTORY32;            /* المجموع = 24 بايت */

#endif /* PE_H */