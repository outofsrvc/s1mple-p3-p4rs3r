# s1mple-p3-p4rs3r

محلل ملفات PE (Portable Executable) مكتوب بلغة C من الصفر — مشروع تعليمي لفهم بنية ملفات ويندوز التنفيذية بالتفصيل، والتلاعب بها أمنياً.

---

## ما الذي يستطيع فعله؟

| الجدول | الحالة | المكان في الكود |
|---|---|---|
| DOS Header | ✅ | `headers.c` |
| توقيع NT + File/COFF Header | ✅ | `main.c` |
| Optional Header (PE32 / PE32+) | ✅ | `headers.c` |
| Data Directories | ✅ | `headers.c` |
| Section Table مع أذونات R/W/X | ✅ | `main.c` |
| Import Table (بالاسم وبالترتيب) | ✅ | `imports.c` |
| Export Table (مع Forwarding) | ✅ | `exports.c` |
| Base Relocations (HIGHLOW/DIR64) | ✅ | `relocs.c` |
| TLS Directory + Callbacks | ✅ | `tls.c` |

## البناء والتشغيل

يتطلب مترجم MinGW GCC (أو أي GCC يدعم Windows):

```
gcc -Wall main.c headers.c imports.c exports.c relocs.c tls.c pe_util.c -o s1mple-p3-p4rs3r.exe
```

ثم:

```
s1mple-p3-p4rs3r.exe <pe-file>
```

مثال:

```
s1mple-p3-p4rs3r.exe C:\Windows\System32\kernel32.dll
```

---

## بنية المشروع

```
src/
  pe.h          ← كل البنيات والثوابت (القاموس)
  pe_util.c/h   ← أدوات التحويل: rva_to_offset, va_to_offset, read_cstr, print_hex64
  headers.c/h   ← طباعة DOS / File / Optional / Sections
  imports.c/h   ← فكّ جدول الاستيراد
  exports.c/h   ← فكّ جدول التصدير
  relocs.c/h    ← فكّ جدول إعادة التأسيس
  tls.c/h       ← فكّ ترويسة TLS ومرور الدوال الاستدعائية
  main.c        ← الربط: فكّ الترويسات ثم استدعاء المحلّلين
```

---

## ملاحظات عملية (تعلمتها أثناء البناء)

- **`rva_to_offset`** هي قلب المشروع: تترجم العنوان النسبي (RVA) إلى موضع داخل ملف القرص، من خلال جدول الأقسام.
- **مؤشر `FILE*` لا يعرف بنية PE** — دائماً `fseek` صريح إلى مواضع محسوبة قبل كل قراءة (الواصفات/الثانكات/الكتل).
- **ترويسة TLS تستخدم عناوين مطلقة (VA)** وليس RVAs — لهذا نطبق `VA - ImageBase` أولاً.
- **MinGW 6.3 القديم لا يدعم `%llx/%llu`** — نطبع 64-بت كنصفين أو نحوّلها إلى `unsigned long`.
- **WOW64 redirection**: ملف 32-بت يقرأ `System32` فيصل فعلياً لنسخة 32-بت؛ استخدم `Sysnative` للوصول لملفات 64-بت الحقيقية.

---

## ماذا يتبع؟

- `.pdata` (استثناءات) / `.rsrc` (موردات) / Delay Imports
- حسابات العناوين الفعلية (VA) وإسناد كل بيانات لأحد الأقسام
- المرحلة الخامسة الأمنية: Process Hollowing, Reflective DLL Injection, Module/Header Stomping, PEB manipulation

> المشروع تعليمي بحت: الفهم العميق لبنية PE هو الطريق لفهم كيف تُخفي البرمجيات الخبيثة تنفيذها، وكيف تُصمَّم دفاعات ضده.