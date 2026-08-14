# s1mple-p3-p4rs3r

محلل ملفات PE (Portable Executable) مكتوب بلغة C من الصفر — مشروع تعليمي لفهم بنية ملفات ويندوز التنفيذية.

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