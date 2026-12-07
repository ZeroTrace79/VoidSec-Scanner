<div align="center">

# VOIDSEC SCANNER

### See the exposure. Understand the finding. Fix it responsibly.

A bilingual Windows desktop toolkit for reviewing websites and authorized server IPs.

[![Python](https://img.shields.io/badge/Python-3.10%2B-39FF14?style=for-the-badge&logo=python&logoColor=white&labelColor=07100c)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows-39FF14?style=for-the-badge&logo=windows&logoColor=white&labelColor=07100c)](#quick-start)
[![Languages](https://img.shields.io/badge/Languages-English%20%7C%20فارسی-39FF14?style=for-the-badge&labelColor=07100c)](#languages)
[![Scope](https://img.shields.io/badge/Scope-Authorized%20Only-39FF14?style=for-the-badge&labelColor=07100c)](#responsible-use)

[English](#english) · [فارسی](#فارسی) · [Quick start](#quick-start) · [Scope](#scan-scope)

</div>

---

<a id="english"></a>

## A practical starting point for security review

VoidSec Scanner opens with a simple module menu. Choose **Site Scanner** to inspect public pages or **Server Scanner** to review common TCP service exposure on an IP you are allowed to assess.

| Module | What it reports |
|:--|:--|
| **Site Scanner** | Security-header observations, cookie attributes, form transport, mixed HTTP/HTTPS content, and server headers across up to 60 same-host pages. |
| **Server Scanner** | Reachability of 24 common TCP ports, potentially exposed sensitive services, basic SSH/HTTP observations, and a basic TLS handshake summary. |

Each report presents severity, finding name, type, port or page, details, and available evidence. Export reports as JSON or TXT.

### Highlights

- Persian and English interface, with dark and light themes.
- Uses LMU Vazir when installed; falls back to Segoe UI.
- Asynchronous scans keep the interface responsive.
- IP input accepts IPv4 and IPv6 literals.
- Server scans require an authorization confirmation.
- Uses Python's standard library; PyInstaller is only needed to package the app.

## Quick start

1. Install Python 3.10+ with Tkinter enabled.
2. Run from this directory:

   ```powershell
   py app.py
   ```

   Or double-click `run_app.bat`.
3. Choose **Server Scanner** or **Site Scanner** from the menu.

### Build a standalone Windows app

```powershell
py -m pip install -r requirements-app.txt
.\build_windows.ps1
```

This creates `dist\VoidSec Scaner.exe`. The build script reconstructs the supplied icon/logo assets from their `.b64` source files when needed.

## Scan scope

### Site Scanner

- Reads same-host pages only, with a maximum crawl of 60 pages.
- Uses ordinary GET requests; it never submits forms or attempts passwords.
- Reports configuration observations. Missing headers or an HTTP form destination need manual review and are not automatic proof of a vulnerability.
- If the site cannot be reached, the result is marked as unreachable; zero findings is not presented as a clean scan.

### Server Scanner

- Checks a fixed list of 24 common TCP ports only. UDP and all-port scanning are not performed.
- Does not log in, brute-force, exploit, or change server state.
- An open database or management port is reported as a potential exposure. Confirm firewall rules, service binding, and intended access before classifying it as a vulnerability.
- TLS observation is limited; it does not validate hostname identity or audit every protocol and cipher.

These modules are not a substitute for a full vulnerability assessment. They do not guarantee discovery of every security issue.

## Project layout

```text
VoidSec-Scanner/
├── app.py
├── modules/
│   ├── site_scan.py
│   └── server_scan.py
├── assets/voidsec-logo.png.b64
├── VoidSec-Site-Scaner.ico.b64
├── requirements-app.txt
├── run_app.bat
└── build_windows.ps1
```

## Responsible use

Use this application only on systems you own or have explicit authorization to assess. Stay within the approved scope and review each finding manually before taking action.

---

<a id="فارسی"></a>

## راهنمای فارسی

**VoidSec Scanner** یک برنامهٔ ویندوزی با رابط فارسی و انگلیسی برای بررسی اولیهٔ وب‌سایت و سرویس‌های قابل‌دسترسی یک سرور مجاز است. پس از اجرا، از منوی برنامه **اسکن سایت** یا **اسکن سرور** را انتخاب کن.

| بخش | موارد گزارش‌شده |
|:--|:--|
| **اسکن سایت** | هدرهای امنیتی، ویژگی‌های کوکی، مقصد و روش فرم، محتوای HTTP در صفحهٔ HTTPS و اطلاعات هدر سرور؛ حداکثر ۶۰ صفحهٔ هم‌دامنه. |
| **اسکن سرور** | دسترسی به ۲۴ پورت رایج TCP، سرویس‌های حساسِ احتمالاً در معرض دسترسی، اطلاعات پایهٔ SSH/HTTP و خلاصهٔ handshake مربوط به TLS. |

هر مورد با شدت، نام، نوع، پورت یا صفحه، توضیح و شواهد موجود نشان داده می‌شود. خروجی JSON یا TXT قابل ذخیره است.

### امکانات

- رابط فارسی و انگلیسی، پوستهٔ تاریک و روشن.
- استفاده از فونت LMU Vazir در صورت نصب؛ در غیر این صورت Segoe UI.
- اجرای اسکن در پس‌زمینه تا رابط برنامه پاسخ‌گو بماند.
- پشتیبانی از IP نسخهٔ ۴ و ۶؛ اسکن سرور نیازمند تأیید مجوز است.
- وابستگی اجرایی ندارد؛ PyInstaller فقط برای ساخت فایل اجرایی لازم است.

## اجرای سریع

۱. Python نسخهٔ ۳.۱۰ یا جدیدتر را همراه Tkinter نصب کن.

۲. در همین پوشه اجرا کن:

```powershell
py app.py
```

یا فایل `run_app.bat` را دوبار کلیک کن. از منوی شروع، اسکن سایت یا سرور را انتخاب کن.

### ساخت برنامهٔ مستقل ویندوز

```powershell
py -m pip install -r requirements-app.txt
.\build_windows.ps1
```

فایل `dist\VoidSec Scaner.exe` ساخته می‌شود. اسکریپت ساخت، در صورت نیاز آیکون و لوگو را از فایل‌های منبع `.b64` بازسازی می‌کند.

## محدودهٔ اسکن

اسکن سایت تا ۶۰ صفحهٔ هم‌دامنه را فقط با درخواست GET می‌خواند؛ فرم ارسال نمی‌کند و گذرواژه‌ای را امتحان نمی‌کند. اگر سایت دریافت نشود، نتیجه «در دسترس نبود» است، نه اسکن امن.

اسکن سرور فقط ۲۴ پورت رایج TCP را بررسی می‌کند؛ UDP یا همهٔ پورت‌ها را اسکن نمی‌کند. ورود، حدس رمز، اکسپلویت و تغییر وضعیت سرور انجام نمی‌شود. سرویس دیتابیس یا مدیریتیِ در دسترس به‌عنوان **احتمال در معرض دسترسی بودن** گزارش می‌شود و باید فایروال و محدودهٔ دسترسی آن دستی بررسی شود.

این ابزار جایگزین ارزیابی کامل امنیتی نیست و کشف همهٔ آسیب‌پذیری‌ها را تضمین نمی‌کند. فقط سامانه‌هایی را بررسی کن که مالکشان هستی یا مجوز صریح داری.

---

<div align="center">

**VoidSec · یاد بگیر، مسئولانه بررسی کن، امن‌تر بساز.**

[کانال تلگرام](https://t.me/VoidSec79) · [ربات تلگرام](https://t.me/VoidSec79_Bot) · [GitHub](https://github.com/ZeroTrace79)

</div>
