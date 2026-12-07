from __future__ import annotations

import json
import base64
import ipaddress
import queue
import sys
import threading
import tempfile
import tkinter as tk
import tkinter.font as tkfont
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox

from modules.site_scan import scan_site
from modules.server_scan import scan_server


APP_NAME = "VoidSec Scaner"
CHANNEL_URL = "https://t.me/VoidSec79"
BOT_URL = "https://t.me/VoidSec79_Bot"
GREEN = "#39ff14"

TEXT = {
    "en": {
        "tagline": "SITE SECURITY REVIEW  /  LOW-IMPACT MODE",
        "menu_title": "Choose a module",
        "menu_sub": "Select an available VoidSec tool to continue.",
        "site_scan": "Site scanner",
        "site_scan_sub": "Review public website pages and security configuration.",
        "server_scan": "Server scanner",
        "server_scan_sub": "Review common TCP ports and potentially exposed services on an authorized IP.",
        "menu_note": "More tools can be added here later.",
        "back": "← Main menu",
        "nav": "SITE SCANNER",
        "ready": "READY TO SCAN",
        "hero": "See your website's security posture.",
        "sub": "A careful, read-only review of public pages on a domain you own or are authorized to assess.",
        "target": "WEBSITE ADDRESS",
        "placeholder": "https://example.com",
        "scan": "Start scan",
        "scanning": "Scanning…",
        "pages": "PAGES REVIEWED",
        "issues": "OBSERVATIONS",
        "target_stat": "TARGET",
        "results": "Scan observations",
        "empty": "Your scan results will appear here.",
        "export": "Export report",
        "channel": "Telegram channel",
        "bot": "Open bot",
        "theme_dark": "Light mode",
        "theme_light": "Dark mode",
        "lang": "فارسی",
        "footer": "VoidSec  ·  Authorized assessments only  ·  GET requests only",
        "need_url": "Enter a website address first.",
        "bad_url": "Please enter a valid website address.",
        "done": "Scan complete",
        "error": "Scan failed",
        "unreachable": "The site could not be reached. No pages were reviewed, so this is not a clean security result.",
        "scan_errors": "Connection errors",
        "finding_name": "Name",
        "finding_type": "Type",
        "finding_details": "Details",
        "port": "Port",
        "need_consent": "Confirm that you own this server or have permission to scan it.",
        "bad_ip": "Enter a valid IPv4 or IPv6 address.",
        "confirm_authorized": "I own this server or have explicit permission to scan it.",
        "no_open_ports": "No common TCP ports from this limited list were reachable. This does not prove that the server is secure.",
        "server_ui": {
            "ready": "READY TO SCAN",
            "nav": "SERVER SCANNER",
            "hero": "Review the server's exposed services.",
            "sub": "A limited TCP reachability and service exposure review. It does not exploit services or test every vulnerability.",
            "target": "SERVER IP ADDRESS",
            "scan": "Start server scan",
            "scanning": "Checking common TCP ports…",
            "pages": "TCP PORTS CHECKED",
            "issues": "OBSERVATIONS",
            "target_stat": "TARGET IP",
            "results": "Server observations",
            "permission": "Only scan a server you own or have explicit permission to assess. Checks are limited to common TCP ports; no login or exploit attempts.",
            "empty": "Enter an IP address and confirm authorization to begin.",
            "report_name": "VoidSec_Server_Report",
        },
        "saved": "Report saved successfully.",
        "no_report": "There is no scan report to export yet.",
        "permission": "Run scans only on sites you own or are authorized to assess. This app does not exploit findings or submit forms.",
        "risk": {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"},
        "none": "No observations from these passive checks. This is not proof that the site is secure.",
        "report_name": "VoidSec_Site_Report",
        "finding_names": {
            "missing_security_header": "Missing security header",
            "cookie_without_secure": "Cookie missing Secure attribute",
            "cookie_without_httponly": "Cookie missing HttpOnly attribute",
            "insecure_form_action": "Insecure form destination",
            "password_in_get_form": "Password field in GET form",
            "mixed_content": "Mixed HTTP/HTTPS content",
            "technology_disclosure": "Server technology disclosure",
            "public_file_server_error": "Public file returned server error",
        },
        "finding_types": {
            "missing_security_header": "Security configuration",
            "cookie_without_secure": "Cookie security",
            "cookie_without_httponly": "Cookie security",
            "insecure_form_action": "Form transport security",
            "password_in_get_form": "Form handling",
            "mixed_content": "Transport security",
            "technology_disclosure": "Information disclosure",
            "public_file_server_error": "Availability observation",
            "database_service": "Database service exposure",
            "sensitive_service": "Sensitive service exposure",
            "plaintext_service": "Unencrypted service exposure",
            "remote_access": "Remote access service",
            "mail_service": "Mail service exposure",
            "dns_service": "DNS service exposure",
            "web_service": "Web service exposure",
            "tls_configuration": "TLS configuration observation",
        },
    },
    "fa": {
        "tagline": "بررسی امنیت وب‌سایت  /  حالت کم‌فشار",
        "menu_title": "یک بخش را انتخاب کن",
        "menu_sub": "برای ادامه یکی از ابزارهای VoidSec را انتخاب کن.",
        "site_scan": "اسکن وب‌سایت",
        "site_scan_sub": "بررسی صفحه‌های عمومی و تنظیمات امنیتی وب‌سایت.",
        "server_scan": "اسکن سرور",
        "server_scan_sub": "بررسی پورت‌های رایج TCP و سرویس‌های قابل‌دسترسی روی IP مجاز.",
        "menu_note": "بخش‌های دیگر بعداً به این منو اضافه می‌شوند.",
        "back": "بازگشت به منوی اصلی ←",
        "nav": "اسکن وب‌سایت",
        "ready": "آمادهٔ اسکن",
        "hero": "وضعیت امنیت وب‌سایتت را ببین.",
        "sub": "بررسی فقط‌خواندنی صفحه‌های عمومی دامنه‌ای که مالک آن هستی یا مجوز بررسی‌اش را داری.",
        "target": "نشانی وب‌سایت",
        "placeholder": "https://example.com",
        "scan": "شروع اسکن",
        "scanning": "در حال اسکن…",
        "pages": "صفحه‌های بررسی‌شده",
        "issues": "موارد مشاهده‌شده",
        "target_stat": "هدف اسکن",
        "results": "مشاهدات اسکن",
        "empty": "نتیجهٔ اسکن اینجا نمایش داده می‌شود.",
        "export": "ذخیرهٔ گزارش",
        "channel": "کانال تلگرام",
        "bot": "ورود به ربات",
        "theme_dark": "حالت روشن",
        "theme_light": "حالت تاریک",
        "lang": "English",
        "footer": "VoidSec  ·  فقط بررسی مجاز  ·  فقط درخواست GET",
        "need_url": "ابتدا نشانی وب‌سایت را وارد کن.",
        "bad_url": "لطفاً یک نشانی وب‌سایت معتبر وارد کن.",
        "done": "اسکن تمام شد",
        "error": "اسکن ناموفق بود",
        "unreachable": "سایت در دسترس نبود. هیچ صفحه‌ای بررسی نشد؛ بنابراین این نتیجه به معنی امن‌بودن سایت نیست.",
        "scan_errors": "خطاهای اتصال",
        "finding_name": "نام مورد",
        "finding_type": "نوع آسیب‌پذیری / مورد",
        "finding_details": "توضیحات",
        "port": "پورت",
        "need_consent": "تأیید کن که مالک سرور هستی یا اجازهٔ اسکن آن را داری.",
        "bad_ip": "یک نشانی IPv4 یا IPv6 معتبر وارد کن.",
        "confirm_authorized": "مالک این سرور هستم یا اجازهٔ صریح اسکن آن را دارم.",
        "no_open_ports": "از فهرست محدود پورت‌های رایج TCP پورتی در دسترس نبود؛ این نتیجه امن‌بودن سرور را ثابت نمی‌کند.",
        "server_ui": {
            "ready": "آمادهٔ اسکن",
            "nav": "اسکن سرور",
            "hero": "سرویس‌های در دسترس سرور را بررسی کن.",
            "sub": "بررسی محدود دسترسی TCP و سرویس‌های قابل‌مشاهده؛ این اسکن از سرویس‌ها سوءاستفاده نمی‌کند و همهٔ آسیب‌پذیری‌ها را نمی‌آزماید.",
            "target": "نشانی IP سرور",
            "scan": "شروع اسکن سرور",
            "scanning": "در حال بررسی پورت‌های رایج TCP…",
            "pages": "پورت‌های TCP بررسی‌شده",
            "issues": "موارد مشاهده‌شده",
            "target_stat": "IP هدف",
            "results": "مشاهدات سرور",
            "permission": "فقط سروری را اسکن کن که مالک آن هستی یا مجوز صریح بررسی‌اش را داری. بررسی به پورت‌های رایج TCP محدود است و ورود یا سوءاستفاده‌ای انجام نمی‌شود.",
            "empty": "برای شروع IP را وارد و مجوز اسکن را تأیید کن.",
            "report_name": "گزارش_سرور_VoidSec",
        },
        "saved": "گزارش با موفقیت ذخیره شد.",
        "no_report": "هنوز گزارشی برای ذخیره وجود ندارد.",
        "permission": "فقط سایت‌هایی را اسکن کن که مالکشان هستی یا مجوز بررسی‌شان را داری. برنامه از آسیب‌پذیری‌ها سوءاستفاده نمی‌کند و فرمی نمی‌فرستد.",
        "risk": {"high": "زیاد", "medium": "متوسط", "low": "کم", "info": "اطلاعاتی"},
        "none": "در این بررسی‌های غیرفعال موردی دیده نشد؛ این نتیجه تضمین امن‌بودن سایت نیست.",
        "report_name": "گزارش_اسکن_VoidSec",
        "finding_names": {
            "missing_security_header": "هدر امنیتی تنظیم‌نشده",
            "cookie_without_secure": "کوکی بدون ویژگی Secure",
            "cookie_without_httponly": "کوکی بدون ویژگی HttpOnly",
            "insecure_form_action": "مقصد ناامن فرم",
            "password_in_get_form": "فیلد گذرواژه در فرم GET",
            "mixed_content": "ترکیب محتوای HTTP و HTTPS",
            "technology_disclosure": "افشای فناوری سرور",
            "public_file_server_error": "خطای سرور در فایل عمومی",
        },
        "finding_types": {
            "missing_security_header": "تنظیمات امنیتی",
            "cookie_without_secure": "امنیت کوکی",
            "cookie_without_httponly": "امنیت کوکی",
            "insecure_form_action": "امنیت انتقال فرم",
            "password_in_get_form": "نحوهٔ ارسال فرم",
            "mixed_content": "امنیت انتقال محتوا",
            "technology_disclosure": "افشای اطلاعات",
            "public_file_server_error": "مشاهدهٔ دسترس‌پذیری",
            "database_service": "در معرض‌بودن دیتابیس",
            "sensitive_service": "در معرض‌بودن سرویس حساس",
            "plaintext_service": "سرویس بدون رمزنگاری",
            "remote_access": "سرویس دسترسی راه دور",
            "mail_service": "سرویس ایمیل",
            "dns_service": "سرویس DNS",
            "web_service": "سرویس وب",
            "tls_configuration": "مشاهدهٔ تنظیمات TLS",
        },
    },
}


class VoidSecApp:
    def __init__(self, root):
        self.root = root
        self.lang = "fa"
        self.dark = True
        self.busy = False
        self.scan_mode = "site"
        self.report = None
        self.server_authorized = tk.BooleanVar(master=root, value=False)
        self.events = queue.Queue()
        self.pulse = 0
        self.font = self._find_font()
        root.title(APP_NAME)
        root.geometry("1120x790")
        root.minsize(890, 660)
        root.configure(bg="#07100c")
        self._set_icon()
        self._build()
        self._apply_theme()
        self._translate()
        self._animate()
        self._poll_events()

    def _find_font(self):
        families = set(tkfont.families(self.root))
        # Tk's Windows font family list includes LMU Vazir when the user's Vazir font is installed.
        return "LMU Vazir" if "LMU Vazir" in families else "Segoe UI"

    def _set_icon(self):
        base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
        icon = base / "VoidSec-Site-Scaner.ico"
        if not icon.exists():
            encoded_icon = base / "VoidSec-Site-Scaner.ico.b64"
            if encoded_icon.exists():
                icon = Path(tempfile.gettempdir()) / "voidsec-scaner-icon.ico"
                try:
                    icon.write_bytes(base64.b64decode(encoded_icon.read_text(encoding="ascii")))
                except (OSError, ValueError):
                    icon = base / "missing-icon.ico"
        if icon.exists():
            try:
                self.root.iconbitmap(str(icon))
            except tk.TclError:
                pass

    def _build(self):
        self.shell = tk.Frame(self.root, padx=34, pady=25)
        self.shell.pack(fill="both", expand=True)

        self.menu_page = tk.Frame(self.shell)
        self.menu_page.pack(fill="both", expand=True)
        self.scan_page = tk.Frame(self.shell)

        self.top = tk.Frame(self.scan_page)
        self.top.pack(fill="x", pady=(0, 25))
        self.brand = tk.Frame(self.top)
        self.brand.pack(side="left", fill="x", expand=True)
        self.logo_canvas = tk.Canvas(self.brand, width=48, height=48, highlightthickness=0, bd=0)
        self.logo_canvas.pack(side="left", padx=(0, 13))
        asset_base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
        logo_path = asset_base / "assets" / "voidsec-logo.png"
        try:
            self.logo_image = tk.PhotoImage(file=str(logo_path))
            self.logo_canvas.create_image(24, 24, image=self.logo_image)
        except tk.TclError:
            encoded_logo = logo_path.with_name(logo_path.name + ".b64")
            try:
                self.logo_image = tk.PhotoImage(data=encoded_logo.read_text(encoding="ascii"))
                self.logo_canvas.create_image(24, 24, image=self.logo_image)
            except (tk.TclError, OSError):
                self.logo_image = None
                self.logo_canvas.create_oval(3, 3, 45, 45, outline=GREEN, width=2)
                self.logo_canvas.create_text(24, 24, text="V", fill=GREEN, font=("Segoe UI", 22, "bold"))
        self.brand_text = tk.Frame(self.brand)
        self.brand_text.pack(side="left", anchor="w")
        self.title_label = tk.Label(self.brand_text, text=APP_NAME, font=(self.font, 20, "bold"))
        self.title_label.pack(anchor="w")
        self.tagline_label = tk.Label(self.brand_text, font=(self.font, 8, "bold"))
        self.tagline_label.pack(anchor="w", pady=(2, 0))
        self.lang_btn = tk.Button(self.top, command=self._toggle_language, relief="flat", cursor="hand2", padx=14, pady=8, font=(self.font, 9, "bold"))
        self.lang_btn.pack(side="right", padx=(8, 0))
        self.theme_btn = tk.Button(self.top, command=self._toggle_theme, relief="flat", cursor="hand2", padx=14, pady=8, font=(self.font, 9))
        self.theme_btn.pack(side="right")
        self.back_btn = tk.Button(self.top, command=self._show_menu, relief="flat", cursor="hand2", padx=14, pady=8, font=(self.font, 9))
        self.back_btn.pack(side="right", padx=(0, 8))

        self.nav = tk.Frame(self.scan_page, padx=14, pady=12)
        self.nav.pack(fill="x", pady=(0, 22))
        self.nav_dot = tk.Canvas(self.nav, width=11, height=11, highlightthickness=0, bd=0)
        self.nav_dot.pack(side="left", padx=(0, 9))
        self.dot = self.nav_dot.create_oval(1, 1, 10, 10, fill=GREEN, outline="")
        self.nav_label = tk.Label(self.nav, font=(self.font, 9, "bold"))
        self.nav_label.pack(side="left")
        self.status_label = tk.Label(self.nav, font=(self.font, 9))
        self.status_label.pack(side="right")

        self.hero = tk.Frame(self.scan_page)
        self.hero.pack(fill="x", pady=(0, 20))
        self.hero_title = tk.Label(self.hero, font=(self.font, 22, "bold"), justify="left", anchor="w")
        self.hero_title.pack(anchor="w")
        self.hero_sub = tk.Label(self.hero, font=(self.font, 10), justify="left", anchor="w", wraplength=800)
        self.hero_sub.pack(anchor="w", pady=(7, 0))

        self.form = tk.Frame(self.scan_page, padx=18, pady=16)
        self.form.pack(fill="x", pady=(0, 18))
        self.target_label = tk.Label(self.form, font=(self.font, 8, "bold"))
        self.target_label.pack(anchor="w", pady=(0, 8))
        self.input_row = tk.Frame(self.form)
        self.input_row.pack(fill="x")
        self.url_entry = tk.Entry(self.input_row, font=("Segoe UI", 12), relief="flat", bd=0, insertwidth=2)
        self.url_entry.pack(side="left", fill="x", expand=True, ipady=12, padx=(0, 12))
        self.scan_btn = tk.Button(self.input_row, command=self._start_scan, relief="flat", cursor="hand2", padx=24, pady=10, font=(self.font, 10, "bold"))
        self.scan_btn.pack(side="right")
        self.permission_label = tk.Label(self.form, font=(self.font, 8), justify="left", anchor="w", wraplength=970)
        self.permission_label.pack(anchor="w", pady=(11, 0))
        self.auth_checkbox = tk.Checkbutton(
            self.form,
            variable=self.server_authorized,
            relief="flat",
            bd=0,
            selectcolor="#102319",
            activebackground="#0c1912",
            anchor="w",
            justify="left",
            wraplength=950,
            font=(self.font, 9),
        )

        self.stats = tk.Frame(self.scan_page)
        self.stats.pack(fill="x", pady=(0, 18))
        self.stat_cards = []
        for _ in range(3):
            card = tk.Frame(self.stats, padx=16, pady=13)
            card.pack(side="left", fill="x", expand=True, padx=(0, 10))
            value = tk.Label(card, text="—", font=("Segoe UI", 18, "bold"))
            value.pack(anchor="w")
            label = tk.Label(card, font=(self.font, 8, "bold"))
            label.pack(anchor="w", pady=(3, 0))
            self.stat_cards.append((card, value, label))

        self.results_card = tk.Frame(self.scan_page, padx=18, pady=14)
        self.results_card.pack(fill="both", expand=True)
        self.results_head = tk.Frame(self.results_card)
        self.results_head.pack(fill="x", pady=(0, 9))
        self.results_title = tk.Label(self.results_head, font=(self.font, 11, "bold"))
        self.results_title.pack(side="left")
        self.export_btn = tk.Button(self.results_head, command=self._export, relief="flat", cursor="hand2", padx=12, pady=6, font=(self.font, 8, "bold"))
        self.export_btn.pack(side="right")
        self.results_text = tk.Text(self.results_card, wrap="word", relief="flat", bd=0, padx=12, pady=10, font=(self.font, 9), spacing1=5, spacing3=4, state="disabled")
        self.results_text.pack(fill="both", expand=True)
        self.results_text.tag_configure("high", foreground="#ff5d73", font=(self.font, 9, "bold"))
        self.results_text.tag_configure("medium", foreground="#ffbd59", font=(self.font, 9, "bold"))
        self.results_text.tag_configure("low", foreground="#75d8ff", font=(self.font, 9, "bold"))
        self.results_text.tag_configure("info", foreground=GREEN, font=(self.font, 9, "bold"))
        self.results_text.tag_configure("muted", font=(self.font, 8))

        self.bottom = tk.Frame(self.scan_page)
        self.bottom.pack(fill="x", pady=(14, 0))
        self.footer = tk.Label(self.bottom, font=(self.font, 8))
        self.footer.pack(side="left")
        self.bot_btn = tk.Button(self.bottom, command=lambda: webbrowser.open(BOT_URL), relief="flat", cursor="hand2", padx=12, pady=7, font=(self.font, 8, "bold"))
        self.bot_btn.pack(side="right", padx=(8, 0))
        self.channel_btn = tk.Button(self.bottom, command=lambda: webbrowser.open(CHANNEL_URL), relief="flat", cursor="hand2", padx=12, pady=7, font=(self.font, 8, "bold"))
        self.channel_btn.pack(side="right")
        self.url_entry.bind("<Return>", lambda _event: self._start_scan())
        self._build_menu()

    def _build_menu(self):
        self.menu_top = tk.Frame(self.menu_page)
        self.menu_top.pack(fill="x", pady=(0, 35))
        self.menu_brand = tk.Frame(self.menu_top)
        self.menu_brand.pack(side="left", fill="x", expand=True)
        self.menu_logo = tk.Canvas(self.menu_brand, width=48, height=48, highlightthickness=0, bd=0)
        self.menu_logo.pack(side="left", padx=(0, 13))
        if self.logo_image:
            self.menu_logo.create_image(24, 24, image=self.logo_image)
        else:
            self.menu_logo.create_oval(3, 3, 45, 45, outline=GREEN, width=2)
            self.menu_logo.create_text(24, 24, text="V", fill=GREEN, font=("Segoe UI", 22, "bold"))
        self.menu_brand_text = tk.Frame(self.menu_brand)
        self.menu_brand_text.pack(side="left", anchor="w")
        self.menu_app_title = tk.Label(self.menu_brand_text, text=APP_NAME, font=(self.font, 22, "bold"))
        self.menu_app_title.pack(anchor="w")
        self.menu_tagline = tk.Label(self.menu_brand_text, font=(self.font, 8, "bold"))
        self.menu_tagline.pack(anchor="w", pady=(3, 0))
        self.menu_lang_btn = tk.Button(self.menu_top, command=self._toggle_language, relief="flat", cursor="hand2", padx=14, pady=8, font=(self.font, 9, "bold"))
        self.menu_lang_btn.pack(side="right", padx=(8, 0))
        self.menu_theme_btn = tk.Button(self.menu_top, command=self._toggle_theme, relief="flat", cursor="hand2", padx=14, pady=8, font=(self.font, 9))
        self.menu_theme_btn.pack(side="right")

        self.menu_body = tk.Frame(self.menu_page)
        self.menu_body.pack(fill="both", expand=True)
        self.menu_heading = tk.Label(self.menu_body, font=(self.font, 24, "bold"))
        self.menu_heading.pack(anchor="w", pady=(35, 7))
        self.menu_description = tk.Label(self.menu_body, font=(self.font, 10), wraplength=700, justify="left", anchor="w")
        self.menu_description.pack(anchor="w", pady=(0, 25))
        self.scanner_tile = tk.Frame(self.menu_body, padx=22, pady=20, cursor="hand2")
        self.scanner_tile.pack(fill="x", pady=(0, 14))
        self.scanner_open_btn = tk.Button(self.scanner_tile, command=self._open_scanner, relief="flat", cursor="hand2", padx=20, pady=10, font=(self.font, 12, "bold"))
        self.scanner_open_btn.pack(anchor="w")
        self.scanner_sub = tk.Label(self.scanner_tile, font=(self.font, 9), justify="left", anchor="w")
        self.scanner_sub.pack(anchor="w", pady=(12, 0))
        self.server_tile = tk.Frame(self.menu_body, padx=22, pady=20, cursor="hand2")
        self.server_tile.pack(fill="x", pady=(0, 14))
        self.server_tile.pack_configure(before=self.scanner_tile)
        self.server_open_btn = tk.Button(self.server_tile, command=self._open_server_scanner, relief="flat", cursor="hand2", padx=20, pady=10, font=(self.font, 12, "bold"))
        self.server_open_btn.pack(anchor="w")
        self.server_sub = tk.Label(self.server_tile, font=(self.font, 9), justify="left", anchor="w")
        self.server_sub.pack(anchor="w", pady=(12, 0))
        self.menu_note_label = tk.Label(self.menu_body, font=(self.font, 8))
        self.menu_note_label.pack(anchor="w", pady=(2, 0))
        self.menu_bottom = tk.Frame(self.menu_page)
        self.menu_bottom.pack(fill="x", pady=(20, 0))
        self.menu_footer = tk.Label(self.menu_bottom, font=(self.font, 8))
        self.menu_footer.pack(side="left")
        self.menu_bot_btn = tk.Button(self.menu_bottom, command=lambda: webbrowser.open(BOT_URL), relief="flat", cursor="hand2", padx=12, pady=7, font=(self.font, 8, "bold"))
        self.menu_bot_btn.pack(side="right", padx=(8, 0))
        self.menu_channel_btn = tk.Button(self.menu_bottom, command=lambda: webbrowser.open(CHANNEL_URL), relief="flat", cursor="hand2", padx=12, pady=7, font=(self.font, 8, "bold"))
        self.menu_channel_btn.pack(side="right")

    def _palette(self):
        if self.dark:
            return {"bg": "#07100c", "surface": "#0c1912", "panel": "#102319", "border": "#1c3826", "fg": "#e6f4e9", "muted": "#83a18b", "entry": "#09150e", "button": "#102319", "green": GREEN}
        return {"bg": "#f2f7f3", "surface": "#ffffff", "panel": "#e8f2ea", "border": "#cbdccf", "fg": "#13271a", "muted": "#557260", "entry": "#f7fbf8", "button": "#e8f2ea", "green": "#168a2b"}

    def _apply_theme(self):
        p = self._palette()
        self.root.configure(bg=p["bg"])
        self.shell.configure(bg=p["bg"])
        for frame in (self.menu_page, self.menu_top, self.menu_brand, self.menu_brand_text, self.menu_body, self.menu_bottom):
            frame.configure(bg=p["bg"])
        self.menu_logo.configure(bg=p["bg"])
        self.menu_app_title.configure(bg=p["bg"], fg=p["fg"])
        self.menu_tagline.configure(bg=p["bg"], fg=p["muted"])
        self.menu_heading.configure(bg=p["bg"], fg=p["fg"])
        self.menu_description.configure(bg=p["bg"], fg=p["muted"])
        self.menu_note_label.configure(bg=p["bg"], fg=p["muted"])
        self.menu_footer.configure(bg=p["bg"], fg=p["muted"])
        self.scanner_tile.configure(bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
        self.scanner_sub.configure(bg=p["surface"], fg=p["muted"])
        self.scanner_open_btn.configure(bg=p["green"], fg="#041006" if self.dark else "#ffffff", activebackground=p["green"], activeforeground="#041006" if self.dark else "#ffffff")
        self.server_tile.configure(bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
        self.server_sub.configure(bg=p["surface"], fg=p["muted"])
        self.server_open_btn.configure(bg=p["button"], fg=p["fg"], activebackground=p["border"], activeforeground=p["fg"])
        self.top.configure(bg=p["bg"])
        self.brand.configure(bg=p["bg"])
        self.brand_text.configure(bg=p["bg"])
        self.logo_canvas.configure(bg=p["bg"])
        self.title_label.configure(bg=p["bg"], fg=p["fg"])
        self.tagline_label.configure(bg=p["bg"], fg=p["muted"])
        self.hero.configure(bg=p["bg"])
        self.hero_title.configure(bg=p["bg"], fg=p["fg"])
        self.hero_sub.configure(bg=p["bg"], fg=p["muted"])
        self.nav.configure(bg=p["panel"], highlightbackground=p["border"], highlightthickness=1)
        self.nav_label.configure(bg=p["panel"], fg=p["green"])
        self.status_label.configure(bg=p["panel"], fg=p["muted"])
        self.nav_dot.configure(bg=p["panel"])
        for frame in (self.form, self.results_card):
            frame.configure(bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
        self.target_label.configure(bg=p["surface"], fg=p["muted"])
        self.input_row.configure(bg=p["surface"])
        self.url_entry.configure(bg=p["entry"], fg=p["fg"], insertbackground=p["green"], selectbackground=p["green"], selectforeground=p["bg"])
        self.permission_label.configure(bg=p["surface"], fg=p["muted"])
        self.auth_checkbox.configure(bg=p["surface"], fg=p["fg"], activeforeground=p["fg"], activebackground=p["surface"], selectcolor=p["panel"])
        self.scan_btn.configure(bg=p["green"], fg="#041006" if self.dark else "#ffffff", activebackground=p["green"], activeforeground="#041006" if self.dark else "#ffffff")
        for card, value, label in self.stat_cards:
            card.configure(bg=p["surface"], highlightbackground=p["border"], highlightthickness=1)
            value.configure(bg=p["surface"], fg=p["green"])
            label.configure(bg=p["surface"], fg=p["muted"])
        self.results_head.configure(bg=p["surface"])
        self.results_title.configure(bg=p["surface"], fg=p["fg"])
        self.results_text.configure(bg=p["entry"], fg=p["fg"], insertbackground=p["fg"])
        self.bottom.configure(bg=p["bg"])
        self.footer.configure(bg=p["bg"], fg=p["muted"])
        for btn in (self.lang_btn, self.theme_btn, self.back_btn, self.export_btn, self.channel_btn, self.bot_btn,
                    self.menu_lang_btn, self.menu_theme_btn, self.menu_channel_btn, self.menu_bot_btn):
            btn.configure(bg=p["button"], fg=p["fg"], activebackground=p["border"], activeforeground=p["fg"])

    def _translate(self):
        t = TEXT[self.lang]
        ui = t["server_ui"] if self.scan_mode == "server" else t
        self.menu_tagline.configure(text=t["tagline"])
        self.menu_heading.configure(text=t["menu_title"])
        self.menu_description.configure(text=t["menu_sub"])
        self.scanner_open_btn.configure(text=t["site_scan"])
        self.scanner_sub.configure(text=t["site_scan_sub"])
        self.server_open_btn.configure(text=t["server_scan"])
        self.server_sub.configure(text=t["server_scan_sub"])
        self.menu_note_label.configure(text=t["menu_note"])
        self.menu_footer.configure(text=t["footer"])
        self.menu_channel_btn.configure(text=t["channel"])
        self.menu_bot_btn.configure(text=t["bot"])
        self.menu_lang_btn.configure(text=t["lang"])
        self.menu_theme_btn.configure(text=t["theme_dark"] if self.dark else t["theme_light"])
        self.tagline_label.configure(text=t["tagline"])
        self.nav_label.configure(text=ui["nav"])
        self.status_label.configure(text=ui["ready"] if not self.busy else ui["scanning"])
        self.hero_title.configure(text=ui["hero"])
        self.hero_sub.configure(text=ui["sub"])
        self.target_label.configure(text=ui["target"])
        self.url_entry.configure(justify="right" if self.lang == "fa" else "left")
        self.scan_btn.configure(text=ui["scanning"] if self.busy else ui["scan"], state="disabled" if self.busy else "normal")
        self.permission_label.configure(text=ui["permission"])
        if self.scan_mode == "server":
            self.auth_checkbox.configure(text=t["confirm_authorized"])
            if not self.auth_checkbox.winfo_manager():
                self.auth_checkbox.pack(anchor="w", pady=(8, 0))
        else:
            self.auth_checkbox.pack_forget()
        for (card, value, label), title in zip(self.stat_cards, (ui["pages"], ui["issues"], ui["target_stat"])):
            label.configure(text=title)
        self.results_title.configure(text=ui["results"])
        self.export_btn.configure(text=t["export"])
        self.footer.configure(text=t["footer"])
        self.channel_btn.configure(text=t["channel"])
        self.bot_btn.configure(text=t["bot"])
        self.lang_btn.configure(text=t["lang"])
        self.theme_btn.configure(text=t["theme_dark"] if self.dark else t["theme_light"])
        self.back_btn.configure(text=t["back"], state="disabled" if self.busy else "normal")
        if not self.report:
            self._set_results(t["scanning"] if self.busy else ui["empty"] if self.scan_mode == "server" else t["empty"])
        elif self.report:
            self._render_report()

    def _set_results(self, text):
        self.results_text.configure(state="normal")
        self.results_text.delete("1.0", "end")
        self.results_text.insert("1.0", text)
        self.results_text.configure(state="disabled")

    def _toggle_language(self):
        self.lang = "en" if self.lang == "fa" else "fa"
        self._translate()

    def _toggle_theme(self):
        self.dark = not self.dark
        self._apply_theme()
        self._translate()

    def _open_scanner(self):
        self.scan_mode = "site"
        self.report = None
        self.server_authorized.set(False)
        for _card, value, _label in self.stat_cards:
            value.configure(text="—", font=("Segoe UI", 18, "bold"))
        self._translate()
        self.menu_page.pack_forget()
        self.scan_page.pack(fill="both", expand=True)

    def _open_server_scanner(self):
        self.scan_mode = "server"
        self.report = None
        self.server_authorized.set(False)
        self.url_entry.delete(0, "end")
        for _card, value, _label in self.stat_cards:
            value.configure(text="—", font=("Segoe UI", 18, "bold"))
        self._translate()
        self.menu_page.pack_forget()
        self.scan_page.pack(fill="both", expand=True)
        self.url_entry.focus_set()

    def _show_menu(self):
        self.scan_page.pack_forget()
        self.menu_page.pack(fill="both", expand=True)

    def _animate(self):
        self.pulse = (self.pulse + 1) % 24
        color = GREEN if self.dark or self.pulse < 12 else "#168a2b"
        self.nav_dot.itemconfigure(self.dot, fill=color)
        self.root.after(85, self._animate)

    def _start_scan(self):
        address = self.url_entry.get().strip()
        if not address:
            messagebox.showinfo(APP_NAME, TEXT[self.lang]["need_url"] if self.scan_mode == "site" else TEXT[self.lang]["bad_ip"])
            return
        if self.scan_mode == "server":
            if not self.server_authorized.get():
                messagebox.showwarning(APP_NAME, TEXT[self.lang]["need_consent"])
                return
            try:
                ipaddress.ip_address(address)
            except ValueError:
                messagebox.showerror(APP_NAME, TEXT[self.lang]["bad_ip"])
                return
        if self.busy:
            return
        self.busy = True
        self.report = None
        self._translate()
        ui = TEXT[self.lang]["server_ui"] if self.scan_mode == "server" else TEXT[self.lang]
        self.status_label.configure(text=ui["scanning"])
        self._set_results(ui["scanning"])

        def progress(done, total, page):
            self.events.put(("progress", done, total, page))

        def worker():
            try:
                if self.scan_mode == "server":
                    data = scan_server(address, progress=progress)
                else:
                    data = scan_site(address, max_pages=60, progress=progress)
                self.events.put(("done", data))
            except Exception as exc:
                self.events.put(("error", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_events(self):
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == "progress":
                    _kind, done, total, _page = event
                    ui = TEXT[self.lang]["server_ui"] if self.scan_mode == "server" else TEXT[self.lang]
                    self.status_label.configure(text=f"{ui['scanning']}  {done}/{total}")
                elif event[0] == "done":
                    self.busy = False
                    self.report = event[1]
                    self._translate()
                    self._render_report()
                    no_site_pages = self.scan_mode == "site" and not self.report["pages_scanned"] and self.report["errors"]
                    status_key = "unreachable" if no_site_pages else "done"
                    self.status_label.configure(text=TEXT[self.lang][status_key])
                elif event[0] == "error":
                    self.busy = False
                    self._translate()
                    self.status_label.configure(text=TEXT[self.lang]["error"])
                    messagebox.showerror(APP_NAME, event[1])
        except queue.Empty:
            pass
        self.root.after(120, self._poll_events)

    def _render_report(self):
        data = self.report
        t = TEXT[self.lang]
        ui = t["server_ui"] if self.scan_mode == "server" else t
        checked = data["ports_checked"] if self.scan_mode == "server" else data["pages_scanned"]
        self.stat_cards[0][1].configure(text=str(checked))
        self.stat_cards[1][1].configure(text=str(len(data["findings"])))
        host = data["target"] if self.scan_mode == "server" else data["hostname"]
        self.stat_cards[2][1].configure(text=host[:24] + ("…" if len(host) > 24 else ""), font=(self.font, 11, "bold"))
        self.results_text.configure(state="normal")
        self.results_text.delete("1.0", "end")
        if not data["findings"]:
            if self.scan_mode == "server":
                self.results_text.insert("end", t["no_open_ports"] + "\n", "muted")
            elif not data["pages_scanned"] and data["errors"]:
                self.results_text.insert("end", t["unreachable"] + "\n\n", "medium")
            else:
                self.results_text.insert("end", t["none"] + "\n", "muted")
        else:
            for index, finding in enumerate(data["findings"], 1):
                severity = finding["severity"]
                label = t["risk"].get(severity, severity.upper())
                name = t["finding_names"].get(finding["type"], finding.get("name", finding["type"]))
                kind = t["finding_types"].get(finding["type"], finding["type"])
                self.results_text.insert("end", f"{index:02d}  {label}\n", severity)
                self.results_text.insert("end", f"     {t['finding_name']}: {name}\n")
                self.results_text.insert("end", f"     {t['finding_type']}: {kind} ({finding['type']})\n")
                if finding.get("port"):
                    self.results_text.insert("end", f"     {t['port']}: {finding['port']}/TCP\n")
                self.results_text.insert("end", f"     {t['finding_details']}: {finding['message']}\n")
                if finding.get("evidence"):
                    self.results_text.insert("end", f"     {finding['evidence']}\n", "muted")
                if finding.get("page"):
                    self.results_text.insert("end", f"     {finding['page']}\n", "muted")
                self.results_text.insert("end", "\n")
        if data["errors"]:
            self.results_text.insert("end", f"\n{t['scan_errors']}:\n" + "\n".join(data["errors"]), "muted")
        self.results_text.configure(state="disabled")

    def _export(self):
        if not self.report:
            messagebox.showinfo(APP_NAME, TEXT[self.lang]["no_report"])
            return
        t = TEXT[self.lang]
        ui = t["server_ui"] if self.scan_mode == "server" else t
        default = f"{ui['report_name']}_{datetime.now():%Y%m%d_%H%M}.json"
        path = filedialog.asksaveasfilename(
            title=TEXT[self.lang]["export"],
            initialfile=default,
            defaultextension=".json",
            filetypes=[("JSON report", "*.json"), ("Text file", "*.txt")],
        )
        if not path:
            return
        if path.lower().endswith(".txt"):
            checked = self.report["ports_checked"] if self.scan_mode == "server" else self.report["pages_scanned"]
            lines = [f"VoidSec Scaner — {self.report['target']}", f"{ui['pages']}: {checked}", ""]
            for finding in self.report["findings"]:
                name = t["finding_names"].get(finding["type"], finding.get("name", finding["type"]))
                kind = t["finding_types"].get(finding["type"], finding["type"])
                lines.append(f"[{t['risk'].get(finding['severity'], finding['severity'].upper())}]")
                lines.append(f"{t['finding_name']}: {name}")
                lines.append(f"{t['finding_type']}: {kind} ({finding['type']})")
                if finding.get("port"):
                    lines.append(f"{t['port']}: {finding['port']}/TCP")
                lines.append(f"{t['finding_details']}: {finding['message']}")
                if finding.get("evidence"):
                    lines.append(f"  Evidence: {finding['evidence']}")
                if finding.get("page"):
                    lines.append(f"  Page: {finding['page']}")
                lines.append("")
            if self.report["errors"]:
                lines.extend([t["scan_errors"] + ":", *self.report["errors"]])
            Path(path).write_text("\n".join(lines), encoding="utf-8")
        else:
            Path(path).write_text(json.dumps(self.report, ensure_ascii=False, indent=2), encoding="utf-8")
        messagebox.showinfo(APP_NAME, TEXT[self.lang]["saved"])


def main():
    root = tk.Tk()
    VoidSecApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()

