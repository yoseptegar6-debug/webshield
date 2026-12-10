# WebShield — Pendeteksi Trojan, Malware & Keamanan Website

![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0284c7?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.12%20(Zero%20Deps)-10b981?style=flat-square)
![Release](https://img.shields.io/badge/Download-WebShield.exe-0ea5e9?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-64748b?style=flat-square)

**WebShield** adalah aplikasi pemindai keamanan URL lokal untuk Windows yang membantu memeriksa apakah suatu website aman dikunjungi sebelum dibuka di browser. WebShield bekerja secara **pasif** (tidak mengeksekusi JavaScript dan tidak mengunduh file ke disk) untuk mengidentifikasi potensi **Trojan, Ransomware, Phishing, Adware/Malvertising, Situs Crack, Drive-by Download, dan Cryptojacking**.

🌐 **Halaman Portofolio Proyek:** https://yoseptegar6-debug.github.io/webshield/  
⬇️ **Unduh Aplikasi Windows (.exe):** [Releases v1.0.0 — WebShield.exe](https://github.com/yoseptegar6-debug/webshield/releases/latest)

---

## Fitur Utama

1. **Verdict & Skor Risiko Instan (0–100)**
   - **AMAN (Hijau)**: Domain terverifikasi aman atau tidak ditemukan pola ancaman.
   - **WASPADA (Kuning)**: Ditemukan indikator risiko (HTTP tanpa enkripsi, pemendek URL, pengalihan lintas domain, dll).
   - **BERBAHAYA (Merah)**: Indikasi kuat Trojan/Malware/Phishing — tombol buka tautan diblokir otomatis.
2. **Deteksi Multi-Lapis (4 Layer)**
   - **Layer 1 — Struktur URL & Heuristik Malware**: Mendeteksi ekstensi file eksekusi berbahaya (`.exe`, `.msi`, `.scr`, `.bat`, `.ps1`, `.iso`, `.lnk`, `.apk`), penyamaran ekstensi ganda (*Fake PDF* seperti `dokumen.pdf.exe`), domain tiruan (*Typosquatting*), situs *crack/activator/mirror* ilegal, *TLD* berisiko tinggi, *URL shortener*, *Punycode*, dan trik `@`.
   - **Layer 2 — Inspeksi Jaringan & SSL/TLS**: Resolusi DNS, validasi sertifikat SSL/TLS, pelacakan rantai pengalihan (*redirect chain*), dan pemeriksaan *Security Headers* (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`).
   - **Layer 3 — Analisis HTML Pasif (Read-Only)**: Mendeteksi skrip iklan pop-under agresif (*Malvertising*), *iframe* tersembunyi (*Clickjacking*), skrip JavaScript terobfuskasi (`eval(atob)`, `fromCharCode`, pola `PowerShell/ActiveX`), permintaan izin notifikasi browser (*Browser Hijacking*), dan skrip *Cryptojacking*.
   - **Layer 4 — Threat Intelligence Global**: Integrasi langsung dengan database malware publik **URLhaus (abuse.ch)** serta dukungan opsional **VirusTotal API v3** (70+ mesin antivirus).
3. **Standalone `.exe` Tanpa Ribet**
   - Dikemas dengan PyInstaller menjadi satu file `WebShield.exe` (~8,8 MB) tanpa perlu menginstal Python atau dependensi pihak ketiga.

---

## Cara Menggunakan

### Opsi 1: Langsung Pakai di Windows (Disarankan)
1. Unduh **`WebShield.exe`** dari halaman [GitHub Releases](https://github.com/yoseptegar6-debug/webshield/releases/latest).
2. Klik dua kali `WebShield.exe`.
3. Browser akan otomatis terbuka ke dashboard **WebShield** (`http://127.0.0.1:8765`).
4. Tempelkan (paste) URL website yang ingin dicek, lalu klik **Periksa Keamanan**.

### Opsi 2: Menjalankan dari Kode Sumber (Python 3.10+)
```bash
python server.py --open
```
*Tidak memerlukan `pip install` karena seluruh backend ditulis menggunakan Python Standard Library.*

---

## Arsitektur Proyek

```text
webshield/
├── scanner.py          # Engine analisis keamanan URL 4-lapis (heuristik, SSL, HTML pasif, URLhaus, VirusTotal)
├── server.py           # Local ThreadingHTTPServer & REST API (/api/scan, /api/health)
├── static/
│   ├── index.html      # Dashboard antarmuka web WebShield
│   ├── style.css       # Desain dark cybersecurity UI responsif
│   └── app.js          # Logika klien, riwayat pemindaian lokal & modal API VirusTotal
├── docs/
│   └── index.html      # Halaman portofolio proyek (GitHub Pages)
└── PORTOFOLIO_WEBSHIELD.md
```

---

## Penulis
Dikembangkan oleh **Yosep Tegar Ireoko** (`@yoseptegar6-debug`).
