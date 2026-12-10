# Portofolio Proyek — WebShield

## Ringkasan Eksekutif
- **Nama Proyek**: WebShield — Website Malware, Trojan & Threat Scanner
- **Peran**: Full-Stack Developer & Security Tooling Creator
- **Platform**: Windows Desktop (Standalone `.exe`) & Local Web Dashboard
- **Teknologi**: Python 3.12 (Standard Library), HTML5, CSS3, Vanilla JavaScript, PyInstaller, URLhaus API, VirusTotal API v3
- **Repositori GitHub**: https://github.com/yoseptegar6-debug/webshield
- **Halaman Portofolio Live**: https://yoseptegar6-debug.github.io/webshield/

---

## Latar Belakang Masalah
Banyak pengguna Windows di Indonesia—termasuk kalangan akademisi, pelajar, dan pekerja kantoran—sering terinfeksi **Trojan, Infostealer, Adware, atau Ransomware** saat mengakses situs unduhan gratis, jurnal/dokumen tidak resmi, situs *crack*, atau tautan *phishing* yang menyamar sebagai file `.pdf` atau situs resmi. Kebanyakan pengguna membuka tautan secara langsung di browser tanpa mengetahui risiko tersembunyi di balik URL tersebut.

## Solusi yang Dibangun
Saya merancang dan membangun **WebShield**, aplikasi lokal ringan yang memungkinkan pengguna menempelkan (paste) URL sebelum membukanya, lalu mendapatkan konfirmasi instan (**AMAN / WASPADA / BERBAHAYA**), **Skor Risiko (0–100)**, rincian jenis malware/ancaman, bukti teknis yang terdeteksi, penjelasan dampak risiko dalam bahasa Indonesia yang mudah dipahami, serta langkah pencegahan.

## Sorotan Teknis & Arsitektur
1. **Zero-Dependency Python Backend**: Dibangun murni dengan Python Standard Library (`http.server`, `ssl`, `socket`, `urllib`, `html.parser`, `difflib`) sehingga ringan, cepat, aman, dan bebas konflik dependensi.
2. **Inspeksi Pasif Tanpa Eksekusi**: Server lokal mengambil header & potongan HTML mentah (dibatasi 200 KB) secara *read-only* tanpa menjalankan JavaScript dan tanpa mengunduh file ke penyimpanan lokal.
3. **Deteksi 4 Lapis**:
   - Heuristik URL (*Double Extension* `.pdf.exe`, file eksekusi berbahaya, *Typosquatting*, *Punycode*, *URL Shortener*, situs *crack/piracy*, TLD berisiko tinggi).
   - Verifikasi jaringan & SSL/TLS (*DNS resolution*, masa berlaku/validitas sertifikat, pelacakan *redirect chain*, *Security Headers*).
   - Analisis HTML statis (*Malvertising/pop-under*, *hidden iframe/clickjacking*, *obfuscated JS*, pola *ActiveX/PowerShell*, *notification spam*, *cryptojacking*).
   - *Threat Intelligence* real-time via **URLhaus (abuse.ch)** dan integrasi opsional **VirusTotal API v3**.
4. **Distribusi Praktis (Single-File `.exe`)**: Dikompilasi dengan PyInstaller menjadi `WebShield.exe` (~8,86 MB) yang langsung membuka dashboard web di browser saat diklik dua kali.

## Dampak & Nilai Guna
- Memberikan lapisan perlindungan preventif sebelum pengguna mengklik tautan mencurigakan.
- Mengedukasi pengguna awam tentang jenis ancaman siber (Trojan, Ransomware, Phishing, Adware, Cryptojacking) beserta cara menghindarinya.
- Mudah dibagikan dan dijalankan di komputer Windows manapun tanpa instalasi rumit.
