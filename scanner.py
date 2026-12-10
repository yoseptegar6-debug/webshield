"""
WebShield - Multi-Layer Website Malware, Trojan & Threat Scanner
Menganalisis segala jenis website secara pasif (tanpa mengeksekusi skrip atau mengunduh file)
untuk mendeteksi Trojan, Ransomware, Phishing, Adware, Malvertising, Spyware, dan Cryptojacking.
"""

from __future__ import annotations

import base64
import datetime
import difflib
import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from typing import Any


# Daftar domain resmi populer lintas kategori (untuk verifikasi & deteksi situs tiruan/phishing)
TRUSTED_DOMAINS: dict[str, str] = {
    # Teknologi & Cloud
    "google.com": "Google (Resmi)",
    "microsoft.com": "Microsoft (Resmi)",
    "apple.com": "Apple (Resmi)",
    "github.com": "GitHub (Platform Kode Resmi)",
    "youtube.com": "YouTube (Resmi)",
    "whatsapp.com": "WhatsApp (Resmi)",
    "instagram.com": "Instagram (Resmi)",
    "facebook.com": "Facebook (Resmi)",
    "linkedin.com": "LinkedIn (Resmi)",
    "cloudflare.com": "Cloudflare (Resmi)",
    "adobe.com": "Adobe (Resmi)",
    "zoom.us": "Zoom (Resmi)",
    "dropbox.com": "Dropbox (Resmi)",
    "wikipedia.org": "Wikipedia (Resmi)",
    "netflix.com": "Netflix (Resmi)",
    "amazon.com": "Amazon (Resmi)",
    "paypal.com": "PayPal (Resmi)",
    # Perbankan & E-Commerce Indonesia
    "bca.co.id": "Bank BCA (Resmi)",
    "klikbca.com": "KlikBCA (Resmi)",
    "bri.co.id": "Bank BRI (Resmi)",
    "bankmandiri.co.id": "Bank Mandiri (Resmi)",
    "bni.co.id": "Bank BNI (Resmi)",
    "tokopedia.com": "Tokopedia (Resmi)",
    "shopee.co.id": "Shopee Indonesia (Resmi)",
    "bukalapak.com": "Bukalapak (Resmi)",
    "blibli.com": "Blibli (Resmi)",
    "dana.id": "DANA Indonesia (Resmi)",
    "ovo.id": "OVO (Resmi)",
    "gopay.co.id": "GoPay (Resmi)",
    # Pemerintahan & Pendidikan
    "pajak.go.id": "Direktorat Jenderal Pajak RI (Resmi)",
    "kemdikbud.go.id": "Kemendikbudristek RI (Resmi)",
    "kominfo.go.id": "Kominfo RI (Resmi)",
    "perpusnas.go.id": "Perpusnas RI (Resmi)",
    # Akademik & Jurnal
    "scopus.com": "Elsevier Scopus (Resmi)",
    "sciencedirect.com": "ScienceDirect Elsevier (Resmi)",
    "elsevier.com": "Elsevier (Resmi)",
    "springer.com": "Springer Nature (Resmi)",
    "nature.com": "Nature Portfolio (Resmi)",
    "ieee.org": "IEEE Xplore (Resmi)",
    "wiley.com": "Wiley Online Library (Resmi)",
    "tandfonline.com": "Taylor & Francis (Resmi)",
    "mdpi.com": "MDPI (Resmi)",
    "arxiv.org": "arXiv (Resmi)",
    "researchgate.net": "ResearchGate (Resmi)",
    "doaj.org": "DOAJ (Resmi)",
    "scholar.google.com": "Google Scholar (Resmi)",
}

# Ekstensi file berbahaya yang umum dipakai sebagai Trojan, Ransomware, Worm, atau Dropper
DANGEROUS_EXTENSIONS: dict[str, str] = {
    ".exe": "Program eksekusi Windows — vektor utama penyebaran Trojan, Ransomware, Spyware, dan Infostealer.",
    ".msi": "Installer Windows — dapat memasang malware atau backdoor secara diam-diam di sistem.",
    ".bat": "Skrip Batch Windows — dapat menjalankan perintah sistem berbahaya dan mematikan antivirus.",
    ".cmd": "Skrip Command Windows — berisiko mengeksekusi perintah berbahaya.",
    ".scr": "Windows Screensaver (sebenarnya file eksekusi) — sering dipakai untuk menyamarkan Trojan.",
    ".vbs": "Skrip Visual Basic — sering digunakan malware untuk menginfeksi sistem lewat skrip tersembunyi.",
    ".vbe": "Skrip VBScript terenkripsi — hampir selalu digunakan untuk menyembunyikan payload malware.",
    ".ps1": "Skrip PowerShell — sering dipakai penyerang untuk mengunduh malware tanpa file (fileless malware).",
    ".hta": "HTML Application — dapat mengeksekusi kode berbahaya di Windows di luar proteksi browser.",
    ".jar": "Arsip Java — dapat menjalankan Trojan lintas platform jika Java terpasang.",
    ".iso": "Image Disk — trik malware modern untuk melewati perlindungan keamanan Windows.",
    ".img": "Image Disk — sering dipakai menyembunyikan file .exe berbahaya di dalamnya.",
    ".lnk": "Windows Shortcut — sering dipakai menjalankan perintah PowerShell/CMD berbahaya secara tersembunyi.",
    ".apk": "Aplikasi Android — sangat sering digunakan dalam modus penipuan undangan/kurir (Spyware pencuri SMS/OTP).",
    ".dll": "Library sistem Windows — tidak pernah dibagikan langsung lewat tautan web biasa.",
    ".pif": "Program Information File — ekstensi lama yang sering dimanfaatkan Trojan.",
    ".reg": "File Registry Windows — dapat mengubah pengaturan keamanan sistem secara berbahaya.",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab"}

# Ekstensi domain (TLD) dengan tingkat penyalahgunaan malware & phishing tinggi
HIGH_RISK_TLDS = {
    ".xyz", ".top", ".click", ".loan", ".gq", ".tk", ".ml", ".cf", ".ga",
    ".pw", ".buzz", ".monster", ".icu", ".work", ".cam", ".rest", ".bar",
    ".fit", ".zip", ".mov", ".surf", ".cyou", ".cfd", ".sbs", ".quest",
    ".shop", ".club", ".online", ".site", ".live", ".vip", ".cc", ".ru",
}

# Pemendek URL & gerbang iklan (ad-link)
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "shorturl.at", "s.id",
    "rb.gy", "is.gd", "ow.ly", "tiny.cc", "adf.ly", "ouo.io", "ouo.press",
    "shrinkme.io", "exe.io", "fc.lc", "linkvertise.com", "bc.vc", "shorte.st",
}

# Pola situs unduhan ilegal / crack / warez / mirror tidak resmi (sumber utama Trojan & Infostealer)
HIGH_RISK_PIRACY_PATTERNS = [
    "crack", "keygen", "activator", "kms-auto", "kmsauto", "warez",
    "nulled", "mod-apk", "modapk", "cheat-engine-free", "hack-tool",
    "sci-hub", "scihub", "libgen", "z-lib", "pdfdrive", "getintopc",
    "bagas31", "kuyhaa", "yasir252", "full-version-free", "serial-key",
]

# Jaringan iklan agresif / malvertising / popunder
MALVERTISING_DOMAINS = [
    "popads", "propellerads", "adsterra", "hilltopads", "monetag",
    "exoclick", "popcash", "clickadu", "juicyads", "trafficjunky",
    "pushame", "pushwelcome", "onclickalgo", "acscdn", "alwingulla",
    "thaudray", "glimtors", "highperformanceformat", "doublepimp",
]

# Kata kunci phishing, scareware, dan jebakan penipuan umum
PHISHING_SCAM_KEYWORDS = [
    "verify-account", "verifikasi-akun", "verifikasi-rekening", "blokir-rekening",
    "login-update", "secure-login", "account-suspended", "confirm-identity",
    "klaim-saldo", "dana-kaget", "undian-hadiah", "hadiah-resmi",
    "update-browser", "flash-update", "pdf-viewer-setup", "verify-human",
    "captcha-verify", "allow-notification", "free-scopus", "unlock-pdf",
    "download-pdf-free", "seed-phrase", "connect-wallet-airdrop", "undangan-pernikahan",
]

# Referensi cryptojacking (penambang kripto di browser)
CRYPTOJACKING_MARKERS = [
    "coinhive", "cryptoloot", "webminepool", "minero.cc", "coinimp",
    "deepminer", "browsermine", "jsecoin", "authedmine",
]


@dataclass
class ThreatFinding:
    id: str
    title: str
    category: str
    severity: str  # "tinggi" | "sedang" | "rendah"
    score_impact: int
    evidence: str
    risk_explanation: str
    recommendation: str


class SafeHTMLInspector(HTMLParser):
    """Parser HTML pasif (read-only) untuk mendeteksi skrip & pola berbahaya tanpa mengeksekusinya."""

    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self._in_title = False
        self.hidden_iframes: list[str] = []
        self.external_scripts: list[str] = []
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._current_script: list[str] = []
        self.password_forms: int = 0
        self.meta_refresh_targets: list[str] = []
        self.suspicious_download_links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        tag_l = tag.lower()

        if tag_l == "title":
            self._in_title = True

        elif tag_l == "iframe":
            src = attr_map.get("src", "")
            style = attr_map.get("style", "").lower().replace(" ", "")
            width = attr_map.get("width", "")
            height = attr_map.get("height", "")
            if (
                "display:none" in style
                or "visibility:hidden" in style
                or "opacity:0" in style
                or width in ("0", "1", "0px", "1px")
                or height in ("0", "1", "0px", "1px")
            ):
                self.hidden_iframes.append(src or "(iframe tanpa src)")

        elif tag_l == "script":
            src = attr_map.get("src", "")
            if src:
                self.external_scripts.append(src)
            else:
                self._in_script = True
                self._current_script = []

        elif tag_l == "input":
            if attr_map.get("type", "").lower() == "password":
                self.password_forms += 1

        elif tag_l == "meta":
            if attr_map.get("http-equiv", "").lower() == "refresh":
                content = attr_map.get("content", "")
                if "url=" in content.lower():
                    self.meta_refresh_targets.append(content)

        elif tag_l == "a":
            href = attr_map.get("href", "").strip()
            href_clean = href.lower().split("?")[0].split("#")[0]
            for ext in DANGEROUS_EXTENSIONS:
                if href_clean.endswith(ext):
                    self.suspicious_download_links.append(href[:140])
                    break

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "title":
            self._in_title = False
        elif tag_l == "script" and self._in_script:
            self._in_script = False
            self.inline_scripts.append("".join(self._current_script))
            self._current_script = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        elif self._in_script:
            self._current_script.append(data)


def normalize_url(raw_url: str) -> tuple[str, urllib.parse.ParseResult]:
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL tidak boleh kosong.")
    if not re.match(r"^https?://", cleaned, re.IGNORECASE):
        cleaned = "https://" + cleaned
    parsed = urllib.parse.urlparse(cleaned)
    if not parsed.netloc:
        raise ValueError("Format URL tidak valid. Contoh: https://www.google.com")
    return cleaned, parsed


def extract_base_domain(hostname: str) -> str:
    host = hostname.lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    second_level = {"co", "ac", "go", "or", "edu", "gov", "org", "net", "sch"}
    if len(parts) >= 3 and parts[-2] in second_level and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def check_trusted_domain(hostname: str) -> str | None:
    host = hostname.lower().strip(".")
    for trusted, desc in TRUSTED_DOMAINS.items():
        if host == trusted or host.endswith("." + trusted):
            return desc
    return None


def detect_typosquatting(hostname: str) -> tuple[str, float] | None:
    """Deteksi domain tiruan (phishing/impersonation) dari situs resmi populer."""
    if check_trusted_domain(hostname):
        return None
    base = extract_base_domain(hostname)
    base_name = base.split(".")[0]
    best_match = None
    best_ratio = 0.0

    for trusted in TRUSTED_DOMAINS:
        trusted_name = trusted.split(".")[0]
        if len(trusted_name) < 4:
            continue
        if trusted_name in hostname.lower() and not hostname.lower().endswith(trusted):
            return (trusted, 0.95)
        ratio = difflib.SequenceMatcher(None, base_name, trusted_name).ratio()
        if 0.80 <= ratio < 1.0 and ratio > best_ratio:
            best_ratio = ratio
            best_match = trusted

    if best_match:
        return (best_match, best_ratio)
    return None


def inspect_ssl_certificate(hostname: str, port: int = 443) -> dict[str, Any]:
    info: dict[str, Any] = {
        "checked": True,
        "valid": False,
        "issuer": None,
        "subject": None,
        "expires_at": None,
        "days_remaining": None,
        "error": None,
    }
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                info["valid"] = True
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                subject_dict = dict(x[0] for x in cert.get("subject", []))
                info["issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName")
                info["subject"] = subject_dict.get("commonName")
                not_after = cert.get("notAfter")
                if not_after:
                    exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    info["expires_at"] = exp_dt.strftime("%Y-%m-%d")
                    info["days_remaining"] = (exp_dt - datetime.datetime.utcnow()).days
    except ssl.SSLCertVerificationError as e:
        info["error"] = f"Sertifikat SSL tidak valid / tidak dipercaya: {e.verify_message}"
    except Exception as e:
        info["error"] = f"Gagal memverifikasi SSL: {str(e)}"
    return info


def query_urlhaus(hostname: str) -> dict[str, Any]:
    """Cek reputasi host di database malware publik URLhaus (abuse.ch)."""
    result: dict[str, Any] = {"checked": False, "listed": False, "details": None, "error": None}
    try:
        data = urllib.parse.urlencode({"host": hostname}).encode("utf-8")
        req = urllib.request.Request(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data=data,
            headers={"User-Agent": "WebShield-Scanner/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
            result["checked"] = True
            if payload.get("query_status") == "ok":
                url_count = int(payload.get("url_count", 0))
                blacklists = payload.get("blacklists", {})
                if url_count > 0 or any(v == "listed" for v in blacklists.values()):
                    result["listed"] = True
                    urls_sample = payload.get("urls", [])[:3]
                    tags = set()
                    for u in urls_sample:
                        for t in (u.get("tags") or []):
                            tags.add(t)
                    result["details"] = {
                        "url_count": url_count,
                        "tags": sorted(tags),
                        "blacklists": blacklists,
                    }
    except Exception as e:
        result["error"] = str(e)
    return result


def query_virustotal(url: str, api_key: str) -> dict[str, Any]:
    """Opsional: Cek reputasi URL via VirusTotal API v3 (70+ mesin antivirus)."""
    result: dict[str, Any] = {"checked": False, "malicious": 0, "suspicious": 0, "harmless": 0, "error": None}
    if not api_key or not api_key.strip():
        return result
    try:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key.strip(), "User-Agent": "WebShield-Scanner/1.0"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=7) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
            stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            result["checked"] = True
            result["malicious"] = int(stats.get("malicious", 0))
            result["suspicious"] = int(stats.get("suspicious", 0))
            result["harmless"] = int(stats.get("harmless", 0))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            result["checked"] = True
            result["error"] = "URL belum pernah dipindai di database VirusTotal."
        elif e.code == 401:
            result["error"] = "API Key VirusTotal tidak valid."
        else:
            result["error"] = f"VirusTotal HTTP {e.code}"
    except Exception as e:
        result["error"] = str(e)
    return result


class _RedirectTracker(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        super().__init__()
        self.chain: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append(newurl)
        if len(self.chain) > 6:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_page_safely(url: str) -> dict[str, Any]:
    """Mengambil header & potongan HTML mentah (maks 200KB) secara pasif tanpa mengeksekusi JS."""
    info: dict[str, Any] = {
        "reachable": False,
        "status_code": None,
        "final_url": url,
        "redirect_chain": [],
        "content_type": "",
        "security_headers": {},
        "html_snippet": "",
        "error": None,
    }
    tracker = _RedirectTracker()
    opener = urllib.request.build_opener(tracker)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; WebShield-SafetyInspector/1.0)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
    )
    try:
        with opener.open(req, timeout=7) as resp:
            info["reachable"] = True
            info["status_code"] = resp.status
            info["final_url"] = resp.geturl()
            info["redirect_chain"] = tracker.chain
            headers = {k.lower(): v for k, v in resp.headers.items()}
            info["content_type"] = headers.get("content-type", "")
            info["security_headers"] = {
                "strict-transport-security": bool(headers.get("strict-transport-security")),
                "content-security-policy": bool(headers.get("content-security-policy")),
                "x-frame-options": bool(headers.get("x-frame-options")),
                "x-content-type-options": bool(headers.get("x-content-type-options")),
            }
            if "text/html" in info["content_type"].lower() or "text/plain" in info["content_type"].lower():
                raw_bytes = resp.read(200_000)
                info["html_snippet"] = raw_bytes.decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        info["reachable"] = True
        info["status_code"] = e.code
        info["final_url"] = e.geturl() if hasattr(e, "geturl") else url
        info["redirect_chain"] = tracker.chain
        info["error"] = f"Server mengembalikan status HTTP {e.code}"
    except Exception as e:
        info["error"] = str(e)
    return info


def scan_url(raw_url: str, vt_api_key: str = "", deep_scan: bool = True) -> dict[str, Any]:
    """Analisis keamanan URL multi-lapis untuk segala jenis website."""
    normalized_url, parsed = normalize_url(raw_url)
    hostname = (parsed.hostname or "").lower()
    path_lower = (parsed.path or "").lower()
    full_lower = normalized_url.lower()

    findings: list[ThreatFinding] = []
    trusted_label = check_trusted_domain(hostname)

    # --- LAYER 1: STRUKTUR URL & HEURISTIK MALWARE ---

    # 1A. HTTP tanpa HTTPS
    if parsed.scheme == "http":
        findings.append(
            ThreatFinding(
                id="http-unencrypted",
                title="Koneksi Tidak Terenkripsi (HTTP tanpa HTTPS)",
                category="Man-in-the-Middle (MITM) & Injeksi Skrip",
                severity="sedang",
                score_impact=20,
                evidence="URL menggunakan protokol 'http://' tanpa enkripsi SSL/TLS.",
                risk_explanation=(
                    "Semua data yang dikirim/diterima tidak terenkripsi. Penyerang di jaringan Wi-Fi publik atau router yang disusupi "
                    "dapat menyadap kata sandi serta menyuntikkan iklan/malware ke halaman yang Anda buka."
                ),
                recommendation="Hindari login, mengisi data pribadi, atau mengunduh file dari situs HTTP.",
            )
        )

    # 1B. Raw IP Address
    is_raw_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_raw_ip = True
    except ValueError:
        is_raw_ip = False

    if is_raw_ip:
        findings.append(
            ThreatFinding(
                id="raw-ip-host",
                title="Menggunakan Alamat IP Langsung Tanpa Nama Domain",
                category="Distribusi Malware / Server Command & Control (C2)",
                severity="tinggi",
                score_impact=40,
                evidence=f"Host berupa alamat IP mentah: {hostname}",
                risk_explanation=(
                    "Website resmi selalu memakai nama domain terdaftar. Alamat IP langsung sangat sering digunakan "
                    "oleh server penyebar Trojan, Ransomware, Botnet, atau halaman Phishing sementara."
                ),
                recommendation="Jangan kunjungi atau unduh file apapun dari alamat IP asing.",
            )
        )

    # 1C. Double Extension & Ekstensi File Berbahaya (Trojan / Ransomware / Dropper)
    filename = path_lower.rsplit("/", 1)[-1]
    double_ext = re.search(
        r"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|mp4|mp3|txt)\.(exe|msi|scr|bat|cmd|vbs|ps1|js|hta|zip|rar|iso|apk|lnk)$",
        filename,
    )
    if double_ext:
        findings.append(
            ThreatFinding(
                id="double-extension-trojan",
                title="Penyamaran Ekstensi Ganda (File Palsu / Trojan Dropper)",
                category="Trojan / Dropper / Ransomware",
                severity="tinggi",
                score_impact=65,
                evidence=f"File '{filename}' menyamar sebagai .{double_ext.group(1)} padahal aslinya file eksekusi/berbahaya (.{double_ext.group(2)}).",
                risk_explanation=(
                    "Modus klasik penyebaran Trojan, Infostealer (pencuri kata sandi/cookie browser), dan Ransomware (pengunci seluruh file di komputer). "
                    "Saat file diklik dua kali, program malware langsung berjalan di latar belakang."
                ),
                recommendation="JANGAN PERNAH mengunduh atau menjalankan file ini! Hapus segera jika sudah terlanjur terunduh.",
            )
        )
    else:
        for ext, desc in DANGEROUS_EXTENSIONS.items():
            if filename.endswith(ext):
                findings.append(
                    ThreatFinding(
                        id="dangerous-file-extension",
                        title=f"Tautan Mengarah Langsung ke File Berbahaya ({ext})",
                        category="Trojan / Malware Executable",
                        severity="tinggi",
                        score_impact=55,
                        evidence=f"Tautan berakhiran '{ext}': {filename}",
                        risk_explanation=f"{desc} Mengunduh file {ext} dari website yang tidak terpercaya berisiko tinggi menginfeksi perangkat.",
                        recommendation="Batalkan unduhan jika Anda tidak benar-benar yakin dengan sumber resmi pembuat software tersebut.",
                    )
                )
                break
        for ext in ARCHIVE_EXTENSIONS:
            if filename.endswith(ext) and not trusted_label:
                findings.append(
                    ThreatFinding(
                        id="archive-download-risk",
                        title=f"Tautan Berupa File Arsip Terkompresi ({ext})",
                        category="Potensi Malware Terbungkus Arsip (Dropper)",
                        severity="sedang",
                        score_impact=20,
                        evidence=f"Tautan mengarah ke file arsip '{filename}'.",
                        risk_explanation=(
                            "Penyerang sering membungkus Trojan (.exe/.js/.lnk/.scr) di dalam file .zip/.rar—terkadang diberi kata sandi—agar lolos dari pemindaian antivirus browser."
                        ),
                        recommendation="Periksa isi arsip sebelum mengekstrak. Jangan jalankan file .exe/.bat/.vbs/.lnk yang ada di dalamnya.",
                    )
                )
                break

    # 1D. Typosquatting / Situs Tiruan (Phishing)
    typo = detect_typosquatting(hostname)
    if typo:
        impersonated, ratio = typo
        findings.append(
            ThreatFinding(
                id="typosquatting-brand",
                title=f"Diduga Situs Tiruan / Palsu dari '{impersonated}'",
                category="Phishing / Pencurian Akun & Data",
                severity="tinggi",
                score_impact=55,
                evidence=f"Domain '{hostname}' sangat mirip atau menumpang nama domain resmi '{impersonated}' (kemiripan {int(ratio*100)}%).",
                risk_explanation=(
                    "Penyerang membuat domain mirip layanan resmi (bank, e-commerce, email, penerbit jurnal, dll) untuk mencuri username/password, "
                    "kode OTP, atau memancing Anda mengunduh aplikasi palsu berisi Trojan/Spyware."
                ),
                recommendation=f"Jangan lanjutkan! Ketik sendiri alamat resminya secara manual: https://{impersonated}",
            )
        )

    # 1E. Situs Crack / Warez / Unduhan Ilegal Tidak Resmi
    if not trusted_label:
        matched_piracy = [p for p in HIGH_RISK_PIRACY_PATTERNS if p in full_lower]
        if matched_piracy:
            findings.append(
                ThreatFinding(
                    id="piracy-crack-malware",
                    title="Indikasi Situs Crack / Software Bajakan / Mirror Tidak Resmi",
                    category="Trojan / Infostealer / Adware & Malvertising",
                    severity="tinggi",
                    score_impact=40,
                    evidence=f"Terdeteksi pola situs berisiko tinggi: {', '.join(matched_piracy[:3])}",
                    risk_explanation=(
                        "Situs crack, activator (KMS), mod APK, dan mirror unduhan tidak resmi merupakan sumber infeksi #1 bagi "
                        "Trojan Infostealer (mencuri akun Google/Media Sosial/Bank), Ransomware, serta iklan pop-up berbahaya (Malvertising)."
                    ),
                    recommendation="Hindari mengunduh software crack/bajakan atau file dari situs mirror yang tidak terverifikasi.",
                )
            )

    # 1F. High-Risk TLD
    if not is_raw_ip and not trusted_label:
        for tld in HIGH_RISK_TLDS:
            if hostname.endswith(tld):
                findings.append(
                    ThreatFinding(
                        id="high-risk-tld",
                        title=f"Menggunakan Ekstensi Domain Berisiko Tinggi ({tld})",
                        category="Potensi Phishing / Situs Malware Sementara",
                        severity="sedang",
                        score_impact=22,
                        evidence=f"Domain berakhiran '{tld}' ({hostname}).",
                        risk_explanation=(
                            f"Ekstensi domain '{tld}' berbiaya sangat murah sehingga paling sering dipakai oleh pelaku kejahatan siber "
                            "untuk membuat situs phishing, jebakan unduhan palsu, dan server penyebar malware."
                        ),
                        recommendation="Waspada ekstra sebelum mengklik tombol unduh atau mengisi formulir apapun di situs ini.",
                    )
                )
                break

    # 1G. URL Shortener
    base_dom = extract_base_domain(hostname)
    if base_dom in URL_SHORTENERS or hostname in URL_SHORTENERS:
        findings.append(
            ThreatFinding(
                id="url-shortener",
                title="Tautan Dipersingkat / Gerbang Pengalihan (URL Shortener)",
                category="Hidden Redirect / Potensi Adware & Phishing",
                severity="sedang",
                score_impact=25,
                evidence=f"Menggunakan layanan pemendek tautan: {hostname}",
                risk_explanation=(
                    "Pemendek tautan menyembunyikan alamat tujuan asli. Penyerang sering menggunakannya untuk menyamarkan tautan phishing "
                    "atau memaksa pengunjung melewati halaman iklan berbahaya (ad-gateway)."
                ),
                recommendation="Periksa tujuan akhir tautan pada bagian 'Rantai Pengalihan' di bawah sebelum membukanya.",
            )
        )

    # 1H. Punycode & '@' Spoofing
    if "xn--" in hostname:
        findings.append(
            ThreatFinding(
                id="punycode-homograph",
                title="Domain Menggunakan Karakter Samaran (Punycode / Homograph)",
                category="Phishing / Domain Spoofing",
                severity="tinggi",
                score_impact=40,
                evidence=f"Domain mengandung kode Punycode: {hostname}",
                risk_explanation="Menggunakan huruf alfabet asing yang tampak persis seperti huruf Latin biasa untuk menipu korban agar mengira itu situs resmi.",
                recommendation="Jangan login atau mengunduh apapun dari domain ini.",
            )
        )

    if "@" in parsed.netloc:
        findings.append(
            ThreatFinding(
                id="url-at-spoofing",
                title="Trik Penyamaran Alamat Menggunakan Simbol '@'",
                category="Phishing / URL Obfuscation",
                severity="tinggi",
                score_impact=45,
                evidence=f"Terdapat simbol '@' pada alamat: {parsed.netloc}",
                risk_explanation="Browser mengabaikan teks sebelum '@' dan mengarahkan Anda ke server di belakang '@'. Trik klasik untuk menipu pengguna.",
                recommendation="Tautan ini hampir pasti berbahaya. Jangan dibuka.",
            )
        )

    # 1I. Kata Kunci Phishing / Scareware / Penipuan
    matched_kw = [kw for kw in PHISHING_SCAM_KEYWORDS if kw in full_lower]
    if matched_kw and not trusted_label:
        findings.append(
            ThreatFinding(
                id="suspicious-keywords",
                title="Kata Kunci Phishing / Penipuan Terdeteksi di URL",
                category="Phishing / Social Engineering / Scareware",
                severity="sedang",
                score_impact=25,
                evidence=f"Kata kunci mencurigakan: {', '.join(matched_kw[:4])}",
                risk_explanation=(
                    "Pola kata kunci ini sangat sering digunakan pada halaman penipuan verifikasi akun, klaim hadiah palsu, "
                    "atau jebakan 'Update Browser / Captcha Palsu' yang berujung pada unduhan Trojan."
                ),
                recommendation="Jangan mengisi data pribadi, kata sandi, atau menginstal aplikasi yang diminta halaman ini.",
            )
        )

    # 1J. Subdomain Berlebihan
    if not is_raw_ip and len(hostname.split(".")) >= 5 and not trusted_label:
        findings.append(
            ThreatFinding(
                id="excessive-subdomains",
                title="Struktur Subdomain Terlalu Panjang / Mencurigakan",
                category="Phishing / URL Obfuscation",
                severity="rendah",
                score_impact=15,
                evidence=f"Host memiliki {len(hostname.split('.'))} segmen: {hostname}",
                risk_explanation="Situs phishing sering membuat subdomain panjang untuk menaruh nama merek resmi di bagian depan sementara domain asli penyerang tersembunyi di belakang.",
                recommendation="Selalu cek 2 segmen terakhir sebelum garis miring (/) untuk mengetahui pemilik asli website.",
            )
        )

    # --- LAYER 2: JARINGAN, DNS, SSL, HTML PASIF & THREAT INTEL ---
    network_info: dict[str, Any] = {
        "dns_resolved": False,
        "ip_address": None,
        "ssl": {"checked": False},
        "http": {"reachable": False},
        "urlhaus": {"checked": False},
        "virustotal": {"checked": False},
        "page_title": "",
    }

    if deep_scan and hostname:
        try:
            network_info["ip_address"] = socket.gethostbyname(hostname)
            network_info["dns_resolved"] = True
        except socket.gaierror:
            network_info["dns_resolved"] = False

        if parsed.scheme == "https" and network_info["dns_resolved"]:
            ssl_info = inspect_ssl_certificate(hostname, parsed.port or 443)
            network_info["ssl"] = ssl_info
            if not ssl_info["valid"] and ssl_info["error"]:
                findings.append(
                    ThreatFinding(
                        id="invalid-ssl",
                        title="Sertifikat Keamanan SSL/TLS Bermasalah atau Tidak Valid",
                        category="Man-in-the-Middle (MITM) / Situs Tidak Terpercaya",
                        severity="tinggi",
                        score_impact=35,
                        evidence=ssl_info["error"],
                        risk_explanation="Sertifikat SSL kedaluwarsa, buatan sendiri (self-signed), atau tidak cocok dengan nama domain. Sering terjadi pada situs berbahaya atau penyadapan jaringan.",
                        recommendation="Jangan lanjutkan jika browser menampilkan peringatan keamanan sertifikat.",
                    )
                )

        if network_info["dns_resolved"]:
            http_info = fetch_page_safely(normalized_url)
            network_info["http"] = {
                "reachable": http_info["reachable"],
                "status_code": http_info["status_code"],
                "final_url": http_info["final_url"],
                "redirect_chain": http_info["redirect_chain"],
                "content_type": http_info["content_type"],
                "security_headers": http_info["security_headers"],
                "error": http_info["error"],
            }

            final_parsed = urllib.parse.urlparse(http_info["final_url"])
            final_host = (final_parsed.hostname or "").lower()
            if final_host and extract_base_domain(final_host) != extract_base_domain(hostname):
                if not check_trusted_domain(final_host):
                    findings.append(
                        ThreatFinding(
                            id="cross-domain-redirect",
                            title="Pengalihan Otomatis ke Domain Lain yang Berbeda",
                            category="Redirect Hijacking / Malvertising",
                            severity="sedang",
                            score_impact=25,
                            evidence=f"Dialihkan dari '{hostname}' ke '{final_host}'.",
                            risk_explanation="Situs ini melempar pengunjung secara otomatis ke domain berbeda. Sering digunakan oleh jaringan malware/iklan berbahaya untuk mengarahkan korban ke halaman jebakan.",
                            recommendation=f"Pastikan Anda mengenali dan mempercayai domain tujuan akhir ({final_host}).",
                        )
                    )

            html_text = http_info.get("html_snippet", "")
            if html_text:
                parser = SafeHTMLInspector()
                try:
                    parser.feed(html_text)
                except Exception:
                    pass

                network_info["page_title"] = parser.title.strip()[:120]
                html_lower = html_text.lower()

                # Malvertising
                found_adnets = [ad for ad in MALVERTISING_DOMAINS if ad in html_lower]
                if found_adnets:
                    findings.append(
                        ThreatFinding(
                            id="malvertising-scripts",
                            title="Terdeteksi Skrip Iklan Agresif / Pop-Under (Malvertising)",
                            category="Adware / Malvertising / Scareware",
                            severity="tinggi",
                            score_impact=38,
                            evidence=f"Referensi jaringan iklan berisiko ditemukan: {', '.join(found_adnets[:5])}",
                            risk_explanation="Jaringan iklan ini sering membuka tab otomatis berisi peringatan virus palsu (Scareware), tombol 'Download' palsu berisi Trojan/Adware, atau judi/penipuan.",
                            recommendation="Hindari situs ini atau pastikan menggunakan pemblokir iklan (uBlock Origin) dan jangan pernah mengklik pop-up.",
                        )
                    )

                # Hidden Iframes
                if parser.hidden_iframes and not trusted_label:
                    findings.append(
                        ThreatFinding(
                            id="hidden-iframes",
                            title="Ditemukan Elemen Iframe Tersembunyi (Invisible Iframe)",
                            category="Clickjacking / Drive-by Download Loader",
                            severity="sedang",
                            score_impact=25,
                            evidence=f"Terdapat {len(parser.hidden_iframes)} iframe tersembunyi (0px / display:none).",
                            risk_explanation="Iframe tersembunyi sering dipakai untuk memuat skrip berbahaya di latar belakang atau menjebak klik pengguna (Clickjacking).",
                            recommendation="Berhati-hatilah saat mengklik tombol apapun di halaman ini.",
                        )
                    )

                # Obfuscated / Malicious JS (termasuk PowerShell/ActiveX exploit)
                joined_inline = "\n".join(parser.inline_scripts)
                obf_hits = []
                if re.search(r"eval\s*\(\s*(atob|unescape|function\s*\(p,a,c,k,e)", joined_inline, re.IGNORECASE):
                    obf_hits.append("eval(atob/packed)")
                if re.search(r"String\.fromCharCode\s*\((?:\s*\d+\s*,){8,}", joined_inline):
                    obf_hits.append("String.fromCharCode panjang")
                if re.search(r"document\.write\s*\(\s*unescape\s*\(", joined_inline, re.IGNORECASE):
                    obf_hits.append("document.write(unescape)")
                if re.search(r"(ActiveXObject|WScript\.Shell|powershell\s+-e|Invoke-WebRequest)", joined_inline, re.IGNORECASE):
                    obf_hits.append("Pola eksekusi sistem Windows (ActiveX/PowerShell)")

                if obf_hits and not trusted_label:
                    findings.append(
                        ThreatFinding(
                            id="obfuscated-js",
                            title="Skrip JavaScript Berbahaya / Disamarkan (Obfuscated Script)",
                            category="Drive-by Exploit / Malicious Script",
                            severity="tinggi",
                            score_impact=38,
                            evidence=f"Pola skrip berbahaya terdeteksi: {', '.join(obf_hits)}",
                            risk_explanation="Pembuat malware menyamarkan kode JavaScript untuk menghindari deteksi antivirus, memicu unduhan otomatis (Drive-by Download), atau menyalin perintah PowerShell berbahaya ke clipboard (ClickFix).",
                            recommendation="Jangan buka halaman ini dan JANGAN pernah menempelkan perintah apapun dari website ke Windows Run (Win+R) atau PowerShell.",
                        )
                    )

                # Browser Notification Spam
                if "notification.requestpermission" in html_lower and not trusted_label:
                    findings.append(
                        ThreatFinding(
                            id="browser-notification-spam",
                            title="Meminta Izin Notifikasi Browser (Potensi Browser Hijacking)",
                            category="Adware / Browser Notification Spam",
                            severity="sedang",
                            score_impact=22,
                            evidence="Ditemukan panggilan 'Notification.requestPermission' pada halaman.",
                            risk_explanation="Sering dipakai dalam jebakan 'Klik Allow untuk membuktikan Anda bukan robot'. Jika diizinkan, desktop Windows akan terus dibanjiri notifikasi virus palsu dan iklan berbahaya.",
                            recommendation="Selalu klik 'Block / Blokir' jika muncul permintaan izin notifikasi dari situs yang tidak dikenal.",
                        )
                    )

                # Embedded dangerous download links
                if parser.suspicious_download_links:
                    findings.append(
                        ThreatFinding(
                            id="embedded-dangerous-download",
                            title="Halaman Memuat Tautan Unduhan File Eksekusi (.exe/.msi/.apk)",
                            category="Trojan / Dropper",
                            severity="tinggi",
                            score_impact=45,
                            evidence=f"Ditemukan {len(parser.suspicious_download_links)} tautan file eksekusi, contoh: {parser.suspicious_download_links[0]}",
                            risk_explanation="Halaman web ini menyematkan tautan langsung ke file program eksekusi. Sangat berisiko menyebarkan Trojan atau Spyware jika bukan situs vendor resmi.",
                            recommendation="Jangan mengunduh atau menjalankan file eksekusi dari halaman ini.",
                        )
                    )

                # Cryptojacking
                found_crypto = [c for c in CRYPTOJACKING_MARKERS if c in html_lower]
                if found_crypto:
                    findings.append(
                        ThreatFinding(
                            id="cryptojacking",
                            title="Terdeteksi Skrip Penambang Kripto Diam-Diam (Cryptojacking)",
                            category="Cryptojacking / Resource Hijacking",
                            severity="tinggi",
                            score_impact=40,
                            evidence=f"Referensi miner terdeteksi: {', '.join(found_crypto)}",
                            risk_explanation="Memakai CPU komputer Anda secara diam-diam untuk menambang kripto sehingga laptop menjadi sangat lambat dan cepat panas.",
                            recommendation="Tutup halaman ini segera.",
                        )
                    )

                # Suspicious password form
                if parser.password_forms > 0 and (parsed.scheme == "http" or typo or (not trusted_label and len(findings) > 0)):
                    findings.append(
                        ThreatFinding(
                            id="suspicious-password-form",
                            title="Formulir Login / Kata Sandi pada Halaman Berisiko",
                            category="Phishing / Credential Harvesting",
                            severity="tinggi",
                            score_impact=30,
                            evidence=f"Terdapat {parser.password_forms} kolom kata sandi pada situs dengan indikator bahaya.",
                            risk_explanation="Berisiko tinggi mencuri akun email, media sosial, perbankan, atau akun kerja Anda.",
                            recommendation="Jangan memasukkan email, kata sandi, atau kode OTP di halaman ini.",
                        )
                    )

        # URLhaus Threat Intelligence
        uh_info = query_urlhaus(hostname)
        network_info["urlhaus"] = uh_info
        if uh_info.get("listed"):
            uh_details = uh_info.get("details") or {}
            tags_str = ", ".join(uh_details.get("tags") or ["Malware"])
            findings.append(
                ThreatFinding(
                    id="urlhaus-blacklist",
                    title="TERDAFTAR DI DATABASE MALWARE GLOBAL (URLhaus / abuse.ch)",
                    category=f"Malware Terkonfirmasi ({tags_str})",
                    severity="tinggi",
                    score_impact=85,
                    evidence=f"Domain '{hostname}' tercatat aktif menyebarkan malware di URLhaus ({uh_details.get('url_count', 1)} laporan).",
                    risk_explanation="Domain ini telah dilaporkan oleh komunitas keamanan siber dunia sebagai penyebar aktif Trojan, Ransomware, Botnet, atau Infostealer.",
                    recommendation="BLOKIR & JANGAN KUNJUNGI! Lakukan pemindaian Windows Defender jika sudah terlanjur dibuka.",
                )
            )

        # VirusTotal Optional
        if vt_api_key:
            vt_info = query_virustotal(normalized_url, vt_api_key)
            network_info["virustotal"] = vt_info
            if vt_info.get("checked") and (vt_info.get("malicious", 0) > 0 or vt_info.get("suspicious", 0) > 0):
                mal_cnt = vt_info["malicious"]
                sus_cnt = vt_info["suspicious"]
                findings.append(
                    ThreatFinding(
                        id="virustotal-detection",
                        title=f"Deteksi Antivirus Global VirusTotal ({mal_cnt} Berbahaya, {sus_cnt} Mencurigakan)",
                        category="Malware / Trojan / Phishing Terkonfirmasi",
                        severity="tinggi" if mal_cnt >= 2 else "sedang",
                        score_impact=min(85, mal_cnt * 25 + sus_cnt * 10),
                        evidence=f"VirusTotal: {mal_cnt} antivirus menandai Malicious, {sus_cnt} menandai Suspicious.",
                        risk_explanation="Sejumlah mesin antivirus internasional mengonfirmasi bahwa URL ini berbahaya.",
                        recommendation="Jangan kunjungi situs ini dan jangan unduh file apapun darinya.",
                    )
                )

    # --- LAYER 3: SKOR RISIKO & KESIMPULAN ---
    risk_score = min(100, sum(f.score_impact for f in findings))

    if trusted_label and risk_score == 0:
        verdict = "AMAN"
        verdict_title = "Website Terverifikasi Aman & Resmi"
        verdict_summary = (
            f"Domain '{hostname}' dikenali sebagai situs resmi ({trusted_label}). "
            "Tidak ditemukan indikasi Trojan, malware, phishing, atau skrip berbahaya."
        )
    elif risk_score >= 55:
        verdict = "BERBAHAYA"
        verdict_title = "BERBAHAYA — Potensi Tinggi Trojan / Malware / Phishing!"
        verdict_summary = (
            f"Terdeteksi {len(findings)} indikator ancaman serius dengan skor risiko {risk_score}/100. "
            "Sangat disarankan untuk TIDAK mengunjungi situs ini maupun mengunduh file apapun darinya."
        )
    elif risk_score >= 20:
        verdict = "WASPADA"
        verdict_title = "WASPADA — Ditemukan Potensi Risiko Keamanan"
        verdict_summary = (
            f"Terdeteksi {len(findings)} catatan keamanan dengan skor risiko {risk_score}/100. "
            "Website ini memiliki pola atau celah yang sering dimanfaatkan oleh malware, adware, atau phishing."
        )
    else:
        verdict = "AMAN"
        verdict_title = "Relatif Aman — Tidak Ditemukan Indikasi Malware"
        verdict_summary = (
            "Tidak ditemukan tanda Trojan, phishing, atau skrip berbahaya pada analisis ini. "
            "Tetap berhati-hati sebelum mengunduh file atau memasukkan kata sandi."
        )

    severity_order = {"tinggi": 0, "sedang": 1, "rendah": 2}
    findings.sort(key=lambda x: (severity_order.get(x.severity, 9), -x.score_impact))

    safety_tips = [
        {
            "title": "Cek Ekstensi File Sebelum Membuka",
            "note": "Waspadai file yang menyamar seperti 'dokumen.pdf.exe', '.scr', '.msi', '.iso', atau '.apk'. Aktifkan 'File name extensions' di Windows Explorer.",
        },
        {
            "title": "Hindari Situs Crack, Activator & Mirror Ilegal",
            "note": "Software bajakan, KMS activator, dan tombol 'Download' pop-up adalah jalur utama masuknya Trojan Infostealer dan Ransomware.",
        },
        {
            "title": "Tolak Izin Notifikasi & Captcha Palsu",
            "note": "Jangan klik 'Allow / Izinkan' notifikasi pada situs asing, dan JANGAN pernah menempelkan perintah dari website ke Windows Run (Win+R).",
        },
        {
            "title": "Periksa Domain Asli Sebelum Login",
            "note": "Pastikan alamat situs benar-benar domain resmi dan berawal 'https://' sebelum mengetik email, kata sandi, atau kode OTP.",
        },
    ]

    return {
        "scanned_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "input_url": raw_url,
        "normalized_url": normalized_url,
        "hostname": hostname,
        "trusted_domain": trusted_label,
        "verdict": verdict,
        "verdict_title": verdict_title,
        "verdict_summary": verdict_summary,
        "risk_score": risk_score,
        "threat_count": len(findings),
        "findings": [asdict(f) for f in findings],
        "network": network_info,
        "safety_tips": safety_tips,
    }
