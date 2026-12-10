const scanForm = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const btnPaste = document.getElementById("btnPaste");
const btnScan = document.getElementById("btnScan");
const btnText = btnScan.querySelector(".btn-text");
const spinner = btnScan.querySelector(".spinner");
const chkDeepScan = document.getElementById("chkDeepScan");
const errorBanner = document.getElementById("errorBanner");

const resultSection = document.getElementById("resultSection");
const verdictCard = document.getElementById("verdictCard");
const verdictBadge = document.getElementById("verdictBadge");
const verdictTitle = document.getElementById("verdictTitle");
const verdictSummary = document.getElementById("verdictSummary");
const resUrl = document.getElementById("resUrl");
const resTime = document.getElementById("resTime");
const trustedTag = document.getElementById("trustedTag");
const scoreValue = document.getElementById("scoreValue");
const btnOpenSafe = document.getElementById("btnOpenSafe");
const dangerBlockNote = document.getElementById("dangerBlockNote");

const threatCountBadge = document.getElementById("threatCountBadge");
const findingsList = document.getElementById("findingsList");
const techDetails = document.getElementById("techDetails");
const intelDetails = document.getElementById("intelDetails");
const tipsGrid = document.getElementById("tipsGrid");

const historyList = document.getElementById("historyList");
const btnClearHistory = document.getElementById("btnClearHistory");

const btnSettings = document.getElementById("btnSettings");
const settingsModal = document.getElementById("settingsModal");
const btnCloseModal = document.getElementById("btnCloseModal");
const btnSaveSettings = document.getElementById("btnSaveSettings");
const vtApiKeyInput = document.getElementById("vtApiKeyInput");

const STORAGE_HISTORY = "webshield_history_v1";
const STORAGE_VT_KEY = "webshield_vt_key_v1";

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function setLoading(isLoading) {
  btnScan.disabled = isLoading;
  btnText.textContent = isLoading ? "Memindai..." : "Periksa Keamanan";
  spinner.classList.toggle("hidden", !isLoading);
}

function showError(msg) {
  if (!msg) {
    errorBanner.classList.add("hidden");
    errorBanner.textContent = "";
    return;
  }
  errorBanner.textContent = msg;
  errorBanner.classList.remove("hidden");
}

async function runScan(targetUrl) {
  const url = (targetUrl ?? urlInput.value).trim();
  if (!url) {
    showError("Silakan tempelkan alamat website (URL) yang ingin diperiksa.");
    return;
  }
  urlInput.value = url;
  showError("");
  setLoading(true);

  try {
    const vtKey = localStorage.getItem(STORAGE_VT_KEY) || "";
    const resp = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url,
        deep_scan: chkDeepScan.checked,
        vt_api_key: vtKey,
      }),
    });

    const data = await resp.json();
    if (!resp.ok) {
      throw new Error(data.error || "Gagal memindai URL.");
    }

    renderResult(data);
    saveHistory(data);
    renderHistory();
  } catch (err) {
    showError(err.message || "Terjadi kesalahan koneksi ke server lokal WebShield.");
  } finally {
    setLoading(false);
  }
}

function renderResult(data) {
  resultSection.classList.remove("hidden");

  verdictCard.classList.remove("verdict-safe", "verdict-warn", "verdict-danger");
  if (data.verdict === "AMAN") {
    verdictCard.classList.add("verdict-safe");
  } else if (data.verdict === "WASPADA") {
    verdictCard.classList.add("verdict-warn");
  } else {
    verdictCard.classList.add("verdict-danger");
  }

  verdictBadge.textContent = data.verdict;
  verdictTitle.textContent = data.verdict_title;
  verdictSummary.textContent = data.verdict_summary;
  resUrl.textContent = data.normalized_url;
  resTime.textContent = data.scanned_at;
  scoreValue.textContent = `${data.risk_score}`;

  if (data.trusted_domain) {
    trustedTag.textContent = `✓ Domain Resmi Terverifikasi: ${data.trusted_domain}`;
    trustedTag.classList.remove("hidden");
  } else {
    trustedTag.classList.add("hidden");
  }

  if (data.verdict === "AMAN") {
    btnOpenSafe.href = data.normalized_url;
    btnOpenSafe.classList.remove("hidden");
    dangerBlockNote.classList.add("hidden");
  } else if (data.verdict === "WASPADA") {
    btnOpenSafe.classList.add("hidden");
    dangerBlockNote.textContent = "⚠ Harap baca rincian risiko di bawah sebelum membuka";
    dangerBlockNote.classList.remove("hidden");
  } else {
    btnOpenSafe.classList.add("hidden");
    dangerBlockNote.textContent = "🚫 Tautan diblokir demi keamanan perangkat Anda";
    dangerBlockNote.classList.remove("hidden");
  }

  const findings = data.findings || [];
  threatCountBadge.textContent = `${findings.length} Temuan`;

  if (findings.length === 0) {
    findingsList.innerHTML = `
      <div class="finding-empty">
        <strong>Tidak ditemukan potensi Trojan, malware, atau pola ancaman pada URL ini.</strong><br/>
        Tetap waspada saat mengunduh file dari internet: pastikan tidak menjalankan file <code>.exe</code>, <code>.msi</code>, <code>.scr</code>, atau <code>.apk</code> dari sumber yang tidak dikenal.
      </div>
    `;
  } else {
    findingsList.innerHTML = findings
      .map(
        (f) => `
      <article class="finding-card sev-${escapeHtml(f.severity)}">
        <div class="finding-top">
          <h4 class="finding-title">${escapeHtml(f.title)}</h4>
          <div class="finding-badges">
            <span class="tag-cat">${escapeHtml(f.category)}</span>
            <span class="tag-sev ${escapeHtml(f.severity)}">Risiko ${escapeHtml(f.severity)}</span>
          </div>
        </div>
        <div class="finding-body">
          <div class="finding-evidence"><strong>Bukti Terdeteksi:</strong> ${escapeHtml(f.evidence)}</div>
          <p><strong>Penjelasan Ancaman &amp; Risiko:</strong> ${escapeHtml(f.risk_explanation)}</p>
          <div class="finding-rec"><strong>Saran Keamanan:</strong> ${escapeHtml(f.recommendation)}</div>
        </div>
      </article>
    `
      )
      .join("");
  }

  const net = data.network || {};
  const ssl = net.ssl || {};
  const http = net.http || {};
  const redirects = http.redirect_chain || [];

  const sslText = !ssl.checked
    ? "Tidak diperiksa (HTTP / Mode Cepat)"
    : ssl.valid
    ? `Valid (${ssl.issuer || "Terverifikasi"}, kedaluwarsa ${ssl.expires_at || "-"})`
    : `Bermasalah — ${ssl.error || "Tidak valid"}`;

  techDetails.innerHTML = `
    <dt>Domain / Host</dt><dd>${escapeHtml(data.hostname || "-")}</dd>
    <dt>Resolusi DNS / IP</dt><dd>${net.dns_resolved ? escapeHtml(net.ip_address) : "Tidak terhubung / Domain tidak ditemukan"}</dd>
    <dt>Sertifikat SSL/TLS</dt><dd>${escapeHtml(sslText)}</dd>
    <dt>Status HTTP</dt><dd>${http.reachable ? escapeHtml(String(http.status_code || "Terhubung")) : escapeHtml(http.error || "Tidak dapat dijangkau")}</dd>
    <dt>Judul Halaman</dt><dd>${escapeHtml(net.page_title || "-")}</dd>
    <dt>Rantai Pengalihan</dt><dd>${redirects.length ? escapeHtml(redirects.join(" → ")) : "Tidak ada pengalihan"}</dd>
  `;

  const secH = http.security_headers || {};
  const uh = net.urlhaus || {};
  const vt = net.virustotal || {};

  const uhStatus = !uh.checked
    ? uh.error
      ? `Tidak dapat dihubungi (${uh.error})`
      : "Tidak diperiksa"
    : uh.listed
    ? "⚠ TERDAFTAR sebagai penyebar malware!"
    : "✓ Bersih (tidak terdaftar di blacklist URLhaus)";

  const vtStatus = !vt.checked
    ? localStorage.getItem(STORAGE_VT_KEY)
      ? escapeHtml(vt.error || "Gagal menghubungi VirusTotal")
      : "Belum diaktifkan (opsional di menu Pengaturan API)"
    : vt.error
    ? escapeHtml(vt.error)
    : `Malicious: ${vt.malicious}, Suspicious: ${vt.suspicious}, Harmless: ${vt.harmless}`;

  const fmtFlag = (val) => (val ? "✓ Aktif" : "— Tidak ada");

  intelDetails.innerHTML = `
    <dt>Database URLhaus</dt><dd>${escapeHtml(uhStatus)}</dd>
    <dt>VirusTotal (Opsional)</dt><dd>${vtStatus}</dd>
    <dt>HSTS (Paksa HTTPS)</dt><dd>${fmtFlag(secH["strict-transport-security"])}</dd>
    <dt>CSP (Anti Skrip)</dt><dd>${fmtFlag(secH["content-security-policy"])}</dd>
    <dt>X-Frame-Options</dt><dd>${fmtFlag(secH["x-frame-options"])}</dd>
    <dt>X-Content-Type</dt><dd>${fmtFlag(secH["x-content-type-options"])}</dd>
  `;

  const tips = data.safety_tips || [];
  tipsGrid.innerHTML = tips
    .map(
      (t) => `
    <div class="alt-card">
      <strong>${escapeHtml(t.title)}</strong>
      <span>${escapeHtml(t.note)}</span>
    </div>
  `
    )
    .join("");

  resultSection.scrollIntoView({ behavior: "smooth", block: "start" });
}

function getHistory() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_HISTORY) || "[]");
  } catch {
    return [];
  }
}

function saveHistory(data) {
  const hist = getHistory().filter((item) => item.url !== data.normalized_url);
  hist.unshift({
    url: data.normalized_url,
    verdict: data.verdict,
    score: data.risk_score,
    time: data.scanned_at,
  });
  localStorage.setItem(STORAGE_HISTORY, JSON.stringify(hist.slice(0, 15)));
}

function renderHistory() {
  const hist = getHistory();
  if (!hist.length) {
    historyList.innerHTML = `<p class="empty-muted">Belum ada website yang diperiksa.</p>`;
    return;
  }
  historyList.innerHTML = hist
    .map(
      (item) => `
    <div class="history-item" data-url="${escapeHtml(item.url)}">
      <div class="history-url">${escapeHtml(item.url)}</div>
      <div class="history-meta">
        <span>Skor ${escapeHtml(String(item.score))}</span>
        <span class="hist-badge ${escapeHtml(item.verdict)}">${escapeHtml(item.verdict)}</span>
      </div>
    </div>
  `
    )
    .join("");

  historyList.querySelectorAll(".history-item").forEach((el) => {
    el.addEventListener("click", () => {
      runScan(el.getAttribute("data-url"));
    });
  });
}

scanForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runScan();
});

btnPaste.addEventListener("click", async () => {
  try {
    const text = await navigator.clipboard.readText();
    if (text) {
      urlInput.value = text.trim();
      urlInput.focus();
    }
  } catch {
    showError("Browser memblokir akses clipboard otomatis. Silakan tekan Ctrl+V di kolom alamat.");
  }
});

document.querySelectorAll(".pill-test").forEach((btn) => {
  btn.addEventListener("click", () => {
    runScan(btn.getAttribute("data-url"));
  });
});

btnClearHistory.addEventListener("click", () => {
  localStorage.removeItem(STORAGE_HISTORY);
  renderHistory();
});

btnSettings.addEventListener("click", () => {
  vtApiKeyInput.value = localStorage.getItem(STORAGE_VT_KEY) || "";
  settingsModal.classList.remove("hidden");
});

btnCloseModal.addEventListener("click", () => {
  settingsModal.classList.add("hidden");
});

settingsModal.addEventListener("click", (e) => {
  if (e.target === settingsModal) {
    settingsModal.classList.add("hidden");
  }
});

btnSaveSettings.addEventListener("click", () => {
  const key = vtApiKeyInput.value.trim();
  if (key) {
    localStorage.setItem(STORAGE_VT_KEY, key);
  } else {
    localStorage.removeItem(STORAGE_VT_KEY);
  }
  settingsModal.classList.add("hidden");
});

renderHistory();
