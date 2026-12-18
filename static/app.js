let selectedFile = null;
let selectedSeverity = 'MEDIUM';
let currentScanId = null;
let currentScanRecord = null;

// App SVG Icon Registry
const APP_ICONS = {
  chrome: `<svg width="22" height="22" viewBox="0 0 48 48"><circle cx="24" cy="24" r="20" fill="#FACC15"/><path d="M24 4A20 20 0 0 1 41.3 14H24a10 10 0 0 0-8.6 5L6.7 14A20 20 0 0 1 24 4Z" fill="#EF4444"/><path d="M6.7 14l8.7 15a10 10 0 0 0 8.6 5l-8.7 10A20 20 0 0 1 6.7 14Z" fill="#22C55E"/><circle cx="24" cy="24" r="8" fill="#3B82F6" stroke="#fff" stroke-width="2.5"/></svg>`,
  adobe: `<svg width="22" height="22" viewBox="0 0 48 48"><rect x="4" y="4" width="40" height="40" rx="8" fill="#DC2626"/><path d="M24 12L35 36H29.5L24 23.5L18.5 36H13L24 12Z" fill="white"/></svg>`,
  winrar: `<svg width="22" height="22" viewBox="0 0 48 48"><rect x="8" y="6" width="32" height="11" rx="2" fill="#EF4444"/><rect x="8" y="19" width="32" height="11" rx="2" fill="#3B82F6"/><rect x="8" y="32" width="32" height="11" rx="2" fill="#22C55E"/><rect x="20" y="4" width="8" height="40" rx="1" fill="#FACC15"/></svg>`,
  '7zip': `<svg width="22" height="22" viewBox="0 0 48 48"><rect x="6" y="8" width="36" height="32" rx="6" fill="#0284C7"/><text x="24" y="30" text-anchor="middle" fill="white" font-weight="bold" font-size="16">7z</text></svg>`,
  vlc: `<svg width="22" height="22" viewBox="0 0 48 48"><polygon points="24,6 38,40 10,40" fill="#F97316"/><polygon points="18,20 30,20 33,28 15,28" fill="white"/></svg>`,
  wireshark: `<svg width="22" height="22" viewBox="0 0 48 48"><rect x="6" y="6" width="36" height="36" rx="8" fill="#0EA5E9"/><path d="M12 34C16 20 26 14 34 12C30 22 31 29 36 34H12Z" fill="#0F172A"/></svg>`,
  python: `<svg width="22" height="22" viewBox="0 0 48 48"><rect x="8" y="8" width="32" height="32" rx="8" fill="#2563EB"/><circle cx="19" cy="18" r="2.5" fill="#FACC15"/><circle cx="29" cy="30" r="2.5" fill="#FACC15"/></svg>`,
  git: `<svg width="22" height="22" viewBox="0 0 48 48"><rect x="24" y="4" width="28" height="28" rx="4" transform="rotate(45 24 4)" fill="#F97316"/></svg>`,
  app: `<svg width="22" height="22" viewBox="0 0 48 48"><rect x="8" y="8" width="32" height="32" rx="8" fill="#3B82F6"/><circle cx="24" cy="24" r="7" fill="white"/></svg>`
};

function getAppIcon(iconKey) {
  return APP_ICONS[iconKey] || APP_ICONS.app;
}

function syncSeverityButtons(severity) {
  const target = (severity || 'MEDIUM').toUpperCase();
  selectedSeverity = target;
  document.querySelectorAll('.sev-option').forEach(btn => {
    btn.classList.toggle('active', (btn.dataset.severity || '').toUpperCase() === target);
  });
}

// Navigation switching
document.querySelectorAll('.nav-item').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');

    const view = btn.dataset.view;
    document.querySelectorAll('.view-section').forEach(sec => sec.classList.remove('active'));
    document.getElementById(`view-${view}`).classList.add('active');

    if (view === 'history') loadHistory();
    if (view === 'settings') loadSettings();
  });
});

// File Upload & Drag-and-Drop
const dropzone = document.getElementById('dropzone');
const pdfInput = document.getElementById('pdfInput');
const browseBtn = document.getElementById('browseBtn');
const demoBtn = document.getElementById('demoBtn');
const selectedFilePill = document.getElementById('selectedFilePill');

browseBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  pdfInput.click();
});

dropzone.addEventListener('click', () => pdfInput.click());

dropzone.addEventListener('dragover', (e) => {
  e.preventDefault();
  dropzone.classList.add('drag-over');
});

dropzone.addEventListener('dragleave', () => {
  dropzone.classList.remove('drag-over');
});

dropzone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropzone.classList.remove('drag-over');
  if (e.dataTransfer.files && e.dataTransfer.files[0]) {
    setSelectedFile(e.dataTransfer.files[0]);
  }
});

pdfInput.addEventListener('change', () => {
  if (pdfInput.files && pdfInput.files[0]) {
    setSelectedFile(pdfInput.files[0]);
  }
});

function setSelectedFile(file) {
  if (!file.name.toLowerCase().endsWith('.pdf')) {
    alert('Please select a valid PDF file.');
    return;
  }
  selectedFile = file;
  const sizeMb = (file.size / (1024 * 1024)).toFixed(2);
  selectedFilePill.textContent = `📄 ${file.name} (${sizeMb} MB)`;
  selectedFilePill.classList.remove('hidden');
}

// Severity Selector (also dynamically re-evaluates completed scan results)
document.querySelectorAll('.sev-option').forEach(btn => {
  btn.addEventListener('click', async () => {
    const newSeverity = (btn.dataset.severity || 'MEDIUM').toUpperCase();
    syncSeverityButtons(newSeverity);

    if (!currentScanId || !currentScanRecord) {
      return;
    }

    const subtitleEl = document.getElementById('resultsSubtitle');
    const sevTitle = newSeverity.charAt(0) + newSeverity.slice(1).toLowerCase();
    const allSevBtns = document.querySelectorAll('.sev-option');

    allSevBtns.forEach(b => { b.disabled = true; });
    subtitleEl.textContent = `Updating scan results for ${sevTitle}+ severity...`;

    try {
      const resp = await fetch(`/api/scan/${currentScanId}/reevaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ min_severity: newSeverity })
      });
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err.detail || 'Failed to update severity filter');
      }
      const updatedRecord = await resp.json();
      renderScanResult(updatedRecord);
    } catch (err) {
      alert(err.message);
      renderScanResult(currentScanRecord);
    } finally {
      allSevBtns.forEach(b => { b.disabled = false; });
    }
  });
});

// Run Checking
const runCheckBtn = document.getElementById('runCheckBtn');
runCheckBtn.addEventListener('click', async () => {
  if (!selectedFile) {
    alert('Please upload an Antivirus PDF report first, or click "Try Sample Report".');
    return;
  }
  const formData = new FormData();
  formData.append('file', selectedFile);
  formData.append('min_severity', selectedSeverity);
  await triggerScan('/api/scan', formData);
});

demoBtn.addEventListener('click', async (e) => {
  e.stopPropagation();
  const formData = new FormData();
  formData.append('min_severity', selectedSeverity);
  await triggerScan('/api/scan/demo', formData);
});

async function triggerScan(endpoint, formData) {
  const progressCard = document.getElementById('progressCard');
  const progressFill = document.getElementById('progressFill');
  const progressStageText = document.getElementById('progressStageText');
  const progressPercentText = document.getElementById('progressPercentText');
  const progressPagesText = document.getElementById('progressPagesText');
  const progressAppsText = document.getElementById('progressAppsText');

  runCheckBtn.disabled = true;
  progressCard.classList.remove('hidden');
  progressFill.style.width = '4%';
  progressStageText.textContent = 'Uploading & initializing multi-core PDF scanner...';
  progressPercentText.textContent = '4%';

  try {
    const resp = await fetch(endpoint, { method: 'POST', body: formData });
    if (!resp.ok) {
      const err = await resp.json();
      throw new Error(err.detail || 'Scan failed');
    }
    const { job_id } = await resp.json();

    // Listen to live Server-Sent Events progress
    const evtSource = new EventSource(`/api/scan/${job_id}/progress`);
    evtSource.onmessage = (event) => {
      const data = JSON.parse(event.data);
      if (data.status === 'running') {
        const pct = Math.min(99, Math.max(5, Math.round(data.percent || 10)));
        progressFill.style.width = `${pct}%`;
        progressPercentText.textContent = `${pct}%`;
        progressStageText.textContent =
          data.stage === 'checking_cves'
            ? 'Querying NVD CVE database & resolving Fixed Versions...'
            : 'Scanning PDF pages across CPU cores & extracting software artifacts...';
        progressPagesText.textContent = `Pages: ${(data.pages_processed || 0).toLocaleString()} / ${(data.total_pages || 0).toLocaleString()}`;
        progressAppsText.textContent = `Detected Software: ${data.apps_found || 0}`;
      } else if (data.status === 'completed') {
        evtSource.close();
        progressFill.style.width = '100%';
        progressPercentText.textContent = '100%';
        setTimeout(() => progressCard.classList.add('hidden'), 600);
        runCheckBtn.disabled = false;
        renderScanResult(data.result);
      } else if (data.status === 'error') {
        evtSource.close();
        progressCard.classList.add('hidden');
        runCheckBtn.disabled = false;
        alert(`Scan Error: ${data.error}`);
      }
    };
  } catch (err) {
    progressCard.classList.add('hidden');
    runCheckBtn.disabled = false;
    alert(err.message);
  }
}

function getSeverityBadgeHtml(sevUpper, sevLabel) {
  if (sevUpper === 'CRITICAL') {
    return `<span class="sev-badge badge-critical"><strong>!</strong> ${sevLabel}</span>`;
  }
  if (sevUpper === 'HIGH') {
    return `<span class="sev-badge badge-high"><strong>▲</strong> ${sevLabel}</span>`;
  }
  if (sevUpper === 'MEDIUM') {
    return `<span class="sev-badge badge-medium"><strong>ⓘ</strong> ${sevLabel}</span>`;
  }
  if (sevUpper === 'LOW') {
    return `<span class="sev-badge badge-low"><strong>ⓘ</strong> ${sevLabel}</span>`;
  }
  return `<span class="sev-badge badge-safe"><strong>✓</strong> ${sevLabel}</span>`;
}

function buildDetailVulnerabilitiesHtml(item, isVuln) {
  if (!isVuln) {
    return `
      <div class="detail-box-title">Security Check Status</div>
      <p>${escapeHtml(item.description || item.short_title)}</p>
    `;
  }

  const cveList = Array.isArray(item.cves) && item.cves.length > 0
    ? item.cves
    : [{
        cve_id: item.cve_id,
        severity: item.severity,
        severity_upper: item.severity_upper,
        cvss_score: item.cvss_score,
        cvss_vector: item.cvss_vector,
        fixed_version: item.fixed_version,
        short_title: item.short_title,
        description: item.description,
        reference_url: item.reference_url
      }];

  if (cveList.length === 1) {
    const single = cveList[0];
    return `
      <div class="detail-box-title">Vulnerability Description (CVSS ${single.cvss_score || 'N/A'})</div>
      <p>${escapeHtml(single.description || single.short_title)}</p>
      ${single.cvss_vector ? `<div style="margin-top:6px;color:#94a3b8;font-size:12px;">Vector: <code>${escapeHtml(single.cvss_vector)}</code></div>` : ''}
      ${single.reference_url ? `<a class="nvd-link" href="${escapeHtml(single.reference_url)}" target="_blank" rel="noopener">View Official NIST NVD Advisory ↗</a>` : ''}
    `;
  }

  const cveCardsHtml = cveList.map(c => `
    <div style="padding:10px 12px;margin-bottom:8px;border-radius:8px;background:rgba(15,23,42,0.65);border:1px solid rgba(148,163,184,0.16);">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:4px;">
        <div style="display:flex;align-items:center;gap:8px;">
          <strong style="color:#f8fafc;">${escapeHtml(c.cve_id)}</strong>
          ${getSeverityBadgeHtml(c.severity_upper, c.severity)}
          <span style="color:#94a3b8;font-size:12px;">CVSS ${escapeHtml(c.cvss_score || 'N/A')}</span>
        </div>
        <span style="color:#4ade80;font-size:12px;font-weight:600;">Fixed in: ${escapeHtml(c.fixed_version || 'Check Vendor')}</span>
      </div>
      <p style="margin:4px 0 6px;font-size:12.5px;color:#cbd5e1;">${escapeHtml(c.description || c.short_title)}</p>
      ${c.reference_url ? `<a class="nvd-link" href="${escapeHtml(c.reference_url)}" target="_blank" rel="noopener">NIST NVD Advisory ↗</a>` : ''}
    </div>
  `).join('');

  return `
    <div class="detail-box-title">Matched Vulnerabilities (${cveList.length} CVEs • Recommended Upgrade: ${escapeHtml(item.fixed_version)})</div>
    <div style="max-height:280px;overflow-y:auto;padding-right:4px;">
      ${cveCardsHtml}
    </div>
  `;
}

function renderScanResult(record) {
  currentScanRecord = record;
  currentScanId = record.id;
  syncSeverityButtons(record.min_severity || selectedSeverity);

  const summary = record.summary || {};
  const results = record.results || [];
  const minSev = (record.min_severity || selectedSeverity || 'MEDIUM').toUpperCase();
  const sevTitle = minSev.charAt(0) + minSev.slice(1).toLowerCase();

  const totalDetected = summary.total_detected_apps ?? results.length;
  const affectedCount = summary.affected_apps_count || 0;

  document.getElementById('resultsSubtitle').textContent =
    `Detected ${totalDetected} installed applications (${affectedCount} with relevant CVEs at ${sevTitle}+) • Scanned ${(record.total_pages || 0).toLocaleString()} pages in ${record.elapsed_seconds}s`;

  document.getElementById('scanTimestamp').innerHTML = `
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
      <circle cx="12" cy="12" r="10"/>
      <polyline points="12 6 12 12 16 14"/>
    </svg>
    <span>Scan completed: ${record.completed_at}</span>
  `;

  const tbody = document.getElementById('resultsTableBody');
  tbody.innerHTML = '';

  if (results.length === 0) {
    tbody.innerHTML = `
      <tr class="empty-row">
        <td colspan="6">
          No known applications matched our signature database in this PDF report.
        </td>
      </tr>
    `;
  } else {
    results.forEach((item, idx) => {
      const isVuln = item.is_vulnerable !== false && item.cve_id !== 'None';
      const tr = document.createElement('tr');
      tr.className = isVuln ? 'vuln-row' : 'vuln-row safe-row';

      const cveCellHtml = isVuln
        ? `<span class="cve-id-text">${escapeHtml(item.cve_id)}</span>`
        : `<span class="cve-none-text">None</span>`;

      const fixedCellHtml = isVuln
        ? `<span class="fixed-ver-cell">
             <svg width="16" height="16" viewBox="0 0 24 24" fill="#22C55E">
               <circle cx="12" cy="12" r="10"/>
               <polyline points="16 9 10.5 14.5 8 12" fill="none" stroke="#081229" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
             </svg>
             ${escapeHtml(item.fixed_version)}
           </span>`
        : `<span class="fixed-safe-cell">
             <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="#22C55E" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
               <polyline points="20 6 9 17 4 12"/>
             </svg>
             ${escapeHtml(item.fixed_version || 'Up to date')}
           </span>`;

      tr.innerHTML = `
        <td>
          <div class="app-cell">
            <div class="app-icon-box">${getAppIcon(item.icon)}</div>
            <div>
              <div class="app-name-title">${escapeHtml(item.app_name)}</div>
              <div class="app-vuln-sub" title="${escapeHtml(item.short_title)}">${escapeHtml(item.short_title)}</div>
            </div>
          </div>
        </td>
        <td class="version-text">${escapeHtml(item.installed_version)}</td>
        <td>${cveCellHtml}</td>
        <td>${getSeverityBadgeHtml(item.severity_upper, item.severity)}</td>
        <td>${fixedCellHtml}</td>
        <td>
          <button type="button" class="expand-btn" data-target="detail-${idx}" aria-label="Toggle Details">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="6 9 12 15 18 9"/>
            </svg>
          </button>
        </td>
      `;

      const detailTr = document.createElement('tr');
      detailTr.id = `detail-${idx}`;
      detailTr.className = 'detail-row hidden';
      const evidenceHtml = (item.evidence_paths || [])
        .map(p => `<code class="evidence-code">${escapeHtml(p)}</code>`)
        .join('');

      detailTr.innerHTML = `
        <td colspan="6">
          <div class="detail-grid">
            <div>
              ${buildDetailVulnerabilitiesHtml(item, isVuln)}
            </div>
            <div>
              <div class="detail-box-title">PDF Inventory Evidence (First seen: Page ${item.first_seen_page || 1})</div>
              ${evidenceHtml || '<span class="muted-text">Matched via software signature</span>'}
            </div>
          </div>
        </td>
      `;

      tbody.appendChild(tr);
      tbody.appendChild(detailTr);
    });

    tbody.querySelectorAll('.expand-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const target = document.getElementById(btn.dataset.target);
        btn.classList.toggle('open');
        target.classList.toggle('hidden');
      });
    });
  }

  // Footer counts
  document.getElementById('totalVulnsCount').textContent = `${summary.total_vulnerabilities || 0} Vulnerabilities Found`;
  document.getElementById('countCritical').textContent = `${summary.critical || 0} Critical`;
  document.getElementById('countHigh').textContent = `${summary.high || 0} High`;
  document.getElementById('countMedium').textContent = `${summary.medium || 0} Medium`;

  const lowWrap = document.getElementById('statLowWrap');
  if (minSev === 'LOW' || (summary.low || 0) > 0) {
    lowWrap.style.display = 'inline-flex';
    document.getElementById('countLow').textContent = `${summary.low || 0} Low`;
  } else {
    lowWrap.style.display = 'none';
  }

  document.getElementById('exportReportBtn').disabled = false;
}

// Export Report CSV
document.getElementById('exportReportBtn').addEventListener('click', () => {
  if (!currentScanId) return;
  window.location.href = `/api/export/${currentScanId}?format=csv`;
});

// History View
async function loadHistory() {
  const container = document.getElementById('historyList');
  const resp = await fetch('/api/history');
  const data = await resp.json();
  const items = data.history || [];

  if (items.length === 0) {
    container.innerHTML = '<p style="color:#94a3b8;">No scan history recorded yet.</p>';
    return;
  }

  container.innerHTML = items.map(item => `
    <div class="history-item" data-id="${item.id}">
      <div>
        <div style="font-weight:600;color:#fff;">📄 ${escapeHtml(item.filename)}</div>
        <div style="font-size:12.5px;color:#94a3b8;margin-top:3px;">
          ${item.completed_at} • ${(item.total_pages || 0).toLocaleString()} pages • Min Severity: ${item.min_severity}
        </div>
      </div>
      <div style="font-size:13.5px;color:#38bdf8;font-weight:600;">
        ${item.summary.total_detected_apps || 0} Apps (${item.summary.total_vulnerabilities} CVEs) →
      </div>
    </div>
  `).join('');

  container.querySelectorAll('.history-item').forEach(el => {
    el.addEventListener('click', async () => {
      const r = await fetch(`/api/history/${el.dataset.id}`);
      const fullRec = await r.json();
      document.querySelector('.nav-item[data-view="scan"]').click();
      renderScanResult(fullRec);
    });
  });
}

// Settings View
async function loadSettings() {
  const resp = await fetch('/api/settings');
  const { settings } = await resp.json();
  document.getElementById('nvdApiKeyInput').value = settings.nvd_api_key || '';
  document.getElementById('offlineModeCheckbox').checked = settings.offline_mode === 'true';
}

document.getElementById('saveSettingsBtn').addEventListener('click', async () => {
  const payload = {
    nvd_api_key: document.getElementById('nvdApiKeyInput').value,
    offline_mode: document.getElementById('offlineModeCheckbox').checked ? 'true' : 'false'
  };
  await fetch('/api/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  const msg = document.getElementById('settingsStatusMsg');
  msg.textContent = '✓ Saved!';
  setTimeout(() => { msg.textContent = ''; }, 2500);
});

document.getElementById('importFeedBtn').addEventListener('click', async () => {
  const input = document.getElementById('nvdFeedInput');
  if (!input.files || !input.files[0]) {
    alert('Select an NVD JSON feed file first.');
    return;
  }
  const fd = new FormData();
  fd.append('file', input.files[0]);
  const msg = document.getElementById('feedStatusMsg');
  msg.textContent = 'Importing...';
  const resp = await fetch('/api/nvd/import', { method: 'POST', body: fd });
  const res = await resp.json();
  msg.textContent = `✓ Updated ${res.products_updated || 0} products in local DB`;
});

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}