const cfg = window.SCAM_ALERT_CONFIG || {};
const API_BASE = (cfg.CLOUDFLARE_WORKER_URL || '').replace(/\/+$/, '');

const loginBox = document.getElementById('loginBox');
const dashboardBox = document.getElementById('dashboardBox');
const loginForm = document.getElementById('staffLoginForm');
const passwordInput = document.getElementById('staffPasswordInput');
const loginError = document.getElementById('loginError');
const logoutBtn = document.getElementById('logoutBtn');

function getStoredPassword() {
  return sessionStorage.getItem('sav2_staff_pw') || '';
}

async function apiCall(path, options = {}) {
  const pw = getStoredPassword();
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${pw}`,
      ...(options.headers || {}),
    },
  });
  return res;
}

async function loadDashboard() {
  try {
    const res = await apiCall('/api/staff/reports');
    if (!res.ok) throw new Error('Session expired or invalid password');
    const data = await res.json();

    document.getElementById('statTotal').textContent = data.stats?.totalReports ?? data.reports.length;
    document.getElementById('statVerified').textContent =
      data.stats?.verifiedScams ?? data.reports.filter((r) => r.status === 'verified').length;
    document.getElementById('statChecks').textContent = data.stats?.checksRun ?? 0;

    const tbody = document.getElementById('staffReportsBody');
    if (!data.reports.length) {
      tbody.innerHTML = '<tr><td colspan="6">No scam reports logged yet.</td></tr>';
      return;
    }

    tbody.innerHTML = data.reports
      .map(
        (r) => `
      <tr>
        <td><code>${escapeHtml(r.target)}</code></td>
        <td>${escapeHtml((r.category || 'general').toUpperCase())}</td>
        <td>${escapeHtml(r.reason)}</td>
        <td>${escapeHtml(r.reporter)}</td>
        <td>${r.status === 'verified' ? '🔴 Verified' : '🟡 Pending'}</td>
        <td>
          ${
            r.status !== 'verified'
              ? `<button class="btn btn-success" onclick="approveReport('${escapeJs(r.target)}')">Approve</button>`
              : ''
          }
          <button class="btn btn-danger" onclick="deleteReport('${escapeJs(r.target)}')">Delete</button>
        </td>
      </tr>`
      )
      .join('');
  } catch (err) {
    loginError.textContent = err.message;
  }
}

window.approveReport = async (target) => {
  await apiCall('/api/staff/approve', {
    method: 'POST',
    body: JSON.stringify({ target }),
  });
  loadDashboard();
};

window.deleteReport = async (target) => {
  if (!confirm(`Delete report for ${target}?`)) return;
  await apiCall('/api/staff/delete', {
    method: 'POST',
    body: JSON.stringify({ target }),
  });
  loadDashboard();
};

loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  loginError.textContent = '';
  const pw = passwordInput.value.trim();
  sessionStorage.setItem('sav2_staff_pw', pw);

  try {
    const res = await apiCall('/api/staff/verify', { method: 'POST' });
    if (!res.ok) {
      sessionStorage.removeItem('sav2_staff_pw');
      loginError.textContent = '❌ Invalid staff password (or Worker URL not configured in docs/config.js).';
      return;
    }
    loginBox.classList.add('hidden');
    dashboardBox.classList.remove('hidden');
    logoutBtn.classList.remove('hidden');
    loadDashboard();
  } catch (err) {
    loginError.textContent = '❌ Could not reach Cloudflare Worker. Check docs/config.js.';
  }
});

logoutBtn.addEventListener('click', () => {
  sessionStorage.removeItem('sav2_staff_pw');
  location.reload();
});

document.getElementById('refreshReportsBtn').addEventListener('click', loadDashboard);

document.getElementById('licenseForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const keyInput = document.getElementById('newLicenseKey');
  const statusEl = document.getElementById('licenseStatus');
  const res = await apiCall('/api/staff/license', {
    method: 'POST',
    body: JSON.stringify({ licenseKey: keyInput.value, tier: 'Pro' }),
  });
  if (res.ok) {
    statusEl.textContent = `✅ License key ${keyInput.value.toUpperCase()} activated!`;
    keyInput.value = '';
  } else {
    statusEl.textContent = '❌ Failed to save license key.';
  }
});

function escapeHtml(str = '') {
  return String(str).replace(/[&<>"']/g, (m) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
}

function escapeJs(str = '') {
  return String(str).replace(/['\\]/g, '\\$&');
}

if (getStoredPassword()) {
  loginBox.classList.add('hidden');
  dashboardBox.classList.remove('hidden');
  logoutBtn.classList.remove('hidden');
  loadDashboard();
}
