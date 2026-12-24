
const CONFIG = window.SCAM_ALERT_CONFIG || {};
const API = (CONFIG.CLOUDFLARE_WORKER_URL || "").replace(/\/+$/, "");

const $ = (id) => document.getElementById(id);
const loginBox = $("loginBox");
const dashboardBox = $("dashboardBox");
const loginForm = $("staffLoginForm");
const passwordInput = $("staffPasswordInput");
const loginError = $("loginError");

let reports = [];
let staffMembers = [];

function token() {
  return sessionStorage.getItem("sav2_staff_pw") || "";
}

function escapeHTML(value = "") {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;",
    '"': "&quot;", "'": "&#39;"
  })[char]);
}

async function api(path, options = {}) {
  const result = await fetch(`${API}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token()}`,
      ...(options.headers || {})
    }
  });

  const data = await result.json().catch(() => ({}));

  if (!result.ok) {
    throw new Error(data.error || `Request failed (${result.status})`);
  }

  return data;
}

function showLogin() {
  loginBox.classList.remove("hidden");
  dashboardBox.classList.add("hidden");
  $("logoutBtn").classList.add("hidden");
}

function showDashboard() {
  loginBox.classList.add("hidden");
  dashboardBox.classList.remove("hidden");
  $("logoutBtn").classList.remove("hidden");
  loadAll();
}

async function loadAll() {
  await Promise.allSettled([
    loadReports(),
    loadDirectory()
  ]);
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  loginError.textContent = "";

  const password = passwordInput.value.trim();
  if (!password) return;

  sessionStorage.setItem("sav2_staff_pw", password);

  try {
    await api("/api/staff/verify", { method: "POST" });
    passwordInput.value = "";
    showDashboard();
  } catch (error) {
    sessionStorage.removeItem("sav2_staff_pw");
    loginError.textContent = error.message;
  }
});

$("logoutBtn").addEventListener("click", () => {
  sessionStorage.removeItem("sav2_staff_pw");
  showLogin();
});

async function loadReports() {
  const body = $("staffReportsBody");
  body.innerHTML = `<tr><td colspan="6">Loading reports...</td></tr>`;

  try {
    const data = await api("/api/staff/reports");
    reports = Array.isArray(data.reports) ? data.reports : [];

    $("statTotal").textContent =
      data.stats?.totalReports ?? reports.length;

    $("statVerified").textContent =
      data.stats?.verifiedScams ??
      reports.filter((report) => report.status === "verified").length;

    $("statChecks").textContent = data.stats?.checksRun ?? 0;

    if (!reports.length) {
      body.innerHTML = `<tr><td colspan="6">No reports found.</td></tr>`;
      return;
    }

    body.innerHTML = reports.map((report) => {
      const target = escapeHTML(report.target);
      const status = report.status === "verified" ? "Verified" : "Pending";

      return `
        <tr>
          <td><code>${target}</code></td>
          <td>${escapeHTML(report.category || "Other")}</td>
          <td>${escapeHTML(report.reason || "No details")}</td>
          <td>${escapeHTML(report.reporter || "Unknown")}</td>
          <td><span class="pill ${status === "Verified" ? "pill-good" : "pill-warn"}">${status}</span></td>
          <td class="action-cell">
            ${status !== "Verified"
              ? `<button class="btn btn-primary btn-sm" data-approve="${encodeURIComponent(report.target)}">Approve</button>`
              : ""}
            <button class="btn btn-danger btn-sm" data-delete="${encodeURIComponent(report.target)}">Delete</button>
          </td>
        </tr>
      `;
    }).join("");

    body.querySelectorAll("[data-approve]").forEach((button) => {
      button.addEventListener("click", () => approveReport(decodeURIComponent(button.dataset.approve)));
    });

    body.querySelectorAll("[data-delete]").forEach((button) => {
      button.addEventListener("click", () => deleteReport(decodeURIComponent(button.dataset.delete)));
    });
  } catch (error) {
    body.innerHTML = `<tr><td colspan="6">${escapeHTML(error.message)}</td></tr>`;
  }
}

async function approveReport(target) {
  if (!confirm(`Approve the report for ${target}?`)) return;

  try {
    await api("/api/staff/approve", {
      method: "POST",
      body: JSON.stringify({ target })
    });
    $("reportStatus").textContent = "Report approved.";
    await loadReports();
  } catch (error) {
    $("reportStatus").textContent = error.message;
  }
}

async function deleteReport(target) {
  if (!confirm(`Permanently delete the report for ${target}?`)) return;

  try {
    await api("/api/staff/delete", {
      method: "POST",
      body: JSON.stringify({ target })
    });
    $("reportStatus").textContent = "Report deleted.";
    await loadReports();
  } catch (error) {
    $("reportStatus").textContent = error.message;
  }
}

$("refreshReportsBtn").addEventListener("click", loadReports);

/* STAFF DIRECTORY */

async function loadDirectory() {
  const body = $("directoryBody");
  body.innerHTML = `<tr><td colspan="5">Loading staff...</td></tr>`;

  try {
    const data = await api("/api/staff/directory");
    staffMembers = Array.isArray(data.staff) ? data.staff : [];

    $("statStaff").textContent = staffMembers.length;

    if (!staffMembers.length) {
      body.innerHTML = `<tr><td colspan="5">No staff members have been added.</td></tr>`;
      return;
    }

    body.innerHTML = staffMembers.map((person) => `
      <tr>
        <td>${escapeHTML(person.username)}</td>
        <td><code>${escapeHTML(person.userId)}</code></td>
        <td>${escapeHTML(person.role)}</td>
        <td>${escapeHTML(person.description || "—")}</td>
        <td><button class="btn btn-danger btn-sm" data-remove-staff="${encodeURIComponent(person.userId)}">Remove</button></td>
      </tr>
    `).join("");

    body.querySelectorAll("[data-remove-staff]").forEach((button) => {
      button.addEventListener("click", () => {
        removeStaff(decodeURIComponent(button.dataset.removeStaff));
      });
    });
  } catch (error) {
    body.innerHTML = `<tr><td colspan="5">${escapeHTML(error.message)}</td></tr>`;
  }
}

$("staffForm").addEventListener("submit", async (event) => {
  event.preventDefault();

  const record = {
    userId: $("staffUserId").value.trim(),
    username: $("staffUsername").value.trim(),
    role: $("staffRole").value.trim(),
    description: $("staffDescription").value.trim()
  };

  try {
    await api("/api/staff/directory", {
      method: "POST",
      body: JSON.stringify(record)
    });

    $("directoryStatus").textContent = "Staff member saved.";
    $("staffForm").reset();
    await loadDirectory();
  } catch (error) {
    $("directoryStatus").textContent = error.message;
  }
});

async function removeStaff(userId) {
  if (!confirm(`Remove staff member ${userId} from the directory?`)) return;

  try {
    await api("/api/staff/directory/delete", {
      method: "POST",
      body: JSON.stringify({ userId })
    });

    $("directoryStatus").textContent = "Staff member removed.";
    await loadDirectory();
  } catch (error) {
    $("directoryStatus").textContent = error.message;
  }
}

/* PREMIUM LICENSES */

$("licenseForm").addEventListener("submit", async (event) => {
  event.preventDefault();

  const tier = $("licenseTier").value;
  const uses = Number($("licenseUses").value);

  try {
    const result = await api("/api/staff/license", {
      method: "POST",
      body: JSON.stringify({
        licenseKey: `SAV2-${tier.toUpperCase()}-${crypto.randomUUID().replaceAll("-", "").slice(0, 12).toUpperCase()}`,
        tier,
        uses
      })
    });

    $("licenseResult").classList.remove("hidden");
    $("licenseResult").textContent = result.licenseKey;
    $("licenseStatus").textContent = "License created. Copy and securely distribute this key.";
  } catch (error) {
    $("licenseStatus").textContent = error.message;
  }
});

/* ANNOUNCEMENT BUILDER */

function updatePreview() {
  $("previewTitle").textContent =
    $("announcementTitle").value || "Announcement Title";

  $("previewMessage").textContent =
    $("announcementMessage").value || "Your announcement will appear here.";

  $("previewFooter").textContent =
    $("announcementFooter").value || "Scam Alert V2 • Stay Safe, Stay Alert!";
}

["announcementTitle", "announcementMessage", "announcementFooter"]
  .forEach((id) => $(id).addEventListener("input", updatePreview));

$("previewResetBtn").addEventListener("click", () => {
  $("announcementForm").reset();
  updatePreview();
});

$("announcementForm").addEventListener("submit", async (event) => {
  event.preventDefault();

  const title = $("announcementTitle").value.trim();
  const message = $("announcementMessage").value.trim();
  const footer = $("announcementFooter").value.trim();

  if (!title || !message) {
    $("announcementStatus").textContent = "Title and message are required.";
    return;
  }

  const confirmed = confirm(
    "Send this announcement to every server with a configured announcement channel?"
  );

  if (!confirmed) return;

  const button = $("sendAnnouncementBtn");
  button.disabled = true;
  button.textContent = "Sending...";

  try {
    const result = await api("/api/staff/announcement", {
      method: "POST",
      body: JSON.stringify({ title, message, footer })
    });

    $("announcementStatus").textContent =
      `Broadcast finished. Sent: ${result.sent}. Failed: ${result.failed}. Configured servers attempted: ${result.attempted}.`;
  } catch (error) {
    $("announcementStatus").textContent = error.message;
  } finally {
    button.disabled = false;
    button.textContent = "Broadcast to Configured Servers";
  }
});

updatePreview();

if (token()) {
  api("/api/staff/verify", { method: "POST" })
    .then(showDashboard)
    .catch(() => {
      sessionStorage.removeItem("sav2_staff_pw");
      showLogin();
    });
} else {
  showLogin();
}
