
const base = (window.SCAM_ALERT_CONFIG?.CLOUDFLARE_WORKER_URL || "").replace(/\/+$/, "");
const search = document.getElementById("staffSearch");
const results = document.getElementById("staffResults");
const count = document.getElementById("resultCount");

function escapeHTML(value = "") {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;",
    '"': "&quot;", "'": "&#39;"
  })[char]);
}

async function loadStaff(query = "") {
  results.innerHTML = `<div class="card">Searching directory...</div>`;
  count.textContent = "Searching...";

  try {
    const url = new URL(`${base}/api/public/staff`);
    if (query.trim()) url.searchParams.set("q", query.trim());

    const response = await fetch(url);
    if (!response.ok) throw new Error("The staff directory could not be loaded.");

    const data = await response.json();
    const staff = Array.isArray(data.staff) ? data.staff : [];

    count.textContent = `${staff.length} matching staff member(s)`;

    if (!staff.length) {
      results.innerHTML = `<div class="card empty-state"><h3>No staff members found</h3><p>Try another username or Discord ID.</p></div>`;
      return;
    }

    results.innerHTML = staff.map((person) => `
      <article class="card staff-card">
        <div class="staff-avatar">${escapeHTML((person.username || "?").slice(0, 1).toUpperCase())}</div>
        <div class="staff-info">
          <h3>${escapeHTML(person.username)}</h3>
          <span class="role-chip">${escapeHTML(person.role)}</span>
          <p>${escapeHTML(person.description || "Official Scam Alert V2 staff member.")}</p>
          <div class="staff-id">Discord ID: <code>${escapeHTML(person.userId)}</code></div>
          <button class="btn btn-secondary btn-sm copy-id" data-copy="${escapeHTML(person.userId)}">Copy ID</button>
        </div>
      </article>
    `).join("");

    results.querySelectorAll(".copy-id").forEach((button) => {
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(button.dataset.copy);
          button.textContent = "Copied!";
        } catch {
          button.textContent = "Copy unavailable";
        }
      });
    });
  } catch (error) {
    count.textContent = "Directory unavailable";
    results.innerHTML = `<div class="card"><h3>Unable to load directory</h3><p>${escapeHTML(error.message)}</p></div>`;
  }
}

document.getElementById("searchBtn").addEventListener("click", () => loadStaff(search.value));
document.getElementById("refreshBtn").addEventListener("click", () => loadStaff(search.value));

search.addEventListener("keydown", (event) => {
  if (event.key === "Enter") loadStaff(search.value);
});

let debounce;
search.addEventListener("input", () => {
  clearTimeout(debounce);
  debounce = setTimeout(() => loadStaff(search.value), 250);
});

loadStaff();
