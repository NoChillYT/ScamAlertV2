const menuToggle = document.getElementById('menuToggle');
const navLinks = document.getElementById('navLinks');

if (menuToggle && navLinks) {
  menuToggle.addEventListener('click', () => navLinks.classList.toggle('open'));
}

const searchInput = document.getElementById('commandSearch');
const table = document.getElementById('commandsTable');

if (searchInput && table) {
  searchInput.addEventListener('input', () => {
    const query = searchInput.value.toLowerCase();
    table.querySelectorAll('tbody tr').forEach((row) => {
      row.style.display = row.textContent.toLowerCase().includes(query) ? '' : 'none';
    });
  });
}

// Populate Invite & Payment links from config.js
const cfg = window.SCAM_ALERT_CONFIG || {};
const inviteBtn = document.getElementById('inviteBotBtn');
if (inviteBtn && cfg.DISCORD_APPLICATION_ID && !cfg.DISCORD_APPLICATION_ID.includes('YOUR_')) {
  inviteBtn.href = `https://discord.com/oauth2/authorize?client_id=${cfg.DISCORD_APPLICATION_ID}&permissions=274877975552&scope=bot%20applications.commands`;
}

const kofiBtn = document.getElementById('kofiPayBtn');
if (kofiBtn && cfg.KOFI_OR_STRIPE_URL) kofiBtn.href = cfg.KOFI_OR_STRIPE_URL;

const paypalBtn = document.getElementById('paypalPayBtn');
if (paypalBtn && cfg.PAYPAL_URL) paypalBtn.href = cfg.PAYPAL_URL;
