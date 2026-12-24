
const menuToggle = document.getElementById("menuToggle");
const navLinks = document.getElementById("navLinks");

if (menuToggle && navLinks) {
  menuToggle.addEventListener("click", () => {
    navLinks.classList.toggle("open");
  });
}

const searchInput = document.getElementById("commandSearch");
const commandsTable = document.getElementById("commandsTable");

if (searchInput && commandsTable) {
  searchInput.addEventListener("input", () => {
    const query = searchInput.value.toLowerCase();

    commandsTable.querySelectorAll("tbody tr").forEach((row) => {
      row.hidden = !row.textContent.toLowerCase().includes(query);
    });
  });
}

const config = window.SCAM_ALERT_CONFIG || {};
const inviteButton = document.getElementById("inviteBotBtn");

if (inviteButton && config.DISCORD_APPLICATION_ID) {
  inviteButton.href =
    `https://discord.com/oauth2/authorize?client_id=${encodeURIComponent(config.DISCORD_APPLICATION_ID)}&permissions=274877975552&scope=bot%20applications.commands`;
}
