
/**
 * SCAM ALERT V2 — SLASH COMMAND REGISTRATION
 * Version: 3.0.0
 *
 * Registers the complete Scam Alert V2 command directory.
 *
 * Required GitHub Actions secrets:
 *   DISCORD_APPLICATION_ID
 *   DISCORD_TOKEN
 *
 * Optional GitHub Actions variable:
 *   DISCORD_GUILD_ID
 *
 * If DISCORD_GUILD_ID is provided, commands are registered
 * instantly to that server for testing.
 *
 * If it is omitted, commands are registered globally.
 *
 * IMPORTANT:
 * Registration creates Discord commands. Each command still
 * requires a matching handler in src/index.js.
 */

const TYPE = {
  SUBCOMMAND: 1,
  STRING: 3,
  INTEGER: 4,
  BOOLEAN: 5,
  USER: 6,
  CHANNEL: 7,
};

const PERMISSIONS = {
  ADMINISTRATOR: "8",
  MANAGE_GUILD: "32",
};

const channelTypes = {
  GUILD_TEXT: 0,
  GUILD_ANNOUNCEMENT: 5,
};

const stringOption = (
  name,
  description,
  required = true,
  extra = {}
) => ({
  type: TYPE.STRING,
  name,
  description,
  required,
  ...extra,
});

const integerOption = (
  name,
  description,
  required = true,
  extra = {}
) => ({
  type: TYPE.INTEGER,
  name,
  description,
  required,
  ...extra,
});

const booleanOption = (
  name,
  description,
  required = true
) => ({
  type: TYPE.BOOLEAN,
  name,
  description,
  required,
});

const userOption = (
  name,
  description,
  required = true
) => ({
  type: TYPE.USER,
  name,
  description,
  required,
});

const channelOption = (
  name,
  description,
  required = true
) => ({
  type: TYPE.CHANNEL,
  name,
  description,
  required,
  channel_types: [
    channelTypes.GUILD_TEXT,
    channelTypes.GUILD_ANNOUNCEMENT,
  ],
});

const subcommand = (name, description, options = []) => ({
  type: TYPE.SUBCOMMAND,
  name,
  description,
  options,
});

const adminCommand = (command) => ({
  ...command,
  default_member_permissions: PERMISSIONS.MANAGE_GUILD,
});

const commands = [

  // =====================================================
  // REPORTING AND SCAM DATABASE
  // =====================================================

  {
    name: "report",
    description: "Submit a suspicious link, user, or wallet for review.",
    options: [
      stringOption("target", "Suspicious URL, Discord ID, or wallet."),
      stringOption("category", "Type of scam.", true, {
        choices: [
          { name: "Phishing / Fake Login", value: "phishing" },
          { name: "Fake Nitro / Giveaway", value: "nitro" },
          { name: "Crypto / Wallet Drainer", value: "crypto" },
          { name: "Impersonation / Staff Scam", value: "impersonation" },
          { name: "Malware / Trojan", value: "malware" },
          { name: "Other", value: "other" },
        ],
      }),
      stringOption("reason", "Details and evidence."),
    ],
  },

  {
    name: "check",
    description: "Check whether a target is listed in the scam database.",
    options: [
      stringOption("target", "URL, domain, Discord ID, or wallet."),
    ],
  },

  {
    name: "check-if-user-is-a-scammer",
    description: "Check a Discord user against the scammer database.",
    options: [
      userOption("user", "Discord user to check."),
    ],
  },

  {
    name: "scammer",
    description: "Manage entries in the Scam Alert scammer database.",
    options: [
      subcommand("add", "Add a scammer to the database.", [
        stringOption("user_id", "Discord user ID."),
        stringOption("reason", "Reason for adding this user."),
      ]),
      subcommand("remove", "Remove a scammer from the database.", [
        stringOption("user_id", "Discord user ID."),
        stringOption("reason", "Reason for removal.", false),
      ]),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "blacklist-user",
    description: "Blacklist a Discord user from Scam Alert services.",
    options: [
      stringOption("user_id", "Discord user ID."),
      stringOption("reason", "Reason for blacklisting."),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "unblacklist-user",
    description: "Remove a user from the Scam Alert blacklist.",
    options: [
      stringOption("user_id", "Discord user ID."),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "blacklist-server",
    description: "Blacklist a Discord server.",
    options: [
      stringOption("server_id", "Discord server ID."),
      stringOption("reason", "Reason for blacklisting."),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "unblacklist-server",
    description: "Remove a server from the blacklist.",
    options: [
      stringOption("server_id", "Discord server ID."),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "scan-link",
    description: "Analyze a URL for suspicious patterns and phishing indicators.",
    options: [
      stringOption("url", "Full URL to inspect."),
    ],
  },

  {
    name: "scan-bulk",
    description: "Scan multiple URLs for suspicious patterns.",
    options: [
      stringOption("urls", "Separate URLs with spaces or new lines."),
    ],
  },

  {
    name: "check-domain",
    description: "Check a domain against the Scam Alert database.",
    options: [
      stringOption("domain", "Domain name to check."),
    ],
  },

  // =====================================================
  // MODERATION AND AUTOMOD
  // =====================================================

  {
    name: "ban-and-report",
    description: "Ban a user and submit a scam report about them.",
    options: [
      userOption("user", "User to ban."),
      stringOption("reason", "Reason for the ban and report."),
    ],
    default_member_permissions: PERMISSIONS.BAN_MEMBERS,
  },

  {
    name: "add-text-automod",
    description: "Add a phrase or pattern to this server's text automod.",
    options: [
      stringOption("text", "Phrase or text pattern to block."),
      stringOption("reason", "Why this pattern is blocked.", false),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "remove-text-automod",
    description: "Remove a phrase from this server's text automod.",
    options: [
      stringOption("text", "Exact phrase or pattern to remove."),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "user-purge",
    description: "Remove a user's recent messages from this channel.",
    options: [
      userOption("user", "User whose messages should be removed."),
      integerOption("amount", "Maximum messages to inspect.", true, {
        min_value: 1,
        max_value: 100,
      }),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_MESSAGES,
  },

  // =====================================================
  // COINS AND ECONOMY
  // =====================================================

  {
    name: "add-coins",
    description: "Add coins to a user's Scam Alert balance.",
    options: [
      userOption("user", "User receiving coins."),
      integerOption("amount", "Number of coins to add.", true, {
        min_value: 1,
        max_value: 100000000,
      }),
      stringOption("reason", "Reason for the coin adjustment.", false),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "remove-coins",
    description: "Remove coins from a user's balance.",
    options: [
      userOption("user", "User losing coins."),
      integerOption("amount", "Number of coins to remove.", true, {
        min_value: 1,
        max_value: 100000000,
      }),
      stringOption("reason", "Reason for the adjustment.", false),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "user-check-coins",
    description: "View a user's coin balance.",
    options: [
      userOption("user", "User to inspect."),
    ],
  },

  {
    name: "check-coins",
    description: "View your own Scam Alert coin balance.",
  },

  {
    name: "give-coins",
    description: "Give coins to another member.",
    options: [
      userOption("user", "User receiving coins."),
      integerOption("amount", "Number of coins to give.", true, {
        min_value: 1,
        max_value: 100000,
      }),
    ],
  },

  {
    name: "coin-transaction-history",
    description: "View your recent coin transactions.",
    options: [
      userOption("user", "User whose history to view.", false),
    ],
  },

  // =====================================================
  // PREMIUM LICENSES
  // =====================================================

  {
    name: "premium",
    description: "View Scam Alert V2 Premium features and benefits.",
  },

  {
    name: "verify-premium",
    description: "Activate a Premium license for this server.",
    options: [
      stringOption("license_key", "Your Scam Alert Premium license key."),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "create-premium-code",
    description: "Create a new Premium license code.",
    options: [
      stringOption("tier", "Premium license tier.", true, {
        choices: [
          { name: "1 Day", value: "1-day" },
          { name: "7 Days", value: "7-day" },
          { name: "30 Days", value: "30-day" },
          { name: "90 Days", value: "90-day" },
          { name: "Lifetime", value: "lifetime" },
        ],
      }),
      integerOption("uses", "Maximum number of redemptions.", true, {
        min_value: 1,
        max_value: 1000,
      }),
    ],
    default_member_permissions: PERMISSIONS.ADMINISTRATOR,
  },

  {
    name: "claim-premium-code",
    description: "Redeem a Premium license code.",
    options: [
      stringOption("code", "Premium code to redeem."),
    ],
  },

  {
    name: "claim-premium",
    description: "Claim an available Premium reward.",
    options: [
      stringOption("code", "Claim code, if provided.", false),
    ],
  },

  {
    name: "claim-status",
    description: "Check your Premium claim and redemption status.",
  },

  {
    name: "premium-user-remove",
    description: "Remove a user's Premium access.",
    options: [
      userOption("user", "User whose Premium access is removed."),
      stringOption("reason", "Reason for removal.", false),
    ],
    default_member_permissions: PERMISSIONS.ADMINISTRATOR,
  },

  {
    name: "remove-premium-code",
    description: "Revoke a Premium license code.",
    options: [
      stringOption("code", "Premium code to revoke."),
    ],
    default_member_permissions: PERMISSIONS.ADMINISTRATOR,
  },

  {
    name: "1-day-premium-code",
    description: "Generate a one-day Premium redemption code.",
    options: [
      integerOption("uses", "Maximum redemptions.", true, {
        min_value: 1,
        max_value: 100,
      }),
    ],
    default_member_permissions: PERMISSIONS.ADMINISTRATOR,
  },

  // =====================================================
  // PREMIUM-ONLY SERVER PROTECTION
  // These must also be checked by src/index.js.
  // =====================================================

  {
    name: "premium-scan-bulk",
    description: "Premium: scan a larger batch of suspicious URLs.",
    options: [
      stringOption("urls", "URLs separated by spaces or new lines."),
    ],
  },

  {
    name: "premium-server-audit",
    description: "Premium: run a security audit of this server.",
  },

  {
    name: "premium-threat-feed",
    description: "Premium: view the latest verified threat intelligence.",
  },

  {
    name: "premium-auto-scan",
    description: "Premium: configure automatic link scanning.",
    options: [
      booleanOption("enabled", "Enable or disable automatic scanning."),
      channelOption("channel", "Channel for scan alerts.", false),
    ],
  },

  {
    name: "premium-report-export",
    description: "Premium: export scam report data.",
    options: [
      stringOption("format", "Export format.", true, {
        choices: [
          { name: "CSV", value: "csv" },
          { name: "JSON", value: "json" },
        ],
      }),
    ],
  },

  {
    name: "premium-alert-settings",
    description: "Premium: configure advanced security notifications.",
    options: [
      booleanOption("enabled", "Enable or disable premium notifications."),
      channelOption("channel", "Notification channel.", false),
    ],
  },

  {
    name: "premium-domain-monitor",
    description: "Premium: monitor a domain for scam reports.",
    options: [
      stringOption("domain", "Domain to monitor."),
      booleanOption("enabled", "Enable or disable monitoring."),
    ],
  },

  {
    name: "premium-analytics",
    description: "Premium: view advanced server security analytics.",
  },

  {
    name: "premium-history",
    description: "Premium: view extended scam report history.",
    options: [
      integerOption("limit", "Number of records to show.", false, {
        min_value: 1,
        max_value: 100,
      }),
    ],
  },

  {
    name: "premium-whitelist",
    description: "Premium: manage trusted domains.",
    options: [
      stringOption("domain", "Domain to manage."),
      stringOption("action", "Add or remove this domain.", true, {
        choices: [
          { name: "Add", value: "add" },
          { name: "Remove", value: "remove" },
        ],
      }),
    ],
  },

  // =====================================================
  // SERVER ANNOUNCEMENTS
  // =====================================================

  {
    name: "set-announcements-channel",
    description: "Set this server's Scam Alert announcement channel.",
    options: [
      channelOption("channel", "Channel where announcements are posted."),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "announcement-channel",
    description: "View this server's configured announcement channel.",
  },

  // =====================================================
  // STAFF DIRECTORY
  // =====================================================

  {
    name: "staff-check",
    description: "Look up an official Scam Alert V2 staff member.",
    options: [
      stringOption("query", "Discord username, display name, or user ID."),
    ],
  },

  // =====================================================
  // SECURITY AND CONFIGURATION
  // =====================================================

  {
    name: "set-var-blacklist",
    description: "Configure a server-specific variable blacklist.",
    options: [
      stringOption("variable", "Variable or setting name."),
      stringOption("value", "Value to blacklist."),
      booleanOption("enabled", "Enable or disable this blacklist entry."),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "scam-alert-advance-details-add",
    description: "Add advanced scam intelligence details.",
    options: [
      stringOption("target", "Scam target or domain."),
      stringOption("details", "Additional intelligence details."),
    ],
    default_member_permissions: PERMISSIONS.MANAGE_GUILD,
  },

  {
    name: "official-links",
    description: "Display official Scam Alert V2 links.",
  },

  {
    name: "resources",
    description: "View Scam Alert V2 documentation and support resources.",
  },

  {
    name: "tips",
    description: "Get practical advice for avoiding online scams.",
  },

  {
    name: "stats",
    description: "View Scam Alert V2 protection statistics.",
  },

  {
    name: "server-info",
    description: "View information about this Discord server.",
  },

  {
    name: "user-info",
    description: "View information about a Discord member.",
    options: [
      userOption("user", "Member to inspect.", false),
    ],
  },

  {
    name: "report-history",
    description: "View recent scam reports.",
    options: [
      stringOption("target", "Filter by a target.", false),
    ],
  },

  {
    name: "leaderboard",
    description: "View the Scam Alert community leaderboard.",
  },

  {
    name: "bot-status",
    description: "View Scam Alert V2 service status.",
  },

  {
    name: "server-settings",
    description: "View this server's Scam Alert configuration.",
  },

  {
    name: "appeal",
    description: "Submit an appeal about a Scam Alert moderation action.",
    options: [
      stringOption("reason", "Explain why the action should be reviewed."),
    ],
  },

  {
    name: "security-checklist",
    description: "Display a Discord server security checklist.",
  },

  // =====================================================
  // ORIGINAL STAFF COMMANDS
  // =====================================================

  {
    name: "approve",
    description: "Staff: approve and verify a pending scam report.",
    options: [
      stringOption("target", "Exact target to approve."),
      stringOption("staff_password", "Staff authorization password."),
    ],
  },

  {
    name: "remove",
    description: "Staff: remove a report from the scam database.",
    options: [
      stringOption("target", "Exact target to remove."),
      stringOption("staff_password", "Staff authorization password."),
    ],
  },

  // =====================================================
  // LEGACY HOLIDAY COMMAND
  // Retained for compatibility with the old command list.
  // =====================================================

  {
    name: "christmas-store-2025",
    description: "View the legacy Christmas 2025 store.",
  },

  // =====================================================
  // HELP
  // =====================================================

  {
    name: "help",
    description: "View Scam Alert V2 commands and instructions.",
  },
];

// =======================================================
// VALIDATION
// =======================================================

function validateCommands(commandList) {
  const names = new Set();

  for (const command of commandList) {
    if (!/^[a-z0-9_-]{1,32}$/.test(command.name)) {
      throw new Error(`Invalid Discord command name: ${command.name}`);
    }

    if (names.has(command.name)) {
      throw new Error(`Duplicate command name: ${command.name}`);
    }

    names.add(command.name);

    if (command.description.length > 100) {
      throw new Error(
        `Description too long for /${command.name}`
      );
    }

    if (command.options?.length > 25) {
      throw new Error(
        `Too many options for /${command.name}`
      );
    }

    if (command.options) {
      let optionalSeen = false;

      for (const option of command.options) {
        if (option.required === false) optionalSeen = true;

        if (option.required === true && optionalSeen) {
          throw new Error(
            `Required options must appear before optional options in /${command.name}`
          );
        }
      }
    }
  }
}

validateCommands(commands);

// =======================================================
// DISCORD REGISTRATION
// =======================================================

const appId = process.env.DISCORD_APPLICATION_ID;
const token = process.env.DISCORD_TOKEN;
const guildId = process.env.DISCORD_GUILD_ID;

if (!appId || !token) {
  console.error(
    "Missing DISCORD_APPLICATION_ID or DISCORD_TOKEN."
  );
  process.exit(1);
}

const endpoint = guildId
  ? `https://discord.com/api/v10/applications/${appId}/guilds/${guildId}/commands`
  : `https://discord.com/api/v10/applications/${appId}/commands`;

console.log("======================================");
console.log("       SCAM ALERT V2 COMMAND SYNC");
console.log("======================================");
console.log(`Application: ${appId}`);
console.log(`Registration: ${guildId ? "Guild" : "Global"}`);
console.log(`Commands: ${commands.length}`);
console.log("--------------------------------------");

try {
  const response = await fetch(endpoint, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bot ${token}`,
    },
    body: JSON.stringify(commands),
  });

  const responseText = await response.text();

  if (!response.ok) {
    console.error("Discord command registration failed.");
    console.error(`HTTP Status: ${response.status}`);
    console.error(responseText);
    process.exit(1);
  }

  const registered = JSON.parse(responseText);

  console.log("SUCCESS: Commands registered!");
  console.log(`Registered: ${registered.length}`);

  console.log("--------------------------------------");
  console.log("REGISTERED COMMANDS:");

  for (const command of registered) {
    console.log(`  /${command.name}`);
  }

  console.log("--------------------------------------");
  console.log(
    guildId
      ? "Guild commands should appear almost immediately."
      : "Global commands may take time to propagate."
  );
  console.log("======================================");

} catch (error) {
  console.error("Unexpected registration error:");
  console.error(error);
  process.exit(1);
}
