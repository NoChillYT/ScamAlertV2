const commands = [
  {
    name: 'report',
    description: 'Submit a scam link, user ID, or wallet address for review',
    options: [
      {
        name: 'target',
        description: 'Suspicious URL, Discord User ID, or wallet address',
        type: 3,
        required: true,
      },
      {
        name: 'category',
        description: 'Type of scam attempt',
        type: 3,
        required: true,
        choices: [
          { name: 'Phishing / Fake Login Link', value: 'phishing' },
          { name: 'Fake Nitro / Giveaway', value: 'nitro' },
          { name: 'Crypto / Wallet Drainer', value: 'crypto' },
          { name: 'Impersonation / Staff Scam', value: 'impersonation' },
          { name: 'Malware / Game Beta Trojan', value: 'malware' },
        ],
      },
      {
        name: 'reason',
        description: 'Detailed description and evidence',
        type: 3,
        required: true,
      },
    ],
  },
  {
    name: 'check',
    description: 'Check if a link, domain, or user ID is flagged in Scam Alert V2',
    options: [
      {
        name: 'target',
        description: 'URL, domain, or Discord User ID to verify',
        type: 3,
        required: true,
      },
    ],
  },
  {
    name: 'approve',
    description: '[Staff] Approve a pending scam report and mark it verified',
    options: [
      {
        name: 'target',
        description: 'Exact target string to approve',
        type: 3,
        required: true,
      },
      {
        name: 'staff_password',
        description: 'Staff authorization password',
        type: 3,
        required: true,
      },
    ],
  },
  {
    name: 'remove',
    description: '[Staff] Delete a report or false positive from the database',
    options: [
      {
        name: 'target',
        description: 'Exact target string to remove',
        type: 3,
        required: true,
      },
      {
        name: 'staff_password',
        description: 'Staff authorization password',
        type: 3,
        required: true,
      },
    ],
  },
  {
    name: 'scan-link',
    description: 'Analyze a URL for suspicious lookalike domains or risky patterns',
    options: [
      {
        name: 'url',
        description: 'Full URL to inspect (e.g., https://example.com)',
        type: 3,
        required: true,
      },
    ],
  },
  {
    name: 'stats',
    description: 'View live Scam Alert V2 protection statistics',
  },
  {
    name: 'tips',
    description: 'Get expert safety tips to protect your Discord account from scams',
  },
  {
    name: 'premium',
    description: 'View Scam Alert V2 Pro perks and upgrade options',
  },
  {
    name: 'verify-premium',
    description: 'Activate a Scam Alert V2 Pro license key for your server',
    options: [
      {
        name: 'license_key',
        description: 'Your Pro license key (e.g. SAV2-PRO-XXXX)',
        type: 3,
        required: true,
      },
    ],
  },
  {
    name: 'resources',
    description: 'View official Scam Alert V2 documentation, support, and invite links',
  },
  {
    name: 'help',
    description: 'List all available Scam Alert V2 commands and usage',
  },
];

const appId = process.env.DISCORD_APPLICATION_ID;
const token = process.env.DISCORD_TOKEN;

if (!appId || !token) {
  console.error('Missing DISCORD_APPLICATION_ID or DISCORD_TOKEN environment variables.');
  process.exit(1);
}

const url = `https://discord.com/api/v10/applications/${appId}/commands`;

const response = await fetch(url, {
  method: 'PUT',
  headers: {
    'Content-Type': 'application/json',
    Authorization: `Bot ${token}`,
  },
  body: JSON.stringify(commands),
});

if (response.ok) {
  const data = await response.json();
  console.log(`Successfully registered ${data.length} slash commands!`);
} else {
  console.error('Failed to register commands:', await response.text());
  process.exit(1);
}
