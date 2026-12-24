import { InteractionType, InteractionResponseType, verifyKey } from 'discord-interactions';

function corsHeaders(origin = '*') {
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...corsHeaders(),
    },
  });
}

function normalizeTarget(raw) {
  return raw
    .toLowerCase()
    .trim()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/+$/, '');
}

async function incrementStat(env, field) {
  const current = (await env.SCAM_DB.get('meta:stats', { type: 'json' })) || {
    totalReports: 0,
    verifiedScams: 0,
    checksRun: 0,
  };
  current[field] = (current[field] || 0) + 1;
  await env.SCAM_DB.put('meta:stats', JSON.stringify(current));
  return current;
}

function analyzeUrlHeuristics(rawUrl) {
  const warnings = [];
  const lower = rawUrl.toLowerCase().trim();
  const lookalikes = ['dlscord', 'discocrd', 'discorcl', 'steamcommunlty', 'stearncommunity', 'nitro-free', 'free-nitro', 'airdrop-claim'];

  for (const word of lookalikes) {
    if (lower.includes(word)) {
      warnings.push(`Contains known impersonation keyword: **${word}**`);
    }
  }
  if (lower.startsWith('http://')) {
    warnings.push('Uses unencrypted **HTTP** instead of HTTPS');
  }
  if ((lower.match(/\./g) || []).length >= 3) {
    warnings.push('Excessive subdomains detected (common phishing pattern)');
  }
  if (lower.includes('@')) {
    warnings.push('Contains **@** symbol redirect trick');
  }
  return warnings;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Handle CORS Preflight for the /staff dashboard API
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // --- STAFF DASHBOARD REST API ---
    if (url.pathname.startsWith('/api/staff')) {
      const authHeader = request.headers.get('Authorization') || '';
      const providedPassword = authHeader.replace(/^Bearer\s+/i, '').trim();

      if (!env.STAFF_PASSWORD || providedPassword !== env.STAFF_PASSWORD) {
        return jsonResponse({ error: 'Unauthorized: Invalid staff password.' }, 401);
      }

      if (url.pathname === '/api/staff/verify' && request.method === 'POST') {
        return jsonResponse({ ok: true, message: 'Authenticated' });
      }

      if (url.pathname === '/api/staff/reports' && request.method === 'GET') {
        const list = await env.SCAM_DB.list({ prefix: 'scam:' });
        const reports = [];
        for (const key of list.keys) {
          const item = await env.SCAM_DB.get(key.name, { type: 'json' });
          if (item) reports.push(item);
        }
        reports.sort((a, b) => new Date(b.reportedAt) - new Date(a.reportedAt));
        const stats = (await env.SCAM_DB.get('meta:stats', { type: 'json' })) || {
          totalReports: reports.length,
          verifiedScams: reports.filter((r) => r.status === 'verified').length,
          checksRun: 0,
        };
        return jsonResponse({ reports, stats });
      }

      if (url.pathname === '/api/staff/approve' && request.method === 'POST') {
        const { target } = await request.json();
        const key = `scam:${normalizeTarget(target)}`;
        const existing = await env.SCAM_DB.get(key, { type: 'json' });
        if (!existing) return jsonResponse({ error: 'Report not found' }, 404);

        existing.status = 'verified';
        existing.verifiedAt = new Date().toISOString();
        await env.SCAM_DB.put(key, JSON.stringify(existing));
        await incrementStat(env, 'verifiedScams');
        return jsonResponse({ ok: true, report: existing });
      }

      if (url.pathname === '/api/staff/delete' && request.method === 'POST') {
        const { target } = await request.json();
        const key = `scam:${normalizeTarget(target)}`;
        await env.SCAM_DB.delete(key);
        return jsonResponse({ ok: true });
      }

      if (url.pathname === '/api/staff/license' && request.method === 'POST') {
        const { licenseKey, tier } = await request.json();
        if (!licenseKey) return jsonResponse({ error: 'License key required' }, 400);
        await env.SCAM_DB.put(
          `license:${licenseKey.trim().toUpperCase()}`,
          JSON.stringify({ tier: tier || 'Pro', active: true, createdAt: new Date().toISOString() })
        );
        return jsonResponse({ ok: true });
      }

      return jsonResponse({ error: 'Not found' }, 404);
    }

    // Health check on GET /
    if (request.method === 'GET') {
      return new Response('Scam Alert V2 Edge Worker is online and operational.', { status: 200 });
    }

    if (request.method !== 'POST') {
      return new Response('Method not allowed', { status: 405 });
    }

    // --- DISCORD INTERACTIONS ENDPOINT ---
    const signature = request.headers.get('x-signature-ed25519');
    const timestamp = request.headers.get('x-signature-timestamp');
    const body = await request.text();

    const isValid = verifyKey(body, signature, timestamp, env.DISCORD_PUBLIC_KEY);
    if (!isValid) {
      return new Response('Invalid request signature', { status: 401 });
    }

    const interaction = JSON.parse(body);

    if (interaction.type === InteractionType.PING) {
      return Response.json({ type: InteractionResponseType.PONG });
    }

    if (interaction.type === InteractionType.APPLICATION_COMMAND) {
      const { name, options = [] } = interaction.data;
      const getOption = (optName) => options.find((o) => o.name === optName)?.value;
      const username = interaction.member?.user?.username || interaction.user?.username || 'Unknown';

      if (name === 'report') {
        const rawTarget = getOption('target');
        const target = normalizeTarget(rawTarget);
        const category = getOption('category') || 'general';
        const reason = getOption('reason');

        const record = {
          target,
          rawTarget,
          category,
          reason,
          reporter: username,
          status: 'pending',
          reportedAt: new Date().toISOString(),
        };

        await env.SCAM_DB.put(`scam:${target}`, JSON.stringify(record));
        await incrementStat(env, 'totalReports');

        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: {
            embeds: [
              {
                title: '🚨 Scam Report Submitted',
                color: 0xff3b30,
                description: 'Your report has been logged and queued for staff verification.',
                fields: [
                  { name: 'Target', value: `\`${target}\``, inline: true },
                  { name: 'Category', value: category.toUpperCase(), inline: true },
                  { name: 'Status', value: '🟡 Pending Staff Review', inline: true },
                  { name: 'Details', value: reason },
                ],
                footer: { text: 'Scam Alert V2 • Stay Safe, Stay Alert!' },
              },
            ],
          },
        });
      }

      if (name === 'check') {
        const target = normalizeTarget(getOption('target'));
        await incrementStat(env, 'checksRun');
        const existing = await env.SCAM_DB.get(`scam:${target}`, { type: 'json' });

        if (existing) {
          const isVerified = existing.status === 'verified';
          return Response.json({
            type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
            data: {
              embeds: [
                {
                  title: isVerified ? '⛔ DANGER: Verified Scam Flagged' : '⚠️ WARNING: Reported Scam (Pending Review)',
                  color: isVerified ? 0xff3b30 : 0xff9500,
                  description: `**\`${existing.target}\`** was found in the Scam Alert V2 database.`,
                  fields: [
                    { name: 'Category', value: (existing.category || 'General').toUpperCase(), inline: true },
                    { name: 'Status', value: isVerified ? '🔴 Verified Scam' : '🟡 Unverified Report', inline: true },
                    { name: 'Reason', value: existing.reason },
                  ],
                },
              ],
            },
          });
        }

        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: {
            embeds: [
              {
                title: '✅ No Database Reports Found',
                color: 0x34c759,
                description: `No reports found for **\`${target}\`**. Tip: Use \`/scan-link\` for heuristic URL analysis.`,
              },
            ],
          },
        });
      }

      if (name === 'approve') {
        const password = getOption('staff_password');
        if (!env.STAFF_PASSWORD || password !== env.STAFF_PASSWORD) {
          return Response.json({
            type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
            data: { content: '❌ Invalid staff password.', flags: 64 },
          });
        }
        const target = normalizeTarget(getOption('target'));
        const existing = await env.SCAM_DB.get(`scam:${target}`, { type: 'json' });
        if (!existing) {
          return Response.json({
            type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
            data: { content: `⚠️ No report found for \`${target}\`.`, flags: 64 },
          });
        }
        existing.status = 'verified';
        existing.verifiedBy = username;
        existing.verifiedAt = new Date().toISOString();
        await env.SCAM_DB.put(`scam:${target}`, JSON.stringify(existing));
        await incrementStat(env, 'verifiedScams');

        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: {
            embeds: [
              {
                title: '✅ Report Verified by Staff',
                color: 0x34c759,
                description: `**\`${target}\`** is now marked as a **Verified Scam**.`,
              },
            ],
          },
        });
      }

      if (name === 'remove') {
        const password = getOption('staff_password');
        if (!env.STAFF_PASSWORD || password !== env.STAFF_PASSWORD) {
          return Response.json({
            type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
            data: { content: '❌ Invalid staff password.', flags: 64 },
          });
        }
        const target = normalizeTarget(getOption('target'));
        await env.SCAM_DB.delete(`scam:${target}`);
        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: { content: `🗑️ Removed \`${target}\` from the Scam Alert V2 database.`, flags: 64 },
        });
      }

      if (name === 'scan-link') {
        const rawUrl = getOption('url');
        const target = normalizeTarget(rawUrl);
        const dbMatch = await env.SCAM_DB.get(`scam:${target}`, { type: 'json' });
        const warnings = analyzeUrlHeuristics(rawUrl);

        if (dbMatch) {
          warnings.unshift(`**Listed in Scam Alert V2 Database** (${dbMatch.status})`);
        }

        const isRisky = warnings.length > 0;
        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: {
            embeds: [
              {
                title: isRisky ? '🚨 Suspicious URL Detected' : '🛡️ Heuristic Scan Clean',
                color: isRisky ? 0xff3b30 : 0x34c759,
                description: isRisky
                  ? warnings.map((w) => `• ${w}`).join('\n')
                  : `No obvious phishing patterns detected for \`${rawUrl}\`. Always verify the domain before logging in.`,
              },
            ],
          },
        });
      }

      if (name === 'stats') {
        const stats = (await env.SCAM_DB.get('meta:stats', { type: 'json' })) || {
          totalReports: 0,
          verifiedScams: 0,
          checksRun: 0,
        };
        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: {
            embeds: [
              {
                title: '📊 Scam Alert V2 — Live Statistics',
                color: 0x5865f2,
                fields: [
                  { name: 'Total Reports', value: String(stats.totalReports || 0), inline: true },
                  { name: 'Verified Scams', value: String(stats.verifiedScams || 0), inline: true },
                  { name: 'Lookups Performed', value: String(stats.checksRun || 0), inline: true },
                ],
              },
            ],
          },
        });
      }

      if (name === 'tips') {
        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: {
            embeds: [
              {
                title: '💡 Scam Alert V2 — Account Protection Tips',
                color: 0x5865f2,
                description: [
                  '• **Never scan QR codes** sent by strangers to "verify" your Discord account.',
                  '• **Enable App-Based 2FA** (Authenticator app) and save backup codes offline.',
                  '• **Inspect domains carefully** for lookalikes like `dlscord.com` or `stearncommunity.com`.',
                  '• **Never run `.exe` or `.scr` files** from DMs asking you to "test my indie game".',
                ].join('\n'),
              },
            ],
          },
        });
      }

      if (name === 'premium') {
        const siteUrl = env.SITE_URL || 'https://your-username.github.io/scam-alert-v2/';
        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: {
            embeds: [
              {
                title: '💎 Scam Alert V2 Pro',
                color: 0xf59e0b,
                description: [
                  'Upgrade your server with **Scam Alert V2 Pro**:',
                  '• Priority real-time scam alert broadcasts',
                  '• Custom webhook alert feeds for staff channels',
                  '• Unlimited bulk link scans & Guardian Supporter badge',
                  `\n👉 **Get Pro & Manage Licenses:** ${siteUrl}#premium`,
                ].join('\n'),
              },
            ],
          },
        });
      }

      if (name === 'verify-premium') {
        const keyInput = getOption('license_key').trim().toUpperCase();
        const license = await env.SCAM_DB.get(`license:${keyInput}`, { type: 'json' });

        if (!license || !license.active) {
          return Response.json({
            type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
            data: {
              content: '❌ Invalid or inactive license key. Visit the **Premium** section on our website to get a key.',
              flags: 64,
            },
          });
        }

        if (interaction.guild_id) {
          await env.SCAM_DB.put(
            `guild_pro:${interaction.guild_id}`,
            JSON.stringify({ licenseKey: keyInput, activatedBy: username, activatedAt: new Date().toISOString() })
          );
        }

        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: {
            embeds: [
              {
                title: '🎉 Scam Alert V2 Pro Activated!',
                color: 0xf59e0b,
                description: `License **\`${keyInput}\`** is now active for this server! Thank you for supporting Scam Alert V2.`,
              },
            ],
          },
        });
      }

      if (name === 'resources' || name === 'help') {
        const siteUrl = env.SITE_URL || 'https://your-username.github.io/scam-alert-v2/';
        return Response.json({
          type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
          data: {
            embeds: [
              {
                title: '🛡️ Scam Alert V2 — Commands & Resources',
                color: 0x00a8fc,
                description: [
                  '**Commands:** `/report`, `/check`, `/scan-link`, `/stats`, `/tips`, `/premium`, `/verify-premium`, `/approve`, `/remove`, `/resources`',
                  `• **Website & Docs:** ${siteUrl}`,
                  `• **Staff Portal:** ${siteUrl}staff/`,
                  '• **Support Server:** https://discord.gg/C6cX2a7DDK',
                  '• **Email:** official.scamalert.bot@gmail.com',
                ].join('\n'),
              },
            ],
          },
        });
      }
    }

    return new Response('Unhandled interaction', { status: 400 });
  },
};
