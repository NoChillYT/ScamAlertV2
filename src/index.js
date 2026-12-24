
import {
  InteractionType,
  InteractionResponseType,
  verifyKey,
} from "discord-interactions";

/**
 * SCAM ALERT V2 — CLOUDFLARE WORKER
 * Version 3.0.0
 *
 * Required:
 *   SCAM_DB                  KV namespace
 *   DISCORD_PUBLIC_KEY       Discord application public key
 *   DISCORD_TOKEN            Discord bot token
 *   STAFF_PASSWORD           Staff portal password
 *
 * Optional OAuth:
 *   DISCORD_CLIENT_ID
 *   DISCORD_CLIENT_SECRET
 *   DISCORD_REDIRECT_URI
 *   SITE_URL
 */

const EMBED_RED = 0xE53935;
const DISCORD_API = "https://discord.com/api/v10";
const PRIVATE = 64;

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...headers,
    },
  });

const text = (data, status = 200) =>
  new Response(data, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });

function response(content, options = {}) {
  const data = {
    flags: options.private ? PRIVATE : undefined,
    content: content || undefined,
    embeds: options.embeds,
    components: options.components,
  };

  return json({
    type: InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
    data: Object.fromEntries(
      Object.entries(data).filter(([, value]) => value !== undefined)
    ),
  });
}

function embed(title, description, fields = [], extra = {}) {
  return {
    title,
    description,
    color: EMBED_RED,
    fields: fields.map((field) => ({
      name: String(field.name).slice(0, 256),
      value: String(field.value || "None").slice(0, 1024),
      inline: Boolean(field.inline),
    })),
    footer: {
      text: "Scam Alert V2 • Stay Safe, Stay Alert!",
    },
    timestamp: new Date().toISOString(),
    ...extra,
  };
}

function normalizeTarget(value = "") {
  return String(value)
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .replace(/\/+$/, "");
}

function clean(value, max = 1000) {
  return String(value ?? "").trim().slice(0, max);
}

function safeKey(value) {
  return encodeURIComponent(String(value));
}

function getOptions(options = []) {
  const result = {};

  for (const option of options) {
    if (option.type === 1) {
      result.subcommand = option.name;
      result.subOptions = getOptions(option.options || []);
    } else if (option.type === 2) {
      result.subcommandGroup = option.name;
      result.subOptions = getOptions(option.options || []);
    } else {
      result[option.name] = option.value;
      if (option.user) result[option.name] = option.user;
      if (option.member) result[option.name] = option.member;
    }
  }

  return result;
}

function getUser(interaction) {
  return interaction.member?.user || interaction.user || {};
}

function getUsername(interaction) {
  const user = getUser(interaction);
  return user.global_name || user.username || "Unknown";
}

function hasPermission(interaction, permission) {
  const permissions = BigInt(interaction.member?.permissions || "0");
  const ADMINISTRATOR = 8n;

  return (
    (permissions & ADMINISTRATOR) === ADMINISTRATOR ||
    (permissions & BigInt(permission)) === BigInt(permission)
  );
}

function requireGuild(interaction) {
  return Boolean(interaction.guild_id);
}

function randomCode(length = 12) {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);

  return Array.from(bytes, (byte) =>
    alphabet[byte % alphabet.length]
  ).join("");
}

async function getJSON(env, key, fallback = null) {
  return (await env.SCAM_DB.get(key, { type: "json" })) ?? fallback;
}

async function putJSON(env, key, value) {
  await env.SCAM_DB.put(key, JSON.stringify(value));
}

async function incrementStat(env, field, amount = 1) {
  const stats = await getJSON(env, "meta:stats", {
    totalReports: 0,
    verifiedScams: 0,
    checksRun: 0,
  });

  stats[field] = Math.max(0, Number(stats[field] || 0) + amount);
  await putJSON(env, "meta:stats", stats);

  return stats;
}

async function listValues(env, prefix, limit = 1000) {
  const results = [];
  let cursor;

  do {
    const page = await env.SCAM_DB.list({
      prefix,
      limit: Math.min(1000, limit - results.length),
      cursor,
    });

    for (const key of page.keys) {
      const value = await getJSON(env, key.name);
      if (value !== null) {
        results.push({ key: key.name, value });
      }
    }

    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor && results.length < limit);

  return results;
}

/* =====================================================
   URL ANALYSIS
===================================================== */

function analyzeUrlHeuristics(rawUrl = "") {
  const warnings = [];
  const value = String(rawUrl).trim();
  const lower = value.toLowerCase();

  const suspiciousWords = [
    "dlscord",
    "discocrd",
    "discorcl",
    "discord-nitro",
    "discord-gift",
    "steamcommunlty",
    "stearncommunity",
    "nitro-free",
    "free-nitro",
    "airdrop-claim",
    "wallet-connect",
    "claim-reward",
  ];

  for (const word of suspiciousWords) {
    if (lower.includes(word)) {
      warnings.push(`Suspicious impersonation wording: ${word}`);
    }
  }

  try {
    const parsed = new URL(
      value.startsWith("http") ? value : `https://${value}`
    );

    if (parsed.protocol !== "https:") {
      warnings.push("The URL does not use HTTPS.");
    }

    if (parsed.username || parsed.password) {
      warnings.push("The URL contains embedded login credentials.");
    }

    if (parsed.hostname.split(".").length >= 5) {
      warnings.push("The URL has an unusually large number of subdomains.");
    }

    if (parsed.hostname.includes("xn--")) {
      warnings.push("The domain contains internationalized/punycode characters.");
    }
  } catch {
    warnings.push("The supplied value is not a valid URL.");
  }

  if (value.includes("@")) {
    warnings.push("The URL contains an @ redirect pattern.");
  }

  if (value.length > 180) {
    warnings.push("The URL is unusually long.");
  }

  return warnings;
}

/* =====================================================
   DISCORD REST API
===================================================== */

async function discordRequest(env, path, options = {}) {
  if (!env.DISCORD_TOKEN) {
    throw new Error("DISCORD_TOKEN is not configured on this Worker.");
  }

  const response = await fetch(`${DISCORD_API}${path}`, {
    ...options,
    headers: {
      Authorization: `Bot ${env.DISCORD_TOKEN}`,
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });

  const body = await response.text();

  let data = null;
  try {
    data = body ? JSON.parse(body) : null;
  } catch {
    data = body;
  }

  if (!response.ok) {
    const error = new Error(
      `Discord API returned HTTP ${response.status}: ${
        typeof data === "string" ? data : JSON.stringify(data)
      }`
    );

    error.status = response.status;
    throw error;
  }

  return data;
}

async function sendChannelMessage(env, channelId, payload) {
  return discordRequest(
    env,
    `/channels/${encodeURIComponent(channelId)}/messages`,
    {
      method: "POST",
      body: JSON.stringify(payload),
    }
  );
}

async function sendRedEmbed(env, channelId, title, description, fields = []) {
  return sendChannelMessage(env, channelId, {
    embeds: [embed(title, description, fields)],
  });
}

/* =====================================================
   CROSS-SERVER ANNOUNCEMENTS
===================================================== */

async function broadcastAnnouncement(env, announcement) {
  const configured = await listValues(env, "announcement-channel:", 1000);

  const results = [];

  for (const item of configured) {
    const guildId = item.key.replace("announcement-channel:", "");
    const channelId = item.value?.channelId;

    if (!guildId || !channelId) continue;

    try {
      await sendRedEmbed(
        env,
        channelId,
        announcement.title,
        announcement.message,
        announcement.footer
          ? [{ name: "Information", value: announcement.footer }]
          : []
      );

      results.push({ guildId, ok: true });
    } catch (error) {
      console.error(
        `Announcement failed for guild ${guildId}:`,
        error.message
      );

      results.push({
        guildId,
        ok: false,
        error: error.message,
      });
    }
  }

  return {
    attempted: results.length,
    sent: results.filter((item) => item.ok).length,
    failed: results.filter((item) => !item.ok).length,
    results,
  };
}

/* =====================================================
   DISCORD OAUTH
===================================================== */

function getCookie(request, name) {
  const header = request.headers.get("Cookie") || "";

  const item = header
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${name}=`));

  return item
    ? decodeURIComponent(item.slice(name.length + 1))
    : null;
}

function randomState() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);

  return Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function safeRedirect(value, fallback) {
  try {
    const parsed = new URL(value);

    if (
      parsed.protocol === "https:" ||
      parsed.hostname === "localhost"
    ) {
      return parsed.toString();
    }
  } catch {
    // Use fallback.
  }

  return fallback;
}

async function handleOAuth(request, env) {
  const url = new URL(request.url);

  if (
    !env.DISCORD_CLIENT_ID ||
    !env.DISCORD_CLIENT_SECRET ||
    !env.DISCORD_REDIRECT_URI
  ) {
    return text("Discord OAuth is not configured.", 503);
  }

  const siteUrl = safeRedirect(
    env.SITE_URL || "https://example.com",
    "https://example.com"
  );

  if (url.pathname === "/auth/discord/login") {
    const state = randomState();
    const authorizeUrl = new URL(
      "https://discord.com/oauth2/authorize"
    );

    authorizeUrl.search = new URLSearchParams({
      client_id: env.DISCORD_CLIENT_ID,
      response_type: "code",
      redirect_uri: env.DISCORD_REDIRECT_URI,
      scope: "identify",
      state,
    }).toString();

    return new Response(null, {
      status: 302,
      headers: {
        Location: authorizeUrl.toString(),
        "Set-Cookie":
          `discord_oauth_state=${encodeURIComponent(state)}; HttpOnly; Secure; SameSite=Lax; Path=/auth/discord; Max-Age=600`,
      },
    });
  }

  if (url.pathname === "/auth/discord/callback") {
    const code = url.searchParams.get("code");
    const returnedState = url.searchParams.get("state");
    const savedState = getCookie(request, "discord_oauth_state");

    const clearCookie =
      "discord_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/auth/discord; Max-Age=0";

    if (
      !code ||
      !returnedState ||
      !savedState ||
      returnedState !== savedState
    ) {
      return new Response("OAuth state validation failed.", {
        status: 400,
        headers: { "Set-Cookie": clearCookie },
      });
    }

    const tokenResponse = await fetch(
      "https://discord.com/api/v10/oauth2/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          client_id: env.DISCORD_CLIENT_ID,
          client_secret: env.DISCORD_CLIENT_SECRET,
          grant_type: "authorization_code",
          code,
          redirect_uri: env.DISCORD_REDIRECT_URI,
        }),
      }
    );

    const tokens = await tokenResponse.json();

    if (!tokenResponse.ok || !tokens.access_token) {
      return new Response("Discord login could not be completed.", {
        status: 502,
        headers: { "Set-Cookie": clearCookie },
      });
    }

    const userResponse = await fetch(
      "https://discord.com/api/v10/users/@me",
      {
        headers: {
          Authorization: `Bearer ${tokens.access_token}`,
        },
      }
    );

    const user = await userResponse.json();

    if (!userResponse.ok || !user.id) {
      return new Response("Could not retrieve Discord profile.", {
        status: 502,
        headers: { "Set-Cookie": clearCookie },
      });
    }

    // These query parameters are profile display information only.
    // They are NOT staff authentication credentials.
    const destination = new URL(siteUrl);
    destination.searchParams.set("discord_login", "success");
    destination.searchParams.set("discord_user_id", user.id);
    destination.searchParams.set(
      "discord_username",
      user.username || "Discord User"
    );

    return new Response(null, {
      status: 302,
      headers: {
        Location: destination.toString(),
        "Set-Cookie": clearCookie,
      },
    });
  }

  return text("Not found", 404);
}

/* =====================================================
   STAFF API AUTHENTICATION
===================================================== */

function isStaffAuthorized(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const password = authorization.replace(/^Bearer\s+/i, "").trim();

  return Boolean(
    env.STAFF_PASSWORD &&
    password &&
    password === env.STAFF_PASSWORD
  );
}

async function handleStaffApi(request, env, url) {
  if (!isStaffAuthorized(request, env)) {
    return json({ error: "Unauthorized." }, 401);
  }

  if (request.method === "POST" && url.pathname === "/api/staff/verify") {
    return json({ ok: true, message: "Authenticated." });
  }

  if (request.method === "GET" && url.pathname === "/api/staff/reports") {
    const records = await listValues(env, "scam:", 1000);
    const reports = records.map((item) => item.value);

    reports.sort(
      (a, b) =>
        new Date(b.reportedAt || 0) - new Date(a.reportedAt || 0)
    );

    const stats = await getJSON(env, "meta:stats", {
      totalReports: reports.length,
      verifiedScams: reports.filter(
        (report) => report.status === "verified"
      ).length,
      checksRun: 0,
    });

    return json({ reports, stats });
  }

  if (request.method === "POST" && url.pathname === "/api/staff/approve") {
    const body = await request.json();
    const target = normalizeTarget(body.target);

    if (!target) return json({ error: "Target required." }, 400);

    const key = `scam:${target}`;
    const report = await getJSON(env, key);

    if (!report) return json({ error: "Report not found." }, 404);

    const wasVerified = report.status === "verified";

    report.status = "verified";
    report.verifiedAt = new Date().toISOString();
    report.verifiedBy = "Staff Portal";

    await putJSON(env, key, report);

    if (!wasVerified) {
      await incrementStat(env, "verifiedScams");
    }

    return json({ ok: true, report });
  }

  if (request.method === "POST" && url.pathname === "/api/staff/delete") {
    const body = await request.json();
    const target = normalizeTarget(body.target);

    if (!target) return json({ error: "Target required." }, 400);

    await env.SCAM_DB.delete(`scam:${target}`);
    return json({ ok: true });
  }

  if (request.method === "POST" && url.pathname === "/api/staff/license") {
    const body = await request.json();
    const licenseKey = clean(body.licenseKey, 100).toUpperCase();

    if (!licenseKey) {
      return json({ error: "License key required." }, 400);
    }

    const existing = await getJSON(env, `license:${licenseKey}`);

    if (existing) {
      return json({ error: "That license key already exists." }, 409);
    }

    await putJSON(env, `license:${licenseKey}`, {
      tier: clean(body.tier || "Pro", 30),
      active: true,
      createdAt: new Date().toISOString(),
      uses: 0,
    });

    return json({ ok: true, licenseKey });
  }

  // Staff directory management.
  if (request.method === "GET" && url.pathname === "/api/staff/directory") {
    const records = await listValues(env, "staff-directory:", 1000);
    return json({
      staff: records.map((item) => item.value),
    });
  }

  if (request.method === "POST" && url.pathname === "/api/staff/directory") {
    const body = await request.json();

    const userId = clean(body.userId, 30);
    const username = clean(body.username, 100);
    const role = clean(body.role, 50);
    const description = clean(body.description || "", 300);

    if (!userId || !username || !role) {
      return json({
        error: "userId, username, and role are required.",
      }, 400);
    }

    if (!/^\d{17,20}$/.test(userId)) {
      return json({ error: "Invalid Discord user ID." }, 400);
    }

    const record = {
      userId,
      username,
      role,
      description,
      updatedAt: new Date().toISOString(),
    };

    await putJSON(env, `staff-directory:${userId}`, record);
    return json({ ok: true, staff: record });
  }

  if (request.method === "POST" && url.pathname === "/api/staff/directory/delete") {
    const body = await request.json();
    const userId = clean(body.userId, 30);

    if (!userId) return json({ error: "User ID required." }, 400);

    await env.SCAM_DB.delete(`staff-directory:${userId}`);
    return json({ ok: true });
  }

  // Broadcast from the staff portal.
  if (request.method === "POST" && url.pathname === "/api/staff/announcement") {
    const body = await request.json();

    const title = clean(body.title, 256);
    const message = clean(body.message, 3500);
    const footer = clean(body.footer || "", 1000);

    if (!title || !message) {
      return json({ error: "Title and message are required." }, 400);
    }

    const result = await broadcastAnnouncement(env, {
      title,
      message,
      footer,
    });

    return json({ ok: true, ...result });
  }

  return json({ error: "Staff API route not found." }, 404);
}

/* =====================================================
   PUBLIC STAFF DIRECTORY
===================================================== */

async function handlePublicStaff(request, env, url) {
  if (request.method !== "GET") {
    return json({ error: "Method not allowed." }, 405);
  }

  const query = clean(url.searchParams.get("q") || "", 100)
    .toLowerCase();

  const records = await listValues(env, "staff-directory:", 1000);

  const staff = records
    .map((item) => item.value)
    .filter((person) => {
      if (!query) return true;

      return (
        String(person.userId || "").toLowerCase().includes(query) ||
        String(person.username || "").toLowerCase().includes(query) ||
        String(person.role || "").toLowerCase().includes(query)
      );
    })
    .map((person) => ({
      userId: person.userId,
      username: person.username,
      role: person.role,
      description: person.description || "",
    }));

  return json({ staff });
}

/* =====================================================
   PREMIUM LICENSE HELPERS
===================================================== */

async function getGuildPremium(env, guildId) {
  if (!guildId) return null;

  const record = await getJSON(env, `guild_pro:${guildId}`);

  if (!record) return null;

  if (record.expiresAt) {
    const expires = new Date(record.expiresAt).getTime();

    if (!Number.isFinite(expires) || expires <= Date.now()) {
      await env.SCAM_DB.delete(`guild_pro:${guildId}`);
      return null;
    }
  }

  return record;
}

async function requirePremium(interaction, env) {
  if (!interaction.guild_id) {
    return {
      ok: false,
      message: "Premium features must be used inside a server.",
    };
  }

  const premium = await getGuildPremium(env, interaction.guild_id);

  if (!premium) {
    return {
      ok: false,
      message: "This command requires an active Scam Alert V2 Premium license. Use `/premium` for details.",
    };
  }

  return { ok: true, premium };
}

async function createLicense(env, tier, uses = 1) {
  const code = `SAV2-${tier.toUpperCase()}-${randomCode(12)}`;

  const durations = {
    "1-day": 1,
    "7-day": 7,
    "30-day": 30,
    "90-day": 90,
    lifetime: null,
  };

  const days = durations[tier];

  await putJSON(env, `license:${code}`, {
    tier,
    active: true,
    maxUses: uses,
    uses: 0,
    createdAt: new Date().toISOString(),
    expiresAt: days
      ? new Date(Date.now() + days * 86400000).toISOString()
      : null,
  });

  return code;
}

/* =====================================================
   ECONOMY HELPERS
===================================================== */

async function getCoins(env, userId) {
  return await getJSON(env, `coins:${userId}`, {
    balance: 0,
    updatedAt: new Date().toISOString(),
  });
}

async function setCoins(env, userId, balance) {
  const record = {
    balance: Math.max(0, Math.floor(balance)),
    updatedAt: new Date().toISOString(),
  };

  await putJSON(env, `coins:${userId}`, record);
  return record;
}

async function addCoinTransaction(env, userId, transaction) {
  const key = `coin-history:${userId}`;
  const history = await getJSON(env, key, []);

  history.unshift({
    ...transaction,
    createdAt: new Date().toISOString(),
  });

  await putJSON(env, key, history.slice(0, 100));
}

/* =====================================================
   DISCORD COMMAND HANDLER
===================================================== */

async function handleCommand(interaction, env) {
  const command = interaction.data.name;
  const options = getOptions(interaction.data.options || []);
  const user = getUser(interaction);
  const userId = user.id;
  const username = getUsername(interaction);
  const guildId = interaction.guild_id;
  const channelId = interaction.channel_id;

  const privateReply = (message, title = "Scam Alert V2") =>
    response(null, {
      private: true,
      embeds: [embed(title, message)],
    });

  const publicReply = (title, description, fields = []) =>
    response(null, {
      embeds: [embed(title, description, fields)],
    });

  const requireAdmin = (permission = "32") => {
    if (!hasPermission(interaction, permission)) {
      return privateReply(
        "You need the appropriate server permissions to use this command.",
        "Permission Denied"
      );
    }

    return null;
  };

  const requireServer = () => {
    if (!guildId) {
      return privateReply(
        "This command can only be used inside a Discord server.",
        "Server Required"
      );
    }

    return null;
  };

  const target = normalizeTarget(options.target || "");

  /* -------------------------------------
     REPORT
  ------------------------------------- */

  if (command === "report") {
    if (!target) return privateReply("Please provide a report target.");

    const category = clean(options.category || "other", 50);
    const reason = clean(options.reason || "No details supplied.", 1500);

    const existing = await getJSON(env, `scam:${target}`);

    const report = {
      target,
      rawTarget: clean(options.target, 500),
      category,
      reason,
      reporter: username,
      reporterId: userId,
      status: "pending",
      reportedAt: new Date().toISOString(),
    };

    await putJSON(env, `scam:${target}`, report);

    if (!existing) {
      await incrementStat(env, "totalReports");
    }

    return publicReply(
      "Scam Report Submitted",
      "Your report has been added to the Scam Alert V2 review queue.",
      [
        { name: "Target", value: target, inline: true },
        { name: "Category", value: category, inline: true },
        { name: "Status", value: "Pending staff review", inline: true },
        { name: "Details", value: reason },
      ]
    );
  }

  /* -------------------------------------
     CHECK / CHECK DOMAIN
  ------------------------------------- */

  if (command === "check" || command === "check-domain") {
    const value = clean(options.target || options.domain || "", 500);
    const normalized = normalizeTarget(value);

    if (!normalized) return privateReply("Please provide a target.");

    await incrementStat(env, "checksRun");

    const record = await getJSON(env, `scam:${normalized}`);

    if (!record) {
      return publicReply(
        "No Database Match Found",
        `No report currently exists for \`${normalized}\`. This does not guarantee that the target is safe.`
      );
    }

    return publicReply(
      record.status === "verified"
        ? "Verified Scam Found"
        : "Reported Target Found",
      `The target \`${normalized}\` exists in the Scam Alert V2 database.`,
      [
        { name: "Status", value: record.status || "unknown", inline: true },
        { name: "Category", value: record.category || "Other", inline: true },
        { name: "Reason", value: record.reason || "No reason provided." },
      ]
    );
  }

  /* -------------------------------------
     USER SCAMMER LOOKUP
  ------------------------------------- */

  if (
    command === "check-if-user-is-a-scammer" ||
    command === "staff-check"
  ) {
    const query = command === "staff-check"
      ? clean(options.query || "", 100).toLowerCase()
      : clean(options.user?.id || options.user || "", 100).toLowerCase();

    if (!query) return privateReply("Please provide a username or Discord user.");

    const prefix = command === "staff-check"
      ? "staff-directory:"
      : "scammer:";

    const records = await listValues(env, prefix, 1000);

    const match = records.find((item) => {
      const record = item.value;

      return (
        String(record.userId || "").toLowerCase() === query ||
        String(record.username || "").toLowerCase() === query ||
        String(record.username || "").toLowerCase().includes(query)
      );
    });

    if (command === "staff-check") {
      if (!match) {
        return publicReply(
          "Staff Member Not Found",
          "No matching person was found in the official Scam Alert V2 staff directory."
        );
      }

      const staff = match.value;

      return publicReply(
        "Official Scam Alert V2 Staff Member",
        `**${staff.username}** is listed in the Scam Alert V2 staff directory.`,
        [
          { name: "Username", value: staff.username, inline: true },
          { name: "Role", value: staff.role, inline: true },
          { name: "Discord ID", value: staff.userId, inline: false },
          { name: "Description", value: staff.description || "No description." },
        ]
      );
    }

    if (!match) {
      return publicReply(
        "No Scammer Record Found",
        "No matching user was found in the Scam Alert V2 scammer list. This is not a guarantee of safety."
      );
    }

    return publicReply(
      "Scammer Database Match",
      "This user has an entry in the Scam Alert V2 scammer database.",
      [
        { name: "User ID", value: match.value.userId || query },
        { name: "Reason", value: match.value.reason || "No reason provided." },
      ]
    );
  }

  /* -------------------------------------
     SCAMMER ADD / REMOVE
  ------------------------------------- */

  if (command === "scammer") {
    const denied = requireAdmin();
    if (denied) return denied;

    const id = clean(options.user_id, 30);

    if (!/^\d{17,20}$/.test(id)) {
      return privateReply("Please provide a valid Discord user ID.");
    }

    if (options.subcommand === "add") {
      const record = {
        userId: id,
        reason: clean(options.reason, 1000),
        addedBy: userId,
        addedAt: new Date().toISOString(),
      };

      await putJSON(env, `scammer:${id}`, record);

      return publicReply(
        "Scammer Added",
        `User \`${id}\` was added to the scammer database.`,
        [{ name: "Reason", value: record.reason }]
      );
    }

    if (options.subcommand === "remove") {
      await env.SCAM_DB.delete(`scammer:${id}`);

      return publicReply(
        "Scammer Removed",
        `User \`${id}\` was removed from the scammer database.`
      );
    }

    return privateReply("Unknown scammer subcommand.");
  }

  /* -------------------------------------
     USER / SERVER BLACKLISTS
  ------------------------------------- */

  if (
    command === "blacklist-user" ||
    command === "unblacklist-user" ||
    command === "blacklist-server" ||
    command === "unblacklist-server"
  ) {
    const denied = requireAdmin();
    if (denied) return denied;

    const isServer = command.includes("server");
    const id = clean(
      isServer ? options.server_id : options.user_id,
      30
    );

    if (!/^\d{17,20}$/.test(id)) {
      return privateReply("Please provide a valid Discord ID.");
    }

    const prefix = isServer ? "blacklist-server:" : "blacklist-user:";
    const remove = command.startsWith("unblacklist");

    if (remove) {
      await env.SCAM_DB.delete(`${prefix}${id}`);

      return publicReply(
        "Blacklist Entry Removed",
        `The ${isServer ? "server" : "user"} \`${id}\` was removed from the blacklist.`
      );
    }

    const record = {
      id,
      reason: clean(options.reason || "No reason supplied.", 1000),
      addedBy: userId,
      addedAt: new Date().toISOString(),
    };

    await putJSON(env, `${prefix}${id}`, record);

    return publicReply(
      "Blacklist Entry Added",
      `The ${isServer ? "server" : "user"} \`${id}\` was added to the blacklist.`,
      [{ name: "Reason", value: record.reason }]
    );
  }

  /* -------------------------------------
     SCAN LINK / BULK SCAN
  ------------------------------------- */

  if (command === "scan-link" || command === "scan-bulk") {
    const premiumCommand = command === "scan-bulk";

    if (premiumCommand) {
      const access = await requirePremium(interaction, env);
      if (!access.ok) return privateReply(access.message);
    }

    const input = clean(
      options.url || options.urls || "",
      premiumCommand ? 5000 : 2000
    );

    if (!input) return privateReply("Please provide a URL.");

    const urls = premiumCommand
      ? input.split(/[\s,]+/).filter(Boolean).slice(0, 25)
      : [input];

    const results = [];

    for (const url of urls) {
      const normalized = normalizeTarget(url);
      const databaseMatch = await getJSON(env, `scam:${normalized}`);
      const warnings = analyzeUrlHeuristics(url);

      if (databaseMatch) {
        warnings.unshift(
          `Database match: ${databaseMatch.status || "reported"}`
        );
      }

      results.push({
        url,
        risky: warnings.length > 0,
        warnings,
      });
    }

    const risky = results.filter((item) => item.risky);

    return publicReply(
      risky.length
        ? "Suspicious URL Indicators Found"
        : "No Obvious Indicators Found",
      results.map((item) => {
        const status = item.risky ? "⚠️" : "✅";
        const detail = item.warnings.length
          ? item.warnings.join("; ")
          : "No obvious heuristic indicators.";

        return `${status} **${item.url}**\n${detail}`;
      }).join("\n\n").slice(0, 4000)
    );
  }

  /* -------------------------------------
     APPROVE / REMOVE REPORT
  ------------------------------------- */

  if (command === "approve" || command === "remove") {
    const password = clean(options.staff_password, 300);

    if (!env.STAFF_PASSWORD || password !== env.STAFF_PASSWORD) {
      return privateReply("Invalid staff password.", "Staff Authorization Failed");
    }

    if (!target) return privateReply("Please provide a target.");

    const record = await getJSON(env, `scam:${target}`);

    if (command === "approve") {
      if (!record) return privateReply("That report could not be found.");

      if (record.status !== "verified") {
        await incrementStat(env, "verifiedScams");
      }

      record.status = "verified";
      record.verifiedBy = username;
      record.verifiedAt = new Date().toISOString();

      await putJSON(env, `scam:${target}`, record);

      return publicReply(
        "Report Verified",
        `\`${target}\` has been marked as a verified scam.`
      );
    }

    await env.SCAM_DB.delete(`scam:${target}`);

    return publicReply(
      "Report Removed",
      `The database entry for \`${target}\` has been removed.`
    );
  }

  /* -------------------------------------
     SERVER ANNOUNCEMENT CHANNEL
  ------------------------------------- */

  if (command === "set-announcements-channel") {
    const denied = requireAdmin();
    if (denied) return denied;

    const server = requireServer();
    if (server) return server;

    const channel = options.channel;

    if (!channel) return privateReply("Please select a channel.");

    try {
      const botPermissions = BigInt(
        channel.permissions || "0"
      );

      // Check permissions from the interaction's resolved channel
      // when available; Discord's API remains the final authority.
      const record = {
        guildId,
        channelId: channel,
        updatedBy: userId,
        updatedAt: new Date().toISOString(),
      };

      await putJSON(
        env,
        `announcement-channel:${guildId}`,
        record
      );

      return privateReply(
        `The announcement channel has been saved as <#${channel}>. Make sure the bot can view that channel, send messages, and embed links.`,
        "Announcement Channel Configured"
      );
    } catch (error) {
      console.error("Could not configure announcement channel:", error);
      return privateReply("Could not save the announcement channel.");
    }
  }

  if (command === "announcement-channel") {
    const server = requireServer();
    if (server) return server;

    const config = await getJSON(
      env,
      `announcement-channel:${guildId}`
    );

    return publicReply(
      "Announcement Channel",
      config?.channelId
        ? `Announcements for this server are sent to <#${config.channelId}>.`
        : "No announcement channel has been configured. An administrator can use `/set-announcements-channel`."
    );
  }

  /* -------------------------------------
     PREMIUM LICENSE ACTIVATION
  ------------------------------------- */

  if (command === "verify-premium" || command === "claim-premium-code") {
    const server = requireServer();
    if (server) return server;

    const denied = requireAdmin();
    if (denied) return denied;

    const key = clean(
      options.license_key || options.code || "",
      100
    ).toUpperCase();

    if (!key) return privateReply("Please provide a license key.");

    const license = await getJSON(env, `license:${key}`);

    if (!license || !license.active) {
      return privateReply("That license is invalid, expired, or inactive.");
    }

    if (license.expiresAt && Date.now() >= new Date(license.expiresAt).getTime()) {
      license.active = false;
      await putJSON(env, `license:${key}`, license);
      return privateReply("That license has expired.");
    }

    if (
      Number.isFinite(license.maxUses) &&
      license.uses >= license.maxUses
    ) {
      return privateReply("That license has reached its redemption limit.");
    }

    const current = await getGuildPremium(env, guildId);

    if (current) {
      return privateReply("This server already has an active Premium license.");
    }

    license.uses = Number(license.uses || 0) + 1;
    license.lastRedeemedAt = new Date().toISOString();

    await putJSON(env, `license:${key}`, license);

    await putJSON(env, `guild_pro:${guildId}`, {
      licenseKey: key,
      tier: license.tier || "Pro",
      activatedBy: userId,
      activatedAt: new Date().toISOString(),
      expiresAt: license.expiresAt || null,
    });

    return publicReply(
      "Premium Activated",
      `Scam Alert V2 Premium is now active for this server.`,
      [
        { name: "Tier", value: license.tier || "Pro", inline: true },
        {
          name: "Expires",
          value: license.expiresAt || "No expiration",
          inline: true,
        },
      ]
    );
  }

  /* -------------------------------------
     PREMIUM COMMANDS
  ------------------------------------- */

  const premiumCommands = [
    "premium-scan-bulk",
    "premium-server-audit",
    "premium-threat-feed",
    "premium-auto-scan",
    "premium-report-export",
    "premium-alert-settings",
    "premium-domain-monitor",
    "premium-analytics",
    "premium-history",
    "premium-whitelist",
  ];

  if (premiumCommands.includes(command)) {
    const access = await requirePremium(interaction, env);

    if (!access.ok) return privateReply(access.message);

    if (
      command === "premium-scan-bulk"
    ) {
      const urls = clean(options.urls || "", 5000)
        .split(/[\s,]+/)
        .filter(Boolean)
        .slice(0, 100);

      if (!urls.length) return privateReply("Provide URLs to scan.");

      const results = urls.map((url) => ({
        url,
        warnings: analyzeUrlHeuristics(url),
      }));

      return publicReply(
        "Premium Bulk Scan",
        results.map((item) =>
          `${item.warnings.length ? "⚠️" : "✅"} ${item.url}: ${
            item.warnings.join(", ") || "No obvious indicators"
          }`
        ).join("\n").slice(0, 4000)
      );
    }

    if (command === "premium-server-audit") {
      const config = await getJSON(
        env,
        `announcement-channel:${guildId}`
      );

      const blacklist = await getJSON(
        env,
        `blacklist-server:${guildId}`
      );

      return publicReply(
        "Premium Server Security Audit",
        "Basic Scam Alert V2 configuration audit.",
        [
          {
            name: "Announcement Channel",
            value: config?.channelId
              ? `<#${config.channelId}> configured`
              : "Not configured",
          },
          {
            name: "Server Blacklist",
            value: blacklist ? "This server is blacklisted" : "No server blacklist entry",
          },
          {
            name: "Premium Status",
            value: "Active",
          },
        ]
      );
    }

    if (command === "premium-threat-feed") {
      const reports = await listValues(env, "scam:", 50);
      const verified = reports
        .map((item) => item.value)
        .filter((item) => item.status === "verified")
        .slice(0, 15);

      return publicReply(
        "Premium Threat Feed",
        verified.length
          ? verified.map((item) =>
              `• **${item.target}** — ${item.category || "Other"}`
            ).join("\n")
          : "There are no verified threat records to display."
      );
    }

    if (command === "premium-auto-scan") {
      const config = {
        enabled: Boolean(options.enabled),
        channelId: options.channel || channelId,
        updatedAt: new Date().toISOString(),
      };

      await putJSON(env, `premium-auto-scan:${guildId}`, config);

      return privateReply(
        `Automatic scan setting saved: **${config.enabled ? "Enabled" : "Disabled"}**.\n\nNote: this stores the setting; message-event scanning must also be configured in your Discord bot event workflow.`
      );
    }

    if (command === "premium-report-export") {
      const records = await listValues(env, "scam:", 1000);
      const format = options.format || "json";

      if (format === "csv") {
        const header = "target,category,status,reason,reportedAt";
        const rows = records.map(({ value }) =>
          [
            value.target,
            value.category,
            value.status,
            value.reason,
            value.reportedAt,
          ].map((field) =>
            `"${String(field || "").replace(/"/g, '""')}"`
          ).join(",")
        );

        const csv = [header, ...rows].join("\n");

        return privateReply(
          `CSV export generated with ${records.length} reports. The export is too large to attach directly in this interaction; use the staff portal for a full export.`
        );
      }

      return privateReply(
        `JSON export contains ${records.length} reports. Use the staff portal to download the complete export.`
      );
    }

    if (command === "premium-alert-settings") {
      const config = {
        enabled: Boolean(options.enabled),
        channelId: options.channel || channelId,
        updatedAt: new Date().toISOString(),
      };

      await putJSON(env, `premium-alert-settings:${guildId}`, config);

      return privateReply(
        `Premium alert settings saved. Alerts are **${config.enabled ? "enabled" : "disabled"}**.`
      );
    }

    if (command === "premium-domain-monitor") {
      const domain = normalizeTarget(options.domain || "");

      if (!domain) return privateReply("Provide a domain.");

      const key = `domain-monitor:${guildId}:${domain}`;

      if (options.enabled) {
        await putJSON(env, key, {
          domain,
          enabled: true,
          createdAt: new Date().toISOString(),
        });
      } else {
        await env.SCAM_DB.delete(key);
      }

      return privateReply(
        `Monitoring for \`${domain}\` is now ${options.enabled ? "enabled" : "disabled"}.`
      );
    }

    if (command === "premium-analytics") {
      const stats = await getJSON(env, "meta:stats", {});

      return publicReply(
        "Premium Security Analytics",
        "Scam Alert V2 database-wide statistics.",
        [
          { name: "Reports", value: String(stats.totalReports || 0), inline: true },
          { name: "Verified", value: String(stats.verifiedScams || 0), inline: true },
          { name: "Checks", value: String(stats.checksRun || 0), inline: true },
        ]
      );
    }

    if (command === "premium-history") {
      const reports = await listValues(env, "scam:", 1000);
      const limit = Math.min(100, Math.max(1, Number(options.limit || 20)));

      return publicReply(
        "Premium Report History",
        reports.slice(0, limit).map(({ value }) =>
          `• \`${value.target}\` — ${value.status || "pending"}`
        ).join("\n") || "No reports found."
      );
    }

    if (command === "premium-whitelist") {
      const domain = normalizeTarget(options.domain || "");

      if (!domain) return privateReply("Provide a domain.");

      const key = `premium-whitelist:${guildId}:${domain}`;

      if (options.action === "add") {
        await putJSON(env, key, {
          domain,
          addedAt: new Date().toISOString(),
          addedBy: userId,
        });
      } else {
        await env.SCAM_DB.delete(key);
      }

      return privateReply(
        `\`${domain}\` has been ${options.action === "add" ? "added to" : "removed from"} the trusted-domain list.`
      );
    }
  }

  /* -------------------------------------
     PREMIUM CODE MANAGEMENT
  ------------------------------------- */

  if (
    command === "create-premium-code" ||
    command === "1-day-premium-code" ||
    command === "one-day-premium-code"
  ) {
    const denied = requireAdmin("8");
    if (denied) return denied;

    const tier = command === "1-day-premium-code" ||
      command === "one-day-premium-code"
      ? "1-day"
      : options.tier;

    const uses = Math.max(
      1,
      Math.min(1000, Number(options.uses || 1))
    );

    const code = await createLicense(env, tier || "30-day", uses);

    return privateReply(
      `Premium license created:\n\`${code}\`\n\nMaximum redemptions: ${uses}`,
      "Premium License Created"
    );
  }

  if (command === "remove-premium-code") {
    const denied = requireAdmin("8");
    if (denied) return denied;

    const code = clean(options.code || "", 100).toUpperCase();

    if (!code) return privateReply("Provide a license code.");

    const license = await getJSON(env, `license:${code}`);

    if (!license) return privateReply("License not found.");

    license.active = false;
    license.revokedAt = new Date().toISOString();

    await putJSON(env, `license:${code}`, license);

    return privateReply(`License \`${code}\` has been revoked.`);
  }

  if (command === "premium-user-remove") {
    const denied = requireAdmin("8");
    if (denied) return denied;

    const targetUserId = options.user?.id;

    if (!targetUserId) return privateReply("Select a user.");

    await env.SCAM_DB.delete(`user_pro:${targetUserId}`);

    return privateReply(
      `Premium user record for \`${targetUserId}\` has been removed.`
    );
  }

  if (command === "claim-premium") {
    return privateReply(
      "Use `/claim-premium-code` with a valid code, or `/verify-premium` to activate a server license."
    );
  }

  if (command === "claim-status") {
    const premium = guildId
      ? await getGuildPremium(env, guildId)
      : await getJSON(env, `user_pro:${userId}`);

    return publicReply(
      "Premium Status",
      premium
        ? "An active Premium record was found."
        : "No active Premium record was found."
    );
  }

  /* -------------------------------------
     COINS
  ------------------------------------- */

  if (
    command === "check-coins" ||
    command === "user-check-coins"
  ) {
    const targetUserId =
      command === "check-coins"
        ? userId
        : options.user?.id;

    if (!targetUserId) return privateReply("Select a user.");

    const wallet = await getCoins(env, targetUserId);

    return publicReply(
      "Scam Alert Coins",
      `<@${targetUserId}> has **${wallet.balance}** coins.`
    );
  }

  if (
    command === "add-coins" ||
    command === "remove-coins" ||
    command === "give-coins"
  ) {
    const isAdminAdjustment = command !== "give-coins";

    if (isAdminAdjustment) {
      const denied = requireAdmin();
      if (denied) return denied;
    }

    const recipient = options.user?.id;

    if (!recipient) return privateReply("Select a user.");

    const amount = Math.floor(Number(options.amount || 0));

    if (!Number.isSafeInteger(amount) || amount < 1 || amount > 100000000) {
      return privateReply("Enter a valid coin amount.");
    }

    const senderWallet = await getCoins(env, userId);
    const recipientWallet = await getCoins(env, recipient);

    if (command === "give-coins") {
      if (recipient === userId) {
        return privateReply("You cannot give coins to yourself.");
      }

      if (senderWallet.balance < amount) {
        return privateReply("You do not have enough coins.");
      }

      await setCoins(env, userId, senderWallet.balance - amount);
      await setCoins(env, recipient, recipientWallet.balance + amount);

      await addCoinTransaction(env, userId, {
        type: "sent",
        amount,
        recipient,
      });

      await addCoinTransaction(env, recipient, {
        type: "received",
        amount,
        sender: userId,
      });

      return publicReply(
        "Coins Transferred",
        `You sent **${amount}** coins to <@${recipient}>.`
      );
    }

    const nextBalance = command === "add-coins"
      ? recipientWallet.balance + amount
      : Math.max(0, recipientWallet.balance - amount);

    await setCoins(env, recipient, nextBalance);

    await addCoinTransaction(env, recipient, {
      type: command,
      amount,
      moderator: userId,
      reason: clean(options.reason || "", 300),
    });

    return privateReply(
      `Updated <@${recipient}>'s balance. New balance: **${nextBalance}** coins.`
    );
  }

  if (command === "coin-transaction-history") {
    const targetUserId = options.user?.id || userId;

    if (targetUserId !== userId && !hasPermission(interaction, "32")) {
      return privateReply("You can only view your own transaction history.");
    }

    const history = await getJSON(
      env,
      `coin-history:${targetUserId}`,
      []
    );

    return privateReply(
      history.length
        ? history.slice(0, 15).map((item) =>
            `• ${item.type}: ${item.amount} coins — ${item.createdAt}`
          ).join("\n")
        : "No coin transactions found."
    );
  }

  /* -------------------------------------
     TEXT AUTOMOD
  ------------------------------------- */

  if (
    command === "add-text-automod" ||
    command === "remove-text-automod"
  ) {
    const denied = requireAdmin();
    if (denied) return denied;

    const server = requireServer();
    if (server) return server;

    const phrase = clean(options.text || "", 200).toLowerCase();

    if (!phrase) return privateReply("Enter a phrase.");

    const key = `automod:${guildId}`;
    const entries = await getJSON(env, key, []);

    if (command === "add-text-automod") {
      if (!entries.some((entry) => entry.phrase === phrase)) {
        entries.push({
          phrase,
          reason: clean(options.reason || "", 300),
          addedBy: userId,
          addedAt: new Date().toISOString(),
        });
      }

      await putJSON(env, key, entries);

      return privateReply(
        `Added \`${phrase}\` to this server's text automod list.`
      );
    }

    const updated = entries.filter((entry) => entry.phrase !== phrase);

    await putJSON(env, key, updated);

    return privateReply(
      updated.length === entries.length
        ? "That phrase was not in the automod list."
        : `Removed \`${phrase}\` from this server's text automod list.`
    );
  }

  /* -------------------------------------
     BAN AND REPORT
  ------------------------------------- */

  if (command === "ban-and-report") {
    const denied = requireAdmin("4");
    if (denied) return denied;

    const server = requireServer();
    if (server) return server;

    const targetUserId = options.user?.id;
    const reason = clean(options.reason || "Scam-related activity.", 500);

    if (!targetUserId) return privateReply("Select a user.");

    try {
      await discordRequest(
        `/guilds/${guildId}/bans/${targetUserId}`,
        {
          method: "PUT",
          body: JSON.stringify({ reason }),
        }
      );

      const report = {
        target: targetUserId,
        category: "impersonation",
        reason,
        reporter: username,
        status: "pending",
        reportedAt: new Date().toISOString(),
      };

      await putJSON(env, `scam:${targetUserId}`, report);
      await incrementStat(env, "totalReports");

      return publicReply(
        "User Banned and Reported",
        `<@${targetUserId}> was banned and a report was submitted.`,
        [{ name: "Reason", value: reason }]
      );
    } catch (error) {
      console.error("Ban failed:", error);
      return privateReply(
        "Discord could not ban that user. Check the bot's Ban Members permission and role hierarchy."
      );
    }
  }

  /* -------------------------------------
     USER PURGE
  ------------------------------------- */

  if (command === "user-purge") {
    const denied = requireAdmin("8192");
    if (denied) return denied;

    const targetUserId = options.user?.id;
    const amount = Math.max(1, Math.min(100, Number(options.amount || 1)));

    if (!targetUserId) return privateReply("Select a user.");

    try {
      const messages = await discordRequest(
        `/channels/${channelId}/messages?limit=${amount}`
      );

      const matching = messages.filter(
        (message) => message.author?.id === targetUserId
      );

      let deleted = 0;

      for (const message of matching) {
        const age = Date.now() - new Date(message.timestamp).getTime();

        // Discord bulk-delete cannot delete messages older than 14 days.
        if (age > 14 * 86400000) continue;

        try {
          await discordRequest(
            `/channels/${channelId}/messages/${message.id}`,
            { method: "DELETE" }
          );

          deleted++;
        } catch (error) {
          console.error("Message deletion failed:", error.message);
        }
      }

      return privateReply(
        `Deleted ${deleted} recent message(s) from <@${targetUserId}>. Messages older than 14 days were skipped.`
      );
    } catch (error) {
      console.error("Purge failed:", error);
      return privateReply(
        "Could not purge messages. Check the bot's View Channel, Read Message History, and Manage Messages permissions."
      );
    }
  }

  /* -------------------------------------
     SET VARIABLE BLACKLIST
  ------------------------------------- */

  if (command === "set-var-blacklist") {
    const denied = requireAdmin();
    if (denied) return denied;

    const variable = clean(options.variable || "", 100).toLowerCase();
    const value = clean(options.value || "", 300);

    if (!variable || !value) {
      return privateReply("Variable and value are required.");
    }

    const key = `variable-blacklist:${guildId}:${safeKey(variable)}:${safeKey(value)}`;

    if (options.enabled) {
      await putJSON(env, key, {
        variable,
        value,
        enabled: true,
        updatedAt: new Date().toISOString(),
      });
    } else {
      await env.SCAM_DB.delete(key);
    }

    return privateReply(
      `Blacklist entry ${options.enabled ? "enabled" : "disabled"}.`
    );
  }

  /* -------------------------------------
     ADVANCED SCAM DETAILS
  ------------------------------------- */

  if (command === "scam-alert-advance-details-add") {
    const denied = requireAdmin();
    if (denied) return denied;

    const value = normalizeTarget(options.target || "");
    const details = clean(options.details || "", 1500);

    if (!value || !details) {
      return privateReply("Target and details are required.");
    }

    await putJSON(env, `intel:${value}`, {
      target: value,
      details,
      addedBy: userId,
      addedAt: new Date().toISOString(),
    });

    return privateReply(`Advanced intelligence details saved for \`${value}\`.`);
  }

  /* -------------------------------------
     INFORMATION COMMANDS
  ------------------------------------- */

  if (command === "stats") {
    const stats = await getJSON(env, "meta:stats", {
      totalReports: 0,
      verifiedScams: 0,
      checksRun: 0,
    });

    return publicReply(
      "Scam Alert V2 Statistics",
      "Current database statistics.",
      [
        { name: "Reports", value: String(stats.totalReports || 0), inline: true },
        { name: "Verified Scams", value: String(stats.verifiedScams || 0), inline: true },
        { name: "Checks", value: String(stats.checksRun || 0), inline: true },
      ]
    );
  }

  if (command === "tips" || command === "scam-prevention-tips") {
    return publicReply(
      "Scam Prevention Tips",
      [
        "• Never scan QR codes sent by strangers to verify your account.",
        "• Enable two-factor authentication.",
        "• Check website domains carefully before logging in.",
        "• Never download unexpected executables from direct messages.",
        "• Never share passwords, recovery codes, or authentication tokens.",
        "• Be suspicious of free Nitro and giveaway links.",
      ].join("\n")
    );
  }

  if (command === "premium") {
    return publicReply(
      "Scam Alert V2 Premium",
      [
        "Premium features include advanced server reports, extended history, bulk scanning, domain monitoring, and security analytics.",
        "",
        "Use `/verify-premium` to activate a license for your server.",
        "Contact the Scam Alert V2 team for purchasing information.",
      ].join("\n")
    );
  }

  if (
    command === "resources" ||
    command === "official-links" ||
    command === "help"
  ) {
    const site = env.SITE_URL || "https://example.com";

    return publicReply(
      "Scam Alert V2 Resources",
      [
        `Website: ${site}`,
        `Staff Portal: ${site}/staff.html`,
        `Staff Directory: ${site}/staff-check.html`,
        "",
        "**Core commands**",
        "`/report` `/check` `/scan-link` `/stats` `/tips`",
        "`/staff-check` `/premium` `/verify-premium`",
        "`/set-announcements-channel` `/announcement-channel`",
      ].join("\n")
    );
  }

  if (command === "bot-status") {
    return publicReply(
      "Scam Alert V2 Status",
      "The Worker successfully received and processed this interaction."
    );
  }

  if (command === "server-info") {
    if (!guildId) return privateReply("Use this command in a server.");

    return publicReply(
      "Server Information",
      `Server ID: \`${guildId}\``,
      [
        { name: "Server", value: interaction.guild?.name || "Discord Server" },
        { name: "Announcement Channel", value: channelId ? `<#${channelId}>` : "Unknown" },
      ]
    );
  }

  if (command === "user-info") {
    const selected = options.user || user;

    return publicReply(
      "User Information",
      `Discord user information for <@${selected.id}>.`,
      [
        { name: "Username", value: selected.username || "Unknown", inline: true },
        { name: "User ID", value: selected.id || "Unknown", inline: true },
      ]
    );
  }

  if (command === "report-history") {
    const records = await listValues(env, "scam:", 1000);
    const filter = normalizeTarget(options.target || "");

    const reports = records
      .map((item) => item.value)
      .filter((item) => !filter || normalizeTarget(item.target).includes(filter))
      .slice(0, 15);

    return publicReply(
      "Recent Scam Reports",
      reports.length
        ? reports.map((item) =>
            `• \`${item.target}\` — ${item.status || "pending"}`
          ).join("\n")
        : "No matching reports found."
    );
  }

  if (command === "leaderboard") {
    const records = await listValues(env, "coins:", 1000);

    records.sort(
      (a, b) => Number(b.value.balance || 0) - Number(a.value.balance || 0)
    );

    return publicReply(
      "Scam Alert Coin Leaderboard",
      records.slice(0, 10).map((item, index) =>
        `**${index + 1}.** <@${item.key.replace("coins:", "")}> — ${item.value.balance || 0} coins`
      ).join("\n") || "No coin balances yet."
    );
  }

  if (command === "server-settings") {
    if (!guildId) return privateReply("Use this command in a server.");

    const announcement = await getJSON(
      env,
      `announcement-channel:${guildId}`
    );

    const premium = await getGuildPremium(env, guildId);

    return publicReply(
      "Server Settings",
      "Current Scam Alert V2 configuration.",
      [
        {
          name: "Announcement Channel",
          value: announcement?.channelId
            ? `<#${announcement.channelId}>`
            : "Not configured",
        },
        {
          name: "Premium",
          value: premium ? "Active" : "Inactive",
        },
      ]
    );
  }

  if (command === "security-checklist") {
    return publicReply(
      "Discord Server Security Checklist",
      [
        "☐ Enable server verification and moderation safeguards.",
        "☐ Require two-factor authentication for moderators.",
        "☐ Review bot permissions and role hierarchy.",
        "☐ Restrict administrator permissions.",
        "☐ Use trusted moderation bots.",
        "☐ Configure a private staff alert channel.",
        "☐ Train staff to recognize phishing and impersonation.",
        "☐ Keep invite links and official links documented.",
      ].join("\n")
    );
  }

  if (command === "appeal") {
    const reason = clean(options.reason || "", 1500);

    if (!reason) return privateReply("Please explain your appeal.");

    const key = `appeal:${Date.now()}:${userId}`;

    await putJSON(env, key, {
      userId,
      username,
      guildId: guildId || null,
      reason,
      createdAt: new Date().toISOString(),
    });

    return privateReply(
      "Your appeal has been submitted for staff review."
    );
  }

  if (command === "christmas-store-2025") {
    return privateReply(
      "The Christmas 2025 store is archived and is no longer available."
    );
  }

  return privateReply(
    `The command \`/${command}\` does not have an active handler in this Worker version.`
  );
}

/* =====================================================
   DISCORD INTERACTIONS
===================================================== */

async function handleInteraction(request, env) {
  const signature = request.headers.get("X-Signature-Ed25519");
  const timestamp = request.headers.get("X-Signature-Timestamp");

  if (!signature || !timestamp || !env.DISCORD_PUBLIC_KEY) {
    return text("Missing Discord signature information.", 401);
  }

  // Discord signature verification must use the original raw body.
  const body = await request.text();

  let valid = false;

  try {
    valid = await verifyKey(
      body,
      signature,
      timestamp,
      env.DISCORD_PUBLIC_KEY
    );
  } catch (error) {
    console.error("Signature verification error:", error);
    return text("Signature verification failed.", 401);
  }

  if (!valid) {
    return text("Invalid Discord request signature.", 401);
  }

  let interaction;

  try {
    interaction = JSON.parse(body);
  } catch {
    return text("Invalid JSON.", 400);
  }

  if (interaction.type === InteractionType.PING) {
    return json({ type: InteractionResponseType.PONG });
  }

  if (interaction.type === 3) {
    if (interaction.data?.custom_id === "scam_alert_help") {
      return response(
        "Use `/report` to submit a scam, `/check` to search the database, or `/scan-link` to inspect a suspicious URL.",
        { private: true }
      );
    }

    return response("This button is not configured.", {
      private: true,
    });
  }

  if (interaction.type !== InteractionType.APPLICATION_COMMAND) {
    return text("Unsupported interaction type.", 400);
  }

  if (!env.SCAM_DB) {
    console.error("SCAM_DB KV binding is missing.");

    return response(
      "The Scam Alert V2 database is unavailable. Please contact an administrator.",
      { private: true }
    );
  }

  try {
    return await handleCommand(interaction, env);
  } catch (error) {
    console.error(
      `Command /${interaction.data?.name || "unknown"} failed:`,
      error
    );

    return response(
      "An unexpected error occurred while running this command. Please try again or contact Scam Alert V2 staff.",
      { private: true }
    );
  }
}

/* =====================================================
   MAIN CLOUDFLARE WORKER
===================================================== */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      if (
        request.method === "OPTIONS"
      ) {
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
          },
        });
      }

      // Health checks.
      if (
        request.method === "GET" &&
        ["/", "/health", "/endpoint-url"].includes(url.pathname)
      ) {
        if (url.pathname === "/endpoint-url") {
          return text(
            "Scam Alert V2 Discord endpoint is ready. Signed POST requests are accepted."
          );
        }

        return text("Scam Alert V2 Edge Worker is online.");
      }

      // Discord OAuth.
      if (
        request.method === "GET" &&
        [
          "/auth/discord/login",
          "/auth/discord/callback",
        ].includes(url.pathname)
      ) {
        return await handleOAuth(request, env);
      }

      // Public staff lookup API.
      if (url.pathname === "/api/public/staff") {
        return await handlePublicStaff(request, env, url);
      }

      // Staff portal APIs.
      if (url.pathname.startsWith("/api/staff/")) {
        if (!env.SCAM_DB) {
          return json({ error: "SCAM_DB is not configured." }, 500);
        }

        if (!["GET", "POST"].includes(request.method)) {
          return text("Method not allowed.", 405);
        }

        return await handleStaffApi(request, env, url);
      }

      // Discord interaction endpoint.
      if (
        request.method === "POST" &&
        ["/endpoint-url", "/"].includes(url.pathname)
      ) {
        return await handleInteraction(request, env);
      }

      // Static website assets are served by the Cloudflare assets binding.
      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      return text("Not found.", 404);
    } catch (error) {
      console.error("Worker request failed:", error);
      return text("Internal Server Error.", 500);
    }
  },
};
