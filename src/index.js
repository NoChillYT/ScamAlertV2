
import {
  InteractionType,
  InteractionResponseType,
  verifyKey,
} from "discord-interactions";

/*
 * SCAM ALERT V2 — CLOUDFLARE WORKER
 *
 * Required:
 *   SCAM_DB
 *   DISCORD_PUBLIC_KEY
 *   STAFF_PASSWORD
 *
 * Optional OAuth2:
 *   DISCORD_CLIENT_ID
 *   DISCORD_CLIENT_SECRET
 *   DISCORD_REDIRECT_URI
 *   SITE_URL
 *
 * Optional outgoing Discord webhook:
 *   ALERT_WEBHOOK_URL
 */

function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...headers,
    },
  });
}

function normalizeTarget(raw = "") {
  return String(raw)
    .toLowerCase()
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .replace(/\/+$/, "");
}

async function incrementStat(env, field) {
  const current =
    (await env.SCAM_DB.get("meta:stats", { type: "json" })) || {
      totalReports: 0,
      verifiedScams: 0,
      checksRun: 0,
    };

  current[field] = (current[field] || 0) + 1;

  await env.SCAM_DB.put(
    "meta:stats",
    JSON.stringify(current)
  );

  return current;
}

function analyzeUrlHeuristics(rawUrl = "") {
  const warnings = [];
  const lower = String(rawUrl).toLowerCase().trim();

  const lookalikes = [
    "dlscord",
    "discocrd",
    "discorcl",
    "steamcommunlty",
    "stearncommunity",
    "nitro-free",
    "free-nitro",
    "airdrop-claim",
  ];

  for (const word of lookalikes) {
    if (lower.includes(word)) {
      warnings.push(
        `Contains known impersonation keyword: **${word}**`
      );
    }
  }

  if (lower.startsWith("http://")) {
    warnings.push(
      "Uses unencrypted **HTTP** instead of HTTPS"
    );
  }

  if ((lower.match(/\./g) || []).length >= 3) {
    warnings.push(
      "Excessive subdomains detected (common phishing pattern)"
    );
  }

  if (lower.includes("@")) {
    warnings.push(
      "Contains **@** symbol redirect trick"
    );
  }

  return warnings;
}

/* =========================================
   COOKIE AND OAUTH HELPERS
========================================= */

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";

  const item = cookieHeader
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
    // Invalid URL.
  }

  return fallback;
}

/* =========================================
   OUTGOING DISCORD WEBHOOK
========================================= */

async function sendChannelWebhook(env, payload) {
  if (!env.ALERT_WEBHOOK_URL) return;

  try {
    const response = await fetch(env.ALERT_WEBHOOK_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
    });

    if (!response.ok) {
      console.error(
        "Discord webhook returned:",
        response.status
      );
    }
  } catch (error) {
    console.error(
      "Discord webhook failed:",
      error
    );
  }
}

/* =========================================
   DISCORD OAUTH2
========================================= */

async function handleOAuth(request, env) {
  const url = new URL(request.url);

  const siteUrl = safeRedirect(
    env.SITE_URL || "https://example.com",
    "https://example.com"
  );

  if (
    !env.DISCORD_CLIENT_ID ||
    !env.DISCORD_CLIENT_SECRET ||
    !env.DISCORD_REDIRECT_URI
  ) {
    return new Response(
      "OAuth2 is not configured.",
      { status: 503 }
    );
  }

  // Start login.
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

  // OAuth callback.
  if (url.pathname === "/auth/discord/callback") {
    const code = url.searchParams.get("code");
    const returnedState = url.searchParams.get("state");
    const savedState = getCookie(
      request,
      "discord_oauth_state"
    );

    const clearCookie =
      "discord_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/auth/discord; Max-Age=0";

    if (
      !code ||
      !returnedState ||
      !savedState ||
      returnedState !== savedState
    ) {
      return new Response(
        "OAuth2 state validation failed.",
        {
          status: 400,
          headers: {
            "Set-Cookie": clearCookie,
          },
        }
      );
    }

    const tokenResponse = await fetch(
      "https://discord.com/api/v10/oauth2/token",
      {
        method: "POST",
        headers: {
          "Content-Type":
            "application/x-www-form-urlencoded",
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

    if (
      !tokenResponse.ok ||
      !tokens.access_token
    ) {
      console.error(
        "Discord OAuth token exchange failed:",
        tokenResponse.status
      );

      return new Response(
        "Discord login could not be completed.",
        {
          status: 502,
          headers: {
            "Set-Cookie": clearCookie,
          },
        }
      );
    }

    const userResponse = await fetch(
      "https://discord.com/api/v10/users/@me",
      {
        headers: {
          Authorization:
            `Bearer ${tokens.access_token}`,
        },
      }
    );

    const user = await userResponse.json();

    if (!userResponse.ok || !user.id) {
      return new Response(
        "Could not retrieve Discord profile.",
        {
          status: 502,
          headers: {
            "Set-Cookie": clearCookie,
          },
        }
      );
    }

    const destination = new URL(siteUrl);

    destination.searchParams.set(
      "discord_login",
      "success"
    );

    destination.searchParams.set(
      "discord_user_id",
      user.id
    );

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

  return new Response("Not found", {
    status: 404,
  });
}

/* =========================================
   STAFF DASHBOARD API
========================================= */

async function handleStaffApi(request, env, url) {
  const authHeader =
    request.headers.get("Authorization") || "";

  const providedPassword = authHeader
    .replace(/^Bearer\s+/i, "")
    .trim();

  if (
    !env.STAFF_PASSWORD ||
    providedPassword !== env.STAFF_PASSWORD
  ) {
    return jsonResponse(
      {
        error: "Unauthorized: Invalid staff password.",
      },
      401
    );
  }

  // Verify staff password.
  if (
    url.pathname === "/api/staff/verify" &&
    request.method === "POST"
  ) {
    return jsonResponse({
      ok: true,
      message: "Authenticated",
    });
  }

  // Retrieve reports.
  if (
    url.pathname === "/api/staff/reports" &&
    request.method === "GET"
  ) {
    const list = await env.SCAM_DB.list({
      prefix: "scam:",
    });

    const reports = [];

    for (const key of list.keys) {
      const item = await env.SCAM_DB.get(
        key.name,
        { type: "json" }
      );

      if (item) reports.push(item);
    }

    reports.sort(
      (a, b) =>
        new Date(b.reportedAt) -
        new Date(a.reportedAt)
    );

    const stats =
      (await env.SCAM_DB.get(
        "meta:stats",
        { type: "json" }
      )) || {
        totalReports: reports.length,
        verifiedScams: reports.filter(
          (r) => r.status === "verified"
        ).length,
        checksRun: 0,
      };

    return jsonResponse({
      reports,
      stats,
    });
  }

  // Approve report.
  if (
    url.pathname === "/api/staff/approve" &&
    request.method === "POST"
  ) {
    const { target } = await request.json();

    if (!target) {
      return jsonResponse(
        { error: "Target required" },
        400
      );
    }

    const key = `scam:${normalizeTarget(target)}`;

    const existing = await env.SCAM_DB.get(
      key,
      { type: "json" }
    );

    if (!existing) {
      return jsonResponse(
        { error: "Report not found" },
        404
      );
    }

    existing.status = "verified";
    existing.verifiedAt = new Date().toISOString();

    await env.SCAM_DB.put(
      key,
      JSON.stringify(existing)
    );

    await incrementStat(
      env,
      "verifiedScams"
    );

    return jsonResponse({
      ok: true,
      report: existing,
    });
  }

  // Delete report.
  if (
    url.pathname === "/api/staff/delete" &&
    request.method === "POST"
  ) {
    const { target } = await request.json();

    if (!target) {
      return jsonResponse(
        { error: "Target required" },
        400
      );
    }

    await env.SCAM_DB.delete(
      `scam:${normalizeTarget(target)}`
    );

    return jsonResponse({
      ok: true,
    });
  }

  // Create license.
  if (
    url.pathname === "/api/staff/license" &&
    request.method === "POST"
  ) {
    const { licenseKey, tier } =
      await request.json();

    if (!licenseKey) {
      return jsonResponse(
        { error: "License key required" },
        400
      );
    }

    await env.SCAM_DB.put(
      `license:${licenseKey.trim().toUpperCase()}`,
      JSON.stringify({
        tier: tier || "Pro",
        active: true,
        createdAt: new Date().toISOString(),
      })
    );

    return jsonResponse({
      ok: true,
    });
  }

  return jsonResponse(
    { error: "Not found" },
    404
  );
}

/* =========================================
   DISCORD INTERACTIONS
========================================= */

async function handleInteraction(request, env) {
  const signature = request.headers.get(
    "X-Signature-Ed25519"
  );

  const timestamp = request.headers.get(
    "X-Signature-Timestamp"
  );

  if (
    !signature ||
    !timestamp ||
    !env.DISCORD_PUBLIC_KEY
  ) {
    console.error(
      "Discord verification failed: missing headers or public key."
    );

    return new Response(
      "Missing verification information",
      { status: 401 }
    );
  }

  // Read the raw body before parsing.
  const body = await request.text();

  let isValid = false;

  try {
    // IMPORTANT: verifyKey is asynchronous.
    isValid = await verifyKey(
      body,
      signature,
      timestamp,
      env.DISCORD_PUBLIC_KEY
    );
  } catch (error) {
    console.error(
      "Signature verification error:",
      error
    );

    return new Response(
      "Signature verification error",
      { status: 401 }
    );
  }

  if (!isValid) {
    console.error(
      "Discord verification failed: invalid signature."
    );

    return new Response(
      "Invalid request signature",
      { status: 401 }
    );
  }

  let interaction;

  try {
    interaction = JSON.parse(body);
  } catch {
    return new Response(
      "Invalid JSON",
      { status: 400 }
    );
  }

  // Discord PING verification.
  if (
    interaction.type === InteractionType.PING
  ) {
    console.log(
      "Discord PING verified successfully."
    );

    return jsonResponse({
      type: InteractionResponseType.PONG,
    });
  }

  const username =
    interaction.member?.user?.username ||
    interaction.user?.username ||
    "Unknown";

  // Button interactions.
  if (interaction.type === 3) {
    const customId =
      interaction.data?.custom_id;

    if (customId === "scam_alert_help") {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content:
            "Use `/report` to submit a scam, `/check` to look up a report, and `/scan-link` to inspect a suspicious URL.",
          flags: 64,
        },
      });
    }

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        content: "This button is not configured.",
        flags: 64,
      },
    });
  }

  if (
    interaction.type !==
    InteractionType.APPLICATION_COMMAND
  ) {
    return new Response(
      "Unsupported interaction type",
      { status: 400 }
    );
  }

  const {
    name,
    options = [],
  } = interaction.data;

  const getOption = (optionName) =>
    options.find(
      (option) => option.name === optionName
    )?.value;

  /* =====================================
     /REPORT
  ===================================== */

  if (name === "report") {
    const rawTarget = getOption("target");

    if (!rawTarget) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content: "Please provide a target.",
          flags: 64,
        },
      });
    }

    const target = normalizeTarget(rawTarget);
    const category =
      getOption("category") || "general";

    const reason =
      getOption("reason") ||
      "No additional details provided.";

    const record = {
      target,
      rawTarget,
      category,
      reason,
      reporter: username,
      status: "pending",
      reportedAt: new Date().toISOString(),
    };

    await env.SCAM_DB.put(
      `scam:${target}`,
      JSON.stringify(record)
    );

    await incrementStat(
      env,
      "totalReports"
    );

    await sendChannelWebhook(env, {
      embeds: [{
        title: "🚨 New Scam Report",
        color: 0xff3b30,
        fields: [
          {
            name: "Target",
            value: target,
            inline: true,
          },
          {
            name: "Category",
            value: category,
            inline: true,
          },
          {
            name: "Reported by",
            value: username,
            inline: true,
          },
          {
            name: "Details",
            value: reason,
          },
        ],
        timestamp: new Date().toISOString(),
      }],
    });

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        embeds: [{
          title: "🚨 Scam Report Submitted",
          color: 0xff3b30,
          description:
            "Your report has been logged and queued for staff verification.",
          fields: [
            {
              name: "Target",
              value: `\`${target}\``,
              inline: true,
            },
            {
              name: "Category",
              value: category.toUpperCase(),
              inline: true,
            },
            {
              name: "Status",
              value: "🟡 Pending Staff Review",
              inline: true,
            },
            {
              name: "Details",
              value: reason,
            },
          ],
          footer: {
            text:
              "Scam Alert V2 • Stay Safe, Stay Alert!",
          },
        }],
      },
    });
  }

  /* =====================================
     /CHECK
  ===================================== */

  if (name === "check") {
    const rawTarget = getOption("target");

    if (!rawTarget) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content: "Please provide a target.",
          flags: 64,
        },
      });
    }

    const target = normalizeTarget(rawTarget);

    await incrementStat(
      env,
      "checksRun"
    );

    const existing = await env.SCAM_DB.get(
      `scam:${target}`,
      { type: "json" }
    );

    if (existing) {
      const isVerified =
        existing.status === "verified";

      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          embeds: [{
            title: isVerified
              ? "⛔ DANGER: Verified Scam Flagged"
              : "⚠️ WARNING: Reported Scam (Pending Review)",
            color: isVerified
              ? 0xff3b30
              : 0xff9500,
            description:
              `**\`${existing.target}\`** was found in the Scam Alert V2 database.`,
            fields: [
              {
                name: "Category",
                value:
                  (existing.category || "General").toUpperCase(),
                inline: true,
              },
              {
                name: "Status",
                value: isVerified
                  ? "🔴 Verified Scam"
                  : "🟡 Unverified Report",
                inline: true,
              },
              {
                name: "Reason",
                value:
                  existing.reason ||
                  "No reason supplied.",
              },
            ],
          }],
        },
      });
    }

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        embeds: [{
          title: "✅ No Database Reports Found",
          color: 0x34c759,
          description:
            `No reports found for **\`${target}\`**. Tip: Use \`/scan-link\` for heuristic URL analysis.`,
        }],
      },
    });
  }

  /* =====================================
     /APPROVE
  ===================================== */

  if (name === "approve") {
    const password =
      getOption("staff_password");

    if (
      !env.STAFF_PASSWORD ||
      password !== env.STAFF_PASSWORD
    ) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content: "❌ Invalid staff password.",
          flags: 64,
        },
      });
    }

    const rawTarget = getOption("target");

    if (!rawTarget) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content: "Please provide a target.",
          flags: 64,
        },
      });
    }

    const target = normalizeTarget(rawTarget);

    const existing = await env.SCAM_DB.get(
      `scam:${target}`,
      { type: "json" }
    );

    if (!existing) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content:
            `⚠️ No report found for \`${target}\`.`,
          flags: 64,
        },
      });
    }

    existing.status = "verified";
    existing.verifiedBy = username;
    existing.verifiedAt =
      new Date().toISOString();

    await env.SCAM_DB.put(
      `scam:${target}`,
      JSON.stringify(existing)
    );

    await incrementStat(
      env,
      "verifiedScams"
    );

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        embeds: [{
          title: "✅ Report Verified by Staff",
          color: 0x34c759,
          description:
            `**\`${target}\`** is now marked as a **Verified Scam**.`,
        }],
      },
    });
  }

  /* =====================================
     /REMOVE
  ===================================== */

  if (name === "remove") {
    const password =
      getOption("staff_password");

    if (
      !env.STAFF_PASSWORD ||
      password !== env.STAFF_PASSWORD
    ) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content: "❌ Invalid staff password.",
          flags: 64,
        },
      });
    }

    const rawTarget = getOption("target");

    if (!rawTarget) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content: "Please provide a target.",
          flags: 64,
        },
      });
    }

    const target = normalizeTarget(rawTarget);

    await env.SCAM_DB.delete(
      `scam:${target}`
    );

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        content:
          `🗑️ Removed \`${target}\` from the Scam Alert V2 database.`,
        flags: 64,
      },
    });
  }

  /* =====================================
     /SCAN-LINK
  ===================================== */

  if (name === "scan-link") {
    const rawUrl = getOption("url");

    if (!rawUrl) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content: "Please provide a URL.",
          flags: 64,
        },
      });
    }

    const target = normalizeTarget(rawUrl);

    const dbMatch = await env.SCAM_DB.get(
      `scam:${target}`,
      { type: "json" }
    );

    const warnings =
      analyzeUrlHeuristics(rawUrl);

    if (dbMatch) {
      warnings.unshift(
        `**Listed in Scam Alert V2 Database** (${dbMatch.status})`
      );
    }

    const isRisky = warnings.length > 0;

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        embeds: [{
          title: isRisky
            ? "🚨 Suspicious URL Detected"
            : "🛡️ Heuristic Scan Clean",
          color: isRisky
            ? 0xff3b30
            : 0x34c759,
          description: isRisky
            ? warnings
                .map((warning) => `• ${warning}`)
                .join("\n")
            : `No obvious phishing patterns detected for \`${rawUrl}\`. Always verify the domain before logging in.`,
        }],
      },
    });
  }

  /* =====================================
     /STATS
  ===================================== */

  if (name === "stats") {
    const stats =
      (await env.SCAM_DB.get(
        "meta:stats",
        { type: "json" }
      )) || {
        totalReports: 0,
        verifiedScams: 0,
        checksRun: 0,
      };

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        embeds: [{
          title:
            "📊 Scam Alert V2 — Live Statistics",
          color: 0x5865f2,
          fields: [
            {
              name: "Total Reports",
              value: String(
                stats.totalReports || 0
              ),
              inline: true,
            },
            {
              name: "Verified Scams",
              value: String(
                stats.verifiedScams || 0
              ),
              inline: true,
            },
            {
              name: "Lookups Performed",
              value: String(
                stats.checksRun || 0
              ),
              inline: true,
            },
          ],
        }],
      },
    });
  }

  /* =====================================
     /TIPS
  ===================================== */

  if (name === "tips") {
    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        embeds: [{
          title:
            "💡 Scam Alert V2 — Account Protection Tips",
          color: 0x5865f2,
          description: [
            '• **Never scan QR codes** sent by strangers to "verify" your Discord account.',
            "• **Enable App-Based 2FA** and save backup codes offline.",
            "• **Inspect domains carefully** for lookalikes like `dlscord.com` or `stearncommunity.com`.",
            '• **Never run `.exe` or `.scr` files** from DMs asking you to "test my indie game".',
          ].join("\n"),
        }],
      },
    });
  }

  /* =====================================
     /PREMIUM
  ===================================== */

  if (name === "premium") {
    const siteUrl =
      env.SITE_URL || "https://example.com";

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        embeds: [{
          title: "💎 Scam Alert V2 Pro",
          color: 0xf59e0b,
          description: [
            "Upgrade your server with **Scam Alert V2 Pro**:",
            "• Priority real-time scam alert broadcasts",
            "• Custom webhook alert feeds for staff channels",
            "• Unlimited bulk link scans & Guardian Supporter badge",
            `\n👉 **Get Pro & Manage Licenses:** ${siteUrl}#premium`,
          ].join("\n"),
        }],
      },
    });
  }

  /* =====================================
     /VERIFY-PREMIUM
  ===================================== */

  if (name === "verify-premium") {
    const keyInput = String(
      getOption("license_key") || ""
    )
      .trim()
      .toUpperCase();

    if (!keyInput) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content: "Please provide a license key.",
          flags: 64,
        },
      });
    }

    const license = await env.SCAM_DB.get(
      `license:${keyInput}`,
      { type: "json" }
    );

    if (!license || !license.active) {
      return jsonResponse({
        type:
          InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
        data: {
          content:
            "❌ Invalid or inactive license key. Visit the Premium section on our website to get a key.",
          flags: 64,
        },
      });
    }

    if (interaction.guild_id) {
      await env.SCAM_DB.put(
        `guild_pro:${interaction.guild_id}`,
        JSON.stringify({
          licenseKey: keyInput,
          activatedBy: username,
          activatedAt:
            new Date().toISOString(),
        })
      );
    }

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        embeds: [{
          title:
            "🎉 Scam Alert V2 Pro Activated!",
          color: 0xf59e0b,
          description:
            `License **\`${keyInput}\`** is now active for this server! Thank you for supporting Scam Alert V2.`,
        }],
      },
    });
  }

  /* =====================================
     /RESOURCES AND /HELP
  ===================================== */

  if (
    name === "resources" ||
    name === "help"
  ) {
    const siteUrl =
      env.SITE_URL || "https://example.com";

    return jsonResponse({
      type:
        InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
      data: {
        embeds: [{
          title:
            "🛡️ Scam Alert V2 — Commands & Resources",
          color: 0x00a8fc,
          description: [
            "**Commands:** `/report`, `/check`, `/scan-link`, `/stats`, `/tips`, `/premium`, `/verify-premium`, `/approve`, `/remove`, `/resources`",
            `• **Website & Docs:** ${siteUrl}`,
            `• **Staff Portal:** ${siteUrl}/staff/`,
            "• **Support Server:** https://discord.gg/C6cX2a7DDK",
            "• **Email:** official.scamalert.bot@gmail.com",
          ].join("\n"),
        }],
      },
    });
  }

  return jsonResponse({
    type:
      InteractionResponseType.CHANNEL_MESSAGE_WITH_SOURCE,
    data: {
      content: "Unknown command.",
      flags: 64,
    },
  });
}

/* =========================================
   MAIN WORKER
========================================= */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      // Health check.
      if (
        request.method === "GET" &&
        (
          url.pathname === "/" ||
          url.pathname === "/health"
        )
      ) {
        return new Response(
          "Scam Alert V2 Edge Worker is online and operational.",
          {
            status: 200,
            headers: {
              "Content-Type":
                "text/plain; charset=utf-8",
            },
          }
        );
      }

      // OAuth2 routes.
      if (
        request.method === "GET" &&
        (
          url.pathname === "/auth/discord/login" ||
          url.pathname === "/auth/discord/callback"
        )
      ) {
        return await handleOAuth(request, env);
      }

      // Staff dashboard API.
      if (
        url.pathname.startsWith("/api/staff")
      ) {
        if (!env.SCAM_DB) {
          return jsonResponse(
            {
              error:
                "SCAM_DB KV binding is not configured.",
            },
            500
          );
        }

        if (
          !["GET", "POST", "DELETE"].includes(
            request.method
          )
        ) {
          return new Response(
            "Method not allowed",
            { status: 405 }
          );
        }

        return await handleStaffApi(
          request,
          env,
          url
        );
      }

      // Discord interactions must use POST /.
      if (
        request.method === "POST" &&
        url.pathname === "/"
      ) {
        if (!env.SCAM_DB) {
          console.error(
            "SCAM_DB KV binding is missing."
          );

          return new Response(
            "Server configuration error",
            { status: 500 }
          );
        }

        return await handleInteraction(
          request,
          env
        );
      }

      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods":
              "GET, POST, DELETE, OPTIONS",
            "Access-Control-Allow-Headers":
              "Content-Type, Authorization",
          },
        });
      }

      return new Response("Not found", {
        status: 404,
      });
    } catch (error) {
      console.error(
        "Worker request failed:",
        error
      );

      return new Response(
        "Internal Server Error",
        { status: 500 }
      );
    }
  },
};
