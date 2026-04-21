import type { OpenClawPluginApi } from "openclaw/plugin-sdk";

type TelegramRoute = {
  chatId: string;
  messageThreadId?: number;
};

type PendingStartNotice = {
  route: TelegramRoute;
  messageId: string;
  startedAt: number;
  params: Record<string, unknown>;
};

type PreviewSecurityConfig = {
  redactSensitive: boolean;
  compactPathPreview: boolean;
  compactCommandPreview: boolean;
};

const MAX_VALUE_CHARS = 180;
const COMMAND_PREVIEW_MAX_ARGS = 5;
const COMMAND_PREVIEW_TOKEN_CHARS = 48;
const FALLBACK_TTL_MS = 60_000;
const MAX_DEDUPE_ENTRIES = 4_000;
const PENDING_NOTICE_TTL_MS = 60 * 60 * 1000;
const MAX_PENDING_NOTICES = 4_000;
const RECENT_COMPLETION_WINDOW_MS = 2_500;
const MAX_RECENT_COMPLETION_ENTRIES = 4_000;
const SENSITIVE_KEY_PATTERN = /(token|secret|password|passwd|api[_-]?key|authorization|cookie|credential|session|private)/i;
const SENSITIVE_INLINE_PATTERN =
  /\b(sk-[A-Za-z0-9_-]{12,}|Bearer\s+[A-Za-z0-9._-]{8,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|[A-Fa-f0-9]{32,})\b/gi;
const COMPACT_PATH_KEYS = new Set(["file_path", "path", "file", "filepath", "target", "cwd", "workdir"]);
const COMPACT_COMMAND_KEYS = new Set(["command", "cmd"]);
const ABSOLUTE_PATH_PATTERN = /^(?:~\/|\/|[A-Za-z]:[\\/])/;

const TOOL_PARAM_KEYS: Record<string, string[]> = {
  read: ["file_path", "path", "file", "filePath"],
  exec: ["command", "cmd"],
  write: ["file_path", "path", "file", "filePath", "target"],
  edit: ["file_path", "path", "file", "filePath", "target"],
  apply_patch: ["file_path", "path", "file", "filePath", "target"],
  web_fetch: ["url", "ref_id"],
  open: ["url", "ref_id"],
  web_search: ["q", "query", "search_query"],
};

const PARAM_LABELS: Record<string, string> = {
  file_path: "path",
  filePath: "path",
  cmd: "command",
  q: "query",
  search_query: "query",
};

function parseTelegramRouteFromSessionKey(sessionKey?: string): TelegramRoute | null {
  if (typeof sessionKey !== "string") return null;
  const raw = sessionKey.trim();
  if (!raw) return null;

  const lowered = raw.toLowerCase();
  if (lowered.includes(":subagent:")) return null;

  const marker = ":telegram:";
  const markerPos = lowered.indexOf(marker);
  if (markerPos < 0) return null;

  const suffix = raw.slice(markerPos + marker.length);
  const parts = suffix.split(":").filter(Boolean);
  if (parts.length < 2) return null;

  const chatKind = parts[0].toLowerCase();
  if (chatKind !== "direct" && chatKind !== "group" && chatKind !== "channel") return null;

  const chatId = parts[1];
  if (!chatId) return null;

  let messageThreadId: number | undefined;
  for (let i = 2; i < parts.length - 1; i += 1) {
    const key = parts[i].toLowerCase();
    if (key !== "thread" && key !== "topic") continue;
    const parsed = Number(parts[i + 1]);
    if (Number.isInteger(parsed) && parsed > 0) {
      messageThreadId = parsed;
    }
    break;
  }

  return messageThreadId == null ? { chatId } : { chatId, messageThreadId };
}

function truncatePreview(value: string, maxChars = MAX_VALUE_CHARS): string {
  const normalized = value.replace(/\r?\n+/g, " ").trim();
  if (normalized.length <= maxChars) return normalized;
  return `${normalized.slice(0, Math.max(0, maxChars - 1))}…`;
}

function compactPathPreview(value: string): string {
  const normalized = value.replace(/\\/g, "/").trim();
  if (!normalized) return normalized;
  if (!ABSOLUTE_PATH_PATTERN.test(normalized)) return normalized;

  const parts = normalized.split("/").filter(Boolean);
  if (parts.length <= 2) return normalized;
  return `.../${parts.slice(-2).join("/")}`;
}

function compactCommandPreview(value: string): string {
  const normalized = value.replace(/\s+/g, " ").trim();
  if (!normalized) return normalized;
  const tokens = normalized.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g);
  if (!tokens || tokens.length === 0) return normalized;

  const shortenedTokens = tokens.map((token) =>
    token.length > COMMAND_PREVIEW_TOKEN_CHARS
      ? `${token.slice(0, Math.max(0, COMMAND_PREVIEW_TOKEN_CHARS - 1))}…`
      : token,
  );

  const [commandToken, ...argTokens] = shortenedTokens;
  if (!commandToken) return normalized;
  if (argTokens.length === 0) return commandToken;

  const shownArgs = argTokens.slice(0, COMMAND_PREVIEW_MAX_ARGS);
  const hiddenCount = argTokens.length - shownArgs.length;
  const parts = [commandToken, ...shownArgs];
  if (hiddenCount > 0) {
    parts.push(`...(+${hiddenCount} args)`);
  }
  return parts.join(" ");
}

function sanitizeInlineSensitive(value: string): string {
  return value.replace(SENSITIVE_INLINE_PATTERN, "<redacted>");
}

function looksLikeSecret(value: string): boolean {
  const compact = value.trim();
  if (!compact) return false;
  if (compact.length < 48) return false;
  if (/\s/.test(compact)) return false;
  return /^[A-Za-z0-9._:=/+-]+$/.test(compact);
}

function sanitizePreviewValue(
  key: string,
  rawValue: string,
  security: PreviewSecurityConfig,
): string {
  if (!rawValue.trim()) return rawValue;

  const loweredKey = key.toLowerCase();
  if (security.redactSensitive && SENSITIVE_KEY_PATTERN.test(loweredKey)) {
    return "<redacted>";
  }

  let value = rawValue;
  if (security.compactCommandPreview && COMPACT_COMMAND_KEYS.has(loweredKey)) {
    value = compactCommandPreview(value);
  }
  if (security.compactPathPreview && (COMPACT_PATH_KEYS.has(loweredKey) || ABSOLUTE_PATH_PATTERN.test(value))) {
    value = compactPathPreview(value);
  }

  if (security.redactSensitive) {
    value = sanitizeInlineSensitive(value);
    if (looksLikeSecret(value)) return "<redacted>";
  }

  return truncatePreview(value);
}

function valueToPreview(value: unknown, depth = 0): string | null {
  if (value == null) return null;
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }

  if (Array.isArray(value)) {
    const previews: string[] = [];
    for (const item of value) {
      const preview = valueToPreview(item, depth + 1);
      if (preview) previews.push(preview);
      if (previews.length >= 2) break;
    }
    if (previews.length > 0) return previews.join(", ");
    return null;
  }

  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const prioritizedKeys = [
      "q",
      "query",
      "file_path",
      "path",
      "file",
      "filePath",
      "target",
      "command",
      "cmd",
      "url",
      "ref_id",
      "message",
      "error",
      "reason",
    ];

    for (const key of prioritizedKeys) {
      if (!Object.prototype.hasOwnProperty.call(record, key)) continue;
      const nested = valueToPreview(record[key], depth + 1);
      if (nested) return nested;
    }

    if (depth <= 1) {
      const pairs: string[] = [];
      for (const [key, nestedValue] of Object.entries(record)) {
        const nested = valueToPreview(nestedValue, depth + 1);
        if (!nested) continue;
        pairs.push(`${key}=${nested}`);
        if (pairs.length >= 2) break;
      }
      if (pairs.length > 0) return pairs.join(", ");
    }

    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }

  return String(value);
}

function resolveImportantParams(
  toolName: string,
  params: Record<string, unknown>,
  security: PreviewSecurityConfig,
): Array<{ key: string; value: string }> {
  const tool = toolName.toLowerCase();
  const configuredKeys = TOOL_PARAM_KEYS[tool] ?? [];
  const picked: Array<{ key: string; value: string }> = [];

  for (const key of configuredKeys) {
    if (!Object.prototype.hasOwnProperty.call(params, key)) continue;
    const preview = valueToPreview(params[key]);
    if (!preview) continue;
    picked.push({ key, value: sanitizePreviewValue(key, preview, security) });
    break;
  }

  if (picked.length > 0) return picked;

  for (const [key, rawValue] of Object.entries(params)) {
    const preview = valueToPreview(rawValue);
    if (!preview) continue;
    picked.push({ key, value: sanitizePreviewValue(key, preview, security) });
    if (picked.length >= 2) break;
  }

  return picked;
}

function formatBeforeMessage(
  toolName: string,
  params: Record<string, unknown>,
  security: PreviewSecurityConfig,
): string {
  const selected = resolveImportantParams(toolName, params, security);
  if (selected.length === 0) {
    return `🔧 正在调用工具: ${toolName}...`;
  }

  const detailLines = selected.map(({ key, value }) => {
    const label = PARAM_LABELS[key] ?? key;
    return `• ${label}: ${value}`;
  });
  return `🔧 正在调用工具: ${toolName}\n${detailLines.join("\n")}`;
}

function formatDoneMessage(
  toolName: string,
  params: Record<string, unknown>,
  security: PreviewSecurityConfig,
): string {
  const selected = resolveImportantParams(toolName, params, security);
  if (selected.length === 0) return `✅调用工具: ${toolName} 完成`;

  const detailLines = selected.map(({ key, value }) => {
    const label = PARAM_LABELS[key] ?? key;
    return `• ${label}: ${value}`;
  });
  return `✅调用工具: ${toolName} 完成\n${detailLines.join("\n")}`;
}

function formatFailedMessage(
  toolName: string,
  params: Record<string, unknown>,
  security: PreviewSecurityConfig,
  errorSummary?: string | null,
): string {
  const selected = resolveImportantParams(toolName, params, security);
  const detailLines = selected.map(({ key, value }) => {
    const label = PARAM_LABELS[key] ?? key;
    return `• ${label}: ${value}`;
  });

  if (errorSummary && errorSummary.trim()) {
    detailLines.push(`• error: ${sanitizePreviewValue("error", errorSummary, security)}`);
  }

  if (detailLines.length === 0) return `❌调用工具: ${toolName} 失败`;
  return `❌调用工具: ${toolName} 失败\n${detailLines.join("\n")}`;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function extractTextFromToolResultMessage(message: unknown): string | null {
  const record = asRecord(message);
  if (!record) return null;

  const content = record.content;
  if (!Array.isArray(content)) return null;

  const textParts: string[] = [];
  for (const item of content) {
    const block = asRecord(item);
    if (!block) continue;
    if (block.type !== "text") continue;
    if (typeof block.text !== "string") continue;
    const normalized = block.text.trim();
    if (normalized) textParts.push(normalized);
  }

  if (textParts.length === 0) return null;
  return truncatePreview(textParts.join(" "));
}

function extractErrorSummary(message: unknown): string | null {
  const text = extractTextFromToolResultMessage(message);
  if (text) return text;

  const record = asRecord(message);
  if (!record) return null;

  const details = record.details;
  if (typeof details === "string" && details.trim()) {
    return truncatePreview(details);
  }

  const detailRecord = asRecord(details);
  if (!detailRecord) return null;
  for (const key of ["error", "message", "reason"]) {
    if (!Object.prototype.hasOwnProperty.call(detailRecord, key)) continue;
    const preview = valueToPreview(detailRecord[key]);
    if (preview) return truncatePreview(preview);
  }
  return null;
}

function isToolResultError(message: unknown): boolean {
  const record = asRecord(message);
  if (!record) return false;
  if (typeof record.isError === "boolean") return record.isError;
  return false;
}

function hashString(input: string): string {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16);
}

function cleanupFallbackDedupe(cache: Map<string, number>, now: number): void {
  for (const [key, seenAt] of cache) {
    if (now - seenAt > FALLBACK_TTL_MS) cache.delete(key);
  }

  if (cache.size <= MAX_DEDUPE_ENTRIES) return;

  const overflow = cache.size - MAX_DEDUPE_ENTRIES;
  let removed = 0;
  for (const key of cache.keys()) {
    cache.delete(key);
    removed += 1;
    if (removed >= overflow) break;
  }
}

export default function register(api: OpenClawPluginApi) {
  const config = api.pluginConfig || {};
  const enabled = config.enabled !== false;
  const showBefore = config.showBefore !== false;
  const showAfter = config.showAfter !== false;
  const redactSensitive = config.redactSensitive !== false;
  const compactPathPreview = config.compactPathPreview !== false;
  const compactCommandPreview = config.compactCommandPreview !== false;
  const allowDirectTelegramFallback = config.allowDirectTelegramFallback === true;
  const previewSecurity: PreviewSecurityConfig = {
    redactSensitive,
    compactPathPreview,
    compactCommandPreview,
  };
  const notifiedToolCallIds = new Set<string>();
  const fallbackDedupe = new Map<string, number>();
  const pendingStartNoticesBySessionTool = new Map<string, PendingStartNotice[]>();
  const recentCompletionBySessionTool = new Map<string, number>();

  if (!enabled) {
    api.logger.info("[tool-progress] Plugin disabled");
    return;
  }

  const sendToSessionTelegram = async (
    route: TelegramRoute,
    text: string,
  ): Promise<{ messageId: string } | null> => {
    try {
      const opts = route.messageThreadId == null ? undefined : { messageThreadId: route.messageThreadId };
      const sent = await api.runtime.channel.telegram.sendMessageTelegram(route.chatId, text, opts);
      if (sent && typeof sent.messageId === "string" && sent.messageId.trim()) {
        return { messageId: sent.messageId.trim() };
      }
      return null;
    } catch (err) {
      api.logger.warn(`[tool-progress] Telegram send failed: ${String(err)}`);
      return null;
    }
  };

  const buildSessionToolKey = (sessionKey: string, toolName: string): string =>
    `${sessionKey.trim()}:${toolName.trim().toLowerCase()}`;

  const cleanupPendingStartNotices = (now: number): void => {
    let totalEntries = 0;
    for (const [key, queue] of pendingStartNoticesBySessionTool) {
      const filtered = queue.filter((item) => now - item.startedAt <= PENDING_NOTICE_TTL_MS);
      if (filtered.length > 0) {
        pendingStartNoticesBySessionTool.set(key, filtered);
        totalEntries += filtered.length;
      } else {
        pendingStartNoticesBySessionTool.delete(key);
      }
    }

    if (totalEntries <= MAX_PENDING_NOTICES) return;

    let overflow = totalEntries - MAX_PENDING_NOTICES;
    for (const [key, queue] of pendingStartNoticesBySessionTool) {
      if (overflow <= 0) break;
      if (!queue.length) {
        pendingStartNoticesBySessionTool.delete(key);
        continue;
      }

      const removeCount = Math.min(overflow, queue.length);
      queue.splice(0, removeCount);
      overflow -= removeCount;

      if (!queue.length) {
        pendingStartNoticesBySessionTool.delete(key);
      } else {
        pendingStartNoticesBySessionTool.set(key, queue);
      }
    }
  };

  const enqueuePendingStartNotice = (
    sessionKey: string,
    toolName: string,
    entry: PendingStartNotice,
  ): void => {
    const key = buildSessionToolKey(sessionKey, toolName);
    const queue = pendingStartNoticesBySessionTool.get(key) ?? [];
    queue.push(entry);
    pendingStartNoticesBySessionTool.set(key, queue);
  };

  const dequeuePendingStartNotice = (
    sessionKey: string,
    toolName: string,
  ): PendingStartNotice | null => {
    const key = buildSessionToolKey(sessionKey, toolName);
    const queue = pendingStartNoticesBySessionTool.get(key);
    if (!queue || queue.length === 0) return null;

    const entry = queue.shift() ?? null;
    if (!queue.length) pendingStartNoticesBySessionTool.delete(key);
    return entry;
  };

  const cleanupRecentCompletionBySessionTool = (now: number): void => {
    for (const [key, seenAt] of recentCompletionBySessionTool) {
      if (now - seenAt > RECENT_COMPLETION_WINDOW_MS) {
        recentCompletionBySessionTool.delete(key);
      }
    }

    if (recentCompletionBySessionTool.size <= MAX_RECENT_COMPLETION_ENTRIES) return;
    const overflow = recentCompletionBySessionTool.size - MAX_RECENT_COMPLETION_ENTRIES;
    let removed = 0;
    for (const key of recentCompletionBySessionTool.keys()) {
      recentCompletionBySessionTool.delete(key);
      removed += 1;
      if (removed >= overflow) break;
    }
  };

  const hasRecentCompletion = (sessionKey: string, toolName: string, now: number): boolean => {
    cleanupRecentCompletionBySessionTool(now);
    const key = buildSessionToolKey(sessionKey, toolName);
    const seenAt = recentCompletionBySessionTool.get(key);
    return typeof seenAt === "number" && now - seenAt <= RECENT_COMPLETION_WINDOW_MS;
  };

  const rememberCompletion = (sessionKey: string, toolName: string, now: number): void => {
    cleanupRecentCompletionBySessionTool(now);
    const key = buildSessionToolKey(sessionKey, toolName);
    recentCompletionBySessionTool.set(key, now);
  };

  const editSessionTelegramMessage = async (
    route: TelegramRoute,
    messageId: string,
    text: string,
  ): Promise<boolean> => {
    let firstError: unknown;
    try {
      const parsedMessageId = Number(messageId);
      if (!Number.isInteger(parsedMessageId) || parsedMessageId <= 0) return false;

      const messageActions = api.runtime.channel.telegram.messageActions;
      if (messageActions?.handleAction) {
        try {
          await messageActions.handleAction({
            channel: "telegram",
            action: "edit",
            cfg: api.config,
            params: {
              chatId: route.chatId,
              messageId: parsedMessageId,
              message: text,
            },
          });
          return true;
        } catch (err) {
          firstError = err;
        }
      }

      if (!allowDirectTelegramFallback) {
        if (firstError) {
          api.logger.warn(`[tool-progress] Telegram edit failed via messageActions: ${String(firstError)}`);
        }
        return false;
      }

      const telegramSdk = (await import("openclaw/plugin-sdk/telegram/send")) as {
        editMessageTelegram?: (
          chatIdInput: string | number,
          messageIdInput: string | number,
          message: string,
        ) => Promise<unknown>;
      };
      if (typeof telegramSdk.editMessageTelegram === "function") {
        await telegramSdk.editMessageTelegram(route.chatId, parsedMessageId, text);
        return true;
      }
      return false;
    } catch (err) {
      const merged = firstError ? `${String(firstError)} | fallback: ${String(err)}` : String(err);
      api.logger.warn(`[tool-progress] Telegram edit failed: ${merged}`);
      return false;
    }
  };

  const shouldSkipAfterMessage = (params: {
    sessionKey: string;
    toolName: string;
    toolCallId?: string;
    message: unknown;
  }): boolean => {
    const sessionKey = params.sessionKey.trim();
    const toolCallId = params.toolCallId?.trim();
    if (toolCallId) {
      const key = `${sessionKey}:${toolCallId}`;
      if (notifiedToolCallIds.has(key)) return true;
      notifiedToolCallIds.add(key);
      if (notifiedToolCallIds.size > MAX_DEDUPE_ENTRIES) notifiedToolCallIds.clear();
      return false;
    }

    const fingerprintSource = [
      params.sessionKey,
      params.toolName,
      isToolResultError(params.message) ? "1" : "0",
      extractTextFromToolResultMessage(params.message) ?? "",
    ].join("|");
    const fallbackKey = `${sessionKey}:${params.toolName}:${hashString(fingerprintSource)}`;
    const now = Date.now();
    cleanupFallbackDedupe(fallbackDedupe, now);
    const seenAt = fallbackDedupe.get(fallbackKey);
    if (typeof seenAt === "number" && now - seenAt <= FALLBACK_TTL_MS) return true;
    fallbackDedupe.set(fallbackKey, now);
    return false;
  };

  api.logger.info(
    `[tool-progress] Plugin enabled (redactSensitive=${redactSensitive}, compactPathPreview=${compactPathPreview}, compactCommandPreview=${compactCommandPreview}, allowDirectTelegramFallback=${allowDirectTelegramFallback})`,
  );

  if (!showBefore && !showAfter) {
    api.logger.info("[tool-progress] showBefore/showAfter are both off; no notifications will be sent");
  }

  // Register before_tool_call hook
  api.on("before_tool_call", async (event, ctx) => {
    if (!showBefore) return;
    const sessionKey = typeof ctx.sessionKey === "string" ? ctx.sessionKey.trim() : "";
    if (!sessionKey) return;

    const route = parseTelegramRouteFromSessionKey(sessionKey);
    if (!route) return;
    const toolName = event.toolName || "unknown";
    const params = asRecord(event.params) ?? {};
    const message = formatBeforeMessage(toolName, params, previewSecurity);
    const sent = await sendToSessionTelegram(route, message);
    if (!sent || !showAfter) return;

    const now = Date.now();
    cleanupPendingStartNotices(now);
    enqueuePendingStartNotice(sessionKey, toolName, {
      route,
      messageId: sent.messageId,
      startedAt: now,
      params,
    });
  });

  // Register tool_result_persist hook instead of after_tool_call to avoid duplicate complete events.
  api.on("tool_result_persist", (event, ctx) => {
    if (!showAfter) return;

    const route = parseTelegramRouteFromSessionKey(ctx.sessionKey);
    if (!route || !ctx.sessionKey) return;

    const toolName = event.toolName || ctx.toolName || "unknown";
    const toolCallId = event.toolCallId || ctx.toolCallId;

    if (
      shouldSkipAfterMessage({
        sessionKey: ctx.sessionKey,
        toolName,
        toolCallId,
        message: event.message,
      })
    ) {
      return;
    }

    const failed = isToolResultError(event.message);
    const summary = failed ? extractErrorSummary(event.message) : null;

    const now = Date.now();
    cleanupPendingStartNotices(now);
    const pending = showBefore ? dequeuePendingStartNotice(ctx.sessionKey, toolName) : null;
    if (showBefore && !pending && hasRecentCompletion(ctx.sessionKey, toolName, now)) {
      return;
    }
    if (showBefore) {
      rememberCompletion(ctx.sessionKey, toolName, now);
    }

    const doneText = failed
      ? formatFailedMessage(toolName, pending?.params ?? {}, previewSecurity, summary)
      : formatDoneMessage(toolName, pending?.params ?? {}, previewSecurity);

    if (pending) {
      void (async () => {
        const edited = await editSessionTelegramMessage(pending.route, pending.messageId, doneText);
        if (!edited) {
          await sendToSessionTelegram(route, doneText);
        }
      })();
      return;
    }

    void sendToSessionTelegram(route, doneText);
  });

  api.logger.info("[tool-progress] Hooks active: before_tool_call + tool_result_persist");
}
