import { z } from "npm:zod@4.3.6";

/**
 * Shared client, schema, and context types for the `@dougschaefer/zededa`
 * model.
 *
 * ZEDEDA Cloud ("ZEDCloud", the commercial controller for the LF Edge
 * EVE-OS project) exposes a single REST API rooted at `/api` on the
 * controller host — `https://zedcontrol.zededa.net` for the shared US
 * cluster, or a per-tenant cluster hostname. Resource paths live under
 * `/v1/...` and a few newer ones under `/v2/...`:
 *
 *   /v1/devices          edge nodes (ZEDNodes) — config, status, lifecycle
 *   /v1/apps             edge application bundles
 *   /v1/apps/instances   application instances deployed onto nodes
 *   /v1/apps/images      images (both app images and EVE-OS base images)
 *   /v1/datastores       image sources (OCI registries, S3, HTTP, Azure)
 *   /v1/volumes/instances persistent volumes attached to app instances
 *   /v1/netinsts         network instances (local, switch, cloud) on a node
 *   /v1/networks         network configs bound to node uplinks
 *   /v1/projects         projects — the tenancy/grouping boundary
 *   /v1/sysmodels        hardware models; /v1/brands hardware brands
 *   /v1/cloud/version    controller version; /v1/enterprises/self tenant
 *
 * Authentication is a two-step token exchange, and the distinction matters
 * because the credential expires:
 *
 *   1. `POST /v1/login` with `{usernameAtRealm, password}` returns a
 *      long-lived *authentication* token (`token.base64`) plus the caller's
 *      `detailedUser.enterpriseId` and the tenant's
 *      `enterprise.apiTokenExpiryInSeconds`.
 *   2. `POST /v1/sessions/token/self`, authorized with that token and given
 *      `{enterpriseId, expires}`, returns the *session* token every other
 *      endpoint accepts.
 *
 * The console's "request the session token" control under User Details →
 * Session Information is the GUI shortcut for step 2, and what it hands back
 * is the same session token. Default lifetime is the tenant's
 * `apiTokenExpiryInSeconds` — 7776000s (90 days) out of the box — so this is a
 * rotating credential, not a permanent API key. `getSession` confirms which
 * user and enterprise the current session belongs to (the controller does not
 * report its expiry), and `mintSessionToken` performs the exchange.
 *
 * Every request carries `Authorization: Bearer <session token>`. The token
 * inherits the minting user's role, so it belongs in vault:
 *
 *   apiToken: ${{ vault.get(<vault>, zededa-api-token) }}
 *
 * List endpoints share one envelope — `{ list: [...], next: {...},
 * summaryByState: {...} }` — and take `next.pageSize` / `next.pageNum`
 * query parameters plus per-resource filters such as `namePattern` and
 * `projectName`. `pickList` below unwraps that envelope.
 *
 * Plain `fetch` (HTTPS + JSON) is used, so the bundle has no native deps.
 */

/** Connection + credentials for one ZEDCloud tenant. */
export const ZededaGlobalArgsSchema = z.object({
  zedcloudUrl: z.string().default("https://zedcontrol.zededa.net").describe(
    "ZEDCloud controller base URL, e.g. https://zedcontrol.zededa.net or a per-tenant cluster hostname",
  ),
  apiToken: z.string().default("").meta({ sensitive: true }).describe(
    "ZEDCloud session token; leave empty to auto-mint from username/password. Use: ${{ vault.get(<vault>, zededa-api-token) }}",
  ),
  username: z.string().default("").meta({ sensitive: true }).describe(
    "user@realm, used by mintSessionToken and by automatic minting when apiToken is empty. Use: ${{ vault.get(<vault>, zededa-username) }}",
  ),
  password: z.string().default("").meta({ sensitive: true }).describe(
    "Password, used by mintSessionToken and by automatic minting when apiToken is empty. Use: ${{ vault.get(<vault>, zededa-password) }}",
  ),
  timeoutMs: z.number().int().default(60000).describe(
    "Per-request timeout in milliseconds",
  ),
});

/** Resolved connection + credentials for one ZEDCloud tenant. */
export type ZededaGlobalArgs = z.infer<typeof ZededaGlobalArgsSchema>;

/** Trim trailing slashes and any `/api` suffix from the configured URL. */
function baseOf(g: ZededaGlobalArgs): string {
  return g.zedcloudUrl.replace(/\/+$/, "").replace(/\/api$/, "");
}

/** A non-2xx ZEDCloud response; `status` lets callers branch on 404 / 409. */
export class ZedcloudApiError extends Error {
  /** HTTP status the controller returned. */
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ZedcloudApiError";
    this.status = status;
  }
}

/**
 * Retry policy for idempotent reads. Only GET is retried — every POST, PUT
 * and DELETE in this API either creates an object or triggers a node action
 * (reboot, offboard, upgrade), so replaying one is never safe. 429 honours
 * `Retry-After` (capped at `maxDelayMs`); 5xx and network failures back off
 * exponentially from `baseDelayMs`. Exported so tests can shorten the delays.
 */
export const retryPolicy = {
  maxRetries: 3,
  baseDelayMs: 500,
  maxDelayMs: 30000,
};

/** Milliseconds to wait before retry number `attempt` (0-based). */
function retryDelay(attempt: number, retryAfter: string | null): number {
  if (retryAfter) {
    const secs = Number(retryAfter);
    const ms = Number.isFinite(secs)
      ? secs * 1000
      : Date.parse(retryAfter) - Date.now();
    if (Number.isFinite(ms) && ms >= 0) {
      return Math.min(ms, retryPolicy.maxDelayMs);
    }
  }
  return Math.min(
    retryPolicy.baseDelayMs * 2 ** attempt,
    retryPolicy.maxDelayMs,
  );
}

/** True for statuses worth retrying on an idempotent request. */
function retryable(status: number): boolean {
  return status === 429 || status >= 500;
}

/**
 * Low-level request against `<zedcloudUrl>/api<path>`. Resolves the JSON (or
 * text) body and throws a {@link ZedcloudApiError} on a non-2xx status.
 * `path` is the API-relative path beginning with `/v1` or `/v2`; query params
 * and a JSON body are optional.
 *
 * GET requests are retried on 429, 5xx, and network failure per
 * {@link retryPolicy}. When the bearer token was auto-minted from
 * username/password and the controller answers 401, the cached token is
 * dropped, a fresh one is minted, and the request is sent once more — a 401
 * means the request was refused, so resending it is safe for any method.
 */
export async function apiFetch(
  g: ZededaGlobalArgs,
  method: string,
  path: string,
  opts: {
    query?: Record<string, string | number | boolean | undefined>;
    body?: unknown;
    /** Override the bearer token — used mid-exchange by `mintSessionToken`. */
    token?: string;
    /** Skip the Authorization header entirely — only `/v1/login` does this. */
    anonymous?: boolean;
    /** Extra literal values to scrub from error text (beyond the body's). */
    redact?: string[];
  } = {},
): Promise<{ status: number; data: unknown }> {
  const url = new URL(`${baseOf(g)}/api${path}`);
  if (opts.query) {
    for (const [k, v] of Object.entries(opts.query)) {
      if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
    }
  }
  let payload: string | undefined;
  if (opts.body !== undefined) payload = JSON.stringify(opts.body);
  const idempotent = method === "GET";
  const autoMinted = !opts.anonymous && opts.token === undefined &&
    !g.apiToken;
  let reminted = false;
  let attempt = 0;
  while (true) {
    const headers: Record<string, string> = { accept: "application/json" };
    if (!opts.anonymous) {
      headers.authorization = `Bearer ${opts.token ?? await resolveToken(g)}`;
    }
    if (payload !== undefined) headers["content-type"] = "application/json";
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), g.timeoutMs);
    let res: Response;
    try {
      res = await fetch(url, {
        method,
        headers,
        body: payload,
        signal: ctrl.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      if (idempotent && attempt < retryPolicy.maxRetries) {
        await sleep(retryDelay(attempt++, null));
        continue;
      }
      throw err;
    }
    let text: string;
    try {
      text = await res.text();
    } finally {
      clearTimeout(timer);
    }
    if (res.status === 401 && autoMinted && !reminted) {
      reminted = true;
      dropCachedToken(g);
      continue;
    }
    if (
      !res.ok && idempotent && retryable(res.status) &&
      attempt < retryPolicy.maxRetries
    ) {
      await sleep(retryDelay(attempt++, res.headers.get("retry-after")));
      continue;
    }
    let data: unknown = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = text;
      }
    }
    if (!res.ok) {
      // ZEDCloud 400s echo fragments of the request body, so scrub the
      // secret values this request carried and any secret-shaped key's value
      // before the text reaches an error message, a log, or a report.
      const values = [...secretValuesIn(opts.body), ...(opts.redact ?? [])];
      const raw = typeof data === "string"
        ? data
        : JSON.stringify(scrubDeep(data, values));
      const detail = scrubSecrets(raw, values).slice(0, 2000);
      throw new ZedcloudApiError(
        `ZEDCloud ${method} ${path} -> HTTP ${res.status}: ${detail}`,
        res.status,
      );
    }
    return { status: res.status, data };
  }
}

/** Promise-based delay used between retries. */
function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** A page-walked list result, ready for {@link collect}. */
export interface PagedList {
  items: unknown[];
  /** The `next` cursor from the last page fetched. */
  next: Record<string, unknown> | null;
  /** Pages actually fetched. */
  pages: number;
  /** True when the controller reported more pages than were fetched. */
  truncated: boolean;
}

/**
 * Read a single-page response as a {@link PagedList}, flagging `truncated`
 * when its cursor says more pages exist.
 */
export function singlePage(data: unknown): PagedList {
  const next = pickNext(data);
  const pageNum = Number(next?.pageNum ?? 1) || 1;
  const totalPages = Number(next?.totalPages ?? 0) || 0;
  return {
    items: pickList(data),
    next,
    pages: 1,
    truncated: totalPages > pageNum,
  };
}

/**
 * Walk a ZEDCloud list endpoint page by page (`next.pageNum` /
 * `next.pageSize`), stopping when the cursor's `totalPages` is reached, a
 * short page comes back, or `maxPages` pages have been read. `truncated` is
 * set only when the controller reported pages that were not fetched.
 */
export async function fetchPages(
  g: ZededaGlobalArgs,
  path: string,
  opts: {
    query?: Record<string, string | number | boolean | undefined>;
    pageSize: number;
    maxPages: number;
    startPage?: number;
  },
): Promise<PagedList> {
  const items: unknown[] = [];
  let next: Record<string, unknown> | null = null;
  let page = opts.startPage ?? 1;
  let pages = 0;
  let truncated = false;
  while (true) {
    const { data } = await apiFetch(g, "GET", path, {
      query: {
        ...opts.query,
        "next.pageSize": opts.pageSize,
        "next.pageNum": page,
      },
    });
    const rows = pickList(data);
    items.push(...rows);
    next = pickNext(data);
    pages++;
    const totalPages = Number(next?.totalPages ?? 0) || 0;
    const more = totalPages > 0
      ? page < totalPages
      : rows.length >= opts.pageSize;
    if (!more || rows.length === 0) break;
    if (pages >= opts.maxPages) {
      truncated = true;
      break;
    }
    page++;
  }
  return { items, next, pages, truncated };
}

/**
 * Unwrap the standard ZEDCloud list envelope. Every `Query*` endpoint returns
 * `{ list: [...], next: {...} }`; a few status endpoints nest the rows under
 * a differently named key, so those are probed as a fallback.
 */
export function pickList(data: unknown): unknown[] {
  if (Array.isArray(data)) return data;
  if (data && typeof data === "object") {
    const o = data as Record<string, unknown>;
    for (
      const k of ["list", "items", "results", "data", "value", "snapshots"]
    ) {
      if (Array.isArray(o[k])) return o[k] as unknown[];
    }
  }
  return [];
}

/** Pagination cursor echoed back by every list endpoint. */
export function pickNext(data: unknown): Record<string, unknown> | null {
  if (data && typeof data === "object") {
    const n = (data as Record<string, unknown>).next;
    if (n && typeof n === "object") return n as Record<string, unknown>;
  }
  return null;
}

/**
 * The ZEDCloud object kinds `inventory` fans out across, mapped to their
 * list endpoint. Ordered roughly outside-in: tenancy, then hardware, then
 * nodes, then what runs on them.
 */
export const INVENTORY_KINDS: Record<string, string> = {
  projects: "/v1/projects",
  // `/v1/sysmodels` and `/v1/brands` return only models imported into this
  // tenant's local marketplace, which on a fresh tenant is empty. The
  // catalogue you actually pick from when registering a node lives under the
  // `/global` variants, so both are swept.
  hardwareModels: "/v1/sysmodels",
  globalHardwareModels: "/v1/sysmodels/global",
  hardwareBrands: "/v1/brands",
  globalHardwareBrands: "/v1/brands/global",
  nodes: "/v1/devices",
  apps: "/v1/apps",
  appInstances: "/v1/apps/instances",
  images: "/v1/apps/images",
  datastores: "/v1/datastores",
  volumeInstances: "/v1/volumes/instances",
  networks: "/v1/networks",
  networkInstances: "/v1/netinsts",
};

/** Per-node lifecycle transitions exposed by `setNodeState`. */
export const NODE_ACTIONS: Record<string, string> = {
  activate: "activate",
  deactivate: "deactivate",
  reboot: "reboot",
  preparePowerOff: "preparepoweroff",
  offboard: "offboard",
};

/** Per-app-instance lifecycle transitions exposed by `setAppInstanceState`. */
export const APP_ACTIONS: Record<string, string> = {
  activate: "activate",
  deactivate: "deactivate",
  restart: "restart",
  refresh: "refresh",
  purge: "refresh/purge",
};

/** Time-series metric types accepted by the node `timeSeries` endpoint. */
export const METRIC_TYPES = [
  "CPU_TOTAL",
  "CPU_USAGE",
  "MEMORY_TOTAL",
  "MEMORY_UTILIZATION",
  "NETWORK_TOTAL",
  "NETWORK_RATES",
  "EVENTS_COUNT",
  "STORAGE_UTILIZATION",
  "STORAGE_IO_ZPOOL",
  "STORAGE_IO_ZVOL",
] as const;

/** Lifetime requested for an auto-minted session, in seconds. */
const AUTO_MINT_SECONDS = 3600;

/** Re-mint this long before an auto-minted session actually expires. */
const AUTO_MINT_SKEW_MS = 5 * 60 * 1000;

/**
 * Session tokens minted during this process, keyed by controller URL and
 * username so two model definitions for different tenants (or users) in one
 * long-lived process — `swamp serve` — never share a token. Each entry
 * expires shortly before the session it holds.
 */
const tokenCache = new Map<string, { token: string; expiresAt: number }>();

/** Cache key for one tenant + user. */
function cacheKey(g: ZededaGlobalArgs): string {
  return `${baseOf(g)}|${g.username}`;
}

/** Forget the auto-minted token for this tenant + user (after a 401). */
export function dropCachedToken(g: ZededaGlobalArgs): void {
  tokenCache.delete(cacheKey(g));
}

/** Empty the whole token cache. Exported for tests. */
export function clearTokenCache(): void {
  tokenCache.clear();
}

/**
 * Resolve the bearer token for a request.
 *
 * A configured `apiToken` always wins. When none is set but username and
 * password are, the two-step login exchange runs automatically and the
 * result is cached per controller URL and username until shortly before it
 * expires — the same stateless pattern the `@dougschaefer/cybriq` model
 * uses. This is the preferred configuration: ZEDCloud session tokens expire,
 * so storing username and password in vault and minting on demand removes
 * the 90-day rotation chore entirely.
 *
 * Auto-minted sessions deliberately request a one-hour lifetime. ZEDCloud
 * tracks sessions (`GET /v1/sessions`), so minting a 90-day token on every
 * method run would accumulate long-lived credentials server-side.
 */
export async function resolveToken(g: ZededaGlobalArgs): Promise<string> {
  if (g.apiToken) return g.apiToken;
  if (!g.username || !g.password) {
    throw new Error(
      "No credentials configured. Set globalArguments.apiToken, or username and password, from vault.",
    );
  }
  const key = cacheKey(g);
  const hit = tokenCache.get(key);
  if (hit && hit.expiresAt > Date.now()) return hit.token;
  // Parallel fan-outs (inventory, getStatus) all miss a cold cache at once;
  // share one in-flight mint per key so they cause one login, not thirteen.
  const pending = mintsInFlight.get(key);
  if (pending) return await pending;
  const p = (async () => {
    const s = await mintSession(g, AUTO_MINT_SECONDS);
    const reported = Date.parse(s.expiresAt);
    const expiresAt = Number.isFinite(reported)
      ? Math.min(reported, Date.now() + AUTO_MINT_SECONDS * 1000)
      : Date.now() + AUTO_MINT_SECONDS * 1000;
    tokenCache.set(key, {
      token: s.token,
      expiresAt: expiresAt - AUTO_MINT_SKEW_MS,
    });
    return s.token;
  })();
  mintsInFlight.set(key, p);
  try {
    return await p;
  } finally {
    mintsInFlight.delete(key);
  }
}

/** Auto-mints in progress, keyed like {@link tokenCache}. */
const mintsInFlight = new Map<string, Promise<string>>();

/**
 * Terminate a session token server-side (`POST /v1/logout`, authorized with
 * that token). Used to revoke a minted token that could not be stored.
 */
export async function revokeSession(
  g: ZededaGlobalArgs,
  token: string,
): Promise<void> {
  await apiFetch(g, "POST", "/v1/logout", { token, body: {} });
}

/**
 * ZsrvError codes that mean success. ZEDCloud mutation responses are a
 * ZsrvResponse whose `error[]` can carry a failure under an HTTP 2xx, and
 * also carries a success entry (`zMsgSucess`, sic) on a good call.
 */
const ZSRV_SUCCESS = new Set(["zMsgErrorNone", "zMsgSucess", "zMsgSuccess"]);

/**
 * Treat a 2xx ZsrvResponse whose `error[]` holds a non-success code (or whose
 * `httpStatusCode` is 4xx/5xx) as a failure, the way the official
 * terraform-provider-zedcloud does. Call after every mutating request.
 */
export function checkZsrv(
  method: string,
  path: string,
  status: number,
  data: unknown,
  /** The request body, whose secret values are scrubbed from the message. */
  body?: unknown,
): void {
  if (!data || typeof data !== "object" || Array.isArray(data)) return;
  const d = data as Record<string, unknown>;
  const errs = Array.isArray(d.error)
    ? d.error as Record<string, unknown>[]
    : [];
  const bad = errs.filter((e) => {
    const code = String(e?.ec ?? e?.errorCode ?? "");
    return code !== "" && !ZSRV_SUCCESS.has(code);
  });
  const hs = typeof d.httpStatusCode === "number" ? d.httpStatusCode : 0;
  if (bad.length === 0 && hs < 400) return;
  const detail = bad.length
    ? bad.map((e) => `${e.ec ?? e.errorCode}: ${e.details ?? ""}`).join("; ")
    : `httpStatusCode ${hs} ${d.httpStatusMsg ?? ""}`;
  throw new ZedcloudApiError(
    `ZEDCloud ${method} ${path} -> HTTP ${status} reported failure: ${
      scrubSecrets(detail, secretValuesIn(body)).slice(0, 2000)
    }`,
    hs >= 400 ? hs : status,
  );
}

/**
 * Short, non-reversible fingerprint of a secret value — the first 12 hex
 * characters of its SHA-256. Enough to tell two values apart or confirm which
 * one is in play, useless for reconstructing it.
 */
export async function secretFingerprint(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value),
  );
  const hex = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `sha256:${hex.slice(0, 12)}`;
}

/** Stringify any secret-bearing payload so it can be fingerprinted. */
export function secretText(value: unknown): string {
  return typeof value === "string" ? value : JSON.stringify(value ?? null);
}

/**
 * Secret-shaped key names, matched on the key lower-cased with `_` and `-`
 * removed, so `authToken`, `access_token`, `clientSecret`, `sshKey`, and
 * `base64Data` all count. A key is secret when it contains token, secret,
 * password, passwd, jwt, credential, or base64; ends in key, script, or link;
 * or is exactly url (the installer-link response), authorization, cookie,
 * set-cookie, privateKeyPem, or downloadUrl. {@link SAFE_KEYS} lists
 * the public look-alikes that stay readable.
 */
const SECRET_SUBSTRINGS = [
  "token",
  "secret",
  "password",
  "passwd",
  "jwt",
  "credential",
  "base64",
];
const SECRET_SUFFIXES = ["key", "script", "link"];
const SECRET_EXACT = new Set([
  "url",
  "authorization",
  "cookie",
  "setcookie",
  "privatekeypem",
  "downloadurl",
]);
const SAFE_KEYS = new Set(["publickey", "keytype", "pemcert"]);

/** True when `key` names a secret; see {@link SECRET_SUBSTRINGS}. */
export function isSecretKey(key: string): boolean {
  const k = key.toLowerCase().replace(/[_-]/g, "");
  if (SAFE_KEYS.has(k)) return false;
  return SECRET_EXACT.has(k) ||
    SECRET_SUBSTRINGS.some((s) => k.includes(s)) ||
    SECRET_SUFFIXES.some((s) => k.endsWith(s));
}

/**
 * App custom-config variables (`variables: [{ name, value }]`, under
 * `customConfig.variableGroups[]`) hold the values `createAppInstance` takes
 * as sensitive configVariables — passwords, enrollment URLs — so every
 * variable's `value` is treated as a secret.
 */
function isVariableList(
  key: string,
  v: unknown,
): v is Record<string, unknown>[] {
  return key.toLowerCase() === "variables" && Array.isArray(v) &&
    v.every((x) => x && typeof x === "object" && !Array.isArray(x));
}

/** Parse a string that holds a JSON object or array; otherwise undefined. */
function jsonInString(v: string): unknown {
  const t = v.trim();
  if (!(t.startsWith("{") || t.startsWith("["))) return undefined;
  try {
    const parsed = JSON.parse(t);
    return parsed && typeof parsed === "object" ? parsed : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Every non-empty string held under a secret key, or as a custom-config
 * variable value, anywhere in `body` (including JSON held in strings).
 */
export function secretValuesIn(body: unknown): string[] {
  const out: string[] = [];
  const walk = (v: unknown, secret: boolean) => {
    if (typeof v === "string") {
      if (secret) {
        if (v.length >= 4) out.push(v);
        return;
      }
      const inner = jsonInString(v);
      if (inner !== undefined) walk(inner, false);
    } else if (Array.isArray(v)) {
      for (const x of v) walk(x, secret);
    } else if (v && typeof v === "object") {
      for (const [k, x] of Object.entries(v)) {
        if (isVariableList(k, x)) {
          for (const item of x) {
            for (const [ik, iv] of Object.entries(item)) {
              walk(iv, secret || ik === "value" || isSecretKey(ik));
            }
          }
        } else {
          walk(x, secret || isSecretKey(k));
        }
      }
    }
  };
  walk(body, false);
  return out;
}

/**
 * Remove secrets from free text (error bodies): each listed value, in raw and
 * JSON-escaped form, becomes `***REDACTED***`, and so does the value of any
 * `key: value` / `"key": "value"` / `key=value` pair whose key is
 * secret-shaped (see {@link isSecretKey}).
 */
export function scrubSecrets(text: string, values: string[]): string {
  let out = text;
  for (const v of [...values].sort((a, b) => b.length - a.length)) {
    if (!v) continue;
    out = out.replaceAll(v, "***REDACTED***");
    const escaped = JSON.stringify(v).slice(1, -1);
    if (escaped !== v) out = out.replaceAll(escaped, "***REDACTED***");
  }
  const re =
    /((?:\\?")?)([A-Za-z][A-Za-z0-9_-]*)((?:\\?")?\s*[:=]\s*)("(?:[^"\\]|\\.)*"|\\"(?:[^"\\]|\\[^"])*\\"|\{[^}]*\}|[^\s,}\]]+)/g;
  return out.replace(
    re,
    (m, q1: string, key: string, sep: string) =>
      isSecretKey(key) ? `${q1}${key}${sep}"***REDACTED***"` : m,
  );
}

/**
 * Synchronous deep scrub for error payloads: secret keys' values and
 * custom-config variable values become `***REDACTED***`, and every string is
 * run through {@link scrubSecrets}, so secrets embedded in a message string
 * are caught before JSON escaping.
 */
function scrubDeep(data: unknown, values: string[]): unknown {
  if (typeof data === "string") return scrubSecrets(data, values);
  if (Array.isArray(data)) return data.map((x) => scrubDeep(x, values));
  if (!data || typeof data !== "object") return data;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data as Record<string, unknown>)) {
    if (isSecretKey(k)) out[k] = "***REDACTED***";
    else if (isVariableList(k, v)) {
      out[k] = v.map((item) => {
        const o = scrubDeep(item, values) as Record<string, unknown>;
        if ("value" in item) o.value = "***REDACTED***";
        return o;
      });
    } else out[k] = scrubDeep(v, values);
  }
  return out;
}

/** Presence + fingerprint marker that stands in for a secret value. */
async function secretMarker(v: unknown): Promise<Record<string, unknown>> {
  return v === undefined || v === null || v === ""
    ? { present: false }
    : { present: true, fingerprint: await secretFingerprint(secretText(v)) };
}

/**
 * Return a deep copy of any ZEDCloud payload with the value of every
 * secret-shaped key (see {@link isSecretKey}) and every custom-config
 * variable value replaced by `{ present, fingerprint }`, where the
 * fingerprint is the first 12 hex characters of its SHA-256. Strings holding
 * JSON are parsed, redacted, and re-serialised. Public material such as
 * `onboarding.pemCert` is kept.
 */
export async function redactSecrets(data: unknown): Promise<unknown> {
  if (typeof data === "string") {
    const inner = jsonInString(data);
    return inner === undefined
      ? data
      : JSON.stringify(await redactSecrets(inner));
  }
  if (Array.isArray(data)) {
    return await Promise.all(data.map((x) => redactSecrets(x)));
  }
  if (!data || typeof data !== "object") return data;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data as Record<string, unknown>)) {
    if (isSecretKey(k)) {
      out[k] = await secretMarker(v);
    } else if (isVariableList(k, v)) {
      out[k] = await Promise.all(v.map(async (item) => {
        const o = await redactSecrets(item) as Record<string, unknown>;
        if ("value" in item) o.value = await secretMarker(item.value);
        return o;
      }));
    } else {
      out[k] = await redactSecrets(v);
    }
  }
  return out;
}

/**
 * Redact a device configuration before it is written: `obkey`, `token`,
 * `onboarding.pemKey`, and every other secret-shaped key become presence +
 * fingerprint markers. Never send the result back to the controller.
 */
export async function redactDeviceConfig(data: unknown): Promise<unknown> {
  return await redactSecrets(data);
}

/**
 * Non-reversible descriptor for a token, safe to persist. Swamp resources are
 * written to the datastore in the clear, so a minted session token must never
 * be written into one — only enough to confirm which token is in play.
 */
export function tokenFingerprint(token: string): {
  length: number;
  suffix: string;
} {
  return { length: token.length, suffix: token.slice(-4) };
}

/**
 * Perform the two-step ZEDCloud token exchange and return the session token
 * with its expiry. Step 1 authenticates with username/password; step 2 trades
 * the resulting long-lived authentication token for a session token scoped to
 * the caller's enterprise.
 *
 * The caller is responsible for never persisting the returned `token` — see
 * `tokenFingerprint`.
 */
export async function mintSession(
  g: ZededaGlobalArgs,
  expiresSeconds?: number,
): Promise<{
  token: string;
  expiresAt: string;
  enterpriseId: string;
  userName: string;
}> {
  if (!g.username || !g.password) {
    throw new Error(
      "mintSessionToken needs globalArguments.username and .password (vault-resolved)",
    );
  }
  const login = await apiFetch(g, "POST", "/v1/login", {
    anonymous: true,
    body: {
      usernameAtRealm: g.username,
      password: g.password,
      verboseDetailedUser: true,
      verboseEnterprise: true,
    },
  });
  const l = (login.data ?? {}) as Record<string, unknown>;
  const authToken = (l.token as { base64?: string } | undefined)?.base64;
  const enterpriseId = (l.detailedUser as { enterpriseId?: string } | undefined)
    ?.enterpriseId;
  const defaultExpiry =
    (l.enterprise as { apiTokenExpiryInSeconds?: number } | undefined)
      ?.apiTokenExpiryInSeconds;
  if (!authToken || !enterpriseId) {
    throw new Error(
      "Login succeeded but returned no token.base64 / detailedUser.enterpriseId — check credentials and realm",
    );
  }
  let session: { status: number; data: unknown };
  try {
    session = await apiFetch(g, "POST", "/v1/sessions/token/self", {
      token: authToken,
      body: {
        enterpriseId,
        expires: expiresSeconds || defaultExpiry || 7776000,
      },
    });
  } finally {
    // The step-1 authentication token is long-lived and only needed for the
    // exchange; end it so every mint does not leave one live server-side.
    // Best effort: a failed logout must not fail the mint.
    try {
      await apiFetch(g, "POST", "/v1/logout", { token: authToken, body: {} });
    } catch {
      // ignored by design
    }
  }
  const s = (session.data ?? {}) as Record<string, unknown>;
  // Response shape verified against a live controller (2026-07-30): this
  // endpoint echoes the same envelope as /v1/login — `token.base64` plus
  // `token.expires`. Both of ZEDEDA's references disagree with the live API
  // and with each other: the published example shows `apiToken.base64`, the
  // generated swagger models a flat `token` string. All three are accepted so
  // a controller upgrade toward either documented form keeps working.
  const tokObj = s.token as { base64?: string; expires?: string } | undefined;
  const apiTok = s.apiToken as
    | { base64?: string; expiresAt?: string }
    | undefined;
  const token = tokObj?.base64 ?? apiTok?.base64 ??
    (typeof s.token === "string" ? s.token : "");
  if (!token) {
    throw new Error(
      `Session token exchange returned no token value (response keys: ${
        Object.keys(s).join(", ")
      })`,
    );
  }
  const detailed = s.detailedUser as { username?: string } | undefined;
  return {
    token,
    expiresAt: String(
      tokObj?.expires ?? apiTok?.expiresAt ?? s.expiresAt ?? "",
    ),
    enterpriseId,
    userName: String(detailed?.username ?? s.userName ?? g.username),
  };
}

/** Reference returned by `writeResource`, returned from a method's execute. */
export interface DataHandle {
  name: string;
}

/** Minimal shape of the swamp method context used by this model. */
export interface MethodContext {
  globalArgs: ZededaGlobalArgs;
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<DataHandle>;
}

/**
 * Resolve an edge node to its ZEDCloud id. Callers may address a node by id,
 * by name, or by hardware serial number, and everything downstream of the
 * lookup needs the id — so this is the single place that translation happens.
 */
export async function resolveNodeId(
  g: ZededaGlobalArgs,
  ref: { id?: string; name?: string; serialNo?: string },
): Promise<string> {
  if (ref.id) return ref.id;
  const path = ref.name
    ? `/v1/devices/name/${encodeURIComponent(ref.name)}`
    : ref.serialNo
    ? `/v1/devices/serial/${encodeURIComponent(ref.serialNo)}`
    : null;
  if (!path) {
    throw new Error("Provide one of: id, name, or serialNo to identify a node");
  }
  const { data } = await apiFetch(g, "GET", path);
  const id = (data as { id?: string } | null)?.id;
  if (!id) {
    throw new Error(
      `No edge node found for ${
        ref.name ? `name ${ref.name}` : `serial ${ref.serialNo}`
      }`,
    );
  }
  return id;
}

/**
 * Resolve an application instance reference to its id. The snapshot,
 * opaque-status and flow-log id routes only exist by id in the swagger, so a
 * name is looked up once through `/v1/apps/instances/name/{name}`.
 */
export async function resolveAppInstanceId(
  g: ZededaGlobalArgs,
  ref: { id?: string; name?: string },
): Promise<string> {
  if (ref.id) return ref.id;
  if (!ref.name) {
    throw new Error("Provide one of: id or name to identify an app instance");
  }
  const { data } = await apiFetch(
    g,
    "GET",
    `/v1/apps/instances/name/${encodeURIComponent(ref.name)}`,
  );
  const id = (data as { id?: string } | null)?.id;
  if (!id) throw new Error(`No app instance found for name ${ref.name}`);
  return id;
}

/**
 * Decode a protobuf `bytes` field as ZEDCloud serializes it (standard
 * base64). Returns the UTF-8 text, plus the parsed JSON when the text is JSON.
 * Undecodable input yields nulls rather than throwing, so the raw payload is
 * still written.
 */
export function decodeOpaque(
  b64: unknown,
): { text: string | null; json: unknown; bytes: number } {
  if (typeof b64 !== "string" || b64 === "") {
    return { text: null, json: null, bytes: 0 };
  }
  let bin: Uint8Array;
  try {
    bin = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  } catch {
    return { text: null, json: null, bytes: 0 };
  }
  let text: string | null = null;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bin);
  } catch {
    return { text: null, json: null, bytes: bin.length };
  }
  let json: unknown = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { text, json, bytes: bin.length };
}

/**
 * Instance name for anything written about one target: `<prefix>-<target>`,
 * with every run of characters outside `[A-Za-z0-9._]` in the target
 * collapsed to one dash and the whole name capped at 120
 * characters. Every per-target write goes through this so the same object
 * always lands on one instance name and two targets never share one.
 */
export function instanceName(prefix: string, target: string): string {
  const slug = target.replace(/[^A-Za-z0-9._]+/g, "-").replace(
    /^-+|-+$/g,
    "",
  );
  return (slug ? `${prefix}-${slug}` : prefix).slice(0, 120);
}

/**
 * Write a list result and return its handle. Accepts a {@link PagedList} (or
 * a raw single-page response). `failed` / `error` mark a list that could not
 * be read, so consumers can tell a failure from an empty result.
 */
export async function collect(
  context: MethodContext,
  kind: string,
  instance: string,
  list: PagedList | unknown,
  failure?: string,
): Promise<DataHandle> {
  const page = isPagedList(list) ? list : singlePage(list);
  const handle = await context.writeResource("collection", instance, {
    zedcloudUrl: context.globalArgs.zedcloudUrl,
    kind,
    count: page.items.length,
    // Lists carry the same secrets as single reads (app custom-config
    // variable values, device onboarding keys), so they are redacted too.
    items: await redactSecrets(page.items),
    next: page.next,
    pages: page.pages,
    truncated: page.truncated,
    failed: failure !== undefined,
    error: failure ?? "",
    capturedAt: new Date().toISOString(),
  });
  if (failure !== undefined) {
    context.logger.info("WARNING: {kind} could not be read: {err}", {
      kind,
      err: failure,
    });
  } else {
    context.logger.info(
      "{kind}: {n} item(s) over {pages} page(s){more}",
      {
        kind,
        n: page.items.length,
        pages: page.pages,
        more: page.truncated ? " — WARNING: truncated, more pages exist" : "",
      },
    );
  }
  return handle;
}

/** Type guard for {@link PagedList}. */
function isPagedList(v: unknown): v is PagedList {
  return !!v && typeof v === "object" &&
    Array.isArray((v as PagedList).items) &&
    typeof (v as PagedList).truncated === "boolean";
}

/** Write a single-object detail result and return its handle. */
export async function detail(
  context: MethodContext,
  kind: string,
  id: string,
  data: unknown,
): Promise<DataHandle> {
  return await context.writeResource("detail", instanceName(kind, id), {
    zedcloudUrl: context.globalArgs.zedcloudUrl,
    kind,
    id,
    data: await redactSecrets(data),
    capturedAt: new Date().toISOString(),
  });
}

/**
 * Write a create/update/delete/transition result and return its handle. The
 * instance name is `<action>-<target>` (see {@link instanceName}), so per-node
 * or per-object results never overwrite one another.
 */
export async function mutate(
  context: MethodContext,
  action: string,
  target: string,
  status: number,
  data: unknown,
): Promise<DataHandle> {
  const handle = await context.writeResource(
    "mutationResult",
    instanceName(action, target),
    {
      zedcloudUrl: context.globalArgs.zedcloudUrl,
      action,
      target,
      status,
      data,
      appliedAt: new Date().toISOString(),
    },
  );
  context.logger.info("{action} {target} -> {status}", {
    action,
    target,
    status,
  });
  return handle;
}
