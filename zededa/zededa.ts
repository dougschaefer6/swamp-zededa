import { z } from "npm:zod@4.3.6";
import {
  apiFetch,
  APP_ACTIONS,
  checkZsrv,
  collect,
  type DataHandle,
  decodeOpaque,
  detail,
  fetchPages,
  instanceName,
  INVENTORY_KINDS,
  type MethodContext,
  METRIC_TYPES,
  mintSession,
  mutate,
  NODE_ACTIONS,
  pickList,
  redactDeviceConfig,
  redactSecrets,
  resolveAppInstanceId,
  resolveNodeId,
  resolveToken,
  revokeSession,
  scrubSecrets,
  secretFingerprint,
  secretText,
  tokenFingerprint,
  ZedcloudApiError,
  ZededaGlobalArgsSchema,
} from "./_client.ts";

/**
 * `@dougschaefer/zededa` model — manages a ZEDEDA Cloud (ZEDCloud) tenant and
 * the EVE-OS edge nodes it controls, over the ZEDCloud REST API.
 *
 * EVE-OS is the LF Edge bare-metal hypervisor ZEDEDA contributed; ZEDCloud is
 * the commercial controller. Nodes hold no inbound ports — they dial out to
 * the controller and pull declarative desired state — so ZEDCloud is the only
 * place edge state can be read or changed, which makes it the right seam for
 * a swamp model.
 *
 * Read methods cover the whole object graph: `getStatus` for controller and
 * tenant health, `inventory` for a single fan-out sweep of every object kind,
 * `listNodes` / `getNode` / `getNodeStatus` for edge nodes, `fleetHealth` for
 * one-shot status across every node, `listAppInstances` /
 * `getAppInstanceStatus` / `getAppInstanceLogs` for workloads, and
 * `getNodeEvents` / `getNodeMetrics` for the time-series and event streams.
 * Per-node diagnostics add `getNodeAttestation` (PCR measured-boot evidence),
 * `getNodeEdgeviewStatus`, and `getNodeRawMetrics`; per-workload diagnostics
 * add `listAppInstanceSnapshots`, `getAppInstanceFlowlog` (top talkers or
 * flow classification), `getAppInstanceEvents`, `getAppInstanceMetrics`, and
 * `getAppInstanceOpaqueStatus`, which decodes the base64 patch-envelope
 * status.
 *
 * Lifecycle methods cover zero-touch onboarding — `createNode`,
 * `getNodeOnboarding`, and `createSingleUseImage`, which mints an EVE-OS
 * installer already bound to one node so hardware can be shipped rather than
 * trucked to — plus `setNodeState` (activate / deactivate / reboot /
 * preparePowerOff / offboard), `setEdgeview` for the dial-out remote-access
 * session, and `upgradeNodeBaseOs` for EVE-OS version campaigns.
 * Node and workload state changes, deletes, and passthrough writes default
 * to `dryRun: true` and only record the request they would send; the
 * destructive variants (offboard, deactivate, purge, force upgrade, every
 * delete, debug enable) also need `confirm: true`. Creates run live and adopt
 * the existing object on a 409. Application
 * lifecycle runs through `createAppInstance`, `setAppInstanceState`, and
 * `deleteAppInstance`; `createNetworkInstance` builds the node-local networks
 * those instances attach to. `createDatastore` registers the bucket, container,
 * or registry images are pulled from, and `createImage` declares one artifact
 * within it — ZEDCloud never discovers datastore contents on its own, so every
 * blob or registry tag has to be declared before an app can reference it.
 * `deleteNode`, `deleteNetworkInstance`, `deleteDatastore`, and `deleteImage`
 * remove them. `updateNode` changes a node's descriptive fields (name, title,
 * description, tags, assetId, deploymentTag, interface tags); other
 * full-config updates go through `apiRequest`.
 * `apiRequest` is a generic authenticated passthrough for the long tail of the
 * API.
 *
 * Authentication is a session token, not a permanent key — ZEDCloud issues it
 * via a two-step login exchange and expires it (90 days by default), so
 * `getSession` checks validity and `mintSessionToken` handles rotation.
 *
 * Connection facts and credentials live in `globalArguments` so one model
 * definition is one ZEDCloud tenant and secrets resolve from vault.
 */

/** Node addressing shared by the per-node read and action methods. */
const nodeRefArgs = z.object({
  id: z.string().default("").describe("Node id"),
  name: z.string().default("").describe("Node name"),
  serialNo: z.string().default("").describe("Hardware serial number"),
});

/** Parsed form of {@link nodeRefArgs}. */
type NodeRef = { id: string; name: string; serialNo: string };

/** App-instance addressing shared by the app-instance diagnostic reads. */
const appRefArgs = z.object({
  id: z.string().default("").describe("App instance id"),
  name: z.string().default("").describe("App instance name"),
});

/** Parsed form of {@link appRefArgs}. */
type AppRef = { id: string; name: string };

/**
 * Resolve a node reference, GET one sub-path under `/v1/devices/id/{id}/`,
 * and write the response verbatim as a `detail` resource. The node swagger is
 * known to disagree with live response shapes, so nothing is reshaped.
 */
async function nodeRead(
  context: MethodContext,
  ref: NodeRef,
  subPath: string,
  kind: string,
): Promise<DataHandle> {
  const g = context.globalArgs;
  const id = await resolveNodeId(g, {
    id: ref.id || undefined,
    name: ref.name || undefined,
    serialNo: ref.serialNo || undefined,
  });
  context.logger.info("Fetching {kind} for node {id}", { kind, id });
  const { data } = await apiFetch(g, "GET", `/v1/devices/id/${id}/${subPath}`);
  return await detail(context, kind, id, data);
}

/**
 * Refuse a live destructive call that lacks `confirm: true`. Runs before any
 * request is sent, so a refused call touches nothing. Dry runs never need
 * confirm — they only record the request.
 */
function requireConfirm(
  method: string,
  opts: { needed: boolean; dryRun: boolean; confirm: boolean; why: string },
): void {
  if (opts.needed && !opts.dryRun && !opts.confirm) {
    throw new Error(
      `${method}: ${opts.why} — pass confirm=true (with dryRun=false) to apply it`,
    );
  }
}

/**
 * Paths whose responses are credentials (login and session tokens, the
 * EdgeView client script, the single-use installer link). `apiRequest`
 * refuses them; the dedicated methods route those values to vault.
 */
const SECRET_PATHS =
  /\/(login|logout)(\/|$)|\/sessions\/(token|refresh)|\/edgeview\/clientscript|\/suimage\/link/i;

/**
 * Validate an `apiRequest` path and return it as the controller will see it.
 * Rejects anything the URL parser would rewrite — `.` or `..` segments,
 * percent-encoded dots, slashes, or backslashes, a query string or fragment
 * (use the `query` argument), backslashes — and anything that would resolve
 * outside `/api/v1/` or `/api/v2/`, so the credential-path guard always sees
 * the real target.
 */
export function canonicalApiPath(path: string): string {
  if (!/^\/v[12]\//.test(path)) {
    throw new Error(
      `apiRequest: path must be API-relative and start with /v1/ or /v2/ (got ${path})`,
    );
  }
  if (/[?#;\\]/.test(path) || /%(2e|2f|5c|3b)/i.test(path)) {
    throw new Error(
      `apiRequest: path may not contain ?, #, ;, backslashes, or encoded dots, slashes, or semicolons (got ${path}); pass query parameters in query`,
    );
  }
  if (path.split("/").some((seg) => seg === "." || seg === "..")) {
    throw new Error(
      `apiRequest: path may not contain . or .. segments (got ${path})`,
    );
  }
  const resolved = new URL(`https://controller.invalid/api${path}`).pathname;
  if (resolved !== `/api${path}` || !/^\/api\/v[12]\//.test(resolved)) {
    throw new Error(
      `apiRequest: path resolves to ${resolved}, not the path given (${path})`,
    );
  }
  return decodeURIComponent(resolved.slice("/api".length));
}

/**
 * Keys that object parsing drops or treats as prototype access. A tags map
 * containing one is rejected rather than silently shrunk, because a shrunk
 * map would be written back as the node's whole tag set.
 */
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/** Reject raw input whose own keys include a {@link FORBIDDEN_KEYS} name. */
function noForbiddenKeys<T extends z.ZodType>(schema: T) {
  return z.preprocess((v, ctx) => {
    if (v && typeof v === "object" && !Array.isArray(v)) {
      const bad = Object.keys(v).filter((k) => FORBIDDEN_KEYS.has(k));
      if (bad.length) {
        ctx.addIssue({
          code: "custom",
          message: `key(s) ${bad.join(", ")} are not allowed`,
        });
      }
    }
    return v;
  }, schema);
}

/** A string-to-string tag map that refuses prototype-named keys. */
const safeTagMap = noForbiddenKeys(z.record(z.string(), z.string()));

/** Argument shared by every gated write: dry run unless told otherwise. */
const dryRunArg = z.boolean().default(true).describe(
  "Default true: resolve the target and record the request without sending it; pass false to apply",
);

/** Argument shared by the destructive gated writes. */
const confirmArg = z.boolean().default(false).describe(
  "Must be true, together with dryRun=false, for the destructive variants of this call",
);

/**
 * Run (or, with `dryRun`, only describe) one write against ZEDCloud. A dry
 * run writes the exact request it would have sent as a `mutationResult`
 * (instance `<action>-dryrun-<target>`) with status 0 and `data.dryRun:
 * true`, so a workflow can review it before a second, live call. A live
 * DELETE that finds the object already gone (404) is recorded as success with
 * `data.alreadyAbsent: true`, so cleanup is idempotent.
 */
async function gatedRequest(
  context: MethodContext,
  opts: {
    action: string;
    target: string;
    method?: "PUT" | "POST" | "DELETE";
    path: string;
    body?: unknown;
    /** false: record only the body's field names (it may carry secrets). */
    recordBody?: boolean;
    dryRun: boolean;
    extra?: Record<string, unknown>;
  },
): Promise<DataHandle> {
  const method = opts.method ?? "PUT";
  const request = {
    method,
    path: opts.path,
    body:
      opts.recordBody === false && opts.body && typeof opts.body === "object"
        ? { omitted: true, fields: Object.keys(opts.body as object) }
        : opts.body ?? null,
  };
  if (opts.dryRun) {
    context.logger.info(
      "DRY RUN {action} on {target}: would {method} {path} — rerun with dryRun=false to apply",
      { action: opts.action, target: opts.target, method, path: opts.path },
    );
    // Distinct instance name so a dry run never shadows the last live result.
    return await mutate(context, `${opts.action}-dryrun`, opts.target, 0, {
      dryRun: true,
      request,
      ...opts.extra,
    });
  }
  context.logger.info("{action} on {target}: sending {method} {path}", {
    action: opts.action,
    target: opts.target,
    method,
    path: opts.path,
  });
  try {
    const { status, data } = await apiFetch(
      context.globalArgs,
      method,
      opts.path,
      opts.body === undefined ? {} : { body: opts.body },
    );
    checkZsrv(method, opts.path, status, data, opts.body);
    return await mutate(context, opts.action, opts.target, status, {
      dryRun: false,
      request,
      result: await redactSecrets(data),
      ...opts.extra,
    });
  } catch (err) {
    if (
      method === "DELETE" && err instanceof ZedcloudApiError &&
      err.status === 404
    ) {
      context.logger.info("{action} on {target}: already absent (404)", {
        action: opts.action,
        target: opts.target,
      });
      return await mutate(context, opts.action, opts.target, 404, {
        dryRun: false,
        request,
        alreadyAbsent: true,
        ...opts.extra,
      });
    }
    throw err;
  }
}

/**
 * POST a create body. A 409 "already exists" is treated as success: the
 * existing object is read back by name and recorded with `alreadyExisted:
 * true`, so re-running a create is idempotent. `sanitize` strips anything
 * that must not be written (credentials) from whichever object is recorded.
 */
async function createOrAdopt(
  context: MethodContext,
  opts: {
    action: string;
    name: string;
    path: string;
    byNamePath: string;
    body: unknown;
    sanitize?: (d: unknown) => unknown | Promise<unknown>;
  },
): Promise<DataHandle> {
  const g = context.globalArgs;
  // Every create response is redacted; `sanitize` may strip more first.
  const clean = async (d: unknown) =>
    await redactSecrets(opts.sanitize ? await opts.sanitize(d) : d);
  context.logger.info("{action} {name}: sending POST {path}", {
    action: opts.action,
    name: opts.name,
    path: opts.path,
  });
  try {
    const { status, data } = await apiFetch(g, "POST", opts.path, {
      body: opts.body,
    });
    checkZsrv("POST", opts.path, status, data, opts.body);
    return await mutate(
      context,
      opts.action,
      opts.name,
      status,
      await clean(data),
    );
  } catch (err) {
    if (!(err instanceof ZedcloudApiError) || err.status !== 409) throw err;
    const existing = await apiFetch(
      g,
      "GET",
      `${opts.byNamePath}/${encodeURIComponent(opts.name)}`,
    );
    context.logger.info("{action} {name}: already exists (409), adopted", {
      action: opts.action,
      name: opts.name,
    });
    return await mutate(context, opts.action, opts.name, 409, {
      alreadyExisted: true,
      existing: await clean(existing.data),
    });
  }
}

/**
 * Write a secret the caller genuinely needs (an EdgeView client script, an
 * installer download link, a minted session token) to the `credential`
 * resource. Its `value` field is sensitive, so swamp stores it in the
 * `zededa` vault and persists only a vault reference; the clear-text record
 * carries presence and a fingerprint. Returns the fingerprint for the
 * mutation record.
 */
async function writeCredential(
  context: MethodContext,
  kind: string,
  target: string,
  value: unknown,
  extra: { expiresAt?: string | null } = {},
): Promise<{ handle: DataHandle; fingerprint: string }> {
  const text = secretText(value);
  const fingerprint = await secretFingerprint(text);
  const handle = await context.writeResource(
    "credential",
    instanceName(kind, target),
    {
      zedcloudUrl: context.globalArgs.zedcloudUrl,
      kind,
      target,
      fingerprint,
      length: text.length,
      expiresAt: extra.expiresAt ?? null,
      value: text,
      capturedAt: new Date().toISOString(),
    },
  );
  return { handle, fingerprint };
}

/**
 * Resolve a node reference and fetch its current configuration. Action
 * results carry the node's name and serial from it, and publish/unpublish
 * send it back as the request body the swagger requires.
 */
async function nodeIdentity(
  context: MethodContext,
  ref: NodeRef,
  opts: { fullConfig?: boolean } = {},
): Promise<{ id: string; config: Record<string, unknown> }> {
  const g = context.globalArgs;
  const id = await resolveNodeId(g, {
    id: ref.id || undefined,
    name: ref.name || undefined,
    serialNo: ref.serialNo || undefined,
  });
  const { data } = await apiFetch(g, "GET", `/v1/devices/id/${id}`);
  return { id, config: validateNodeConfig(data, id, opts.fullConfig ?? false) };
}

/**
 * Check a device GET before anything is built from it. Always: a JSON object
 * whose `id` is the node asked for. With `fullConfig` — the config is about
 * to be PUT back as the node's entire configuration — also a non-empty
 * `name` and `modelId` and an `interfaces` array, so a partial or bogus read
 * can never wipe a node's identity or uplinks.
 */
export function validateNodeConfig(
  data: unknown,
  id: string,
  fullConfig: boolean,
): Record<string, unknown> {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new Error(
      `Node ${id}: controller returned no device configuration object`,
    );
  }
  const c = data as Record<string, unknown>;
  if (c.id !== id) {
    throw new Error(
      `Node ${id}: controller returned config for id ${
        String(c.id ?? "(none)")
      }`,
    );
  }
  if (fullConfig) {
    const missing = [
      typeof c.name === "string" && c.name ? null : "name",
      typeof c.modelId === "string" && c.modelId ? null : "modelId",
      Array.isArray(c.interfaces) ? null : "interfaces",
    ].filter((x) => x);
    if (missing.length) {
      throw new Error(
        `Node ${id}: device config is incomplete (missing ${
          missing.join(", ")
        }); refusing to send it back as the full configuration`,
      );
    }
  }
  return c;
}

/**
 * Refuse a base-image change on an edge-node-cluster member, as the official
 * terraform provider does: cluster members take their EVE-OS from the
 * cluster, and a per-node publish/apply fights it.
 */
function rejectClusterMember(
  method: string,
  id: string,
  config: Record<string, unknown>,
): void {
  const cluster = config.edgeNodeCluster as { id?: unknown } | undefined;
  if (cluster && typeof cluster === "object" && cluster.id) {
    throw new Error(
      `${method}: node ${id} is a member of edge node cluster ${
        String(cluster.id)
      }; manage its base image through the cluster`,
    );
  }
}

/**
 * ZEDEDA ZEDCloud behavior for EVE-OS edge nodes and their app instances.
 *
 * Read methods cover session status, enterprise inventory, node detail,
 * status, events, metrics, attestation and EdgeView state, plus app-instance
 * status, logs, snapshots, flow logs, events and metrics. Write methods
 * cover node onboarding, update, delete, admin state, EdgeView, base OS
 * upgrades, publish state and debug; single-use images; app-instance deploy,
 * control and delete; network-instance, datastore and image create and
 * delete; session-token minting into the vault; and an authenticated API
 * passthrough. Methods that change or remove existing objects take `dryRun`
 * and, where irreversible, `confirm`; create methods do not. Global
 * arguments carry the ZEDCloud URL, a request timeout, and either a session
 * token or a username and password used to mint one.
 */
export const model = {
  type: "@dougschaefer/zededa",
  version: "2026.12.14.2",
  globalArguments: ZededaGlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.12.14.1",
      description: "globalArguments unchanged. " +
        "Adds node diagnostics, app-instance diagnostics (new appInstanceMetrics resource), deleteNode/deleteNetworkInstance/deleteDatastore/deleteImage, and a credential resource (vault zededa) holding the EdgeView client script, single-use installer link, and minted session token. " +
        "BREAKING for CEL readers: sessionInfo.tokenSuffix is renamed fingerprint, sessionInfo.expiresAt is null when unknown, and sessionInfo gains autoMinted; " +
        "mutationResult instance names are now <action>-<target> (dry runs <action>-dryrun-<target>) and apiResult names <METHOD>-<path-slug>; " +
        "collection gains pages/truncated/failed/error and inventory records a failed kind with failed=true instead of an empty count 0; " +
        "getAppInstanceStatus always keys by id; " +
        "getNode/getNodeOnboarding redact obkey, token and onboarding.pemKey. " +
        "Safety: setNodeState, setEdgeview, upgradeNodeBaseOs, setAppInstanceState, deleteAppInstance and apiRequest writes now default to dryRun=true; " +
        "offboard, deactivate (node and app), unpublish, purge, delete, forceUpgrade, EdgeView enable, updateNode and every live apiRequest write also need confirm=true; apiRequest refuses credential paths and stores redacted bodies and responses; a 2xx ZsrvResponse with a failure code now raises. New updateNode. " +
        "upgradeNodeBaseOs now sends the full device config (update, publish, apply). " +
        "mintSessionToken defaults to the tenant expiry and stores the token in vault.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.2",
      description:
        "License metadata only. No change to globalArguments, methods or resource data.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    status: {
      description: "Controller version and tenant (enterprise) identity",
      schema: z.object({
        zedcloudUrl: z.string(),
        controllerVersion: z.string(),
        enterpriseId: z.string(),
        enterpriseName: z.string(),
        nodeCount: z.number(),
        appInstanceCount: z.number(),
        projectCount: z.number(),
        raw: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "1d",
      garbageCollection: 5,
    },
    collection: {
      description:
        "A list of ZEDCloud objects of one kind (nodes, apps, app instances, images, datastores, volumes, networks, network instances, projects, hardware models, brands)",
      schema: z.object({
        zedcloudUrl: z.string(),
        kind: z.string(),
        count: z.number(),
        items: z.array(z.unknown()),
        next: z.unknown(),
        pages: z.number(),
        truncated: z.boolean(),
        failed: z.boolean(),
        error: z.string(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
    detail: {
      description:
        "Single-object drill-down (node config, node status, app instance status, onboarding record, single-use image)",
      schema: z.object({
        zedcloudUrl: z.string(),
        kind: z.string(),
        id: z.string(),
        data: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    fleetHealth: {
      description:
        "Fleet-wide edge node health: per-node run state, connectivity, and EVE-OS version, with a rollup",
      schema: z.object({
        zedcloudUrl: z.string(),
        nodeCount: z.number(),
        online: z.number(),
        offline: z.number(),
        unknown: z.number(),
        truncated: z.boolean(),
        eveVersions: z.record(z.string(), z.number()),
        nodes: z.array(z.object({
          id: z.string(),
          name: z.string(),
          serialNo: z.string(),
          projectId: z.string(),
          adminState: z.string(),
          runState: z.string(),
          eveVersion: z.string(),
          lastSeen: z.string(),
          error: z.string(),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 20,
    },
    metrics: {
      description: "A time-series metric window for one edge node",
      schema: z.object({
        zedcloudUrl: z.string(),
        nodeId: z.string(),
        metricType: z.string(),
        count: z.number(),
        series: z.array(z.unknown()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    appInstanceMetrics: {
      description: "A time-series metric window for one application instance",
      schema: z.object({
        zedcloudUrl: z.string(),
        appInstanceId: z.string(),
        metricType: z.string(),
        count: z.number(),
        series: z.array(z.unknown()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    mutationResult: {
      description:
        "Result of a create, update, delete, or lifecycle transition against ZEDCloud",
      schema: z.object({
        zedcloudUrl: z.string(),
        action: z.string(),
        target: z.string(),
        status: z.number(),
        data: z.unknown(),
        appliedAt: z.iso.datetime(),
      }),
      lifetime: "90d",
      garbageCollection: 20,
    },
    sessionInfo: {
      description:
        "Session/token metadata — expiry, enterprise, and a token fingerprint. Deliberately carries no token value.",
      schema: z.object({
        zedcloudUrl: z.string(),
        enterpriseId: z.string(),
        userName: z.string(),
        // null when the controller does not report it: /v1/sessions/self
        // returns the user and policies but no expiry.
        expiresAt: z.string().nullable(),
        tokenLength: z.number(),
        // Last four characters of the token only — a fingerprint, not a
        // secret. Named so it is not mistaken for a token-bearing field.
        fingerprint: z.string(),
        // true when the session was auto-minted from username/password
        // rather than read from a configured apiToken.
        autoMinted: z.boolean(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "90d",
      garbageCollection: 10,
    },
    credential: {
      description:
        "A secret the caller needs to act on — EdgeView client script, single-use installer download link, or minted session token. The value field is sensitive: swamp stores it in the zededa vault and persists only a vault reference; the record itself carries presence and a SHA-256 fingerprint.",
      schema: z.object({
        zedcloudUrl: z.string(),
        kind: z.string(),
        target: z.string(),
        fingerprint: z.string(),
        length: z.number(),
        expiresAt: z.string().nullable(),
        value: z.string().meta({ sensitive: true }),
        capturedAt: z.iso.datetime(),
      }),
      vaultName: "zededa",
      lifetime: "90d",
      garbageCollection: 5,
    },
    apiResult: {
      description: "Result of a generic authenticated API passthrough call",
      schema: z.object({
        method: z.string(),
        path: z.string(),
        status: z.number(),
        data: z.unknown(),
        requestedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
  },
  methods: {
    getSession: {
      description:
        "Read the current session — who the configured token authenticates as, and which enterprise it is scoped to. Cheapest check that a token is still valid.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("getSession: reading /v1/sessions/self on {url}", {
          url: g.zedcloudUrl,
        });
        const { data } = await apiFetch(g, "GET", "/v1/sessions/self");
        const user = ((data as { user?: Record<string, unknown> } | null)
          ?.user ?? {}) as Record<string, unknown>;
        // With no configured apiToken the request ran on an auto-minted
        // session; describe that token (cached by apiFetch above) instead.
        const autoMinted = !g.apiToken;
        const fp = tokenFingerprint(
          autoMinted ? await resolveToken(g) : g.apiToken,
        );
        const handle = await context.writeResource("sessionInfo", "current", {
          zedcloudUrl: g.zedcloudUrl,
          enterpriseId: String(user.enterpriseId ?? ""),
          userName: String(user.username ?? user.email ?? ""),
          // /v1/sessions/self reports no expiry; null rather than "" so a
          // consumer cannot mistake an unknown expiry for a real value.
          expiresAt: null,
          tokenLength: fp.length,
          fingerprint: fp.suffix,
          autoMinted,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info("Session valid for {user} in enterprise {ent}", {
          user: String(user.username ?? user.email ?? "?"),
          ent: String(user.enterpriseId ?? "?"),
        });
        return { dataHandles: [handle] };
      },
    },

    mintSessionToken: {
      description:
        "Perform the two-step ZEDCloud token exchange (login, then session token) using the vault-resolved username and password, for rotating a configured apiToken. " +
        "The token value is written only to the sensitive credential resource (instance session-token-<username>), which swamp stores in the vault named zededa — create that vault first; " +
        "the method probes the vault before minting and revokes the session (POST /v1/logout) if the final write fails. " +
        "sessionInfo instance minted records expiry, enterprise, and fingerprint. " +
        'Reference the value with data.latest(<model>, "session-token-<username>").attributes.value.',
      arguments: z.object({
        expiresSeconds: z.number().int().min(0).default(0).describe(
          "Requested token lifetime in seconds (minimum 3600). 0, the default, uses the tenant's configured expiry (apiTokenExpiryInSeconds, 90 days out of the box).",
        ),
      }),
      execute: async (
        args: { expiresSeconds: number },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        if (args.expiresSeconds !== 0 && args.expiresSeconds < 3600) {
          throw new Error(
            "mintSessionToken: expiresSeconds must be 0 (tenant default) or at least 3600",
          );
        }
        context.logger.info(
          "mintSessionToken: minting a session for {user} ({lifetime})",
          {
            user: g.username || "?",
            lifetime: args.expiresSeconds
              ? `${args.expiresSeconds}s`
              : "tenant default lifetime",
          },
        );
        // Prove the zededa vault takes a write BEFORE minting: a long-lived
        // token minted and then unstorable would be orphaned server-side.
        // The probe goes to its own instance so a failed mint never replaces
        // the last good rotated token.
        const credTarget = g.username;
        try {
          await writeCredential(
            context,
            "session-token-probe",
            credTarget,
            "pending-mint",
          );
        } catch (err) {
          throw new Error(
            `mintSessionToken: cannot write the credential resource (create a vault named zededa first); nothing was minted: ${
              err instanceof Error ? err.message : String(err)
            }`,
          );
        }
        const s = await mintSession(g, args.expiresSeconds || undefined);
        const fp = tokenFingerprint(s.token);
        let cred: { handle: DataHandle; fingerprint: string };
        try {
          cred = await writeCredential(
            context,
            "session-token",
            credTarget,
            s.token,
            { expiresAt: s.expiresAt || null },
          );
        } catch (err) {
          // The vault took the probe but refused the token: revoke the
          // session so no unrecoverable credential is left live.
          let revoked = false;
          try {
            await revokeSession(g, s.token);
            revoked = true;
          } catch {
            revoked = false;
          }
          context.logger.info(
            "WARNING: mintSessionToken could not store token ending {suffix} ({fingerprint}); revoked={revoked}",
            {
              suffix: fp.suffix,
              fingerprint: await secretFingerprint(s.token),
              revoked,
            },
          );
          throw new Error(
            `mintSessionToken: storing the minted token failed; the session was ${
              revoked
                ? "revoked"
                : "NOT revoked — terminate it in the ZEDCloud console (token ending " +
                  fp.suffix + ")"
            }: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        const handle = await context.writeResource("sessionInfo", "minted", {
          zedcloudUrl: g.zedcloudUrl,
          enterpriseId: s.enterpriseId,
          userName: s.userName,
          expiresAt: s.expiresAt || null,
          tokenLength: fp.length,
          fingerprint: fp.suffix,
          autoMinted: false,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info(
          "Minted session token ending {suffix} for {user}, expires {exp}; value stored in vault zededa via the credential resource",
          {
            suffix: fp.suffix,
            user: s.userName,
            exp: s.expiresAt || "unknown",
          },
        );
        return { dataHandles: [handle, cred.handle] };
      },
    },

    getStatus: {
      description:
        "Report controller version, tenant identity, and top-level object counts. Read-only health check — run this first to prove the API token works.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("getStatus: probing {url}", { url: g.zedcloudUrl });
        const [version, enterprise, nodes, appInsts, projects] = await Promise
          .all([
            apiFetch(g, "GET", "/v1/cloud/version"),
            apiFetch(g, "GET", "/v1/enterprises/self"),
            apiFetch(g, "GET", "/v1/devices", {
              query: { "next.pageSize": 1, summary: true },
            }),
            apiFetch(g, "GET", "/v1/apps/instances", {
              query: { "next.pageSize": 1 },
            }),
            apiFetch(g, "GET", "/v1/projects", {
              query: { "next.pageSize": 1 },
            }),
          ]);
        const ent = (enterprise.data ?? {}) as Record<string, unknown>;
        // ZEDCloud's list cursor carries totalPages but no total-record count,
        // so each probe above asks for pageSize=1 — which makes totalPages the
        // record count. Fall back to the returned row count if it is absent.
        const countOf = (d: unknown): number => {
          const n = (d as { next?: { totalPages?: number } } | null)?.next;
          const rows = (d as { list?: unknown[] } | null)?.list?.length ?? 0;
          return typeof n?.totalPages === "number" && n.totalPages > 0
            ? n.totalPages
            : rows;
        };
        // /v1/cloud/version nests the value as { version: { comp, ver } },
        // verified against controller zedcloud 19.2.29 — not a flat string.
        const verObj =
          (version.data as { version?: { comp?: string; ver?: string } } | null)
            ?.version;
        const handle = await context.writeResource("status", "status", {
          zedcloudUrl: g.zedcloudUrl,
          controllerVersion: verObj?.ver
            ? `${verObj.comp ?? "zedcloud"} ${verObj.ver}`
            : "",
          enterpriseId: String(ent.id ?? ""),
          enterpriseName: String(ent.name ?? ""),
          nodeCount: countOf(nodes.data),
          appInstanceCount: countOf(appInsts.data),
          projectCount: countOf(projects.data),
          raw: { version: version.data, enterprise: ent },
          capturedAt: new Date().toISOString(),
        });
        context.logger.info(
          "ZEDCloud {url} — tenant {tenant}, controller {ver}",
          {
            url: g.zedcloudUrl,
            tenant: String(ent.name ?? "?"),
            ver: verObj?.ver ?? "?",
          },
        );
        return { dataHandles: [handle] };
      },
    },

    inventory: {
      description:
        "Fan-out sweep of the whole tenant: fetches projects, hardware models and brands, edge nodes, edge apps, app instances, images, datastores, volume instances, networks, and network instances in one run, writing one collection per kind.",
      arguments: z.object({
        kinds: z.array(z.enum(
          Object.keys(INVENTORY_KINDS) as [string, ...string[]],
        )).default(Object.keys(INVENTORY_KINDS)).describe(
          "Object kinds to sweep. Defaults to every kind.",
        ),
        pageSize: z.number().int().min(1).max(1000).default(500).describe(
          "Rows requested per page",
        ),
        maxPages: z.number().int().min(1).max(1000).default(50).describe(
          "Upper bound on pages read per kind; a kind with more is written with truncated=true",
        ),
        projectName: z.string().default("").describe(
          "Optional: restrict node/app/network results to one project",
        ),
      }),
      execute: async (
        args: {
          kinds: string[];
          pageSize: number;
          maxPages: number;
          projectName: string;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("inventory: sweeping {n} kind(s)", {
          n: args.kinds.length,
        });
        const results = await Promise.all(args.kinds.map(async (kind) => {
          const path = INVENTORY_KINDS[kind];
          try {
            const list = await fetchPages(g, path, {
              query: { projectName: args.projectName || undefined },
              pageSize: args.pageSize,
              maxPages: args.maxPages,
            });
            return { kind, list, failure: undefined };
          } catch (err) {
            // Recorded on the collection (failed=true, error) so a 401/403/
            // 500 is never mistaken for an empty tenant; collect() logs it at
            // info with a WARNING: prefix.
            return {
              kind,
              list: { items: [], next: null, pages: 0, truncated: false },
              failure: err instanceof Error ? err.message : String(err),
            };
          }
        }));
        const handles: DataHandle[] = [];
        for (const r of results) {
          handles.push(
            await collect(context, r.kind, r.kind, r.list, r.failure),
          );
        }
        const failed = results.filter((r) => r.failure !== undefined);
        if (failed.length) {
          context.logger.info(
            "WARNING: inventory: {n} of {total} kind(s) failed: {kinds}",
            {
              n: failed.length,
              total: results.length,
              kinds: failed.map((r) => r.kind).join(", "),
            },
          );
        }
        return { dataHandles: handles };
      },
    },

    listNodes: {
      description:
        "List edge nodes (ZEDNodes) with optional name, project, cluster, and admin-state filters.",
      arguments: z.object({
        namePattern: z.string().default("").describe(
          "Filter by node name pattern",
        ),
        projectName: z.string().default("").describe("Filter by project name"),
        adminState: z.enum([
          "",
          "ADMIN_STATE_CREATED",
          "ADMIN_STATE_REGISTERED",
          "ADMIN_STATE_ACTIVE",
          "ADMIN_STATE_INACTIVE",
          "ADMIN_STATE_DELETED",
        ]).default("").describe("Filter by admin state"),
        pageSize: z.number().int().min(1).max(1000).default(500).describe(
          "Rows per page",
        ),
        pageNum: z.number().int().min(1).default(1).describe(
          "1-based page to start from",
        ),
        maxPages: z.number().int().min(1).max(1000).default(50).describe(
          "Upper bound on pages read from pageNum on; more sets truncated=true",
        ),
      }),
      execute: async (
        args: {
          namePattern: string;
          projectName: string;
          adminState: string;
          pageSize: number;
          pageNum: number;
          maxPages: number;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("listNodes: listing from page {page}", {
          page: args.pageNum,
        });
        const list = await fetchPages(context.globalArgs, "/v1/devices", {
          query: {
            namePattern: args.namePattern || undefined,
            projectName: args.projectName || undefined,
            adminState: args.adminState || undefined,
          },
          pageSize: args.pageSize,
          maxPages: args.maxPages,
          startPage: args.pageNum,
        });
        return {
          dataHandles: [
            await collect(context, "nodes", `nodes-page-${args.pageNum}`, list),
          ],
        };
      },
    },

    getNode: {
      description:
        "Fetch one edge node's full configuration, addressed by id, name, or hardware serial number.",
      arguments: z.object({
        id: z.string().default("").describe("Node id"),
        name: z.string().default("").describe("Node name"),
        serialNo: z.string().default("").describe("Hardware serial number"),
      }),
      execute: async (
        args: { id: string; name: string; serialNo: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "getNode" });
        const g = context.globalArgs;
        const id = await resolveNodeId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
          serialNo: args.serialNo || undefined,
        });
        context.logger.info("getNode: fetching node {id}", { id });
        const { data } = await apiFetch(g, "GET", `/v1/devices/id/${id}`);
        // The device config carries the onboarding key, single-use claim
        // token, and onboarding private key; keep presence + fingerprint only.
        return {
          dataHandles: [
            await detail(context, "node", id, await redactDeviceConfig(data)),
          ],
        };
      },
    },

    getNodeStatus: {
      description:
        "Fetch one edge node's runtime status and hardware/software info (run state, EVE-OS version, interfaces, storage).",
      arguments: z.object({
        id: z.string().default("").describe("Node id"),
        name: z.string().default("").describe("Node name"),
        serialNo: z.string().default("").describe("Hardware serial number"),
      }),
      execute: async (
        args: { id: string; name: string; serialNo: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "getNodeStatus" });
        const g = context.globalArgs;
        const id = await resolveNodeId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
          serialNo: args.serialNo || undefined,
        });
        context.logger.info("getNodeStatus: reading node {id}", { id });
        const [status, info] = await Promise.all([
          apiFetch(g, "GET", `/v1/devices/id/${id}/status`),
          apiFetch(g, "GET", `/v1/devices/id/${id}/status/info`),
        ]);
        const handle = await detail(context, "nodeStatus", id, {
          status: status.data,
          info: info.data,
        });
        context.logger.info("Node {id} run state: {state}", {
          id,
          state: String(
            (status.data as { runState?: string } | null)?.runState ?? "?",
          ),
        });
        return { dataHandles: [handle] };
      },
    },

    fleetHealth: {
      description:
        "One-shot health sweep across every edge node: queries the node status collection and rolls up online/offline counts and EVE-OS version distribution. Use this instead of looping getNodeStatus.",
      arguments: z.object({
        projectName: z.string().default("").describe(
          "Optional: restrict to one project",
        ),
        pageSize: z.number().int().min(1).max(1000).default(500).describe(
          "Nodes fetched per page",
        ),
        maxPages: z.number().int().min(1).max(1000).default(50).describe(
          "Upper bound on pages read; more sets truncated=true and the counts cover only what was read",
        ),
      }),
      execute: async (
        args: { projectName: string; pageSize: number; maxPages: number },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("fleetHealth: sweeping node status");
        const list = await fetchPages(g, "/v1/devices/status", {
          query: { projectName: args.projectName || undefined },
          pageSize: args.pageSize,
          maxPages: args.maxPages,
        });
        const rows = list.items as Record<string, unknown>[];
        const eveVersions: Record<string, number> = {};
        let online = 0, offline = 0, unknownState = 0;
        const nodes = rows.map((r) => {
          const runState = String(r.runState ?? "");
          if (/ONLINE/i.test(runState)) online++;
          else if (/OFFLINE|DOWN|SUSPECT/i.test(runState)) offline++;
          else unknownState++;
          const ver = String(
            (r.swInfo as { swVersion?: string } | undefined)?.swVersion ??
              r.eveVersion ?? "unknown",
          );
          eveVersions[ver] = (eveVersions[ver] ?? 0) + 1;
          return {
            id: String(r.id ?? ""),
            name: String(r.name ?? ""),
            serialNo: String(r.serialno ?? r.serialNo ?? ""),
            projectId: String(r.projectId ?? ""),
            adminState: String(r.adminState ?? ""),
            runState,
            eveVersion: ver,
            lastSeen: String(r.lastSeen ?? r.lastRebootTime ?? ""),
            error: String(
              (r.runStateErr as { description?: string } | undefined)
                ?.description ?? "",
            ),
          };
        });
        const handle = await context.writeResource("fleetHealth", "fleet", {
          zedcloudUrl: g.zedcloudUrl,
          nodeCount: nodes.length,
          online,
          offline,
          unknown: unknownState,
          truncated: list.truncated,
          eveVersions,
          nodes,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info(
          "Fleet: {total} node(s) — {online} online, {offline} offline, {unknown} unknown",
          { total: nodes.length, online, offline, unknown: unknownState },
        );
        if (list.truncated) {
          context.logger.info(
            "WARNING: fleetHealth stopped at maxPages={max}; counts cover only the nodes read",
            { max: args.maxPages },
          );
        }
        return { dataHandles: [handle] };
      },
    },

    getNodeEvents: {
      description:
        "Fetch the event timeline for one edge node (onboarding, reboots, config pushes, errors).",
      arguments: z.object({
        id: z.string().default("").describe("Node id"),
        name: z.string().default("").describe("Node name"),
        pageSize: z.number().int().min(1).max(1000).default(200).describe(
          "Events per page",
        ),
        maxPages: z.number().int().min(1).max(1000).default(10).describe(
          "Upper bound on pages read; more sets truncated=true",
        ),
      }),
      execute: async (
        args: { id: string; name: string; pageSize: number; maxPages: number },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "getNodeEvents" });
        const g = context.globalArgs;
        const id = await resolveNodeId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        context.logger.info("getNodeEvents: reading events for node {id}", {
          id,
        });
        const list = await fetchPages(g, `/v1/devices/id/${id}/events`, {
          pageSize: args.pageSize,
          maxPages: args.maxPages,
        });
        return {
          dataHandles: [
            await collect(
              context,
              "nodeEvents",
              instanceName("events", id),
              list,
            ),
          ],
        };
      },
    },

    getNodeMetrics: {
      description:
        "Fetch a time-series metric window for one edge node (CPU, memory, network, storage, or event counts).",
      arguments: z.object({
        id: z.string().default("").describe("Node id"),
        name: z.string().default("").describe("Node name"),
        metricType: z.enum(METRIC_TYPES).default("CPU_USAGE").describe(
          "Metric family to fetch",
        ),
        startTime: z.string().default("").describe(
          "RFC3339 window start, e.g. 2026-07-30T00:00:00Z",
        ),
        endTime: z.string().default("").describe("RFC3339 window end"),
      }),
      execute: async (
        args: {
          id: string;
          name: string;
          metricType: string;
          startTime: string;
          endTime: string;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "getNodeMetrics" });
        const g = context.globalArgs;
        const id = await resolveNodeId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        context.logger.info("getNodeMetrics: {metric} for node {id}", {
          metric: args.metricType,
          id,
        });
        const { data } = await apiFetch(
          g,
          "GET",
          `/v1/devices/id/${id}/timeSeries/${args.metricType}`,
          {
            query: {
              startTime: args.startTime || undefined,
              endTime: args.endTime || undefined,
            },
          },
        );
        const series = pickList(data);
        const handle = await context.writeResource(
          "metrics",
          instanceName(id, args.metricType),
          {
            zedcloudUrl: g.zedcloudUrl,
            nodeId: id,
            metricType: args.metricType,
            count: series.length,
            series,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("{metric} for node {id}: {n} point(s)", {
          metric: args.metricType,
          id,
          n: series.length,
        });
        return { dataHandles: [handle] };
      },
    },

    getNodeAttestation: {
      description:
        "Fetch one edge node's PCR attestation record (GET /v1/devices/id/{id}/attestation) — the measured-boot evidence for TPM-backed nodes. Read-only; addressed by id, name, or serial.",
      arguments: nodeRefArgs,
      execute: async (
        args: NodeRef,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "getNodeAttestation",
        });
        return {
          dataHandles: [
            await nodeRead(context, args, "attestation", "nodeAttestation"),
          ],
        };
      },
    },

    getNodeEdgeviewStatus: {
      description:
        "Read the state of a node's EdgeView remote-access session (GET /v1/devices/id/{id}/status/edgeview) without changing it — the read-side counterpart to setEdgeview. Addressed by id, name, or serial.",
      arguments: nodeRefArgs,
      execute: async (
        args: NodeRef,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "getNodeEdgeviewStatus",
        });
        return {
          dataHandles: [
            await nodeRead(
              context,
              args,
              "status/edgeview",
              "nodeEdgeviewStatus",
            ),
          ],
        };
      },
    },

    getNodeRawMetrics: {
      description:
        "Fetch a node's latest raw status metrics snapshot (GET /v1/devices/id/{id}/status/metrics/raw) — a cheaper single-call health read than a timeSeries window. Addressed by id, name, or serial.",
      arguments: nodeRefArgs,
      execute: async (
        args: NodeRef,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "getNodeRawMetrics",
        });
        return {
          dataHandles: [
            await nodeRead(
              context,
              args,
              "status/metrics/raw",
              "nodeRawMetrics",
            ),
          ],
        };
      },
    },

    listAppInstances: {
      description:
        "List application instances (VMs and containers running on edge nodes), optionally filtered by name or project.",
      arguments: z.object({
        namePattern: z.string().default("").describe("Filter by instance name"),
        projectName: z.string().default("").describe("Filter by project name"),
        pageSize: z.number().int().min(1).max(1000).default(500).describe(
          "Rows per page",
        ),
        maxPages: z.number().int().min(1).max(1000).default(50).describe(
          "Upper bound on pages read; more sets truncated=true",
        ),
      }),
      execute: async (
        args: {
          namePattern: string;
          projectName: string;
          pageSize: number;
          maxPages: number;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("listAppInstances: listing app instances");
        const list = await fetchPages(
          context.globalArgs,
          "/v1/apps/instances",
          {
            query: {
              namePattern: args.namePattern || undefined,
              projectName: args.projectName || undefined,
            },
            pageSize: args.pageSize,
            maxPages: args.maxPages,
          },
        );
        return {
          dataHandles: [
            await collect(context, "appInstances", "app-instances", list),
          ],
        };
      },
    },

    getAppInstanceStatus: {
      description:
        "Fetch runtime status for one application instance (run state, resource use, attached networks and volumes).",
      arguments: z.object({
        id: z.string().default("").describe("App instance id"),
        name: z.string().default("").describe("App instance name"),
      }),
      execute: async (
        args: { id: string; name: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "getAppInstanceStatus",
        });
        const g = context.globalArgs;
        // Always key the record by id, so one app instance has exactly one
        // detail instance whether it was addressed by id or by name.
        const id = await resolveAppInstanceId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        context.logger.info("getAppInstanceStatus: reading {id}", { id });
        const { data } = await apiFetch(
          g,
          "GET",
          `/v1/apps/instances/id/${id}/status`,
        );
        context.logger.info("App instance {id} run state: {state}", {
          id,
          state: String(
            (data as { runState?: string } | null)?.runState ?? "?",
          ),
        });
        return {
          dataHandles: [
            await detail(context, "appInstanceStatus", id, data),
          ],
        };
      },
    },

    getAppInstanceLogs: {
      description:
        "Fetch recent console/application logs for one application instance.",
      arguments: z.object({
        id: z.string().describe("App instance id"),
        pageSize: z.number().int().min(1).max(1000).default(200).describe(
          "Log lines per page",
        ),
        maxPages: z.number().int().min(1).max(1000).default(10).describe(
          "Upper bound on pages read; more sets truncated=true",
        ),
      }),
      execute: async (
        args: { id: string; pageSize: number; maxPages: number },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("getAppInstanceLogs: reading logs for {id}", {
          id: args.id,
        });
        const list = await fetchPages(
          context.globalArgs,
          `/v1/apps/instances/id/${encodeURIComponent(args.id)}/logs`,
          { pageSize: args.pageSize, maxPages: args.maxPages },
        );
        return {
          dataHandles: [
            await collect(
              context,
              "appInstanceLogs",
              instanceName("logs", args.id),
              list,
            ),
          ],
        };
      },
    },

    listAppInstanceSnapshots: {
      description:
        "List an application instance's snapshots (GET /v1/apps/instances/id/{id}/snapshots). With snapshotId set, also reads that snapshot's state (GET /v1/apps/instances/snapshot/id/{id}/state). Read-only; snapshot create/delete is deliberately not wrapped.",
      arguments: appRefArgs.extend({
        snapshotId: z.string().default("").describe(
          "Optional snapshot id whose state to read as well",
        ),
      }),
      execute: async (
        args: AppRef & { snapshotId: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "listAppInstanceSnapshots",
        });
        const g = context.globalArgs;
        const id = await resolveAppInstanceId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        context.logger.info("listAppInstanceSnapshots: reading {id}", { id });
        const { data } = await apiFetch(
          g,
          "GET",
          `/v1/apps/instances/id/${id}/snapshots`,
        );
        const handles = [
          await collect(
            context,
            "appInstanceSnapshots",
            instanceName("snapshots", id),
            data,
          ),
        ];
        if (args.snapshotId) {
          const st = await apiFetch(
            g,
            "GET",
            `/v1/apps/instances/snapshot/id/${
              encodeURIComponent(args.snapshotId)
            }/state`,
          );
          handles.push(
            await detail(context, "appSnapshotState", args.snapshotId, st.data),
          );
        }
        return { dataHandles: handles };
      },
    },

    getAppInstanceFlowlog: {
      description:
        "Read an application instance's network flow log: mode toptalkers (GET .../flowlog/toptalkers, ranked by bytes or packets) or classification (GET .../flowlog/classification, per-flow records). The main way to see what a workload on a no-inbound-ports node is talking to.",
      arguments: appRefArgs.extend({
        mode: z.enum(["toptalkers", "classification"]).default("toptalkers")
          .describe("Which flow-log view to read"),
        startTime: z.string().default("").describe("RFC3339 window start"),
        endTime: z.string().default("").describe("RFC3339 window end"),
        metricType: z.enum([
          "FLOW_LOG_METRIC_BYTES",
          "FLOW_LOG_METRIC_PACKETS",
        ]).default("FLOW_LOG_METRIC_BYTES").describe(
          "toptalkers only: rank by bytes or packets",
        ),
        pageSize: z.number().int().min(1).max(1000).default(100).describe(
          "toptalkers only: rows per page",
        ),
      }),
      execute: async (
        args: AppRef & {
          mode: "toptalkers" | "classification";
          startTime: string;
          endTime: string;
          metricType: string;
          pageSize: number;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "getAppInstanceFlowlog",
        });
        const g = context.globalArgs;
        const id = await resolveAppInstanceId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        const query: Record<string, string | number | undefined> = {
          startTime: args.startTime || undefined,
          endTime: args.endTime || undefined,
        };
        context.logger.info("getAppInstanceFlowlog: {mode} for {id}", {
          mode: args.mode,
          id,
        });
        if (args.mode === "toptalkers") {
          query.metricType = args.metricType;
          query["Cursor.pageSize"] = args.pageSize;
        }
        const { data } = await apiFetch(
          g,
          "GET",
          `/v1/apps/instances/id/${id}/flowlog/${args.mode}`,
          { query },
        );
        return {
          dataHandles: [
            await collect(
              context,
              `appFlowlog-${args.mode}`,
              instanceName(`flowlog-${args.mode}`, id),
              data,
            ),
          ],
        };
      },
    },

    getAppInstanceEvents: {
      description:
        "Fetch the event timeline for one application instance (GET /v1/apps/instances/id/{id}/events), optionally windowed by time and filtered by severity.",
      arguments: appRefArgs.extend({
        startTime: z.string().default("").describe("RFC3339 window start"),
        endTime: z.string().default("").describe("RFC3339 window end"),
        severity: z.string().default("").describe(
          "Optional severity filter, passed through verbatim",
        ),
        pageSize: z.number().int().min(1).max(1000).default(200).describe(
          "Events per page",
        ),
        maxPages: z.number().int().min(1).max(1000).default(10).describe(
          "Upper bound on pages read; more sets truncated=true",
        ),
      }),
      execute: async (
        args: AppRef & {
          startTime: string;
          endTime: string;
          severity: string;
          pageSize: number;
          maxPages: number;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "getAppInstanceEvents",
        });
        const g = context.globalArgs;
        const id = await resolveAppInstanceId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        context.logger.info("getAppInstanceEvents: reading {id}", { id });
        const list = await fetchPages(
          g,
          `/v1/apps/instances/id/${id}/events`,
          {
            query: {
              startTime: args.startTime || undefined,
              endTime: args.endTime || undefined,
              severity: args.severity || undefined,
            },
            pageSize: args.pageSize,
            maxPages: args.maxPages,
          },
        );
        return {
          dataHandles: [
            await collect(
              context,
              "appInstanceEvents",
              instanceName("app-events", id),
              list,
            ),
          ],
        };
      },
    },

    getAppInstanceMetrics: {
      description:
        "Fetch a time-series metric window for one application instance (GET /v1/apps/instances/id/{id}/timeSeries/{mType}) — CPU, memory, network, storage, or event counts.",
      arguments: appRefArgs.extend({
        metricType: z.enum(METRIC_TYPES).default("CPU_USAGE").describe(
          "Metric family to fetch",
        ),
        startTime: z.string().default("").describe("RFC3339 window start"),
        endTime: z.string().default("").describe("RFC3339 window end"),
      }),
      execute: async (
        args: AppRef & {
          metricType: string;
          startTime: string;
          endTime: string;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "getAppInstanceMetrics",
        });
        const g = context.globalArgs;
        const id = await resolveAppInstanceId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        context.logger.info("getAppInstanceMetrics: {metric} for {id}", {
          metric: args.metricType,
          id,
        });
        const { data } = await apiFetch(
          g,
          "GET",
          `/v1/apps/instances/id/${id}/timeSeries/${args.metricType}`,
          {
            query: {
              startTime: args.startTime || undefined,
              endTime: args.endTime || undefined,
            },
          },
        );
        const series = pickList(data);
        const handle = await context.writeResource(
          "appInstanceMetrics",
          instanceName(id, args.metricType),
          {
            zedcloudUrl: g.zedcloudUrl,
            appInstanceId: id,
            metricType: args.metricType,
            count: series.length,
            series,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("{metric} for app instance {id}: {n} point(s)", {
          metric: args.metricType,
          id,
          n: series.length,
        });
        return { dataHandles: [handle] };
      },
    },

    getAppInstanceOpaqueStatus: {
      description:
        "Read an application instance's patch-envelope opaque status (GET /v1/apps/instances/id/{id}/opaque-status). The payload arrives base64-encoded; the method decodes it to text (and JSON when it parses) and keeps the raw response alongside.",
      arguments: appRefArgs,
      execute: async (
        args: AppRef,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "getAppInstanceOpaqueStatus",
        });
        const g = context.globalArgs;
        const id = await resolveAppInstanceId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        context.logger.info("getAppInstanceOpaqueStatus: reading {id}", {
          id,
        });
        const { data } = await apiFetch(
          g,
          "GET",
          `/v1/apps/instances/id/${id}/opaque-status`,
        );
        const decoded = decodeOpaque(
          (data as { opaqueAppInstanceStatus?: unknown } | null)
            ?.opaqueAppInstanceStatus,
        );
        context.logger.info(
          "Opaque status for app instance {id}: {n} byte(s) decoded",
          { id, n: decoded.bytes },
        );
        return {
          dataHandles: [
            await detail(context, "appOpaqueStatus", id, {
              raw: data,
              decodedText: decoded.text,
              decodedJson: decoded.json,
              decodedBytes: decoded.bytes,
            }),
          ],
        };
      },
    },

    createNode: {
      description:
        "Register a new edge node in ZEDCloud ahead of hardware arriving. Requires a project and hardware model; supply the serial number for automatic onboarding, or omit it and use createSingleUseImage instead.",
      arguments: z.object({
        name: z.string().describe("Node name, unique within the tenant"),
        title: z.string().describe("Human-readable title"),
        projectId: z.string().describe("Project (resource group) id"),
        modelId: z.string().describe(
          "Hardware model id — see inventory kind hardwareModels",
        ),
        serialNo: z.string().default("").describe(
          "Hardware serial number; enables serial-based zero-touch onboarding",
        ),
        description: z.string().default("").describe("Free-text description"),
        adminState: z.enum(["ADMIN_STATE_REGISTERED", "ADMIN_STATE_ACTIVE"])
          .default("ADMIN_STATE_REGISTERED").describe(
            "Initial admin state; activate separately with setNodeState",
          ),
        tags: z.record(z.string(), z.string()).default({}).describe(
          "Key/value tags applied to the node",
        ),
      }),
      execute: async (
        args: {
          name: string;
          title: string;
          projectId: string;
          modelId: string;
          serialNo: string;
          description: string;
          adminState: string;
          tags: Record<string, string>;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "createNode" });
        const body: Record<string, unknown> = {
          name: args.name,
          title: args.title,
          projectId: args.projectId,
          modelId: args.modelId,
          adminState: args.adminState,
          description: args.description || undefined,
          serialno: args.serialNo || undefined,
          tags: Object.keys(args.tags).length ? args.tags : undefined,
        };
        return {
          dataHandles: [
            await createOrAdopt(context, {
              action: "createNode",
              name: args.name,
              path: "/v1/devices",
              byNamePath: "/v1/devices/name",
              body,
              sanitize: redactDeviceConfig,
            }),
          ],
        };
      },
    },

    getNodeOnboarding: {
      description:
        "Fetch the onboarding record for a node — serial, certificate state, and whether an onboarding key and claim token are set. Use this to confirm a node is ready to claim before shipping hardware. The onboarding key (obkey), single-use token, and onboarding private key are recorded as presence plus a SHA-256 fingerprint only, never their values.",
      arguments: z.object({
        id: z.string().default("").describe("Node id"),
        name: z.string().default("").describe("Node name"),
      }),
      execute: async (
        args: { id: string; name: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "getNodeOnboarding",
        });
        const g = context.globalArgs;
        const id = await resolveNodeId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        context.logger.info("getNodeOnboarding: reading node {id}", { id });
        const { data } = await apiFetch(
          g,
          "GET",
          `/v1/devices/id/${id}/onboarding`,
        );
        return {
          dataHandles: [
            await detail(
              context,
              "nodeOnboarding",
              id,
              await redactDeviceConfig(data),
            ),
          ],
        };
      },
    },

    createSingleUseImage: {
      description:
        "Mint a single-use EVE-OS installer image bound to one registered node, and return its download link. " +
        "This is the zero-touch path: flash the image, boot the hardware, and it claims itself against this node with no console work on site. " +
        "The link is a bearer credential for the installer, so it goes only to the sensitive credential resource (instance suimage-link-<nodeId>, stored in vault zededa); " +
        "the mutationResult records its fingerprint.",
      arguments: z.object({
        id: z.string().default("").describe("Node id"),
        name: z.string().default("").describe("Node name"),
        eveImageName: z.string().default("").describe(
          "Optional EVE-OS base image name to bake in; defaults to the tenant's latest",
        ),
      }),
      execute: async (
        args: { id: string; name: string; eveImageName: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "createSingleUseImage",
        });
        const g = context.globalArgs;
        const id = await resolveNodeId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        context.logger.info(
          "createSingleUseImage: minting installer for node {id}",
          { id },
        );
        const { status, data } = await apiFetch(
          g,
          "POST",
          `/v1/devices/id/${id}/suimage`,
          { body: args.eveImageName ? { imageName: args.eveImageName } : {} },
        );
        checkZsrv("POST", `/v1/devices/id/${id}/suimage`, status, data);
        const link = await apiFetch(
          g,
          "GET",
          `/v1/devices/id/${id}/suimage/link`,
        );
        const cred = await writeCredential(
          context,
          "suimage-link",
          id,
          link.data,
        );
        const handle = await mutate(
          context,
          "createSingleUseImage",
          id,
          status,
          {
            image: await redactSecrets(data),
            downloadLink: {
              present: link.data !== null && link.data !== "",
              fingerprint: cred.fingerprint,
              credentialInstance: instanceName("suimage-link", id),
            },
          },
        );
        context.logger.info("Single-use EVE-OS image ready for node {id}", {
          id,
        });
        return { dataHandles: [handle, cred.handle] };
      },
    },

    setNodeState: {
      description:
        "Apply a lifecycle transition to an edge node: activate, deactivate, reboot, preparePowerOff, or offboard. dryRun defaults to true and only records the request; deactivate and offboard additionally need confirm=true to run live.",
      arguments: z.object({
        id: z.string().default("").describe("Node id"),
        name: z.string().default("").describe("Node name"),
        action: z.enum(
          Object.keys(NODE_ACTIONS) as [string, ...string[]],
        ).describe("Transition to apply"),
        dryRun: dryRunArg,
        confirm: confirmArg,
      }),
      execute: async (
        args: {
          id: string;
          name: string;
          action: string;
          dryRun: boolean;
          confirm: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "setNodeState" });
        requireConfirm("setNodeState", {
          needed: args.action === "offboard" || args.action === "deactivate",
          dryRun: args.dryRun,
          confirm: args.confirm,
          why: `${args.action} takes the node out of service`,
        });
        const g = context.globalArgs;
        const id = await resolveNodeId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: `node-${args.action}`,
              target: id,
              path: `/v1/devices/id/${id}/${NODE_ACTIONS[args.action]}`,
              dryRun: args.dryRun,
            }),
          ],
        };
      },
    },

    setEdgeview: {
      description:
        "Enable or disable EdgeView on a node — the dial-out remote-access session ZEDEDA uses instead of inbound ports — and fetch the client script needed to connect. " +
        "dryRun defaults to true; " +
        "enabling live also needs confirm=true, because it opens remote access to the node. " +
        "The client script embeds the session credential, so it is written only to the sensitive credential resource (instance edgeview-clientscript-<nodeId>, stored in vault zededa); " +
        "the mutationResult records its fingerprint.",
      arguments: z.object({
        id: z.string().default("").describe("Node id"),
        name: z.string().default("").describe("Node name"),
        enabled: z.boolean().describe(
          "true to start an EdgeView session, false to stop it",
        ),
        fetchClientScript: z.boolean().default(true).describe(
          "When enabling, also fetch the EdgeView client script",
        ),
        dryRun: dryRunArg,
        confirm: confirmArg,
      }),
      execute: async (
        args: {
          id: string;
          name: string;
          enabled: boolean;
          fetchClientScript: boolean;
          dryRun: boolean;
          confirm: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "setEdgeview" });
        requireConfirm("setEdgeview", {
          needed: args.enabled,
          dryRun: args.dryRun,
          confirm: args.confirm,
          why: "enabling EdgeView opens a remote-access session to the node",
        });
        const g = context.globalArgs;
        const id = await resolveNodeId(g, {
          id: args.id || undefined,
          name: args.name || undefined,
        });
        const action = args.enabled ? "edgeview-enable" : "edgeview-disable";
        const path = `/v1/devices/id/${id}/edgeview/${
          args.enabled ? "enable" : "disable"
        }`;
        if (args.dryRun) {
          return {
            dataHandles: [
              await gatedRequest(context, {
                action,
                target: id,
                path,
                dryRun: true,
              }),
            ],
          };
        }
        context.logger.info("setEdgeview: {action} on node {id}", {
          action,
          id,
        });
        const { status, data } = await apiFetch(g, "PUT", path);
        checkZsrv("PUT", path, status, data);
        const handles: DataHandle[] = [];
        let clientScript: Record<string, unknown> | null = null;
        if (args.enabled && args.fetchClientScript) {
          const sc = await apiFetch(
            g,
            "GET",
            `/v1/devices/id/${id}/edgeview/clientscript`,
          );
          const cred = await writeCredential(
            context,
            "edgeview-clientscript",
            id,
            sc.data,
          );
          handles.push(cred.handle);
          clientScript = {
            present: sc.data !== null && sc.data !== "",
            fingerprint: cred.fingerprint,
            credentialInstance: instanceName("edgeview-clientscript", id),
          };
        }
        handles.unshift(
          await mutate(context, action, id, status, {
            dryRun: false,
            result: await redactSecrets(data),
            clientScript,
          }),
        );
        return { dataHandles: handles };
      },
    },

    upgradeNodeBaseOs: {
      description:
        "Set the EVE-OS base image on a node and drive an in-place upgrade, the way the official terraform-provider-zedcloud does it: read the node's full configuration, set baseImage (uuid, version, imageName, activate) and baseOsForceUpgrade, then PUT it to /v1/devices/id/{id}, /publish, and /apply. " +
        "dryRun defaults to true and records the three requests (body field names only — the config carries onboarding secrets); " +
        "forceUpgrade additionally needs confirm=true.",
      arguments: z.object({
        id: z.string().default("").describe("Node id"),
        name: z.string().default("").describe("Node name"),
        baseImageName: z.string().describe(
          "EVE-OS base image name to apply — see inventory kind images",
        ),
        forceUpgrade: z.boolean().default(false).describe(
          "Bypass the controller's upgrade eligibility checks (needs confirm=true)",
        ),
        dryRun: dryRunArg,
        confirm: confirmArg,
      }),
      execute: async (
        args: {
          id: string;
          name: string;
          baseImageName: string;
          forceUpgrade: boolean;
          dryRun: boolean;
          confirm: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "upgradeNodeBaseOs",
        });
        requireConfirm("upgradeNodeBaseOs", {
          needed: args.forceUpgrade,
          dryRun: args.dryRun,
          confirm: args.confirm,
          why:
            "forceUpgrade bypasses the controller's upgrade eligibility checks",
        });
        const g = context.globalArgs;
        const { id, config } = await nodeIdentity(context, {
          ...args,
          serialNo: "",
        }, { fullConfig: true });
        rejectClusterMember("upgradeNodeBaseOs", id, config);
        context.logger.info(
          "upgradeNodeBaseOs: node {id} to {image} (dryRun={dryRun})",
          { id, image: args.baseImageName, dryRun: args.dryRun },
        );
        // BaseOSImage requires uuid, version, imageName, and activate, so the
        // image is resolved by name first.
        const img = await apiFetch(
          g,
          "GET",
          `/v1/apps/images/name/${encodeURIComponent(args.baseImageName)}`,
        );
        const image = (img.data ?? {}) as Record<string, unknown>;
        if (typeof image.id !== "string" || !image.id) {
          throw new Error(
            `upgradeNodeBaseOs: image ${args.baseImageName} lookup returned no id`,
          );
        }
        if (image.imageType !== "IMAGE_TYPE_EVE") {
          throw new Error(
            `upgradeNodeBaseOs: image ${args.baseImageName} is ${
              String(image.imageType ?? "of unknown type")
            }, not an EVE-OS base image (IMAGE_TYPE_EVE)`,
          );
        }
        const body: Record<string, unknown> = {
          ...config,
          baseImage: [{
            uuid: String(image.id ?? ""),
            version: String(image.imageVersion ?? ""),
            imageName: args.baseImageName,
            activate: true,
          }],
          baseOsForceUpgrade: args.forceUpgrade,
        };
        const steps = [
          `/v1/devices/id/${id}`,
          `/v1/devices/id/${id}/publish`,
          `/v1/devices/id/${id}/apply`,
        ];
        const requests = steps.map((path) => ({
          method: "PUT",
          path,
          body: { omitted: true, fields: Object.keys(body) },
        }));
        const extra = {
          nodeName: String(config.name ?? ""),
          serialNo: String(config.serialno ?? ""),
          baseImage: {
            imageName: args.baseImageName,
            uuid: String(image.id ?? ""),
            version: String(image.imageVersion ?? ""),
          },
          forceUpgrade: args.forceUpgrade,
        };
        if (args.dryRun) {
          context.logger.info(
            "DRY RUN upgradeNodeBaseOs on {id}: would PUT update, publish, apply — rerun with dryRun=false to apply",
            { id },
          );
          return {
            dataHandles: [
              await mutate(context, "upgradeNodeBaseOs-dryrun", id, 0, {
                dryRun: true,
                requests,
                ...extra,
              }),
            ],
          };
        }
        const results: { path: string; status: number; result: unknown }[] = [];
        for (const path of steps) {
          try {
            const r = await apiFetch(g, "PUT", path, { body });
            checkZsrv("PUT", path, r.status, r.data, body);
            results.push({
              path,
              status: r.status,
              result: await redactSecrets(r.data),
            });
          } catch (err) {
            // Record which steps already landed before rethrowing, so the
            // operator knows whether the node holds an updated-but-unapplied
            // config.
            const message = err instanceof Error ? err.message : String(err);
            await mutate(
              context,
              "upgradeNodeBaseOs",
              id,
              err instanceof ZedcloudApiError ? err.status : -1,
              {
                dryRun: false,
                requests,
                completed: results,
                failedStep: path,
                error: message,
                ...extra,
              },
            );
            context.logger.info(
              "WARNING: upgradeNodeBaseOs on {id} failed at {path} after {n} completed step(s)",
              { id, path, n: results.length },
            );
            throw err;
          }
        }
        context.logger.info("Node {id} scheduled for EVE-OS {image}", {
          id,
          image: args.baseImageName,
        });
        return {
          dataHandles: [
            await mutate(
              context,
              "upgradeNodeBaseOs",
              id,
              results[results.length - 1].status,
              { dryRun: false, requests, results, ...extra },
            ),
          ],
        };
      },
    },

    retryNodeBaseOsUpgrade: {
      description:
        "Retry a failed EVE-OS base image upgrade on a node (PUT /v1/devices/id/{id}/baseos/upgrade/retry). Changes a real edge node: dryRun defaults to true and only records the request it would send; pass dryRun=false to apply.",
      arguments: nodeRefArgs.extend({
        dryRun: z.boolean().default(true).describe(
          "Default true: resolve the node and record the request without sending it",
        ),
      }),
      execute: async (
        args: NodeRef & { dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "retryNodeBaseOsUpgrade",
        });
        const { id, config } = await nodeIdentity(context, args);
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: "retryNodeBaseOsUpgrade",
              target: id,
              path: `/v1/devices/id/${id}/baseos/upgrade/retry`,
              dryRun: args.dryRun,
              extra: {
                nodeName: String(config.name ?? ""),
                serialNo: String(config.serialno ?? ""),
                baseOsRetryCounter: config.baseOsRetryCounter ?? null,
              },
            }),
          ],
        };
      },
    },

    setNodePublishState: {
      description:
        "Publish or unpublish a node's EVE-OS base image configuration (PUT /v1/devices/id/{id}/publish or /unpublish). The swagger requires the full device configuration as the body, so the method reads the node's current config and sends it back unchanged. Changes a real edge node: dryRun defaults to true and only records the request; pass dryRun=false to apply. unpublish also needs confirm=true, because withdrawing the base image config can take the node's workloads down.",
      arguments: nodeRefArgs.extend({
        state: z.enum(["publish", "unpublish"]).describe(
          "publish pushes the node's configured base image; unpublish withdraws it",
        ),
        dryRun: z.boolean().default(true).describe(
          "Default true: resolve the node and record the request without sending it",
        ),
        confirm: confirmArg,
      }),
      execute: async (
        args: NodeRef & {
          state: "publish" | "unpublish";
          dryRun: boolean;
          confirm: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "setNodePublishState",
        });
        requireConfirm("setNodePublishState", {
          needed: args.state === "unpublish",
          dryRun: args.dryRun,
          confirm: args.confirm,
          why: "unpublish withdraws the node's base image configuration",
        });
        const { id, config } = await nodeIdentity(context, args, {
          fullConfig: true,
        });
        rejectClusterMember("setNodePublishState", id, config);
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: `node-${args.state}`,
              target: id,
              path: `/v1/devices/id/${id}/${args.state}`,
              body: config,
              // The device config carries onboarding certs and tokens;
              // resources are stored in the clear, so record field names only.
              recordBody: false,
              dryRun: args.dryRun,
              extra: {
                nodeName: String(config.name ?? ""),
                serialNo: String(config.serialno ?? ""),
              },
            }),
          ],
        };
      },
    },

    setNodeDebug: {
      description:
        "Enable or disable debug mode on a node (PUT /v1/devices/id/{id}/debug/enable or /debug/disable). Enabling loosens the node's security posture, so it also requires confirm=true and takes an expiry in minutes. Changes a real edge node: dryRun defaults to true and only records the request; pass dryRun=false to apply.",
      arguments: nodeRefArgs.extend({
        enabled: z.boolean().describe(
          "true to start debug mode, false to stop it",
        ),
        expiryMinutes: z.number().int().min(1).max(10080).default(60)
          .describe(
            "Debug mode expiry in minutes when enabling (swagger field expiry)",
          ),
        confirm: z.boolean().default(false).describe(
          "Must be true to enable debug mode with dryRun=false — it loosens the node's posture",
        ),
        dryRun: z.boolean().default(true).describe(
          "Default true: resolve the node and record the request without sending it",
        ),
      }),
      execute: async (
        args: NodeRef & {
          enabled: boolean;
          expiryMinutes: number;
          confirm: boolean;
          dryRun: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "setNodeDebug" });
        if (args.enabled && !args.dryRun && !args.confirm) {
          throw new Error(
            "setNodeDebug: enabling debug mode loosens the node's security posture — pass confirm=true to apply it",
          );
        }
        const { id, config } = await nodeIdentity(context, args);
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: args.enabled ? "node-debug-enable" : "node-debug-disable",
              target: id,
              path: `/v1/devices/id/${id}/debug/${
                args.enabled ? "enable" : "disable"
              }`,
              body: args.enabled
                ? { debugKnob: true, expiry: String(args.expiryMinutes) }
                : undefined,
              dryRun: args.dryRun,
              extra: {
                nodeName: String(config.name ?? ""),
                serialNo: String(config.serialno ?? ""),
              },
            }),
          ],
        };
      },
    },

    createAppInstance: {
      description:
        "Deploy an application instance (VM or container) onto an edge node from an existing edge app bundle.",
      arguments: z.object({
        name: z.string().describe("Instance name, unique within the tenant"),
        title: z.string().describe("Human-readable title"),
        deviceId: z.string().describe("Edge node id to deploy onto"),
        appId: z.string().describe("Edge app bundle id"),
        projectId: z.string().default("").describe("Project id"),
        activate: z.boolean().default(true).describe(
          "Start the instance immediately after creation",
        ),
        interfaces: z.array(z.record(z.string(), z.unknown())).default([])
          .describe(
            "Network interface bindings, e.g. [{ intfname: 'eth0', netinstname: 'lab-local' }]",
          ),
        customConfig: z.record(z.string(), z.unknown()).default({}).describe(
          "Optional cloud-init / custom config block passed through verbatim",
        ),
        configVariables: z.record(z.string(), z.string()).default({}).meta({
          sensitive: true,
        }).describe(
          "Values for the edge app's custom-config template variables, by variable name. The method reads the app's customConfig (template + variable groups) and fills these in, so callers never carry the template. Marked sensitive: variables usually hold passwords or enrollment URLs — pass them from vault.get or sensitive data in a workflow step.",
        ),
      }),
      execute: async (
        args: {
          name: string;
          title: string;
          deviceId: string;
          appId: string;
          projectId: string;
          activate: boolean;
          interfaces: Record<string, unknown>[];
          customConfig: Record<string, unknown>;
          configVariables: Record<string, string>;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("createAppInstance: {name} on node {node}", {
          name: args.name,
          node: args.deviceId,
        });
        let customConfig = args.customConfig;
        const vars = args.configVariables ?? {};
        if (Object.keys(vars).length) {
          if (Object.keys(customConfig).length) {
            throw new Error(
              "Pass customConfig or configVariables, not both",
            );
          }
          const app = await apiFetch(
            context.globalArgs,
            "GET",
            `/v1/apps/id/${args.appId}`,
          );
          const cc = structuredClone(
            ((app.data as {
              manifestJSON?: {
                configuration?: { customConfig?: Record<string, unknown> };
              };
            } | null)?.manifestJSON?.configuration?.customConfig) ?? {},
          ) as Record<string, unknown>;
          const groups = (cc.variableGroups ?? []) as {
            variables?: { name: string; required?: boolean; value?: string }[];
          }[];
          const known = new Set<string>();
          for (const g of groups) {
            for (const v of g.variables ?? []) {
              known.add(v.name);
              if (v.name in vars) v.value = vars[v.name];
              else if (v.required && !v.value) {
                throw new Error(
                  `Edge app ${args.appId} requires config variable "${v.name}"`,
                );
              }
            }
          }
          const unknown = Object.keys(vars).filter((k) => !known.has(k));
          if (unknown.length) {
            throw new Error(
              `Edge app ${args.appId} has no config variable(s): ${
                unknown.join(", ")
              } (has: ${[...known].join(", ")})`,
            );
          }
          customConfig = cc;
        }
        const body: Record<string, unknown> = {
          name: args.name,
          title: args.title,
          deviceId: args.deviceId,
          appId: args.appId,
          projectId: args.projectId || undefined,
          activate: args.activate,
          interfaces: args.interfaces.length ? args.interfaces : undefined,
          customConfig: Object.keys(customConfig).length
            ? customConfig
            : undefined,
        };
        return {
          dataHandles: [
            await createOrAdopt(context, {
              action: "createAppInstance",
              name: args.name,
              path: "/v1/apps/instances",
              byNamePath: "/v1/apps/instances/name",
              body,
            }),
          ],
        };
      },
    },

    setAppInstanceState: {
      description:
        "Apply a lifecycle transition to an application instance: activate, deactivate, restart, refresh, or purge. dryRun defaults to true and only records the request; deactivate (which stops the workload) and purge (which discards its volumes) additionally need confirm=true to run live.",
      arguments: z.object({
        id: z.string().describe("App instance id"),
        action: z.enum(
          Object.keys(APP_ACTIONS) as [string, ...string[]],
        ).describe("Transition to apply"),
        dryRun: dryRunArg,
        confirm: confirmArg,
      }),
      execute: async (
        args: { id: string; action: string; dryRun: boolean; confirm: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "setAppInstanceState",
        });
        requireConfirm("setAppInstanceState", {
          needed: args.action === "purge" || args.action === "deactivate",
          dryRun: args.dryRun,
          confirm: args.confirm,
          why: args.action === "purge"
            ? "purge discards the instance's volumes"
            : "deactivate stops the workload",
        });
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: `app-${args.action}`,
              target: args.id,
              path: `/v1/apps/instances/id/${encodeURIComponent(args.id)}/${
                APP_ACTIONS[args.action]
              }`,
              dryRun: args.dryRun,
            }),
          ],
        };
      },
    },

    deleteAppInstance: {
      description:
        "Delete an application instance — removes the workload from its node. Verify the target with getAppInstanceStatus first. dryRun defaults to true; a live delete also needs confirm=true. A 404 (already gone) is recorded as success with alreadyAbsent=true.",
      arguments: z.object({
        id: z.string().describe("App instance id"),
        dryRun: dryRunArg,
        confirm: confirmArg,
      }),
      execute: async (
        args: { id: string; dryRun: boolean; confirm: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "deleteAppInstance",
        });
        requireConfirm("deleteAppInstance", {
          needed: true,
          dryRun: args.dryRun,
          confirm: args.confirm,
          why: "deleting an app instance removes the workload from its node",
        });
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: "deleteAppInstance",
              target: args.id,
              method: "DELETE",
              path: `/v1/apps/instances/id/${encodeURIComponent(args.id)}`,
              dryRun: args.dryRun,
            }),
          ],
        };
      },
    },

    createNetworkInstance: {
      description:
        "Create a network instance on an edge node — the node-local network (local NAT, switch/bridge, or cloud) that application instances attach to.",
      arguments: z.object({
        name: z.string().describe("Network instance name"),
        title: z.string().describe("Human-readable title"),
        deviceId: z.string().describe("Edge node id to create it on"),
        kind: z.enum([
          "NETWORK_INSTANCE_KIND_LOCAL",
          "NETWORK_INSTANCE_KIND_SWITCH",
          "NETWORK_INSTANCE_KIND_CLOUD",
        ]).default("NETWORK_INSTANCE_KIND_LOCAL").describe(
          "Local = NAT behind the node; Switch = bridged to the LAN; Cloud = tunnelled",
        ),
        port: z.string().default("uplink").describe(
          "Node port or port label to bind to, e.g. uplink or eth0",
        ),
        projectId: z.string().default("").describe("Project id"),
        dhcpSubnet: z.string().default("").describe(
          "Optional subnet for the built-in DHCP server, e.g. 10.10.1.0/24",
        ),
      }),
      execute: async (
        args: {
          name: string;
          title: string;
          deviceId: string;
          kind: string;
          port: string;
          projectId: string;
          dhcpSubnet: string;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "createNetworkInstance",
        });
        const body: Record<string, unknown> = {
          name: args.name,
          title: args.title,
          deviceId: args.deviceId,
          kind: args.kind,
          port: args.port,
          projectId: args.projectId || undefined,
          ip: args.dhcpSubnet ? { subnet: args.dhcpSubnet } : undefined,
        };
        return {
          dataHandles: [
            await createOrAdopt(context, {
              action: "createNetworkInstance",
              name: args.name,
              path: "/v1/netinsts",
              byNamePath: "/v1/netinsts/name",
              body,
            }),
          ],
        };
      },
    },

    createDatastore: {
      description:
        "Register an image datastore — the bucket, container, or registry ZEDCloud pulls edge-app images from. Credentials go in as apiKey/apiPasswd and are encrypted server-side; supply apiPasswd from vault rather than on the command line, and note that nothing secret is written back to the data model.",
      arguments: z.object({
        name: z.string().describe("Datastore name"),
        title: z.string().default("").describe(
          "Human-readable title; defaults to the name",
        ),
        dsType: z.enum([
          "DATASTORE_TYPE_AZUREBLOB",
          "DATASTORE_TYPE_AWSS3",
          "DATASTORE_TYPE_HTTP",
          "DATASTORE_TYPE_HTTPS",
          "DATASTORE_TYPE_CONTAINERREGISTRY",
          "DATASTORE_TYPE_SFTP",
        ]).describe("Backing store kind"),
        dsFQDN: z.string().describe(
          "Endpoint, e.g. https://<account>.blob.core.windows.net or https://index.docker.io",
        ),
        dsPath: z.string().describe(
          "Container, bucket, or repository path within the endpoint",
        ),
        region: z.string().default("").describe(
          "Region, where the backing store needs one (S3). Leave empty for Azure Blob.",
        ),
        // Identity half (account name / key id / username). Not a secret on
        // its own, but it is half of a credential pair and is masked in run
        // output like apiPasswd.
        apiKey: z.string().default("").meta({ sensitive: true }).describe(
          "Identity half of the credential — the storage account name for Azure Blob, the access key id for S3, the username for a registry. Marked sensitive; resolve it from vault alongside apiPasswd.",
        ),
        apiPasswd: z.string().default("").meta({ sensitive: true }).describe(
          "Secret half of the credential — the account key, secret access key, or registry password. Resolve this from vault.",
        ),
      }),
      execute: async (
        args: {
          name: string;
          title: string;
          dsType: string;
          dsFQDN: string;
          dsPath: string;
          region: string;
          apiKey: string;
          apiPasswd: string;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "createDatastore",
        });
        const body: Record<string, unknown> = {
          name: args.name,
          title: args.title || args.name,
          dsType: args.dsType,
          dsFQDN: args.dsFQDN,
          dsPath: args.dsPath,
          region: args.region || undefined,
          apiKey: args.apiKey || undefined,
          // Credentials go in nested under `secret` (a DatastoreInfoSecrets
          // object), not as top-level fields — a flat `apiPasswd` is rejected.
          // They come back out encrypted under base64 keys inside
          // `encryptedSecrets`, so this shape is write-only.
          secret: args.apiPasswd
            ? { apiKey: args.apiKey, apiPasswd: args.apiPasswd }
            : undefined,
        };

        // The response envelope should never carry credentials back, but strip
        // them defensively: swamp resources are stored in the clear.
        const strip = (d: unknown): unknown => {
          if (!d || typeof d !== "object" || Array.isArray(d)) return d;
          const safe = { ...(d as Record<string, unknown>) };
          for (const k of ["apiPasswd", "secret", "encryptedSecrets"]) {
            delete safe[k];
          }
          return safe;
        };

        // ZEDCloud echoes the offending fragment of the request body in its
        // 400 parse errors, which for this endpoint means the account key can
        // land in a log or a report. Redact it before the error escapes.
        let handle: DataHandle;
        try {
          handle = await createOrAdopt(context, {
            action: "createDatastore",
            name: args.name,
            path: "/v1/datastores",
            byNamePath: "/v1/datastores/name",
            body,
            sanitize: strip,
          });
        } catch (err) {
          // apiFetch already scrubs the body's secret values; this covers
          // the 409 read-back path and any other route the text took, in raw
          // and JSON-escaped form, for both halves of the credential.
          const message = err instanceof Error ? err.message : String(err);
          throw new Error(
            scrubSecrets(
              message,
              [args.apiPasswd, args.apiKey].filter((v) => v),
            ),
          );
        }

        context.logger.info(
          "Registered datastore {name} ({dsType}) at {dsFQDN}/{dsPath}",
          {
            name: args.name,
            dsType: args.dsType,
            dsFQDN: args.dsFQDN,
            dsPath: args.dsPath,
          },
        );

        return { dataHandles: [handle] };
      },
    },

    createImage: {
      description:
        "Register one image artifact sitting in a datastore. ZEDCloud does not scan a datastore and discover its contents — every blob, object, or registry tag has to be declared here before an edge app can reference it.",
      arguments: z.object({
        name: z.string().describe(
          "Image name, unique across the tenant and immutable once created",
        ),
        title: z.string().default("").describe(
          "Human-readable title; defaults to the name",
        ),
        datastoreId: z.string().describe(
          "Datastore id the artifact lives in — see inventory kind datastores or the createDatastore result",
        ),
        imageRelUrl: z.string().describe(
          "Path to the artifact relative to the datastore root, e.g. pexip-node.qcow2 or library/nginx:latest",
        ),
        imageFormat: z.enum([
          "QCOW2",
          "RAW",
          "VHD",
          "VHDX",
          "VMDK",
          "OVA",
          "ISO",
          "CONTAINER",
          "QCOW",
          "PVC",
        ]).describe("Binary format of the artifact"),
        imageArch: z.enum(["AMD64", "ARM64"]).default("AMD64").describe(
          "Target architecture",
        ),
        imageType: z.enum([
          "IMAGE_TYPE_APPLICATION",
          "IMAGE_TYPE_EVE",
          "IMAGE_TYPE_ARTIFACT",
          "IMAGE_TYPE_DOCKER_COMPOSE_TAR",
          "IMAGE_TYPE_DOCKER_RUNTIME",
        ]).default("IMAGE_TYPE_APPLICATION").describe(
          "Application workload, EVE-OS base image, or one of the runtime/artifact kinds",
        ),
        imageSha256: z.string().default("").describe(
          "Optional SHA256 checksum; when set, EVE verifies the download against it",
        ),
        imageSizeBytes: z.string().default("").describe(
          "Optional declared size in bytes",
        ),
        description: z.string().default("").describe("Free-text description"),
      }),
      execute: async (
        args: {
          name: string;
          title: string;
          datastoreId: string;
          imageRelUrl: string;
          imageFormat: string;
          imageArch: string;
          imageType: string;
          imageSha256: string;
          imageSizeBytes: string;
          description: string;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "createImage" });
        const body: Record<string, unknown> = {
          name: args.name,
          title: args.title || args.name,
          description: args.description || undefined,
          datastoreId: args.datastoreId,
          imageRelUrl: args.imageRelUrl,
          imageFormat: args.imageFormat,
          imageArch: args.imageArch,
          imageType: args.imageType,
          imageSha256: args.imageSha256 || undefined,
          imageSizeBytes: args.imageSizeBytes || undefined,
        };
        const handle = await createOrAdopt(context, {
          action: "createImage",
          name: args.name,
          path: "/v1/apps/images",
          byNamePath: "/v1/apps/images/name",
          body,
        });

        context.logger.info(
          "Registered image {name} ({format}) at {path}",
          {
            name: args.name,
            format: args.imageFormat,
            path: args.imageRelUrl,
          },
        );

        return { dataHandles: [handle] };
      },
    },

    updateNode: {
      description:
        "Change a node's safe, descriptive fields — name, title, description, tags, assetId, deploymentTag, and per-interface tags — without ever handling its secrets as data. " +
        "The method reads the raw device config in memory only, applies the patch (anything outside that allowlist is rejected), and PUTs the merged full config to /v1/devices/id/{id} with the revision it read; per the terraform provider a stale revision gets a 409 (not verified against a live tenant here). " +
        "The dry run (default) records a field-level diff and the body's field names only; " +
        "a live update needs confirm=true. " +
        "Untested against a live tenant: dry-run first.",
      arguments: nodeRefArgs.extend({
        patch: z.object({
          name: z.string().min(1).optional().describe("New node name"),
          title: z.string().optional().describe("New title"),
          description: z.string().optional().describe("New description"),
          tags: safeTagMap.optional().describe(
            "Replacement node tags (the whole map)",
          ),
          assetId: z.string().optional().describe("Asset id"),
          deploymentTag: z.string().optional().describe(
            "Deployment tag used by policies",
          ),
          interfaceTags: noForbiddenKeys(z.record(z.string(), safeTagMap))
            .optional().describe(
              "Replacement tags per interface, keyed by intfname",
            ),
        }).strict().describe(
          "Fields to change. Only these keys are accepted; anything else is rejected.",
        ),
        dryRun: dryRunArg,
        confirm: confirmArg,
      }),
      execute: async (
        args: NodeRef & {
          patch: {
            name?: string;
            title?: string;
            description?: string;
            tags?: Record<string, string>;
            assetId?: string;
            deploymentTag?: string;
            interfaceTags?: Record<string, Record<string, string>>;
          };
          dryRun: boolean;
          confirm: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "updateNode" });
        requireConfirm("updateNode", {
          needed: true,
          dryRun: args.dryRun,
          confirm: args.confirm,
          why: "updateNode rewrites the node's full configuration",
        });
        const patch = args.patch ?? {};
        if (Object.keys(patch).length === 0) {
          throw new Error("updateNode: patch is empty — nothing to change");
        }
        // Prototype-named keys are dropped or reinterpreted by object
        // parsing, which would turn a tags patch into {} and wipe the tags.
        const tagMaps = [
          ["tags", patch.tags],
          ...Object.entries(patch.interfaceTags ?? {}).map(([k, v]) => [
            `interfaceTags.${k}`,
            v,
          ]),
        ] as [string, Record<string, string> | undefined][];
        if (patch.interfaceTags) {
          tagMaps.push(["interfaceTags", patch.interfaceTags as never]);
        }
        for (const [where, map] of tagMaps) {
          const bad = Object.keys(map ?? {}).filter((k) =>
            FORBIDDEN_KEYS.has(k)
          );
          if (bad.length) {
            throw new Error(
              `updateNode: ${where} may not contain the key(s) ${
                bad.join(", ")
              }`,
            );
          }
        }
        // Raw config, in memory only: it carries obkey/token/pemKey, which
        // must go back to the controller unchanged and never into data.
        const { id, config } = await nodeIdentity(context, args, {
          fullConfig: true,
        });
        const merged = structuredClone(config);
        const diff: { field: string; from: unknown; to: unknown }[] = [];
        for (
          const f of [
            "name",
            "title",
            "description",
            "tags",
            "assetId",
            "deploymentTag",
          ] as const
        ) {
          const to = patch[f];
          if (to === undefined) continue;
          if (JSON.stringify(config[f] ?? null) === JSON.stringify(to)) {
            continue;
          }
          diff.push({ field: f, from: config[f] ?? null, to });
          merged[f] = to;
        }
        const intfs = merged.interfaces as Record<string, unknown>[];
        for (const [intf, tags] of Object.entries(patch.interfaceTags ?? {})) {
          const matches = intfs.filter((i) => i?.intfname === intf);
          if (matches.length > 1) {
            throw new Error(
              `updateNode: node ${id} has ${matches.length} interfaces named ${intf}; refusing an ambiguous patch`,
            );
          }
          const target = matches[0];
          if (!target) {
            throw new Error(
              `updateNode: node ${id} has no interface ${intf} (has: ${
                intfs.map((i) => String(i?.intfname ?? "?")).join(", ")
              })`,
            );
          }
          if (JSON.stringify(target.tags ?? null) === JSON.stringify(tags)) {
            continue;
          }
          diff.push({
            field: `interfaces[${intf}].tags`,
            from: target.tags ?? null,
            to: tags,
          });
          target.tags = tags;
        }
        const path = `/v1/devices/id/${id}`;
        const request = {
          method: "PUT",
          path,
          body: { omitted: true, fields: Object.keys(merged) },
        };
        if (diff.length === 0) {
          context.logger.info(
            "updateNode: node {id} already matches the patch",
            {
              id,
            },
          );
          return {
            dataHandles: [
              await mutate(
                context,
                args.dryRun ? "updateNode-dryrun" : "updateNode",
                id,
                0,
                {
                  dryRun: args.dryRun,
                  changed: false,
                  diff,
                },
              ),
            ],
          };
        }
        if (args.dryRun) {
          context.logger.info(
            "DRY RUN updateNode on {id}: {n} field(s) would change — rerun with dryRun=false and confirm=true to apply",
            { id, n: diff.length },
          );
          return {
            dataHandles: [
              await mutate(context, "updateNode-dryrun", id, 0, {
                dryRun: true,
                changed: true,
                diff,
                request,
              }),
            ],
          };
        }
        context.logger.info("updateNode on {id}: sending PUT {path}", {
          id,
          path,
        });
        const { status, data } = await apiFetch(
          context.globalArgs,
          "PUT",
          path,
          {
            body: merged,
          },
        );
        checkZsrv("PUT", path, status, data, merged);
        return {
          dataHandles: [
            await mutate(context, "updateNode", id, status, {
              dryRun: false,
              changed: true,
              diff,
              request,
              result: await redactSecrets(data),
            }),
          ],
        };
      },
    },

    deleteNode: {
      description:
        "Delete an edge node record (DELETE /v1/devices/id/{id}), addressed by id, name, or serial. The node loses its controller identity and must be re-onboarded. dryRun defaults to true; a live delete also needs confirm=true. A 404 is recorded as success with alreadyAbsent=true.",
      arguments: nodeRefArgs.extend({ dryRun: dryRunArg, confirm: confirmArg }),
      execute: async (
        args: NodeRef & { dryRun: boolean; confirm: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "deleteNode" });
        requireConfirm("deleteNode", {
          needed: true,
          dryRun: args.dryRun,
          confirm: args.confirm,
          why: "deleting a node removes its controller identity",
        });
        const id = await resolveNodeId(context.globalArgs, {
          id: args.id || undefined,
          name: args.name || undefined,
          serialNo: args.serialNo || undefined,
        });
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: "deleteNode",
              target: id,
              method: "DELETE",
              path: `/v1/devices/id/${id}`,
              dryRun: args.dryRun,
            }),
          ],
        };
      },
    },

    deleteNetworkInstance: {
      description:
        "Delete a network instance by id (DELETE /v1/netinsts/id/{id}). App instances attached to it lose that network. dryRun defaults to true; a live delete also needs confirm=true. A 404 is recorded as success with alreadyAbsent=true.",
      arguments: z.object({
        id: z.string().describe("Network instance id"),
        dryRun: dryRunArg,
        confirm: confirmArg,
      }),
      execute: async (
        args: { id: string; dryRun: boolean; confirm: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "deleteNetworkInstance",
        });
        requireConfirm("deleteNetworkInstance", {
          needed: true,
          dryRun: args.dryRun,
          confirm: args.confirm,
          why:
            "deleting a network instance detaches every app instance using it",
        });
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: "deleteNetworkInstance",
              target: args.id,
              method: "DELETE",
              path: `/v1/netinsts/id/${encodeURIComponent(args.id)}`,
              dryRun: args.dryRun,
            }),
          ],
        };
      },
    },

    deleteDatastore: {
      description:
        "Delete an image datastore by id (DELETE /v1/datastores/id/{id}). Images that reference it can no longer be pulled. dryRun defaults to true; a live delete also needs confirm=true. A 404 is recorded as success with alreadyAbsent=true.",
      arguments: z.object({
        id: z.string().describe("Datastore id"),
        dryRun: dryRunArg,
        confirm: confirmArg,
      }),
      execute: async (
        args: { id: string; dryRun: boolean; confirm: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", {
          method: "deleteDatastore",
        });
        requireConfirm("deleteDatastore", {
          needed: true,
          dryRun: args.dryRun,
          confirm: args.confirm,
          why: "deleting a datastore orphans every image declared in it",
        });
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: "deleteDatastore",
              target: args.id,
              method: "DELETE",
              path: `/v1/datastores/id/${encodeURIComponent(args.id)}`,
              dryRun: args.dryRun,
            }),
          ],
        };
      },
    },

    deleteImage: {
      description:
        "Delete an image declaration by id (DELETE /v1/apps/images/id/{id}). The artifact in the datastore is untouched; edge apps referencing the image can no longer deploy. dryRun defaults to true; a live delete also needs confirm=true. A 404 is recorded as success with alreadyAbsent=true.",
      arguments: z.object({
        id: z.string().describe("Image id"),
        dryRun: dryRunArg,
        confirm: confirmArg,
      }),
      execute: async (
        args: { id: string; dryRun: boolean; confirm: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "deleteImage" });
        requireConfirm("deleteImage", {
          needed: true,
          dryRun: args.dryRun,
          confirm: args.confirm,
          why: "deleting an image breaks every edge app that references it",
        });
        return {
          dataHandles: [
            await gatedRequest(context, {
              action: "deleteImage",
              target: args.id,
              method: "DELETE",
              path: `/v1/apps/images/id/${encodeURIComponent(args.id)}`,
              dryRun: args.dryRun,
            }),
          ],
        };
      },
    },

    apiRequest: {
      description:
        "Generic authenticated passthrough to any ZEDCloud API path without a dedicated method; " +
        "path is API-relative and begins with /v1 or /v2. " +
        "GET runs immediately; " +
        "POST, PUT, and DELETE default to dryRun=true and every live write needs confirm=true. " +
        "Request bodies and responses are stored with secret-shaped fields (obkey, token, pemKey, passwords, keys, client scripts, download links) replaced by presence + fingerprint. " +
        "Login, logout, session-token, EdgeView client-script, and installer-link paths are refused — use mintSessionToken, setEdgeview, or createSingleUseImage, which keep those values in vault.",
      arguments: z.object({
        method: z.enum(["GET", "POST", "PUT", "DELETE"]).default("GET")
          .describe("HTTP method"),
        path: z.string().describe(
          "API-relative path, e.g. /v1/apps/images/baseos/latest",
        ),
        query: z.record(z.string(), z.string()).default({}).describe(
          "Query parameters",
        ),
        body: z.record(z.string(), z.unknown()).default({}).describe(
          "JSON request body for POST/PUT",
        ),
        dryRun: z.boolean().default(true).describe(
          "Writes only (POST/PUT/DELETE): default true records the request without sending it. Ignored for GET.",
        ),
        confirm: confirmArg,
      }),
      execute: async (
        args: {
          method: string;
          path: string;
          query: Record<string, string>;
          body: Record<string, unknown>;
          dryRun: boolean;
          confirm: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("{method}: starting", { method: "apiRequest" });
        const canonical = canonicalApiPath(args.path);
        if (SECRET_PATHS.test(canonical)) {
          throw new Error(
            `apiRequest: ${args.path} returns or creates a credential; use mintSessionToken, setEdgeview, or createSingleUseImage, which store it in vault`,
          );
        }
        const write = args.method !== "GET";
        // A raw write can reach any action the dedicated methods gate
        // (offboard, purge, debug enable, a full-config PUT), so every live
        // write needs confirm.
        requireConfirm("apiRequest", {
          needed: write,
          dryRun: args.dryRun,
          confirm: args.confirm,
          why:
            `a raw ${args.method} bypasses the dedicated methods' safety checks`,
        });
        const hasBody = write && Object.keys(args.body).length > 0;
        const name = instanceName(
          write && args.dryRun ? `${args.method}-dryrun` : args.method,
          args.path,
        ).slice(0, 96);
        context.logger.info(
          "apiRequest: {method} {path}{mode}",
          {
            method: args.method,
            path: args.path,
            mode: write && args.dryRun ? " (dry run)" : "",
          },
        );
        if (write && args.dryRun) {
          const handle = await context.writeResource("apiResult", name, {
            method: args.method,
            path: args.path,
            status: 0,
            data: {
              dryRun: true,
              query: args.query,
              body: hasBody ? await redactSecrets(args.body) : null,
            },
            requestedAt: new Date().toISOString(),
          });
          return { dataHandles: [handle] };
        }
        const { status, data } = await apiFetch(
          context.globalArgs,
          args.method,
          args.path,
          {
            query: args.query,
            body: hasBody ? args.body : undefined,
          },
        );
        if (write) checkZsrv(args.method, args.path, status, data, args.body);
        const handle = await context.writeResource("apiResult", name, {
          method: args.method,
          path: args.path,
          status,
          data: await redactSecrets(data),
          requestedAt: new Date().toISOString(),
        });
        context.logger.info("{method} {path} -> {status}", {
          method: args.method,
          path: args.path,
          status,
        });
        return { dataHandles: [handle] };
      },
    },
  },
};
