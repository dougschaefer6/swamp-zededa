import {
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import {
  apiFetch,
  checkZsrv,
  clearTokenCache,
  decodeOpaque,
  fetchPages,
  isSecretKey,
  type MethodContext,
  mintSession,
  pickList,
  redactSecrets,
  resolveAppInstanceId,
  resolveNodeId,
  resolveToken,
  retryPolicy,
  scrubSecrets,
  secretValuesIn,
  ZedcloudApiError,
} from "./_client.ts";
import { canonicalApiPath, model, validateNodeConfig } from "./zededa.ts";

Deno.test("decodeOpaque decodes base64 JSON to text and parsed JSON", () => {
  const out = decodeOpaque(btoa('{"state":"ok","n":2}'));
  assertEquals(out.text, '{"state":"ok","n":2}');
  assertEquals(out.json, { state: "ok", n: 2 });
  assertEquals(out.bytes, 20);
});

Deno.test("decodeOpaque keeps non-JSON text with json null", () => {
  const out = decodeOpaque(btoa("plain status"));
  assertEquals(out.text, "plain status");
  assertEquals(out.json, null);
});

Deno.test("decodeOpaque tolerates empty, missing, and invalid input", () => {
  assertEquals(decodeOpaque(undefined), { text: null, json: null, bytes: 0 });
  assertEquals(decodeOpaque(""), { text: null, json: null, bytes: 0 });
  assertEquals(decodeOpaque("%%%not-base64"), {
    text: null,
    json: null,
    bytes: 0,
  });
});

Deno.test("decodeOpaque reports byte count for non-UTF-8 binary", () => {
  const out = decodeOpaque(btoa(String.fromCharCode(0xff, 0xfe, 0x00)));
  assertEquals(out.text, null);
  assertEquals(out.bytes, 3);
});

Deno.test("pickList unwraps the snapshots envelope", () => {
  assertEquals(pickList({ snapshots: [{ id: "a" }] }), [{ id: "a" }]);
  assertEquals(pickList({ list: [1] }), [1]);
  assertEquals(pickList(null), []);
});

// ---------------------------------------------------------------------------
// Model-level tests against a stubbed fetch. No network is touched.
// ---------------------------------------------------------------------------

type Call = {
  method: string;
  url: string;
  body: unknown;
  auth: string | null;
};

/** Install a fetch stub that answers by path and records every call. */
function stubFetch(
  routes: Record<string, { status?: number; body: unknown }>,
): { calls: Call[]; restore: () => void } {
  const calls: Call[] = [];
  const orig = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    calls.push({
      method,
      url: url.pathname + url.search,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
      auth: new Headers(init?.headers).get("authorization"),
    });
    const r = routes[`${method} ${url.pathname}`];
    if (!r) {
      return Promise.resolve(
        new Response('{"error":"no route"}', { status: 404 }),
      );
    }
    return Promise.resolve(
      new Response(JSON.stringify(r.body), { status: r.status ?? 200 }),
    );
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = orig) };
}

/** Minimal method context that captures written resources. */
function fakeContext(): {
  ctx: MethodContext;
  written: { spec: string; name: string; data: Record<string, unknown> }[];
} {
  const written: {
    spec: string;
    name: string;
    data: Record<string, unknown>;
  }[] = [];
  const ctx: MethodContext = {
    globalArgs: {
      zedcloudUrl: "https://zedcontrol.example.com",
      apiToken: "test-token",
      username: "",
      password: "",
      timeoutMs: 5000,
    },
    logger: { info: () => {}, warning: () => {} },
    writeResource: (spec, name, data) => {
      written.push({ spec, name, data });
      return Promise.resolve({ name, spec } as never);
    },
  };
  return { ctx, written };
}

const NODE = {
  id: "node-1",
  name: "edge-a",
  serialno: "SN-TEST-0001",
  modelId: "model-1",
  interfaces: [{ intfname: "eth0", tags: { role: "uplink" } }],
  obkey: "fixture-onboard-value",
  baseOsRetryCounter: 2,
};

Deno.test("retryNodeBaseOsUpgrade dry run sends no PUT", async () => {
  const f = stubFetch({ "GET /api/v1/devices/id/node-1": { body: NODE } });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.retryNodeBaseOsUpgrade.execute(
      { id: "node-1", name: "", serialNo: "", dryRun: true },
      ctx,
    );
    assertEquals(f.calls.filter((c) => c.method === "PUT").length, 0);
    assertEquals(written[0].spec, "mutationResult");
    assertEquals(written[0].name, "retryNodeBaseOsUpgrade-dryrun-node-1");
    assertEquals(written[0].data.status, 0);
    const data = written[0].data.data as Record<string, unknown>;
    assertEquals(data.dryRun, true);
    assertEquals(data.nodeName, "edge-a");
    assertEquals(
      (data.request as { path: string }).path,
      "/v1/devices/id/node-1/baseos/upgrade/retry",
    );
  } finally {
    f.restore();
  }
});

Deno.test("retryNodeBaseOsUpgrade live sends the PUT", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": { body: NODE },
    "PUT /api/v1/devices/id/node-1/baseos/upgrade/retry": {
      body: { objectId: "node-1" },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.retryNodeBaseOsUpgrade.execute(
      { id: "node-1", name: "", serialNo: "", dryRun: false },
      ctx,
    );
    assertEquals(f.calls.filter((c) => c.method === "PUT").length, 1);
    assertEquals(written[0].data.status, 200);
  } finally {
    f.restore();
  }
});

Deno.test("setNodePublishState never records the device config body", async () => {
  const f = stubFetch({ "GET /api/v1/devices/id/node-1": { body: NODE } });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.setNodePublishState.execute(
      {
        id: "node-1",
        name: "",
        serialNo: "",
        state: "publish",
        dryRun: true,
        confirm: false,
      },
      ctx,
    );
    const req = (written[0].data.data as { request: { body: unknown } })
      .request;
    assertEquals((req.body as { omitted: boolean }).omitted, true);
    assertEquals(
      JSON.stringify(written).includes("fixture-onboard-value"),
      false,
    );
  } finally {
    f.restore();
  }
});

Deno.test("setNodeDebug enable refuses to run live without confirm", async () => {
  const f = stubFetch({ "GET /api/v1/devices/id/node-1": { body: NODE } });
  try {
    const { ctx } = fakeContext();
    const err = await assertRejects(() =>
      model.methods.setNodeDebug.execute(
        {
          id: "node-1",
          name: "",
          serialNo: "",
          enabled: true,
          expiryMinutes: 30,
          confirm: false,
          dryRun: false,
        },
        ctx,
      )
    );
    assertStringIncludes(String(err), "confirm=true");
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("setNodeDebug enable live sends debugKnob and expiry", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": { body: NODE },
    "PUT /api/v1/devices/id/node-1/debug/enable": { body: {} },
  });
  try {
    const { ctx } = fakeContext();
    await model.methods.setNodeDebug.execute(
      {
        id: "node-1",
        name: "",
        serialNo: "",
        enabled: true,
        expiryMinutes: 30,
        confirm: true,
        dryRun: false,
      },
      ctx,
    );
    const put = f.calls.find((c) => c.method === "PUT");
    assertEquals(put?.body, { debugKnob: true, expiry: "30" });
  } finally {
    f.restore();
  }
});

Deno.test("getAppInstanceOpaqueStatus resolves a name and decodes", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/instances/name/web": { body: { id: "app-9" } },
    "GET /api/v1/apps/instances/id/app-9/opaque-status": {
      body: { id: "app-9", opaqueAppInstanceStatus: btoa('{"ok":true}') },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getAppInstanceOpaqueStatus.execute(
      { id: "", name: "web" },
      ctx,
    );
    const d = written[0].data.data as Record<string, unknown>;
    assertEquals(d.decodedJson, { ok: true });
    assertEquals(written[0].name, "appOpaqueStatus-app-9");
  } finally {
    f.restore();
  }
});

Deno.test("getAppInstanceFlowlog surfaces HTTP errors", async () => {
  const f = stubFetch({});
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods.getAppInstanceFlowlog.execute(
          {
            id: "app-9",
            name: "",
            mode: "toptalkers",
            startTime: "",
            endTime: "",
            metricType: "FLOW_LOG_METRIC_BYTES",
            pageSize: 10,
          },
          ctx,
        ),
      Error,
      "HTTP 404",
    );
  } finally {
    f.restore();
  }
});

Deno.test("getNodeAttestation writes the raw response as detail", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/name/edge-a": { body: { id: "node-1" } },
    "GET /api/v1/devices/id/node-1/attestation": { body: { pcrs: [1] } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getNodeAttestation.execute(
      { id: "", name: "edge-a", serialNo: "" },
      ctx,
    );
    assertEquals(written[0].spec, "detail");
    assertEquals(written[0].data.data, { pcrs: [1] });
  } finally {
    f.restore();
  }
});

// ---------------------------------------------------------------------------
// Client: request construction, timeouts, token exchange.
// ---------------------------------------------------------------------------

Deno.test("apiFetch sends bearer auth, query params, and JSON body", async () => {
  const f = stubFetch({ "POST /api/v1/things": { body: { ok: true } } });
  try {
    const { ctx } = fakeContext();
    const out = await apiFetch(
      { ...ctx.globalArgs, zedcloudUrl: "https://zedcontrol.example.com/api/" },
      "POST",
      "/v1/things",
      { query: { a: 1, skip: undefined, empty: "" }, body: { x: 1 } },
    );
    assertEquals(out, { status: 200, data: { ok: true } });
    assertEquals(f.calls[0].url, "/api/v1/things?a=1");
    assertEquals(f.calls[0].auth, "Bearer test-token");
    assertEquals(f.calls[0].body, { x: 1 });
  } finally {
    f.restore();
  }
});

Deno.test("apiFetch aborts a hung request after timeoutMs", async () => {
  const orig = globalThis.fetch;
  globalThis.fetch =
    ((_i: unknown, init?: RequestInit) =>
      new Promise((_res, rej) => {
        init?.signal?.addEventListener("abort", () =>
          rej(new DOMException("aborted", "AbortError")));
      })) as typeof fetch;
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () => apiFetch({ ...ctx.globalArgs, timeoutMs: 10 }, "GET", "/v1/x"),
      DOMException,
    );
  } finally {
    globalThis.fetch = orig;
  }
});

Deno.test("apiFetch keeps a non-JSON body as text", async () => {
  const orig = globalThis.fetch;
  globalThis.fetch =
    (() =>
      Promise.resolve(new Response("plain", { status: 200 }))) as typeof fetch;
  try {
    const { ctx } = fakeContext();
    const out = await apiFetch(ctx.globalArgs, "GET", "/v1/x");
    assertEquals(out.data, "plain");
  } finally {
    globalThis.fetch = orig;
  }
});

const LOGIN = {
  token: { base64: "auth-tok" },
  detailedUser: { enterpriseId: "ent-1" },
  enterprise: { apiTokenExpiryInSeconds: 1000 },
};

Deno.test("mintSession runs the two-step exchange without auth on login", async () => {
  const f = stubFetch({
    "POST /api/v1/login": { body: LOGIN },
    "POST /api/v1/sessions/token/self": {
      body: {
        token: { base64: "sess-0001", expires: "2027-01-01T00:00:00Z" },
        detailedUser: { username: "alice@example.com" },
      },
    },
  });
  try {
    const { ctx } = fakeContext();
    const s = await mintSession(
      { ...ctx.globalArgs, username: "alice@example.com", password: "pw" },
    );
    assertEquals(f.calls[0].auth, null);
    assertEquals(f.calls[0].body, {
      usernameAtRealm: "alice@example.com",
      password: "pw",
      verboseDetailedUser: true,
      verboseEnterprise: true,
    });
    assertEquals(f.calls[1].auth, "Bearer auth-tok");
    assertEquals(f.calls[1].body, { enterpriseId: "ent-1", expires: 1000 });
    assertEquals(s, {
      token: "sess-0001",
      expiresAt: "2027-01-01T00:00:00Z",
      enterpriseId: "ent-1",
      userName: "alice@example.com",
    });
  } finally {
    f.restore();
  }
});

Deno.test("mintSession accepts the documented apiToken.base64 shape", async () => {
  const f = stubFetch({
    "POST /api/v1/login": { body: LOGIN },
    "POST /api/v1/sessions/token/self": {
      body: { apiToken: { base64: "alt-tok", expiresAt: "later" } },
    },
  });
  try {
    const { ctx } = fakeContext();
    const s = await mintSession(
      { ...ctx.globalArgs, username: "bob@example.com", password: "pw" },
      3600,
    );
    assertEquals(s.token, "alt-tok");
    assertEquals(s.expiresAt, "later");
    assertEquals(f.calls[1].body, { enterpriseId: "ent-1", expires: 3600 });
  } finally {
    f.restore();
  }
});

Deno.test("mintSession fails without credentials or with an empty login", async () => {
  const { ctx } = fakeContext();
  await assertRejects(
    () => mintSession(ctx.globalArgs),
    Error,
    "username and .password",
  );
  const f = stubFetch({ "POST /api/v1/login": { body: {} } });
  try {
    await assertRejects(
      () => mintSession({ ...ctx.globalArgs, username: "u", password: "p" }),
      Error,
      "returned no token.base64",
    );
  } finally {
    f.restore();
  }
});

Deno.test("mintSession fails when the session exchange returns no token", async () => {
  const f = stubFetch({
    "POST /api/v1/login": { body: LOGIN },
    "POST /api/v1/sessions/token/self": { body: { other: 1 } },
  });
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () => mintSession({ ...ctx.globalArgs, username: "u", password: "p" }),
      Error,
      "returned no token value (response keys: other)",
    );
  } finally {
    f.restore();
  }
});

Deno.test("resolveToken prefers apiToken and refuses with no credentials", async () => {
  const { ctx } = fakeContext();
  assertEquals(await resolveToken(ctx.globalArgs), "test-token");
  await assertRejects(
    () => resolveToken({ ...ctx.globalArgs, apiToken: "" }),
    Error,
    "No credentials configured",
  );
});

Deno.test("resolveNodeId resolves by serial and rejects empty refs", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/serial/SN%20TEST%203": { body: { id: "node-7" } },
    "GET /api/v1/devices/name/missing": { body: {} },
  });
  try {
    const { ctx } = fakeContext();
    const g = ctx.globalArgs;
    assertEquals(await resolveNodeId(g, { serialNo: "SN TEST 3" }), "node-7");
    await assertRejects(() => resolveNodeId(g, {}), Error, "Provide one of");
    await assertRejects(
      () => resolveNodeId(g, { name: "missing" }),
      Error,
      "No edge node found for name missing",
    );
    await assertRejects(
      () => resolveAppInstanceId(g, {}),
      Error,
      "id or name",
    );
  } finally {
    f.restore();
  }
});

// ---------------------------------------------------------------------------
// Session methods.
// ---------------------------------------------------------------------------

Deno.test("getSession records a fingerprint, never the token", async () => {
  const f = stubFetch({
    "GET /api/v1/sessions/self": {
      body: { user: { enterpriseId: "ent-1", username: "alice@example.com" } },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getSession.execute({} as never, ctx);
    assertEquals(written[0].spec, "sessionInfo");
    assertEquals(written[0].name, "current");
    assertEquals(written[0].data.enterpriseId, "ent-1");
    assertEquals(written[0].data.userName, "alice@example.com");
    assertEquals(written[0].data.tokenLength, "test-token".length);
    assertEquals(written[0].data.fingerprint, "oken");
    assertEquals(JSON.stringify(written).includes("test-token"), false);
  } finally {
    f.restore();
  }
});

Deno.test("mintSessionToken writes expiry and fingerprint, not the token", async () => {
  const f = stubFetch({
    "POST /api/v1/login": { body: LOGIN },
    "POST /api/v1/sessions/token/self": {
      body: { token: { base64: "minted-secret-wxyz", expires: "2027" } },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    ctx.globalArgs = {
      ...ctx.globalArgs,
      username: "bob@example.com",
      password: "pw",
    };
    await model.methods.mintSessionToken.execute(
      { expiresSeconds: 7200 },
      ctx,
    );
    assertEquals(f.calls[1].body, { enterpriseId: "ent-1", expires: 7200 });
    // The token value goes only to the sensitive credential resource...
    // The first credential write is the vault probe; the last holds the token.
    const creds = written.filter((w) => w.spec === "credential");
    assertEquals(creds.length, 2);
    assertEquals(creds[0].data.value, "pending-mint");
    // The probe never touches the real token's instance.
    assertEquals(creds[0].name, "session-token-probe-bob-example.com");
    const cred = creds[1];
    assertEquals(cred.name, "session-token-bob-example.com");
    assertEquals(cred.data.value, "minted-secret-wxyz");
    assertEquals(cred.data.expiresAt, "2027");
    assertStringIncludes(String(cred.data.fingerprint), "sha256:");
    // ...and the clear-text sessionInfo record never carries it.
    const info = written.find((w) => w.spec === "sessionInfo")!;
    assertEquals(info.name, "minted");
    assertEquals(info.data.fingerprint, "wxyz");
    assertEquals(info.data.expiresAt, "2027");
    assertEquals(JSON.stringify(info).includes("minted-secret"), false);
  } finally {
    f.restore();
  }
});

// ---------------------------------------------------------------------------
// Read methods.
// ---------------------------------------------------------------------------

Deno.test("getStatus derives counts from totalPages and nested version", async () => {
  const f = stubFetch({
    "GET /api/v1/cloud/version": {
      body: { version: { comp: "zedcloud", ver: "19.2.29" } },
    },
    "GET /api/v1/enterprises/self": { body: { id: "ent-1", name: "Acme" } },
    "GET /api/v1/devices": { body: { list: [{}], next: { totalPages: 12 } } },
    "GET /api/v1/apps/instances": { body: { list: [{}, {}] } },
    "GET /api/v1/projects": { body: { list: [], next: { totalPages: 0 } } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getStatus.execute({} as never, ctx);
    const d = written[0].data;
    assertEquals(d.controllerVersion, "zedcloud 19.2.29");
    assertEquals(d.enterpriseName, "Acme");
    assertEquals(d.nodeCount, 12);
    assertEquals(d.appInstanceCount, 2);
    assertEquals(d.projectCount, 0);
    const dev = f.calls.find((c) => c.url.startsWith("/api/v1/devices"));
    assertStringIncludes(dev!.url, "next.pageSize=1");
    assertStringIncludes(dev!.url, "summary=true");
  } finally {
    f.restore();
  }
});

Deno.test("getStatus fails when a probe fails", async () => {
  const f = stubFetch({});
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () => model.methods.getStatus.execute({} as never, ctx),
      Error,
      "HTTP 404",
    );
  } finally {
    f.restore();
  }
});

Deno.test("inventory records a failed kind as failed, not as an empty count", async () => {
  const f = stubFetch({
    "GET /api/v1/projects": { body: { list: [{ id: "p1" }] } },
    // nodes route missing -> 404 -> collection marked failed
  });
  try {
    const { ctx, written } = fakeContext();
    const infos: string[] = [];
    ctx.logger.info = (m) => infos.push(m);
    await model.methods.inventory.execute(
      {
        kinds: ["projects", "nodes"],
        pageSize: 50,
        maxPages: 5,
        projectName: "lab",
      },
      ctx,
    );
    assertEquals(written.map((w) => w.name), ["projects", "nodes"]);
    assertEquals(written[0].data.count, 1);
    assertEquals(written[0].data.failed, false);
    assertEquals(written[0].data.error, "");
    assertEquals(written[1].data.failed, true);
    assertStringIncludes(String(written[1].data.error), "HTTP 404");
    // Failures surface at info with a WARNING: prefix (warning is hidden).
    assertEquals(infos.filter((m) => m.startsWith("WARNING:")).length, 2);
    assertStringIncludes(f.calls[0].url, "next.pageSize=50");
    assertStringIncludes(f.calls[0].url, "projectName=lab");
  } finally {
    f.restore();
  }
});

Deno.test("listNodes passes filters and paging", async () => {
  const f = stubFetch({
    "GET /api/v1/devices": {
      body: { list: [{ id: "n1" }], next: { pageNum: 2 } },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.listNodes.execute({
      namePattern: "edge*",
      projectName: "",
      adminState: "ADMIN_STATE_ACTIVE",
      pageSize: 10,
      pageNum: 2,
      maxPages: 5,
    }, ctx);
    const q = new URLSearchParams(f.calls[0].url.split("?")[1]);
    assertEquals(q.get("namePattern"), "edge*");
    assertEquals(q.get("projectName"), null);
    assertEquals(q.get("adminState"), "ADMIN_STATE_ACTIVE");
    assertEquals(q.get("next.pageNum"), "2");
    assertEquals(written[0].name, "nodes-page-2");
    assertEquals(written[0].data.next, { pageNum: 2 });
  } finally {
    f.restore();
  }
});

Deno.test("getNode resolves by name and writes detail", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/name/edge-a": { body: { id: "node-1" } },
    "GET /api/v1/devices/id/node-1": { body: NODE },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getNode.execute(
      { id: "", name: "edge-a", serialNo: "" },
      ctx,
    );
    assertEquals(written[0].name, "node-node-1");
    const d = written[0].data.data as Record<string, unknown>;
    assertEquals(d.name, "edge-a");
    assertEquals(d.serialno, "SN-TEST-0001");
    // The onboarding key is replaced by presence + fingerprint.
    assertEquals((d.obkey as { present: boolean }).present, true);
    assertStringIncludes(
      String((d.obkey as { fingerprint: string }).fingerprint),
      "sha256:",
    );
    assertEquals(
      JSON.stringify(written).includes("fixture-onboard-value"),
      false,
    );
  } finally {
    f.restore();
  }
});

Deno.test("getNode with no reference fails before any request", async () => {
  const f = stubFetch({});
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods.getNode.execute({ id: "", name: "", serialNo: "" }, ctx),
      Error,
      "Provide one of",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("getNodeStatus combines status and info", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1/status": { body: { runState: "ONLINE" } },
    "GET /api/v1/devices/id/node-1/status/info": { body: { cpu: 4 } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getNodeStatus.execute(
      { id: "node-1", name: "", serialNo: "" },
      ctx,
    );
    assertEquals(written[0].name, "nodeStatus-node-1");
    assertEquals(written[0].data.data, {
      status: { runState: "ONLINE" },
      info: { cpu: 4 },
    });
  } finally {
    f.restore();
  }
});

Deno.test("fleetHealth rolls up run states and EVE versions", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/status": {
      body: {
        list: [
          {
            id: "a",
            runState: "RUN_STATE_ONLINE",
            swInfo: { swVersion: "12" },
          },
          { id: "b", runState: "RUN_STATE_OFFLINE", eveVersion: "12" },
          {
            id: "c",
            runState: "RUN_STATE_SUSPECT",
            runStateErr: { description: "no heartbeat" },
          },
          { id: "d", runState: "RUN_STATE_PROVISIONED" },
        ],
      },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.fleetHealth.execute(
      { projectName: "", pageSize: 100, maxPages: 5 },
      ctx,
    );
    const d = written[0].data;
    assertEquals(d.nodeCount, 4);
    assertEquals(d.online, 1);
    assertEquals(d.offline, 2);
    assertEquals(d.unknown, 1);
    assertEquals(d.truncated, false);
    assertEquals(d.eveVersions, { "12": 2, unknown: 2 });
    assertEquals((d.nodes as { error: string }[])[2].error, "no heartbeat");
  } finally {
    f.restore();
  }
});

Deno.test("getNodeEvents writes the event collection", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1/events": { body: { list: [{ e: 1 }] } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getNodeEvents.execute(
      { id: "node-1", name: "", pageSize: 25, maxPages: 5 },
      ctx,
    );
    assertStringIncludes(f.calls[0].url, "next.pageSize=25");
    assertEquals(written[0].name, "events-node-1");
    assertEquals(written[0].data.count, 1);
  } finally {
    f.restore();
  }
});

Deno.test("getNodeMetrics requests the metric window", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1/timeSeries/MEMORY_UTILIZATION": {
      body: { list: [1, 2, 3] },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getNodeMetrics.execute({
      id: "node-1",
      name: "",
      metricType: "MEMORY_UTILIZATION",
      startTime: "2026-12-01T00:00:00Z",
      endTime: "",
    }, ctx);
    assertStringIncludes(f.calls[0].url, "startTime=2026-12-01T00");
    assertEquals(f.calls[0].url.includes("endTime"), false);
    assertEquals(written[0].spec, "metrics");
    assertEquals(written[0].name, "node-1-MEMORY_UTILIZATION");
    assertEquals(written[0].data.count, 3);
  } finally {
    f.restore();
  }
});

Deno.test("getNodeEdgeviewStatus and getNodeRawMetrics read their sub-paths", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1/status/edgeview": { body: { on: false } },
    "GET /api/v1/devices/id/node-1/status/metrics/raw": { body: { cpu: 3 } },
  });
  try {
    const { ctx, written } = fakeContext();
    const ref = { id: "node-1", name: "", serialNo: "" };
    await model.methods.getNodeEdgeviewStatus.execute(ref, ctx);
    await model.methods.getNodeRawMetrics.execute(ref, ctx);
    assertEquals(written[0].name, "nodeEdgeviewStatus-node-1");
    assertEquals(written[0].data.data, { on: false });
    assertEquals(written[1].name, "nodeRawMetrics-node-1");
    assertEquals(written[1].data.data, { cpu: 3 });
    assertEquals(f.calls.every((c) => c.method === "GET"), true);
  } finally {
    f.restore();
  }
});

Deno.test("listAppInstances passes filters", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/instances": {
      body: { list: [{ id: "a" }, { id: "b" }] },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.listAppInstances.execute(
      { namePattern: "web", projectName: "lab", pageSize: 5, maxPages: 5 },
      ctx,
    );
    assertStringIncludes(f.calls[0].url, "namePattern=web");
    assertStringIncludes(f.calls[0].url, "projectName=lab");
    assertEquals(written[0].name, "app-instances");
    assertEquals(written[0].data.count, 2);
  } finally {
    f.restore();
  }
});

Deno.test("getAppInstanceStatus addresses by name and requires a reference", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/instances/name/web%201": { body: { id: "app-9" } },
    "GET /api/v1/apps/instances/id/app-9/status": {
      body: { runState: "RUNNING" },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getAppInstanceStatus.execute(
      { id: "", name: "web 1" },
      ctx,
    );
    // Keyed by the resolved id, so name and id address one instance.
    assertEquals(written[0].name, "appInstanceStatus-app-9");
    assertEquals(written[0].data.id, "app-9");
    await assertRejects(
      () =>
        model.methods.getAppInstanceStatus.execute({ id: "", name: "" }, ctx),
      Error,
      "Provide one of",
    );
  } finally {
    f.restore();
  }
});

Deno.test("getAppInstanceLogs reads the log page", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/instances/id/app-9/logs": { body: { list: ["l1"] } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getAppInstanceLogs.execute(
      { id: "app-9", pageSize: 50, maxPages: 5 },
      ctx,
    );
    assertStringIncludes(f.calls[0].url, "next.pageSize=50");
    assertEquals(written[0].name, "logs-app-9");
    assertEquals(written[0].data.items, ["l1"]);
  } finally {
    f.restore();
  }
});

Deno.test("listAppInstanceSnapshots reads snapshot state when asked", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/instances/id/app-9/snapshots": {
      body: { snapshots: [{ id: "s1" }] },
    },
    "GET /api/v1/apps/instances/snapshot/id/s1/state": {
      body: { state: "READY" },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.listAppInstanceSnapshots.execute(
      { id: "app-9", name: "", snapshotId: "" },
      ctx,
    );
    assertEquals(written.length, 1);
    assertEquals(written[0].data.count, 1);
    await model.methods.listAppInstanceSnapshots.execute(
      { id: "app-9", name: "", snapshotId: "s1" },
      ctx,
    );
    assertEquals(written[2].name, "appSnapshotState-s1");
    assertEquals(written[2].data.data, { state: "READY" });
  } finally {
    f.restore();
  }
});

Deno.test("getAppInstanceFlowlog toptalkers sends metric and cursor params", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/instances/id/app-9/flowlog/toptalkers": {
      body: { list: [{ ip: "192.0.2.10" }] },
    },
    "GET /api/v1/apps/instances/id/app-9/flowlog/classification": {
      body: { list: [] },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    const base = {
      id: "app-9",
      name: "",
      startTime: "",
      endTime: "",
      metricType: "FLOW_LOG_METRIC_PACKETS",
      pageSize: 10,
    };
    await model.methods.getAppInstanceFlowlog.execute(
      { ...base, mode: "toptalkers" },
      ctx,
    );
    await model.methods.getAppInstanceFlowlog.execute(
      { ...base, mode: "classification" },
      ctx,
    );
    assertStringIncludes(f.calls[0].url, "metricType=FLOW_LOG_METRIC_PACKETS");
    assertStringIncludes(f.calls[0].url, "Cursor.pageSize=10");
    assertEquals(f.calls[1].url.includes("metricType"), false);
    assertEquals(written[0].name, "flowlog-toptalkers-app-9");
    assertEquals(written[1].name, "flowlog-classification-app-9");
  } finally {
    f.restore();
  }
});

Deno.test("getAppInstanceEvents passes severity and window", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/instances/id/app-9/events": { body: { list: [1] } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getAppInstanceEvents.execute({
      id: "app-9",
      name: "",
      startTime: "",
      endTime: "2026-12-14T00:00:00Z",
      severity: "SEVERITY_ERROR",
      pageSize: 20,
      maxPages: 5,
    }, ctx);
    assertStringIncludes(f.calls[0].url, "severity=SEVERITY_ERROR");
    assertStringIncludes(f.calls[0].url, "endTime=");
    assertEquals(written[0].name, "app-events-app-9");
  } finally {
    f.restore();
  }
});

Deno.test("getAppInstanceMetrics writes appInstanceMetrics", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/instances/id/app-9/timeSeries/CPU_USAGE": {
      body: { list: [1, 2] },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getAppInstanceMetrics.execute({
      id: "app-9",
      name: "",
      metricType: "CPU_USAGE",
      startTime: "",
      endTime: "",
    }, ctx);
    assertEquals(written[0].spec, "appInstanceMetrics");
    assertEquals(written[0].name, "app-9-CPU_USAGE");
    assertEquals(written[0].data.appInstanceId, "app-9");
    assertEquals(written[0].data.count, 2);
  } finally {
    f.restore();
  }
});

Deno.test("getNodeOnboarding records key presence and fingerprint, never the key", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1/onboarding": {
      body: {
        serialno: "SN-TEST-0001",
        obkey: "fixture-onboard-value",
        token: "claim-fake",
        onboarding: { pemCert: "CERT-PLACEHOLDER", pemKey: "KEY-PLACEHOLDER" },
      },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getNodeOnboarding.execute(
      { id: "node-1", name: "" },
      ctx,
    );
    assertEquals(written[0].name, "nodeOnboarding-node-1");
    const d = written[0].data.data as Record<string, unknown>;
    assertEquals(d.serialno, "SN-TEST-0001");
    assertEquals((d.obkey as { present: boolean }).present, true);
    assertEquals((d.token as { present: boolean }).present, true);
    const ob = d.onboarding as Record<string, unknown>;
    assertEquals(ob.pemCert, "CERT-PLACEHOLDER");
    assertEquals((ob.pemKey as { present: boolean }).present, true);
    const text = JSON.stringify(written);
    assertEquals(text.includes("fixture-onboard-value"), false);
    assertEquals(text.includes("claim-fake"), false);
    assertEquals(text.includes("KEY-PLACEHOLDER"), false);
  } finally {
    f.restore();
  }
});

// ---------------------------------------------------------------------------
// Mutating methods — request construction only, against the stub.
// ---------------------------------------------------------------------------

const NEW_NODE_ARGS = {
  name: "edge-b",
  title: "Edge B",
  projectId: "p1",
  modelId: "m1",
  serialNo: "SN-TEST-0002",
  description: "",
  adminState: "ADMIN_STATE_REGISTERED",
  tags: {},
};

Deno.test("createNode builds the device body and omits empty optionals", async () => {
  const f = stubFetch({
    "POST /api/v1/devices": { body: { objectId: "node-new" } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.createNode.execute(NEW_NODE_ARGS, ctx);
    assertEquals(f.calls[0].body, {
      name: "edge-b",
      title: "Edge B",
      projectId: "p1",
      modelId: "m1",
      adminState: "ADMIN_STATE_REGISTERED",
      serialno: "SN-TEST-0002",
    });
    assertEquals(written[0].spec, "mutationResult");
    // Instance name carries the target, so two creates never collide.
    assertEquals(written[0].name, "createNode-edge-b");
    assertEquals(written[0].data.status, 200);
  } finally {
    f.restore();
  }
});

Deno.test("createNode adopts an existing node on 409 and redacts its secrets", async () => {
  const f = stubFetch({
    "POST /api/v1/devices": { status: 409, body: { error: "exists" } },
    "GET /api/v1/devices/name/edge-b": { body: NODE },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.createNode.execute(NEW_NODE_ARGS, ctx);
    assertEquals(written[0].data.status, 409);
    const d = written[0].data.data as {
      alreadyExisted: boolean;
      existing: { id: string };
    };
    assertEquals(d.alreadyExisted, true);
    assertEquals(d.existing.id, "node-1");
    assertEquals(
      JSON.stringify(written).includes("fixture-onboard-value"),
      false,
    );
  } finally {
    f.restore();
  }
});

Deno.test("createNode surfaces a controller rejection", async () => {
  const f = stubFetch({
    "POST /api/v1/devices": { status: 400, body: { error: "bad model" } },
  });
  try {
    const { ctx, written } = fakeContext();
    await assertRejects(
      () => model.methods.createNode.execute(NEW_NODE_ARGS, ctx),
      Error,
      "HTTP 400",
    );
    assertEquals(written.length, 0);
    // A POST is never retried.
    assertEquals(f.calls.length, 1);
  } finally {
    f.restore();
  }
});

Deno.test("createSingleUseImage stores the link only in the sensitive credential", async () => {
  const f = stubFetch({
    "POST /api/v1/devices/id/node-1/suimage": { body: { ok: 1 } },
    "GET /api/v1/devices/id/node-1/suimage/link": {
      body: { url: "https://dl.example.com/x?sig=fixture-sig" },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.createSingleUseImage.execute(
      { id: "node-1", name: "", eveImageName: "eve-13" },
      ctx,
    );
    assertEquals(f.calls[0].body, { imageName: "eve-13" });
    const cred = written.find((w) => w.spec === "credential")!;
    assertEquals(cred.name, "suimage-link-node-1");
    assertStringIncludes(String(cred.data.value), "fixture-sig");
    const mr = written.find((w) => w.spec === "mutationResult")!;
    assertEquals(mr.name, "createSingleUseImage-node-1");
    const link = (mr.data.data as {
      downloadLink: { present: boolean; fingerprint: string };
    }).downloadLink;
    assertEquals(link.present, true);
    assertEquals(link.fingerprint, cred.data.fingerprint);
    assertEquals(JSON.stringify(mr).includes("fixture-sig"), false);
  } finally {
    f.restore();
  }
});

Deno.test("setNodeState defaults to a dry run that sends nothing", async () => {
  const f = stubFetch({});
  try {
    const { ctx, written } = fakeContext();
    await model.methods.setNodeState.execute(
      {
        id: "node-1",
        name: "",
        action: "reboot",
        dryRun: true,
        confirm: false,
      },
      ctx,
    );
    assertEquals(f.calls.length, 0);
    assertEquals(written[0].name, "node-reboot-dryrun-node-1");
    assertEquals(written[0].data.status, 0);
  } finally {
    f.restore();
  }
});

Deno.test("setNodeState maps preparePowerOff to its path when live", async () => {
  const f = stubFetch({
    "PUT /api/v1/devices/id/node-1/preparepoweroff": { body: {} },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.setNodeState.execute(
      {
        id: "node-1",
        name: "",
        action: "preparePowerOff",
        dryRun: false,
        confirm: false,
      },
      ctx,
    );
    assertEquals(f.calls[0].method, "PUT");
    assertEquals(written[0].name, "node-preparePowerOff-node-1");
  } finally {
    f.restore();
  }
});

Deno.test("setNodeState offboard and deactivate refuse to run live without confirm", async () => {
  const f = stubFetch({});
  try {
    const { ctx } = fakeContext();
    for (const action of ["offboard", "deactivate"]) {
      await assertRejects(
        () =>
          model.methods.setNodeState.execute(
            { id: "node-1", name: "", action, dryRun: false, confirm: false },
            ctx,
          ),
        Error,
        "confirm=true",
      );
    }
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("setNodeState offboard runs with confirm", async () => {
  const f = stubFetch({
    "PUT /api/v1/devices/id/node-1/offboard": { body: {} },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.setNodeState.execute(
      {
        id: "node-1",
        name: "",
        action: "offboard",
        dryRun: false,
        confirm: true,
      },
      ctx,
    );
    assertEquals(f.calls[0].url, "/api/v1/devices/id/node-1/offboard");
    assertEquals(written[0].name, "node-offboard-node-1");
  } finally {
    f.restore();
  }
});

Deno.test("setEdgeview stores the client script only in the sensitive credential", async () => {
  const f = stubFetch({
    "PUT /api/v1/devices/id/node-1/edgeview/enable": { body: {} },
    "PUT /api/v1/devices/id/node-1/edgeview/disable": { body: {} },
    "GET /api/v1/devices/id/node-1/edgeview/clientscript": {
      body: { script: "#!/bin/sh fixture-edgeview-jwt" },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.setEdgeview.execute(
      {
        id: "node-1",
        name: "",
        enabled: true,
        fetchClientScript: true,
        dryRun: false,
        confirm: true,
      },
      ctx,
    );
    const mr = written.find((w) => w.spec === "mutationResult")!;
    assertEquals(mr.name, "edgeview-enable-node-1");
    const cs = (mr.data.data as {
      clientScript: { present: boolean; fingerprint: string };
    }).clientScript;
    assertEquals(cs.present, true);
    assertEquals(JSON.stringify(mr).includes("fixture-edgeview-jwt"), false);
    const cred = written.find((w) => w.spec === "credential")!;
    assertEquals(cred.name, "edgeview-clientscript-node-1");
    assertStringIncludes(String(cred.data.value), "fixture-edgeview-jwt");
    assertEquals(cs.fingerprint, cred.data.fingerprint);
    await model.methods.setEdgeview.execute(
      {
        id: "node-1",
        name: "",
        enabled: false,
        fetchClientScript: true,
        dryRun: false,
        confirm: false,
      },
      ctx,
    );
    assertEquals(f.calls.length, 3);
    assertEquals(written[written.length - 1].name, "edgeview-disable-node-1");
  } finally {
    f.restore();
  }
});

Deno.test("setEdgeview dry run sends nothing", async () => {
  const f = stubFetch({});
  try {
    const { ctx, written } = fakeContext();
    await model.methods.setEdgeview.execute(
      {
        id: "node-1",
        name: "",
        enabled: true,
        fetchClientScript: true,
        dryRun: true,
        confirm: false,
      },
      ctx,
    );
    assertEquals(f.calls.length, 0);
    assertEquals(written[0].name, "edgeview-enable-dryrun-node-1");
  } finally {
    f.restore();
  }
});

const EVE_IMAGE = {
  id: "img-0001",
  imageVersion: "13.4.0",
  name: "eve-13",
  imageType: "IMAGE_TYPE_EVE",
};

Deno.test("upgradeNodeBaseOs sends the full config to update, publish, then apply", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": { body: NODE },
    "GET /api/v1/apps/images/name/eve-13": { body: EVE_IMAGE },
    "PUT /api/v1/devices/id/node-1": { body: {} },
    "PUT /api/v1/devices/id/node-1/publish": { body: {} },
    "PUT /api/v1/devices/id/node-1/apply": { body: { done: 1 } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.upgradeNodeBaseOs.execute(
      {
        id: "node-1",
        name: "",
        baseImageName: "eve-13",
        forceUpgrade: false,
        dryRun: false,
        confirm: false,
      },
      ctx,
    );
    const puts = f.calls.filter((c) => c.method === "PUT");
    assertEquals(puts.map((c) => c.url), [
      "/api/v1/devices/id/node-1",
      "/api/v1/devices/id/node-1/publish",
      "/api/v1/devices/id/node-1/apply",
    ]);
    for (const p of puts) {
      assertEquals(p.body, {
        ...NODE,
        baseImage: [{
          uuid: "img-0001",
          version: "13.4.0",
          imageName: "eve-13",
          activate: true,
        }],
        baseOsForceUpgrade: false,
      });
    }
    assertEquals(written[0].name, "upgradeNodeBaseOs-node-1");
    assertEquals(
      JSON.stringify(written).includes("fixture-onboard-value"),
      false,
    );
  } finally {
    f.restore();
  }
});

Deno.test("upgradeNodeBaseOs dry run sends no PUT; forceUpgrade needs confirm", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": { body: NODE },
    "GET /api/v1/apps/images/name/eve-13": { body: EVE_IMAGE },
  });
  try {
    const { ctx, written } = fakeContext();
    const base = { id: "node-1", name: "", baseImageName: "eve-13" };
    await model.methods.upgradeNodeBaseOs.execute(
      { ...base, forceUpgrade: true, dryRun: true, confirm: false },
      ctx,
    );
    assertEquals(f.calls.filter((c) => c.method === "PUT").length, 0);
    assertEquals(written[0].name, "upgradeNodeBaseOs-dryrun-node-1");
    const before = f.calls.length;
    await assertRejects(
      () =>
        model.methods.upgradeNodeBaseOs.execute(
          { ...base, forceUpgrade: true, dryRun: false, confirm: false },
          ctx,
        ),
      Error,
      "confirm=true",
    );
    assertEquals(f.calls.length, before);
  } finally {
    f.restore();
  }
});

Deno.test("setNodePublishState live echoes the GET config as the body", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": { body: NODE },
    "PUT /api/v1/devices/id/node-1/unpublish": { body: { done: true } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.setNodePublishState.execute(
      {
        id: "node-1",
        name: "",
        serialNo: "",
        state: "unpublish",
        dryRun: false,
        confirm: true,
      },
      ctx,
    );
    const put = f.calls.find((c) => c.method === "PUT");
    assertEquals(put?.body, NODE);
    assertEquals(written[0].name, "node-unpublish-node-1");
    const req = (written[0].data.data as { request: { body: unknown } })
      .request;
    assertEquals(req.body, { omitted: true, fields: Object.keys(NODE) });
    assertEquals(
      JSON.stringify(written).includes("fixture-onboard-value"),
      false,
    );
  } finally {
    f.restore();
  }
});

Deno.test("setNodeDebug dry run records the request; disable sends no body", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": { body: NODE },
    "PUT /api/v1/devices/id/node-1/debug/disable": { body: {} },
  });
  try {
    const { ctx, written } = fakeContext();
    const ref = { id: "node-1", name: "", serialNo: "", expiryMinutes: 60 };
    await model.methods.setNodeDebug.execute(
      { ...ref, enabled: true, confirm: false, dryRun: true },
      ctx,
    );
    assertEquals(written[0].name, "node-debug-enable-dryrun-node-1");
    assertEquals(
      (written[0].data.data as { request: { body: unknown } }).request.body,
      { debugKnob: true, expiry: "60" },
    );
    await model.methods.setNodeDebug.execute(
      { ...ref, enabled: false, confirm: false, dryRun: false },
      ctx,
    );
    const put = f.calls.find((c) => c.method === "PUT");
    assertEquals(put?.body, undefined);
    assertEquals(written[1].name, "node-debug-disable-node-1");
  } finally {
    f.restore();
  }
});

const APP_WITH_TEMPLATE = {
  manifestJSON: {
    configuration: {
      customConfig: {
        name: "cfg",
        template: "dXNlcj0jI3VzZXIjIw==",
        variableGroups: [{
          variables: [
            { name: "user", required: true },
            { name: "token", required: false, value: "default" },
          ],
        }],
      },
    },
  },
};

const APP_ARGS = {
  name: "web",
  title: "Web",
  deviceId: "node-1",
  appId: "app-bundle",
  projectId: "",
  activate: true,
  interfaces: [] as Record<string, unknown>[],
  customConfig: {} as Record<string, unknown>,
  configVariables: {} as Record<string, string>,
};

Deno.test("createAppInstance without config posts a minimal body", async () => {
  const f = stubFetch({ "POST /api/v1/apps/instances": { body: { id: "i" } } });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.createAppInstance.execute(APP_ARGS, ctx);
    assertEquals(f.calls.length, 1);
    assertEquals(f.calls[0].body, {
      name: "web",
      title: "Web",
      deviceId: "node-1",
      appId: "app-bundle",
      activate: true,
    });
    assertEquals(written[0].name, "createAppInstance-web");
  } finally {
    f.restore();
  }
});

Deno.test("createAppInstance fills config variables from the app template", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/id/app-bundle": { body: APP_WITH_TEMPLATE },
    "POST /api/v1/apps/instances": { body: { id: "i" } },
  });
  try {
    const { ctx } = fakeContext();
    await model.methods.createAppInstance.execute(
      { ...APP_ARGS, configVariables: { user: "svc" } },
      ctx,
    );
    const post = f.calls.find((c) => c.method === "POST");
    const cc = (post?.body as {
      customConfig:
        typeof APP_WITH_TEMPLATE.manifestJSON.configuration.customConfig;
    })
      .customConfig;
    assertEquals(cc.variableGroups[0].variables, [
      { name: "user", required: true, value: "svc" },
      { name: "token", required: false, value: "default" },
    ]);
  } finally {
    f.restore();
  }
});

Deno.test("createAppInstance rejects unknown, missing, and conflicting config", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/id/app-bundle": { body: APP_WITH_TEMPLATE },
  });
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods.createAppInstance.execute(
          { ...APP_ARGS, configVariables: { user: "a", bogus: "b" } },
          ctx,
        ),
      Error,
      "has no config variable(s): bogus",
    );
    await assertRejects(
      () =>
        model.methods.createAppInstance.execute(
          { ...APP_ARGS, configVariables: { token: "x" } },
          ctx,
        ),
      Error,
      'requires config variable "user"',
    );
    await assertRejects(
      () =>
        model.methods.createAppInstance.execute(
          {
            ...APP_ARGS,
            customConfig: { a: 1 },
            configVariables: { user: "a" },
          },
          ctx,
        ),
      Error,
      "not both",
    );
    assertEquals(f.calls.some((c) => c.method === "POST"), false);
  } finally {
    f.restore();
  }
});

Deno.test("setAppInstanceState purge needs confirm, then maps to refresh/purge", async () => {
  const f = stubFetch({
    "PUT /api/v1/apps/instances/id/app-9/refresh/purge": { body: {} },
    "PUT /api/v1/apps/instances/id/app-9/restart": { body: {} },
  });
  try {
    const { ctx, written } = fakeContext();
    await assertRejects(
      () =>
        model.methods.setAppInstanceState.execute(
          { id: "app-9", action: "purge", dryRun: false, confirm: false },
          ctx,
        ),
      Error,
      "confirm=true",
    );
    assertEquals(f.calls.length, 0);
    await model.methods.setAppInstanceState.execute(
      { id: "app-9", action: "purge", dryRun: false, confirm: true },
      ctx,
    );
    assertEquals(
      f.calls[0].url,
      "/api/v1/apps/instances/id/app-9/refresh/purge",
    );
    assertEquals(written[0].name, "app-purge-app-9");
    assertEquals(written[0].data.target, "app-9");
    // restart needs no confirm, but still defaults to a dry run.
    await model.methods.setAppInstanceState.execute(
      { id: "app-9", action: "restart", dryRun: true, confirm: false },
      ctx,
    );
    assertEquals(f.calls.length, 1);
    assertEquals(written[1].name, "app-restart-dryrun-app-9");
  } finally {
    f.restore();
  }
});

Deno.test("deleteAppInstance is gated, sends DELETE, and treats 404 as done", async () => {
  const f = stubFetch({
    "DELETE /api/v1/apps/instances/id/app-9": { body: {} },
  });
  try {
    const { ctx, written } = fakeContext();
    await assertRejects(
      () =>
        model.methods.deleteAppInstance.execute(
          { id: "app-9", dryRun: false, confirm: false },
          ctx,
        ),
      Error,
      "confirm=true",
    );
    await model.methods.deleteAppInstance.execute(
      { id: "app-9", dryRun: true, confirm: false },
      ctx,
    );
    assertEquals(f.calls.length, 0);
    assertEquals(written[0].name, "deleteAppInstance-dryrun-app-9");
    await model.methods.deleteAppInstance.execute(
      { id: "app-9", dryRun: false, confirm: true },
      ctx,
    );
    assertEquals(f.calls[0].method, "DELETE");
    assertEquals(written[1].name, "deleteAppInstance-app-9");
    assertEquals(written[1].data.status, 200);
    await model.methods.deleteAppInstance.execute(
      { id: "gone", dryRun: false, confirm: true },
      ctx,
    );
    assertEquals(written[2].data.status, 404);
    assertEquals(
      (written[2].data.data as { alreadyAbsent: boolean }).alreadyAbsent,
      true,
    );
  } finally {
    f.restore();
  }
});

for (
  const [method, path] of [
    ["deleteNetworkInstance", "/v1/netinsts/id/obj-1"],
    ["deleteDatastore", "/v1/datastores/id/obj-1"],
    ["deleteImage", "/v1/apps/images/id/obj-1"],
  ] as const
) {
  Deno.test(`${method} is dry-run by default, needs confirm, and sends DELETE`, async () => {
    const f = stubFetch({ [`DELETE /api${path}`]: { body: {} } });
    try {
      const { ctx, written } = fakeContext();
      const run = model.methods[method].execute;
      await run({ id: "obj-1", dryRun: true, confirm: false }, ctx);
      assertEquals(f.calls.length, 0);
      assertEquals(written[0].name, `${method}-dryrun-obj-1`);
      assertEquals(
        (written[0].data.data as { request: unknown })
          .request,
        { method: "DELETE", path, body: null },
      );
      await assertRejects(
        () => run({ id: "obj-1", dryRun: false, confirm: false }, ctx),
        Error,
        "confirm=true",
      );
      await run({ id: "obj-1", dryRun: false, confirm: true }, ctx);
      assertEquals(f.calls.length, 1);
      assertEquals(f.calls[0].method, "DELETE");
      assertEquals(f.calls[0].url, `/api${path}`);
      assertEquals(written[1].name, `${method}-obj-1`);
    } finally {
      f.restore();
    }
  });
}

Deno.test("deleteNode resolves by serial and sends DELETE with confirm", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/serial/SN-TEST-0001": { body: { id: "node-1" } },
    "DELETE /api/v1/devices/id/node-1": { body: {} },
  });
  try {
    const { ctx, written } = fakeContext();
    const ref = { id: "", name: "", serialNo: "SN-TEST-0001" };
    await assertRejects(
      () =>
        model.methods.deleteNode.execute(
          { ...ref, dryRun: false, confirm: false },
          ctx,
        ),
      Error,
      "confirm=true",
    );
    assertEquals(f.calls.length, 0);
    await model.methods.deleteNode.execute(
      { ...ref, dryRun: false, confirm: true },
      ctx,
    );
    assertEquals(f.calls[1].method, "DELETE");
    assertEquals(f.calls[1].url, "/api/v1/devices/id/node-1");
    assertEquals(written[0].name, "deleteNode-node-1");
  } finally {
    f.restore();
  }
});

Deno.test("createNetworkInstance nests the DHCP subnet under ip", async () => {
  const f = stubFetch({ "POST /api/v1/netinsts": { body: {} } });
  try {
    const { ctx } = fakeContext();
    await model.methods.createNetworkInstance.execute({
      name: "lab-local",
      title: "Lab",
      deviceId: "node-1",
      kind: "NETWORK_INSTANCE_KIND_LOCAL",
      port: "uplink",
      projectId: "",
      dhcpSubnet: "192.0.2.0/24",
    }, ctx);
    assertEquals(f.calls[0].body, {
      name: "lab-local",
      title: "Lab",
      deviceId: "node-1",
      kind: "NETWORK_INSTANCE_KIND_LOCAL",
      port: "uplink",
      ip: { subnet: "192.0.2.0/24" },
    });
  } finally {
    f.restore();
  }
});

const DS_ARGS = {
  name: "blob",
  title: "",
  dsType: "DATASTORE_TYPE_AZUREBLOB",
  dsFQDN: "https://example.blob.core.windows.net",
  dsPath: "images",
  region: "",
  apiKey: "acct",
  apiPasswd: "fixture-account-key",
};

Deno.test("createDatastore nests credentials and strips them from the result", async () => {
  const f = stubFetch({
    "POST /api/v1/datastores": {
      body: { id: "ds-1", secret: { x: 1 }, encryptedSecrets: { y: 2 } },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.createDatastore.execute(DS_ARGS, ctx);
    assertEquals(f.calls[0].body, {
      name: "blob",
      title: "blob",
      dsType: "DATASTORE_TYPE_AZUREBLOB",
      dsFQDN: "https://example.blob.core.windows.net",
      dsPath: "images",
      apiKey: "acct",
      secret: { apiKey: "acct", apiPasswd: "fixture-account-key" },
    });
    assertEquals(written[0].data.data, { id: "ds-1" });
  } finally {
    f.restore();
  }
});

Deno.test("createDatastore redacts the password from an echoed error", async () => {
  const f = stubFetch({
    "POST /api/v1/datastores": {
      status: 400,
      body: { error: 'bad field near "fixture-account-key"' },
    },
  });
  try {
    const { ctx } = fakeContext();
    const err = await assertRejects(
      () => model.methods.createDatastore.execute(DS_ARGS, ctx),
      Error,
      "***REDACTED***",
    );
    assertEquals(String(err).includes("fixture-account-key"), false);
  } finally {
    f.restore();
  }
});

Deno.test("createImage builds the image body", async () => {
  const f = stubFetch({ "POST /api/v1/apps/images": { body: { id: "img" } } });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.createImage.execute({
      name: "demo-vm",
      title: "",
      datastoreId: "ds-1",
      imageRelUrl: "demo-vm.qcow2",
      imageFormat: "QCOW2",
      imageArch: "AMD64",
      imageType: "IMAGE_TYPE_APPLICATION",
      imageSha256: "",
      imageSizeBytes: "1024",
      description: "",
    }, ctx);
    assertEquals(f.calls[0].body, {
      name: "demo-vm",
      title: "demo-vm",
      datastoreId: "ds-1",
      imageRelUrl: "demo-vm.qcow2",
      imageFormat: "QCOW2",
      imageArch: "AMD64",
      imageType: "IMAGE_TYPE_APPLICATION",
      imageSizeBytes: "1024",
    });
    assertEquals(written[0].name, "createImage-demo-vm");
  } finally {
    f.restore();
  }
});

Deno.test("apiRequest runs GET live, drops its body, and slugs the instance name", async () => {
  const f = stubFetch({
    "GET /api/v1/apps/images/baseos/latest": { body: { v: 1 } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.apiRequest.execute({
      method: "GET",
      path: "/v1/apps/images/baseos/latest",
      query: { a: "b" },
      body: { ignored: true },
      dryRun: true,
      confirm: false,
    }, ctx);
    assertEquals(f.calls[0].body, undefined);
    assertEquals(f.calls[0].url, "/api/v1/apps/images/baseos/latest?a=b");
    assertEquals(written[0].spec, "apiResult");
    assertEquals(written[0].name, "GET-v1-apps-images-baseos-latest");
  } finally {
    f.restore();
  }
});

Deno.test("apiRequest writes default to a dry run and every live write needs confirm", async () => {
  const f = stubFetch({
    "POST /api/v1/custom": { status: 201, body: { ok: true } },
    "PUT /api/v1/devices/id/node-1/offboard": { body: {} },
  });
  try {
    const { ctx, written } = fakeContext();
    const base = { query: {}, body: { k: 1 }, confirm: false };
    await model.methods.apiRequest.execute(
      { ...base, method: "POST", path: "/v1/custom", dryRun: true },
      ctx,
    );
    assertEquals(f.calls.length, 0);
    assertEquals(written[0].name, "POST-dryrun-v1-custom");
    assertEquals(written[0].data.status, 0);
    for (
      const [method, path] of [
        ["POST", "/v1/custom"],
        ["PUT", "/v1/devices/id/node-1/offboard"],
        ["PUT", "/v1/apps/instances/id/app-9/refresh/purge"],
        ["DELETE", "/v1/custom/id/x"],
      ] as const
    ) {
      await assertRejects(
        () =>
          model.methods.apiRequest.execute(
            { ...base, method, path, dryRun: false },
            ctx,
          ),
        Error,
        "confirm=true",
      );
    }
    assertEquals(f.calls.length, 0);
    await model.methods.apiRequest.execute(
      {
        ...base,
        method: "POST",
        path: "/v1/custom",
        dryRun: false,
        confirm: true,
      },
      ctx,
    );
    assertEquals(f.calls[0].body, { k: 1 });
    assertEquals(written[1].data.status, 201);
    await assertRejects(
      () =>
        model.methods.apiRequest.execute(
          {
            ...base,
            method: "GET",
            path: "https://evil.example.com/x",
            dryRun: true,
          },
          ctx,
        ),
      Error,
      "API-relative",
    );
  } finally {
    f.restore();
  }
});

// ---------------------------------------------------------------------------
// Client resilience: paging, retry, token cache.
// ---------------------------------------------------------------------------

/** Fetch stub driven by a function, for sequenced responses. */
function stubFetchFn(
  fn: (method: string, url: URL, auth: string | null, n: number) => Response,
): { calls: Call[]; restore: () => void } {
  const calls: Call[] = [];
  const orig = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    const auth = new Headers(init?.headers).get("authorization");
    calls.push({
      method,
      url: url.pathname + url.search,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
      auth,
    });
    return Promise.resolve(fn(method, url, auth, calls.length));
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = orig) };
}

/** Run with retry delays shortened to 1 ms. */
async function fastRetries(fn: () => Promise<void>): Promise<void> {
  const saved = { ...retryPolicy };
  retryPolicy.baseDelayMs = 1;
  retryPolicy.maxDelayMs = 5;
  try {
    await fn();
  } finally {
    Object.assign(retryPolicy, saved);
  }
}

Deno.test("fetchPages walks every page and stops at totalPages", async () => {
  const f = stubFetchFn((_m, url) => {
    const page = Number(url.searchParams.get("next.pageNum"));
    return Response.json({
      list: [{ page }],
      next: { pageNum: page, totalPages: 3 },
    });
  });
  try {
    const { ctx } = fakeContext();
    const r = await fetchPages(ctx.globalArgs, "/v1/devices", {
      pageSize: 1,
      maxPages: 10,
    });
    assertEquals(r.items, [{ page: 1 }, { page: 2 }, { page: 3 }]);
    assertEquals(r.pages, 3);
    assertEquals(r.truncated, false);
  } finally {
    f.restore();
  }
});

Deno.test("fetchPages flags truncated when maxPages is hit", async () => {
  const f = stubFetchFn((_m, url) =>
    Response.json({
      list: [{}, {}],
      next: {
        pageNum: Number(url.searchParams.get("next.pageNum")),
        totalPages: 9,
      },
    })
  );
  try {
    const { ctx } = fakeContext();
    const r = await fetchPages(ctx.globalArgs, "/v1/devices", {
      pageSize: 2,
      maxPages: 2,
    });
    assertEquals(r.items.length, 4);
    assertEquals(r.truncated, true);
    assertEquals(f.calls.length, 2);
  } finally {
    f.restore();
  }
});

Deno.test("fleetHealth pages past the first page and reports truncation", async () => {
  const f = stubFetchFn((_m, url) => {
    const page = Number(url.searchParams.get("next.pageNum"));
    return Response.json({
      list: [{ id: `n${page}`, runState: "RUN_STATE_ONLINE" }],
      next: { pageNum: page, totalPages: 3 },
    });
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.fleetHealth.execute(
      { projectName: "", pageSize: 1, maxPages: 2 },
      ctx,
    );
    assertEquals(written[0].data.nodeCount, 2);
    assertEquals(written[0].data.truncated, true);
  } finally {
    f.restore();
  }
});

Deno.test("apiFetch retries a GET on 429 and 503, then succeeds", async () => {
  await fastRetries(async () => {
    const f = stubFetchFn((_m, _u, _a, n) =>
      n === 1
        ? new Response("slow down", {
          status: 429,
          headers: { "retry-after": "0" },
        })
        : n === 2
        ? new Response("busy", { status: 503 })
        : Response.json({ ok: true })
    );
    try {
      const { ctx } = fakeContext();
      const r = await apiFetch(ctx.globalArgs, "GET", "/v1/projects");
      assertEquals(r.data, { ok: true });
      assertEquals(f.calls.length, 3);
    } finally {
      f.restore();
    }
  });
});

Deno.test("apiFetch gives up after maxRetries and never retries a POST", async () => {
  await fastRetries(async () => {
    const f = stubFetchFn(() => new Response("down", { status: 502 }));
    try {
      const { ctx } = fakeContext();
      const err = await assertRejects(
        () => apiFetch(ctx.globalArgs, "GET", "/v1/projects"),
        ZedcloudApiError,
        "HTTP 502",
      );
      assertEquals(err.status, 502);
      assertEquals(f.calls.length, retryPolicy.maxRetries + 1);
      const before = f.calls.length;
      await assertRejects(
        () => apiFetch(ctx.globalArgs, "POST", "/v1/devices", { body: {} }),
        ZedcloudApiError,
      );
      assertEquals(f.calls.length, before + 1);
    } finally {
      f.restore();
    }
  });
});

/** Routes a login exchange that hands out numbered session tokens. */
function mintingStub(
  handler: (method: string, url: URL, auth: string | null) => Response | null,
) {
  let minted = 0;
  return stubFetchFn((method, url, auth) => {
    if (url.pathname === "/api/v1/login") {
      return Response.json({
        token: { base64: "auth" },
        detailedUser: { enterpriseId: "ent-1" },
      });
    }
    if (url.pathname === "/api/v1/sessions/token/self") {
      minted++;
      return Response.json({ token: { base64: `sess-${minted}` } });
    }
    return handler(method, url, auth) ?? new Response("", { status: 404 });
  });
}

Deno.test("resolveToken caches per controller URL and username", async () => {
  clearTokenCache();
  const f = mintingStub(() => null);
  try {
    const { ctx } = fakeContext();
    const a = {
      ...ctx.globalArgs,
      apiToken: "",
      username: "u1",
      password: "p",
    };
    const b = { ...a, zedcloudUrl: "https://zedcontrol-b.example.com" };
    const t1 = await resolveToken(a);
    const t2 = await resolveToken(a);
    const t3 = await resolveToken(b);
    const t4 = await resolveToken({ ...a, username: "u2" });
    assertEquals(t1, t2);
    assertEquals(new Set([t1, t3, t4]).size, 3);
  } finally {
    f.restore();
    clearTokenCache();
  }
});

Deno.test("apiFetch re-mints an auto-minted token once on 401", async () => {
  clearTokenCache();
  const f = mintingStub((_m, url, auth) =>
    url.pathname === "/api/v1/projects"
      ? auth === "Bearer sess-1"
        ? new Response("expired", { status: 401 })
        : Response.json({ list: [] })
      : null
  );
  try {
    const { ctx } = fakeContext();
    const g = { ...ctx.globalArgs, apiToken: "", username: "u", password: "p" };
    const r = await apiFetch(g, "GET", "/v1/projects");
    assertEquals(r.data, { list: [] });
    const proj = f.calls.filter((c) => c.url.startsWith("/api/v1/projects"));
    assertEquals(proj.map((c) => c.auth), ["Bearer sess-1", "Bearer sess-2"]);
  } finally {
    f.restore();
    clearTokenCache();
  }
});

Deno.test("apiFetch does not re-mint on 401 with a configured apiToken", async () => {
  const f = stubFetchFn(() => new Response("nope", { status: 401 }));
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () => apiFetch(ctx.globalArgs, "GET", "/v1/projects"),
      ZedcloudApiError,
      "HTTP 401",
    );
    assertEquals(f.calls.length, 1);
  } finally {
    f.restore();
  }
});

Deno.test("mintSessionToken rejects a lifetime under an hour and uses the tenant default for 0", async () => {
  const f = stubFetch({
    "POST /api/v1/login": { body: LOGIN },
    "POST /api/v1/sessions/token/self": {
      body: { token: { base64: "minted-secret-wxyz", expires: "2027" } },
    },
  });
  try {
    const { ctx } = fakeContext();
    ctx.globalArgs = { ...ctx.globalArgs, username: "u", password: "p" };
    await assertRejects(
      () => model.methods.mintSessionToken.execute({ expiresSeconds: 60 }, ctx),
      Error,
      "at least 3600",
    );
    assertEquals(f.calls.length, 0);
    await model.methods.mintSessionToken.execute({ expiresSeconds: 0 }, ctx);
    const session = f.calls.find((c) => c.url.endsWith("/sessions/token/self"));
    // LOGIN reports the tenant's apiTokenExpiryInSeconds as 1000.
    assertEquals((session!.body as { expires: number }).expires, 1000);
  } finally {
    f.restore();
  }
});

Deno.test("credential resource keeps its value in the zededa vault", () => {
  const spec = model.resources.credential;
  assertEquals(spec.vaultName, "zededa");
  const value = spec.schema.shape.value;
  assertEquals(
    (value.meta() as { sensitive?: boolean } | undefined)?.sensitive,
    true,
  );
});

// ---------------------------------------------------------------------------
// Gate-fix round 2: passthrough redaction, ZsrvResponse failures, config
// validation, mint dedupe and revocation, updateNode.
// ---------------------------------------------------------------------------

Deno.test("setEdgeview enable refuses to run live without confirm", async () => {
  const f = stubFetch({});
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods.setEdgeview.execute({
          id: "node-1",
          name: "",
          enabled: true,
          fetchClientScript: true,
          dryRun: false,
          confirm: false,
        }, ctx),
      Error,
      "confirm=true",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("apiRequest redacts secrets in dry-run bodies and live responses", async () => {
  const f = stubFetch({ "GET /api/v1/devices/id/node-1": { body: NODE } });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.apiRequest.execute({
      method: "PUT",
      path: "/v1/devices/id/node-1",
      query: {},
      body: { ...NODE, onboarding: { pemKey: "KEY-PLACEHOLDER" } },
      dryRun: true,
      confirm: false,
    }, ctx);
    const body = (written[0].data.data as { body: Record<string, unknown> })
      .body;
    assertEquals(body.name, "edge-a");
    assertEquals((body.obkey as { present: boolean }).present, true);
    await model.methods.apiRequest.execute({
      method: "GET",
      path: "/v1/devices/id/node-1",
      query: {},
      body: {},
      dryRun: true,
      confirm: false,
    }, ctx);
    const live = written[1].data.data as Record<string, unknown>;
    assertEquals(live.name, "edge-a");
    assertEquals((live.obkey as { present: boolean }).present, true);
    const text = JSON.stringify(written);
    assertEquals(text.includes("fixture-onboard-value"), false);
    assertEquals(text.includes("KEY-PLACEHOLDER"), false);
  } finally {
    f.restore();
  }
});

Deno.test("apiRequest refuses credential-returning paths", async () => {
  const f = stubFetch({});
  try {
    const { ctx } = fakeContext();
    for (
      const path of [
        "/v1/devices/id/node-1/edgeview/clientscript",
        "/v1/devices/id/node-1/suimage/link",
        "/v1/sessions/token/self",
        "/v1/login",
      ]
    ) {
      await assertRejects(
        () =>
          model.methods.apiRequest.execute({
            method: "GET",
            path,
            query: {},
            body: {},
            dryRun: true,
            confirm: false,
          }, ctx),
        Error,
        "credential",
      );
    }
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("apiFetch scrubs body secrets and secret-shaped keys from error text", async () => {
  const f = stubFetchFn(() =>
    Response.json({
      error: 'bad body near "obkey":"fixture-onboard-value" and ' +
        JSON.stringify('pa"ssword-value'),
      echo: { token: "echo-fake" },
    }, { status: 400 })
  );
  try {
    const { ctx } = fakeContext();
    const err = await assertRejects(
      () =>
        apiFetch(ctx.globalArgs, "PUT", "/v1/devices/id/node-1", {
          body: {
            obkey: "fixture-onboard-value",
            secret: { apiPasswd: 'pa"ssword-value' },
          },
        }),
      ZedcloudApiError,
    );
    const msg = (err as Error).message;
    assertEquals(msg.includes("fixture-onboard-value"), false);
    assertEquals(msg.includes("ssword-value"), false);
    assertEquals(msg.includes("echo-fake"), false);
    assertStringIncludes(msg, "***REDACTED***");
  } finally {
    f.restore();
  }
});

Deno.test("scrubSecrets and redactSecrets cover nested and escaped forms", async () => {
  const text = scrubSecrets(
    '{"pageSize":5,"name":"x","clientScript":"run me","secret":{"apiKey":"k1"}}',
    [],
  );
  assertStringIncludes(text, '"pageSize":5');
  assertStringIncludes(text, '"name":"x"');
  assertEquals(text.includes("run me"), false);
  assertEquals(text.includes("k1"), false);
  const red = await redactSecrets({
    list: [{ downloadLink: "https://dl.example.com/x" }],
    onboarding: { pemCert: "CERT", pemKey: "KEY-PLACEHOLDER" },
  }) as {
    list: { downloadLink: { present: boolean } }[];
    onboarding: { pemCert: string; pemKey: { present: boolean } };
  };
  assertEquals(red.list[0].downloadLink.present, true);
  assertEquals(red.onboarding.pemCert, "CERT");
  assertEquals(red.onboarding.pemKey.present, true);
});

Deno.test("createDatastore scrubs apiKey and JSON-escaped secrets from errors", async () => {
  const f = stubFetchFn(() =>
    Response.json({
      error: `rejected ${JSON.stringify('acct"name')} / ${
        JSON.stringify('key"value-1234')
      }`,
    }, { status: 400 })
  );
  try {
    const { ctx } = fakeContext();
    const err = await assertRejects(() =>
      model.methods.createDatastore.execute({
        name: "blob",
        title: "",
        dsType: "DATASTORE_TYPE_AZUREBLOB",
        dsFQDN: "https://acme.blob.core.windows.net",
        dsPath: "images",
        region: "",
        apiKey: 'acct"name',
        apiPasswd: 'key"value-1234',
      }, ctx)
    );
    const msg = (err as Error).message;
    assertEquals(msg.includes("acct"), false);
    assertEquals(msg.includes("value-1234"), false);
  } finally {
    f.restore();
  }
});

Deno.test("checkZsrv fails a 2xx carrying a non-success error code", () => {
  checkZsrv("PUT", "/x", 200, { error: [{ ec: "zMsgSucess" }] });
  checkZsrv("PUT", "/x", 200, null);
  const err = (() => {
    try {
      checkZsrv("PUT", "/x", 200, {
        error: [{ ec: "VersionMismatch", details: "stale revision" }],
      });
    } catch (e) {
      return e;
    }
  })();
  assertEquals(err instanceof ZedcloudApiError, true);
  assertStringIncludes(String(err), "VersionMismatch");
  let thrown = false;
  try {
    checkZsrv("PUT", "/x", 200, { httpStatusCode: 403 });
  } catch {
    thrown = true;
  }
  assertEquals(thrown, true);
});

Deno.test("gatedRequest and createOrAdopt treat a 2xx Zsrv failure as an error", async () => {
  const zfail = { error: [{ ec: "InvalidData", details: "nope" }] };
  const f = stubFetch({
    "PUT /api/v1/devices/id/node-1/reboot": { body: zfail },
    "POST /api/v1/netinsts": { body: zfail },
  });
  try {
    const { ctx, written } = fakeContext();
    await assertRejects(
      () =>
        model.methods.setNodeState.execute({
          id: "node-1",
          name: "",
          action: "reboot",
          dryRun: false,
          confirm: false,
        }, ctx),
      ZedcloudApiError,
      "InvalidData",
    );
    await assertRejects(
      () =>
        model.methods.createNetworkInstance.execute({
          name: "lab-local",
          title: "Lab",
          deviceId: "node-1",
          kind: "NETWORK_INSTANCE_KIND_LOCAL",
          port: "uplink",
          projectId: "",
          dhcpSubnet: "",
        }, ctx),
      ZedcloudApiError,
      "InvalidData",
    );
    assertEquals(written.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("upgradeNodeBaseOs records completed steps when a later step fails", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": { body: NODE },
    "GET /api/v1/apps/images/name/eve-13": { body: EVE_IMAGE },
    "PUT /api/v1/devices/id/node-1": { body: {} },
    "PUT /api/v1/devices/id/node-1/publish": {
      body: { error: [{ ec: "InvalidData", details: "publish refused" }] },
    },
  });
  try {
    const { ctx, written } = fakeContext();
    await assertRejects(
      () =>
        model.methods.upgradeNodeBaseOs.execute({
          id: "node-1",
          name: "",
          baseImageName: "eve-13",
          forceUpgrade: false,
          dryRun: false,
          confirm: false,
        }, ctx),
      ZedcloudApiError,
      "publish refused",
    );
    // apply was never sent
    assertEquals(
      f.calls.some((c) => c.url.endsWith("/apply")),
      false,
    );
    const d = written[0].data.data as {
      completed: { path: string }[];
      failedStep: string;
    };
    assertEquals(d.completed.map((c) => c.path), ["/v1/devices/id/node-1"]);
    assertEquals(d.failedStep, "/v1/devices/id/node-1/publish");
  } finally {
    f.restore();
  }
});

Deno.test("full-config methods refuse a bogus or partial device GET", async () => {
  for (
    const bad of [
      "not json",
      { id: "other-node", name: "x", modelId: "m", interfaces: [] },
      { id: "node-1", name: "edge-a" },
    ]
  ) {
    const f = stubFetch({
      "GET /api/v1/devices/id/node-1": { body: bad },
      "GET /api/v1/apps/images/name/eve-13": { body: EVE_IMAGE },
    });
    try {
      const { ctx } = fakeContext();
      await assertRejects(() =>
        model.methods.upgradeNodeBaseOs.execute({
          id: "node-1",
          name: "",
          baseImageName: "eve-13",
          forceUpgrade: false,
          dryRun: true,
          confirm: false,
        }, ctx)
      );
      await assertRejects(() =>
        model.methods.setNodePublishState.execute({
          id: "node-1",
          name: "",
          serialNo: "",
          state: "publish",
          dryRun: true,
          confirm: false,
        }, ctx)
      );
      assertEquals(f.calls.filter((c) => c.method === "PUT").length, 0);
    } finally {
      f.restore();
    }
  }
  assertEquals(
    validateNodeConfig(NODE, "node-1", true).name,
    "edge-a",
  );
});

Deno.test("upgradeNodeBaseOs requires an EVE image with an id", async () => {
  for (
    const image of [
      { ...EVE_IMAGE, id: "" },
      { ...EVE_IMAGE, imageType: "IMAGE_TYPE_APPLICATION" },
    ]
  ) {
    const f = stubFetch({
      "GET /api/v1/devices/id/node-1": { body: NODE },
      "GET /api/v1/apps/images/name/eve-13": { body: image },
    });
    try {
      const { ctx } = fakeContext();
      await assertRejects(
        () =>
          model.methods.upgradeNodeBaseOs.execute({
            id: "node-1",
            name: "",
            baseImageName: "eve-13",
            forceUpgrade: false,
            dryRun: true,
            confirm: false,
          }, ctx),
        Error,
        "upgradeNodeBaseOs: image eve-13",
      );
    } finally {
      f.restore();
    }
  }
});

Deno.test("base-image methods refuse edge-node-cluster members", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": {
      body: { ...NODE, edgeNodeCluster: { id: "cluster-1" } },
    },
    "GET /api/v1/apps/images/name/eve-13": { body: EVE_IMAGE },
  });
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods.upgradeNodeBaseOs.execute({
          id: "node-1",
          name: "",
          baseImageName: "eve-13",
          forceUpgrade: false,
          dryRun: true,
          confirm: false,
        }, ctx),
      Error,
      "edge node cluster",
    );
    await assertRejects(
      () =>
        model.methods.setNodePublishState.execute({
          id: "node-1",
          name: "",
          serialNo: "",
          state: "publish",
          dryRun: true,
          confirm: false,
        }, ctx),
      Error,
      "edge node cluster",
    );
  } finally {
    f.restore();
  }
});

Deno.test("resolveToken shares one in-flight mint across parallel callers", async () => {
  clearTokenCache();
  const f = mintingStub(() => null);
  try {
    const { ctx } = fakeContext();
    const g = { ...ctx.globalArgs, apiToken: "", username: "u", password: "p" };
    const tokens = await Promise.all(
      Array.from({ length: 13 }, () => resolveToken(g)),
    );
    assertEquals(new Set(tokens).size, 1);
    assertEquals(f.calls.filter((c) => c.url === "/api/v1/login").length, 1);
  } finally {
    f.restore();
    clearTokenCache();
  }
});

Deno.test("mintSessionToken mints nothing when the vault probe fails", async () => {
  const f = stubFetch({
    "POST /api/v1/login": { body: LOGIN },
    "POST /api/v1/sessions/token/self": {
      body: { token: { base64: "minted-secret-wxyz" } },
    },
  });
  try {
    const { ctx } = fakeContext();
    ctx.globalArgs = { ...ctx.globalArgs, username: "u", password: "p" };
    ctx.writeResource = () =>
      Promise.reject(new Error("vault zededa not found"));
    await assertRejects(
      () => model.methods.mintSessionToken.execute({ expiresSeconds: 0 }, ctx),
      Error,
      "nothing was minted",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("mintSessionToken revokes the session when storing the token fails", async () => {
  const f = stubFetch({
    "POST /api/v1/login": { body: LOGIN },
    "POST /api/v1/sessions/token/self": {
      body: { token: { base64: "minted-secret-wxyz" } },
    },
    "POST /api/v1/logout": { body: {} },
  });
  try {
    const { ctx } = fakeContext();
    ctx.globalArgs = { ...ctx.globalArgs, username: "u", password: "p" };
    let writes = 0;
    const infos: string[] = [];
    ctx.logger.info = (m) => infos.push(m);
    ctx.writeResource = (_spec, name) =>
      ++writes === 1
        ? Promise.resolve({ name } as never)
        : Promise.reject(new Error("vault write failed"));
    await assertRejects(
      () => model.methods.mintSessionToken.execute({ expiresSeconds: 0 }, ctx),
      Error,
      "session was revoked",
    );
    const logouts = f.calls.filter((c) => c.url === "/api/v1/logout");
    // Step-1 auth token ended after the exchange, then the unstorable session.
    assertEquals(logouts.map((c) => c.auth), [
      "Bearer auth-tok",
      "Bearer minted-secret-wxyz",
    ]);
    assertEquals(infos.some((m) => m.startsWith("WARNING:")), true);
  } finally {
    f.restore();
  }
});

const UPDATE_BASE = { id: "node-1", name: "", serialNo: "" };

Deno.test("updateNode dry run records a field diff and no secrets", async () => {
  const f = stubFetch({ "GET /api/v1/devices/id/node-1": { body: NODE } });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.updateNode.execute({
      ...UPDATE_BASE,
      patch: { title: "Edge A", interfaceTags: { eth0: { role: "mgmt" } } },
      dryRun: true,
      confirm: false,
    }, ctx);
    assertEquals(f.calls.filter((c) => c.method === "PUT").length, 0);
    assertEquals(written[0].name, "updateNode-dryrun-node-1");
    const d = written[0].data.data as {
      diff: { field: string; from: unknown; to: unknown }[];
    };
    assertEquals(d.diff, [
      { field: "title", from: null, to: "Edge A" },
      {
        field: "interfaces[eth0].tags",
        from: { role: "uplink" },
        to: { role: "mgmt" },
      },
    ]);
    assertEquals(
      JSON.stringify(written).includes("fixture-onboard-value"),
      false,
    );
  } finally {
    f.restore();
  }
});

Deno.test("updateNode live needs confirm and PUTs the raw merged config", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": { body: NODE },
    "PUT /api/v1/devices/id/node-1": { body: { objectId: "node-1" } },
  });
  try {
    const { ctx, written } = fakeContext();
    const args = { ...UPDATE_BASE, patch: { description: "rack 2" } };
    await assertRejects(
      () =>
        model.methods.updateNode.execute(
          { ...args, dryRun: false, confirm: false },
          ctx,
        ),
      Error,
      "confirm=true",
    );
    assertEquals(f.calls.length, 0);
    await model.methods.updateNode.execute(
      { ...args, dryRun: false, confirm: true },
      ctx,
    );
    const put = f.calls.find((c) => c.method === "PUT")!;
    // The controller gets the real secrets back unchanged...
    assertEquals(put.body, { ...NODE, description: "rack 2" });
    // ...but the stored record never holds them.
    assertEquals(written[0].name, "updateNode-node-1");
    assertEquals(
      JSON.stringify(written).includes("fixture-onboard-value"),
      false,
    );
  } finally {
    f.restore();
  }
});

Deno.test("updateNode rejects fields outside the allowlist and unknown interfaces", async () => {
  const parsed = model.methods.updateNode.arguments.safeParse({
    id: "node-1",
    patch: { obkey: "x" },
  });
  assertEquals(parsed.success, false);
  const f = stubFetch({ "GET /api/v1/devices/id/node-1": { body: NODE } });
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods.updateNode.execute({
          ...UPDATE_BASE,
          patch: { interfaceTags: { eth9: { a: "b" } } },
          dryRun: true,
          confirm: false,
        }, ctx),
      Error,
      "no interface eth9",
    );
    await assertRejects(
      () =>
        model.methods.updateNode.execute({
          ...UPDATE_BASE,
          patch: {},
          dryRun: true,
          confirm: false,
        }, ctx),
      Error,
      "patch is empty",
    );
  } finally {
    f.restore();
  }
});

// ---------------------------------------------------------------------------
// Gate-fix round 3: path canonicalisation, compound secret keys, app config
// variables, probe instance, login-token logout, updateNode edge cases.
// ---------------------------------------------------------------------------

Deno.test("apiRequest rejects every path-normalisation bypass of the credential guard", async () => {
  const f = stubFetch({});
  try {
    const { ctx } = fakeContext();
    for (
      const [method, path] of [
        ["GET", "/v1/devices/id/X/edgeview/./clientscript"],
        ["GET", "/v1/devices/id/X/suimage/%2e/link"],
        ["GET", "/v1/devices/id/X/suimage/%2E%2E/suimage/link"],
        ["POST", "/v1/login?x=1"],
        ["GET", "/v1/sessions/./token/self"],
        ["GET", "/v1/../../x"],
        ["GET", "/v1/devices%2fid/X"],
        ["GET", "/v1/devices\\id"],
        ["GET", "/v1/%6cogin"],
        ["GET", "/v1/devices/id/X/edgeview/clientscript#frag"],
      ] as const
    ) {
      await assertRejects(
        () =>
          model.methods.apiRequest.execute({
            method,
            path,
            query: {},
            body: {},
            dryRun: true,
            confirm: false,
          }, ctx),
        Error,
        "apiRequest:",
      );
    }
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("canonicalApiPath accepts plain paths and decodes for the guard", () => {
  assertEquals(canonicalApiPath("/v1/devices/id/X"), "/v1/devices/id/X");
  assertEquals(
    canonicalApiPath("/v1/devices/name/edge%20a"),
    "/v1/devices/name/edge a",
  );
});

Deno.test("isSecretKey matches compound secret names and keeps public look-alikes", () => {
  for (
    const k of [
      "authToken",
      "accessToken",
      "access_token",
      "apiToken",
      "sessionToken",
      "clientSecret",
      "sshKey",
      "cryptoKey",
      "jwt",
      "base64Data",
      "obkey",
      "pemKey",
      "script",
      "clientScript",
      "url",
      "downloadLink",
      "credentials",
    ]
  ) {
    assertEquals(isSecretKey(k), true, k);
  }
  for (const k of ["publicKey", "keyType", "pemCert", "name", "description"]) {
    assertEquals(isSecretKey(k), false, k);
  }
});

Deno.test("redactSecrets handles compound keys, JSON in strings, and config variables", async () => {
  const red = await redactSecrets({
    authToken: "a-secret",
    nested: { sshKey: "ssh-secret", publicKey: "PUB" },
    details: JSON.stringify({ obkey: "fixture-onboard-value", ok: 1 }),
    script: { script: "#!/bin/sh run-me" },
    link: { url: "https://dl.example.com/x?sig=abc123" },
    manifestJSON: {
      configuration: {
        customConfig: {
          variableGroups: [{
            variables: [{ name: "adminPass", value: "var-secret" }],
          }],
        },
      },
    },
  }) as Record<string, unknown>;
  const text = JSON.stringify(red);
  for (
    const leak of [
      "a-secret",
      "ssh-secret",
      "fixture-onboard-value",
      "run-me",
      "abc123",
      "var-secret",
    ]
  ) {
    assertEquals(text.includes(leak), false, leak);
  }
  assertStringIncludes(text, "PUB");
  assertStringIncludes(text, "adminPass");
  const details = JSON.parse(red.details as string);
  assertEquals(details.ok, 1);
  assertEquals(details.obkey.present, true);
});

Deno.test("scrubSecrets catches compound keys in free text", () => {
  const out = scrubSecrets(
    'authToken: abc123def, access_token=xyz987, "sessionToken":"s1s2s3", name=ok',
    [],
  );
  assertEquals(out.includes("abc123def"), false);
  assertEquals(out.includes("xyz987"), false);
  assertEquals(out.includes("s1s2s3"), false);
  assertStringIncludes(out, "name=ok");
});

Deno.test("secretValuesIn collects custom-config variable values", () => {
  const vals = secretValuesIn({
    customConfig: {
      variableGroups: [{
        variables: [{ name: "user", value: "var-secret-1" }],
      }],
    },
  });
  assertEquals(vals, ["var-secret-1"]);
});

Deno.test("listAppInstances and the 409 adopt read-back redact config variable values", async () => {
  const inst = {
    id: "app-9",
    name: "web",
    customConfig: {
      variableGroups: [{
        variables: [{ name: "token", value: "var-secret" }],
      }],
    },
  };
  const f = stubFetch({
    "GET /api/v1/apps/instances": { body: { list: [inst] } },
    "POST /api/v1/apps/instances": { status: 409, body: { error: "exists" } },
    "GET /api/v1/apps/instances/name/web": { body: inst },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.listAppInstances.execute(
      { namePattern: "", projectName: "", pageSize: 5, maxPages: 1 },
      ctx,
    );
    await model.methods.createAppInstance.execute(APP_ARGS, ctx);
    assertEquals(written.length, 2);
    assertEquals(JSON.stringify(written).includes("var-secret"), false);
  } finally {
    f.restore();
  }
});

Deno.test("createAppInstance errors are scrubbed of config variable values", async () => {
  const f = stubFetchFn((method, url) =>
    url.pathname === "/api/v1/apps/id/app-bundle"
      ? Response.json(APP_WITH_TEMPLATE)
      : method === "POST"
      ? Response.json({ error: "bad value svc-password-9" }, { status: 400 })
      : new Response("", { status: 404 })
  );
  try {
    const { ctx } = fakeContext();
    const err = await assertRejects(() =>
      model.methods.createAppInstance.execute({
        ...APP_ARGS,
        configVariables: { user: "svc-password-9" },
      }, ctx)
    );
    assertEquals(String(err).includes("svc-password-9"), false);
  } finally {
    f.restore();
  }
});

Deno.test("checkZsrv scrubs the request body's secret values from its message", () => {
  let msg = "";
  try {
    checkZsrv("PUT", "/x", 200, {
      error: [{ ec: "InvalidData", details: "rejected fixture-onboard-value" }],
    }, { obkey: "fixture-onboard-value" });
  } catch (e) {
    msg = String(e);
  }
  assertStringIncludes(msg, "InvalidData");
  assertEquals(msg.includes("fixture-onboard-value"), false);
});

Deno.test("mintSession logs the step-1 auth token out, even when the exchange fails", async () => {
  for (const exchangeOk of [true, false]) {
    const f = stubFetch({
      "POST /api/v1/login": { body: LOGIN },
      "POST /api/v1/sessions/token/self": exchangeOk
        ? { body: { token: { base64: "sess-ok" } } }
        : { status: 500, body: { error: "down" } },
      "POST /api/v1/logout": { body: {} },
    });
    try {
      const { ctx } = fakeContext();
      const g = { ...ctx.globalArgs, username: "u", password: "p" };
      if (exchangeOk) await mintSession(g, 3600);
      else await assertRejects(() => mintSession(g, 3600));
      const logout = f.calls.filter((c) => c.url === "/api/v1/logout");
      assertEquals(logout.length, 1);
      assertEquals(logout[0].auth, "Bearer auth-tok");
    } finally {
      f.restore();
    }
  }
});

Deno.test("updateNode no-change dry run uses the dry-run instance name", async () => {
  const f = stubFetch({ "GET /api/v1/devices/id/node-1": { body: NODE } });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.updateNode.execute({
      ...UPDATE_BASE,
      patch: { name: "edge-a" },
      dryRun: true,
      confirm: false,
    }, ctx);
    assertEquals(written[0].name, "updateNode-dryrun-node-1");
    assertEquals((written[0].data.data as { changed: boolean }).changed, false);
  } finally {
    f.restore();
  }
});

Deno.test("updateNode rejects prototype-named tag keys instead of wiping tags", async () => {
  const raw = JSON.parse(
    '{"id":"node-1","patch":{"tags":{"__proto__":{"x":"y"}}}}',
  );
  assertEquals(
    model.methods.updateNode.arguments.safeParse(raw).success,
    false,
  );
  const raw2 = JSON.parse(
    '{"id":"node-1","patch":{"interfaceTags":{"eth0":{"constructor":"x"}}}}',
  );
  assertEquals(
    model.methods.updateNode.arguments.safeParse(raw2).success,
    false,
  );
  const f = stubFetch({ "GET /api/v1/devices/id/node-1": { body: NODE } });
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods.updateNode.execute({
          ...UPDATE_BASE,
          patch: JSON.parse('{"tags":{"prototype":"x"}}'),
          dryRun: true,
          confirm: false,
        }, ctx),
      Error,
      "may not contain",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("updateNode refuses a patch for a duplicated intfname", async () => {
  const f = stubFetch({
    "GET /api/v1/devices/id/node-1": {
      body: {
        ...NODE,
        interfaces: [{ intfname: "eth0" }, { intfname: "eth0" }],
      },
    },
  });
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods.updateNode.execute({
          ...UPDATE_BASE,
          patch: { interfaceTags: { eth0: { role: "x" } } },
          dryRun: true,
          confirm: false,
        }, ctx),
      Error,
      "ambiguous",
    );
  } finally {
    f.restore();
  }
});

Deno.test("unpublish and app deactivate need confirm to run live", async () => {
  const f = stubFetch({ "GET /api/v1/devices/id/node-1": { body: NODE } });
  try {
    const { ctx } = fakeContext();
    await assertRejects(
      () =>
        model.methods.setNodePublishState.execute({
          id: "node-1",
          name: "",
          serialNo: "",
          state: "unpublish",
          dryRun: false,
          confirm: false,
        }, ctx),
      Error,
      "confirm=true",
    );
    await assertRejects(
      () =>
        model.methods.setAppInstanceState.execute({
          id: "app-9",
          action: "deactivate",
          dryRun: false,
          confirm: false,
        }, ctx),
      Error,
      "confirm=true",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

// ---------------------------------------------------------------------------
// Gate-fix round 4: auto-minted getSession, header-style secret keys,
// semicolon path segments.
// ---------------------------------------------------------------------------

Deno.test("getSession describes an auto-minted session instead of an empty token", async () => {
  clearTokenCache();
  const f = mintingStub((_m, url) =>
    url.pathname === "/api/v1/sessions/self"
      ? Response.json({ user: { enterpriseId: "ent-1", username: "u" } })
      : null
  );
  try {
    const { ctx, written } = fakeContext();
    ctx.globalArgs = {
      ...ctx.globalArgs,
      apiToken: "",
      username: "u",
      password: "p",
    };
    await model.methods.getSession.execute({} as never, ctx);
    const d = written[0].data;
    assertEquals(d.autoMinted, true);
    assertEquals(d.tokenLength, "sess-1".length);
    assertEquals(d.fingerprint, "ss-1");
    // One login: getSession reuses the session its own request minted.
    assertEquals(f.calls.filter((c) => c.url === "/api/v1/login").length, 1);
  } finally {
    f.restore();
    clearTokenCache();
  }
});

Deno.test("getSession with a configured apiToken reports autoMinted false", async () => {
  const f = stubFetch({
    "GET /api/v1/sessions/self": { body: { user: { username: "u" } } },
  });
  try {
    const { ctx, written } = fakeContext();
    await model.methods.getSession.execute({} as never, ctx);
    assertEquals(written[0].data.autoMinted, false);
  } finally {
    f.restore();
  }
});

Deno.test("header-style and PEM/URL keys are redacted case-insensitively", async () => {
  for (
    const k of [
      "authorization",
      "Authorization",
      "cookie",
      "Set-Cookie",
      "privateKeyPem",
      "PrivateKey",
      "downloadUrl",
      "DOWNLOADURL",
    ]
  ) {
    assertEquals(isSecretKey(k), true, k);
  }
  const red = JSON.stringify(
    await redactSecrets({
      headers: { Authorization: "Bearer h-secret", Cookie: "sid=c-secret" },
      privateKeyPem: "pem-secret",
      downloadUrl: "https://dl.example.com/u-secret",
    }),
  );
  for (const leak of ["h-secret", "c-secret", "pem-secret", "u-secret"]) {
    assertEquals(red.includes(leak), false, leak);
  }
  const text = scrubSecrets("authorization: Bearer-abc123 cookie=sid9", []);
  assertEquals(text.includes("abc123"), false);
  assertEquals(text.includes("sid9"), false);
});

Deno.test("apiRequest refuses path segments containing a semicolon", async () => {
  const f = stubFetch({});
  try {
    const { ctx } = fakeContext();
    for (
      const path of [
        "/v1/devices/id/X/edgeview;x=1/clientscript",
        "/v1/login;jsessionid=1",
        "/v1/devices/id/X%3b/suimage/link",
      ]
    ) {
      await assertRejects(
        () =>
          model.methods.apiRequest.execute({
            method: "GET",
            path,
            query: {},
            body: {},
            dryRun: true,
            confirm: false,
          }, ctx),
        Error,
        "apiRequest:",
      );
    }
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});
