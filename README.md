# @dougschaefer/zededa

Run a fleet of edge computers you never have to visit. Register a node before
the hardware ships, let it claim itself on first boot, deploy VMs and containers
onto it, watch its health, and upgrade its operating system, all through one
API and against machines that have no inbound ports open at all.

This model wraps **ZEDEDA Cloud** (ZEDCloud), the commercial controller for
**EVE-OS**, the LF Edge bare-metal hypervisor ZEDEDA contributed in 2019. EVE-OS
runs both VMs (KVM/Xen) and OCI containers as "app instances" on edge hardware,
with TPM-backed node identity, measured boot, no local login, and **no inbound
ports**: nodes dial out to the controller and pull declarative desired state.

That security model is exactly why I built this as a model rather than a set of
scripts. There is no device to SSH into and no port to reach, which leaves
ZEDCloud as the only surface where edge state can be read or changed, so the
controller API is the right seam, and everything a node does is already
declarative desired state.

## Authentication

Every call carries `Authorization: Bearer <session token>`, and the important
word is **session**, because this is a rotating credential rather than a
permanent API key.
ZEDCloud issues it through a two-step exchange:

1. `POST /v1/login` with `{usernameAtRealm, password}` returns a long-lived
   _authentication_ token plus your `enterpriseId` and the tenant's
   `apiTokenExpiryInSeconds`.
2. `POST /v1/sessions/token/self`, authorized with that token and given
   `{enterpriseId, expires}`, returns the _session_ token everything else uses.

The console control under User Details → Session Information → "request the
session token" is the GUI shortcut for step 2. Default lifetime is 90 days.
`getSession` verifies a token is still good; `mintSessionToken` runs the
exchange for rotation.

The same exchange by hand, if you would rather seed the vault without the GUI:

```bash
AUTH=$(curl -sS -X POST https://zedcontrol.zededa.net/api/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"usernameAtRealm":"you@example.com","password":"…","verboseDetailedUser":true}')
TOKEN=$(jq -r .token.base64 <<<"$AUTH")
ENT=$(jq -r .detailedUser.enterpriseId <<<"$AUTH")

curl -sS -X POST https://zedcontrol.zededa.net/api/v1/sessions/token/self \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"enterpriseId\":\"$ENT\",\"expires\":7776000}" | jq -r .token.base64
```

The API is rooted at `/api` on the controller host, which is
`https://zedcontrol.zededa.net` for the shared US cluster, or
`https://zedcontrol.<cluster>.zededa.net` for a dedicated one. Live Swagger is
served at `/api/v1/docs/` on the same host (the Authorize box wants a literal
`bearer <token>`, lowercase). Resource paths live under `/v1/...` with a few
newer ones under `/v2/...`.

### Model definition

A model instance needs the controller URL and either a session token or a
username and password, all of which should come from vault rather than sitting
inline in the definition:

```yaml
type: "@dougschaefer/zededa"
globalArguments:
  zedcloudUrl: https://zedcontrol.zededa.net
  apiToken: ${{ vault.get(zededa, zededa-api-token) }}
  # or leave apiToken empty and set these: the model mints sessions on demand
  username: ${{ vault.get(zededa, zededa-username) }}
  password: ${{ vault.get(zededa, zededa-password) }}
```

### Session tokens and the `zededa` vault

Leaving `apiToken` empty and setting `username` and `password` is the simplest
setup. The model then mints a one-hour session on demand and caches it per
controller URL and username. Shortly before the session expires, or as soon as
the controller answers 401, it mints a fresh one, so a long-running
`swamp serve` process keeps working past the hour.

`mintSessionToken` is for rotating a long-lived `apiToken`. It requests the
tenant's configured lifetime by default (`expiresSeconds: 0`; any explicit value
must be at least 3600). The token value goes only to the `credential` resource
(instance `session-token-<username>`). That resource's `value` field is marked
sensitive with `vaultName: zededa`, so swamp writes the value to the vault named
`zededa` and the datastore holds only a vault reference. The `sessionInfo`
record (instance `minted`) holds expiry, enterprise, and a four-character
fingerprint. **Create a vault named `zededa` before you use `mintSessionToken`,
`setEdgeview`, or `createSingleUseImage`.** All three write to the `credential`
resource. `mintSessionToken` first writes a placeholder to a separate probe
instance (`session-token-probe-<username>`), so a missing vault fails before any
token exists and a failed mint never replaces the last good token. If the vault
accepts the probe but refuses the real token, the method revokes the new session
(`POST /v1/logout`) and reports the token's fingerprint.

Every mint, including the automatic ones, ends the step-1 login session with a
best-effort `POST /v1/logout` once the exchange is done, so no long-lived
authentication token is left behind. The minted session token survives that
logout. This was verified against a live tenant on 2026-12-14: `listNodes`
succeeded with a token minted and then followed by the login-session logout.

Concurrent calls on a cold cache share one in-flight login, so the parallel
fan-outs in `inventory` and `getStatus` cost one session, not one per kind.

## Methods

The methods fall into three groups: reads, which never change anything on the
controller; onboarding and node lifecycle; and applications and networking.
Anything that changes an existing object defaults to a dry run, and the
destructive variants also need `confirm`, as the tables note and as
[Verify before destructive methods](#verify-before-destructive-methods) explains
in full.

### Read

The read methods cover the session itself, the tenant as a whole, individual
nodes, and individual application instances. `inventory` and `fleetHealth` are
the fan-out sweeps, and `mintSessionToken` is listed here because it belongs
with `getSession`, although it does mint a new token.

| Method                       | Description                                                                                                                                                                    |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `getSession`                 | Who the configured token authenticates as, and whether it is still valid                                                                                                       |
| `mintSessionToken`           | Run the two-step login exchange for token rotation _(mutating)_                                                                                                                |
| `getStatus`                  | Controller version, tenant identity, and top-level object counts (health check)                                                                                                |
| `inventory`                  | **Fan-out** sweep of every object kind in one run: projects, hardware models and brands, nodes, apps, app instances, images, datastores, volumes, networks, network instances |
| `listNodes`                  | Edge nodes, filtered by name, project, or admin state, read from `pageNum` up to `maxPages`                                                                                    |
| `getNode`                    | One node's full configuration, by id, name, or hardware serial                                                                                                                 |
| `getNodeStatus`              | One node's runtime status and hardware/software info                                                                                                                           |
| `fleetHealth`                | **Fan-out** health across every node, with online/offline and EVE-OS version rollup                                                                                            |
| `getNodeEvents`              | Event timeline for one node (onboarding, reboots, config pushes, errors)                                                                                                       |
| `getNodeMetrics`             | Time-series window for one node (CPU, memory, network, storage, event counts)                                                                                                  |
| `listAppInstances`           | Application instances across the fleet                                                                                                                                         |
| `getAppInstanceStatus`       | Runtime status for one application instance                                                                                                                                    |
| `getAppInstanceLogs`         | Recent console/application logs for one instance                                                                                                                               |
| `getNodeAttestation`         | One node's PCR attestation record, the measured-boot evidence on TPM-backed nodes                                                                                               |
| `getNodeEdgeviewStatus`      | State of a node's EdgeView session, without starting or stopping it                                                                                                            |
| `getNodeRawMetrics`          | One node's latest raw status metrics snapshot, as a single-call health read                                                                                                    |
| `listAppInstanceSnapshots`   | Snapshots of one application instance, plus one snapshot's state when `snapshotId` is set                                                                                      |
| `getAppInstanceFlowlog`      | Network flow log for one instance: `mode` toptalkers (by bytes or packets) or classification                                                                                   |
| `getAppInstanceEvents`       | Event timeline for one application instance, windowed by time and severity                                                                                                     |
| `getAppInstanceMetrics`      | Time-series window for one application instance (same metric families as nodes)                                                                                                |
| `getAppInstanceOpaqueStatus` | Patch-envelope opaque status, base64-decoded to text and JSON where it parses                                                                                                  |

### Onboarding and node lifecycle

These methods take a node from a record created before the hardware ships,
through its single-use installer and first claim, to state changes, EVE-OS
upgrades, debug access, and eventual deletion. Only `createNode` and
`createSingleUseImage` run live by default, because they add objects rather
than change existing ones.

| Method                   | Description                                                                                                                            |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| `createNode`             | Register a node ahead of hardware arriving _(mutating; a 409 adopts the existing node)_                                                |
| `getNodeOnboarding`      | Serial, certificate state, and presence + fingerprint of the onboarding key and claim token                                            |
| `createSingleUseImage`   | Mint an EVE-OS installer bound to one node; the download link goes to the `credential` resource _(mutating)_                           |
| `setNodeState`           | activate / deactivate / reboot / preparePowerOff / offboard _(dryRun by default; deactivate and offboard need `confirm`)_              |
| `setEdgeview`            | Start or stop an EdgeView session; the client script goes to the `credential` resource _(dryRun by default; enabling needs `confirm`)_ |
| `upgradeNodeBaseOs`      | Set the EVE-OS base image, then update, publish, and apply the node config _(dryRun by default; forceUpgrade needs `confirm`)_         |
| `retryNodeBaseOsUpgrade` | Retry a failed EVE-OS upgrade _(dryRun by default)_                                                                                    |
| `setNodePublishState`    | Publish or unpublish the node's base image configuration _(dryRun by default; unpublish needs `confirm`)_                              |
| `setNodeDebug`           | Enable (needs `confirm=true`, with an expiry in minutes) or disable debug mode _(dryRun by default)_                                   |
| `updateNode`             | Change name, title, description, tags, assetId, deploymentTag, or interface tags _(dryRun by default; needs `confirm`)_                |
| `deleteNode`             | Delete a node record; it must be re-onboarded afterwards _(dryRun by default; needs `confirm`)_                                        |

### Applications and networking

These methods deploy and manage workloads on a node, along with the network
instances they attach to and the datastores and images they are pulled from.
`apiRequest` is the generic passthrough for anything the dedicated methods do
not cover.

| Method                  | Description                                                                                                  |
| ----------------------- | ------------------------------------------------------------------------------------------------------------ |
| `createAppInstance`     | Deploy a VM or container onto a node from an edge app bundle _(mutating; a 409 adopts)_                      |
| `setAppInstanceState`   | activate / deactivate / restart / refresh / purge _(dryRun by default; deactivate and purge need `confirm`)_ |
| `deleteAppInstance`     | Remove a workload from a node _(dryRun by default; needs `confirm`)_                                         |
| `createNetworkInstance` | Create a node-local network (local NAT, switch/bridge, or cloud) _(mutating; a 409 adopts)_                  |
| `deleteNetworkInstance` | Delete a network instance _(dryRun by default; needs `confirm`)_                                             |
| `createDatastore`       | Register the bucket, container, or registry images are pulled from _(mutating; a 409 adopts)_                |
| `deleteDatastore`       | Delete a datastore _(dryRun by default; needs `confirm`)_                                                    |
| `createImage`           | Declare one image artifact inside a datastore _(mutating; a 409 adopts)_                                     |
| `deleteImage`           | Delete an image declaration; the artifact itself is untouched _(dryRun by default; needs `confirm`)_         |
| `apiRequest`            | Generic authenticated passthrough; GET runs live, writes default to dryRun and need `confirm`                |

### Updating a node

`updateNode` changes a node's descriptive fields: `name`, `title`,
`description`, `tags`, `assetId`, `deploymentTag`, and per-interface `tags`
(keyed by `intfname`). It rejects any other key, a tag map containing
`__proto__`, `constructor`, or `prototype` (object parsing would drop those and
leave an empty map that wipes the tags), and an interface name that appears more
than once on the node. ZEDCloud only takes an update as a PUT of the entire
device configuration, including the onboarding key, claim token, and private
key. So the method reads the raw configuration in memory, applies your patch,
and PUTs the merged object back with the revision it read. The official
terraform provider documents that a stale revision gets a 409 "Version
mismatch", so a concurrent change should be refused rather than overwritten.
This model has not verified that behaviour against a live tenant. The secrets go
back to the controller unchanged and are never written to the data model. The
dry run (the default) records a field-by-field diff and the body's field names.
A live update needs `confirm=true`.

**`updateNode` has not been run against a live tenant yet.** Dry-run it first
and check the diff.

Do not rebuild an update from `getNode` output. `getNode` replaces the secrets
with `{ present, fingerprint }` markers, and a PUT built from it would send
those markers back as the node's credentials.

Network instances, datastores, and images have no update method. For those, use
`apiRequest` (dry run, then `confirm=true`) and build the body yourself. Don't
copy it from a redacted read.

### What `apiRequest` will not do

`apiRequest` refuses login, logout, session-token, EdgeView client-script, and
installer-link paths. It checks the path as the controller will resolve it.
Paths with `.` or `..` segments, percent-encoded dots, slashes, or backslashes,
a query string or fragment (use the `query` argument), or anything that would
resolve outside `/api/v1/` or `/api/v2/` are rejected outright, and other
percent-encoding is decoded before the check. Use `mintSessionToken`,
`setEdgeview`, and `createSingleUseImage` for those, because they keep the
values in vault. Every live write needs `confirm=true`. A raw PUT can reach
anything the dedicated methods gate, such as `/offboard`, `/refresh/purge`, or
`/debug/enable`. Dry-run bodies and live responses are stored with every
secret-shaped field replaced by `{ present, fingerprint }`.

A key counts as secret-shaped when its lower-cased name, with `_` and `-`
removed, contains `token`, `secret`, `password`, `passwd`, `jwt`, `credential`,
or `base64`; ends in `key`, `script`, or `link`; or is exactly `url`. That
covers `obkey`, `authToken`, `access_token`, `clientSecret`, `sshKey`, and
`downloadLink`. `publicKey`, `keyType`, and `pemCert` stay readable. Every app
custom-config variable value (`customConfig.variableGroups[].variables[].value`)
is treated as secret too. Strings that hold JSON are parsed and redacted the
same way. The same redaction applies to every `collection` and `detail` record
(`inventory`, `listAppInstances`, and the other reads) and to create read-backs.
It matches on key names, so a secret held under an innocuous key name is not
caught.

## Zero-touch onboarding

`createSingleUseImage` is the method worth understanding first. Register a node
with `createNode`, mint an installer bound to it, flash that image, and the
hardware claims itself against that node on first boot with no console work on
site. Combined with EVE-OS having no inbound ports, this replaces a truck roll
with a shipping label, and that is the practical argument for the platform on
customer premises where there is an AV rack but no reachable network.

## Fan-out over loops

`inventory` and `fleetHealth` each acquire the model lock once and produce all
their output in a single execution. Reach for those rather than looping
`listNodes` or `getNodeStatus` per target, because parallel method runs
against one model contend on the per-model lock and time out.

## Paging, retries, and failures

`inventory`, `fleetHealth`, `listNodes`, `listAppInstances`, `getNodeEvents`,
`getAppInstanceEvents`, and `getAppInstanceLogs` read page by page until the
controller's `next.totalPages` is reached, stopping at `maxPages`. Every
`collection` record carries `pages` and `truncated`, and `fleetHealth` carries
`truncated`, so a capped read never passes for the whole fleet. The single-page
reads (snapshots, flow logs) also set `truncated` when the cursor reports more
pages.

GET requests are retried up to three times on 429 (honouring `Retry-After`),
5xx, and network failure, with exponential backoff. POST, PUT, and DELETE are
never retried, because replaying a reboot or a create is not safe.

Every mutation also checks the response body. ZEDCloud can answer a rejected
change with HTTP 200 and an `error[]` entry that carries a non-success code, and
the official terraform provider treats that as a failure. So does this model. If
`upgradeNodeBaseOs` fails partway through its update, publish, and apply
sequence, it writes a `mutationResult` that lists the completed steps and the
failed one before it raises the error.

Before an error is raised, including a 2xx `error[]` failure, its text is
scrubbed in two ways. Every secret value the request body carried (under a
secret-shaped key or as a custom-config variable value) is removed, in raw and
JSON-escaped form. The value of any secret-shaped `key: value`,
`"key": "value"`, or `key=value` pair is removed as well. A secret the
controller echoes under an unrelated key, and that the request did not carry,
can still get through.

When `inventory` cannot read a kind, it writes that kind's collection with
`failed: true` and the error text, rather than as an empty list. That way a 401
or 500 can't be mistaken for an empty tenant. The failure is also logged at info
with a `WARNING:` prefix.

## Verify before destructive methods

Every method that changes the state of an existing node or workload, every
delete, and every `apiRequest` write defaults to `dryRun: true`. The `create*`
methods and `createSingleUseImage` run live, because they only add objects, and
a create that hits 409 adopts the existing object instead of failing. A dry run
resolves the target (a read) and writes the request it would have sent as a
`mutationResult` named `<action>-dryrun-<target>`, with status 0 and
`data.dryRun: true`. Review that record, then rerun with `dryRun=false` to
apply. The destructive variants also need `confirm=true`: `setNodeState`
deactivate and offboard, `upgradeNodeBaseOs` with `forceUpgrade`,
`setAppInstanceState` deactivate and purge, `setNodePublishState` unpublish,
every `delete*` method, `updateNode`, `setEdgeview` with `enabled=true` (it
opens remote access), and every live `apiRequest` write. `setNodeDebug` with
`enabled=true` needs `confirm=true` as well, because debug mode loosens the
node's security posture until it expires. Confirm the target with `getNode` or
`getAppInstanceStatus` first. A delete that finds the object already gone (404)
is recorded as success with `alreadyAbsent: true`.

`setNodePublishState` and `upgradeNodeBaseOs` send the node's full current
configuration as the body. This follows the official
`terraform-provider-zedcloud`, which sends the full device config to
`/v1/devices/id/{id}`, `/publish`, and `/apply` in that order.
`upgradeNodeBaseOs` sets `baseImage` to the image's uuid, version, and name,
which it resolves through `/v1/apps/images/name/{name}`. It refuses the image
unless the image has an id and `imageType` `IMAGE_TYPE_EVE`.

Before either method sends a full configuration, it checks what it read. The GET
must be an object whose `id` is the node you asked for, with a non-empty `name`
and `modelId` and an `interfaces` array, so a partial or bogus read is never
written back over a node. Both methods also refuse a member of an edge node
cluster (`edgeNodeCluster.id` set), as terraform does. Manage a cluster member's
base image through its cluster. The recorded request lists only the body's field
names, because the device configuration carries onboarding keys and tokens. For
the same reason, `getNode`, `getNodeOnboarding`, and `createNode` replace
`obkey`, `token`, and `onboarding.pemKey` with `{ present, fingerprint }`, where
the fingerprint is the first 12 hex characters of the value's SHA-256.

`createDatastore` takes both halves of the credential, `apiKey` and `apiPasswd`,
as sensitive arguments. Pass both from vault. Neither is written back to the
data model. Both values are redacted from any error ZEDCloud echoes back, in raw
and JSON-escaped form.

## Upgrading to 2026.12.14.1

`globalArguments` are unchanged, but stored data and some defaults changed, so
any workflow or CEL expression written against an earlier version should be
checked against the list below before upgrading.

- `sessionInfo.tokenSuffix` is now `sessionInfo.fingerprint`, so update any CEL
  that reads `.attributes.tokenSuffix`. `sessionInfo.expiresAt` is `null` when
  the controller does not report an expiry. `getSession` never gets one, because
  `/v1/sessions/self` returns no expiry. New `sessionInfo.autoMinted` is true
  when `getSession` ran on a session auto-minted from username/password, and the
  length and fingerprint then describe that token.
- New resources: `appInstanceMetrics`, written by `getAppInstanceMetrics`, and
  `credential`, which holds secrets in the `zededa` vault.
- Instance names now include the target. A `mutationResult` is named
  `<action>-<target>`, a dry run `<action>-dryrun-<target>`, and an `apiResult`
  `<METHOD>-<path-slug>`. `getAppInstanceStatus` always keys by the resolved id,
  even when you address the instance by name.
- `collection` gains `pages`, `truncated`, `failed`, and `error`. A failed
  `inventory` kind is now `failed: true`, not `count: 0`.
- `setNodeState`, `setEdgeview`, `upgradeNodeBaseOs`, `setAppInstanceState`,
  `deleteAppInstance`, and `apiRequest` writes now default to `dryRun: true`, so
  workflows that relied on them acting immediately must pass `dryRun: false`,
  plus `confirm: true` where the table above says so.
- `upgradeNodeBaseOs` used to PUT only `{baseImage, baseOsForceUpgrade}` to
  `/apply`. It now sends the full config to update, publish, and apply.
- `createSingleUseImage` and `setEdgeview` no longer write the download link or
  client script into `mutationResult`. Both go to the `credential` resource.
- `mintSessionToken` defaults to the tenant's configured lifetime, where it used
  to hard-code 90 days, and stores the token in the `zededa` vault.
- New delete methods: `deleteNode`, `deleteNetworkInstance`, `deleteDatastore`,
  and `deleteImage`. New `updateNode`.
- `apiRequest` now needs `confirm: true` for every live write, refuses
  credential-returning paths, and stores redacted bodies and responses.
  `apiRequest` also rejects paths containing `.` or `..` segments, encoded dots
  or slashes, a query string, or a fragment. `setEdgeview` with `enabled: true`,
  `setNodePublishState` unpublish, and `setAppInstanceState` deactivate need
  `confirm: true` to run live.
- `collection` items and `detail` data are now stored with secret-shaped fields
  and app config variable values replaced by presence + fingerprint.
- A 2xx response whose ZsrvResponse `error[]` carries a failure code now raises
  an error.

## Reference

The ZEDCloud API surface is published as OpenAPI at
`https://zedcontrol.zededa.net/api/v1/docs/`, and mirrored in the swagger
specifications vendored in
[zededa/terraform-provider-zedcloud](https://github.com/zededa/terraform-provider-zedcloud).

## License

MIT. See LICENSE.txt.
