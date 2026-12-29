import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { connect } from "@nats-io/transport-node";
import { jetstreamManager } from "@nats-io/jetstream";
import { Objm } from "@nats-io/obj";
import {
  Artifacts,
  Coordination,
  Delivery,
  LocalState,
  MAX_PEER_MESSAGE_BODY_BYTES,
  MAX_PEER_MESSAGE_SUBJECT_BYTES,
  MAX_PEER_RECEIPT_NOTE_BYTES,
  PEER_MESSAGE_SCHEMA,
  PeerMessaging,
  streamConfig,
  validatePeerMessage,
} from "../index.js";
import { executeOnlineCommand } from "../registry.js";
import { CoordDaemon } from "../daemon.js";
import { handoff, quiescenceFor } from "./lifecycle.js";

let server, dir, natsUrl, nc, core, peers, delivery, localState, artifacts;
const owner = agent => ({ host: "host1", server: "paseo1", agent });
const authorityOf = snap => ({
  owner: snap.record.owner,
  ownership_epoch: snap.record.ownership_epoch,
  generation: snap.record.generation,
  revision: snap.revision,
});
const makeRole = id =>
  core.createRole({
    role_id: id,
    owner: owner("old_lead"),
    ownership_epoch: 1,
    generation: "gen1",
    state: "active",
    bindings: [],
  });
const baseMsg = (role_id, message_id, overrides = {}) => ({
  schema: PEER_MESSAGE_SCHEMA,
  schema_version: 1,
  kind: "peer_message",
  role_id,
  message_id,
  sender: { agent: "peer_agent_1", host: "host2", server: "paseo2" },
  body: "Ordinary peer-to-lead message body",
  delivery_class: 2,
  ...overrides,
});

function socketRpc(sockPath, command, input) {
  return new Promise((resolvePromise, rejectPromise) => {
    const conn = net.createConnection(sockPath);
    let out = "";
    conn.setTimeout(5000, () => {
      conn.destroy();
      rejectPromise(new Error("socket timeout"));
    });
    conn.on("error", rejectPromise);
    conn.on("data", chunk => {
      out += chunk.toString("utf8");
      const nl = out.indexOf("\n");
      if (nl !== -1) {
        conn.destroy();
        try {
          resolvePromise(JSON.parse(out.slice(0, nl)));
        } catch (err) {
          rejectPromise(err);
        }
      }
    });
    conn.write(JSON.stringify({ command, input }) + "\n");
  });
}

before(async () => {
  assert.equal(process.platform, "linux", "Integration server runs only in Linux CI");
  dir = await mkdtemp(join(tmpdir(), "ade-peer-msg-"));
  const config = join(dir, "nats.conf");
  await writeFile(config, `host: 127.0.0.1\nport: -1\njetstream { store_dir: "${dir}/store", sync_interval: always }\n`);
  server = spawn(process.env.NATS_SERVER ?? "nats-server", ["-c", config]);
  natsUrl = await new Promise((resolvePromise, rejectPromise) => {
    let log = "";
    const timer = setTimeout(() => rejectPromise(new Error("server startup timed out: " + log)), 10000);
    server.on("error", e => {
      clearTimeout(timer);
      rejectPromise(e);
    });
    server.on("exit", code => {
      clearTimeout(timer);
      rejectPromise(new Error(`server exited ${code}: ${log}`));
    });
    server.stderr.on("data", data => {
      log += data;
      const match = log.match(/Listening for client connections on (127\.0\.0\.1:\d+)/);
      if (match) {
        clearTimeout(timer);
        resolvePromise("nats://" + match[1]);
      }
    });
  });
  nc = await connect({ servers: natsUrl });
  const manager = await jetstreamManager(nc);
  await manager.streams.add({ ...streamConfig(), duplicate_window: 100_000_000 });
  await new Objm(nc).create("ADE_ARTIFACTS_V1", { storage: "file", ttl: 0 });
  core = await Coordination.connect(nc, { generation: "gen1" });
  peers = new PeerMessaging(core);
  localState = new LocalState(join(dir, "local-state"), { generation: "gen1" });
  artifacts = new Artifacts(nc);
  delivery = new Delivery(core, localState, artifacts);
});

after(async () => {
  localState?.close();
  await nc?.close();
  if (server && server.exitCode === null) {
    const exited = new Promise(resolvePromise => server.once("exit", resolvePromise));
    server.kill("SIGTERM");
    await exited;
  }
  if (dir) await rm(dir, { recursive: true, force: true });
});

test("typed contract validation enforces bounds, rejects class 0, NUL, extra fields, and bad tokens", () => {
  const valid = validatePeerMessage(
    baseMsg("lead_a", "msg_1", {
      subject: "Need decision on PR 42",
      reply_to: { role_id: "lead_b", agent: "peer_agent_1", server: "paseo2" },
    }),
  );
  assert.equal(valid.schema, PEER_MESSAGE_SCHEMA);
  assert.equal(valid.schema_version, 1);
  assert.equal(valid.kind, "peer_message");
  assert.equal(valid.delivery_class, 2);

  assert.throws(() => validatePeerMessage(baseMsg("lead_a", "msg_1", { delivery_class: 0 })), { code: "INVALID" });
  assert.throws(() => validatePeerMessage(baseMsg("lead_a", "msg_1", { delivery_class: 4 })), { code: "INVALID" });
  assert.throws(() => validatePeerMessage(baseMsg("lead_a", "msg_1", { body: "   " })), { code: "INVALID" });
  assert.throws(() => validatePeerMessage(baseMsg("lead_a", "msg_1", { body: "hi\0there" })), { code: "INVALID" });
  assert.throws(
    () => validatePeerMessage(baseMsg("lead_a", "msg_1", { body: "a".repeat(MAX_PEER_MESSAGE_BODY_BYTES + 1) })),
    { code: "INVALID" },
  );
  assert.throws(() => validatePeerMessage(baseMsg("lead_a", "msg_1", { subject: "line1\nline2" })), { code: "INVALID" });
  assert.throws(
    () => validatePeerMessage(baseMsg("lead_a", "msg_1", { subject: "s".repeat(MAX_PEER_MESSAGE_SUBJECT_BYTES + 1) })),
    { code: "INVALID" },
  );
  assert.throws(() => validatePeerMessage({ ...baseMsg("lead_a", "msg_1"), unexpected: true }), { code: "INVALID" });
  assert.throws(() => validatePeerMessage(baseMsg("bad.role", "msg_1")), { code: "INVALID" });
  assert.throws(() => validatePeerMessage(baseMsg("lead_a", "msg_1", { schema_version: 2 })), { code: "INVALID" });
});

test("destination absent: enrolled role accepts without live session, absent role fails closed", async () => {
  // Unenrolled / absent role refuses fail-closed instead of black-holing into ADE_COORD_V1.
  await assert.rejects(peers.publish(baseMsg("role_not_enrolled", "m_absent")), { code: "ROLE_NOT_ENROLLED" });

  // Enrolled role whose Paseo session does not exist anywhere still accepts durably.
  const roleSnap = await makeRole("lead_no_session");
  const pub = await peers.publish(baseMsg("lead_no_session", "m_offline_dest", { body: "Survives absent session" }));
  assert.equal(pub.status, "broker-accepted");
  assert.equal(pub.accepted, true);
  assert.equal(pub.handled, false);
  assert.equal(pub.duplicate, false);

  // Status distinguishes accepted vs handled and never echoes payload body.
  const stBefore = await peers.status("lead_no_session", "m_offline_dest");
  assert.equal(stBefore.status, "accepted");
  assert.equal(stBefore.accepted, true);
  assert.equal(stBefore.recorded, false);
  assert.equal(stBefore.handled, false);
  assert.equal(stBefore.receipt, null);
  assert.equal("body" in stBefore, false);

  const pending = await peers.listPending("lead_no_session");
  assert.equal(pending.length, 1);
  assert.equal(pending[0].record.message.message_id, "m_offline_dest");

  // Pull marks recorded (not handled); message remains retained until explicit ack.
  const pulled = await peers.pull(roleSnap, authorityOf(roleSnap), delivery, {});
  assert.equal(pulled.count, 1);
  const stRecorded = await peers.status("lead_no_session", "m_offline_dest");
  assert.equal(stRecorded.status, "accepted");
  assert.equal(stRecorded.accepted, true);
  assert.equal(stRecorded.recorded, true);
  assert.equal(stRecorded.handled, false);
  assert.equal((await peers.listPending("lead_no_session")).length, 1);

  // Explicit ack under current ownership marks handled and clears pending list.
  const acked = await peers.ack(roleSnap, authorityOf(roleSnap), delivery, {
    message_id: "m_offline_dest",
    disposition: "handled",
    note: "Reviewed and queued follow-up",
  });
  assert.equal(acked.status, "handled");
  assert.equal(acked.accepted, true);
  assert.equal(acked.handled, true);
  assert.equal(acked.disposition, "handled");

  const stAfter = await peers.status("lead_no_session", "m_offline_dest");
  assert.equal(stAfter.status, "handled");
  assert.equal(stAfter.accepted, true);
  assert.equal(stAfter.handled, true);
  assert.equal(stAfter.disposition, "handled");
  assert.equal(stAfter.receipt.ownership_epoch, 1);
  assert.equal((await peers.listPending("lead_no_session")).length, 0);
});

test("handoff survival, mid-handoff acceptance, and unauthorized/stale owner rejection", async () => {
  const s1 = await makeRole("lead_handoff");
  const mBefore = await peers.publish(baseMsg("lead_handoff", "m_before_handoff", { body: "Sent before handoff" }));
  assert.equal(mBefore.accepted, true);

  // Old owner pulls (recorded) but hangs/hands off without acking.
  const oldPull = await peers.pull(s1, authorityOf(s1), delivery, {});
  assert.equal(oldPull.count, 1);

  // Begin handoff: draining -> quiescent -> checkpointed; peer message sent mid-handoff still accepted!
  const draining = await core.transitionRole(s1, { state: "draining" });
  const mDraining = await peers.publish(baseMsg("lead_handoff", "m_during_drain", { body: "Sent while draining" }));
  assert.equal(mDraining.accepted, true);
  assert.equal(mDraining.handled, false);

  const q = quiescenceFor(draining);
  const quiescent = await core.transitionRole(draining, { state: "quiescent", quiescence: q });
  const checkpointed = await core.transitionRole(quiescent, {
    state: "checkpointed",
    quiescence: q,
    checkpoint_digest: "b".repeat(64),
  });
  const mCheckpointed = await peers.publish(
    baseMsg("lead_handoff", "m_during_checkpoint", { body: "Sent while checkpointed" }),
  );
  assert.equal(mCheckpointed.accepted, true);

  // Complete handoff to new owner (epoch 2).
  const s2 = await core.transferRole(checkpointed, {
    priorOwner: s1.record.owner,
    priorEpoch: 1,
    nextOwner: owner("new_lead"),
    quiescence: q,
    checkpoint_digest: "b".repeat(64),
  });
  assert.equal(s2.record.ownership_epoch, 2);

  // Old/stale owner cannot pull, list, or ack under stale snapshot or forged authority.
  await assert.rejects(peers.pull(s1, authorityOf(s1), delivery, {}), { code: "STALE" });
  await assert.rejects(
    peers.ack(s1, authorityOf(s1), delivery, { message_id: "m_before_handoff", disposition: "handled" }),
    { code: "STALE" },
  );
  await assert.rejects(
    peers.ack(s2, { ...authorityOf(s2), owner: owner("impostor") }, delivery, {
      message_id: "m_before_handoff",
      disposition: "handled",
    }),
    { code: "STALE" },
  );

  // Successor (epoch 2) pulls all three surviving messages and acks them under epoch 2.
  const newPull = await peers.pull(s2, authorityOf(s2), delivery, {});
  assert.deepEqual(
    newPull.messages.map(m => m.record.message.message_id),
    ["m_before_handoff", "m_during_drain", "m_during_checkpoint"],
  );
  for (const id of ["m_before_handoff", "m_during_drain", "m_during_checkpoint"]) {
    const ack = await peers.ack(s2, authorityOf(s2), delivery, { message_id: id, disposition: "handled" });
    assert.equal(ack.handled, true);
    assert.equal(ack.receipt.ownership_epoch, 2);
    assert.equal(ack.receipt.owner.agent, "new_lead");
  }
  assert.equal((await peers.listPending("lead_handoff")).length, 0);

  // Oversized note rejected.
  await assert.rejects(
    peers.ack(s2, authorityOf(s2), delivery, {
      message_id: "m_before_handoff",
      disposition: "handled",
      note: "n".repeat(MAX_PEER_RECEIPT_NOTE_BYTES + 1),
    }),
    { code: "INVALID" },
  );
});

test("duplicate dedup ID is idempotent for identical content and IMMUTABLE for conflicting content", async () => {
  const s = await makeRole("lead_dedup");
  const msg = baseMsg("lead_dedup", "stable_dedup_1", { body: "Exact original text", subject: "Dedup check" });

  const first = await peers.publish(msg);
  assert.equal(first.accepted, true);
  assert.equal(first.duplicate, false);

  // Wait past the 100 ms broker duplicate_window to prove subject-seq-0 + digest immutability outlives broker dedup.
  await new Promise(r => setTimeout(r, 150));

  const second = await peers.publish(msg);
  assert.equal(second.accepted, true);
  assert.equal(second.duplicate, true);
  assert.equal(second.revision, first.revision);
  assert.equal(second.digest, first.digest);
  assert.equal((await peers.listPending("lead_dedup")).length, 1);

  // Conflicting payload under the same ID fails closed with IMMUTABLE.
  await assert.rejects(
    peers.publish(baseMsg("lead_dedup", "stable_dedup_1", { body: "Tampered body", subject: "Dedup check" })),
    { code: "IMMUTABLE" },
  );

  // Ack idempotency and conflict check.
  const ack1 = await peers.ack(s, authorityOf(s), delivery, { message_id: "stable_dedup_1", disposition: "handled" });
  const ack2 = await peers.ack(s, authorityOf(s), delivery, { message_id: "stable_dedup_1", disposition: "handled" });
  assert.equal(ack2.revision, ack1.revision);
  await assert.rejects(
    peers.ack(s, authorityOf(s), delivery, { message_id: "stable_dedup_1", disposition: "rejected" }),
    { code: "IMMUTABLE" },
  );

  // Retrying the original send after handling still reconciles cleanly as duplicate + handled=true.
  const afterHandled = await peers.publish(msg);
  assert.equal(afterHandled.duplicate, true);
  assert.equal(afterHandled.handled, true);
  assert.equal((await peers.listPending("lead_dedup")).length, 0);
});

test("worker report isolation and role retirement guards preserve existing worker behavior", async () => {
  const s = await makeRole("lead_isolated");
  // Publish one ordinary peer message and one worker report to the same role.
  await peers.publish(baseMsg("lead_isolated", "peer_only_1", { body: "Peer hello" }));
  await core.publishReport({
    role_id: "lead_isolated",
    message_id: "worker_rep_1",
    producer_assignment: { recipient_role: "lead_isolated", message_id: "worker_rep_1" },
    payload: { sender: "worker_1", title: "Done" },
  });

  // Worker inbox list/pull NEVER sees peer messages and never quarantines them.
  const workerReports = await core.listInbox("lead_isolated");
  assert.deepEqual(
    workerReports.map(x => x.record.report.message_id),
    ["worker_rep_1"],
  );
  const pulledWorkers = await executeOnlineCommand(
    {
      core,
      delivery,
      artifacts,
      localState,
      staticCfg: {
        assignments: {
          worker_1: { recipient_role: "lead_isolated", message_id: "worker_rep_1" },
        },
      },
    },
    "inbox pull",
    { snapshot: s, authority: authorityOf(s), dry_run: true },
  );
  assert.equal(pulledWorkers.count, 1);
  assert.equal(pulledWorkers.quarantined.length, 0);

  // Peer pending list NEVER sees worker reports.
  const peerPending = await peers.listPending("lead_isolated");
  assert.deepEqual(
    peerPending.map(x => x.record.message.message_id),
    ["peer_only_1"],
  );

  // Ack worker report, leaving only the unhandled peer message -> voluntary drain still blocked!
  await delivery.dispose(s, { message_id: "worker_rep_1", authority: authorityOf(s), disposition: "processed" });
  await assert.rejects(
    core.transitionRole(s, { state: "draining", voluntary_retirement: true, caller_owner: s.record.owner }),
    { code: "UNPROCESSED_INBOX_BLOCKS_RETIRE" },
  );

  // Ack the peer message -> voluntary drain + retire now succeed, and retired role rejects new peer messages!
  await peers.ack(s, authorityOf(s), delivery, { message_id: "peer_only_1", disposition: "handled" });
  const vDrain = await core.transitionRole(s, {
    state: "draining",
    voluntary_retirement: true,
    caller_owner: s.record.owner,
  });
  await assert.rejects(peers.publish(baseMsg("lead_isolated", "peer_after_vdrain")), { code: "STALE" });

  const retired = await core.retireRole(vDrain, {
    priorOwner: s.record.owner,
    priorEpoch: 1,
    caller_owner: s.record.owner,
    retirement_evidence: {
      kind: "voluntary",
      prior_revision: vDrain.revision,
      prior_epoch: 1,
      prior_owner: s.record.owner,
      operations_reconciled: true,
    },
  });
  assert.equal(retired.record.state, "retired");
  await assert.rejects(peers.publish(baseMsg("lead_isolated", "peer_after_retire")), { code: "STALE" });
});

test("non-voluntary non-abandoning retirement fences concurrent peer publish between empty inbox scan and commit", async () => {
  const s = await makeRole("lead_retire_race");
  const draining = await core.transitionRole(s, { state: "draining" });
  const ev = {
    prior_revision: draining.revision,
    prior_epoch: 1,
    prior_owner: draining.record.owner,
    processes_stopped: true,
    jobs_stopped: true,
    operations_reconciled: true,
  };

  // Inject a real peer-message publish AFTER retireRole's empty-inbox observation
  // and immediately BEFORE retireRole commits the retired role record.
  const racingCore = Object.create(core);
  let injected = false;
  racingCore.js = Object.create(core.js);
  racingCore.js.publish = async (subj, data, opts) => {
    if (!injected && subj === "ade.v1.role.lead_retire_race") {
      injected = true;
      const accepted = await peers.publish(
        baseMsg("lead_retire_race", "m_race_during_retire", { body: "Published between empty scan and retire commit" }),
      );
      assert.equal(accepted.accepted, true);
      // Role subject revision did NOT advance; only the stream sequence fence catches this race.
      assert.equal((await core.getRole("lead_retire_race")).revision, draining.revision);
    }
    return core.js.publish(subj, data, opts);
  };

  await assert.rejects(
    racingCore.retireRole(draining, {
      priorOwner: draining.record.owner,
      priorEpoch: 1,
      retirement_evidence: ev,
      abandon_unprocessed: false,
    }),
    { code: "CONFLICT" },
  );
  assert.equal(injected, true);
  assert.equal((await core.getRole("lead_retire_race")).record.state, "draining");
  assert.deepEqual(
    (await peers.listPending("lead_retire_race")).map(m => m.record.message.message_id),
    ["m_race_during_retire"],
  );

  // A follow-up non-abandoning retirement now sees the retained peer message and refuses.
  await assert.rejects(
    core.retireRole(draining, {
      priorOwner: draining.record.owner,
      priorEpoch: 1,
      retirement_evidence: ev,
      abandon_unprocessed: false,
    }),
    { code: "UNPROCESSED_INBOX_BLOCKS_RETIRE" },
  );

  // Explicit abandon_unprocessed: true remains preserved and records abandoned_inbox_count.
  const abandoned = await core.retireRole(draining, {
    priorOwner: draining.record.owner,
    priorEpoch: 1,
    retirement_evidence: ev,
    abandon_unprocessed: true,
  });
  assert.equal(abandoned.record.state, "retired");
  assert.equal(abandoned.record.retirement.abandoned_inbox_count, 1);
  await assert.rejects(peers.publish(baseMsg("lead_retire_race", "m_after_abandon")), { code: "STALE" });
});

test("CoordDaemon IPC handles peer-message commands, omits payloads from audit logs, and fails closed when broker unavailable", async () => {
  const s = await makeRole("lead_daemon");
  const dRoot = await mkdtemp(join(dir, "daemon-"));
  const stateDir = join(dRoot, "state");
  const manifestPath = join(dRoot, "gen.json");
  const cfgPath = join(dRoot, "config.json");
  await writeFile(manifestPath, JSON.stringify({ generation: "gen1", reconciled: true }));
  await writeFile(
    cfgPath,
    JSON.stringify({
      generation: "gen1",
      generation_manifest: manifestPath,
      state_dir: stateDir,
      identity: { host: "host1", server: "paseo1" },
      broker_url: natsUrl,
      roles: { lead_daemon: { controller: false, wake: false } },
      claims: {},
      aliases: { old_lead: "lead_daemon" },
      assignments: {},
    }),
  );

  const daemon = new CoordDaemon({
    configPath: cfgPath,
    deps: {
      fetchSecret: async key => (key === "ADE_NATS_TOKEN" ? "unused-test-token" : natsUrl),
    },
  });
  await daemon.listenSocket();
  try {
    await daemon.connectBroker();
    const secretBody = "SENSITIVE_PAYLOAD_MARKER_MUST_NEVER_APPEAR_IN_AUDIT_LOG";
    const sendResp = await socketRpc(daemon.sockPath, "peer-message send", {
      generation: "gen1",
      message: baseMsg("lead_daemon", "m_ipc_1", { body: secretBody, subject: "SENSITIVE_SUBJECT_MARKER" }),
    });
    assert.equal(sendResp.ok, true);
    assert.equal(sendResp.result.accepted, true);
    assert.equal(sendResp.result.handled, false);

    const statusResp = await socketRpc(daemon.sockPath, "peer-message status", {
      generation: "gen1",
      role_id: "lead_daemon",
      message_id: "m_ipc_1",
    });
    assert.equal(statusResp.ok, true);
    assert.equal(statusResp.result.accepted, true);
    assert.equal(statusResp.result.handled, false);

    const ackResp = await socketRpc(daemon.sockPath, "peer-message ack", {
      generation: "gen1",
      snapshot: s,
      authority: authorityOf(s),
      message_id: "m_ipc_1",
      disposition: "handled",
    });
    assert.equal(ackResp.ok, true);
    assert.equal(ackResp.result.handled, true);

    // Verify daemon-audit.jsonl recorded metadata only (no payload body or subject!).
    const auditText = await readFile(join(stateDir, "daemon-audit.jsonl"), "utf8");
    assert.match(auditText, /"command":"peer-message send"/);
    assert.match(auditText, /"message_id":"m_ipc_1"/);
    assert.equal(auditText.includes(secretBody), false);
    assert.equal(auditText.includes("SENSITIVE_SUBJECT_MARKER"), false);

    // Simulate unavailable broker -> fails closed with no false acceptance.
    daemon.connected = false;
    daemon.core = null;
    daemon.authCircuitOpen = true;
    daemon.authCircuitOpenedAt = Date.now();
    const offlineResp = await socketRpc(daemon.sockPath, "peer-message send", {
      generation: "gen1",
      message: baseMsg("lead_daemon", "m_ipc_offline", { body: "Should fail closed" }),
    });
    assert.equal(offlineResp.ok, false);
    assert.ok(offlineResp.error.code);
  } finally {
    await daemon.shutdown();
  }
});

test("unavailable broker fails closed at Coordination layer without claiming acceptance", async () => {
  const closedNc = await connect({ servers: natsUrl });
  const closedCore = await Coordination.connect(closedNc, { generation: "gen1" });
  const closedPeers = new PeerMessaging(closedCore);
  await closedNc.close();
  await assert.rejects(closedPeers.publish(baseMsg("lead_no_session", "m_closed_broker")));
});

test("CoordDaemon tail/backlog wake wakes idle owner for peer messages with delayed recovery, dedup, and handoff", async () => {
  const dRoot = await mkdtemp(join(dir, "daemon-wake-"));
  const stateDir = join(dRoot, "state");
  const manifestPath = join(dRoot, "gen.json");
  const cfgPath = join(dRoot, "config.json");
  const markerPath = join(dRoot, "enrollment.json");
  const paseoStateFile = join(dRoot, "paseo-state.json");
  const paseoLogFile = join(dRoot, "paseo-sends.jsonl");
  const fakePaseo = join(dRoot, "fake-paseo");

  const writePaseoState = async stateObj => {
    await writeFile(paseoStateFile, JSON.stringify(stateObj));
  };
  await writePaseoState({
    serverId: "paseo1",
    daemonDown: false,
    agents: {}, // old_lead is initially missing!
  });

  await writeFile(
    fakePaseo,
    `#!/usr/bin/env python3
import json, pathlib, sys
state = json.loads(pathlib.Path(${JSON.stringify(paseoStateFile)}).read_text())
args = sys.argv[1:]
if args[:2] == ["daemon", "status"]:
    if state.get("daemonDown"):
        sys.exit(1)
    print(json.dumps({"serverId": state["serverId"]}))
    sys.exit(0)
if args[:2] == ["agent", "inspect"]:
    aid = args[2]
    agent = state.get("agents", {}).get(aid)
    if agent is None:
        sys.exit(1)
    print(json.dumps(agent))
    sys.exit(0)
if args[0] == "send":
    p_idx = args.index("--prompt")
    target = args[p_idx - 1]
    prompt = args[p_idx + 1]
    with open(${JSON.stringify(paseoLogFile)}, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"target": target, "prompt": prompt}) + "\\n")
    print(json.dumps({"status": "queued"}))
    sys.exit(0)
sys.exit(2)
`,
    { mode: 0o700 },
  );

  await writeFile(manifestPath, JSON.stringify({ generation: "gen1", reconciled: true }));
  await writeFile(
    cfgPath,
    JSON.stringify({
      generation: "gen1",
      generation_manifest: manifestPath,
      state_dir: stateDir,
      identity: { host: "host1", server: "paseo1" },
      broker_url: natsUrl,
      roles: { lead_wake_peer: { controller: false, wake: true } },
      claims: {},
      aliases: { old_lead: "lead_wake_peer", new_lead: "lead_wake_peer" },
      assignments: {},
    }),
  );
  await writeFile(markerPath, JSON.stringify({ config: cfgPath }));

  const s1 = await core.createRole({
    role_id: "lead_wake_peer",
    owner: owner("old_lead"),
    ownership_epoch: 1,
    generation: "gen1",
    state: "active",
    bindings: [],
    controller: false,
    wake: true,
  });

  const daemon = new CoordDaemon({
    configPath: cfgPath,
    markerPath,
    deps: {
      fetchSecret: async key => (key === "ADE_NATS_TOKEN" ? "unused-test-token" : natsUrl),
      paseoBinary: fakePaseo,
    },
  });

  const readSends = async () => {
    try {
      const txt = await readFile(paseoLogFile, "utf8");
      return txt
        .trim()
        .split("\n")
        .filter(Boolean)
        .map(line => JSON.parse(line));
    } catch {
      return [];
    }
  };
  const waitUntil = async (fn, msg, timeoutMs = 8000) => {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      if (await fn()) return;
      await new Promise(r => setTimeout(r, 40));
    }
    throw new Error("Timed out: " + msg);
  };

  await daemon.listenSocket();
  try {
    await daemon.connectBroker();

    // 1. Peer message arrives while active owner session is missing -> accepted durably, no wake sent, deferred for delayed recovery.
    const secretBody = "PEER_SECRET_BODY_DO_NOT_LEAK_TO_WAKE";
    const secretSubj = "PEER_SECRET_SUBJECT_DO_NOT_LEAK";
    const pub1 = await peers.publish(
      baseMsg("lead_wake_peer", "m_wake_1", { body: secretBody, subject: secretSubj }),
    );
    assert.equal(pub1.accepted, true);
    assert.equal(pub1.handled, false);

    await waitUntil(() => daemon.deferredRetryRoles.has("lead_wake_peer"), "missing session should record deferredRetryRoles");
    assert.equal((await readSends()).length, 0);

    // 2. Owner appears as archived -> heartbeat retries, still avoids waking archived session!
    await writePaseoState({
      serverId: "paseo1",
      agents: { old_lead: { Id: "old_lead", Archived: true, Status: "idle", PendingPermissions: [] } },
    });
    await daemon._heartbeat();
    await waitUntil(
      () => daemon.wakeInFlight.size === 0 && daemon.wakeTimers.size === 0 && daemon.deferredRetryRoles.has("lead_wake_peer"),
      "archived owner should stay in deferredRetryRoles without waking",
    );
    assert.equal((await readSends()).length, 0);

    // 3. Owner becomes busy (running) -> heartbeat retries -> deferred-busy, still 0 sends!
    await writePaseoState({
      serverId: "paseo1",
      agents: { old_lead: { Id: "old_lead", Archived: false, Status: "running", PendingPermissions: [] } },
    });
    await daemon._heartbeat();
    await waitUntil(
      () => daemon.deferredBusyRoles.get("old_lead")?.has("lead_wake_peer"),
      "busy owner should be tracked in deferredBusyRoles",
    );
    assert.equal((await readSends()).length, 0);

    // 4. Delayed recovery: owner becomes idle -> hook agent-idle wakes old_lead once, omitting body/subject!
    await writePaseoState({
      serverId: "paseo1",
      agents: { old_lead: { Id: "old_lead", Archived: false, Status: "idle", PendingPermissions: [] } },
    });
    await daemon.handleCommand("hook agent-idle", { agentId: "old_lead" });
    await waitUntil(async () => (await readSends()).length === 1, "expected delayed recovery wake for old_lead");

    const sends1 = await readSends();
    assert.equal(sends1[0].target, "old_lead");
    assert.equal(sends1[0].prompt.includes(secretBody), false);
    assert.equal(sends1[0].prompt.includes(secretSubj), false);
    assert.match(sends1[0].prompt, /peer-message pull/);
    assert.match(sends1[0].prompt, /peer-message ack/);

    // Neither broker acceptance nor wake admission marks the peer message handled!
    const stAfterWake = await peers.status("lead_wake_peer", "m_wake_1");
    assert.equal(stAfterWake.accepted, true);
    assert.equal(stAfterWake.handled, false);

    // 5. Dedup: duplicate publish keeps same revision -> re-running role processing/wake coalesces with zero extra sends.
    const dup1 = await peers.publish(
      baseMsg("lead_wake_peer", "m_wake_1", { body: secretBody, subject: secretSubj }),
    );
    assert.equal(dup1.duplicate, true);
    assert.equal(dup1.revision, pub1.revision);
    await daemon.enqueueRoleProcessing("lead_wake_peer");
    await waitUntil(() => daemon.wakeInFlight.size === 0 && daemon.wakeTimers.size === 0, "coalesced wake settles");
    assert.equal((await readSends()).length, 1);

    // 6. Stale owner records pull (ADE-inbox-recorded, NOT handled), then hands off to new_lead (epoch 2).
    const pulledOld = await peers.pull(s1, authorityOf(s1), delivery, {});
    assert.equal(pulledOld.count, 1);
    const stRecorded = await peers.status("lead_wake_peer", "m_wake_1");
    assert.equal(stRecorded.recorded, true);
    assert.equal(stRecorded.handled, false);

    await writePaseoState({
      serverId: "paseo1",
      agents: {
        old_lead: { Id: "old_lead", Archived: true, Status: "closed", PendingPermissions: [] },
        new_lead: { Id: "new_lead", Archived: false, Status: "idle", PendingPermissions: [] },
      },
    });
    const s2 = await handoff(core, s1, owner("new_lead"));
    assert.equal(s2.record.ownership_epoch, 2);

    // CoordDaemon tails ade.v1.role.lead_wake_peer and automatically wakes the new active owner!
    await waitUntil(async () => (await readSends()).length === 2, "expected post-handoff wake for new_lead");
    const sends2 = await readSends();
    assert.equal(sends2[1].target, "new_lead");
    assert.equal(sends2[1].prompt.includes(secretBody), false);

    // Stale owner still cannot ack; new owner pulls and explicitly acks under epoch 2!
    await assert.rejects(
      peers.ack(s1, authorityOf(s1), delivery, { message_id: "m_wake_1", disposition: "handled" }),
      { code: "STALE" },
    );
    const pulledNew = await peers.pull(s2, authorityOf(s2), delivery, {});
    assert.equal(pulledNew.count, 1);
    const ackNew = await peers.ack(s2, authorityOf(s2), delivery, {
      message_id: "m_wake_1",
      disposition: "handled",
      note: "Handled after transfer",
    });
    assert.equal(ackNew.handled, true);
    assert.equal(ackNew.receipt.ownership_epoch, 2);
    assert.equal((await peers.listPending("lead_wake_peer")).length, 0);
  } finally {
    await daemon.shutdown();
  }
});
