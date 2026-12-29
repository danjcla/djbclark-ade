import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import http from "node:http";
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import net from "node:net";
import { hostname, tmpdir } from "node:os";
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
    let pendingLine = "";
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
      const text = String(data);
      log += text;
      pendingLine += text;
      let nl = pendingLine.indexOf("\n");
      while (nl !== -1) {
        const line = pendingLine.slice(0, nl).replace(/\r$/, "");
        pendingLine = pendingLine.slice(nl + 1);
        const match = line.match(/Listening for client connections on (127\.0\.0\.1:\d+)(?:\s|$)/);
        if (match) {
          clearTimeout(timer);
          resolvePromise("nats://" + match[1]);
          return;
        }
        nl = pendingLine.indexOf("\n");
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
      message: baseMsg("lead_daemon", "m_ipc_1", {
        sender: owner("peer_a"),
        body: secretBody,
        subject: "SENSITIVE_SUBJECT_MARKER",
      }),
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

    // Wrong local sender host/server rejected at daemon IPC boundary!
    const badSenderResp = await socketRpc(daemon.sockPath, "peer-message send", {
      generation: "gen1",
      message: baseMsg("lead_daemon", "m_ipc_bad_sender", {
        sender: { agent: "peer_a", host: "other_host", server: "paseo1" },
      }),
    });
    assert.equal(badSenderResp.ok, false);
    assert.equal(badSenderResp.error.code, "SENDER_IDENTITY_MISMATCH");

    // Missing or mismatched caller_owner rejected at daemon IPC boundary!
    const noCallerAck = await socketRpc(daemon.sockPath, "peer-message ack", {
      generation: "gen1",
      snapshot: s,
      authority: authorityOf(s),
      message_id: "m_ipc_1",
      disposition: "handled",
    });
    assert.equal(noCallerAck.ok, false);
    assert.equal(noCallerAck.error.code, "CURRENT_OWNER_REQUIRED");

    const wrongCallerAck = await socketRpc(daemon.sockPath, "peer-message ack", {
      generation: "gen1",
      snapshot: s,
      authority: authorityOf(s),
      caller_owner: owner("wrong_agent"),
      message_id: "m_ipc_1",
      disposition: "handled",
    });
    assert.equal(wrongCallerAck.ok, false);
    assert.equal(wrongCallerAck.error.code, "CURRENT_OWNER_REQUIRED");

    const ackResp = await socketRpc(daemon.sockPath, "peer-message ack", {
      generation: "gen1",
      snapshot: s,
      authority: authorityOf(s),
      caller_owner: owner("old_lead"),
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

function encodeWsText(text) {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  if (payload.length < 65536) {
    const hdr = Buffer.alloc(4);
    hdr[0] = 0x81;
    hdr[1] = 126;
    hdr.writeUInt16BE(payload.length, 2);
    return Buffer.concat([hdr, payload]);
  }
  const hdr = Buffer.alloc(10);
  hdr[0] = 0x81;
  hdr[1] = 127;
  hdr.writeBigUInt64BE(BigInt(payload.length), 2);
  return Buffer.concat([hdr, payload]);
}

function startFakePaseoWs(state) {
  const sends = [];
  const rejectedSends = [];
  const server = http.createServer((_req, res) => {
    res.writeHead(426);
    res.end();
  });
  const sockets = new Set();
  server.on("upgrade", (req, socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    const key = req.headers["sec-websocket-key"];
    const accept = createHash("sha1")
      .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    let buf = Buffer.alloc(0);
    socket.on("data", chunk => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < offset + maskLen + len) return;
        const mask = masked ? buf.subarray(offset, offset + 4) : null;
        const data = Buffer.from(buf.subarray(offset + maskLen, offset + maskLen + len));
        buf = buf.subarray(offset + maskLen + len);
        if (masked) for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
        if (opcode === 0x8) {
          socket.end();
          return;
        }
        if (opcode !== 0x1) continue;
        const frame = JSON.parse(data.toString("utf8"));
        if (frame.type === "hello") {
          socket.write(
            encodeWsText(
              JSON.stringify({
                type: "session",
                message: {
                  type: "status",
                  payload: {
                    status: "server_info",
                    serverId: state.serverId,
                    features: {
                      nonAgentMessageQueue: true,
                      nonAgentMessageQueueArchiveGuard: state.archiveGuard === true,
                      systemMessageOrigin: state.systemOrigin === true,
                    },
                  },
                },
              }),
            ),
          );
        } else if (frame.type === "session" && frame.message) {
          const msg = frame.message;
          if (msg.type === "fetch_agent_request") {
            const agent = state.agents[msg.agentId] ?? null;
            socket.write(
              encodeWsText(
                JSON.stringify({
                  type: "session",
                  message: {
                    type: "fetch_agent_response",
                    payload: { requestId: msg.requestId, agent },
                  },
                }),
              ),
            );
          } else if (msg.type === "send_agent_message_request") {
            assert.equal(msg.activeTurnBehavior, "queue");
            assert.equal("sourceAgentId" in msg, false);
            assert.equal(msg.sourceOrigin, "ade:coord-wake");
            assert.equal("unarchive" in msg, false);
            const cur = state.agents[msg.agentId];
            if (state.archiveRaceOnSend || !cur || cur.archivedAt !== null) {
              if (state.archiveRaceOnSend && cur) {
                cur.archivedAt = "2026-12-29T00:00:00Z";
                state.archiveRaceOnSend = false;
              }
              rejectedSends.push({ target: msg.agentId, unarchive: msg.unarchive, sourceOrigin: msg.sourceOrigin });
              socket.write(
                encodeWsText(
                  JSON.stringify({
                    type: "session",
                    message: {
                      type: "send_agent_message_response",
                      payload: {
                        requestId: msg.requestId,
                        agentId: msg.agentId,
                        accepted: false,
                        error: `Agent ${msg.agentId} is archived`,
                      },
                    },
                  }),
                ),
              );
            } else {
              sends.push({
                target: msg.agentId,
                prompt: msg.text,
                unarchive: msg.unarchive,
                sourceOrigin: msg.sourceOrigin,
                activeTurnBehavior: msg.activeTurnBehavior,
              });
              socket.write(
                encodeWsText(
                  JSON.stringify({
                    type: "session",
                    message: {
                      type: "send_agent_message_response",
                      payload: {
                        requestId: msg.requestId,
                        agentId: msg.agentId,
                        accepted: true,
                        deliveryStatus: "queued",
                        messageId: msg.messageId,
                        activeTurnBehavior: "queue",
                        error: null,
                      },
                    },
                  }),
                ),
              );
            }
          }
        }
      }
    });
  });
  return new Promise((resolvePromise, rejectPromise) => {
    server.once("error", rejectPromise);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolvePromise({
        port,
        url: `ws://127.0.0.1:${port}/ws`,
        sends,
        rejectedSends,
        close: () =>
          new Promise(done => {
            for (const s of sockets) s.destroy();
            server.close(() => done());
          }),
      });
    });
  });
}

test("CoordDaemon tail/backlog wake requires admitted Fork 15 system-origin WS send with server-id attestation, delayed recovery, archive-race safety, dedup, and handoff", async () => {
  const dRoot = await mkdtemp(join(dir, "daemon-wake-"));
  const stateDir = join(dRoot, "state");
  const paseoHome = join(dRoot, "paseo-home");
  const rtRoot = join(dRoot, "runtime");
  const manifestPath = join(dRoot, "gen.json");
  const cfgPath = join(dRoot, "config.json");
  const markerPath = join(dRoot, "enrollment.json");
  const adeTomlPath = join(rtRoot, "config/ade.toml");

  // Stage a disposable runtime root so ade_send_origin reads a test-local config/ade.toml
  // without mutating the repo checkout or using ADE_PASEO_URL / PASEO_HOST overrides.
  const repoRoot = new URL("../../../", import.meta.url).pathname;
  await mkdir(join(rtRoot, "bin"), { recursive: true });
  await mkdir(join(rtRoot, "lib"), { recursive: true });
  await mkdir(join(rtRoot, "config"), { recursive: true });
  await mkdir(paseoHome, { recursive: true });
  for (const name of [
    "ade_coord_wake_once.py",
    "ade_coord_wake.py",
    "ade_coord.py",
    "ade_coord_resources.py",
    "ade_paseo_client.py",
    "ade_send_origin.py",
  ]) {
    await copyFile(join(repoRoot, "bin", name), join(rtRoot, "bin", name));
  }
  await copyFile(join(repoRoot, "lib", "ade_diag_redact.py"), join(rtRoot, "lib", "ade_diag_redact.py"));
  await writeFile(adeTomlPath, '[messaging]\nsystem_origin_hosts = []\n');

  const localHostSelector = hostname().split(".")[0].toLowerCase();
  const paseoState = {
    serverId: "paseo1",
    archiveGuard: true,
    systemOrigin: false, // Initially Fork 13 only (no systemMessageOrigin) -> must refuse!
    archiveRaceOnSend: false,
    agents: {
      old_lead: { id: "old_lead", archivedAt: null, status: "idle", pendingPermissions: [] },
    },
  };
  const fakeWs = await startFakePaseoWs(paseoState);
  await writeFile(join(paseoHome, "server-id"), "wrong-server\n");
  await writeFile(
    join(paseoHome, "config.json"),
    JSON.stringify({ daemon: { listen: `127.0.0.1:${fakeWs.port}` } }),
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
      paseoHome,
    },
  });
  daemon.runtimeRoot = rtRoot;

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

    // 1. Peer message arrives while daemon is Fork 13 only (archiveGuard=true, systemOrigin=false) -> refused safely!
    const secretBody = "PEER_SECRET_BODY_DO_NOT_LEAK_TO_WAKE";
    const secretSubj = "PEER_SECRET_SUBJECT_DO_NOT_LEAK";
    const pub1 = await peers.publish(
      baseMsg("lead_wake_peer", "m_wake_1", { body: secretBody, subject: secretSubj }),
    );
    assert.equal(pub1.accepted, true);
    assert.equal(pub1.handled, false);

    await waitUntil(() => daemon.deferredRetryRoles.has("lead_wake_peer"), "Fork 13 only should defer cleanly");
    assert.equal(fakeWs.sends.length, 0);

    // 2. Enable Fork 15 systemOrigin, but host is still unadmitted and server-id mismatched -> still refused!
    paseoState.systemOrigin = true;
    await daemon._heartbeat();
    await waitUntil(
      () => daemon.wakeInFlight.size === 0 && daemon.wakeTimers.size === 0 && daemon.deferredRetryRoles.has("lead_wake_peer"),
      "unadmitted host should stay in deferredRetryRoles",
    );
    assert.equal(fakeWs.sends.length, 0);

    // 3. Admit physical host in config/ade.toml, but server-id still mismatched -> still refused!
    await writeFile(adeTomlPath, `[messaging]\nsystem_origin_hosts = [${JSON.stringify(localHostSelector)}]\n`);
    await daemon._heartbeat();
    await waitUntil(
      () => daemon.wakeInFlight.size === 0 && daemon.wakeTimers.size === 0 && daemon.deferredRetryRoles.has("lead_wake_peer"),
      "mismatched server-id should stay in deferredRetryRoles",
    );
    assert.equal(fakeWs.sends.length, 0);

    // 4. Attest matching PASEO_HOME/server-id, but owner session is missing -> still deferred cleanly, 0 sends.
    await writeFile(join(paseoHome, "server-id"), "paseo1\n");
    paseoState.agents = {};
    await daemon._heartbeat();
    await waitUntil(
      () => daemon.wakeInFlight.size === 0 && daemon.wakeTimers.size === 0 && daemon.deferredRetryRoles.has("lead_wake_peer"),
      "missing owner should stay in deferredRetryRoles",
    );
    assert.equal(fakeWs.sends.length, 0);

    // 5. Owner is archived -> still avoided!
    paseoState.agents = {
      old_lead: { id: "old_lead", archivedAt: "2026-12-29T00:00:00Z", status: "idle", pendingPermissions: [] },
    };
    await daemon._heartbeat();
    await waitUntil(
      () => daemon.wakeInFlight.size === 0 && daemon.wakeTimers.size === 0 && daemon.deferredRetryRoles.has("lead_wake_peer"),
      "archived owner should stay in deferredRetryRoles without waking",
    );
    assert.equal(fakeWs.sends.length, 0);

    // 6. Owner is busy (running) -> deferred-busy, 0 sends.
    paseoState.agents = {
      old_lead: { id: "old_lead", archivedAt: null, status: "running", pendingPermissions: [] },
    };
    await daemon._heartbeat();
    await waitUntil(
      () => daemon.deferredBusyRoles.get("old_lead")?.has("lead_wake_peer"),
      "busy owner should be tracked in deferredBusyRoles",
    );
    assert.equal(fakeWs.sends.length, 0);

    // 7. TOCTOU archive race on admitted Fork 15 system-origin send (sourceOrigin implies no unarchive -> accepted:false):
    // server refuses, wake reconciles NOT_APPLIED and keeps message pending without resurrecting old_lead!
    paseoState.agents = {
      old_lead: { id: "old_lead", archivedAt: null, status: "idle", pendingPermissions: [] },
    };
    paseoState.archiveRaceOnSend = true;
    await daemon.handleCommand("hook agent-idle", { agentId: "old_lead" });
    await waitUntil(() => fakeWs.rejectedSends.length === 1, "archive race should trigger system-origin rejection");
    await waitUntil(() => daemon.deferredRetryRoles.has("lead_wake_peer"), "rejected archive race should re-defer cleanly");
    assert.equal(fakeWs.sends.length, 0);
    assert.equal((await peers.status("lead_wake_peer", "m_wake_1")).handled, false);

    // 8. Delayed recovery: owner is live and idle -> heartbeat retries and wakes old_lead once via Fork 15 system-origin!
    paseoState.agents = {
      old_lead: { id: "old_lead", archivedAt: null, status: "idle", pendingPermissions: [] },
    };
    await daemon._heartbeat();
    await waitUntil(() => fakeWs.sends.length === 1, "expected delayed recovery wake for old_lead");

    assert.equal(fakeWs.sends[0].target, "old_lead");
    assert.equal(fakeWs.sends[0].sourceOrigin, "ade:coord-wake");
    assert.equal(fakeWs.sends[0].unarchive, undefined);
    assert.equal(fakeWs.sends[0].activeTurnBehavior, "queue");
    assert.equal(fakeWs.sends[0].prompt.includes(secretBody), false);
    assert.equal(fakeWs.sends[0].prompt.includes(secretSubj), false);
    assert.match(fakeWs.sends[0].prompt, /peer-message pull/);
    assert.match(fakeWs.sends[0].prompt, /peer-message ack/);

    // Neither broker acceptance nor wake admission marks the peer message handled!
    const stAfterWake = await peers.status("lead_wake_peer", "m_wake_1");
    assert.equal(stAfterWake.accepted, true);
    assert.equal(stAfterWake.handled, false);

    // 9. Dedup: duplicate publish keeps same revision -> coalesces with zero extra sends.
    const dup1 = await peers.publish(
      baseMsg("lead_wake_peer", "m_wake_1", { body: secretBody, subject: secretSubj }),
    );
    assert.equal(dup1.duplicate, true);
    assert.equal(dup1.revision, pub1.revision);
    await daemon.enqueueRoleProcessing("lead_wake_peer");
    await waitUntil(() => daemon.wakeInFlight.size === 0 && daemon.wakeTimers.size === 0, "coalesced wake settles");
    assert.equal(fakeWs.sends.length, 1);

    // 10. Stale owner records pull (ADE-inbox-recorded, NOT handled), then hands off to new_lead (epoch 2).
    const pulledOld = await peers.pull(s1, authorityOf(s1), delivery, {});
    assert.equal(pulledOld.count, 1);
    const stRecorded = await peers.status("lead_wake_peer", "m_wake_1");
    assert.equal(stRecorded.recorded, true);
    assert.equal(stRecorded.handled, false);

    paseoState.agents = {
      old_lead: { id: "old_lead", archivedAt: "2026-12-29T00:00:00Z", status: "closed", pendingPermissions: [] },
      new_lead: { id: "new_lead", archivedAt: null, status: "idle", pendingPermissions: [] },
    };
    const s2 = await handoff(core, s1, owner("new_lead"));
    assert.equal(s2.record.ownership_epoch, 2);

    // CoordDaemon tails ade.v1.role.lead_wake_peer and automatically wakes the new active owner via Fork 15 system-origin!
    await waitUntil(() => fakeWs.sends.length === 2, "expected post-handoff wake for new_lead");
    assert.equal(fakeWs.sends[1].target, "new_lead");
    assert.equal(fakeWs.sends[1].sourceOrigin, "ade:coord-wake");
    assert.equal(fakeWs.sends[1].unarchive, undefined);
    assert.equal(fakeWs.sends[1].prompt.includes(secretBody), false);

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
    await fakeWs.close();
  }
});

test("common dispatcher enforces shared-UID local host/server and caller_owner boundaries", async () => {
  const remoteRole = await core.createRole({
    role_id: "lead_remote_owner",
    owner: { host: "remote_host", server: "paseo_remote", agent: "remote_lead" },
    ownership_epoch: 1,
    generation: "gen1",
    state: "active",
    bindings: [],
  });
  await peers.publish(baseMsg("lead_remote_owner", "m_remote_1", { body: "Remote lead msg" }));

  const ctx = {
    core,
    delivery,
    artifacts,
    localState,
    stateDir: join(dir, "local-state"),
    identity: { host: "host1", server: "paseo1" },
  };
  const remoteAuth = authorityOf(remoteRole);

  // Even with a fresh valid broker snapshot and authority, a different local host/server is refused!
  for (const cmd of ["peer-message list", "peer-message list-meta"]) {
    await assert.rejects(
      executeOnlineCommand(ctx, cmd, { snapshot: remoteRole, authority: remoteAuth }),
      { code: "CURRENT_OWNER_REQUIRED" },
    );
  }
  await assert.rejects(
    executeOnlineCommand(ctx, "peer-message pull", {
      snapshot: remoteRole,
      authority: remoteAuth,
      caller_owner: remoteRole.record.owner,
    }),
    { code: "CURRENT_OWNER_REQUIRED" },
  );
  await assert.rejects(
    executeOnlineCommand(ctx, "peer-message ack", {
      snapshot: remoteRole,
      authority: remoteAuth,
      caller_owner: remoteRole.record.owner,
      message_id: "m_remote_1",
      disposition: "handled",
    }),
    { code: "CURRENT_OWNER_REQUIRED" },
  );

  // Sender host/server mismatch rejected at executeOnlineCommand!
  await assert.rejects(
    executeOnlineCommand(ctx, "peer-message send", {
      message: baseMsg("lead_remote_owner", "m_bad_host", {
        sender: { agent: "peer_a", host: "remote_host", server: "paseo1" },
      }),
    }),
    { code: "SENDER_IDENTITY_MISMATCH" },
  );

  // Local role requires explicit matching caller_owner on ALL body-returning and receipt-writing commands
  // (list, pull, ack), while keeping metadata-only list-meta host-scoped for the wake daemon!
  const localRole = await makeRole("lead_local_boundary");
  await executeOnlineCommand(ctx, "peer-message send", {
    message: baseMsg("lead_local_boundary", "m_local_1", { sender: owner("peer_a") }),
  });
  for (const bodyCmd of ["peer-message list", "peer-message pull"]) {
    await assert.rejects(
      executeOnlineCommand(ctx, bodyCmd, {
        snapshot: localRole,
        authority: authorityOf(localRole),
      }),
      { code: "CURRENT_OWNER_REQUIRED" },
    );
    await assert.rejects(
      executeOnlineCommand(ctx, bodyCmd, {
        snapshot: localRole,
        authority: authorityOf(localRole),
        caller_owner: owner("wrong_agent"),
      }),
      { code: "CURRENT_OWNER_REQUIRED" },
    );
  }
  const listedMeta = await executeOnlineCommand(ctx, "peer-message list-meta", {
    snapshot: localRole,
    authority: authorityOf(localRole),
  });
  assert.equal(listedMeta.total_pending, 1);
  const listedFull = await executeOnlineCommand(ctx, "peer-message list", {
    snapshot: localRole,
    authority: authorityOf(localRole),
    caller_owner: owner("old_lead"),
  });
  assert.equal(listedFull.length, 1);
  const pulled = await executeOnlineCommand(ctx, "peer-message pull", {
    snapshot: localRole,
    authority: authorityOf(localRole),
    caller_owner: owner("old_lead"),
  });
  assert.equal(pulled.count, 1);
  const acked = await executeOnlineCommand(ctx, "peer-message ack", {
    snapshot: localRole,
    authority: authorityOf(localRole),
    caller_owner: owner("old_lead"),
    message_id: "m_local_1",
    disposition: "handled",
  });
  assert.equal(acked.handled, true);
});

test("listPendingMeta scans headers-only and pull paginates by limit and max_bytes with suffix-only has_more", async () => {
  const s = await makeRole("lead_paginated");
  const chunk = "X".repeat(16 * 1024);
  const revs = [];
  for (let i = 1; i <= 12; i++) {
    const pub = await peers.publish(
      baseMsg("lead_paginated", `m_page_${String(i).padStart(2, "0")}`, { body: `msg-${i}:${chunk}` }),
    );
    revs.push(pub.revision);
  }

  // Metadata query returns exact total_pending & highwater while capping items, scan work (limit+1 lookahead), and omitting bodies.
  const meta = await peers.listPendingMeta("lead_paginated", { limit: 3 });
  assert.equal(meta.total_pending, 12);
  assert.equal(meta.truncated, true);
  assert.equal(meta.has_more, true);
  assert.equal(meta.items.length, 3);
  assert.equal(meta.scanned, 4, "headers-only scan must stop at limit+1 lookahead instead of scanning full backlog");
  assert.equal(meta.next_cursor, revs[2]);
  assert.equal(meta.highwater, revs[revs.length - 1]);
  assert.deepEqual(
    meta.items.map(x => x.message_id),
    ["m_page_01", "m_page_02", "m_page_03"],
  );
  for (const item of meta.items) {
    assert.equal("body" in item, false);
    assert.equal("record" in item, false);
  }

  // Cursor paging via after_seq advances cleanly with bounded scan work (max_scan).
  const metaPage2 = await peers.listPendingMeta("lead_paginated", {
    limit: 5,
    after_seq: meta.next_cursor,
    max_scan: 2,
  });
  assert.equal(metaPage2.scanned, 2);
  assert.equal(metaPage2.items.length, 2);
  assert.equal(metaPage2.truncated, true);
  assert.equal(metaPage2.has_more, true);
  assert.deepEqual(
    metaPage2.items.map(x => x.message_id),
    ["m_page_04", "m_page_05"],
  );
  assert.equal(metaPage2.next_cursor, revs[4]);
  assert.equal(metaPage2.highwater, revs[revs.length - 1]);

  // Final page (exact size === limit) MUST report truncated=false, has_more=false even while earlier 10 messages are unhandled!
  const metaFinal = await peers.listPendingMeta("lead_paginated", {
    limit: 2,
    after_seq: revs[9],
  });
  assert.equal(metaFinal.total_pending, 12);
  assert.equal(metaFinal.truncated, false);
  assert.equal(metaFinal.has_more, false);
  assert.deepEqual(
    metaFinal.items.map(x => x.message_id),
    ["m_page_11", "m_page_12"],
  );
  assert.equal(metaFinal.next_cursor, revs[11]);

  // Empty page past the last message MUST report truncated=false, has_more=false while all 12 earlier messages remain unhandled!
  const metaEmpty = await peers.listPendingMeta("lead_paginated", {
    limit: 2,
    after_seq: metaFinal.next_cursor,
  });
  assert.equal(metaEmpty.total_pending, 12);
  assert.equal(metaEmpty.items.length, 0);
  assert.equal(metaEmpty.truncated, false);
  assert.equal(metaEmpty.has_more, false);
  assert.equal(metaEmpty.next_cursor, revs[11]);

  // Bounded pull with max_bytes stops before exceeding byte budget and ONLY records returned messages.
  const page1 = await peers.pull(s, authorityOf(s), delivery, { limit: 10, max_bytes: 40_000 });
  assert.ok(page1.count >= 1 && page1.count <= 3, `expected bounded byte page, got ${page1.count}`);
  assert.equal(page1.total_pending, 12);
  assert.equal(page1.has_more, true);
  assert.equal(page1.next_cursor, page1.messages[page1.messages.length - 1].revision);
  for (const m of page1.messages) {
    const st = await peers.status("lead_paginated", m.record.message.message_id);
    assert.equal(st.recorded, true);
    assert.equal(st.handled, false);
  }
  const unreturnedId = `m_page_${String(page1.count + 1).padStart(2, "0")}`;
  const stUnreturned = await peers.status("lead_paginated", unreturnedId);
  assert.equal(stUnreturned.recorded, false);
  assert.equal(stUnreturned.handled, false);

  // Pull page 2 via after_seq starts strictly after page 1's cursor without re-reading page 1.
  const page2 = await peers.pull(s, authorityOf(s), delivery, {
    limit: 2,
    after_seq: page1.next_cursor,
    dry_run: true,
  });
  assert.equal(page2.count, 2);
  assert.equal(page2.has_more, true);
  assert.equal(page2.messages[0].record.message.message_id, unreturnedId);

  // Pull final page & empty page report has_more=false even while earlier messages remain unhandled!
  const pullFinal = await peers.pull(s, authorityOf(s), delivery, {
    limit: 2,
    after_seq: revs[9],
    dry_run: true,
  });
  assert.equal(pullFinal.count, 2);
  assert.equal(pullFinal.total_pending, 12);
  assert.equal(pullFinal.has_more, false);
  assert.equal(pullFinal.next_cursor, revs[11]);

  const pullEmpty = await peers.pull(s, authorityOf(s), delivery, {
    limit: 2,
    after_seq: pullFinal.next_cursor,
    dry_run: true,
  });
  assert.equal(pullEmpty.count, 0);
  assert.equal(pullEmpty.total_pending, 12);
  assert.equal(pullEmpty.has_more, false);
  assert.equal(pullEmpty.next_cursor, revs[11]);
});

async function withSmallStreamBroker(streamOverrides, fn) {
  const sDir = await mkdtemp(join(tmpdir(), "ade-peer-small-"));
  const conf = join(sDir, "nats.conf");
  await writeFile(conf, `host: 127.0.0.1\nport: -1\njetstream { store_dir: "${sDir}/store", sync_interval: always }\n`);
  const proc = spawn(process.env.NATS_SERVER ?? "nats-server", ["-c", conf]);
  let sNc, sLocalState;
  try {
    const url = await new Promise((resolvePromise, rejectPromise) => {
      let log = "";
      let pendingLine = "";
      const timer = setTimeout(() => rejectPromise(new Error("small nats-server timeout: " + log)), 10000);
      proc.on("error", e => { clearTimeout(timer); rejectPromise(e); });
      proc.on("exit", code => { clearTimeout(timer); rejectPromise(new Error(`small server exited ${code}: ${log}`)); });
      proc.stderr.on("data", data => {
        const text = String(data);
        log += text;
        pendingLine += text;
        let nl = pendingLine.indexOf("\n");
        while (nl !== -1) {
          const line = pendingLine.slice(0, nl).replace(/\r$/, "");
          pendingLine = pendingLine.slice(nl + 1);
          const m = line.match(/Listening for client connections on (127\.0\.0\.1:\d+)(?:\s|$)/);
          if (m) { clearTimeout(timer); resolvePromise("nats://" + m[1]); return; }
          nl = pendingLine.indexOf("\n");
        }
      });
    });
    sNc = await connect({ servers: url });
    const mgr = await jetstreamManager(sNc);
    await mgr.streams.add({ ...streamConfig(), duplicate_window: 100_000_000, ...streamOverrides });
    await new Objm(sNc).create("ADE_ARTIFACTS_V1", { storage: "file", ttl: 0 });
    const sCore = await Coordination.connect(sNc, { generation: "gen1" });
    const sPeers = new PeerMessaging(sCore);
    sLocalState = new LocalState(join(sDir, "state"), { generation: "gen1" });
    const sArt = new Artifacts(sNc);
    const sDel = new Delivery(sCore, sLocalState, sArt);
    await fn({ core: sCore, peers: sPeers, delivery: sDel, artifacts: sArt });
  } finally {
    sLocalState?.close();
    await sNc?.close();
    if (proc.exitCode === null) {
      const exited = new Promise(r => proc.once("exit", r));
      proc.kill("SIGTERM");
      await exited;
    }
    await rm(sDir, { recursive: true, force: true });
  }
}

test("small-stream capacity headroom preserves receipts, worker reports, and role retirement under max_msgs limit", async () => {
  await withSmallStreamBroker({ max_msgs: 16, max_bytes: 10 * 1024 * 1024 }, async ({ core: c, peers: p, delivery: d }) => {
    const s = await c.createRole({
      role_id: "lead_small_msgs",
      owner: owner("old_lead"),
      ownership_epoch: 1,
      generation: "gen1",
      state: "active",
      bindings: [],
    });
    // Publish peer messages until admission pauses at headroom ceiling (reserving >=6 msgs).
    const accepted = [];
    let blocked = false;
    for (let i = 1; i <= 10; i++) {
      try {
        const res = await p.publish(baseMsg("lead_small_msgs", `m_cap_${i}`, { body: `msg ${i}` }));
        accepted.push(res);
      } catch (err) {
        assert.equal(err.code, "STREAM_CAPACITY_RESERVED");
        blocked = true;
        break;
      }
    }
    assert.equal(blocked, true, "expected STREAM_CAPACITY_RESERVED before exhausting max_msgs");
    assert.ok(accepted.length >= 1, "expected at least one peer message accepted before headroom limit");

    // Duplicate retry of an already-accepted ID still succeeds even while new admissions are paused!
    const dup = await p.publish(baseMsg("lead_small_msgs", "m_cap_1", { body: "msg 1" }));
    assert.equal(dup.duplicate, true);
    assert.equal(dup.revision, accepted[0].revision);

    // Every accepted peer message can STILL be explicitly acknowledged (handled) using reserved headroom!
    for (const item of accepted) {
      const ack = await p.ack(s, authorityOf(s), d, { message_id: item.message_id, disposition: "handled" });
      assert.equal(ack.handled, true);
    }
    assert.equal((await p.listPending("lead_small_msgs")).length, 0);

    // A worker report can STILL be published in the reserved headroom!
    const workerRep = await c.publishReport({
      role_id: "lead_small_msgs",
      message_id: "worker_rep_reserved",
      sender: "worker_1",
      producer_assignment: { id: "a1", recipient_role: "lead_small_msgs", message_id: "worker_rep_reserved" },
      status: "DONE",
      artifacts: [],
    });
    assert.ok(workerRep.revision > 0);
    // Cleanly dispose the worker report so voluntary retirement has an empty inbox.
    const wRec = await c.commitReceipt(s, {
      message_id: "worker_rep_reserved",
      stage: "processed",
      disposition: "processed",
    });
    assert.ok(wRec.revision > 0);

    // Role transition & retirement STILL succeed in remaining headroom!
    const draining = await c.transitionRole(s, {
      state: "draining",
      voluntary_retirement: true,
      caller_owner: owner("old_lead"),
    });
    const retired = await c.retireRole(draining, {
      priorOwner: owner("old_lead"),
      priorEpoch: 1,
      voluntary_retirement: true,
      caller_owner: owner("old_lead"),
      retirement_evidence: {
        kind: "voluntary",
        prior_revision: draining.revision,
        prior_epoch: 1,
        prior_owner: s.record.owner,
        operations_reconciled: true,
      },
    });
    assert.equal(retired.record.state, "retired");
  });
});

test("small-stream capacity headroom preserves receipts and role retirement under max_bytes limit", async () => {
  await withSmallStreamBroker({ max_msgs: 10000, max_bytes: 24 * 1024 }, async ({ core: c, peers: p, delivery: d }) => {
    const s = await c.createRole({
      role_id: "lead_small_bytes",
      owner: owner("old_lead"),
      ownership_epoch: 1,
      generation: "gen1",
      state: "active",
      bindings: [],
    });
    const payload = "B".repeat(5 * 1024);
    const accepted = [];
    let blocked = false;
    for (let i = 1; i <= 10; i++) {
      try {
        const res = await p.publish(baseMsg("lead_small_bytes", `m_bcap_${i}`, { body: `${i}:${payload}` }));
        accepted.push(res);
      } catch (err) {
        assert.equal(err.code, "STREAM_CAPACITY_RESERVED");
        blocked = true;
        break;
      }
    }
    assert.equal(blocked, true, "expected STREAM_CAPACITY_RESERVED before exhausting max_bytes");
    assert.ok(accepted.length >= 1, "expected at least one peer message accepted before byte headroom limit");

    // Duplicate retry still succeeds.
    const dup = await p.publish(baseMsg("lead_small_bytes", "m_bcap_1", { body: `1:${payload}` }));
    assert.equal(dup.duplicate, true);

    // Accepted peer messages can STILL be pulled, explicitly handled, and role retired!
    const pulled = await p.pull(s, authorityOf(s), d, {});
    assert.equal(pulled.count, accepted.length);
    for (const item of accepted) {
      const ack = await p.ack(s, authorityOf(s), d, { message_id: item.message_id, disposition: "handled" });
      assert.equal(ack.handled, true);
    }
    const draining = await c.transitionRole(s, {
      state: "draining",
      voluntary_retirement: true,
      caller_owner: owner("old_lead"),
    });
    const retired = await c.retireRole(draining, {
      priorOwner: owner("old_lead"),
      priorEpoch: 1,
      voluntary_retirement: true,
      caller_owner: owner("old_lead"),
      retirement_evidence: {
        kind: "voluntary",
        prior_revision: draining.revision,
        prior_epoch: 1,
        prior_owner: s.record.owner,
        operations_reconciled: true,
      },
    });
    assert.equal(retired.record.state, "retired");
  });
});

test("concurrent small-stream publishes to different roles serialize headroom atomically via Nats-Expected-Last-Sequence", async () => {
  // With max_msgs=12 and 2 roles created (curMsgs=2), reserveMsgs=6 + 1 pending obligation (2)
  // leaves room for EXACTLY ONE peer publish (2+2+2+6 = 12 <= 12; a 2nd would be 4+2+4+6 = 16 > 12).
  await withSmallStreamBroker({ max_msgs: 12, max_bytes: 10 * 1024 * 1024 }, async ({ core: c, peers: p, delivery: d }) => {
    const roleA = await c.createRole({
      role_id: "lead_conc_a",
      owner: owner("lead_a"),
      ownership_epoch: 1,
      generation: "gen1",
      state: "active",
      bindings: [],
    });
    const roleB = await c.createRole({
      role_id: "lead_conc_b",
      owner: owner("lead_b"),
      ownership_epoch: 1,
      generation: "gen1",
      state: "active",
      bindings: [],
    });

    // Deterministic barrier: force both concurrent publishes to different roles to complete
    // their initial _checkStreamCapacity() on the exact same pre-publish snapshot before either commits!
    const origCheck = p._checkStreamCapacity.bind(p);
    let arrived = 0;
    let releaseBarrier;
    const barrier = new Promise(r => { releaseBarrier = r; });
    p._checkStreamCapacity = async (...args) => {
      const snap = await origCheck(...args);
      if (arrived < 2) {
        arrived++;
        if (arrived === 2) releaseBarrier();
        await barrier;
      }
      return snap;
    };

    const [resA, resB] = await Promise.allSettled([
      p.publish(baseMsg("lead_conc_a", "m_race_a", { body: "concurrent to role A" })),
      p.publish(baseMsg("lead_conc_b", "m_race_b", { body: "concurrent to role B" })),
    ]);

    const fulfilled = [resA, resB].filter(r => r.status === "fulfilled");
    const rejected = [resA, resB].filter(r => r.status === "rejected");
    assert.equal(fulfilled.length, 1, "exactly one concurrent publish may consume the last headroom slot");
    assert.equal(rejected.length, 1, "losing concurrent publish must fail closed");
    assert.equal(rejected[0].reason.code, "STREAM_CAPACITY_RESERVED");

    // Verify stream has exactly 4 records (2 roles + 1 winning guard/msg pair), NOT 6!
    const info = await c.manager.streams.info("ADE_COORD_V1");
    assert.equal(info.state.messages, 4);

    // Winner can still be explicitly acknowledged and both roles can still retire!
    const winner = fulfilled[0].value;
    const winSnap = winner.role_id === "lead_conc_a" ? roleA : roleB;
    const ack = await p.ack(winSnap, authorityOf(winSnap), d, {
      message_id: winner.message_id,
      disposition: "handled",
    });
    assert.equal(ack.handled, true);

    for (const rSnap of [roleA, roleB]) {
      const draining = await c.transitionRole(rSnap, {
        state: "draining",
        voluntary_retirement: true,
        caller_owner: rSnap.record.owner,
      });
      const retired = await c.retireRole(draining, {
        priorOwner: rSnap.record.owner,
        priorEpoch: 1,
        voluntary_retirement: true,
        caller_owner: rSnap.record.owner,
        retirement_evidence: {
          kind: "voluntary",
          prior_revision: draining.revision,
          prior_epoch: 1,
          prior_owner: rSnap.record.owner,
          operations_reconciled: true,
        },
      });
      assert.equal(retired.record.state, "retired");
    }
  });
});

test("CoordDaemon recovers wake-enabled peer backlog across saved-cursor restart and wake false-to-true policy flip", async () => {
  const dRoot = await mkdtemp(join(dir, "daemon-wake-restart-"));
  const stateDir = join(dRoot, "state");
  const manifestPath = join(dRoot, "gen.json");
  const cfgPath = join(dRoot, "config.json");
  const markerPath = join(dRoot, "enrollment.json");

  await writeFile(manifestPath, JSON.stringify({ generation: "gen1", reconciled: true }));
  await writeFile(
    cfgPath,
    JSON.stringify({
      generation: "gen1",
      generation_manifest: manifestPath,
      state_dir: stateDir,
      identity: { host: "host1", server: "paseo1" },
      broker_url: natsUrl,
      roles: { lead_cursor_wake: { controller: false, wake: true } },
      claims: {},
      aliases: {},
      assignments: {},
    }),
  );
  await writeFile(markerPath, JSON.stringify({ config: cfgPath }));

  // 1. Saved-cursor restart recovery (bot thread 5085855203):
  // Create role + publish peer message, persist valid cursor at exact last_seq, then start a fresh daemon!
  await core.createRole({
    role_id: "lead_cursor_wake",
    owner: owner("cursor_lead"),
    ownership_epoch: 1,
    generation: "gen1",
    state: "active",
    bindings: [],
    controller: false,
    wake: true,
  });
  await peers.publish(baseMsg("lead_cursor_wake", "m_saved_cursor_1", { body: "Pending before restart" }));

  const woken1 = [];
  const d1 = new CoordDaemon({
    configPath: cfgPath,
    markerPath,
    deps: {
      fetchSecret: async key => (key === "ADE_NATS_TOKEN" ? "unused-test-token" : natsUrl),
      wakeExecutor: async role => {
        woken1.push(role);
        return { status: "refused-target", processed: false, handled: false };
      },
    },
  });
  await d1.listenSocket();
  try {
    await d1.connectBroker();
    // Ensure valid saved cursor is persisted at exact current stream tail before shutdown.
    const info = await core.manager.streams.info("ADE_COORD_V1");
    await d1._persistSeq(info.state.last_seq, info.created);
  } finally {
    await d1.shutdown();
  }

  // Restart a fresh CoordDaemon against the same stateDir (valid saved cursor == last_seq, needsCatchUp == false).
  const woken2 = [];
  const d2 = new CoordDaemon({
    configPath: cfgPath,
    markerPath,
    deps: {
      fetchSecret: async key => (key === "ADE_NATS_TOKEN" ? "unused-test-token" : natsUrl),
      wakeExecutor: async role => {
        woken2.push(role);
        return { status: "accepted", processed: false, handled: false };
      },
    },
  });
  await d2.listenSocket();
  try {
    await d2.connectBroker();
    const end = Date.now() + 5000;
    while (Date.now() < end && !woken2.includes("lead_cursor_wake")) {
      await new Promise(r => setTimeout(r, 30));
    }
    assert.ok(woken2.includes("lead_cursor_wake"), "expected wake recovery on restart with valid saved cursor");

    // 2. Policy wake false -> true when controller was already true (bot thread 5085855213):
    const flipSnap = await core.createRole({
      role_id: "lead_wake_flip",
      owner: owner("flip_lead"),
      ownership_epoch: 1,
      generation: "gen1",
      state: "active",
      bindings: [],
      controller: true,
      wake: false,
    });
    await peers.publish(baseMsg("lead_wake_flip", "m_flip_1", { body: "Pending while wake=false" }));
    d2.registrySyncDirty = true;
    await d2._runRegistrySyncLoop();
    assert.equal(d2.cfg.roles.lead_wake_flip?.controller, true);
    assert.equal(d2.cfg.roles.lead_wake_flip?.wake, false);
    assert.equal(woken2.includes("lead_wake_flip"), false);

    // Flip wake false -> true on the broker and sync registry -> MUST trigger wake immediately!
    await core.updateRolePolicy(flipSnap, { wake: true });
    d2.registrySyncDirty = true;
    await d2._runRegistrySyncLoop();
    const end2 = Date.now() + 5000;
    while (Date.now() < end2 && !woken2.includes("lead_wake_flip")) {
      await new Promise(r => setTimeout(r, 30));
    }
    assert.ok(woken2.includes("lead_wake_flip"), "expected wake trigger on wake false->true transition");

    // 3. R4 P2: Normal daemon command `role update-policy` with BOTH controller=false and wake=false initially
    // and an already-pending peer message MUST enqueue wake even when local cfg updates before sync loop runs!
    const bothFalseSnap = await d2.handleCommand("role create", {
      generation: "gen1",
      record: {
        role_id: "lead_cmd_both_false",
        owner: owner("cmd_lead"),
        ownership_epoch: 1,
        generation: "gen1",
        state: "active",
        bindings: [],
        controller: false,
        wake: false,
      },
    });
    await peers.publish(baseMsg("lead_cmd_both_false", "m_cmd_both_false_1", { body: "Pending while both flags false" }));
    // Allow any tailer events from role create / peer publish to settle; neither flag is enabled so no wake yet.
    await new Promise(r => setTimeout(r, 200));
    assert.equal(d2.cfg.roles.lead_cmd_both_false?.controller, false);
    assert.equal(d2.cfg.roles.lead_cmd_both_false?.wake, false);
    assert.equal(woken2.includes("lead_cmd_both_false"), false);

    // Invoke the normal daemon policy command (WITHOUT manually invoking _runRegistrySyncLoop!).
    await d2.handleCommand("role update-policy", {
      generation: "gen1",
      snapshot: bothFalseSnap,
      wake: true,
    });
    const end3 = Date.now() + 5000;
    while (Date.now() < end3 && !woken2.includes("lead_cmd_both_false")) {
      await new Promise(r => setTimeout(r, 30));
    }
    assert.ok(
      woken2.includes("lead_cmd_both_false"),
      "normal daemon role update-policy command must wake pending peer message when both flags were initially false",
    );
  } finally {
    await d2.shutdown();
  }
});

test("CoordDaemon restart with stale local projection (disabled and absent roles) wakes broker-enabled roles", async () => {
  const dRoot = await mkdtemp(join(dir, "daemon-stale-proj-"));
  const stateDir = join(dRoot, "state");
  const manifestPath = join(dRoot, "gen.json");
  const cfgPath = join(dRoot, "config.json");
  const markerPath = join(dRoot, "enrollment.json");

  await writeFile(manifestPath, JSON.stringify({ generation: "gen1", reconciled: true }));
  await writeFile(
    cfgPath,
    JSON.stringify({
      generation: "gen1",
      generation_manifest: manifestPath,
      state_dir: stateDir,
      identity: { host: "host1", server: "paseo1" },
      broker_url: natsUrl,
      roles: {},
      claims: {},
      aliases: {},
      assignments: {},
    }),
  );
  await writeFile(markerPath, JSON.stringify({ config: cfgPath }));

  // Create two dynamic roles on the broker with wake=true and pending peer messages.
  await core.createRole({
    role_id: "lead_stale_disabled",
    owner: owner("stale_dis_lead"),
    ownership_epoch: 1,
    generation: "gen1",
    state: "active",
    bindings: [],
    controller: false,
    wake: true,
  });
  await core.createRole({
    role_id: "lead_stale_absent",
    owner: owner("stale_abs_lead"),
    ownership_epoch: 1,
    generation: "gen1",
    state: "active",
    bindings: [],
    controller: false,
    wake: true,
  });
  await peers.publish(baseMsg("lead_stale_disabled", "m_stale_dis_1", { body: "Pending for stale-disabled role" }));
  await peers.publish(baseMsg("lead_stale_absent", "m_stale_abs_1", { body: "Pending for stale-absent role" }));

  // Seed a valid saved cursor at exact current last_seq, then clobber enrolled_registry.json with a STALE projection:
  // - lead_stale_disabled has wake=false, controller=false
  // - lead_stale_absent is completely missing
  const seedDaemon = new CoordDaemon({
    configPath: cfgPath,
    markerPath,
    deps: {
      fetchSecret: async key => (key === "ADE_NATS_TOKEN" ? "unused-test-token" : natsUrl),
      wakeExecutor: async () => ({ status: "refused-target", processed: false, handled: false }),
    },
  });
  await seedDaemon.listenSocket();
  try {
    await seedDaemon.connectBroker();
    const info = await core.manager.streams.info("ADE_COORD_V1");
    await seedDaemon._persistSeq(info.state.last_seq, info.created);
  } finally {
    await seedDaemon.shutdown();
  }

  const regPath = join(stateDir, "enrolled_registry.json");
  await writeFile(
    regPath,
    JSON.stringify({
      version: 1,
      generation: "gen1",
      max_revision: 1,
      roles: {
        lead_stale_disabled: {
          owner: owner("stale_dis_lead"),
          ownership_epoch: 1,
          state: "active",
          controller: false,
          wake: false,
          controlled_pilot: false,
          resource_free: false,
        },
      },
      aliases: {},
      assignments: {},
      claims: {},
    }),
    { mode: 0o600 },
  );

  // Restart fresh daemon with valid saved cursor (needsCatchUp === false) and stale local projection.
  const woken = [];
  const restarted = new CoordDaemon({
    configPath: cfgPath,
    markerPath,
    deps: {
      fetchSecret: async key => (key === "ADE_NATS_TOKEN" ? "unused-test-token" : natsUrl),
      wakeExecutor: async role => {
        woken.push(role);
        return { status: "accepted", processed: false, handled: false };
      },
    },
  });
  await restarted.listenSocket();
  try {
    await restarted.connectBroker();
    const end = Date.now() + 5000;
    while (Date.now() < end && (!woken.includes("lead_stale_disabled") || !woken.includes("lead_stale_absent"))) {
      await new Promise(r => setTimeout(r, 30));
    }
    assert.ok(woken.includes("lead_stale_disabled"), "restart must wake role that was disabled in stale local projection");
    assert.ok(woken.includes("lead_stale_absent"), "restart must wake role that was absent in stale local projection");
  } finally {
    await restarted.shutdown();
  }
});

test("CoordDaemon rejects mismatched stream identity or cursor digest before persisting registry projection (R5 P2 #1)", async () => {
  const dRoot = await mkdtemp(join(dir, "daemon-r5-stream-id-"));
  const stateDir = join(dRoot, "state");
  await mkdir(stateDir, { recursive: true, mode: 0o700 });
  const manifestPath = join(dRoot, "gen.json");
  const cfgPath = join(dRoot, "config.json");
  const markerPath = join(dRoot, "enrollment.json");

  await writeFile(manifestPath, JSON.stringify({ generation: "gen1", reconciled: true }));
  await writeFile(
    cfgPath,
    JSON.stringify({
      generation: "gen1",
      generation_manifest: manifestPath,
      state_dir: stateDir,
      identity: { host: "host1", server: "paseo1" },
      broker_url: natsUrl,
      roles: {},
      claims: {},
      aliases: {},
      assignments: {},
    }),
  );
  await writeFile(markerPath, JSON.stringify({ config: cfgPath }));

  const regPath = join(stateDir, "enrolled_registry.json");
  const originalReg = JSON.stringify({
    version: 1,
    generation: "gen1",
    max_revision: 1,
    roles: {
      lead_preserved_only: {
        owner: owner("preserved_lead"),
        ownership_epoch: 1,
        state: "active",
        controller: false,
        wake: true,
        controlled_pilot: false,
        resource_free: false,
      },
    },
    aliases: {},
    assignments: {},
    claims: {},
  });
  await writeFile(regPath, originalReg, { mode: 0o600 });

  // Case 1A: Persisted cursor bound to an incompatible stream_created timestamp.
  const dMismatchCreated = new CoordDaemon({
    configPath: cfgPath,
    markerPath,
    deps: {
      fetchSecret: async key => (key === "ADE_NATS_TOKEN" ? "unused-test-token" : natsUrl),
    },
  });
  dMismatchCreated.cursorStore.setCursor({
    generation: "gen1",
    stream_created: "2026-01-01T00:00:00.000000000Z",
    seq: 1,
    subject: "ade.v1.role.lead_preserved_only",
    sha256: "0".repeat(64),
  });
  await dMismatchCreated.listenSocket();
  try {
    await assert.rejects(() => dMismatchCreated.connectBroker(), { code: "GENERATION" });
    assert.equal(
      await readFile(regPath, "utf8"),
      originalReg,
      "stream_created mismatch must reject before overwriting enrolled_registry.json",
    );
  } finally {
    await dMismatchCreated.shutdown();
  }

  // Case 1B: Same stream_created, but persisted cursor message digest mismatches the stream record at seq 1.
  const info = await core.manager.streams.info("ADE_COORD_V1");
  const seq1 = await core.manager.streams.getMessage("ADE_COORD_V1", { seq: info.state.first_seq });
  const dMismatchDigest = new CoordDaemon({
    configPath: cfgPath,
    markerPath,
    deps: {
      fetchSecret: async key => (key === "ADE_NATS_TOKEN" ? "unused-test-token" : natsUrl),
    },
  });
  dMismatchDigest.cursorStore.setCursor({
    generation: "gen1",
    stream_created: info.created,
    seq: info.state.first_seq,
    subject: seq1.subject,
    sha256: "f".repeat(64),
  });
  await dMismatchDigest.listenSocket();
  try {
    await assert.rejects(() => dMismatchDigest.connectBroker(), { code: "GENERATION" });
    assert.equal(
      await readFile(regPath, "utf8"),
      originalReg,
      "cursor digest mismatch must reject before overwriting enrolled_registry.json",
    );
  } finally {
    await dMismatchDigest.shutdown();
  }
});

test("CoordDaemon full catch-up replays role and peer updates committed after projection sync and before tail attach (R5 P2 #2)", async () => {
  const dRoot = await mkdtemp(join(dir, "daemon-r5-replay-boundary-"));
  const stateDir = join(dRoot, "state");
  const manifestPath = join(dRoot, "gen.json");
  const cfgPath = join(dRoot, "config.json");
  const markerPath = join(dRoot, "enrollment.json");

  await writeFile(manifestPath, JSON.stringify({ generation: "gen1", reconciled: true }));
  await writeFile(
    cfgPath,
    JSON.stringify({
      generation: "gen1",
      generation_manifest: manifestPath,
      state_dir: stateDir,
      identity: { host: "host1", server: "paseo1" },
      broker_url: natsUrl,
      roles: {},
      claims: {},
      aliases: {},
      assignments: {},
    }),
  );
  await writeFile(markerPath, JSON.stringify({ config: cfgPath }));

  // Fresh daemon with NO saved cursor (needsCatchUp === true since ADE_COORD_V1 has prior messages).
  // Inject a new wake-enabled role + pending peer message strictly AFTER the initial exportRegistryProjection
  // completes and strictly BEFORE attachTailer creates the ordered consumer.
  const woken = [];
  let injectedBetweenSyncAndTail = false;
  const d = new CoordDaemon({
    configPath: cfgPath,
    markerPath,
    deps: {
      fetchSecret: async key => (key === "ADE_NATS_TOKEN" ? "unused-test-token" : natsUrl),
      connectCoordination: async (conn, opts) => {
        const realCore = await Coordination.connect(conn, opts);
        const origExport = realCore.exportRegistryProjection.bind(realCore);
        realCore.exportRegistryProjection = async () => {
          const projection = await origExport();
          if (!injectedBetweenSyncAndTail) {
            injectedBetweenSyncAndTail = true;
            await core.createRole({
              role_id: "lead_mid_startup",
              owner: owner("mid_startup_lead"),
              ownership_epoch: 1,
              generation: "gen1",
              state: "active",
              bindings: [],
              controller: false,
              wake: true,
            });
            await peers.publish(
              baseMsg("lead_mid_startup", "m_mid_startup_1", {
                body: "Committed between projection sync and tail attach",
              }),
            );
          }
          return projection;
        };
        return realCore;
      },
      wakeExecutor: async role => {
        woken.push(role);
        return { status: "accepted", processed: false, handled: false };
      },
    },
  });
  await d.listenSocket();
  try {
    await d.connectBroker();
    assert.equal(injectedBetweenSyncAndTail, true);
    const end = Date.now() + 5000;
    while (Date.now() < end && !woken.includes("lead_mid_startup")) {
      await new Promise(r => setTimeout(r, 30));
    }
    assert.ok(
      woken.includes("lead_mid_startup"),
      "full catch-up must replay role + peer updates committed after projection sync and before tail attach",
    );
  } finally {
    await d.shutdown();
  }
});
