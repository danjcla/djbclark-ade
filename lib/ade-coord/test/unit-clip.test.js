import assert from "node:assert/strict";
import test from "node:test";
import { JetStreamApiCodes } from "@nats-io/jetstream";
import {
  CLIP_MAX_AGE_NS,
  CLIP_MAX_BYTES,
  CLIP_MAX_MSG_BYTES,
  CLIP_MAX_MSGS,
  CLIP_STREAM,
  ClipCarrier,
  clipDoctor,
  clipStreamConfig,
  provisionClip,
} from "../clip.js";

function makeNotFound() {
  const err = new Error("stream not found");
  err.api_error = { err_code: JetStreamApiCodes.StreamNotFound };
  return err;
}

function makeFakeJetStream() {
  const streams = new Map();
  let seq = 0;

  function matchesFilter(subj, filter) {
    if (!filter || filter === ">") return true;
    if (filter.endsWith(".>")) return subj.startsWith(filter.slice(0, -1));
    return subj === filter;
  }

  const manager = {
    streams: {
      async info(name, opts) {
        const s = streams.get(name);
        if (!s) throw makeNotFound();
        const subjects = {};
        for (const msg of s.msgs.values()) {
          if (matchesFilter(msg.subject, opts?.subjects_filter)) {
            subjects[msg.subject] = (subjects[msg.subject] ?? 0) + 1;
          }
        }
        return { config: s.config, state: { subjects, messages: s.msgs.size } };
      },
      async add(spec) {
        streams.set(spec.name, { config: { ...spec }, msgs: new Map(), erased: [] });
        return { config: spec };
      },
      async getMessage(name, { last_by_subj }) {
        const s = streams.get(name);
        if (!s) throw makeNotFound();
        let best = null;
        for (const msg of s.msgs.values()) {
          if (msg.subject === last_by_subj && (!best || msg.seq > best.seq)) best = msg;
        }
        return best;
      },
      async deleteMessage(name, targetSeq, erase = true) {
        const s = streams.get(name);
        if (!s) throw makeNotFound();
        if (!s.msgs.has(targetSeq)) {
          const e = new Error("not found");
          e.api_error = { err_code: 10037 };
          throw e;
        }
        s.msgs.delete(targetSeq);
        s.erased.push({ seq: targetSeq, erase });
        return true;
      },
    },
  };

  const js = {
    async publish(subject, data, opts) {
      const targetName = opts?.expect?.streamName ?? CLIP_STREAM;
      const s = streams.get(targetName);
      if (!s) throw makeNotFound();
      if (opts?.expect?.lastSubjectSequence === 0) {
        for (const msg of s.msgs.values()) {
          if (msg.subject === subject) {
            const e = new Error("wrong last sequence");
            e.api_error = { err_code: 10071 };
            throw e;
          }
        }
      }
      seq += 1;
      s.msgs.set(seq, { seq, subject, data: Buffer.from(data) });
      return { seq };
    },
  };

  return { core: { manager, js }, streams };
}

test("clipStreamConfig is bounded, deletable, and disjoint from ADE_COORD_V1", () => {
  const cfg = clipStreamConfig();
  assert.equal(cfg.name, CLIP_STREAM);
  assert.deepEqual(cfg.subjects, ["ade.clip.v1.>"]);
  assert.equal(cfg.discard, "old");
  assert.equal(cfg.max_age, CLIP_MAX_AGE_NS);
  assert.equal(cfg.max_bytes, CLIP_MAX_BYTES);
  assert.equal(cfg.max_msgs, CLIP_MAX_MSGS);
  assert.equal(cfg.max_msg_size, CLIP_MAX_MSG_BYTES);
  assert.equal(cfg.deny_delete, false);
  assert.equal(cfg.deny_purge, false);
});

test("provisionClip requires confirmation; clipDoctor rejects missing or unsafe streams", async () => {
  const { core, streams } = makeFakeJetStream();
  await assert.rejects(clipDoctor(core.manager.streams), e => e.code === "CLIP_NOT_PROVISIONED");
  await assert.rejects(provisionClip(core.manager.streams, { confirm: "wrong" }), e => e.code === "INVALID");

  const prov = await provisionClip(core.manager.streams, { confirm: CLIP_STREAM });
  assert.equal(prov.stream, CLIP_STREAM);
  assert.equal(prov.implicit, false);

  // Tamper stream config to deny_delete -> doctor must reject as UNSUPPORTED.
  streams.get(CLIP_STREAM).config.deny_delete = true;
  await assert.rejects(clipDoctor(core.manager.streams), e => e.code === "UNSUPPORTED");
});

test("ClipCarrier publish, pull (isolating corrupt JSON), ack with secure erase, and status", async () => {
  const { core, streams } = makeFakeJetStream();
  const carrier = new ClipCarrier();

  await assert.rejects(
    carrier.publish(core, { role_id: "mac_clip", message_id: "m1", envelope: { a: 1 } }),
    e => e.code === "CLIP_NOT_PROVISIONED",
  );
  await provisionClip(core.manager.streams, { confirm: CLIP_STREAM });

  const pub = await carrier.publish(core, {
    role_id: "mac_clip",
    message_id: "clip-1",
    envelope: { type: "ade-clip", payload: { text: "hello" } },
  });
  assert.equal(pub.ok, true);
  assert.equal(await carrier.status(core, { role_id: "mac_clip", message_id: "clip-1" }), null);

  // Inject a corrupt non-JSON message on another subject: pull must isolate it without throwing.
  await core.js.publish("ade.clip.v1.msg.mac_clip.clip-corrupt", Buffer.from("{bad json"), {
    expect: { streamName: CLIP_STREAM },
  });

  const pulled = await carrier.pull(core, { role_id: "mac_clip", limit: 10 });
  assert.equal(pulled.count, 2);
  assert.equal(pulled.messages[0].message_id, "clip-1");
  assert.equal(pulled.messages[0].envelope.type, "ade-clip");
  assert.equal(pulled.messages[1].message_id, "clip-corrupt");
  assert.equal(pulled.messages[1].parse_error, "INVALID_JSON");
  assert.equal(pulled.messages[1].envelope, null);

  // Ack clip-1 -> records tiny ack and erases the payload message from ADE_CLIP_V1.
  const ackRes = await carrier.ack(core, {
    role_id: "mac_clip",
    message_id: "clip-1",
    disposition: "processed",
    applied: true,
    seq: pub.seq,
  });
  assert.equal(ackRes.deleted_msg, true);
  assert.equal(streams.get(CLIP_STREAM).erased.some(e => e.seq === pub.seq && e.erase === true), true);

  const st = await carrier.status(core, { role_id: "mac_clip", message_id: "clip-1" });
  assert.equal(st.record.disposition, "processed");
  assert.equal(st.record.applied, true);

  // Subsequent pull only sees clip-corrupt (clip-1 is acked and erased).
  const pulled2 = await carrier.pull(core, { role_id: "mac_clip", limit: 10 });
  assert.deepEqual(pulled2.messages.map(m => m.message_id), ["clip-corrupt"]);
});
