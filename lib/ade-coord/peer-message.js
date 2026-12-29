import { randomUUID } from "node:crypto";
import { headers } from "@nats-io/nats-core";
import { CoordError, canonicalJSON, digest, safeToken, subject } from "./index.js";

export const PEER_MESSAGE_SCHEMA = "ade.peer_message.v1";
export const PEER_MESSAGE_SCHEMA_VERSION = 1;
export const MAX_PEER_MESSAGE_BODY_BYTES = 64 * 1024;
export const MAX_PEER_MESSAGE_SUBJECT_BYTES = 256;
export const MAX_PEER_RECEIPT_NOTE_BYTES = 512;
export const PEER_RECEIPT_STAGES = Object.freeze(["ADE-inbox-recorded", "handled"]);
export const PEER_DISPOSITIONS = Object.freeze(["handled", "rejected"]);
export const PEER_DELIVERY_CLASSES = Object.freeze([1, 2, 3]);

const ALLOWED_MESSAGE_KEYS = new Set([
  "schema",
  "schema_version",
  "kind",
  "role_id",
  "message_id",
  "sender",
  "body",
  "subject",
  "reply_to",
  "delivery_class",
]);
const ALLOWED_SENDER_KEYS = new Set(["agent", "host", "server", "role_id"]);
const ALLOWED_REPLY_TO_KEYS = new Set(["role_id", "agent", "server"]);
const SINGLE_LINE_FORBIDDEN_RE = /[\x00-\x1f\x7f\u2028\u2029]/;

const encode = value => new TextEncoder().encode(canonicalJSON(value));
const isPlainObject = value => Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype);

function assertWellFormedString(value, field) {
  if (typeof value !== "string" || !value.isWellFormed()) {
    throw new CoordError("INVALID", `Peer message ${field} must be valid UTF-8 text`);
  }
}

function validateSingleLine(value, maxBytes, field) {
  assertWellFormedString(value, field);
  if (!value.trim() || SINGLE_LINE_FORBIDDEN_RE.test(value)) {
    throw new CoordError("INVALID", `Peer message ${field} must be non-empty single-line text`);
  }
  if (Buffer.byteLength(value, "utf8") > maxBytes) {
    throw new CoordError("INVALID", `Peer message ${field} exceeds maximum byte size`);
  }
  return value;
}

function validateSender(rawSender) {
  if (!isPlainObject(rawSender)) {
    throw new CoordError("INVALID", "Peer message sender object required");
  }
  for (const key of Object.keys(rawSender)) {
    if (!ALLOWED_SENDER_KEYS.has(key)) {
      throw new CoordError("INVALID", "Unsupported peer message sender field");
    }
  }
  const out = {
    agent: safeToken(rawSender.agent),
    host: safeToken(rawSender.host),
    server: safeToken(rawSender.server),
  };
  if (rawSender.role_id !== undefined && rawSender.role_id !== null) {
    out.role_id = safeToken(rawSender.role_id);
  }
  return out;
}

function validateReplyTo(rawReplyTo) {
  if (!isPlainObject(rawReplyTo)) {
    throw new CoordError("INVALID", "Peer message reply_to must be an object");
  }
  for (const key of Object.keys(rawReplyTo)) {
    if (!ALLOWED_REPLY_TO_KEYS.has(key)) {
      throw new CoordError("INVALID", "Unsupported peer message reply_to field");
    }
  }
  const out = {};
  for (const key of ["role_id", "agent", "server"]) {
    if (rawReplyTo[key] !== undefined && rawReplyTo[key] !== null) {
      out[key] = safeToken(rawReplyTo[key]);
    }
  }
  if (Object.keys(out).length === 0) {
    throw new CoordError("INVALID", "Peer message reply_to must specify at least one address field");
  }
  return out;
}

export function validatePeerMessage(raw) {
  if (!isPlainObject(raw)) {
    throw new CoordError("INVALID", "Peer message must be a JSON object");
  }
  for (const key of Object.keys(raw)) {
    if (!ALLOWED_MESSAGE_KEYS.has(key)) {
      throw new CoordError("INVALID", "Unsupported peer message field");
    }
  }
  if (raw.schema !== undefined && raw.schema !== PEER_MESSAGE_SCHEMA) {
    throw new CoordError("INVALID", "Unsupported peer message schema");
  }
  if (raw.schema_version !== undefined && raw.schema_version !== PEER_MESSAGE_SCHEMA_VERSION) {
    throw new CoordError("INVALID", "Unsupported peer message schema_version");
  }
  if (raw.kind !== undefined && raw.kind !== "peer_message") {
    throw new CoordError("INVALID", "Unsupported peer message kind");
  }
  const role_id = safeToken(raw.role_id);
  const message_id = safeToken(raw.message_id);
  const sender = validateSender(raw.sender);
  assertWellFormedString(raw.body, "body");
  if (!raw.body.trim() || raw.body.includes("\0")) {
    throw new CoordError("INVALID", "Peer message body must be non-empty UTF-8 without NUL bytes");
  }
  if (Buffer.byteLength(raw.body, "utf8") > MAX_PEER_MESSAGE_BODY_BYTES) {
    throw new CoordError("INVALID", "Peer message body exceeds maximum byte size");
  }
  const delivery_class = raw.delivery_class === undefined ? 2 : raw.delivery_class;
  if (!Number.isSafeInteger(delivery_class) || !PEER_DELIVERY_CLASSES.includes(delivery_class)) {
    throw new CoordError("INVALID", "Peer message delivery_class must be 1, 2, or 3");
  }
  const normalized = {
    schema: PEER_MESSAGE_SCHEMA,
    schema_version: PEER_MESSAGE_SCHEMA_VERSION,
    kind: "peer_message",
    role_id,
    message_id,
    sender,
    body: raw.body,
    delivery_class,
  };
  if (raw.subject !== undefined && raw.subject !== null) {
    normalized.subject = validateSingleLine(raw.subject, MAX_PEER_MESSAGE_SUBJECT_BYTES, "subject");
  }
  if (raw.reply_to !== undefined && raw.reply_to !== null) {
    normalized.reply_to = validateReplyTo(raw.reply_to);
  }
  return normalized;
}

export function validatePeerDisposition(disposition = "handled", note = undefined) {
  const resolved = disposition === undefined || disposition === null ? "handled" : disposition;
  if (typeof resolved !== "string" || !PEER_DISPOSITIONS.includes(resolved)) {
    throw new CoordError("INVALID", "Peer message disposition must be handled or rejected");
  }
  const out = { disposition: resolved };
  if (note !== undefined && note !== null) {
    out.note = validateSingleLine(note, MAX_PEER_RECEIPT_NOTE_BYTES, "note");
  }
  return out;
}

function publishFailure(err) {
  if (err instanceof CoordError) return err;
  const code = err?.api_error?.err_code ?? err?.code;
  return new CoordError(
    code === 10071 ? "CONFLICT" : "UNKNOWN",
    "Peer message coordination publish failed; reconcile stable id before retry",
    err,
  );
}

function receiptFailure(err) {
  if (err instanceof CoordError) return err;
  const code = err?.api_error?.err_code ?? err?.code;
  return new CoordError(
    code === 10071 ? "STALE" : "UNKNOWN",
    "Peer message receipt commit failed; reconcile role authority and status",
    err,
  );
}

export class PeerMessaging {
  constructor(core) {
    this.core = core;
  }

  messageSubject(role, id) {
    return subject("peer_message", role, id);
  }

  receiptSubject(role, id, stage) {
    if (!PEER_RECEIPT_STAGES.includes(stage)) {
      throw new CoordError("INVALID", "Invalid peer receipt stage");
    }
    return subject("peer_receipt", role, id, stage);
  }

  async getMessage(role, id) {
    const found = await this.core.read(this.messageSubject(role, id));
    if (!found) return null;
    if (found.record?.generation !== this.core.generation) {
      throw new CoordError("GENERATION", "Peer message generation differs from reconciled authority");
    }
    return found;
  }

  async getReceipt(role, id, stage) {
    const found = await this.core.read(this.receiptSubject(role, id, stage));
    if (!found) return null;
    if (found.record?.generation !== this.core.generation) {
      throw new CoordError("GENERATION", "Peer receipt generation differs from reconciled authority");
    }
    return found;
  }

  async status(role, id) {
    safeToken(role);
    safeToken(id);
    const msg = await this.getMessage(role, id);
    if (!msg) {
      return {
        status: "not-found",
        accepted: false,
        recorded: false,
        handled: false,
        role_id: role,
        message_id: id,
        revision: null,
        digest: null,
        disposition: null,
        receipt: null,
      };
    }
    const handled = await this.getReceipt(role, id, "handled");
    const recorded = handled ? null : await this.getReceipt(role, id, "ADE-inbox-recorded");
    return {
      status: handled ? "handled" : "accepted",
      accepted: true,
      recorded: Boolean(handled || recorded),
      handled: Boolean(handled),
      role_id: role,
      message_id: id,
      revision: msg.revision,
      digest: msg.record.digest,
      disposition: handled?.record?.disposition ?? null,
      receipt: handled
        ? {
            revision: handled.revision,
            stage: handled.record.stage,
            disposition: handled.record.disposition,
            owner: handled.record.owner,
            ownership_epoch: handled.record.ownership_epoch,
            role_revision: handled.record.role_revision,
            ...(handled.record.note !== undefined ? { note: handled.record.note } : {}),
          }
        : null,
    };
  }

  async publish(rawMessage) {
    const message = validatePeerMessage(rawMessage);
    const subj = this.messageSubject(message.role_id, message.message_id);
    const msgDigest = digest(message);
    const envelope = { generation: this.core.generation, message, digest: msgDigest };

    const reconcileExisting = async cause => {
      const found = await this.getMessage(message.role_id, message.message_id);
      if (!found) return null;
      if (found.record.digest !== msgDigest) {
        throw new CoordError("IMMUTABLE", "Same peer message ID has different content", cause);
      }
      const handled = await this.getReceipt(message.role_id, message.message_id, "handled");
      return {
        status: "broker-accepted",
        accepted: true,
        handled: Boolean(handled),
        duplicate: true,
        role_id: message.role_id,
        message_id: message.message_id,
        revision: found.revision,
        digest: found.record.digest,
        record: found.record,
      };
    };

    let current = await this.core.getRole(message.role_id);
    for (let attempt = 0; ; attempt++) {
      if (!current) {
        throw new CoordError("ROLE_NOT_ENROLLED", "Destination role is not enrolled");
      }
      if (
        current.record.state === "retired" ||
        (current.record.state === "draining" && current.record.voluntary_retirement === true)
      ) {
        const dup = await reconcileExisting();
        if (dup) return dup;
        throw new CoordError("STALE", "Role retirement has closed the role inbox");
      }
      try {
        const guardHeaders = headers();
        guardHeaders.set("Nats-Expected-Last-Subject-Sequence", String(current.revision));
        guardHeaders.set("Nats-Expected-Last-Subject-Sequence-Subject", subject("role", message.role_id));
        const batch = await this.core.js.startBatch(
          subject("guard", message.role_id, randomUUID()),
          encode({ kind: "peer_message", role_revision: current.revision, message_id: message.message_id }),
          { headers: guardHeaders },
        );
        const msgHeaders = headers();
        msgHeaders.set("Nats-Expected-Last-Subject-Sequence", "0");
        msgHeaders.set("Nats-Msg-Id", subj);
        const ack = await batch.commit(subj, encode(envelope), { headers: msgHeaders });
        return {
          status: "broker-accepted",
          accepted: true,
          handled: false,
          duplicate: false,
          role_id: message.role_id,
          message_id: message.message_id,
          revision: ack.seq,
          digest: msgDigest,
          record: envelope,
        };
      } catch (e) {
        const dup = await reconcileExisting(e);
        if (dup) return dup;
        if (e instanceof CoordError || attempt === 4) throw publishFailure(e);
        const latest = await this.core.getRole(message.role_id);
        if (!latest || latest.revision === current.revision) throw publishFailure(e);
        // Peer messages follow the stable role across concurrent handoff transitions.
        current = latest;
      }
    }
  }

  async listPending(role) {
    safeToken(role);
    // Fetch peer messages BEFORE handled receipts (sequentially, never Promise.all)
    // so a concurrent message->handled transition cannot drop an unread message.
    const prefix = `ade.v1.peer_message.${role}.`;
    const msgSubjects = await this.core.subjectMap(`${prefix}>`);
    const candidates = Object.keys(msgSubjects).filter(s => s.startsWith(prefix));
    if (candidates.length === 0) return [];
    const handledSubjects = await this.core.subjectMap(`ade.v1.peer_receipt.${role}.*.handled`);
    const result = [];
    for (const subj of candidates) {
      if (msgSubjects[subj] !== 1) {
        throw new CoordError("IMMUTABLE", "Unexpected duplicate subject count on peer message");
      }
      const message_id = subj.slice(prefix.length);
      if (!message_id || message_id.includes(".")) continue;
      const receiptSubj = this.receiptSubject(role, message_id, "handled");
      if (Object.hasOwn(handledSubjects, receiptSubj)) continue;
      const found = await this.getMessage(role, message_id);
      if (found && !(await this.getReceipt(role, message_id, "handled"))) {
        result.push(found);
      }
    }
    result.sort((a, b) => a.revision - b.revision);
    return result;
  }

  async commitReceipt(snapshot, { message_id, stage, disposition, note } = {}) {
    if (!PEER_RECEIPT_STAGES.includes(stage)) {
      throw new CoordError("INVALID", "Peer receipt stage must be ADE-inbox-recorded or handled");
    }
    safeToken(message_id);
    await this.core.assertSnapshot(snapshot);
    const r = snapshot.record;
    if (r.state !== "active") {
      throw new CoordError("STALE", "Only active roles can commit peer receipts");
    }
    if (!(await this.getMessage(r.role_id, message_id))) {
      throw new CoordError("INVALID", "Peer receipt requires retained peer message");
    }
    const disp = stage === "handled" ? validatePeerDisposition(disposition, note) : { disposition: "recorded" };
    const record = {
      role_id: r.role_id,
      message_id,
      stage,
      disposition: disp.disposition,
      ...(disp.note !== undefined ? { note: disp.note } : {}),
      owner: r.owner,
      ownership_epoch: r.ownership_epoch,
      generation: r.generation,
      role_revision: snapshot.revision,
    };
    const prior = await this.getReceipt(r.role_id, message_id, stage);
    if (prior) {
      if (stage === "ADE-inbox-recorded") return prior;
      if (
        prior.record.disposition === record.disposition &&
        (prior.record.note ?? null) === (record.note ?? null)
      ) {
        return prior;
      }
      throw new CoordError("IMMUTABLE", "Peer receipt already committed with different disposition");
    }
    try {
      const guardHeaders = headers();
      guardHeaders.set("Nats-Expected-Last-Subject-Sequence", String(snapshot.revision));
      guardHeaders.set("Nats-Expected-Last-Subject-Sequence-Subject", subject("role", r.role_id));
      const batch = await this.core.js.startBatch(
        subject("guard", r.role_id, randomUUID()),
        encode({ kind: "peer_receipt", role_id: r.role_id, message_id, stage, role_revision: snapshot.revision }),
        { headers: guardHeaders },
      );
      const receiptHeaders = headers();
      receiptHeaders.set("Nats-Expected-Last-Subject-Sequence", "0");
      await batch.commit(this.receiptSubject(r.role_id, message_id, stage), encode(record), { headers: receiptHeaders });
    } catch (e) {
      const found = await this.getReceipt(r.role_id, message_id, stage);
      if (found) {
        if (stage === "ADE-inbox-recorded") return found;
        if (
          found.record.disposition === record.disposition &&
          (found.record.note ?? null) === (record.note ?? null)
        ) {
          return found;
        }
        throw new CoordError("IMMUTABLE", "Peer receipt already committed with different content", e);
      }
      throw receiptFailure(e);
    }
    return this.getReceipt(r.role_id, message_id, stage);
  }

  async pull(snapshot, authority, delivery, { limit = null, dry_run = false } = {}) {
    await delivery.authority(snapshot, authority);
    if (limit !== null && limit !== undefined && (!Number.isInteger(limit) || limit <= 0)) {
      throw new CoordError("INVALID", "Peer message pull limit must be a positive integer");
    }
    const roleId = snapshot.record.role_id;
    const pending = await this.listPending(roleId);
    const selected = limit ? pending.slice(0, limit) : pending;
    if (!dry_run) {
      for (const item of selected) {
        await this.commitReceipt(snapshot, {
          message_id: item.record.message.message_id,
          stage: "ADE-inbox-recorded",
        });
      }
    }
    return {
      role_id: roleId,
      count: selected.length,
      messages: selected,
      authority,
    };
  }

  async ack(snapshot, authority, delivery, { message_id, disposition, note } = {}) {
    await delivery.authority(snapshot, authority);
    const roleId = snapshot.record.role_id;
    const receipt = await this.commitReceipt(snapshot, {
      message_id,
      stage: "handled",
      disposition,
      note,
    });
    return {
      status: "handled",
      accepted: true,
      handled: true,
      role_id: roleId,
      message_id,
      disposition: receipt.record.disposition,
      revision: receipt.revision,
      receipt: receipt.record,
    };
  }
}
