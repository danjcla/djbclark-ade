import { randomUUID } from "node:crypto";
import { DeliverPolicy } from "@nats-io/jetstream";
import { headers } from "@nats-io/nats-core";
import { CoordError, canonicalJSON, digest, safeToken, subject } from "./index.js";

const STREAM = "ADE_COORD_V1";
export const PEER_MESSAGE_SCHEMA = "ade.peer_message.v1";
export const PEER_MESSAGE_SCHEMA_VERSION = 1;
export const MAX_PEER_MESSAGE_BODY_BYTES = 64 * 1024;
export const MAX_PEER_MESSAGE_SUBJECT_BYTES = 256;
export const MAX_PEER_RECEIPT_NOTE_BYTES = 512;
export const PEER_RECEIPT_STAGES = Object.freeze(["ADE-inbox-recorded", "handled"]);
export const PEER_DISPOSITIONS = Object.freeze(["handled", "rejected"]);
export const PEER_DELIVERY_CLASSES = Object.freeze([1, 2, 3]);

// Capacity headroom policy on shared append-only ADE_COORD_V1:
// peer-message admission reserves >=25% (and at least 6 records / 8 KiB) for role transitions
// and worker reports PLUS 2 records / 2 KiB per currently-pending peer message so every
// accepted peer message can always commit its terminal handled receipt.
export const PEER_ADMISSION_MAX_MSG_RATIO = 0.75;
export const PEER_ADMISSION_MAX_BYTE_RATIO = 0.75;
export const PEER_RECEIPT_RESERVE_MSGS = 6;
export const PEER_RECEIPT_RESERVE_BYTES = 8 * 1024;
export const PEER_PER_PENDING_RECEIPT_RESERVE_MSGS = 2;
export const PEER_PER_PENDING_RECEIPT_RESERVE_BYTES = 2 * 1024;
export const PEER_TERMINAL_RECEIPT_RESERVE_MSGS = 2;
export const PEER_TERMINAL_RECEIPT_RESERVE_BYTES = 4 * 1024;
export const PEER_PUBLISH_RECORD_OVERHEAD_BYTES = 512;

export const DEFAULT_PEER_META_LIMIT = 64;
export const MAX_PEER_META_LIMIT = 128;
export const PEER_META_FETCH_BATCH = 256;
export const MAX_PEER_META_SCAN_MSGS = 2048;
export const MAX_PEER_PUBLISH_ATTEMPTS = 8;
export const DEFAULT_PEER_PULL_LIMIT = 20;
export const MAX_PEER_PULL_LIMIT = 100;
export const MAX_PEER_PULL_BYTES = 4 * 1024 * 1024;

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

function hasForbiddenSingleLineChar(value) {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || code === 0x2028 || code === 0x2029) {
      return true;
    }
  }
  return false;
}

const encode = value => new TextEncoder().encode(canonicalJSON(value));
const isPlainObject = value => Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype);

function assertWellFormedString(value, field) {
  if (typeof value !== "string" || !value.isWellFormed()) {
    throw new CoordError("INVALID", `Peer message ${field} must be valid UTF-8 text`);
  }
}

function validateSingleLine(value, maxBytes, field) {
  assertWellFormedString(value, field);
  if (!value.trim() || hasForbiddenSingleLineChar(value)) {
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

  async _pendingPeerMessageCount() {
    if (typeof this.core?.subjectMap !== "function") return 0;
    const allMsgs = await this.core.subjectMap("ade.v1.peer_message.>");
    const msgCount = Object.keys(allMsgs).length;
    if (msgCount === 0) return 0;
    const allHandled = await this.core.subjectMap("ade.v1.peer_receipt.*.*.handled");
    return Math.max(0, msgCount - Object.keys(allHandled).length);
  }

  async _checkStreamCapacity(kind, extraMsgs, extraBytes) {
    if (typeof this.core?.manager?.streams?.info !== "function") return null;
    // Capture stream last_seq BEFORE reading subject counts; binding Nats-Expected-Last-Sequence
    // to lastSeq on commit guarantees no intervening publish or receipt altered stream usage.
    const info = await this.core.manager.streams.info(STREAM);
    const lastSeq = info?.state?.last_seq ?? 0;
    const maxMsgs = info?.config?.max_msgs ?? 0;
    const maxBytes = info?.config?.max_bytes ?? 0;
    const curMsgs = info?.state?.messages ?? 0;
    const curBytes = info?.state?.bytes ?? 0;
    const pendingCount = await this._pendingPeerMessageCount();
    if (kind === "publish") {
      const pendingAfter = pendingCount + 1;
      const receiptObligationMsgs = pendingAfter * PEER_PER_PENDING_RECEIPT_RESERVE_MSGS;
      const receiptObligationBytes = pendingAfter * PEER_PER_PENDING_RECEIPT_RESERVE_BYTES;
      const reserveMsgs = maxMsgs > 0
        ? Math.max(PEER_RECEIPT_RESERVE_MSGS, Math.ceil(maxMsgs * (1 - PEER_ADMISSION_MAX_MSG_RATIO)))
        : 0;
      const reserveBytes = maxBytes > 0
        ? Math.max(PEER_RECEIPT_RESERVE_BYTES, Math.ceil(maxBytes * (1 - PEER_ADMISSION_MAX_BYTE_RATIO)))
        : 0;
      if (
        (maxMsgs > 0 && curMsgs + extraMsgs + receiptObligationMsgs + reserveMsgs > maxMsgs) ||
        (maxBytes > 0 && curBytes + extraBytes + receiptObligationBytes + reserveBytes > maxBytes)
      ) {
        throw new CoordError(
          "STREAM_CAPACITY_RESERVED",
          "Coordination stream headroom reserved for receipts, worker reports, and role transitions",
        );
      }
      return { lastSeq };
    }
    if (kind === "recorded") {
      const receiptObligationMsgs = pendingCount * PEER_PER_PENDING_RECEIPT_RESERVE_MSGS;
      const receiptObligationBytes = pendingCount * PEER_PER_PENDING_RECEIPT_RESERVE_BYTES;
      if (
        (maxMsgs > 0 && curMsgs + extraMsgs + receiptObligationMsgs + PEER_TERMINAL_RECEIPT_RESERVE_MSGS > maxMsgs) ||
        (maxBytes > 0 && curBytes + extraBytes + receiptObligationBytes + PEER_TERMINAL_RECEIPT_RESERVE_BYTES > maxBytes)
      ) {
        throw new CoordError(
          "STREAM_CAPACITY_RESERVED",
          "Coordination stream headroom reserved for terminal handled receipts",
        );
      }
      return { lastSeq };
    }
    return { lastSeq };
  }

  async publish(rawMessage) {
    const message = validatePeerMessage(rawMessage);
    const subj = this.messageSubject(message.role_id, message.message_id);
    const msgDigest = digest(message);
    const envelope = { generation: this.core.generation, message, digest: msgDigest };
    const encodedEnvelope = encode(envelope);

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

    const existing = await reconcileExisting();
    if (existing) return existing;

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
      const encodedGuard = encode({
        kind: "peer_message",
        role_revision: current.revision,
        message_id: message.message_id,
      });
      const capSnap = await this._checkStreamCapacity(
        "publish",
        2,
        encodedGuard.byteLength + encodedEnvelope.byteLength + PEER_PUBLISH_RECORD_OVERHEAD_BYTES,
      );
      try {
        const guardHeaders = headers();
        guardHeaders.set("Nats-Expected-Last-Subject-Sequence", String(current.revision));
        guardHeaders.set("Nats-Expected-Last-Subject-Sequence-Subject", subject("role", message.role_id));
        if (capSnap !== null) {
          // Atomically bind the admitted stream usage snapshot across all roles so concurrent
          // publishes to different roles cannot both spend the same reserved headroom.
          guardHeaders.set("Nats-Expected-Last-Sequence", String(capSnap.lastSeq));
        }
        const batch = await this.core.js.startBatch(
          subject("guard", message.role_id, randomUUID()),
          encodedGuard,
          { headers: guardHeaders },
        );
        const msgHeaders = headers();
        msgHeaders.set("Nats-Expected-Last-Subject-Sequence", "0");
        msgHeaders.set("Nats-Msg-Id", subj);
        msgHeaders.set("Ade-Generation", this.core.generation);
        const ack = await batch.commit(subj, encodedEnvelope, { headers: msgHeaders });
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
        if (e instanceof CoordError || attempt >= MAX_PEER_PUBLISH_ATTEMPTS) throw publishFailure(e);
        const code = e?.api_error?.err_code ?? e?.code;
        const latest = await this.core.getRole(message.role_id);
        if (!latest) throw publishFailure(e);
        // Retry on role handoff OR stream-sequence CAS contention (10071) so headroom is re-checked atomically.
        if (latest.revision === current.revision && code !== 10071) throw publishFailure(e);
        current = latest;
      }
    }
  }

  async hasPending(role) {
    safeToken(role);
    const prefix = `ade.v1.peer_message.${role}.`;
    const msgSubjects = await this.core.subjectMap(`${prefix}>`);
    const candidates = Object.keys(msgSubjects).filter(s => s.startsWith(prefix));
    if (candidates.length === 0) return { role_id: role, total_pending: 0 };
    const handledSubjects = await this.core.subjectMap(`ade.v1.peer_receipt.${role}.*.handled`);
    let pending = 0;
    for (const subj of candidates) {
      if (msgSubjects[subj] !== 1) {
        throw new CoordError("IMMUTABLE", "Unexpected duplicate subject count on peer message");
      }
      const message_id = subj.slice(prefix.length);
      if (!message_id || message_id.includes(".")) continue;
      if (!Object.hasOwn(handledSubjects, this.receiptSubject(role, message_id, "handled"))) {
        pending++;
      }
    }
    return { role_id: role, total_pending: pending };
  }

  async _latestRolePeerSeq(role) {
    if (typeof this.core?.manager?.streams?.getMessage !== "function") return 0;
    try {
      const m = await this.core.manager.streams.getMessage(STREAM, {
        last_by_subj: `ade.v1.peer_message.${role}.>`,
      });
      return m ? m.seq : 0;
    } catch (e) {
      if ((e?.api_error?.err_code ?? e?.code) === 10037) return 0;
      throw e;
    }
  }

  async listPendingMeta(role, { limit = DEFAULT_PEER_META_LIMIT, after_seq = 0, max_scan = MAX_PEER_META_SCAN_MSGS } = {}) {
    safeToken(role);
    const effectiveLimit = limit === null || limit === undefined ? DEFAULT_PEER_META_LIMIT : limit;
    if (!Number.isInteger(effectiveLimit) || effectiveLimit <= 0 || effectiveLimit > MAX_PEER_META_LIMIT) {
      throw new CoordError("INVALID", `Peer message metadata limit must be between 1 and ${MAX_PEER_META_LIMIT}`);
    }
    const startAfter = after_seq === null || after_seq === undefined ? 0 : after_seq;
    if (!Number.isSafeInteger(startAfter) || startAfter < 0) {
      throw new CoordError("INVALID", "Peer message metadata after_seq must be a non-negative integer");
    }
    const scanBudget = max_scan === null || max_scan === undefined ? MAX_PEER_META_SCAN_MSGS : max_scan;
    if (!Number.isInteger(scanBudget) || scanBudget <= 0 || scanBudget > MAX_PEER_META_SCAN_MSGS) {
      throw new CoordError("INVALID", `Peer message metadata max_scan must be between 1 and ${MAX_PEER_META_SCAN_MSGS}`);
    }
    // Fetch peer messages BEFORE handled receipts (sequentially, never Promise.all)
    // so a concurrent message->handled transition cannot drop an unread message.
    const prefix = `ade.v1.peer_message.${role}.`;
    const msgSubjects = await this.core.subjectMap(`${prefix}>`);
    const candidates = Object.keys(msgSubjects).filter(s => s.startsWith(prefix));
    if (candidates.length === 0) {
      return { role_id: role, total_pending: 0, highwater: 0, truncated: false, has_more: false, next_cursor: startAfter, scanned: 0, items: [] };
    }
    const handledSubjects = await this.core.subjectMap(`ade.v1.peer_receipt.${role}.*.handled`);
    const unhandledSubjects = new Set();
    for (const subj of candidates) {
      if (msgSubjects[subj] !== 1) {
        throw new CoordError("IMMUTABLE", "Unexpected duplicate subject count on peer message");
      }
      const message_id = subj.slice(prefix.length);
      if (!message_id || message_id.includes(".")) continue;
      const receiptSubj = this.receiptSubject(role, message_id, "handled");
      if (Object.hasOwn(handledSubjects, receiptSubj)) continue;
      unhandledSubjects.add(subj);
    }
    const total_pending = unhandledSubjects.size;
    if (total_pending === 0) {
      return { role_id: role, total_pending: 0, highwater: 0, truncated: false, has_more: false, next_cursor: startAfter, scanned: 0, items: [] };
    }
    const entries = [];
    let scanned = 0;
    let lastScannedSeq = startAfter;
    let hasMoreInSuffix = false;
    let sawAllRemaining = false;
    if (typeof this.core?.js?.consumers?.get === "function") {
      // Bounded, cursor-paged ordered headers-only scan past startAfter:
      // looks at most 1 unhandled item ahead of effectiveLimit (within scanBudget) so
      // has_more / truncated strictly reflect the cursor suffix, even when earlier pages remain unhandled.
      const remaining = new Set(unhandledSubjects);
      const consumerOpts = {
        filter_subjects: [`${prefix}>`],
        headers_only: true,
        deliver_policy: startAfter > 0 ? DeliverPolicy.StartSequence : DeliverPolicy.All,
        ...(startAfter > 0 ? { opt_start_seq: startAfter + 1 } : {}),
      };
      const consumer = await this.core.js.consumers.get(STREAM, consumerOpts);
      let reachedStreamEnd = false;
      while (!hasMoreInSuffix && remaining.size > 0 && scanned < scanBudget) {
        const pageSize = Math.min(PEER_META_FETCH_BATCH, scanBudget - scanned);
        let count = 0;
        let lastPending = null;
        const batch = await consumer.fetch({ max_messages: pageSize, expires: 2000 });
        for await (const m of batch) {
          count++;
          scanned++;
          lastPending = m.info?.pending ?? null;
          if (remaining.has(m.subject)) {
            const gen = m.headers?.get?.("Ade-Generation");
            if (gen && gen !== this.core.generation) {
              throw new CoordError("GENERATION", "Peer message generation differs from reconciled authority");
            }
            if (entries.length >= effectiveLimit) {
              // At least one more unhandled item exists strictly after this page; do not advance cursor past it.
              hasMoreInSuffix = true;
              break;
            }
            entries.push({ message_id: m.subject.slice(prefix.length), revision: m.seq });
            remaining.delete(m.subject);
          }
          if (m.seq > lastScannedSeq) lastScannedSeq = m.seq;
          if (lastPending === 0) {
            reachedStreamEnd = true;
            break;
          }
          if (remaining.size === 0 || scanned >= scanBudget) {
            break;
          }
        }
        if (hasMoreInSuffix) break;
        if (count === 0 || reachedStreamEnd) {
          reachedStreamEnd = true;
          break;
        }
        if (scanned >= scanBudget && remaining.size > 0) {
          hasMoreInSuffix = true;
          break;
        }
      }
      sawAllRemaining = remaining.size === 0;
    } else {
      const all = [];
      for (const subj of unhandledSubjects) {
        const message_id = subj.slice(prefix.length);
        const found = await this.getMessage(role, message_id);
        if (found && found.revision > startAfter) all.push({ message_id, revision: found.revision });
      }
      all.sort((a, b) => a.revision - b.revision);
      for (const row of all.slice(0, effectiveLimit)) {
        entries.push(row);
        lastScannedSeq = row.revision;
      }
      scanned = all.length;
      hasMoreInSuffix = all.length > effectiveLimit;
      sawAllRemaining = !hasMoreInSuffix && startAfter === 0;
    }
    entries.sort((a, b) => a.revision - b.revision);
    let highwater = entries.length > 0 ? entries[entries.length - 1].revision : 0;
    if (!sawAllRemaining || startAfter > 0 || entries.length < total_pending) {
      const latestSeq = await this._latestRolePeerSeq(role);
      if (latestSeq > highwater) highwater = latestSeq;
    }
    return {
      role_id: role,
      total_pending,
      highwater,
      truncated: hasMoreInSuffix,
      has_more: hasMoreInSuffix,
      next_cursor: lastScannedSeq,
      scanned,
      items: entries,
    };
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
    const encodedGuard = encode({ kind: "peer_receipt", role_id: r.role_id, message_id, stage, role_revision: snapshot.revision });
    const encodedRecord = encode(record);
    const maxAttempts = stage === "ADE-inbox-recorded" ? 4 : 1;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      let capSnap = null;
      if (stage === "ADE-inbox-recorded") {
        capSnap = await this._checkStreamCapacity(
          "recorded",
          2,
          encodedGuard.byteLength + encodedRecord.byteLength + PEER_PUBLISH_RECORD_OVERHEAD_BYTES,
        );
      }
      try {
        const guardHeaders = headers();
        guardHeaders.set("Nats-Expected-Last-Subject-Sequence", String(snapshot.revision));
        guardHeaders.set("Nats-Expected-Last-Subject-Sequence-Subject", subject("role", r.role_id));
        if (capSnap !== null) {
          guardHeaders.set("Nats-Expected-Last-Sequence", String(capSnap.lastSeq));
        }
        const batch = await this.core.js.startBatch(
          subject("guard", r.role_id, randomUUID()),
          encodedGuard,
          { headers: guardHeaders },
        );
        const receiptHeaders = headers();
        receiptHeaders.set("Nats-Expected-Last-Subject-Sequence", "0");
        await batch.commit(this.receiptSubject(r.role_id, message_id, stage), encodedRecord, { headers: receiptHeaders });
        break;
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
        const code = e?.api_error?.err_code ?? e?.code;
        if (stage === "ADE-inbox-recorded" && code === 10071 && attempt + 1 < maxAttempts) {
          const latestRole = await this.core.getRole(r.role_id);
          if (latestRole && latestRole.revision === snapshot.revision) continue;
        }
        throw receiptFailure(e);
      }
    }
    return this.getReceipt(r.role_id, message_id, stage);
  }

  async pull(snapshot, authority, delivery, { limit = DEFAULT_PEER_PULL_LIMIT, after_seq = 0, dry_run = false, max_bytes = MAX_PEER_PULL_BYTES } = {}) {
    await delivery.authority(snapshot, authority);
    const effectiveLimit = limit === null || limit === undefined ? DEFAULT_PEER_PULL_LIMIT : limit;
    if (!Number.isInteger(effectiveLimit) || effectiveLimit <= 0 || effectiveLimit > MAX_PEER_PULL_LIMIT) {
      throw new CoordError("INVALID", `Peer message pull limit must be an integer between 1 and ${MAX_PEER_PULL_LIMIT}`);
    }
    if (!Number.isInteger(max_bytes) || max_bytes <= 0 || max_bytes > MAX_PEER_PULL_BYTES) {
      throw new CoordError("INVALID", "Peer message pull max_bytes is out of bounds");
    }
    const roleId = snapshot.record.role_id;
    const meta = await this.listPendingMeta(roleId, { limit: effectiveLimit, after_seq });
    const selected = [];
    let totalBytes = 0;
    let truncatedByBytes = false;
    for (const item of meta.items) {
      const found = await this.getMessage(roleId, item.message_id);
      if (!found || (await this.getReceipt(roleId, item.message_id, "handled"))) continue;
      const itemBytes = Buffer.byteLength(JSON.stringify(found), "utf8");
      if (selected.length > 0 && totalBytes + itemBytes > max_bytes) {
        truncatedByBytes = true;
        break;
      }
      selected.push(found);
      totalBytes += itemBytes;
    }
    if (!dry_run) {
      for (const item of selected) {
        await this.commitReceipt(snapshot, {
          message_id: item.record.message.message_id,
          stage: "ADE-inbox-recorded",
        });
      }
    }
    const nextCursor = selected.length > 0 ? selected[selected.length - 1].revision : meta.next_cursor;
    return {
      role_id: roleId,
      count: selected.length,
      total_pending: meta.total_pending,
      has_more: Boolean(meta.has_more || truncatedByBytes),
      next_cursor: nextCursor,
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
