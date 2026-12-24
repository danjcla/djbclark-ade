/**
 * Pure decision logic for the ade-baton-quota-gate plugin: which agent
 * creations are Baton handoff writers, which provider/pool they target, and
 * whether a fresh `aiuse --available --json` reading leaves that pool
 * headroom above its floor. No I/O here; hook.mjs owns the spawn.
 */

export const BATON_WRITER_TITLE = "[Handoff writer]";
export const BATON_WRITER_LABEL = "baton-writer";

/**
 * A creation is a Baton handoff writer when Baton's own markers are present:
 * the exact writer title (paseo-baton server/controller.ts BATON_WRITER_TITLE)
 * and, when the payload carries it, the baton-writer label/metadata. Matching
 * the title alone is deliberate: the label may not survive into the
 * agent.create.before payload on every host, and the title is what Baton
 * always sets.
 */
export function isBatonWriter(request) {
  const config = request?.config ?? {};
  if (config.title === BATON_WRITER_TITLE) return true;
  const meta = request?.metadata ?? {};
  if (meta[BATON_WRITER_LABEL] === "1") return true;
  const labels = request?.labels ?? {};
  return labels[BATON_WRITER_LABEL] === "1";
}

/**
 * Baton passes one combined "provider/model" string as config.provider; the
 * hook reference documents provider and model as separate fields. Accept both.
 */
export function targetProvider(config) {
  const raw = String(config?.provider ?? "").trim();
  if (!raw) return null;
  const slash = raw.indexOf("/");
  if (slash > 0) return raw.slice(0, slash).trim().toLowerCase();
  return raw.toLowerCase();
}

/** aiuse maps providers onto vendors (claude -> anthropic); honor its table. */
export function vendorFor(provider, semantics) {
  const map = semantics?.provider_to_vendor ?? {};
  const hit = map[provider];
  return typeof hit === "string" && hit ? hit.toLowerCase() : provider;
}

/**
 * The verdict, fail closed: the reading must be fresh, must not carry the target
 * provider in `stale_pools`, and EVERY pool row of the target vendor must be
 * usable now and above its floor. "Any row" is not good enough: the launch goes
 * to the provider's active route, which the manifest cannot name, so a single
 * exhausted or stale vendor row refuses the launch (runner-parity review bot,
 * 2026-12-24: vendor-match and stale-row findings).
 */
export function quotaVerdict({ payload, provider }) {
  const semantics = payload?.semantics ?? {};
  const vendor = vendorFor(provider, semantics);
  if (payload?.fresh === false) {
    return { allow: false, vendor, pool_id: null, headroom: null,
             reason: "the aiuse reading is not fresh (cached or stale)" };
  }
  const stale = (Array.isArray(payload?.stale_pools) ? payload.stale_pools : [])
    .filter((row) => String(row?.provider ?? "").toLowerCase() === provider);
  if (stale.length > 0) {
    return { allow: false, vendor, pool_id: null, headroom: null,
             reason: `the aiuse reading for ${provider} is stale: ${stale.map((row) => row.stale_reason || "unknown").join("; ")}` };
  }
  const rows = Array.isArray(payload?.available) ? payload.available : [];
  const matched = rows.filter(
    (row) => String(row?.pool_id ?? "").toLowerCase().startsWith(`${vendor}:`),
  );
  const usable = (row) => row?.usable_now === true && Number(row?.headroom_above_floor_percent) > 0;
  if (matched.length > 0 && matched.every(usable)) {
    const best = matched.reduce((a, b) =>
      Number(b.headroom_above_floor_percent) > Number(a.headroom_above_floor_percent) ? b : a,
    );
    return {
      allow: true,
      vendor,
      pool_id: best.pool_id,
      headroom: Number(best.headroom_above_floor_percent),
      reason: `all ${matched.length} ${vendor} pool(s) have headroom above floor`,
    };
  }
  return {
    allow: false,
    vendor,
    pool_id: null,
    headroom: null,
    reason: matched.length
      ? `not every ${vendor} pool is usable above its floor`
      : `no ${vendor} pool in the aiuse reading`,
  };
}
