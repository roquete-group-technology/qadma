import { DEMO_WHATSAPP_ACCOUNT, DEMO_WHATSAPP_JID } from "../demo-account.mjs";
// source/qadma-recipient-dispatch-local-20261118/motor-vault-cancel-local/scoped-vault.mjs
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
var ScopedVault = class {
  constructor({ api, organization, key: key2, codec = JSON, assertOwnership, clock = () => Date.now(), rpcTimeoutMs = 5e3 }) {
    if (!Buffer.isBuffer(key2) || key2.length !== 32 || typeof assertOwnership !== "function" || !/^[-a-f0-9]{36}$/.test(organization)) throw Error("vault_config");
    Object.assign(this, { api, organization, codec, assertOwnership, clock, rpcTimeoutMs });
    this.key = Buffer.from(key2);
    this.owner = randomUUID();
    this.pending = Promise.resolve();
    this.state = "new";
    this.operations = /* @__PURE__ */ new Set();
  }
  name(n) {
    if (typeof n !== "string" || !/^[\w-]{1,100}$/.test(n)) throw Error("invalid_state_name");
    return n;
  }
  aad(n) {
    return Buffer.from("qadma-gateway-v1:" + this.organization + ":" + this.name(n));
  }
  beginCleanup({ deadline } = {}) {
    if (this.cleanupDeadline !== void 0) return this.cleanupDeadline;
    const now = this.clock();
    if (!Number.isSafeInteger(deadline) || deadline <= now || deadline > now + 15e3) throw Error("vault_cleanup_deadline");
    this.cleanupDeadline = deadline;
    return deadline;
  }
  controlValid() {
    if (this.clock() - this.lastAcquire >= 45e3) {
      this.state = "unknown";
      throw Error("vault_control_expired");
    }
    if (this.cleanupDeadline !== void 0 && this.clock() >= this.cleanupDeadline) throw Error("vault_cleanup_deadline");
  }
  async bounded(work) {
    if (this.unresolved) throw Error("vault_operation_unresolved");
    const abort = new AbortController();
    let timer;
    try {
      const result = await Promise.race([Promise.resolve().then(() => work(abort.signal)), new Promise((_, reject) => {
        timer = setTimeout(() => {
          this.state = "unknown";
          this.unresolved = true;
          abort.abort();
          reject(Error("vault_operation_timeout"));
        }, this.cleanupDeadline === void 0 ? this.rpcTimeoutMs : Math.max(1, Math.min(this.rpcTimeoutMs, this.cleanupDeadline - this.clock())));
      })]);
      if (abort.signal.aborted || this.unresolved) throw Error("vault_operation_unresolved");
      if (this.cleanupDeadline !== void 0) this.controlValid();
      return result;
    } finally {
      clearTimeout(timer);
    }
  }
  async call(operation, entry = null, payload = null) {
    if (this.unresolved) throw Error("vault_operation_unresolved");
    return this.bounded((signal) => this.api({ operation, organization: this.organization, lease: this.owner, entry, payload, signal }));
  }
  async start() {
    if (this.state !== "new") throw Error("vault_already_started");
    this.state = "starting";
    await this.bounded((signal) => this.assertOwnership(signal));
    try {
      const acquiredAt = this.clock();
      if (!(await this.call("acquire"))?.acquired) throw Error("vault_busy");
      this.lastAcquire = acquiredAt;
      if (this.clock() - acquiredAt >= 45e3) throw Error("vault_control_expired");
      this.state = "held";
    } catch (error) {
      this.state = "unknown";
      throw Error("vault_acquire_uncertain", { cause: error });
    }
  }
  async guard({ acceptedWrite = false } = {}) {
    if (this.closing && !acceptedWrite) throw Error("vault_closing");
    if (this.state !== "held") throw Error("vault_not_held");
    this.controlValid();
    await this.bounded((signal) => this.assertOwnership(signal));
    if (this.clock() - this.lastAcquire >= 45e3) {
      this.state = "unknown";
      throw Error("vault_control_expired");
    }
    this.controlValid();
    if (this.cleanupDeadline === void 0 && this.clock() - this.lastAcquire >= 3e4) {
      const acquiredAt = this.clock();
      if (!(await this.call("acquire"))?.acquired) {
        this.state = "unknown";
        throw Error("vault_lease_lost");
      }
      this.lastAcquire = acquiredAt;
      if (this.clock() - acquiredAt >= 45e3) {
        this.state = "unknown";
        throw Error("vault_control_expired");
      }
    }
  }
  track(work) {
    if (this.closing) return Promise.reject(Error("vault_closing"));
    const task = Promise.resolve().then(work);
    this.operations.add(task);
    task.then(() => this.operations.delete(task), () => this.operations.delete(task));
    return task;
  }
  authorize() {
    if (this.cleanupDeadline !== void 0) return Promise.reject(Error("vault_cleanup_send_denied"));
    return this.track(() => this.guard({ acceptedWrite: true }));
  }
  list(prefix) {
    return this.track(async () => {
      await this.guard({ acceptedWrite: true });
      if (typeof prefix !== "string" || prefix.length > 100) throw Error("invalid_prefix");
      return (await this.call("list")).filter((n) => n.startsWith(prefix));
    });
  }
  read(name) {
    return this.track(async () => {
      await this.guard({ acceptedWrite: true });
      const value = await this.call("read", this.name(name));
      if (!value) return null;
      try {
        const b = Buffer.from(value, "base64");
        if (b.length < 28) throw Error("truncated");
        const cipher = createDecipheriv("aes-256-gcm", this.key, b.subarray(0, 12));
        cipher.setAAD(this.aad(name));
        cipher.setAuthTag(b.subarray(12, 28));
        return this.codec.parse(Buffer.concat([cipher.update(b.subarray(28)), cipher.final()]).toString());
      } catch {
        throw Error("vault_decryption_failed");
      }
    });
  }
  write(name, data) {
    if (this.closing) return Promise.reject(Error("vault_closing"));
    const n = this.name(name), text = this.codec.stringify(data);
    const task = this.pending.then(async () => {
      await this.guard({ acceptedWrite: true });
      const iv = randomBytes(12), cipher = createCipheriv("aes-256-gcm", this.key, iv);
      cipher.setAAD(this.aad(n));
      const body = Buffer.concat([cipher.update(text), cipher.final()]);
      if ((await this.call("write", n, Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64")))?.ok !== true) throw Error("vault_write_unconfirmed");
    });
    this.pending = task;
    return task;
  }
  async close({ transportQuiescent = false } = {}) {
    if (!transportQuiescent) throw Error("transport_quiescence_required");
    if (this.state === "starting") throw Error("vault_start_unresolved");
    if (this.state === "released") return;
    this.closing = true;
    if (this.closePromise) return this.closePromise;
    this.closePromise = (async () => {
      await Promise.all([this.pending, ...this.operations]);
      await this.guard({ acceptedWrite: true });
      this.state = "closing";
      if ((await this.call("release"))?.ok !== true) {
        this.state = "unknown";
        throw Error("vault_release_uncertain");
      }
      this.state = "released";
    })();
    return this.closePromise;
  }
};

// source/qadma-recipient-dispatch-local-20261118/motor-vault-cancel-local/safe-failure.mjs
var allowed = /* @__PURE__ */ new Set(["gateway_start_failed", "session_open_uncertain", "ownership_operation_uncertain", "connection_closed", "connection_timeout", "pairing_not_allowed", "job_stop_requested", "vault_operation_timeout", "vault_operation_unresolved", "vault_not_held", "vault_control_expired", "vault_write_unconfirmed", "vault_release_uncertain", "auth_persistence_unconfirmed", "boot_ownership_lost", "edge_uncertain_no_retry", "transport_quarantined", "cleanup_only_denied", "cleanup_deadline", "session_close_timeout", "local_owner_release_unconfirmed", "owner_release_unconfirmed", "journal_close_unconfirmed", "journal_uncertain_no_retry", "deadline_uncertain", "delivery_unconfirmed", "admission_denied", "capture_denied"]);
function safeFailure(error) {
  const codes = [];
  const seen = /* @__PURE__ */ new Set();
  function visit(e, n) {
    if (!e || n > 4 || seen.has(e)) return;
    seen.add(e);
    for (const v of [e.message, e.startupCode]) if (allowed.has(v) && !codes.includes(v)) codes.push(v);
    visit(e.cause, n + 1);
    visit(e.cleanupCause, n + 1);
  }
  visit(error, 0);
  return { codes: codes.length ? codes : ["unclassified_failure"], cleanup: error?.cleanupCode === "cleanup_unconfirmed" ? "unconfirmed" : error?.cleanupCode === "closed_flushed" ? "closed_flushed" : "not_reported" };
}
for (const code of ["runtime_uncertain_no_retry", "runtime_queue_cancelled", "operation_uncertain", "operation_aborted", "runtime_mode_changed", "transport_queue_limit"]) allowed.add(code);
for (const code of ["durable_store_review_required", "durable_write_unconfirmed", "journal_quarantined", "journal_record_scope", "journal_reply", "journal_cipher", "journal_limit", "journal_empty", "cleanup_only_denied", "vault_cleanup_deadline", "vault_control_expired"]) allowed.add(code);

// source/qadma-link-provider-outcome-local-20261118/runtime/invocation-budget.mjs
var INVOCATION_BUDGET = Object.freeze({ preparationMs: 15e3, executionMs: 45e3, drainMs: 15e3, marginMs: 1e3, maxPlatformMs: 3e5 });
function dispatchBudget(deadline, now = Date.now()) {
  const b = INVOCATION_BUDGET;
  if (!Number.isSafeInteger(deadline) || !Number.isSafeInteger(now) || deadline - now < b.executionMs + b.drainMs + b.marginMs || deadline - now > b.maxPlatformMs) throw Error("invocation_budget_unverified");
  return b.executionMs;
}
function preparationBudget(deadline, now = Date.now()) {
  dispatchBudget(deadline, now);
  const b = INVOCATION_BUDGET;
  const end = Math.min(now + b.preparationMs, deadline - b.executionMs - b.drainMs - b.marginMs);
  if (end <= now) throw Error("preparation_budget_unavailable");
  return end;
}

// source/qadma-link-provider-outcome-local-20261118/runtime/provider-outcome.mjs
function providerOutcome() {
  const early = /* @__PURE__ */ new Map(), detach = [];
  let active = null, sends = 0, submission = "not_started", rejected = false, serverAck = false, delivered = false, conflict = false, errorCode = null;
  const apply = (e) => {
    if (!active || e.id !== active.id || e.jid !== active.jid) return;
    if (e.status === 0) {
      rejected = true;
      errorCode = e.code;
      conflict = delivered || serverAck;
    } else if (e.status >= 2) {
      serverAck = true;
      if (e.status >= 3) delivered = true;
      conflict = rejected;
    }
  };
  const wrap = (socket) => {
    const listener = (updates) => {
      for (const u of updates ?? []) {
        const k = u?.key, s = u?.update?.status;
        if (k?.fromMe !== true || typeof k.id !== "string" || k.id.length > 150 || typeof k.remoteJid !== "string" || k.remoteJid.length > 150 || !Number.isInteger(s) || s < 0 || s > 5 || s === 1) continue;
        const raw = u.update.messageStubParameters?.[0], e = { id: k.id, jid: k.remoteJid, status: s, code: typeof raw === "string" && /^[0-9]{3}$/.test(raw) ? raw : null };
        if (active) apply(e);
        else if (early.size < 64) {
          const key2 = e.id + "|" + e.jid;
          const list = early.get(key2) ?? [];
          if (list.length < 6) list.push(e);
          early.set(key2, list);
        }
      }
    };
    socket.ev.on("messages.update", listener);
    detach.push(() => socket.ev.off("messages.update", listener));
    const original = socket.sendMessage;
    socket.sendMessage = async function(jid, content, ...args) {
      if (sends !== 0) throw Error("provider_attempt_already_started");
      sends++;
      submission = "pending";
      try {
        const result = await Reflect.apply(original, socket, [jid, content, ...args]);
        submission = "identifier_returned";
        if (typeof result?.key?.id === "string" && typeof jid === "string") {
          active = { id: result.key.id, jid };
          for (const e of early.get(active.id + "|" + jid) ?? []) apply(e);
        }
        early.clear();
        return result;
      } catch (error) {
        submission = "failed_or_uncertain";
        throw error;
      }
    };
    return socket;
  };
  return Object.freeze({ wrap, snapshot: () => Object.freeze({ submission, sendCalls: sends, serverRejected: rejected, serverAckObserved: serverAck, deliveryObserved: delivered, conflictingOutcomes: conflict, serverErrorCode: errorCode }), dispose() {
    for (const off of detach.splice(0)) off();
    early.clear();
    active = null;
  } });
}

// source/qadma-recipient-dispatch-local-20261118/motor-drain-local/db-durable.mjs
import { createCipheriv as createCipheriv2, createDecipheriv as createDecipheriv2, randomBytes as randomBytes2, randomUUID as randomUUID2, createHash } from "node:crypto";

// source/qadma-link-provider-outcome-local-20261118/runtime/fenced-remote-store.mjs
var FencedRemoteStore = class {
  constructor({ api, context }) {
    if (typeof api !== "function" || !context?.owner || !context?.account || !Number.isSafeInteger(context.fence)) throw Error("remote_store_dependencies");
    this.api = api;
    this.context = Object.freeze({ ...context });
    this.tail = Promise.resolve();
    this.closed = false;
    this.closing = false;
  }
  async read(id) {
    const r = await this.api("read", { ...this.context, id });
    if (!r || !Number.isSafeInteger(r.revision) || r.revision < 0 || r.revision === 0 !== (r.record === null) || r.record !== null && r.record.id !== id) throw Error("invalid_durable_read");
    return structuredClone(r);
  }
  async get(id) {
    if (this.failed) throw Error("durable_store_review_required", { cause: this.failure });
    if (this.closed || this.closing) throw Error("store_closed");
    return (await this.read(id)).record ?? void 0;
  }
  transaction(fn) {
    if (this.failed) return Promise.reject(Error("durable_store_review_required", { cause: this.failure }));
    if (this.closed || this.closing) return Promise.reject(Error("store_closed"));
    const operation = this.tail.then(async () => {
      if (this.failed) throw Error("durable_store_review_required", { cause: this.failure });
      const versions = /* @__PURE__ */ new Map();
      return fn({ get: async (id) => {
        const r = await this.read(id);
        versions.set(id, r.revision);
        return r.record ?? void 0;
      }, put: async (record) => {
        if (!versions.has(record?.id)) throw Error("read_before_cas_required");
        const expected = versions.get(record.id);
        const r = await this.api("write", { ...this.context, id: record.id, expected, record: structuredClone(record) });
        if (r?.revision !== expected + 1) throw Error("durable_write_unconfirmed");
        versions.set(record.id, r.revision);
      } });
    });
    this.tail = operation.catch((error) => {
      this.failed = true;
      this.failure ??= error;
    });
    return operation;
  }
  async close() {
    if (this.closed) return;
    if (this.closePromise) return this.closePromise;
    this.closing = true;
    this.closePromise = (async () => {
      await this.tail;
      if (this.failed) throw Error("durable_store_review_required", { cause: this.failure });
      this.closed = true;
    })();
    return this.closePromise;
  }
};

// source/qadma-link-provider-outcome-local-20261118/runtime/isolated-auth-sink.mjs
var DEMO = Object.freeze({ organization: "10000000-0000-0000-0000-000000000002", account: DEMO_WHATSAPP_ACCOUNT });

// source/qadma-recipient-dispatch-local-20261118/motor-drain-local/db-durable.mjs
var journals = /* @__PURE__ */ new WeakMap();
var isDurableJournalFactory = (fn, b) => journals.get(fn) === b.operationId + "/" + b.generation + "/" + b.jobId;
function dbJournalFactory({ binding, key: key2, adapters }) {
  if (!Buffer.isBuffer(key2) || key2.length !== 32 || typeof adapters?.journal !== "function" || binding.namespace !== "qr/" + binding.operationId) throw Error("db_journal_config");
  const factory = async (context, { signal, canDrainJournal = () => false } = {}) => {
    if (signal?.aborted || context.account !== binding.account || context.tenant !== binding.organization || context.environment !== "demo") throw Error("journal_binding");
    let uncertain = false;
    const api = async (mode, a) => {
      if (uncertain || signal?.aborted && !canDrainJournal()) throw Error("journal_quarantined");
      const aad = Buffer.from(JSON.stringify(["qadma-successor-journal-v1", binding.organization, binding.account, binding.namespace, binding.generation, binding.jobId, a.id]));
      try {
        const args = { mode, recordId: a.id, expected: null, payload: null, phase: null };
        if (mode === "write") {
          if (a.record?.id !== a.id || a.record.job !== binding.jobId || a.record.tenant !== binding.organization || a.record.account !== binding.account || a.record.environment !== "demo" || !Number.isSafeInteger(a.expected) || a.expected < 0) throw Error("journal_record_scope");
          const text = JSON.stringify(a.record);
          if (Buffer.byteLength(text) > 32e3) throw Error("journal_limit");
          const iv = randomBytes2(12), c = createCipheriv2("aes-256-gcm", key2, iv);
          c.setAAD(aad);
          const ciphertext = Buffer.concat([c.update(text), c.final()]);
          args.payload = Buffer.concat([Buffer.from([1]), iv, c.getAuthTag(), ciphertext]).toString("base64");
          args.expected = a.expected;
          args.phase = a.record.phase;
        }
        const r = await adapters.journal(args, context);
        if (!Number.isSafeInteger(r?.revision) || r.revision < 0) throw Error("journal_reply");
        if (mode === "write") return r;
        if (r.revision === 0) {
          if (r.payload !== null || r.phase !== null) throw Error("journal_empty");
          return { revision: 0, record: null };
        }
        const blob = Buffer.from(r.payload, "base64");
        if (blob.length < 30 || blob[0] !== 1) throw Error("journal_cipher");
        const d = createDecipheriv2("aes-256-gcm", key2, blob.subarray(1, 13));
        d.setAAD(aad);
        d.setAuthTag(blob.subarray(13, 29));
        const record = JSON.parse(Buffer.concat([d.update(blob.subarray(29)), d.final()]).toString());
        if (record.id !== a.id || record.phase !== r.phase || record.job !== binding.jobId || record.tenant !== binding.organization || record.account !== binding.account) throw Error("journal_record_scope");
        return { revision: r.revision, record };
      } catch (error) {
        uncertain = true;
        throw Error("journal_uncertain_no_retry", { cause: error });
      }
    };
    return new FencedRemoteStore({ api, context });
  };
  journals.set(factory, binding.operationId + "/" + binding.generation + "/" + binding.jobId);
  return factory;
}

// source/qadma-link-provider-outcome-local-20261118/runtime/gateway-validation.mjs
function validateGatewayAnonJwt(jwt, nowMs = Date.now()) {
  try {
    if (typeof jwt !== "string" || jwt.length > 8192 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(jwt)) throw Error();
    const [h, p] = jwt.split("."), header = JSON.parse(Buffer.from(h, "base64url").toString("utf8")), claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
    if (!header || Array.isArray(header) || header.alg !== "HS256" || header.typ !== void 0 && header.typ !== "JWT" || !claims || Array.isArray(claims) || claims.role !== "anon" || claims.ref !== "qkiiwopkbcslquyfhdec" || claims.iss !== void 0 && claims.iss !== "supabase" || !Number.isSafeInteger(claims.exp) || claims.exp <= Math.floor(nowMs / 1e3)) throw Error();
    return jwt;
  } catch {
    throw Error("edge_gateway_anon_jwt_required");
  }
}

// source/qadma-link-provider-outcome-local-20261118/runtime/dispatch-auth.mjs
import { createHmac, timingSafeEqual, randomBytes as randomBytes3 } from "node:crypto";
var uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
function key(secret) {
  if (!/^[0-9a-f]{64}$/.test(secret ?? "")) throw Error("dispatch_key_required");
  return Buffer.from(secret, "hex");
}
function canonical(org, job, seconds, nonce) {
  return ["qadma-delivery-v1", org, job, seconds, nonce].join("\n");
}
function signDispatch(secret, { organizationId, jobId, seconds = Math.floor(Date.now() / 1e3), nonce = randomBytes3(16).toString("hex") }) {
  return "Qadma-HMAC " + [organizationId, jobId, seconds, nonce, createHmac("sha256", key(secret)).update(canonical(organizationId, jobId, seconds, nonce)).digest("hex")].join(".");
}
function createDispatchAuthenticator(secret, { now = () => Date.now() } = {}) {
  const material = key(secret);
  return (authorization) => {
    if (typeof authorization !== "string" || authorization.length > 300 || !authorization.startsWith("Qadma-HMAC ")) return false;
    const pieces = authorization.slice(11).split(".");
    if (pieces.length !== 5) return false;
    const [organizationId, jobId, seconds, nonce, signature] = pieces;
    if (!uuid.test(organizationId) || !uuid.test(jobId) || !/^\d{10}$/.test(seconds) || !/^([0-9a-f]{32})$/.test(nonce) || !/^([0-9a-f]{64})$/.test(signature)) return false;
    const age = Math.floor(now() / 1e3) - Number(seconds);
    if (age > 300 || age < -30) return false;
    const expected = createHmac("sha256", material).update(canonical(organizationId, jobId, seconds, nonce)).digest();
    if (!timingSafeEqual(expected, Buffer.from(signature, "hex"))) return false;
    return { organizationId, jobId, nonce };
  };
}

// source/qadma-link-provider-outcome-local-20261118/runtime/runtime/canary-admission.mjs
function createCanaryAdmissionRpc({ allowedJobId, tenant, rpc }) {
  const uuid3 = (x) => typeof x === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
  if (!uuid3(allowedJobId) || !uuid3(tenant) || typeof rpc !== "function") throw Error("canary_job_config_required");
  return async (name, args) => {
    if (!["authorize_hosted_access_v2", "ack_hosted_access_v2"].includes(name)) throw Error("canary_admission_operation");
    if (args?.p_job !== allowedJobId || args?.p_org !== tenant) {
      if (name === "authorize_hosted_access_v2") return { error: null, data: { authorized: false } };
      throw Error("canary_admission_denied");
    }
    return rpc(name, args);
  };
}

// source/qadma-recipient-dispatch-local-20261118/motor-vault-cancel-local/runtime-adapter.mjs
import { createHmac as createHmac2, randomUUID as randomUUID3 } from "node:crypto";
function successorAdapters({ operationId, namespace, generation, account, organization, key: key2, transport, jobId, releaseDigest }) {
  if (namespace !== `qr/${operationId}` || !Number.isSafeInteger(generation) || generation < 1 || !Buffer.isBuffer(key2) || key2.length !== 32) throw Error("binding");
  const invoke = async (operation, args, signal) => {
    if (signal?.aborted) throw Error("operation_aborted");
    const raw = JSON.stringify({ operationId, operation, args: { account, namespace, generation, job: jobId, releaseDigest, ...args } }), stamp = Math.floor(Date.now() / 1e3), nonce = randomUUID3();
    const signature = createHmac2("sha256", key2).update(`qadma-successor-runtime-v1
${stamp}
${nonce}
${raw}`).digest("hex");
    const result = await transport({ raw, stamp, nonce, signature }, { signal });
    if (signal?.aborted) throw Error("operation_uncertain");
    return result;
  };
  let owner, globalFence, localFence, gatewayLease;
  const adapter = (side) => ({
    acquire: async (a, o) => {
      if (a !== account) throw Error("account");
      const f = await invoke("acquire", { side, owner: o, fence: null });
      owner = o;
      if (side === "global") globalFence = f;
      else localFence = f;
      return f;
    },
    verify: async (a, o, f, signal) => a === account && await invoke("verify", { side, owner: o, fence: f }, signal),
    release: async (a, o, f) => a === account && await invoke("release", { side, owner: o, fence: f })
  });
  const registry = { ...adapter("global"), authorizeRoute: async (a, environment, tenant, version, signal) => a === account && await invoke("route", { environment, tenant, version, owner: owner ?? null, globalFence: globalFence ?? null, localFence: localFence ?? null }, signal) };
  registry.assertOwnership = async (a, o, g, l, signal) => a === account && o === owner && g === globalFence && l === localFence && await invoke("owner_guard", { environment: "demo", tenant: organization, version: "v2", owner, globalFence, localFence }, signal);
  const local = adapter("local");
  const vaultApi = async ({ organization: org, operation, lease, entry, payload, signal }) => {
    if (org !== organization) throw Error("org");
    const result = await invoke("vault", { operation, lease, entry, payload, owner, globalFence, localFence }, signal);
    if (operation === "acquire") gatewayLease = lease;
    return result;
  };
  class GenerationVault extends ScopedVault {
    aad(n) {
      return Buffer.from(`qadma-successor-v1:${organization}:${namespace}:${generation}:${this.name(n)}`);
    }
  }
  const rpc = (name, params, signal) => invoke("rpc", { name, params, owner, globalFence, localFence, lease: gatewayLease }, signal);
  const onConnected = () => invoke("connected", { name: "connected", params: {}, owner, globalFence, localFence, lease: gatewayLease });
  const beforeSend = () => invoke("sendPermit", { name: "sendPermit", params: {}, owner, globalFence, localFence, lease: gatewayLease });
  return { registry, local, vaultApi, VaultClass: GenerationVault, rpc, onConnected, beforeSend, journal: (args, ctx) => invoke("journal", { ...args, owner: ctx.owner, globalFence: ctx.fence, localFence: ctx.localFence }), ackReady: (expiresAt) => invoke("ready", { expiresAt }) };
}

// source/qadma-link-provider-outcome-local-20261118/runtime/runtime/care-demand-runner.mjs
import { createHash as createHash2, randomUUID as randomUUID4 } from "node:crypto";
var origins = { demo: "https://demo.qadma.online", production: "https://qadma.online" };
function renderCarePayload(p, ctx) {
  if (p?.ok !== true || p.job_id !== ctx.job || p.delivery_policy !== "individual-v1" || !/^\d{8,15}$/.test(p.phone ?? "")) throw Error("care_payload_scope");
  if (p.kind === "code" && /^\d{6}$/.test(p.code ?? "")) return `Seu c\xF3digo de acesso ao Qadma \xE9 ${p.code}. N\xE3o compartilhe com outras pessoas, inclusive a recep\xE7\xE3o.`;
  if (p.kind === "link" && /^\d{6}$/.test(p.invitation_code ?? "")) {
    let u;
    try {
      u = new URL(p.url);
    } catch {
      throw Error("care_link_invalid");
    }
    if (u.origin !== origins[ctx.environment] || u.pathname !== "/acolhimento" || u.search || !/^#acesso=[a-f0-9]{64}$/.test(u.hash)) throw Error("care_link_invalid");
    return `Seu acesso de visitante ao Qadma:
${u.href}
Depois de entrar na sua pr\xF3pria conta, confirme o convite com o c\xF3digo ${p.invitation_code}. N\xE3o compartilhe o link ou o c\xF3digo. As conversas e ora\xE7\xF5es acontecem dentro do Qadma.`;
  }
  throw Error("care_payload_kind");
}
var CareDemandRunner = class {
  constructor({ rpc, transport, authorize, store, receiptWaitMs = 3e4, operationTimeoutMs = 1e4 }) {
    if (typeof rpc !== "function" || typeof authorize !== "function" || !transport?.send || !store) throw Error("dependencies_required");
    if (!Number.isFinite(operationTimeoutMs) || operationTimeoutMs <= 0 || !Number.isFinite(receiptWaitMs) || receiptWaitMs < 0) throw Error("invalid_timeout");
    Object.assign(this, { rpc, transport, authorize, store, receiptWaitMs, operationTimeoutMs });
    this.inflight = /* @__PURE__ */ new Set();
  }
  key(c) {
    return createHash2("sha256").update(JSON.stringify(["care-demand-v2", c.environment, c.tenant, c.job])).digest("hex");
  }
  validate(c) {
    if (!origins[c.environment] || c.origin !== origins[c.environment] || c.queue !== "care" || !c.job || !c.tenant || !c.account || !c.gatewayOwner) throw Error("care_scope_invalid");
  }
  async bounded(fn) {
    const a = new AbortController();
    let t;
    try {
      return await Promise.race([Promise.resolve().then(() => fn(a.signal)), new Promise((_, no) => {
        t = setTimeout(() => {
          a.abort();
          no(Error("care_operation_uncertain"));
        }, this.operationTimeoutMs);
      })]);
    } finally {
      clearTimeout(t);
    }
  }
  async patch(id, p) {
    return this.store.transaction(async (tx) => {
      const j = await tx.get(id);
      if (!j) throw Error("care_journal_missing");
      Object.assign(j, p);
      await tx.put(j);
      return j;
    });
  }
  async call(c, action, extra = {}) {
    const r = await this.bounded((signal) => this.rpc("care_demand_transport", { p_action: action, p_org: c.tenant, p_owner: c.gatewayOwner, p_job: c.job, ...extra }, signal));
    if (action === "finish" && r?.ok !== true) throw Error("care_ack_unconfirmed");
    return r;
  }
  async project(c, j, status) {
    await this.bounded(() => this.authorize(c));
    return this.store.transaction(async (tx) => {
      const x = await tx.get(j.id);
      if (!x || x.correlationConflict || x.lease !== j.lease || x.attempt !== j.attempt || x.account !== c.account || x.gatewayOwner !== c.gatewayOwner) throw Error("care_projection_conflict");
      if (x.phase === "delivered") return;
      if (status === "delivered" && (!x.transportSubmitted || !x.receipt || x.receipt.messageId !== x.messageId)) throw Error("care_projection_unconfirmed");
      await this.call(c, "finish", { p_lease: x.lease, p_status: status, p_transport: status === "delivered" ? x.receipt.messageId : x.messageId ?? null });
      x.phase = status === "delivered" ? "delivered" : x.phase;
      x.terminalProjection = true;
      await tx.put(x);
    });
  }
  async receipt(c, r) {
    this.validate(c);
    const id = this.key(c);
    let j = await this.store.get(id);
    if (r?.status !== "delivered" || !j?.lease || j.account !== c.account || j.gatewayOwner !== c.gatewayOwner || j.attempt !== r.attemptId || typeof r.messageId !== "string" || !r.messageId || r.messageId.length > 150 || !["dispatching", "submitted", "delivered"].includes(j.phase)) throw Error("care_receipt_scope");
    const ok = await this.store.transaction(async (tx) => {
      const x = await tx.get(id);
      if (x.correlationConflict || x.messageId && x.messageId !== r.messageId || x.receipt && x.receipt.messageId !== r.messageId) {
        if (x.phase !== "delivered") {
          x.correlationConflict = true;
          await tx.put(x);
        }
        return false;
      }
      x.receipt = { ...r };
      await tx.put(x);
      return true;
    });
    if (!ok) throw Error("care_receipt_conflict");
    j = await this.store.get(id);
    if (j.transportSubmitted) await this.project(c, j, "delivered");
  }
  async reconcile(c) {
    this.validate(c);
    const j = await this.store.get(this.key(c));
    if (!j || j.account !== c.account || j.gatewayOwner !== c.gatewayOwner || !j.lease || j.correlationConflict) return { state: "manual_review_required" };
    const confirmed = j.transportSubmitted && j.receipt && j.messageId === j.receipt.messageId;
    await this.project(c, j, confirmed ? "delivered" : j.transportSubmitted ? "transport_sent" : "uncertain");
    return { state: confirmed ? "delivered" : j.transportSubmitted ? "submitted" : "uncertain" };
  }
  async run(c) {
    this.validate(c);
    await this.bounded(() => this.authorize(c));
    const id = this.key(c);
    if (this.inflight.has(id)) throw Error("care_job_busy");
    this.inflight.add(id);
    let lease;
    try {
      const admitted = await this.store.transaction(async (tx) => {
        const old = await tx.get(id);
        if (old && old.phase !== "not_claimed") return false;
        await tx.put({ id, phase: "claim_pending", job: c.job, tenant: c.tenant, environment: c.environment, account: c.account, gatewayOwner: c.gatewayOwner });
        return true;
      });
      if (!admitted) return { state: "reconciliation_required" };
      const claim = await this.call(c, "claim");
      if (claim === null) {
        await this.patch(id, { phase: "not_claimed" });
        return { state: "not_claimed" };
      }
      if (claim?.id !== c.job || claim.scope_request !== c.job || claim.delivery_policy !== "individual-v1" || typeof claim.lease_id !== "string" || !claim.lease_id) throw Error("care_claim_scope");
      lease = claim.lease_id;
      const attempt = randomUUID4();
      await this.patch(id, { phase: "preparing", lease, attempt });
      const p = await this.call(c, "prepare", { p_lease: lease });
      let text = renderCarePayload(p, c);
      await this.bounded(() => this.authorize(c));
      await this.patch(id, { phase: "dispatching" });
      let result;
      try {
        result = await this.bounded((signal) => this.transport.send({ signal, destination: p.phone, text, jobId: c.job, attemptId: attempt, scope: { environment: c.environment, tenant: c.tenant, sender: c.account } }));
      } finally {
        text = void 0;
        delete p.code;
        delete p.invitation_code;
        delete p.url;
      }
      if (typeof result?.messageId !== "string" || !result.messageId || result.messageId.length > 150) throw Error("care_transport_ambiguous");
      const ok = await this.store.transaction(async (tx) => {
        const j2 = await tx.get(id);
        if (j2.correlationConflict || j2.receipt && j2.receipt.messageId !== result.messageId) {
          j2.correlationConflict = true;
          await tx.put(j2);
          return false;
        }
        Object.assign(j2, { phase: "submitted", transportSubmitted: true, messageId: result.messageId });
        await tx.put(j2);
        return true;
      });
      if (!ok) throw Error("care_transport_conflict");
      let j = await this.store.get(id);
      await this.project(c, j, j.receipt ? "delivered" : "transport_sent");
      if (this.receiptWaitMs) await new Promise((r) => setTimeout(r, this.receiptWaitMs));
      j = await this.store.get(id);
      return { state: j.phase === "delivered" ? "delivered" : "submitted", messageId: j.messageId, observation: j.phase === "delivered" ? "confirmed" : "delivery_unconfirmed" };
    } catch (error) {
      const j = await this.store.get(id);
      if (j) await this.patch(id, { requiresReview: true });
      throw error;
    } finally {
      this.inflight.delete(id);
    }
  }
};

// source/qadma-recipient-dispatch-local-20261118/motor-drain-local/session-owner.mjs
import { randomUUID as randomUUID5 } from "node:crypto";
var SessionOwner = class {
  constructor({ registry, account, openSession, route, closeTimeoutMs = 5e3, operationTimeoutMs = closeTimeoutMs, startupTimeoutMs = closeTimeoutMs, onStartupTimeout = () => {
  } }) {
    if (!registry || !account || !openSession) throw Error("owner_dependencies");
    if (!Number.isSafeInteger(closeTimeoutMs) || closeTimeoutMs < 1 || closeTimeoutMs > 15e3 || !Number.isSafeInteger(operationTimeoutMs) || operationTimeoutMs < 1 || operationTimeoutMs > 15e3) throw Error("owner_budget_invalid");
    if (!Number.isSafeInteger(startupTimeoutMs) || startupTimeoutMs < 1 || startupTimeoutMs > 3e4 || typeof onStartupTimeout !== "function") throw Error("startup_budget_invalid");
    Object.assign(this, { registry, account, openSession, route, closeTimeoutMs, operationTimeoutMs, startupTimeoutMs, onStartupTimeout });
    this.owner = randomUUID5();
    this.blocked = false;
  }
  async bounded(fn, ms = this.operationTimeoutMs, onTimeout = () => {
  }) {
    let timer;
    try {
      return await Promise.race([fn(), new Promise((_, reject) => {
        timer = setTimeout(() => {
          onTimeout();
          reject(Error("ownership_operation_uncertain"));
        }, ms);
      })]);
    } finally {
      clearTimeout(timer);
    }
  }
  async start() {
    if (this.fence || this.blocked) throw Error("owner_already_started");
    if (this.registry.authorizeRoute && (!this.route || !await this.bounded(() => this.registry.authorizeRoute(this.account, this.route.environment, this.route.tenant, this.route.version)))) throw Error("route_denied");
    const acquiring = Promise.resolve().then(() => this.registry.acquire(this.account, this.owner));
    acquiring.then((f) => {
      if (this.blocked && !this.startupPromise) {
        this._releaseUnopened(f).catch(() => {
        });
      }
    }, () => {
    });
    try {
      this.fence = await this.bounded(() => acquiring);
    } catch (error) {
      this.blocked = true;
      throw error;
    }
    if (this.blocked) {
      await this._releaseUnopened(this.fence);
      throw Error("session_start_cancelled");
    }
    if (!Number.isSafeInteger(this.fence) || this.fence < 1) {
      this.blocked = true;
      throw Error("invalid_fence");
    }
    this.startupPromise = Promise.resolve().then(() => this.openSession({ account: this.account, owner: this.owner, fence: this.fence }));
    this.startupPromise.then((session) => {
      this.session = session;
      if (this.blocked) {
        this.lateCleanup = this._closeResolved();
        this.lateCleanup.catch(() => {
        });
      }
    }, () => {
    });
    try {
      this.session = await this.bounded(() => this.startupPromise, this.startupTimeoutMs, () => this.onStartupTimeout());
    } catch (error) {
      this.blocked = true;
      throw Error("session_open_uncertain", { cause: error });
    }
    if (this.blocked) {
      await this._closeResolved();
      throw Error("session_start_cancelled");
    }
    return this.session;
  }
  async _releaseUnopened(fence) {
    if (!this.lateLeaseCleanup) this.lateLeaseCleanup = this.bounded(async () => {
      if (!await this.registry.release(this.account, this.owner, fence)) throw Error("unopened_release_unconfirmed");
      this.released = true;
    });
    return this.lateLeaseCleanup;
  }
  async authorize(ctx) {
    if (this.blocked || !this.session || ctx.account !== this.account || ctx.owner !== this.owner || ctx.fence !== this.fence) throw Error("owner_mismatch");
    if (this.registry.authorizeRoute && (!this.route || ctx.environment !== this.route.environment || ctx.tenant !== this.route.tenant || !await this.bounded(() => this.registry.authorizeRoute(this.account, this.route.environment, this.route.tenant, this.route.version)))) throw Error("route_denied");
    if (!await this.bounded(() => this.registry.verify(this.account, this.owner, this.fence))) {
      this.blocked = true;
      throw Error("owner_lost");
    }
  }
  async _closeResolved() {
    if (this.cleanupPromise) return this.cleanupPromise;
    this.cleanupPromise = (async () => {
      if (!this.session) throw Error("session_quiescence_unknown");
      let timer;
      const deadline = Date.now() + this.closeTimeoutMs;
      const controller = new AbortController();
      const check = () => {
        if (controller.signal.aborted || Date.now() >= deadline) throw Error("session_close_timeout");
      };
      try {
        await Promise.race([(async () => {
          await this.session.close({ signal: controller.signal, deadline });
          check();
          if (!await this.bounded(() => this.registry.release(this.account, this.owner, this.fence))) throw Error("owner_release_unconfirmed");
          check();
          this.released = true;
        })(), new Promise((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(Error("session_close_timeout"));
          }, this.closeTimeoutMs);
        })]);
      } finally {
        clearTimeout(timer);
      }
    })();
    return this.cleanupPromise;
  }
  async close() {
    this.blocked = true;
    if (!this.session) {
      if (!this.startupPromise) throw Error("session_quiescence_unknown");
      await this.bounded(() => this.startupPromise);
    }
    return this._closeResolved();
  }
};

// source/qadma-recipient-dispatch-local-20261118/motor-vault-cancel-local/dual-fence-owner.mjs
var DualFenceOwner = class {
  constructor({ registry, local, account, route, openSession, closeTimeoutMs = 5e3, operationTimeoutMs = closeTimeoutMs, startupTimeoutMs = closeTimeoutMs, onStartupTimeout = () => {
  } }) {
    Object.assign(this, { local, account, route });
    this.global = new SessionOwner({ registry, account, route, closeTimeoutMs, operationTimeoutMs, startupTimeoutMs, onStartupTimeout, openSession: async ({ owner, fence }) => {
      this.globalFence = fence;
      this.localFence = await local.acquire(account, owner);
      if (!Number.isSafeInteger(this.localFence) || this.localFence < 1) throw Error("invalid_local_fence");
      this.session = await openSession({ owner, globalFence: fence, localFence: this.localFence, account });
      return { close: async ({ signal, deadline } = {}) => {
        await this.session.close();
        if (signal?.aborted || Date.now() >= deadline) throw Error("session_close_timeout");
        if (!await local.release(account, owner, this.localFence)) throw Error("local_owner_release_unconfirmed");
      } };
    } });
  }
  async start() {
    await this.global.start();
    return this.session;
  }
  context(base = {}) {
    if (!this.localFence || !this.globalFence) throw Error("owner_not_ready");
    return { ...base, environment: this.route.environment, tenant: this.route.tenant, account: this.account, owner: this.global.owner, fence: this.localFence, globalFence: this.globalFence };
  }
  async authorize(ctx) {
    if (ctx.fence !== this.localFence || ctx.globalFence !== this.globalFence || ctx.owner !== this.global.owner) throw Error("fence_namespace_mismatch");
    if (typeof this.global.registry.assertOwnership === "function") {
      if (this.global.blocked || !this.global.session || ctx.account !== this.account || ctx.environment !== this.route.environment || ctx.tenant !== this.route.tenant) throw Error("owner_mismatch");
      const abort = new AbortController();
      let timer;
      try {
        const ok = await Promise.race([this.global.registry.assertOwnership(this.account, this.global.owner, this.globalFence, this.localFence, abort.signal), new Promise((_, reject) => {
          timer = setTimeout(() => {
            abort.abort();
            reject(Error("ownership_operation_uncertain"));
          }, this.global.operationTimeoutMs);
        })]);
        if (abort.signal.aborted || !ok) throw Error("owner_lost");
        return;
      } catch (e) {
        this.global.blocked = true;
        abort.abort();
        throw e;
      } finally {
        clearTimeout(timer);
      }
    }
    await this.global.authorize({ ...ctx, fence: this.globalFence });
    if (!await this.local.verify(this.account, this.global.owner, this.localFence)) throw Error("local_owner_lost");
  }
  close() {
    return this.global.close();
  }
};

// source/qadma-link-provider-outcome-local-20261118/runtime/runtime/baileys-adapter.mjs
function beforeEffect(work, signal) {
  if (signal?.aborted) return Promise.reject(signal.reason ?? Error("transport_closed"));
  if (!signal) return Promise.resolve().then(work);
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason ?? Error("transport_closed"));
    signal.addEventListener("abort", abort, { once: true });
    Promise.resolve().then(() => {
      if (signal.aborted) throw signal.reason ?? Error("transport_closed");
      return work();
    }).then(resolve, reject).finally(() => signal.removeEventListener("abort", abort));
  });
}
var BaileysAdapter = class {
  constructor({ socket, accountId, onReceipt, clock = () => Date.now(), maxPending = 100, closeTimeoutMs = 3e3, beforeSend = async () => {
  }, assertCanSend = () => {
  } }) {
    if (!socket?.ev || !socket.sendMessage || !socket.end || !accountId) throw Error("invalid_socket");
    Object.assign(this, { socket, accountId, onReceipt, clock, maxPending, closeTimeoutMs });
    this.beforeSend = beforeSend;
    this.assertCanSend = assertCanSend;
    this.closed = false;
    this.closing = false;
    this.pending = /* @__PURE__ */ new Map();
    this.early = /* @__PURE__ */ new Map();
    this.tasks = /* @__PURE__ */ new Set();
    this.sends = /* @__PURE__ */ new Set();
    this.listener = (updates) => {
      for (const u of updates ?? []) {
        if (!u?.key?.fromMe || typeof u.key.id !== "string" || !(u.update?.status >= 3)) continue;
        const p = this.pending.get(u.key.id);
        if (p && u.key.remoteJid === p.jid) this.notify(u.key.id, p);
        else if (!p && this.early.size < this.maxPending) this.early.set(u.key.id, { at: this.clock(), jid: u.key.remoteJid });
      }
    };
    socket.ev.on("messages.update", this.listener);
  }
  notify(messageId, p) {
    p.received = true;
    if (p.notified || p.tries >= 3) return;
    p.notified = true;
    p.tries = (p.tries ?? 0) + 1;
    const task = Promise.resolve().then(() => this.onReceipt({ ...p.context, messageId, status: "delivered" })).then(() => this.pending.delete(messageId)).catch(() => {
      p.notified = false;
    });
    this.tasks.add(task);
    task.finally(() => this.tasks.delete(task));
  }
  async send(args) {
    if (this.closed || this.closing) throw Error("transport_closed");
    const task = this._send(args);
    this.sends.add(task);
    try {
      return await task;
    } finally {
      this.sends.delete(task);
    }
  }
  async _send({ destination, text, jobId, attemptId, scope, signal }) {
    if (this.closed || this.closing || signal?.aborted) throw Error("transport_closed");
    if (this.pending.size >= this.maxPending) throw Error("receipt_capacity");
    const rows = await beforeEffect(() => this.socket.onWhatsApp(destination), signal);
    const hit = rows?.find((x) => x.exists && x.jid);
    if (!hit) throw Error("recipient_unavailable");
    if (this.closed || this.closing || signal?.aborted) throw Error("transport_closed");
    await beforeEffect(() => this.beforeSend(), signal);
    if (this.closed || this.closing || signal?.aborted) throw Error("transport_closed");
    this.assertCanSend();
    const result = await this.socket.sendMessage(hit.jid, { text });
    if (!result?.key?.id) throw Error("missing_provider_id");
    const context = { id: jobId, scope, attemptId };
    const p = { context, jid: hit.jid, notified: false, tries: 0, received: false };
    this.pending.set(result.key.id, p);
    const early = this.early.get(result.key.id);
    if (early !== void 0 && this.clock() - early.at < 3e4 && early.jid === hit.jid) {
      this.early.delete(result.key.id);
      this.notify(result.key.id, p);
    }
    for (const [id, event] of this.early) if (this.clock() - event.at >= 3e4) this.early.delete(id);
    return { messageId: result.key.id };
  }
  async close() {
    if (this.closePromise) return this.closePromise;
    if (this.closed) return;
    this.closing = true;
    this.closePromise = (async () => {
      let timer, handler;
      try {
        if (this.socket.ws?.isClosed !== true) await new Promise((resolve, reject) => {
          handler = (u) => {
            if (u.connection === "close") resolve();
          };
          this.socket.ev.on("connection.update", handler);
          timer = setTimeout(() => reject(Error("socket_close_unconfirmed")), this.closeTimeoutMs);
          this.socket.end(Error("qadma_scoped_shutdown"));
        });
        if (this.socket.ws?.isClosed !== true) throw Error("socket_transport_unconfirmed");
        let drainTimer;
        try {
          await Promise.race([Promise.allSettled([...this.sends]), new Promise((_, reject) => {
            drainTimer = setTimeout(() => reject(Error("send_drain_unconfirmed")), this.closeTimeoutMs);
          })]);
        } finally {
          clearTimeout(drainTimer);
        }
        this.closed = true;
        this.socket.ev.off("messages.update", this.listener);
        for (let attempt = 0; attempt < 3; attempt++) {
          for (const [id, p] of this.pending) if (p.received) this.notify(id, p);
          let flushTimer;
          try {
            await Promise.race([Promise.all([...this.tasks]), new Promise((_, reject) => {
              flushTimer = setTimeout(() => reject(Error("receipt_persistence_timeout")), this.closeTimeoutMs);
            })]);
          } finally {
            clearTimeout(flushTimer);
          }
        }
        if ([...this.pending.values()].some((p) => p.received)) throw Error("receipt_persistence_unconfirmed");
      } finally {
        clearTimeout(timer);
        if (handler) this.socket.ev.off("connection.update", handler);
      }
    })();
    return this.closePromise;
  }
};

// source/qadma-district-delivery-local-20261120/cleanup-handoff-local/gateway-session.mjs
var closedFailures = /* @__PURE__ */ new WeakSet();
var isClosedStartupFailure = (e) => closedFailures.has(e);
function failure(primary, cleanup, closed) {
  const e = new Error("gateway_start_failed", { cause: primary });
  e.startupCode = ["connection_closed", "connection_timeout", "pairing_not_allowed", "job_stop_requested"].includes(primary?.message) ? primary.message : "startup_unknown";
  e.cleanupCode = cleanup ? "cleanup_unconfirmed" : "closed_flushed";
  if (cleanup) e.cleanupCause = cleanup;
  if (closed) closedFailures.add(e);
  return e;
}
async function createGatewaySession({ beforeProvider, onLifecycle = () => {
}, vault, makeSocket, accountId, onReceipt, decodeAppState = (x) => x, expectedSelfJid = null, connectTimeoutMs = 1e4, signal }) {
  const probe = Buffer.from([0, 127, 255]);
  let decoded;
  try {
    decoded = vault.codec.parse(vault.codec.stringify({ probe })).probe;
  } catch {
  }
  if (!Buffer.isBuffer(decoded) || !decoded.equals(probe)) throw Error("binary_auth_codec_required");
  await vault.start();
  const failBeforeSocket = async (error) => {
    let cleanup;
    try {
      await vault.close({ transportQuiescent: true });
      onLifecycle("vaultFlushed");
    } catch (e) {
      cleanup = e;
    }
    throw failure(error, cleanup, !cleanup);
  };
  let data;
  try {
    data = await vault.read("auth");
  } catch (error) {
    return failBeforeSocket(error);
  }
  if (!data?.creds?.me?.id || !data.keys || typeof data.keys !== "object") return failBeforeSocket(Error("linked_session_required"));
  if (expectedSelfJid !== null) {
    const self = data.creds.me.id.replace(/:\d+(?=@)/, "");
    if (!/^\d{8,15}@s\.whatsapp\.net$/.test(expectedSelfJid) || self !== expectedSelfJid) return failBeforeSocket(Error("physical_sender_mismatch"));
  }
  const tasks = /* @__PURE__ */ new Set();
  let firstFailure = null, failed = false, accepting = true, draining = false, socket;
  const sessionAbort = new AbortController();
  const sessionSignal = signal ? AbortSignal.any([signal, sessionAbort.signal]) : sessionAbort.signal;
  const persistenceFailure = () => new Error("auth_persistence_unconfirmed", { cause: firstFailure });
  const assertReady = () => {
    if (failed) throw persistenceFailure();
    if (draining || !accepting || sessionSignal.aborted) throw Error("gateway_not_ready");
  };
  const beforeSend = async () => {
    assertReady();
    await vault.authorize();
    assertReady();
    while (tasks.size) {
      await Promise.all([...tasks]);
      assertReady();
    }
    if (beforeProvider) {
      await beforeProvider();
      assertReady();
    }
  };
  const assertCanSend = () => {
    assertReady();
    if (tasks.size) throw Error("auth_persistence_pending");
  };
  const persist = () => {
    let task;
    try {
      task = Promise.resolve(vault.write("auth", data));
    } catch (error) {
      task = Promise.reject(error);
    }
    tasks.add(task);
    task.catch((error) => {
      firstFailure ??= error;
      failed = true;
      if (!sessionAbort.signal.aborted) {
        sessionAbort.abort(persistenceFailure());
        try {
          socket?.end(Error("auth_persistence_failed"));
        } catch {
        }
      }
    }).finally(() => tasks.delete(task));
    return task;
  };
  if (signal?.aborted) return failBeforeSocket(Error("job_stop_requested"));
  onLifecycle("socketCreated");
  socket = makeSocket({ markOnlineOnConnect: false, syncFullHistory: false, shouldSyncHistoryMessage: () => false, auth: { creds: data.creds, keys: {
    get: async (type, ids) => Object.fromEntries(ids.map((id) => {
      const value = data.keys[`${type}-${id}`];
      return [id, type === "app-state-sync-key" && value ? decodeAppState(value) : value];
    })),
    set: async (update) => {
      if (!accepting) throw Error("auth_store_closed");
      for (const [type, values] of Object.entries(update)) for (const [id, value] of Object.entries(values)) {
        if (value) data.keys[`${type}-${id}`] = value;
        else delete data.keys[`${type}-${id}`];
      }
      await persist();
    }
  } } });
  const creds = (update) => {
    if (!accepting) return;
    Object.assign(data.creds, update);
    void persist().catch(() => {
    });
  };
  socket.ev.on("creds.update", creds);
  const adapter = new BaileysAdapter({ socket, accountId, onReceipt, closeTimeoutMs: connectTimeoutMs, beforeSend, assertCanSend });
  let timer, connection, onAbort;
  try {
    await new Promise((resolve, reject) => {
      connection = (u) => {
        if (u.qr) reject(Error("pairing_not_allowed"));
        else if (u.connection === "open") resolve();
        else if (u.connection === "close") reject(Error("connection_closed"));
      };
      socket.ev.on("connection.update", connection);
      onAbort = () => reject(Error("job_stop_requested"));
      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) onAbort();
      timer = setTimeout(() => reject(Error("connection_timeout")), connectTimeoutMs);
    });
  } catch (error) {
    let cleanupError;
    try {
      await adapter.close();
      onLifecycle("socketClosed");
      accepting = false;
      socket.ev.off("creds.update", creds);
      await Promise.all([...tasks]);
      if (failed) throw new Error("auth_persistence_unconfirmed", { cause: firstFailure });
      await vault.close({ transportQuiescent: true });
      onLifecycle("vaultFlushed");
    } catch (e) {
      cleanupError = e;
    }
    throw failure(error, cleanupError, !cleanupError);
  } finally {
    clearTimeout(timer);
    if (onAbort) signal?.removeEventListener("abort", onAbort);
    if (connection) socket.ev.off("connection.update", connection);
  }
  return { gatewayOwner: vault.owner, send: async (args) => {
    assertReady();
    const sendSignal = args.signal ? AbortSignal.any([sessionSignal, args.signal]) : sessionSignal;
    if (sendSignal.aborted) throw Error("job_stop_requested");
    await vault.authorize();
    assertReady();
    return adapter.send({ ...args, signal: sendSignal });
  }, close: async () => {
    draining = true;
    sessionAbort.abort(Error("gateway_closing"));
    await adapter.close();
    onLifecycle("socketClosed");
    accepting = false;
    socket.ev.off("creds.update", creds);
    await Promise.all([...tasks]);
    if (failed) throw new Error("auth_persistence_unconfirmed", { cause: firstFailure });
    await vault.close({ transportQuiescent: true });
    onLifecycle("vaultFlushed");
  } };
}

// source/qadma-recipient-dispatch-local-20261118/motor-vault-cancel-local/scoped-runner.mjs
import { createHash as createHash3 } from "node:crypto";
var ScopedRunner = class {
  constructor({ canaryLinkMessageJobId, rpc, transport, authorize, store, clock = () => Date.now(), receiptWaitMs = 3e4, operationTimeoutMs = 1e4 }) {
    if (!store || !rpc || !transport || !authorize) throw Error("dependencies_required");
    Object.assign(this, { canaryLinkMessageJobId, rpc, transport, authorize, store, clock, receiptWaitMs, operationTimeoutMs });
    this.inflight = /* @__PURE__ */ new Set();
  }
  key(ctx) {
    return createHash3("sha256").update(JSON.stringify(["scoped", ctx.environment, ctx.tenant, ctx.job])).digest("hex");
  }
  async bounded(fn) {
    let timer;
    const controller = new AbortController();
    try {
      return await Promise.race([fn(controller.signal), new Promise((_, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          reject(Error("operation_uncertain"));
        }, this.operationTimeoutMs);
      })]);
    } finally {
      clearTimeout(timer);
    }
  }
  async call(name, args) {
    const result = await this.bounded((signal) => this.rpc(name, args, signal));
    if (name === "finish_existing" && result?.ok === false) throw Error("terminal_quarantined");
    return result;
  }
  async journal(id, patch) {
    return this.store.transaction(async (tx) => {
      const j = await tx.get(id);
      Object.assign(j, patch);
      await tx.put(j);
      return j;
    });
  }
  async receipt(ctx, { attemptId, messageId, status }) {
    if (status !== "delivered") throw Error("unsupported_receipt");
    const id = this.key(ctx), j = await this.store.get(id);
    if (!j || j.account !== ctx.account || j.attempt !== attemptId || !j.lease || typeof messageId !== "string" || !messageId || messageId.length > 150 || j.messageId && j.messageId !== messageId) throw Error("receipt_scope_mismatch");
    const accepted = await this.store.transaction(async (tx) => {
      const x = await tx.get(id);
      if (x.correlationConflict || x.messageId && x.messageId !== messageId || x.receipt && x.receipt.messageId !== messageId) {
        x.correlationConflict = true;
        await tx.put(x);
        return false;
      }
      x.receipt = { attemptId, messageId, status };
      await tx.put(x);
      return true;
    });
    if (!accepted) throw Error("receipt_correlation_conflict");
    await this.call("record_receipt", { p_job: ctx.job, p_environment: ctx.environment, p_tenant: ctx.tenant, p_account: ctx.account, p_attempt: attemptId, p_message: messageId, p_status: status });
    await this.call("finish_existing", { p_job: ctx.job, p_lease: j.lease, p_attempt: attemptId, p_status: "delivered", p_message: messageId });
    const saved = await this.journal(id, { phase: "delivered", messageId, terminalProjection: true });
    this.receiptWaiters?.get(id)?.();
    return saved;
  }
  async reconcile(ctx) {
    const id = this.key(ctx), j = await this.store.get(id);
    if (!j || j.account !== ctx.account) throw Error("not_found");
    if (j.correlationConflict) return { state: "manual_review_required" };
    if (j.receipt) return this.receipt(ctx, j.receipt);
    if (!j.lease || !j.attempt) return { state: "manual_review_required" };
    await this.call("finish_existing", { p_job: ctx.job, p_lease: j.lease, p_attempt: j.attempt, p_status: j.transportSubmitted ? "submitted" : "uncertain", p_message: j.transportSubmitted ? j.messageId : null });
    return this.journal(id, { terminalProjection: true });
  }
  async run(ctx) {
    if (!["demo", "production"].includes(ctx.environment) || ctx.origin !== (ctx.environment === "demo" ? "https://demo.qadma.online" : "https://qadma.online")) throw Error("environment_mismatch");
    await this.bounded(() => this.authorize(ctx));
    if (this.inflight.has(ctx.job)) throw Error("job_busy");
    this.inflight.add(ctx.job);
    let lease, attempt, submitted = false, messageId;
    const localId = this.key(ctx);
    this.receiptWaiters ??= /* @__PURE__ */ new Map();
    const receiptCompleted = new Promise((resolve) => {
      this.receiptWaiters.set(localId, resolve);
    });
    let admitted;
    try {
      admitted = await this.store.transaction(async (tx) => {
        const previous = await tx.get(localId);
        if (previous && previous.phase !== "not_claimed") return false;
        await tx.put({ id: localId, phase: "claim_pending", job: ctx.job, environment: ctx.environment, tenant: ctx.tenant, account: ctx.account });
        return true;
      });
    } catch (error) {
      this.inflight.delete(ctx.job);
      this.receiptWaiters.delete(localId);
      throw error;
    }
    if (!admitted) {
      this.inflight.delete(ctx.job);
      this.receiptWaiters.delete(localId);
      return { state: "reconciliation_required" };
    }
    try {
      const claim = await this.call("claim_existing", { p_member: null, p_invite: null, p_request: ctx.job, p_scope_kind: "demand", p_job: ctx.job, p_gateway_owner: ctx.gatewayOwner, p_owner: ctx.owner, p_fence: ctx.fence });
      if (!claim) {
        await this.journal(localId, { phase: "not_claimed" });
        return { state: "not_claimed" };
      }
      if (claim.id !== ctx.job || claim.scope_request !== ctx.job || claim.delivery_policy !== "individual-v1") throw Error("claim_scope_mismatch");
      lease = claim.lease_id;
      await this.journal(localId, { phase: "claimed", lease });
      attempt = await this.call("begin_dispatch", { p_job: ctx.job, p_environment: ctx.environment, p_tenant: ctx.tenant, p_owner: ctx.owner, p_fence: ctx.fence });
      if (!attempt) return { state: "not_dispatched" };
      await this.journal(localId, { phase: "preparing", attempt });
      const p = await this.call("prepare_existing", { p_job: ctx.job, p_lease: lease });
      if (!p?.ok || p.job_id !== ctx.job || p.delivery_policy !== "individual-v1") throw Error("prepare_scope_mismatch");
      if (!/^\d{8,15}$/.test(p.phone)) throw Error("invalid_destination");
      let text;
      if (p.kind === "code") {
        if (!/^\d{6}$/.test(p.code) || !Number.isFinite(Date.parse(p.expires_at)) || Date.parse(p.expires_at) <= this.clock() + 3e4) throw Error("invalid_challenge");
        text = `Seu c\xF3digo de acesso ao Qadma: ${p.code}. Uso \xFAnico. Expira em ${new Intl.DateTimeFormat("pt-BR", { dateStyle: "short", timeStyle: "short", timeZone: "America/Sao_Paulo" }).format(new Date(p.expires_at))} (hor\xE1rio de Bras\xEDlia).`;
      } else if (p.kind === "link") {
        const url = new URL(p.url);
        if (url.origin !== ctx.origin || !/^\/(i\/[A-Za-z0-9_-]{24}|aparelho\/[a-f0-9]{48})$/.test(url.pathname) || url.search || url.hash) throw Error("invalid_link");
        text = p.device ? `Acesso ao Qadma (${p.device === "mobile" ? "CELULAR" : "COMPUTADOR"}): ${url.href}` : `Acesso ao Qadma:
COMPUTADOR: ${url.href}/computador
CELULAR: ${url.href}/celular`;
        if (this.canaryLinkMessageJobId !== void 0 && ctx.job === this.canaryLinkMessageJobId) {
          if (ctx.environment !== "demo" || ctx.tenant !== "10000000-0000-0000-0000-000000000002" || ctx.account !== DEMO_WHATSAPP_ACCOUNT || p.device !== void 0 || !/^\/i\/[A-Za-z0-9_-]{24}$/.test(url.pathname)) throw Error("canary_link_message_scope");
          text = `Ol\xE1, Destinatario! Sou o Alfred, assistente do Destinatario. Pode testar este link do Qadma no celular, por favor?
${url.href}/celular`;
        }
      } else throw Error("invalid_kind");
      await this.bounded(() => this.authorize(ctx));
      if (p.kind === "code" && Date.parse(p.expires_at) <= this.clock() + 3e4) throw Error("challenge_expiring");
      await this.journal(localId, { phase: "dispatching" });
      const result = await this.bounded((signal) => this.transport.send({ signal, destination: p.phone, text, jobId: ctx.job, attemptId: attempt, scope: { environment: ctx.environment, tenant: ctx.tenant, sender: ctx.account } }));
      text = void 0;
      delete p.code;
      delete p.url;
      if (!result?.messageId) throw Error("ambiguous_transport");
      messageId = result.messageId;
      submitted = true;
      const consistent = await this.store.transaction(async (tx) => {
        const x = await tx.get(localId);
        if (x.receipt && x.receipt.messageId !== messageId || x.messageId && x.messageId !== messageId) {
          x.correlationConflict = true;
          await tx.put(x);
          return false;
        }
        x.transportSubmitted = true;
        x.messageId = messageId;
        await tx.put(x);
        return true;
      });
      if (!consistent) throw Error("transport_correlation_conflict");
      await this.call("finish_existing", { p_job: ctx.job, p_lease: lease, p_attempt: attempt, p_status: "submitted", p_message: messageId });
      let receiptTimer;
      try {
        await Promise.race([receiptCompleted, new Promise((r) => {
          receiptTimer = setTimeout(r, this.receiptWaitMs);
        })]);
      } finally {
        clearTimeout(receiptTimer);
      }
      const latest = await this.store.get(localId);
      return { state: latest.phase === "delivered" ? "delivered" : "submitted", messageId, observation: latest.phase === "delivered" ? "confirmed" : "delivery_unconfirmed" };
    } catch (error) {
      try {
        await this.journal(localId, { requiresReview: true });
      } catch (cleanupError) {
        error.cleanupCause = cleanupError;
        throw error;
      }
      if (lease && attempt && !submitted) try {
        await this.call("finish_existing", { p_job: ctx.job, p_lease: lease, p_attempt: attempt, p_status: "uncertain", p_message: null });
      } catch (cleanupError) {
        error.cleanupCause = cleanupError;
      }
      throw error;
    } finally {
      this.inflight.delete(ctx.job);
      this.receiptWaiters.delete(localId);
    }
  }
};

// source/qadma-recipient-dispatch-local-20261118/motor-vault-cancel-local/scoped-boot.mjs
var uuid2 = (x) => typeof x === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
async function runScopedGatewayJob({ beginCleanup = () => {
}, onLifecycle = () => {
}, RunnerClass, beforeSend, beforeProvider, VaultClass = ScopedVault, canaryLinkMessageJobId, binding, jobId, registry, local, rpc, vaultApi, vaultKey, codec, makeSocket, decodeAppState, storePath, openStore, signal, onConnected, receiptWaitMs = 3e4, timeoutMs = 1e4, startupTimeoutMs = 3e4, invocationDeadline, cleanupTimeoutMs = 15e3 }) {
  if (!binding || !["demo", "production"].includes(binding.environment) || !uuid2(binding.tenant) || !uuid2(jobId) || !/^\d{8,15}$/.test(binding.senderPhone ?? "") || binding.account !== "wa:" + binding.senderPhone || binding.origin !== (binding.environment === "demo" ? "https://demo.qadma.online" : "https://qadma.online")) throw Error("invalid_boot_binding");
  if (binding.queue !== void 0 && !["invite", "care"].includes(binding.queue)) throw Error("invalid_boot_queue");
  if (onConnected !== void 0 && typeof onConnected !== "function") throw Error("invalid_connected_hook");
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 6e4) throw Error("invalid_timeout");
  if (signal?.aborted) throw Error("job_stop_requested");
  if (openStore !== void 0 && typeof openStore !== "function") throw Error("invalid_store_factory");
  if (!registry?.authorizeRoute || !local?.verify || typeof rpc !== "function" || typeof vaultApi !== "function" || typeof makeSocket !== "function" || typeof openStore !== "function") throw Error("boot_dependencies_required");
  const route = Object.freeze({ environment: binding.environment, tenant: binding.tenant, version: "v2" }), account = binding.account, origin = binding.origin, expectedSelfJid = binding.senderPhone + "@s.whatsapp.net";
  let vault;
  let primaryFailure;
  let store = null;
  let runner, ctx, owner, started = false, cleanupActive = false, cleanupDeadline = 0;
  const startupAbort = new AbortController();
  const startupSignal = signal ? AbortSignal.any([signal, startupAbort.signal]) : startupAbort.signal;
  const checkStartup = () => {
    if (startupSignal.aborted) throw Error("job_stop_requested");
  };
  const openJournal = async (context) => {
    checkStartup();
    let accepted = false, timer, onAbort;
    const work = Promise.resolve().then(() => {
      checkStartup();
      return openStore(context, { signal: startupSignal, canDrainJournal: () => cleanupActive && Date.now() < cleanupDeadline });
    });
    void work.then((s) => {
      if (!accepted && startupSignal.aborted) return s.close({ preserveLock: true });
    }).catch(() => {
    });
    try {
      const s = await Promise.race([work, new Promise((_, reject) => {
        onAbort = () => reject(Error("journal_open_aborted"));
        startupSignal.addEventListener("abort", onAbort, { once: true });
        timer = setTimeout(() => {
          startupAbort.abort();
          reject(Error("journal_open_deadline"));
        }, timeoutMs);
      })]);
      checkStartup();
      accepted = true;
      return s;
    } finally {
      clearTimeout(timer);
      startupSignal.removeEventListener("abort", onAbort);
    }
  };
  const closeStore = async (options) => {
    if (!store) return;
    let timer;
    try {
      await Promise.race([Promise.resolve().then(() => store.close(options)), new Promise((_, reject) => {
        timer = setTimeout(() => reject(Error("journal_close_unconfirmed")), timeoutMs);
      })]);
    } finally {
      clearTimeout(timer);
    }
  };
  try {
    owner = new DualFenceOwner({ registry, local, account, route, closeTimeoutMs: cleanupTimeoutMs, operationTimeoutMs: timeoutMs, startupTimeoutMs, onStartupTimeout: () => startupAbort.abort(), openSession: async ({ owner: ownerId, globalFence, localFence }) => {
      store = await openJournal(Object.freeze({ account, owner: ownerId, fence: globalFence, localFence, environment: route.environment, tenant: route.tenant, version: "v2" }));
      checkStartup();
      const assertOwnership = async (signal2) => {
        const check = () => {
          if (signal2?.aborted) throw Error("operation_aborted");
        };
        if (typeof registry.assertOwnership === "function") {
          check();
          if (!await registry.assertOwnership(account, ownerId, globalFence, localFence, signal2)) throw Error("boot_ownership_lost");
          check();
          return;
        }
        check();
        if (!await registry.authorizeRoute(account, route.environment, route.tenant, "v2", signal2)) throw Error("boot_ownership_lost");
        check();
        if (!await registry.verify(account, ownerId, globalFence, signal2)) throw Error("boot_ownership_lost");
        check();
        if (!await local.verify(account, ownerId, localFence, signal2)) throw Error("boot_ownership_lost");
        check();
      };
      vault = new VaultClass({ api: vaultApi, key: vaultKey, organization: route.tenant, codec, assertOwnership, rpcTimeoutMs: timeoutMs });
      checkStartup();
      let session;
      try {
        session = await createGatewaySession({ beforeProvider, onLifecycle, vault, makeSocket: (options) => {
          checkStartup();
          return makeSocket(options);
        }, signal: startupSignal, decodeAppState, accountId: account, expectedSelfJid, connectTimeoutMs: timeoutMs, onReceipt: (receipt) => {
          if (!runner || !ctx) throw Error("receipt_before_runner");
          return runner.receipt(ctx, receipt);
        } });
      } catch (error) {
        if (!isClosedStartupFailure(error)) throw error;
        return { startupFailure: error, close: async () => {
          await closeStore();
        } };
      }
      if (!openStore) return session;
      return { ...session, close: async () => {
        await session.close();
        await closeStore();
      } };
    } });
    started = true;
    const transport = await owner.start();
    if (transport.startupFailure) throw transport.startupFailure;
    ctx = Object.freeze(owner.context({ job: jobId, origin, gatewayOwner: transport.gatewayOwner, queue: binding.queue ?? "invite" }));
    if (onConnected) {
      let connectedTimer;
      try {
        await owner.authorize(ctx);
        await Promise.race([Promise.resolve().then(() => onConnected(ctx)), new Promise((_, reject) => {
          connectedTimer = setTimeout(() => reject(Error("connected_projection_uncertain")), timeoutMs);
        })]);
      } finally {
        clearTimeout(connectedTimer);
      }
    }
    const guardedTransport = { ...transport, send: async (args) => {
      if (beforeSend) await beforeSend();
      if (signal?.aborted) throw Error("job_stop_requested");
      return transport.send({ ...args, signal: signal ? AbortSignal.any([signal, ...args.signal ? [args.signal] : []]) : args.signal });
    } };
    const Runner = RunnerClass ?? (binding.queue === "care" ? CareDemandRunner : ScopedRunner);
    runner = new Runner({ canaryLinkMessageJobId, rpc, transport: guardedTransport, authorize: (c) => {
      if (signal?.aborted) throw Error("job_stop_requested");
      return owner.authorize(c);
    }, store, receiptWaitMs, operationTimeoutMs: timeoutMs });
    return await runner.run(ctx);
  } catch (error) {
    primaryFailure = error;
    throw error;
  } finally {
    cleanupActive = true;
    cleanupDeadline = Math.min(Date.now() + cleanupTimeoutMs, invocationDeadline === void 0 ? Infinity : invocationDeadline - 1e3);
    try {
      beginCleanup({ deadline: cleanupDeadline });
      vault?.beginCleanup({ deadline: cleanupDeadline });
      startupAbort.abort();
      try {
        if (started && !owner.global.released && (owner.global.fence || owner.global.blocked || owner.global.startupPromise)) await owner.close();
      } catch (error) {
        try {
          await closeStore({ preserveLock: true });
        } catch (journalError) {
          error.cleanupCause = journalError;
        }
        throw error;
      }
      await closeStore();
      onLifecycle("journalClosed");
      if (owner?.global?.released) onLifecycle("ownersReleased");
    } catch (cleanupError) {
      startupAbort.abort();
      if (primaryFailure) {
        primaryFailure.cleanupCause = cleanupError;
        throw primaryFailure;
      }
      throw cleanupError;
    }
  }
}

// source/qadma-recipient-dispatch-local-20261118/motor-vault-cancel-local/care-binding.mjs
function createSuccessorCareBinding({ enabled = false, binding, rpc, transport, key: key2 }) {
  if (!enabled) throw Error("successor_disabled");
  if (binding?.organization !== "10000000-0000-0000-0000-000000000002" || binding.account !== DEMO_WHATSAPP_ACCOUNT || !/^[a-f0-9-]{36}$/.test(binding.jobId) || !/^[a-f0-9]{64}$/.test(binding.releaseDigest)) throw Error("server_binding");
  const pinned = Object.freeze({ ...binding });
  const adapters = successorAdapters({ ...pinned, transport, key: key2 });
  const admission = createCanaryAdmissionRpc({ allowedJobId: pinned.jobId, tenant: pinned.organization, rpc });
  const exactRpc = async (name, args, signal) => {
    if (args?.p_job !== pinned.jobId) throw Error("exact_job");
    return adapters.rpc(name, args, signal);
  };
  const runJob = ({ onLifecycle, vaultKey, codec, makeSocket, decodeAppState, openStore, signal, timeoutMs = 5e3, receiptWaitMs = 1e4, cleanupTimeoutMs = 15e3, invocationDeadline }) => runScopedGatewayJob({
    ...adapters,
    beginCleanup: (options) => transport.beginCleanup(options),
    onLifecycle,
    rpc: exactRpc,
    jobId: pinned.jobId,
    binding: { environment: "demo", tenant: pinned.organization, account: pinned.account, senderPhone: "5500000000000", origin: "https://demo.qadma.online", queue: "invite" },
    vaultKey,
    codec,
    makeSocket,
    decodeAppState,
    openStore,
    signal,
    timeoutMs,
    receiptWaitMs,
    cleanupTimeoutMs,
    invocationDeadline
  });
  return Object.freeze({
    admission,
    exactRpc,
    adapters,
    runJob,
    acknowledgeReady: () => adapters.ackReady(Date.now() + 55e3)
  });
}

// source/qadma-link-provider-outcome-local-20261118/runtime/admission-runtime-edge.mjs
import { Buffer as Buffer2 } from "node:buffer";
import { createHash as createHash4, createHmac as createHmac3, randomUUID as randomUUID6, timingSafeEqual as timingSafeEqual2 } from "node:crypto";
var ENDPOINT = "https://qkiiwopkbcslquyfhdec.supabase.co/functions/v1/qadma-demo-runtime-edge/runtime";
var UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
var specs = [];
var add = (operation, sql, types, scope = {}) => specs.push(Object.freeze({ operation, sql, types: Object.freeze(types), scope: Object.freeze(scope) }));
var named = (name, keys, types, scope = {}, schema = "delivery_v2") => add(name, "select " + schema + "." + name + "(" + keys.map((k, i) => k + "=> $" + (i + 1)).join(",") + ") as result", types, scope);
add("runtime_capture_existing", "select delivery_v2.runtime_capture_existing($1::uuid,$2::uuid) as result", ["uuid", "uuid"], { 0: "tenant" });
add("runtime_mark_connected", "select delivery_v2.runtime_mark_connected($1::uuid,$2::text,$3::uuid,$4::bigint,$5::uuid) as result", ["uuid", "text", "uuid", "fence", "uuid"], { 0: "tenant", 1: "account" });
for (const op of ["acquire", "verify", "release"]) add("runtime_" + op + "_account", "select delivery_v2.runtime_" + op + "_account($1::text,$2::uuid" + (op === "acquire" ? "" : ",$3::bigint") + ") as result", op === "acquire" ? ["text", "uuid"] : ["text", "uuid", "fence"], { 0: "account" });
named("runtime_claim_existing", ["p_job", "p_member", "p_invite", "p_request", "p_gateway_owner", "p_owner", "p_fence", "p_scope_kind"], ["uuid", "uuid?", "uuid?", "uuid?", "uuid", "uuid", "fence", "text"]);
named("runtime_begin_dispatch", ["p_job", "p_environment", "p_tenant", "p_owner", "p_fence"], ["uuid", "text", "uuid", "uuid", "fence"], { 1: "environment", 2: "tenant" });
named("runtime_prepare_existing", ["p_job", "p_lease"], ["uuid", "uuid"]);
named("runtime_finish_existing", ["p_job", "p_lease", "p_attempt", "p_status", "p_message"], ["uuid", "uuid", "uuid", "text", "text?"]);
named("runtime_record_receipt", ["p_job", "p_environment", "p_tenant", "p_account", "p_attempt", "p_message", "p_status"], ["uuid", "text", "uuid", "text", "uuid", "text?", "text"], { 1: "environment", 2: "tenant", 3: "account" });
named("runtime_care_demand_transport", ["p_action", "p_org", "p_owner", "p_job", "p_lease", "p_status", "p_transport"], ["text", "uuid", "uuid", "uuid", "uuid?", "text?", "text?"], { 1: "tenant" });
named("authorize_hosted_access_v2", ["p_org", "p_job", "p_nonce"], ["uuid", "uuid", "text"], { 0: "tenant" }, "public");
named("ack_hosted_access_v2", ["p_org", "p_job"], ["uuid", "uuid"], { 0: "tenant" }, "public");
add("runtime_care_gateway_store", "select delivery_v2.runtime_care_gateway_store(operation=>$1::text,organization=>$2::uuid,lease=>$3::uuid,entry=>$4::text,payload=>$5::text) as result", ["text", "uuid", "uuid", "text?", "text?"], { 1: "tenant" });
var RUNTIME_SQL_SPECS = Object.freeze(specs);
function valid(v, type) {
  if (type.endsWith("?") && v === null) return true;
  type = type.replace("?", "");
  return type === "uuid" ? typeof v === "string" && UUID.test(v) : type === "fence" ? Number.isSafeInteger(v) && v > 0 : typeof v === "string" && v.length <= 2097152 && !v.includes("\0");
}
function createEdgeRuntimeSqlBridge({ binding, clientKeyHex, gatewayAnonJwt, fetchImpl = fetch, now = Date.now, uuid: uuid3 = randomUUID6, timeoutMs = 5e3 }) {
  if (!binding || binding.environment !== "demo" || !UUID.test(binding.tenant ?? "") || !/^wa:[0-9]{8,15}$/.test(binding.account ?? "") || !/^[a-f0-9]{64}$/.test(clientKeyHex ?? "") || typeof fetchImpl !== "function" || typeof now !== "function" || typeof uuid3 !== "function" || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 1e4) throw Error("runtime_edge_configuration");
  validateGatewayAnonJwt(gatewayAnonJwt, now());
  const confirmedRejections = /* @__PURE__ */ new WeakSet();
  const scope = Object.freeze({ environment: "demo", tenant: binding.tenant, account: binding.account });
  let pending = 0, uncertain = false, closed = false;
  const query = async (sql, args) => {
    if (closed || uncertain || pending >= 4) throw Error("runtime_edge_unavailable");
    const spec = specs.find((s) => s.sql === sql);
    if (!spec || !Array.isArray(args) || args.length !== spec.types.length || spec.types.some((t, i) => !Object.hasOwn(args, i) || !valid(args[i], t)) || Object.entries(spec.scope).some(([i, k]) => args[i] !== scope[k])) throw Error("runtime_edge_sql_or_scope");
    if (spec.operation === "runtime_care_gateway_store" && (!["acquire", "release", "read", "write", "list"].includes(args[0]) || args[3] !== null && !/^[\w-]{1,100}$/.test(args[3]) || args[4] !== null && !/^[A-Za-z0-9+/]*={0,2}$/.test(args[4]))) throw Error("runtime_edge_vault_scope");
    validateGatewayAnonJwt(gatewayAnonJwt, now());
    const timestamp = Math.floor(now() / 1e3), requestId = uuid3();
    if (!Number.isSafeInteger(timestamp) || timestamp < 1 || !UUID.test(requestId)) throw Error("runtime_edge_identity");
    const body = JSON.stringify({ operation: spec.operation, args });
    if (Buffer2.byteLength(body) > 22e5) throw Error("runtime_edge_body_limit");
    const digest = createHash4("sha256").update(body).digest("hex");
    const signature = createHmac3("sha256", Buffer2.from(clientKeyHex, "hex")).update("qadma-runtime-edge-v1\nPOST\n/runtime\n" + timestamp + "\n" + requestId + "\n" + digest).digest("hex");
    const controller = new AbortController();
    let timer;
    pending++;
    const work = (async () => {
      const response2 = await fetchImpl(ENDPOINT, { method: "POST", redirect: "error", signal: controller.signal, headers: { "content-type": "application/json", authorization: "Bearer " + gatewayAnonJwt, apikey: gatewayAnonJwt, "x-qadma-timestamp": String(timestamp), "x-qadma-request-id": requestId, "x-qadma-signature": signature }, body });
      if (![200, 409].includes(response2.status) || response2.redirected || !response2.body) throw Error("runtime_edge_unconfirmed");
      const reader = response2.body.getReader(), chunks = [];
      let length = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          length += value.byteLength;
          if (length > 3e6) {
            await reader.cancel();
            throw Error("runtime_edge_response_limit");
          }
          chunks.push(Buffer2.from(value));
        }
      } finally {
        reader.releaseLock();
      }
      const r = JSON.parse(Buffer2.concat(chunks).toString("utf8"));
      if (response2.status === 409) {
        const expectedProof = createHmac3("sha256", Buffer2.from(clientKeyHex, "hex")).update("qadma-runtime-rejection-v1\n" + requestId + "\n" + digest + "\n" + spec.operation + "\nadmission_budget").digest();
        if (spec.operation === "runtime_capture_existing" && r && Object.keys(r).sort().join(",") === "ok,operation,proof,rejection,requestDigest,requestId" && r.ok === false && r.operation === spec.operation && r.rejection === "admission_budget" && r.requestId === requestId && r.requestDigest === digest && /^[a-f0-9]{64}$/.test(r.proof ?? "") && timingSafeEqual2(Buffer2.from(r.proof, "hex"), expectedProof)) {
          const rejection = Object.assign(Error("runtime_capture_admission_budget"), { code: "RUNTIME_CAPTURE_REJECTED", reason: "admission_budget", operation: "runtime_capture_existing", operationRolledBack: true, retryable: false });
          confirmedRejections.add(rejection);
          throw rejection;
        }
        throw Error("runtime_edge_unconfirmed");
      }
      if (!r || Object.keys(r).sort().join(",") !== "ok,result" || r.ok !== true) throw Error("runtime_edge_unconfirmed");
      return { rows: [{ result: r.result }] };
    })();
    work.then(() => pending--, (error) => {
      pending--;
      if (!confirmedRejections.has(error)) uncertain = true;
    });
    try {
      return await Promise.race([work, new Promise((_, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          reject(Error());
        }, timeoutMs);
      })]);
    } catch (error) {
      if (confirmedRejections.has(error) && !uncertain) throw error;
      uncertain = true;
      throw Error("runtime_edge_uncertain");
    } finally {
      clearTimeout(timer);
    }
  };
  return Object.freeze({ scope, query, async close() {
    closed = true;
    return { closed: pending === 0 && !uncertain, uncertain: pending > 0 || uncertain };
  } });
}

// source/qadma-link-provider-outcome-local-20261118/runtime/deployment-edge.mjs
import { Buffer as Buffer3 } from "node:buffer";
import { createHmac as createHmac4, timingSafeEqual as timingSafeEqual3, createHash as createHash5 } from "node:crypto";
var ROOT = "https://qkiiwopkbcslquyfhdec.supabase.co";
var names = Object.freeze({ control: "qadma_successor_control", runtime: "qadma_successor_runtime" });
function within(work, deadline) {
  let timer;
  const left = deadline - Date.now();
  const pending = Promise.resolve(work);
  if (left <= 0) {
    void pending.catch(() => {
    });
    return Promise.reject(Error("deadline"));
  }
  return Promise.race([pending, new Promise((_, reject) => {
    timer = setTimeout(() => reject(Error("deadline")), left);
  })]).finally(() => clearTimeout(timer));
}
async function boundedBody(response2, deadline) {
  const reader = response2.body?.getReader();
  let size = 0, chunks = [];
  if (!reader) throw Error("body");
  try {
    for (; ; ) {
      const r = await within(reader.read(), deadline);
      if (r.done) break;
      size += r.value.length;
      if (size > 8e5) throw Error("limit");
      chunks.push(Buffer3.from(r.value));
    }
    return JSON.parse(Buffer3.concat(chunks).toString());
  } finally {
    await within(Promise.resolve().then(() => reader.cancel()), deadline);
  }
}
function validTimeout(n) {
  return Number.isSafeInteger(n) && n >= 1 && n <= 8e3;
}
function fixedRpcTransport({ serverCredential, fetchImpl = fetch, timeoutMs = 5e3 }) {
  if (typeof serverCredential !== "string" || !/^(sb_secret_[A-Za-z0-9_-]+|[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.test(serverCredential) || !validTimeout(timeoutMs)) throw Error("rpc_config");
  let uncertain = false;
  return async (channel, envelope) => {
    if (uncertain || !Object.hasOwn(names, channel)) throw Error("rpc_denied");
    const abort = new AbortController();
    let timer;
    const deadline = Date.now() + timeoutMs;
    const headers = { apikey: serverCredential, "content-type": "application/json" };
    if (!serverCredential.startsWith("sb_secret_")) headers.authorization = `Bearer ${serverCredential}`;
    try {
      return await Promise.race([(async () => {
        const r = await fetchImpl(`${ROOT}/rest/v1/rpc/${names[channel]}`, { method: "POST", redirect: "error", credentials: "omit", signal: abort.signal, headers, body: JSON.stringify(envelope) });
        if (r.status !== 200 || r.redirected) throw Error("rpc_status");
        return boundedBody(r, deadline);
      })(), new Promise((_, reject) => {
        timer = setTimeout(() => {
          abort.abort();
          reject(Error("timeout"));
        }, timeoutMs);
      })]);
    } catch {
      uncertain = true;
      abort.abort();
      throw Error("rpc_uncertain_no_retry");
    } finally {
      clearTimeout(timer);
    }
  };
}
function createDeploymentEdge({ enabled = false, operationId, qrKey, runtimeKey, legacyKeySha, invokeRpc, timeoutMs = 8e3 }) {
  if (!validTimeout(timeoutMs)) throw Error("timeout_config");
  if (enabled && (!Buffer3.isBuffer(qrKey) || !Buffer3.isBuffer(runtimeKey) || qrKey.length !== 32 || runtimeKey.length !== 32 || qrKey.equals(runtimeKey) || [qrKey, runtimeKey].some((k) => createHash5("sha256").update(k).digest("hex") === legacyKeySha))) throw Error("exclusive_keys");
  return async (req) => {
    if (!enabled) return Response.json({ ok: false }, { status: 503 });
    try {
      const path = new URL(req.url).pathname, channel = path === "/qadma-demo-successor-edge/control" ? "control" : path === "/qadma-demo-successor-edge/runtime" ? "runtime" : null;
      if (req.method !== "POST" || !channel || req.headers.has("cookie") || req.headers.has("origin")) throw Error("server_only");
      const deadline = Date.now() + timeoutMs;
      const e = await boundedBody(req, deadline);
      if (Object.keys(e).sort().join(",") !== "nonce,raw,signature,stamp" || typeof e.raw !== "string" || Buffer3.byteLength(e.raw) > 786432 || !Number.isSafeInteger(e.stamp) || Math.abs(Date.now() / 1e3 - e.stamp) > 60 || !/^[a-f0-9-]{36}$/.test(e.nonce) || !/^[a-f0-9]{64}$/.test(e.signature)) throw Error("envelope");
      if (JSON.parse(e.raw).operationId !== operationId) throw Error("scope");
      const domain = channel === "control" ? "qadma-exclusive-qr-sql-v1" : "qadma-successor-runtime-v1";
      const key2 = channel === "control" ? qrKey : runtimeKey;
      const sig = createHmac4("sha256", key2).update(`${domain}
${e.stamp}
${e.nonce}
${e.raw}`).digest();
      if (!timingSafeEqual3(sig, Buffer3.from(e.signature, "hex"))) throw Error("signature");
      return Response.json(await within(invokeRpc(channel, e), deadline), { headers: { "cache-control": "no-store" } });
    } catch {
      return Response.json({ ok: false, uncertain: true }, { status: 409, headers: { "cache-control": "no-store" } });
    }
  };
}

// source/qadma-link-provider-outcome-local-20261118/runtime/edge-entry.mjs
var reply = (status) => Response.json({ ok: false }, { status, headers: { "cache-control": "no-store" } });
async function composeEdge({ enabled = false, allowedChannels = ["control", "runtime"], loadProtectedConfig, fetchImpl = fetch }) {
  if (!enabled) return async () => reply(503);
  if (!Array.isArray(allowedChannels) || !allowedChannels.length || allowedChannels.some((v) => !["control", "runtime"].includes(v))) throw Error("channel_config");
  const c = await loadProtectedConfig();
  return (req) => {
    const u = new URL(req.url);
    const allowed2 = ["/control", "/runtime"];
    const suffix = allowed2.find((s) => u.pathname === "/functions/v1/qadma-demo-successor-edge" + s || u.pathname === "/qadma-demo-successor-edge" + s);
    if (!suffix || u.search) return Promise.resolve(reply(404));
    if (!allowedChannels.includes(suffix.slice(1))) return Promise.resolve(reply(503));
    u.pathname = "/qadma-demo-successor-edge" + suffix;
    const handler = createDeploymentEdge({ ...c, enabled: true, invokeRpc: fixedRpcTransport({ serverCredential: c.serverCredential, fetchImpl }) });
    return handler(new Request(u, req));
  };
}

// source/qadma-recipient-dispatch-local-20261118/motor-vault-cancel-local/operational.mjs
var EDGE_ROOT = "https://qkiiwopkbcslquyfhdec.supabase.co/functions/v1/qadma-demo-successor-edge";
var ORG = "10000000-0000-0000-0000-000000000002";
var ACCOUNT = DEMO_WHATSAPP_ACCOUNT;
var reply2 = (status, body = { ok: false }) => Response.json(body, { status, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" } });
var timeout = (n) => {
  if (!Number.isSafeInteger(n) || n < 1 || n > 6e4) throw Error("timeout");
};
function bounded(work, ms) {
  timeout(ms);
  let t;
  return Promise.race([Promise.resolve(work), new Promise((_, no) => {
    t = setTimeout(() => no(Error("deadline_uncertain")), ms);
  })]).finally(() => clearTimeout(t));
}
async function jsonBody(response2, max, ms) {
  const end = Date.now() + ms, reader = response2.body?.getReader();
  if (!reader) throw Error("body");
  let size = 0, chunks = [];
  try {
    for (; ; ) {
      const r = await bounded(reader.read(), Math.max(1, end - Date.now()));
      if (Date.now() > end) throw Error("deadline");
      if (r.done) break;
      size += r.value.length;
      if (size > max) throw Error("body_limit");
      chunks.push(Buffer.from(r.value));
    }
    return JSON.parse(Buffer.concat(chunks).toString());
  } finally {
    void reader.cancel().catch(() => {
    });
  }
}
function successorHttpTransport({ gatewayAnonJwt, channel = "runtime", fetchImpl = fetch, timeoutMs = 7e3, maxCalls = 128 }) {
  if (!["control", "runtime"].includes(channel)) throw Error("channel");
  if (!Number.isSafeInteger(maxCalls) || maxCalls < 1 || maxCalls > 256) throw Error("call_budget");
  timeout(timeoutMs);
  validateGatewayAnonJwt(gatewayAnonJwt);
  let uncertain = false, calls = 0;
  return async (envelope) => {
    if (uncertain) throw Error("transport_quarantined");
    if (calls >= maxCalls) {
      uncertain = true;
      throw Error("transport_budget_exhausted_review_required");
    }
    calls++;
    validateGatewayAnonJwt(gatewayAnonJwt);
    const abort = new AbortController();
    try {
      return await bounded((async () => {
        const r = await fetchImpl(EDGE_ROOT + "/" + channel, { method: "POST", redirect: "error", credentials: "omit", signal: abort.signal, headers: { apikey: gatewayAnonJwt, authorization: "Bearer " + gatewayAnonJwt, "content-type": "application/json" }, body: JSON.stringify(envelope) });
        if (r.status !== 200 || r.redirected) throw Error("edge_unconfirmed");
        return jsonBody(r, 8e5, timeoutMs);
      })(), timeoutMs);
    } catch {
      uncertain = true;
      abort.abort();
      throw Error("edge_uncertain_no_retry");
    }
  };
}
function legacyAdmissionCapture({ binding, clientKeyHex, gatewayAnonJwt, fetchImpl = fetch }) {
  const bridge = createEdgeRuntimeSqlBridge({ binding: { environment: "demo", tenant: binding.organization, account: binding.account }, clientKeyHex, gatewayAnonJwt, fetchImpl });
  const call = async (name, args) => {
    const spec = RUNTIME_SQL_SPECS.find((x) => x.operation === name);
    if (!spec) throw Error("unsupported");
    return (await bridge.query(spec.sql, args)).rows[0].result;
  };
  return Object.freeze({ admission: async (name, args) => {
    if (!["authorize_hosted_access_v2", "ack_hosted_access_v2"].includes(name) || args?.p_org !== binding.organization || args?.p_job !== binding.jobId) throw Error("admission_scope");
    const data = await call(name, name === "authorize_hosted_access_v2" ? [args.p_org, args.p_job, args.p_nonce] : [args.p_org, args.p_job]);
    return { error: null, data };
  }, captureExact: (job) => {
    if (job !== binding.jobId) throw Error("capture_scope");
    return call("runtime_capture_existing", [binding.organization, job]);
  } });
}
function createCareEndpoint({ enabled = false, scope, care, dispatchSecret, admission, captureExact, loadProvider, openStore, vaultKey, executionMs = 45e3, drainMs = 15e3, receiptWaitMs = 1e4 }) {
  timeout(executionMs);
  timeout(drainMs);
  let attempted = false, closing = false, uncertain = false, pending = null, controller;
  if (enabled && (scope?.organization !== ORG || scope.account !== ACCOUNT || !isDurableJournalFactory(openStore, scope))) throw Error("durable_successor_journal_required");
  const authenticate = enabled ? createDispatchAuthenticator(dispatchSecret) : null;
  const dispatch = async (req, { deadline } = {}) => {
    const u = new URL(req.url);
    if (u.pathname === "/health" && req.method === "GET") return reply2(200, { ok: true, dispatchEnabled: enabled, whatsappReady: false });
    if (u.pathname !== "/internal/delivery/dispatch" || u.search) return reply2(404);
    if (req.method !== "POST") return reply2(405);
    if (!enabled || closing) return reply2(503);
    if (req.headers.has("origin") || req.headers.has("cookie")) return reply2(403);
    const auth = authenticate(req.headers.get("authorization"));
    if (!auth) return reply2(401);
    if (auth.organizationId !== ORG || auth.jobId !== scope.jobId) return reply2(403);
    if (req.headers.get("content-type") !== "application/json") return reply2(415);
    let body;
    try {
      body = await jsonBody(req, 4096, 3e3);
    } catch {
      return reply2(400);
    }
    if (!body || Object.keys(body).sort().join(",") !== "jobId,organizationId" || body.jobId !== scope.jobId || body.organizationId !== ORG) return reply2(403);
    {
      try {
        dispatchBudget(deadline);
        if (deadline - Date.now() < executionMs + drainMs + 1e3) throw Error("insufficient_drain_budget");
      } catch {
        return reply2(503, { ok: false, error: "invocation_budget_unverified" });
      }
    }
    if (attempted) return reply2(409, { ok: false, reviewRequired: true });
    attempted = true;
    controller = new AbortController();
    const aborted = () => controller.abort();
    req.signal.addEventListener("abort", aborted, { once: true });
    if (req.signal.aborted) controller.abort();
    const check = () => {
      if (controller.signal.aborted) throw Error("aborted");
    };
    const diagnostic = providerOutcome();
    const lifecycleOutcome = { socketCreated: false, socketClosed: false, vaultFlushed: false, journalClosed: false, ownersReleased: false };
    const onLifecycle = (e) => {
      if (Object.hasOwn(lifecycleOutcome, e)) lifecycleOutcome[e] = true;
    };
    const checkOutcome = () => {
      const d = diagnostic.snapshot();
      if (d.serverRejected || d.conflictingOutcomes) throw Error("provider_outcome_conflict");
    };
    pending = (async () => {
      check();
      const a = await admission("authorize_hosted_access_v2", { p_org: ORG, p_job: scope.jobId, p_nonce: auth.nonce });
      if (a?.error !== null || a?.data?.authorized !== true || a.data.organizationId !== ORG || a.data.jobId !== scope.jobId || a.data.queue !== "invite" || a.data.busy || a.data.uncertain || a.data.terminal) throw Error("admission_denied");
      check();
      if (await captureExact(scope.jobId) !== scope.jobId) throw Error("capture_denied");
      check();
      const provider = await loadProvider();
      check();
      const result = await care.runJob({ onLifecycle, vaultKey, codec: provider.codec, makeSocket: (options) => diagnostic.wrap(provider.makeSocket(options)), decodeAppState: provider.decodeAppState, openStore, signal: controller.signal, timeoutMs: 5e3, receiptWaitMs, cleanupTimeoutMs: drainMs, invocationDeadline: deadline });
      if (result?.state !== "delivered") throw Error("delivery_unconfirmed");
      checkOutcome();
      const ack = await admission("ack_hosted_access_v2", { p_org: ORG, p_job: scope.jobId });
      if (ack?.error !== null || ack.data !== null) throw Error("ack_uncertain");
      checkOutcome();
      return { ok: true, outcome: result.state, deliveryConfirmed: result.state === "delivered" };
    })();
    try {
      const result = await bounded(pending, executionMs);
      checkOutcome();
      return reply2(200, { ...result, providerOutcome: diagnostic.snapshot(), lifecycleOutcome });
    } catch (error) {
      uncertain = true;
      controller.abort();
      const left = deadline === void 0 ? drainMs : Math.max(0, Math.min(drainMs, deadline - Date.now() - 1e3));
      if (left > 0) {
        try {
          await bounded(pending.then(() => void 0, () => void 0), left);
        } catch {
        }
      }
      return reply2(409, { ok: false, reviewRequired: true, retryAllowed: false, failureDiagnostic: safeFailure(error), providerOutcome: diagnostic.snapshot(), lifecycleOutcome });
    } finally {
      diagnostic.dispose();
      req.signal.removeEventListener("abort", aborted);
    }
  };
  return Object.freeze({ handler: dispatch, async shutdown() {
    closing = true;
    controller?.abort();
    try {
      if (pending) await bounded(pending, drainMs);
    } catch {
      uncertain = true;
    }
    return { closed: !uncertain, uncertain };
  } });
}

// source/qadma-recipient-dispatch-local-20261118/motor-coordination-fix-local/serial-runtime.mjs
function serialRuntime({ timeoutMs = 7e3, maxPending = 128 } = {}) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 1e4 || !Number.isSafeInteger(maxPending) || maxPending < 1 || maxPending > 128) throw Error("lane_config");
  let tail = Promise.resolve(), quarantined = false, pending = 0;
  return (task, { signal } = {}) => {
    if (quarantined) return Promise.reject(Error("transport_quarantined"));
    if (signal?.aborted) return Promise.reject(Error("operation_aborted"));
    if (pending >= maxPending) return Promise.reject(Error("transport_queue_limit"));
    pending++;
    let started = false, settled = false, timer, onAbort;
    const controller = new AbortController();
    const cancelled = new Promise((_, reject) => {
      onAbort = () => {
        if (settled) return;
        if (started) quarantined = true;
        controller.abort();
        reject(Error(started ? "runtime_uncertain_no_retry" : "runtime_queue_cancelled"));
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      timer = setTimeout(onAbort, timeoutMs);
    });
    const work = tail.then(async () => {
      if (controller.signal.aborted) throw Error("runtime_queue_cancelled");
      if (quarantined) throw Error("transport_quarantined");
      started = true;
      try {
        const result = await task(controller.signal);
        if (controller.signal.aborted) throw Error("runtime_uncertain_no_retry");
        return result;
      } catch (e) {
        quarantined = true;
        throw e;
      }
    });
    tail = work.catch(() => {
    });
    return Promise.race([work, cancelled]).finally(() => {
      settled = true;
      pending--;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    });
  };
}

// source/qadma-district-delivery-local-20261120/cleanup-handoff-local/cleanup-transport.mjs
function createJobTransport({ binding, gatewayAnonJwt, fetchImpl = fetch, timeoutMs = 7e3, cleanupMs = 2e4, maxCleanupCalls = 24, now = () => Date.now() }) {
  if (!binding || !Number.isSafeInteger(cleanupMs) || cleanupMs < 1 || cleanupMs > 3e4 || !Number.isSafeInteger(maxCleanupCalls) || maxCleanupCalls < 1 || maxCleanupCalls > 32) throw Error("cleanup_config");
  const lane = serialRuntime({ timeoutMs });
  let activeSignal;
  const cancellableFetch = (url, options) => fetchImpl(url, { ...options, signal: AbortSignal.any([options.signal, activeSignal].filter(Boolean)) });
  const normal = successorHttpTransport({ gatewayAnonJwt, fetchImpl: cancellableFetch, timeoutMs });
  const state = { global: null, local: null, lease: null };
  const journals2 = /* @__PURE__ */ new Set();
  let closing = false, until = 0, count = 0, cleanupFailed = false;
  const parse = (e) => {
    const j = JSON.parse(e.raw), a = j.args;
    if (j.operationId !== binding.operationId || a?.job !== binding.jobId || a.account !== binding.account || a.namespace !== binding.namespace || a.generation !== binding.generation || a.releaseDigest !== binding.releaseDigest) throw Error("cleanup_scope");
    return j;
  };
  const both = (a) => state.global && state.local && a.owner === state.global.owner && a.owner === state.local.owner && a.globalFence === state.global.fence && a.localFence === state.local.fence;
  const permitted = (j) => {
    const a = j.args;
    if (j.operation === "verify" || j.operation === "release") {
      const s = state[a.side];
      return s && a.owner === s.owner && a.fence === s.fence;
    }
    if (j.operation === "route" || j.operation === "owner_guard") return both(a) && a.environment === "demo" && a.tenant === binding.organization && a.version === "v2";
    if (j.operation === "vault") return both(a) && state.lease && a.lease === state.lease && (["read", "write"].includes(a.operation) ? a.entry === "auth" : a.operation === "release");
    if (j.operation === "rpc") return both(a) && state.lease && a.lease === state.lease && ["finish_existing", "record_receipt"].includes(a.name) && a.params?.p_job === binding.jobId;
    if (j.operation === "journal") return both(a) && journals2.has(a.recordId) && (a.mode === "read" || a.mode === "write" && Number.isSafeInteger(a.expected) && a.expected > 0 && ["dispatching", "delivered"].includes(a.phase));
    return false;
  };
  const execute = async (envelope) => {
    const j = parse(envelope), a = j.args;
    if (closing) {
      if (cleanupFailed) throw Error("transport_quarantined");
      if (now() >= until || ++count > maxCleanupCalls || !permitted(j)) throw Error("cleanup_only_denied");
      const finish = successorHttpTransport({ gatewayAnonJwt, fetchImpl: cancellableFetch, timeoutMs: Math.min(timeoutMs, until - now()), maxCalls: 1 });
      try {
        const result2 = await finish(envelope);
        if (now() >= until) throw Error("cleanup_deadline");
        return result2;
      } catch (e) {
        cleanupFailed = true;
        throw e;
      }
    }
    const result = await normal(envelope);
    if (j.operation === "acquire" && ["global", "local"].includes(a.side) && Number.isSafeInteger(result) && result > 0) state[a.side] = { owner: a.owner, fence: result };
    if (j.operation === "vault" && a.operation === "acquire" && result?.acquired === true && both(a)) state.lease = a.lease;
    if (j.operation === "journal" && both(a) && Number.isSafeInteger(result?.revision) && result.revision > 0 && typeof a.recordId === "string") journals2.add(a.recordId);
    return result;
  };
  const transport = (envelope, { signal } = {}) => {
    const requestedCleanup = closing;
    return lane(async (laneSignal) => {
      if (requestedCleanup !== closing && (!closing || !permitted(parse(envelope)))) throw Error("runtime_mode_changed");
      activeSignal = laneSignal;
      try {
        return await execute(envelope);
      } finally {
        activeSignal = void 0;
      }
    }, { signal });
  };
  transport.beginCleanup = ({ deadline } = {}) => {
    if (!closing) {
      const current = now();
      if (deadline !== void 0 && (!Number.isSafeInteger(deadline) || deadline <= current)) throw Error("cleanup_deadline");
      closing = true;
      until = Math.min(current + cleanupMs, deadline ?? Infinity);
    }
    return Object.freeze({ cleanupOnly: true });
  };
  return transport;
}

// source/qadma-recipient-dispatch-local-20261118/recipient-resolution-local/recipient-dispatch.mjs
var ORG2 = "10000000-0000-0000-0000-000000000002";
var ACCOUNT2 = DEMO_WHATSAPP_ACCOUNT;
var UUID2 = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
var response = (status, error) => Response.json({ ok: false, error }, { status, headers: { "cache-control": "no-store" } });
function bindingOf(record, auth, releaseDigest, now) {
  if (record?.authorized !== true || record.organization !== ORG2 || record.account !== ACCOUNT2 || record.jobId !== auth.jobId || record.releaseDigest !== releaseDigest || !UUID2.test(record.operationId ?? "") || !UUID2.test(record.actor ?? "") || !UUID2.test(record.session ?? "") || record.namespace !== "qr/" + record.operationId || !Number.isSafeInteger(record.generation) || record.generation < 1 || !Number.isSafeInteger(record.expiresAt) || record.expiresAt <= now || record.expiresAt > now + 3e5 || !["link", "code"].includes(record.kind)) throw Error("server_binding_denied");
  return Object.freeze(Object.fromEntries(["organization", "account", "jobId", "operationId", "actor", "session", "namespace", "generation", "releaseDigest"].map((k) => [k, record[k]])));
}
function createRecipientDispatch({ enabled = false, dispatchSecret, releaseDigest, resolveAuthorizedJob, endpointFactory, now = () => Date.now(), resolveMs = 8e3 } = {}) {
  if (!Number.isSafeInteger(resolveMs) || resolveMs < 1 || resolveMs > 1e4) throw Error("resolve_timeout");
  if (enabled && (!/^[a-f0-9]{64}$/.test(releaseDigest ?? "") || typeof resolveAuthorizedJob !== "function" || typeof endpointFactory !== "function")) throw Error("composition_required");
  const authenticate = enabled ? createDispatchAuthenticator(dispatchSecret, { now }) : null;
  let busy = false, quarantined = false, closing = false, activeController;
  const seen = /* @__PURE__ */ new Set();
  return Object.freeze({ async handler(req, { deadline, preparationDeadline } = {}) {
    const u = new URL(req.url);
    if (u.pathname !== "/internal/delivery/dispatch" || u.search) return response(404, "route");
    if (req.method !== "POST") return response(405, "method");
    if (!enabled || closing) return response(503, "disabled");
    if (req.headers.has("origin") || req.headers.has("cookie")) return response(403, "browser_denied");
    const auth = authenticate(req.headers.get("authorization"));
    if (!auth || auth.organizationId !== ORG2) return response(403, "authentication");
    if (req.headers.get("content-type") !== "application/json") return response(415, "content_type");
    if (busy || quarantined || seen.size >= 1024 || seen.has(auth.jobId)) return response(409, "review_required");
    try {
      dispatchBudget(deadline, now());
      preparationDeadline = Math.min(preparationDeadline ?? now() + resolveMs, deadline - 61e3);
      if (!Number.isSafeInteger(preparationDeadline) || preparationDeadline <= now()) throw Error("preparation_deadline");
    } catch {
      return response(503, "deadline");
    }
    busy = true;
    const controller = new AbortController();
    activeController = controller;
    const abort = () => controller.abort();
    req.signal.addEventListener("abort", abort, { once: true });
    if (req.signal.aborted) abort();
    const check = () => {
      if (controller.signal.aborted || closing) throw Error("aborted");
    };
    let timer, endpoint, entered = false, result;
    try {
      const prepared = await Promise.race([
        (async () => {
          check();
          const reader = req.body?.getReader();
          if (!reader) throw Error("body");
          let bytes = 0, parts = [];
          try {
            for (; ; ) {
              check();
              const r = await reader.read();
              check();
              if (r.done) break;
              bytes += r.value.length;
              if (bytes > 4096) throw Error("body");
              parts.push(Buffer.from(r.value));
            }
          } finally {
            void reader.cancel().catch(() => {
            });
          }
          const body = JSON.parse(Buffer.concat(parts).toString());
          if (!body || Object.keys(body).sort().join(",") !== "jobId,organizationId" || body.jobId !== auth.jobId || body.organizationId !== ORG2) throw Error("body_scope");
          const record = await resolveAuthorizedJob(Object.freeze({ ...auth, releaseDigest }), { signal: controller.signal });
          check();
          const binding = bindingOf(record, auth, releaseDigest, now());
          dispatchBudget(deadline, now());
          return { body, binding };
        })(),
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(Error("resolution_timeout"));
          }, Math.max(1, Math.min(resolveMs, preparationDeadline - now())));
        })
      ]);
      clearTimeout(timer);
      check();
      if (now() >= preparationDeadline) throw Error("preparation_deadline");
      endpoint = endpointFactory(prepared.binding);
      if (!endpoint || typeof endpoint.handler !== "function" || typeof endpoint.shutdown !== "function" || typeof endpoint.then === "function") throw Error("endpoint_contract");
      check();
      seen.add(auth.jobId);
      entered = true;
      const request = new Request(req.url, { method: "POST", headers: req.headers, body: JSON.stringify(prepared.body), signal: controller.signal });
      result = await endpoint.handler(request, { deadline });
      if (result.status !== 200) quarantined = true;
    } catch {
      if (entered) quarantined = true;
      result = response(entered ? 409 : 503, entered ? "review_required" : "preparation_denied");
    } finally {
      clearTimeout(timer);
      controller.abort();
      req.signal.removeEventListener("abort", abort);
      if (endpoint) {
        let drainTimer;
        try {
          const state = await Promise.race([endpoint.shutdown(), new Promise((_, reject) => {
            drainTimer = setTimeout(() => reject(Error("drain_timeout")), Math.max(1, Math.min(5e3, deadline - now() - 1e3)));
          })]);
          if (state?.closed !== true || state?.uncertain !== false) quarantined = true;
        } catch {
          quarantined = true;
        } finally {
          clearTimeout(drainTimer);
        }
      }
      busy = false;
      activeController = void 0;
    }
    return quarantined ? result?.status === 409 ? result : response(409, "review_required") : result;
  }, shutdown() {
    closing = true;
    activeController?.abort();
    return { closed: !busy && !quarantined, uncertain: busy || quarantined };
  } });
}

// source/qadma-recipient-dispatch-local-20261118/recipient-resolver.mjs
import { createHmac as createHmac5, randomUUID as randomUUID7 } from "node:crypto";
function createRecipientResolver({ operationId, runtimeKey, transport, now = () => Date.now() }) {
  if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(operationId ?? "") || !Buffer.isBuffer(runtimeKey) || runtimeKey.length !== 32 || typeof transport !== "function") throw Error("resolver_config");
  const key2 = Buffer.from(runtimeKey);
  return async ({ organizationId, jobId, releaseDigest, nonce: dispatchNonce }, { signal }) => {
    if (signal.aborted) throw Error("aborted");
    const stamp = Math.floor(now() / 1e3), nonce = randomUUID7();
    const raw = JSON.stringify({ operation: "resolve_recipient", operationId, args: { organizationId, job: jobId, releaseDigest, dispatchNonce } });
    const signature = createHmac5("sha256", key2).update(`qadma-successor-runtime-v1
${stamp}
${nonce}
${raw}`).digest("hex");
    const result = await transport({ raw, stamp, nonce, signature });
    if (signal.aborted) throw Error("aborted");
    return result;
  };
}

// source/qadma-recipient-dispatch-local-20261118/recipient-invocations.mjs
function recipientInvocations(makeInvocation, { drainMs = 6e3 } = {}) {
  if (typeof makeInvocation !== "function" || !Number.isSafeInteger(drainMs) || drainMs < 1 || drainMs > 15e3) throw Error("invocation_contract");
  let closing = false, active, uncertain = false, shutdownPromise;
  const denied = () => Response.json({ ok: false, error: "review_required" }, { status: 409, headers: { "cache-control": "no-store" } });
  return Object.freeze({ async handler(request, options) {
    if (closing || active) return denied();
    const item = { router: null, done: null };
    active = item;
    item.done = Promise.resolve().then(async () => {
      try {
        item.router = makeInvocation();
        if (closing) {
          item.router.shutdown();
          return denied();
        }
        const response2 = await item.router.handler(request, options);
        const state = await item.router.shutdown();
        if (state?.closed !== true || state?.uncertain !== false) uncertain = true;
        return response2;
      } catch {
        uncertain = true;
        return denied();
      } finally {
        if (active === item) active = void 0;
      }
    });
    return item.done;
  }, shutdown() {
    if (shutdownPromise) return shutdownPromise;
    closing = true;
    active?.router?.shutdown();
    shutdownPromise = (async () => {
      let timer, timedOut = false;
      try {
        if (active) await Promise.race([active.done, new Promise((resolve) => {
          timer = setTimeout(() => {
            timedOut = true;
            resolve();
          }, drainMs);
        })]);
      } finally {
        clearTimeout(timer);
      }
      return { closed: !active && !uncertain && !timedOut, uncertain: !!active || uncertain || timedOut };
    })();
    return shutdownPromise;
  } });
}

// source/qadma-recipient-dispatch-local-20261118/motor-drain-local/compose-recipient-care.mjs
async function composeRecipientCare({ enabled = false, loadProtectedConfig, loadProvider, fetchImpl = fetch }) {
  if (!enabled) return createRecipientDispatch();
  const c = await loadProtectedConfig();
  if (c.serverCredential || c.qrKey || c.binding) throw Error("recipient_configuration_boundary");
  return recipientInvocations(() => {
    const resolveAuthorizedJob = createRecipientResolver({
      operationId: c.operationId,
      runtimeKey: c.runtimeKey,
      transport: successorHttpTransport({ gatewayAnonJwt: c.gatewayAnonJwt, fetchImpl })
    });
    return createRecipientDispatch({
      enabled: true,
      dispatchSecret: c.dispatchSecret,
      releaseDigest: c.releaseDigest,
      resolveAuthorizedJob,
      endpointFactory: (binding) => {
        const legacy = legacyAdmissionCapture({ binding, clientKeyHex: c.legacyRuntimeClientKeyHex, gatewayAnonJwt: c.gatewayAnonJwt, fetchImpl });
        const transport = createJobTransport({ binding, gatewayAnonJwt: c.gatewayAnonJwt, fetchImpl });
        const care = createSuccessorCareBinding({ enabled: true, binding, rpc: legacy.admission, transport, key: c.runtimeKey });
        const openStore = dbJournalFactory({ binding, key: c.journalKey ?? c.vaultKey, adapters: care.adapters });
        return createCareEndpoint({ enabled: true, scope: binding, care, ...legacy, dispatchSecret: c.dispatchSecret, loadProvider, openStore, vaultKey: c.vaultKey });
      }
    });
  });
}

// source/qadma-recipient-dispatch-local-20261118/motor-vault-cancel-local/recipient-service.mjs
var reply3 = (status, error) => Response.json({ ok: false, error }, { status, headers: { "cache-control": "no-store" } });
function createRecipientService({ enabled = false, release = "recipient-inert", loadProtectedConfig, loadProvider, fetchImpl, compose = composeRecipientCare, configMs = 3e3 } = {}) {
  if (!Number.isSafeInteger(configMs) || configMs < 1 || configMs > 5e3) throw Error("config_timeout");
  let composition, closing = false, closed;
  const get = () => composition ??= (async () => {
    const c = await compose({ enabled: true, loadProtectedConfig, loadProvider, fetchImpl });
    if (closing) await c.shutdown();
    return c;
  })();
  return Object.freeze({ async handler(req, { deadline } = {}) {
    let preparationDeadline;
    const url = new URL(req.url);
    if (url.pathname === "/health" && !url.search && req.method === "GET") return Response.json({ ok: true, release, dispatchEnabled: enabled, qrEnabled: false, controlEnabled: false, whatsappReady: false }, { headers: { "cache-control": "no-store" } });
    if (url.pathname !== "/internal/delivery/dispatch" || url.search) return reply3(404, "route_not_found");
    if (req.method !== "POST") return reply3(405, "method_not_allowed");
    if (!enabled || closing) return reply3(503, "dispatch_disabled");
    if (req.headers.has("origin") || req.headers.has("cookie") || !req.headers.has("authorization")) return reply3(403, "private_request_denied");
    try {
      preparationDeadline = preparationBudget(deadline);
    } catch {
      return reply3(503, "invocation_budget_unverified");
    }
    let timer, abort;
    try {
      if (req.signal.aborted) throw Error();
      const c = await Promise.race([get(), new Promise((_, reject) => {
        abort = () => reject(Error("aborted"));
        req.signal.addEventListener("abort", abort, { once: true });
        timer = setTimeout(() => reject(Error("config_deadline")), Math.max(1, Math.min(configMs, preparationDeadline - Date.now())));
      })]);
      if (closing || req.signal.aborted) throw Error();
      if (Date.now() >= preparationDeadline) throw Error("preparation_deadline");
      dispatchBudget(deadline);
      return await c.handler(req, { deadline, preparationDeadline });
    } catch {
      return reply3(503, "preparation_denied");
    } finally {
      clearTimeout(timer);
      if (abort) req.signal.removeEventListener("abort", abort);
    }
  }, shutdown() {
    if (closed) return closed;
    closing = true;
    closed = (async () => {
      if (!composition) return { closed: true, uncertain: false };
      let timer;
      try {
        return await Promise.race([composition.then((c) => c.shutdown()), new Promise((r) => {
          timer = setTimeout(() => r({ closed: false, uncertain: true }), 7e3);
        })]);
      } catch {
        return { closed: false, uncertain: true };
      } finally {
        clearTimeout(timer);
      }
    })();
    return closed;
  } });
}

// source/qadma-recipient-dispatch-local-20261118/motor-coordination-fix-local/session-repair.mjs
async function repairRetainedSession({ binding, repairId, rpc, key: key2, codec, makeSocket, decodeAppState, signal, timeoutMs = 5e3 }) {
  if (!binding || binding.organization !== "10000000-0000-0000-0000-000000000002" || binding.account !== DEMO_WHATSAPP_ACCOUNT || binding.namespace !== "qr/" + binding.operationId || !Number.isSafeInteger(binding.generation) || binding.generation < 1 || !Buffer.isBuffer(key2) || key2.length !== 32 || typeof rpc !== "function" || typeof makeSocket !== "function" || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 1e4) throw Error("repair_config");
  let revision, loaded, connected = false, session, finished = false;
  const life = /* @__PURE__ */ new Set();
  const check = () => {
    if (signal?.aborted) throw Error("repair_aborted");
  };
  let rpcUncertain = false;
  const invoke = async (mode, expected = null, ciphertext = null) => {
    if (rpcUncertain) throw Error("repair_rpc_quarantined");
    check();
    let timer;
    const abort = new AbortController(), stop = () => abort.abort();
    signal?.addEventListener("abort", stop, { once: true });
    try {
      const result = await Promise.race([rpc({ repairId, mode, expected, ciphertext }, { signal: abort.signal }), new Promise((_, reject) => {
        timer = setTimeout(() => {
          abort.abort();
          reject(Error("repair_rpc_uncertain"));
        }, timeoutMs);
      })]);
      check();
      if (abort.signal.aborted) throw Error("repair_rpc_uncertain");
      return result;
    } catch (e) {
      rpcUncertain = true;
      abort.abort();
      throw e;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", stop);
    }
  };
  class RepairVault extends ScopedVault {
    aad(n) {
      return Buffer.from(`qadma-successor-v1:${binding.organization}:${binding.namespace}:${binding.generation}:${this.name(n)}`);
    }
    async read(n) {
      loaded = await super.read(n);
      return loaded;
    }
  }
  const vault = new RepairVault({ organization: binding.organization, key: key2, codec, rpcTimeoutMs: timeoutMs, assertOwnership: async () => {
    check();
  }, api: async ({ operation, entry, payload }) => {
    if (operation === "acquire") {
      check();
      if (revision !== void 0) throw Error("repair_no_renewal");
      const claim = await invoke("claim");
      if (claim.claimed !== true || claim.sendAllowed !== false) throw Error("repair_claim_denied");
      const r = await invoke("read");
      revision = r.revision;
      if (!Number.isSafeInteger(revision) || revision !== 0) throw Error("repair_already_started");
      return { acquired: true };
    }
    if (operation === "read") {
      check();
      if (entry !== "auth") throw Error("repair_auth_only");
      const r = await invoke("read");
      if (r.revision !== revision) throw Error("repair_revision_changed");
      return r.ciphertext;
    }
    if (operation === "write") {
      if (entry !== "auth") throw Error("repair_auth_only");
      const r = await invoke("write", revision, payload);
      if (r.ok !== true || r.revision !== revision + 1) throw Error("repair_write_uncertain");
      revision = r.revision;
      return { ok: true };
    }
    if (operation === "release") return { ok: true };
    throw Error("repair_operation");
  } });
  try {
    check();
    session = await createGatewaySession({ vault, codec, decodeAppState, signal, accountId: binding.account, expectedSelfJid: binding.account.slice(3) + "@s.whatsapp.net", connectTimeoutMs: timeoutMs, onLifecycle: (e) => life.add(e), onReceipt: () => {
      throw Error("repair_receipt_forbidden");
    }, makeSocket: (opts) => {
      check();
      const socket = makeSocket(opts);
      socket.sendMessage = async () => {
        throw Error("repair_send_forbidden");
      };
      return socket;
    } });
    connected = true;
    check();
    vault.beginCleanup({ deadline: Date.now() + Math.min(15e3, timeoutMs * 2) });
    await vault.write("auth", loaded);
    await session.close();
    check();
    if (!connected || !life.has("socketClosed") || !life.has("vaultFlushed") || !Number.isSafeInteger(revision) || revision < 1) throw Error("repair_closure_unconfirmed");
    const r = await invoke("finish", revision);
    if (r.ok !== true || r.sendAllowed !== false) throw Error("repair_finish_uncertain");
    finished = true;
    return { verified: true, socketClosed: true, persisted: true, sendAllowed: false };
  } finally {
    if (session && !finished) try {
      await session.close();
    } catch {
    }
    key2 = void 0;
    loaded = void 0;
  }
}
export {
  DualFenceOwner,
  FencedRemoteStore,
  ScopedRunner,
  ScopedVault,
  composeEdge,
  createCareEndpoint,
  createGatewaySession,
  createJobTransport,
  createRecipientService,
  dbJournalFactory,
  fixedRpcTransport,
  repairRetainedSession,
  runScopedGatewayJob,
  safeFailure,
  signDispatch,
  successorAdapters,
  successorHttpTransport
};
