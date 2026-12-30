import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { StateStore } from "../src/gateway/state.mjs";
import { AdmissionQueue } from "../src/gateway/admission-queue.mjs";
import { AccountPool } from "../src/gateway/pool.mjs";
import { fixture } from "./gateway-fixture.mjs";
import { storeFor } from "./helpers/gateway-foundation-helpers.mjs";
import {
  contFrame,
  delay,
  gateControl,
  responseFrame,
  sendChat,
  setupPrefixCacheFixture,
  turnFromFrames,
} from "./helpers/prefix-cache-helpers.mjs";
import { makeFakeTurn, makeMusicResponseFrame, makeValidMp3Bytes, setupMediaGateway } from "./helpers/native-media-helpers.mjs";

const chat = { model: "gemini-neon", messages: [{ role: "user", content: "Synthetic allowlist check" }] };
const account = (id) => ({ id, label: id, enabled: true, status: "ready", refreshToken: `synthetic-${id}` });
const patchKey = (f, body, id = f.key.id) => f.admin(`keys/${id}`, { method: "PATCH", body });
const allow = async (f, allowedAccountIds) => assert.equal((await patchKey(f, { allowedAccountIds })).status, 200);
const mcp = async (f, name, args = {}, headers = {}) =>
  (await (await f.api("/mcp", {
    method: "POST",
    headers,
    body: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } },
  })).json()).result;

async function setup(t, options) {
  const f = await fixture(options);
  t.after(f.close);
  // The background sweep looks up credentials for accounts of earlier chats; it is not request routing.
  f.store.updateSettings({ autoDeleteConversations: false });
  // Every account credential lookup, so a spill is visible even when it fails.
  const used = [];
  const original = f.app.accounts.getValidAccessToken.bind(f.app.accounts);
  f.app.accounts.getValidAccessToken = (id, ...rest) => { used.push(id); return original(id, ...rest); };
  return Object.assign(f, { used });
}

test("store validates, persists and reports the list; keys without the field stay unrestricted", (t) => {
  const s = storeFor(t);
  s.data.accounts.push(account("acc-0"), account("acc-1"));
  const legacy = s.createKey("legacy");
  delete s.data.keys[0].allowedAccountIds;
  const limited = s.createKey("limited", { allowedAccountIds: ["acc-1"] });
  const denied = s.createKey("denied", { allowedAccountIds: [] });
  assert.equal(legacy.allowedAccountIds, null);
  assert.deepEqual(limited.allowedAccountIds, ["acc-1"]);

  const r = new StateStore({ directory: s.directory, adminPassword: "fixture-password-not-real" });
  assert.deepEqual(r.listKeys().map((k) => k.allowedAccountIds), [null, ["acc-1"], []]);
  assert.equal(r.allowedAccountIdsForOwner(legacy.id), null);
  assert.deepEqual(r.allowedAccountIdsForOwner(limited.id), ["acc-1"]);
  assert.deepEqual(r.allowedAccountIdsForOwner(denied.id), []);
  for (const owner of ["admin-playground", "admin-account-test", "api"]) assert.equal(r.allowedAccountIdsForOwner(owner), null);
  assert.deepEqual(r.allowedAccountIdsForOwner("key_missing"), []);

  const saved = fs.readFileSync(r.file, "utf8");
  for (const value of ["acc-0", {}, false, 0, "", [1], ["../x"], ["acc-0", "acc-0"]]) {
    assert.throws(() => r.createKey("bad", { allowedAccountIds: value }), { code: "INVALID_ROUTING_ACCOUNT_IDS", status: 400 });
    assert.throws(() => r.updateKey(limited.id, { allowedAccountIds: value }), { code: "INVALID_ROUTING_ACCOUNT_IDS", status: 400 });
  }
  assert.throws(() => r.createKey("bad", { allowedAccountIds: ["acc-9"] }), { code: "UNKNOWN_ACCOUNT_IDS", status: 400 });
  assert.throws(() => r.updateKey(limited.id, { label: "changed", allowedAccountIds: ["acc-1", "acc-9"] }), { code: "UNKNOWN_ACCOUNT_IDS", status: 400 });
  assert.equal(r.listKeys()[1].label, "limited");
  assert.equal(fs.readFileSync(r.file, "utf8"), saved);

  r.revokeKey(limited.id);
  assert.deepEqual(r.allowedAccountIdsForOwner(limited.id), ["acc-1"]);
  assert.throws(() => r.updateKey(limited.id, { label: "x" }), { code: "KEY_NOT_FOUND", status: 404 });
});

test("a malformed stored list fails closed at load instead of becoming unrestricted", (t) => {
  const s = storeFor(t);
  s.data.accounts.push(account("acc-0"));
  s.createKey("limited", { allowedAccountIds: ["acc-0"] });
  const good = JSON.parse(fs.readFileSync(s.file, "utf8"));
  for (const value of ["acc-0", {}, false, 0, "", [null], ["acc-0", "acc-0"]]) {
    good.keys[0].allowedAccountIds = value;
    fs.writeFileSync(s.file, JSON.stringify(good), { mode: 0o600 });
    assert.throws(() => s.reload(), { code: "INVALID_STATE", status: 503 });
    assert.throws(() => new StateStore({ directory: s.directory }), { code: "INVALID_STATE" });
  }
  assert.deepEqual(s.listKeys()[0].allowedAccountIds, ["acc-0"]);
});

test("updateKey rolls memory back only when the save did not commit", (t) => {
  const s = storeFor(t);
  s.data.accounts.push(account("acc-0"));
  const key = s.createKey("client");
  s.save = () => { throw Error("synthetic disk failure"); };
  assert.throws(() => s.updateKey(key.id, { label: "new", allowedAccountIds: [] }), /synthetic disk failure/);
  assert.equal(s.listKeys()[0].label, "client");
  assert.equal(s.allowedAccountIdsForOwner(key.id), null);
  s.save = () => { throw Object.assign(Error("fsync"), { stateCommitted: true }); };
  assert.throws(() => s.updateKey(key.id, { allowedAccountIds: [] }), /fsync/);
  assert.deepEqual(s.allowedAccountIdsForOwner(key.id), []);
});

test("admin API follows the contract with session, Origin and CSRF checks, and leaks no secret", async (t) => {
  const f = await setup(t);
  let r = await f.admin("keys", { method: "POST", body: { label: "Scoped", allowedAccountIds: ["acc-1"] } });
  assert.equal(r.status, 201);
  const created = await r.json();
  assert.deepEqual(created.allowedAccountIds, ["acc-1"]);
  assert.ok(created.key);

  r = await patchKey(f, { label: " Renamed ", allowedAccountIds: ["acc-0", "acc-1"] }, created.id);
  assert.equal(r.status, 200);
  const updated = await r.json();
  assert.equal(updated.label, "Renamed");
  assert.deepEqual(updated.allowedAccountIds, ["acc-0", "acc-1"]);
  const { keys } = await (await f.admin("keys")).json();
  assert.deepEqual(keys.find((k) => k.id === created.id), updated);
  assert.equal(keys.find((k) => k.id === f.key.id).allowedAccountIds, null);
  const record = f.store.data.keys.find((k) => k.id === created.id);
  for (const secret of [created.key, record.hash]) assert.ok(!JSON.stringify([updated, keys]).includes(secret));
  assert.ok(f.app.overview().audit.some((e) => e.action === "key.updated" && e.target === created.id));
  assert.equal((await (await patchKey(f, { allowedAccountIds: null }, created.id)).json()).allowedAccountIds, null);

  const errors = [
    [{}, 400, "INVALID_KEY_UPDATE"],
    [{ label: " " }, 400, "INVALID_KEY_LABEL"],
    [{ label: null }, 400, "INVALID_KEY_LABEL"],
    [{ allowedAccountIds: "acc-0" }, 400, "INVALID_ROUTING_ACCOUNT_IDS"],
    [{ allowedAccountIds: ["acc-9"] }, 400, "UNKNOWN_ACCOUNT_IDS"],
    [{ hash: "x" }, 400, "UNSUPPORTED_PARAMETER"],
  ];
  for (const [body, status, code] of errors) {
    r = await patchKey(f, body);
    assert.equal(r.status, status);
    assert.equal((await r.json()).error.code, code);
  }
  r = await f.admin("keys", { method: "POST", body: { label: "x", allowedAccountIds: ["acc-9"] } });
  assert.equal(r.status, 400);
  assert.equal((await r.json()).error.code, "UNKNOWN_ACCOUNT_IDS");

  const path = `/admin/api/keys/${f.key.id}`, body = { allowedAccountIds: [] };
  assert.equal((await f.request(path, { method: "PATCH", body, headers: { Origin: f.base } })).status, 401);
  assert.equal((await f.admin(`keys/${f.key.id}`, { method: "PATCH", body, headers: { "X-CSRF-Token": "wrong" } })).status, 403);
  assert.equal((await f.admin(`keys/${f.key.id}`, { method: "PATCH", body, headers: { Origin: "https://evil.example" } })).status, 403);
  assert.equal(f.store.allowedAccountIdsForOwner(f.key.id), null);

  await f.admin(`keys/${created.id}`, { method: "DELETE" });
  for (const id of [created.id, "key_missing"]) {
    r = await patchKey(f, { label: "x" }, id);
    assert.equal(r.status, 404);
    assert.equal((await r.json()).error.code, "KEY_NOT_FOUND");
  }
});

const surfaces = {
  chat: (f) => f.api("/v1/chat/completions", { method: "POST", body: chat }),
  responses: (f) => f.api("/v1/responses", { method: "POST", body: { model: "gemini-neon", input: "Synthetic" } }),
  anthropic: (f) => f.api("/v1/messages", { method: "POST", body: { ...chat, max_tokens: 64 } }),
  gemini: (f) => f.api("/v1beta/models/gemini-neon:generateContent", { method: "POST", body: { contents: [{ role: "user", parts: [{ text: "Synthetic" }] }] } }),
};
for (const queueWaitMs of [0, 1000])
  test(`every text surface stays on the allowed account and [] denies all (queueWaitMs ${queueWaitMs})`, async (t) => {
    const f = await setup(t, { queueWaitMs });
    for (const only of ["acc-1", "acc-0"]) {
      await allow(f, [only]);
      f.used.length = 0;
      for (const [name, send] of Object.entries(surfaces)) for (let i = 0; i < 2; i++) {
        const r = await send(f);
        assert.equal(r.status, 200, `${name}: ${await r.text()}`);
      }
      for (let i = 0; i < 2; i++) assert.equal((await mcp(f, "ask_gemini", { prompt: "Synthetic" })).isError, undefined);
      assert.ok(f.used.length >= 10);
      assert.ok(f.used.every((id) => id === only), f.used.join());
    }
    await allow(f, []);
    f.used.length = 0;
    for (const send of Object.values(surfaces)) {
      const r = await send(f);
      assert.equal(r.status, 503);
      assert.match(await r.text(), /NO_AVAILABLE_ACCOUNTS/);
    }
    assert.match((await mcp(f, "ask_gemini", { prompt: "Synthetic" })).content[0].text, /NO_AVAILABLE_ACCOUNTS/);
    assert.deepEqual(f.used, []);
    // The admin playground is not an API key and keeps the whole pool.
    assert.equal((await f.admin("playground", { method: "POST", body: chat })).status, 200);
  });

test("the key list is ANDed with the deployment allowlist", async (t) => {
  const f = await setup(t, { routingAccountIds: ["acc-0"] });
  await allow(f, ["acc-1"]);
  assert.equal((await sendChat(f, chat)).status, 503);
  await allow(f, ["acc-0", "acc-1"]);
  assert.equal((await sendChat(f, chat)).status, 200);
  assert.deepEqual(f.used, ["acc-0"]);
});

test("quota, empty-response and automatic failover never spill to a disallowed account", async (t) => {
  const error = (code, status) => Object.assign(Error("Synthetic"), { code, status });
  const cases = [
    ["quota", { allowQuotaFailover: true }, () => error("NATIVE_QUOTA_EXHAUSTED", 429)],
    ["empty", { allowEmptyResponseFailover: true }, () => ""],
    ["automatic", { allowAutomaticRecovery: true }, () => error("NATIVE_CONNECTION_FAILED", 502)],
  ];
  for (const [name, options, failure] of cases) for (const restricted of [false, true]) {
    const f = await setup(t, { allowFailover: false, ...options });
    if (restricted) await allow(f, ["acc-0"]);
    f.app.pool.cursor = 0;
    let calls = 0;
    const openTurn = f.app.provider.openTurn;
    f.app.provider.openTurn = (...args) => {
      const fail = f.used.at(-1) === "acc-0";
      calls++;
      if (!fail) return openTurn(...args);
      const value = failure();
      return value === ""
        ? turnFromFrames([responseFrame("")])
        : { events: { async *[Symbol.asyncIterator]() { throw value; } }, cancel() {} };
    };
    // Prefer acc-0 through session affinity so the unrestricted control also starts there.
    f.app.pool.stats("acc-1").inFlight = 2;
    await (await sendChat(f, chat, { "X-Session-ID": "warm" })).text();
    f.app.pool.stats("acc-1").inFlight = 0;
    f.used.length = calls = 0;
    const session = [...f.app.pool.sessions.values()][0];
    session.lastFailure = null;
    const r = await sendChat(f, chat, { "X-Session-ID": "warm" });
    assert.ok(calls >= 1);
    if (restricted) {
      assert.notEqual(r.status, 200, name);
      assert.ok(f.used.length && f.used.every((id) => id === "acc-0"), `${name}: ${f.used}`);
      assert.ok(f.app.pool.failovers.every((e) => e.to === "acc-0"));
    } else {
      assert.equal(r.status, 200, name);
      assert.equal(f.used.at(-1), "acc-1", name);
    }
  }
});

test("a list change between attempts applies to the retry and to a held or reserved slot", async (t) => {
  const s = storeFor(t);
  s.data.accounts.push(account("a"), account("b"));
  const key = s.createKey("client", { allowedAccountIds: ["a", "b"] });
  const pool = new AccountPool({ list: () => s.data.accounts }, {
    getOwnerAllowedAccountIds: (owner) => s.allowedAccountIdsForOwner(owner),
    downgradeBackoffRetries: 1, downgradeBackoffScheduleMs: [5], downgradeBackoffJitter: 0,
  });
  t.after(() => pool.close());
  const calls = [];
  await assert.rejects(pool.run({ owner: key.id }, async (id) => {
    calls.push(id);
    s.updateKey(key.id, { allowedAccountIds: [id] });
    throw Object.assign(Error("Synthetic"), { code: "NATIVE_CONNECTION_FAILED", status: 502 });
  }));
  assert.equal(calls.length, 1);

  s.updateKey(key.id, { allowedAccountIds: ["a"] });
  const reservation = pool.reserveSlot("gemini-neon", null, { owner: key.id });
  assert.equal(reservation.accountId, "a");
  s.updateKey(key.id, { allowedAccountIds: ["b"] });
  assert.equal((await pool.run({ owner: key.id, reservation }, async (id) => id)).accountId, "b");

  const quota = Object.assign(Error("Synthetic"), { code: "MODEL_DOWNGRADE_REJECTED", status: 429, nativeEvidence: { downgradeReason: 2 } });
  const held = [];
  await assert.rejects(pool.run({ owner: key.id }, async (id) => {
    held.push(id);
    s.updateKey(key.id, { allowedAccountIds: [] });
    throw quota;
  }));
  assert.deepEqual(held, ["b"]);
  assert.equal(pool.stats("a").inFlight + pool.stats("b").inFlight, 0);
});

test("queued waiters keep their owner: a key update pumps them and others are not blocked", async (t) => {
  const f = await setup(t, { queueWaitMs: 5000 });
  const other = f.store.createKey("Unrestricted");
  await allow(f, ["acc-0"]);
  const busy = f.app.pool.stats("acc-0");
  busy.inFlight = 2;
  const waiting = sendChat(f, chat);
  while (f.app.overview().trafficShaping.queued < 1) await delay(5);
  assert.equal((await sendChat(f, chat, { Authorization: `Bearer ${other.key}` })).status, 200);
  assert.deepEqual(f.used, ["acc-1"]);
  assert.equal(f.app.overview().trafficShaping.queued, 1);
  await allow(f, ["acc-1"]);
  assert.equal((await waiting).status, 200);
  assert.deepEqual(f.used, ["acc-1", "acc-1"]);

  f.app.pool.stats("acc-1").inFlight = 2;
  const denied = sendChat(f, chat);
  while (f.app.overview().trafficShaping.queued < 1) await delay(5);
  await allow(f, []);
  const r = await denied;
  assert.equal(r.status, 503);
  assert.equal((await r.json()).error.code, "NO_AVAILABLE_ACCOUNTS");
  assert.equal(f.used.length, 2);
  f.app.pool.stats("acc-1").inFlight = busy.inFlight = 0;
});

test("every queued surface waits for its allowed account instead of reserving another key's account", async (t) => {
  const f = await setup(t, { queueWaitMs: 5000 });
  await allow(f, ["acc-0"]);
  const stat = f.app.pool.stats("acc-0");
  const ask = async () => ({ status: (await mcp(f, "ask_gemini", { prompt: "Synthetic" })).isError ? 503 : 200 });
  for (const [name, send] of Object.entries({ ...surfaces, ask_gemini: ask })) {
    stat.inFlight = 2;
    let settled = false;
    const pending = send(f).finally(() => { settled = true; });
    while (!settled && f.app.overview().trafficShaping.queued < 1) await delay(5);
    assert.equal(settled, false, name);
    stat.inFlight = 0;
    f.app.pool.onCapacityChange();
    assert.equal((await pending).status, 200, name);
  }
  assert.ok(f.used.every((id) => id === "acc-0"));
});

test("AdmissionQueue passes a waiter past an older one whose owner cannot be served", async () => {
  let active = 1;
  const free = new Set(), order = [];
  const q = new AdmissionQueue({
    queueWaitMs: 1000, getActive: () => active, incActive: () => active++, decActive: () => active--, getMaxConcurrent: () => 4,
    hasEligibleAccount: () => true,
    tryReserveAccount: (_model, _hint, owner) => (free.has(owner) ? { release() {} } : null),
  });
  const a = q.acquire({ owner: "a", model: "gemini-neon" }).then(() => order.push("a"));
  const b = q.acquire({ owner: "b", model: "gemini-neon" }).then(() => order.push("b"));
  free.add("b"); q.pump(); await b;
  free.add("a"); q.pump(); await a;
  assert.deepEqual(order, ["b", "a"]);
  q.close();
});

test("removing accounts strips them from every key in one save; an emptied list denies all", async (t) => {
  const f = await setup(t);
  const both = f.store.createKey("both", { allowedAccountIds: ["acc-0", "acc-1"] });
  await allow(f, ["acc-0"]);
  let saves = 0;
  const save = f.store.save.bind(f.store);
  f.store.save = () => { saves++; save(); };
  assert.equal((await f.admin("accounts/acc-0", { method: "DELETE" })).status, 200);
  assert.equal(saves, 1);
  const disk = JSON.parse(fs.readFileSync(f.store.file, "utf8"));
  assert.deepEqual(disk.accounts.map((a) => a.id), ["acc-1"]);
  assert.deepEqual(disk.keys.map((k) => k.allowedAccountIds), [[], ["acc-1"]]);
  assert.deepEqual(f.store.allowedAccountIdsForOwner(both.id), ["acc-1"]);
  const r = await sendChat(f, chat);
  assert.equal(r.status, 503);
  assert.equal((await r.json()).error.code, "NO_AVAILABLE_ACCOUNTS");
  assert.deepEqual(f.used, []);
});

for (const queueWaitMs of [0, 1000])
  test(`a list change evicts the key's cursors and blocks in-flight commits; a rename does not (queueWaitMs ${queueWaitMs})`, async (t) => {
    const f = await setupPrefixCacheFixture(t, { queueWaitMs });
    f.store.updateSettings({ autoDeleteConversations: false });
    const used = [], conts = [];
    const original = f.app.accounts.getValidAccessToken.bind(f.app.accounts);
    f.app.accounts.getValidAccessToken = (id, ...rest) => { used.push(id); return original(id, ...rest); };
    let n = 0, gate = null;
    f.app.provider.openTurn = (_token, opts) => {
      conts.push(Buffer.isBuffer(opts.continuation));
      const conv = conts.at(-1) ? `c_${n}` : `c_${++n}`;
      return turnFromFrames([contFrame(conv), responseFrame("Reply", { convId: conv })], { gate });
    };
    const messages = [{ role: "user", content: "Turn 0" }];
    const next = async () => {
      const r = await sendChat(f, { model: "gemini-neon", messages });
      assert.equal(r.status, 200);
      await r.text();
      messages.push({ role: "assistant", content: "Reply" }, { role: "user", content: `Turn ${messages.length}` });
      return r.headers.get("x-gemini-prefix-cache");
    };
    const entries = () => f.app.overview().prefixCache.entries;
    await allow(f, ["acc-0"]);
    assert.equal(await next(), "seed");
    assert.equal((await patchKey(f, { label: "Renamed" })).status, 200);
    assert.equal(entries(), 1);
    assert.equal(await next(), "hit");

    await allow(f, ["acc-1"]);
    assert.equal(entries(), 0);
    used.length = conts.length = 0;
    await next();
    assert.deepEqual(conts, [false]);
    assert.deepEqual([...new Set(used)], ["acc-1"]);

    assert.equal(entries(), 1);
    const held = gateControl();
    gate = held.promise;
    const pending = next();
    while (conts.length < 2) await delay(5);
    await allow(f, ["acc-0"]);
    held.release();
    await pending;
    assert.equal(entries(), 0);
  });

for (const queueWaitMs of [0, 1000])
  test(`a surviving cursor on a disallowed account is never leased (queueWaitMs ${queueWaitMs})`, async (t) => {
    const f = await setupPrefixCacheFixture(t, { queueWaitMs });
    let n = 0;
    f.app.provider.openTurn = () => turnFromFrames([contFrame(`c_${++n}`), responseFrame("Reply", { convId: `c_${n}` })]);
    await allow(f, ["acc-0"]);
    const messages = [{ role: "user", content: "Turn 0" }];
    assert.equal((await sendChat(f, { model: "gemini-neon", messages })).headers.get("x-gemini-prefix-cache"), "seed");
    // Change the store directly, so no eviction runs; with queueing, change it just after the slot is reserved.
    const change = () => f.store.updateKey(f.key.id, { allowedAccountIds: ["acc-1"] });
    if (queueWaitMs) {
      const reserve = f.app.pool.reserveSlot.bind(f.app.pool);
      f.app.pool.reserveSlot = (...args) => { const slot = reserve(...args); change(); return slot; };
    } else change();
    messages.push({ role: "assistant", content: "Reply" }, { role: "user", content: "Turn 1" });
    assert.equal((await sendChat(f, { model: "gemini-neon", messages })).status, 200);
    assert.equal(f.app.overview().requests[0].accountId, "acc-1");
    assert.equal(f.app.overview().prefixCache.hits, 0);
  });

for (const settled of [false, true])
  test(`a list change stops replay of a detached answer; a rename still resumes it (${settled ? "completed" : "in flight"})`, async (t) => {
    const f = await setup(t, { allowAutomaticRecovery: true, allowFailover: false });
    const until = async (fn) => { for (let i = 0; i < 600; i++) { if (fn()) return; await delay(5); } assert.fail("condition not met"); };
    const resumption = () => f.app.overview().requestResumption;
    const open = f.app.provider.openTurn;
    let gate = null;
    f.app.provider.openTurn = (...args) => {
      const turn = open(...args), { events } = turn, held = gate?.promise;
      return { ...turn, events: (async function* () { await held; yield* events; })() };
    };
    const send = (sid, signal) => fetch(f.base + "/v1/chat/completions", {
      method: "POST", signal, body: JSON.stringify(chat),
      headers: { Authorization: `Bearer ${f.key.key}`, "Content-Type": "application/json", "X-Session-ID": sid },
    });
    const detach = async (sid) => {
      gate = gateControl();
      t.after(gate.release);
      const { opened, detached } = { opened: f.seen.length, detached: resumption().detached };
      const controller = new AbortController(), pending = send(sid, controller.signal);
      await until(() => f.seen.length === opened + 1);
      controller.abort();
      await assert.rejects(pending, { name: "AbortError" });
      await until(() => resumption().detached === detached + 1);
      if (settled) { gate.release(); await until(() => resumption().pending === 0); }
      return gate.release;
    };

    let release = await detach("renamed");
    assert.equal((await patchKey(f, { label: "Renamed" })).status, 200);
    const resumed = send("renamed");
    await until(() => resumption().resumed === 1);
    release();
    const ok = await resumed;
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("x-gemini-request-resumed"), "true");
    await ok.text();
    assert.equal(f.seen.length, 1);
    await until(() => resumption().retained === 0);

    release = await detach("removed");
    await allow(f, []);
    const denied = await send("removed");
    assert.equal(denied.status, 503);
    assert.equal((await denied.json()).error.code, "NO_AVAILABLE_ACCOUNTS");
    assert.equal(f.seen.length, 2);
    // The old entry stays registered under its own key until it expires, and the denied one is gone.
    release();
    await until(() => resumption().pending === 0);
    assert.equal(resumption().retained, 1);
  });

test("a stale cursor does not start the full replay on an account removed during the delta attempt", async (t) => {
  const f = await setupPrefixCacheFixture(t, { allowFailover: false });
  f.store.updateSettings({ autoDeleteConversations: false });
  await allow(f, ["acc-0"]);
  const conts = [];
  let onDelta = null;
  f.app.provider.openTurn = (_token, opts) => {
    conts.push(Buffer.isBuffer(opts.continuation));
    if (!conts.at(-1)) return turnFromFrames([contFrame("c_1"), responseFrame("Reply", { convId: "c_1" })]);
    onDelta?.();
    return turnFromFrames([], { end: { httpStatus: 412, grpcStatus: 9 } });
  };
  const messages = [{ role: "user", content: "Turn 0" }];
  const next = [...messages, { role: "assistant", content: "Reply" }, { role: "user", content: "Turn 1" }];
  const seed = async () => assert.equal((await sendChat(f, { model: "gemini-neon", messages })).headers.get("x-gemini-prefix-cache"), "seed");

  // Control: the account stays allowed, so the fallback runs there.
  await seed();
  assert.equal((await sendChat(f, { model: "gemini-neon", messages: next })).headers.get("x-gemini-prefix-cache"), "fallback");
  assert.deepEqual(conts, [false, true, false]);

  conts.length = 0;
  await seed();
  onDelta = () => f.store.updateKey(f.key.id, { allowedAccountIds: [] });
  const r = await sendChat(f, { model: "gemini-neon", messages: next });
  assert.equal(r.status, 503);
  assert.equal((await r.json()).error.code, "NO_AVAILABLE_ACCOUNTS");
  assert.deepEqual(conts, [false, true]);

  // Admin traffic has no key list, so it still reaches every account.
  assert.equal((await f.admin("playground", { method: "POST", body: chat })).status, 200);
  const tested = await f.admin("accounts/acc-0/test", { method: "POST", body: { model: "gemini-neon" } });
  assert.equal(tested.status, 200, await tested.text());
});

test("gemini_quota aggregates only the key's accounts and is unchanged for an unrestricted key", async (t) => {
  const f = await setup(t, { accountCount: 3 });
  const tier = (nativeTier) => ({ source: "official", provider: "google-robin", rpc: "GetUserStatus", status: "ok", nativeTier });
  const quota = (used) => ({ source: "official", provider: "google-robin", status: "ok", updatedAt: new Date().toISOString(),
    usageRows: [{ label: "Current usage", providerPercent: used, percentMeaning: "used", sourcePath: "getUsageInfo.3[0].2[0]" }] });
  [[2, 10], [3, 60], [2, 90]].forEach(([level, used], i) =>
    Object.assign(f.store.data.accounts[i], { subscription: tier(level), quota: quota(used) }));
  f.store.save();
  const all = (await mcp(f, "gemini_quota")).structuredContent;
  assert.equal(all.totalAccounts, 3);
  assert.equal(all.eligibleAccounts, 3);
  assert.equal(all.tiers.length, 2);
  await allow(f, ["acc-0", "acc-1", "acc-2"]);
  assert.deepEqual((await mcp(f, "gemini_quota")).structuredContent, all);

  await allow(f, ["acc-0"]);
  const one = (await mcp(f, "gemini_quota")).structuredContent;
  assert.deepEqual([one.ready, one.totalAccounts, one.eligibleAccounts, one.snapshotCount], [true, 1, 1, 1]);
  assert.deepEqual(one.tiers.map((x) => [x.accountCount, x.windows[0].avgRemainingPercent]), [[1, 90]]);

  f.store.data.accounts[0].enabled = false;
  const blocked = (await mcp(f, "gemini_quota")).structuredContent;
  assert.deepEqual([blocked.ready, blocked.totalAccounts, blocked.eligibleAccounts], [false, 0, 0]);
  assert.deepEqual(blocked.routableModels, []);
  await allow(f, []);
  const none = (await mcp(f, "gemini_quota")).structuredContent;
  assert.deepEqual([none.ready, none.totalAccounts, none.eligibleAccounts, none.verifiedAccounts, none.snapshotCount], [false, 0, 0, 0, 0]);
  assert.deepEqual([none.tiers, none.routableModels], [[], []]);
  assert.equal(f.app.overview().ready, true);
});

test("a paid-plan refusal is judged on the key's accounts only", async (t) => {
  const f = await setup(t);
  f.store.data.accounts[0].subscription = { source: "official", provider: "google-robin", rpc: "GetUserStatus", status: "ok", nativeTier: 1 };
  assert.equal(f.app.accounts.list()[0].subscription.tier, "free");
  await allow(f, ["acc-0"]);
  assert.equal((await (await sendChat(f, chat)).json()).error.code, "MODEL_REQUIRES_PAID_PLAN");
  await allow(f, []);
  assert.equal((await (await sendChat(f, chat)).json()).error.code, "NO_AVAILABLE_ACCOUNTS");
  assert.deepEqual(f.used, []);
});

test("media generation routes only to the key's accounts over REST and MCP", async (t) => {
  const { store, gw, postJson, callMcp } = await setupMediaGateway(t, {
    accountList: ["acc-1", "acc-2"].map((id) => ({ id, enabled: true, status: "ready", subscription: { tier: "plus", rpc: "GetUserStatus" } })),
    openTurn: () => makeFakeTurn([makeMusicResponseFrame()]),
    downloadGeneratedMusic: async () => ({ data: makeValidMp3Bytes(), format: "mp3", mimeType: "audio/mpeg" }),
  });
  store.data.accounts.push(account("acc-1"), account("acc-2"));
  const id = store.listKeys()[0].id;
  store.updateKey(id, { allowedAccountIds: ["acc-2"] });
  for (let i = 0; i < 2; i++) {
    assert.equal((await postJson("/v1/music/generations", { prompt: "Synthetic" })).status, 200);
    assert.notEqual((await callMcp(i, "gemini_generate_music", { prompt: "Synthetic" })).body.result.isError, true);
  }
  assert.deepEqual(gw.overview().requests.map((r) => r.accountId), Array(4).fill("acc-2"));
  store.updateKey(id, { allowedAccountIds: [] });
  for (const kind of ["images", "music", "videos"]) {
    const r = await postJson(`/v1/${kind}/generations`, { prompt: "Synthetic" });
    assert.equal(r.status, 503, kind);
    assert.equal((await r.json()).error.code, "NO_AVAILABLE_ACCOUNTS");
  }
});
