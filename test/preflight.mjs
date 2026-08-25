#!/usr/bin/env node
/**
 * Foundry-free test for the two pre-broadcast preflight checks in recover.ts.
 *
 * Unlike e2e-fork.sh (which needs anvil + cast + network access), this stands up a
 * mock JSON-RPC server in-process and points the chain-1 registry entry — both the
 * read RPC and the execution RPC — at it via the same build-recover.mjs the e2e test
 * uses. Three scenarios:
 *
 *   stale  — the compromised account's nonce has moved since the authorization was
 *            signed. Expect: non-zero exit, and eth_sendRawTransaction NEVER called.
 *   revert — eth_call comes back with an encoded CallFailed(...). Expect: non-zero
 *            exit carrying the decoded human reason, and no broadcast.
 *   ok     — nonce matches and eth_call returns 0x. Expect: broadcast reached.
 *
 * NOTE: the mock server shares this process's event loop, so recover.ts MUST be run
 * with async spawn — spawnSync would block the loop and deadlock the server.
 *
 * Run: node test/preflight.mjs     (or: cd test && node preflight.mjs)
 */
import { createServer } from "node:http";
import { spawn, execSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes, pbkdf2Sync, createCipheriv } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
process.chdir(HERE);

// ── deps: viem, same pin as the e2e test ──────────────────────────────────────
if (!existsSync(join(HERE, "node_modules", "viem"))) {
  console.log("== installing viem ==");
  execSync("npm install viem@^2.44 --silent", { cwd: HERE, stdio: "inherit" });
}
const { encodeErrorResult, parseAbi, toRlp, toHex, keccak256, privateKeyToAccount } = {
  ...(await import("viem")),
  ...(await import("viem/accounts")),
};

const DELEGATE = "0x681BcBC1fBc1c8A2f1F5b4A43e6D38c5CA220892";
const DAI = "0x6B175474E89094C44Da98b954EedeAC495271d0F";
const DAI_AMOUNT = "12345000000000000000000";
const COMPROMISED = "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A";
const SAFE = "0x1CBd3b2770909D4e10f157cABC84C7264073C9Ec";

const SIGNED_AUTH_NONCE = 7n; // the nonce the authorization is bound to

// ── operator keystore, generated in-process (pbkdf2 — no `cast` needed) ───────
function writeKeystore() {
  const password = randomBytes(16).toString("hex");
  const privateKey = "0x" + randomBytes(32).toString("hex");
  const salt = randomBytes(32);
  const iv = randomBytes(16);
  const c = 10000; // low iteration count: this is a throwaway test keystore
  const dk = pbkdf2Sync(Buffer.from(password, "utf8"), salt, c, 32, "sha256");
  const cipher = createCipheriv("aes-128-ctr", dk.subarray(0, 16), iv);
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(privateKey.slice(2), "hex")), cipher.final()]);
  const mac = keccak256(new Uint8Array([...dk.subarray(16, 32), ...ciphertext])).slice(2);

  rmSync(join(HERE, "operator-keystore"), { recursive: true, force: true });
  mkdirSync(join(HERE, "operator-keystore"), { recursive: true });
  writeFileSync(
    join(HERE, "operator-keystore", "operator"),
    JSON.stringify({
      version: 3,
      id: "00000000-0000-0000-0000-000000000000",
      address: privateKeyToAccount(privateKey).address.slice(2).toLowerCase(),
      crypto: {
        cipher: "aes-128-ctr",
        cipherparams: { iv: iv.toString("hex") },
        ciphertext: ciphertext.toString("hex"),
        kdf: "pbkdf2",
        kdfparams: { c, dklen: 32, prf: "hmac-sha256", salt: salt.toString("hex") },
        mac,
      },
    }),
  );
  writeFileSync(join(HERE, "operator-password.txt"), password + "\n", { mode: 0o600 });
  return privateKeyToAccount(privateKey).address;
}

// ── RLP authorization, in the shape `cast wallet sign-auth` emits ─────────────
// [chainId, address, nonce, yParity, r, s] — recover.ts only validates chainId,
// delegate address and nonce locally, so throwaway r/s are fine here.
function craftAuthHex(nonce) {
  return toRlp([
    toHex(1, { size: 1 }),                       // chainId
    DELEGATE,                                    // delegate address
    nonce === 0n ? "0x" : toHex(nonce, { size: 1 }),
    "0x",                                        // yParity = 0
    ("0x" + "11".repeat(32)),                    // r
    ("0x" + "22".repeat(32)),                    // s
  ]);
}

// ── mock JSON-RPC server ──────────────────────────────────────────────────────
const CALL_FAILED = encodeErrorResult({
  abi: parseAbi(["error CallFailed(uint256 index, address to, uint256 value, bytes data, bytes reason)"]),
  errorName: "CallFailed",
  args: [0n, DAI, 0n, "0x", "0x"],
});

// selector of nonces(address) — the delegate view call the canary probes with
const NONCES_SELECTOR = "0x7ecebe00";

function startMock({ compromisedNonce, callResult, delegationApplies = true }) {
  const seen = [];
  const ethCallParams = [];      // every eth_call
  const batchCallParams = [];    // just the executeBatchRecovery simulation
  const handle = ({ id, method, params }) => {
    seen.push(method);
    if (method === "eth_call") {
      ethCallParams.push(params?.[0] ?? {});
      if (!String(params?.[0]?.data ?? "").startsWith(NONCES_SELECTOR)) {
        batchCallParams.push(params?.[0] ?? {});
      }
    }
    const ok = (result) => ({ jsonrpc: "2.0", id, result });
    const err = (error) => ({ jsonrpc: "2.0", id, error });
    switch (method) {
      case "eth_chainId":            return ok("0x1");
      case "net_version":            return ok("1");
      case "eth_blockNumber":        return ok("0x10");
      case "eth_getTransactionCount":
        return ok(
          String(params?.[0]).toLowerCase() === COMPROMISED.toLowerCase()
            ? toHex(compromisedNonce)
            : "0x0",
        );
      case "eth_getStorageAt":       return ok("0x" + "00".repeat(32)); // intent nonce = 0
      case "eth_getBalance":         return ok("0x0de0b6b3a7640000");   // 1 ETH
      case "eth_estimateGas":        return ok("0x7a120");
      case "eth_gasPrice":           return ok("0x3b9aca00");
      case "eth_maxPriorityFeePerGas": return ok("0x3b9aca00");
      case "eth_getBlockByNumber":
        return ok({
          number: "0x10", hash: "0x" + "ab".repeat(32), parentHash: "0x" + "cd".repeat(32),
          timestamp: "0x65000000", gasLimit: "0x1c9c380", gasUsed: "0x0",
          baseFeePerGas: "0x3b9aca00", miner: "0x" + "00".repeat(20), difficulty: "0x0",
          extraData: "0x", logsBloom: "0x" + "00".repeat(256), nonce: "0x0000000000000000",
          size: "0x0", stateRoot: "0x" + "00".repeat(32), transactionsRoot: "0x" + "00".repeat(32),
          receiptsRoot: "0x" + "00".repeat(32), sha3Uncles: "0x" + "00".repeat(32),
          totalDifficulty: "0x0", transactions: [], uncles: [], mixHash: "0x" + "00".repeat(32),
        });
      case "eth_call": {
        // canary: 32 bytes means the node applied the delegation; "0x" means it
        // silently dropped authorizationList (Ronin/Avalanche/Blast/Zora do this).
        if (String(params?.[0]?.data ?? "").startsWith(NONCES_SELECTOR)) {
          return ok(delegationApplies ? "0x" + "00".repeat(32) : "0x");
        }
        return callResult === "revert"
          ? err({ code: 3, message: "execution reverted", data: CALL_FAILED })
          : ok("0x");
      }
      case "eth_sendRawTransaction": return ok("0x" + "ee".repeat(32));
      case "eth_getTransactionByHash":
        return ok({
          hash: "0x" + "ee".repeat(32), blockHash: "0x" + "ab".repeat(32), blockNumber: "0x10",
          from: COMPROMISED, to: COMPROMISED, value: "0x0", gas: "0x7a120", gasPrice: "0x3b9aca00",
          input: "0x", nonce: "0x0", transactionIndex: "0x0", type: "0x4", v: "0x0", r: "0x0", s: "0x0",
        });
      case "eth_getTransactionReceipt":
        return ok({
          transactionHash: "0x" + "ee".repeat(32), transactionIndex: "0x0",
          blockHash: "0x" + "ab".repeat(32), blockNumber: "0x10",
          from: COMPROMISED, to: COMPROMISED, cumulativeGasUsed: "0x7a120",
          gasUsed: "0x7a120", contractAddress: null, logs: [], status: "0x1",
          logsBloom: "0x" + "00".repeat(256), effectiveGasPrice: "0x3b9aca00", type: "0x4",
        });
      default:
        return err({ code: -32601, message: `mock: unhandled ${method}` });
    }
  };

  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      let payload;
      try { payload = JSON.parse(body); } catch { res.writeHead(400).end(); return; }
      const batch = Array.isArray(payload);
      const out = (batch ? payload : [payload]).map(handle);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(batch ? out : out[0]));
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () =>
      resolve({ server, seen, ethCallParams, batchCallParams, url: `http://127.0.0.1:${server.address().port}` }),
    );
  });
}

// ── run the real recover.ts (ASYNC spawn — spawnSync would deadlock the mock) ──
function runRecover(env) {
  return new Promise((resolve) => {
    const child = spawn("node", ["--experimental-strip-types", "recover.ts"], {
      cwd: HERE, env: { ...process.env, ...env },
    });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    const timer = setTimeout(() => child.kill("SIGKILL"), 60_000);
    child.on("close", (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

async function scenario(name, { compromisedNonce, callResult, authNonce, delegationApplies = true }) {
  const { server, seen, ethCallParams, batchCallParams, url } = await startMock({ compromisedNonce, callResult, delegationApplies });
  copyFileSync(join(HERE, "..", "references", "recover-template.ts"), join(HERE, "recover-template.ts"));
  const buildEnv = {
    COMPROMISED, SAFE, DAI, DAI_AMOUNT,
    FORK_RPC: url,
    AUTH_HEX: craftAuthHex(authNonce),
  };
  execSync("node build-recover.mjs", { cwd: HERE, env: { ...process.env, ...buildEnv }, stdio: "pipe" });
  const run = await runRecover(buildEnv);
  await new Promise((r) => server.close(r));
  return { ...run, seen, ethCallParams, batchCallParams, name };
}

// ── assertions ────────────────────────────────────────────────────────────────
let failures = 0;
const chk = (cond, label, detail = "") => {
  if (cond) console.log(`PASS  ${label}`);
  else { console.log(`FAIL  ${label}${detail ? `\n      ${detail}` : ""}`); failures++; }
};

const operator = writeKeystore();
console.log("Operator address:", operator);

console.log("\n== scenario: stale authorization ==");
{
  const r = await scenario("stale", { compromisedNonce: 9n, callResult: "ok", authNonce: SIGNED_AUTH_NONCE });
  const out = r.stdout + r.stderr;
  chk(r.code !== 0, "stale: exits non-zero", `code=${r.code}`);
  chk(/STALE/i.test(out), "stale: reports a stale authorization", out.trim().split("\n").slice(-4).join("\n"));
  chk(/\b7\b/.test(out) && /\b9\b/.test(out), "stale: shows signed vs current nonce");
  chk(!r.seen.includes("eth_sendRawTransaction"), "stale: never broadcast", `saw: ${r.seen.join(",")}`);
  chk(!r.seen.includes("eth_call"), "stale: aborted before simulating");
}

console.log("\n== scenario: batch would revert ==");
{
  const r = await scenario("revert", { compromisedNonce: SIGNED_AUTH_NONCE, callResult: "revert", authNonce: SIGNED_AUTH_NONCE });
  const out = r.stdout + r.stderr;
  chk(r.code !== 0, "revert: exits non-zero", `code=${r.code}`);
  chk(/NOT broadcasting \(no gas spent\)/.test(out), "revert: aborts without spending gas", out.trim().split("\n").slice(-4).join("\n"));
  chk(/Call #0/.test(out) && new RegExp(DAI, "i").test(out), "revert: decoded CallFailed names index + to address");
  chk(/remove that entry from CALLS/i.test(out), "revert: tells the operator how to fix it");
  chk(!r.seen.includes("eth_sendRawTransaction"), "revert: never broadcast", `saw: ${r.seen.join(",")}`);
  chk(r.seen.includes("eth_call"), "revert: the simulation actually ran");
}

console.log("\n== scenario: preflights pass ==");
{
  const r = await scenario("ok", { compromisedNonce: SIGNED_AUTH_NONCE, callResult: "ok", authNonce: SIGNED_AUTH_NONCE });
  const out = r.stdout + r.stderr;
  chk(/Preflight 1\/2 .*OK/.test(out), "ok: freshness check passed", out.trim().split("\n").slice(-4).join("\n"));
  chk(/Preflight 2\/2 .*OK/.test(out), "ok: simulation passed");
  chk(r.seen.includes("eth_sendRawTransaction"), "ok: reached broadcast", `saw: ${r.seen.join(",")}`);
  chk(r.code === 0, "ok: exits cleanly", `code=${r.code}\n      ${out.trim().split("\n").slice(-4).join("\n")}`);
  // Regression guard: viem's publicClient.call() silently DROPS authorizationList,
  // which would make the simulation hit the still-codeless EOA, trivially succeed,
  // and report a false "OK". The authorization must reach the node.
  const simCall = r.batchCallParams[0];
  chk(
    Array.isArray(simCall?.authorizationList) && simCall.authorizationList.length === 1,
    "ok: simulation actually carried the 7702 authorization",
    `eth_call params: ${JSON.stringify(simCall)}`,
  );
  chk(
    simCall?.authorizationList?.[0]?.address?.toLowerCase() === DELEGATE.toLowerCase(),
    "ok: authorization in the simulation targets the delegate",
  );
}

console.log("\n== scenario: RPC silently ignores the 7702 authorization ==");
{
  // Ronin / Avalanche / Blast / Zora drop authorizationList on eth_call instead of
  // erroring, so the batch simulation would return an empty success from the still-
  // codeless EOA. The script must detect that and downgrade to an honest warning
  // rather than printing a green "the batch executes cleanly".
  const r = await scenario("ignores", {
    compromisedNonce: SIGNED_AUTH_NONCE, callResult: "ok",
    authNonce: SIGNED_AUTH_NONCE, delegationApplies: false,
  });
  const out = r.stdout + r.stderr;
  chk(!/Preflight 2\/2 .*OK/.test(out), "ignores: does NOT claim the batch executes cleanly",
      out.trim().split("\n").slice(-4).join("\n"));
  chk(/Preflight 2\/2 .*SKIPPED/.test(out), "ignores: reports the simulation as skipped");
  chk(/does not apply EIP-7702/.test(out), "ignores: names the reason (RPC drops the authorization)");
  chk(/UNVERIFIED/.test(out), "ignores: warns the broadcast is unverified");
  chk(r.batchCallParams.length === 0, "ignores: skips the meaningless batch simulation");
  chk(r.seen.includes("eth_sendRawTransaction"), "ignores: still broadcasts (does not block a valid recovery)");
  chk(r.code === 0, "ignores: exits cleanly", `code=${r.code}`);
}

console.log();
if (failures === 0) console.log("PREFLIGHT TESTS PASSED");
else { console.log(`PREFLIGHT TESTS FAILED (${failures})`); process.exit(1); }
