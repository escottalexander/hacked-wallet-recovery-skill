#!/usr/bin/env node
/**
 * Registry audit: does each chain's READ RPC actually apply an EIP-7702 delegation
 * during `eth_call`?
 *
 * This is the one thing the mock test (preflight.mjs) and the fork test (e2e-fork.sh)
 * cannot tell you, because both control the node. Some real RPCs silently DROP
 * `authorizationList` on eth_call instead of erroring — on those, simulating the
 * recovery batch returns an empty success from the still-codeless EOA, which would be
 * a false "OK". recover.ts guards against that with a canary probe; this script tells
 * you which chains the canary will trip on, so the answer is a measured fact rather
 * than an assumption.
 *
 * Method: generate a throwaway EOA (account nonce 0), sign a real authorization for
 * the delegate, then eth_call `nonces(address)` on that EOA — a view function only the
 * delegate can answer. 32 bytes back = the node applied the delegation; "0x" = it
 * dropped the authorization and the call hit a codeless account.
 *
 * The sender must be a DIFFERENT account from the authority: when the authority is
 * also the sender, EIP-7702 expects the authorization nonce to be account nonce + 1,
 * and a correctly-signed nonce-0 authorization looks (misleadingly) ignored.
 *
 * Read-only. Throwaway keys. No gas. No secrets. Safe to run any time.
 *
 * Run: node test/rpc-7702-support.mjs
 * Exit code is always 0 — this reports on third-party infrastructure, it does not
 * gate the build. Re-run it when adding a chain or changing an RPC in CHAIN_RPCS.
 */
import { readFileSync, existsSync } from "node:fs";
import { execSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
process.chdir(HERE);
if (!existsSync(join(HERE, "node_modules", "viem"))) {
  console.log("== installing viem ==");
  execSync("npm install viem@^2.44 --silent", { cwd: HERE, stdio: "inherit" });
}
const { createPublicClient, http, defineChain, encodeFunctionData, parseAbi } = await import("viem");
const { privateKeyToAccount, generatePrivateKey } = await import("viem/accounts");

const DELEGATE = "0x681BcBC1fBc1c8A2f1F5b4A43e6D38c5CA220892";
const NONCES_ABI = parseAbi(["function nonces(address authorizer) view returns (uint256)"]);

// Parse the curated registry straight out of the template so this can never drift.
const src = readFileSync(join(HERE, "..", "references", "recover-template.ts"), "utf8");
const chains = [...src.matchAll(/^\s*(\d+):\s*\{\s*name:\s*"([^"]+)",\s*readRpc:\s*"([^"]+)"/gm)]
  .map((m) => ({ id: Number(m[1]), name: m[2], rpc: m[3] }));

if (chains.length === 0) {
  console.error("Could not parse CHAIN_RPCS out of references/recover-template.ts");
  process.exit(1);
}
console.log(`Probing ${chains.length} chains from the curated registry...\n`);

const probe = async ({ id, name, rpc }) => {
  const victim = privateKeyToAccount(generatePrivateKey());   // the authority
  const operator = privateKeyToAccount(generatePrivateKey()); // the sender
  try {
    const authorization = await victim.signAuthorization({ contractAddress: DELEGATE, chainId: id, nonce: 0 });
    const chain = defineChain({
      id, name, nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [rpc] } },
    });
    const client = createPublicClient({ chain, transport: http(rpc, { timeout: 25_000, retryCount: 1 }) });
    const res = await client.call({
      to: victim.address,
      data: encodeFunctionData({ abi: NONCES_ABI, functionName: "nonces", args: [operator.address] }),
      account: operator.address,
      type: "eip7702",
      authorizationList: [authorization],
    });
    return res?.data?.length === 66
      ? { name, verdict: "APPLIES", note: "dry-run simulation is real protection" }
      : { name, verdict: "IGNORES", note: "drops authorizationList — recover.ts will warn and broadcast unverified" };
  } catch (e) {
    return { name, verdict: "ERROR", note: String(e.shortMessage ?? e.message).split("\n")[0].slice(0, 70) };
  }
};

const results = await Promise.all(chains.map(probe));
for (const { name, verdict, note } of results) {
  console.log(`${verdict.padEnd(8)} ${name.padEnd(11)} ${note}`);
}

const count = (v) => results.filter((r) => r.verdict === v).length;
console.log(`\nAPPLIES ${count("APPLIES")}/${results.length}   IGNORES ${count("IGNORES")}   ERROR ${count("ERROR")}`);
const ignores = results.filter((r) => r.verdict === "IGNORES").map((r) => r.name);
if (ignores.length) {
  console.log(
    `\nOn ${ignores.join(", ")} the batch cannot be simulated. Recovery still works there —\n` +
    `but a reverting call is only discovered on-chain, after the gas is spent. Double-check\n` +
    `CALLS against current balances before broadcasting on those chains.`
  );
}
