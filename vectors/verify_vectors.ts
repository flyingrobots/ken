#!/usr/bin/env bun
/**
 * Independent TypeScript verifier for KEN G1 golden vectors (`G01`–`G06`, `I03`).
 * Implements RFC 8785 JCS canonicalization (UTF-16 code-unit key order) and
 * `SHA256(UTF8(domain) || 0x00 || JCS(payload))` independently of Rust.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const MAX_SAFE = 9_007_199_254_740_991;

function cmpUtf16(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

function jcsString(s: string): string {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 0) throw new Error("NUL character forbidden");
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) throw new Error("unpaired high surrogate");
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error("unpaired low surrogate");
    }
  }
  return JSON.stringify(s);
}

function assertNoUnsafeUntaggedIntegers(rawJson: string): void {
  const stripped = rawJson.replace(/"(?:\\.|[^"\\])*"/g, "");
  for (const match of stripped.matchAll(/-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/g)) {
    const token = match[0];
    if (!token.includes(".") && !token.includes("e") && !token.includes("E")) {
      const n = BigInt(token);
      if (n > BigInt(MAX_SAFE) || n < BigInt(-MAX_SAFE)) {
        throw new Error(`unsafe untagged integer ${token}`);
      }
    }
  }
}

function canonicalizeJcs(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("nonfinite number");
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (typeof value === "string") return jcsString(value);
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalizeJcs).join(",") + "]";
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(cmpUtf16);
    return "{" + keys.map((k) => `${jcsString(k)}:${canonicalizeJcs(record[k])}`).join(",") + "}";
  }
  throw new Error(`unsupported type ${typeof value}`);
}

function domainDigestHex(domain: string, canonical: string): string {
  const hash = createHash("sha256");
  hash.update(Buffer.from(domain, "utf8"));
  hash.update(Buffer.from([0x00]));
  hash.update(Buffer.from(canonical, "utf8"));
  return hash.digest("hex");
}

const vectorsPath = resolve(import.meta.dir, "canon_v1.json");
const doc = JSON.parse(readFileSync(vectorsPath, "utf8"));

let passed = 0;
for (const v of doc.vectors) {
  assertNoUnsafeUntaggedIntegers(v.input);
  const parsed = JSON.parse(v.input);
  const actual = canonicalizeJcs(parsed);
  if (actual !== v.canonical) {
    console.error(`FAIL ${v.id}: expected ${v.canonical}, got ${actual}`);
    process.exit(1);
  }
  const digest = domainDigestHex(v.domain, actual);
  const expectedDigest = domainDigestHex(v.domain, v.canonical);
  if (digest !== expectedDigest) {
    console.error(`FAIL ${v.id}: digest mismatch`);
    process.exit(1);
  }
  passed++;
}

console.log(`TS golden vectors: ${passed}/${doc.vectors.length} passed`);
