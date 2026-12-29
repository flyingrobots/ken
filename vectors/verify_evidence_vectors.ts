#!/usr/bin/env bun
/**
 * Independent TypeScript verifier for KEN F01 RFC 10 evidence golden vectors
 * (`vectors/evidence_v1.json`, probes `EF01` and `EF04`).
 *
 * Implements RFC 8785 JCS canonicalization (UTF-16 code-unit JSON object key sort),
 * G0 / RFC 10 UTF-8 byte-order named-set array sorting (with canonical JCS byte
 * tie-break), metadata/signature/self-digest exclusion, and
 * `SHA256(UTF8(domain) || 0x00 || JCS(payload))` independently of Rust.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const MAX_SAFE_BIGINT = 9_007_199_254_740_991n;
const MIN_SAFE_BIGINT = -9_007_199_254_740_991n;

function checkRawJsonIntegers(raw: string): void {
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i];
    if (ch === "\"") {
      i++;
      while (i < raw.length) {
        if (raw[i] === "\\") {
          i += 2;
        } else if (raw[i] === "\"") {
          i++;
          break;
        } else {
          i++;
        }
      }
      continue;
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      const start = i;
      i++;
      while (i < raw.length && /[0-9eE.+\-]/.test(raw[i])) {
        i++;
      }
      const token = raw.slice(start, i);
      if (!/[.eE]/.test(token)) {
        const val = BigInt(token);
        if (val > MAX_SAFE_BIGINT || val < MIN_SAFE_BIGINT) {
          throw new Error(`unsafe integer ${token}`);
        }
      }
      continue;
    }
    i++;
  }
}

const DOMAINS = {
  requirement: "ken.evidence-requirement/v1",
  footprint: "ken.evidence-footprint/v1",
  manifest: "ken.coverage-manifest/v1",
  witness: "ken.coverage-witness/v1",
  decision: "ken.coverage-decision/v1",
  observedValues: "ken.observed-values/v1",
} as const;

function cmpUtf16(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

function cmpUtf8(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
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

function sortNamedSet(items: Record<string, unknown>[], keyField: string): void {
  const seen = new Set<string>();
  for (const item of items) {
    const id = item[keyField];
    if (typeof id !== "string" || id.trim().length === 0) {
      throw new Error(`empty ${keyField}`);
    }
    if (seen.has(id)) {
      throw new Error(`duplicate ${keyField}: ${id}`);
    }
    seen.add(id);
  }
  items.sort((a, b) => {
    const byId = cmpUtf8(String(a[keyField]), String(b[keyField]));
    if (byId !== 0) return byId;
    return cmpUtf8(canonicalizeJcs(a), canonicalizeJcs(b));
  });
}

function sortStringSet(items: string[]): void {
  const seen = new Set<string>();
  for (const item of items) {
    if (seen.has(item)) throw new Error(`duplicate set element: ${item}`);
    seen.add(item);
  }
  items.sort(cmpUtf8);
}

function materializeNull(obj: Record<string, unknown>, keys: readonly string[]): void {
  for (const key of keys) {
    if (!(key in obj)) obj[key] = null;
  }
}

function materializeSubject(subject: unknown): void {
  if (subject && typeof subject === "object") {
    materializeNull(subject as Record<string, unknown>, ["evidenceCatalogDigest"]);
  }
}

function materializeTypedFields(fields: unknown): void {
  if (Array.isArray(fields)) {
    for (const f of fields) {
      if (f && typeof f === "object") {
        materializeNull(f as Record<string, unknown>, ["unit", "currency", "temporalRole"]);
      }
    }
  }
}

function canonicalizeDomainObject(domain: Record<string, unknown>): void {
  materializeNull(domain, ["temporalRole"]);
  if (Array.isArray(domain.equalities)) {
    sortNamedSet(domain.equalities as Record<string, unknown>[], "fieldId");
  }
  if (Array.isArray(domain.keySets)) {
    for (const ks of domain.keySets as Record<string, unknown>[]) {
      if (Array.isArray(ks.values)) {
        const vals = ks.values as unknown[];
        const seen = new Set<string>();
        for (const v of vals) {
          const c = canonicalizeJcs(v);
          if (seen.has(c)) throw new Error(`duplicate keySet value: ${c}`);
          seen.add(c);
        }
        vals.sort((a, b) => cmpUtf8(canonicalizeJcs(a), canonicalizeJcs(b)));
      }
    }
    sortNamedSet(domain.keySets as Record<string, unknown>[], "fieldId");
  }
  if (Array.isArray(domain.intervals)) {
    for (const iv of domain.intervals as Record<string, unknown>[]) {
      materializeNull(iv, ["lowerInclusive", "upperExclusive"]);
    }
    sortNamedSet(domain.intervals as Record<string, unknown>[], "fieldId");
  }
  if (Array.isArray(domain.nullConstraints)) {
    sortNamedSet(domain.nullConstraints as Record<string, unknown>[], "fieldId");
  }
}

function canonicalizeEvidenceRecord(domain: string, raw: unknown): { canonical: string; digest: string } {
  const copy = structuredClone(raw) as Record<string, unknown>;
  delete copy.signatures;
  delete copy.metadata;

  switch (domain) {
    case DOMAINS.requirement: {
      delete copy.id;
      materializeTypedFields(copy.fields);
      if (Array.isArray(copy.fields)) {
        sortNamedSet(copy.fields as Record<string, unknown>[], "fieldId");
      }
      if (copy.domain && typeof copy.domain === "object") {
        canonicalizeDomainObject(copy.domain as Record<string, unknown>);
      }
      break;
    }
    case DOMAINS.footprint: {
      delete copy.footprintDigest;
      materializeNull(copy, ["scenarioDigest"]);
      if (Array.isArray(copy.subjects)) {
        for (const subj of copy.subjects) materializeSubject(subj);
      }
      if (Array.isArray(copy.requestedObservations)) {
        sortStringSet(copy.requestedObservations as string[]);
      }
      if (Array.isArray(copy.requirements)) {
        for (const req of copy.requirements as Record<string, unknown>[]) {
          delete req.signatures;
          delete req.metadata;
          materializeTypedFields(req.fields);
          if (Array.isArray(req.fields)) {
            sortNamedSet(req.fields as Record<string, unknown>[], "fieldId");
          }
          if (req.domain && typeof req.domain === "object") {
            canonicalizeDomainObject(req.domain as Record<string, unknown>);
          }
        }
        sortNamedSet(copy.requirements as Record<string, unknown>[], "id");
      }
      if (Array.isArray(copy.alternatives)) {
        for (const alt of copy.alternatives as Record<string, unknown>[]) {
          if (Array.isArray(alt.requirementIds)) {
            sortStringSet(alt.requirementIds as string[]);
          }
        }
      }
      break;
    }
    case DOMAINS.manifest: {
      delete copy.manifestDigest;
      materializeSubject(copy.subject);
      if (Array.isArray(copy.segments)) {
        for (const seg of copy.segments as Record<string, unknown>[]) {
          materializeNull(seg, ["temporalAxis"]);
          materializeTypedFields(seg.fields);
          if (Array.isArray(seg.fields)) {
            sortNamedSet(seg.fields as Record<string, unknown>[], "fieldId");
          }
          if (seg.domain && typeof seg.domain === "object") {
            canonicalizeDomainObject(seg.domain as Record<string, unknown>);
          }
        }
        sortNamedSet(copy.segments as Record<string, unknown>[], "segmentId");
      }
      if (Array.isArray(copy.coverageClaims)) {
        for (const claim of copy.coverageClaims as Record<string, unknown>[]) {
          materializeNull(claim, ["witnessDigest"]);
        }
        sortNamedSet(copy.coverageClaims as Record<string, unknown>[], "claimId");
      }
      break;
    }
    case DOMAINS.witness: {
      delete copy.witnessDigest;
      materializeSubject(copy.subject);
      materializeNull(copy, ["instantiatedRequirementDigest", "derivationDigest"]);
      if (copy.authorityRef && typeof copy.authorityRef === "object") {
        materializeNull(copy.authorityRef as Record<string, unknown>, [
          "trustSnapshotDigest",
          "validFrom",
          "validUntil",
        ]);
      }
      if (copy.domain && typeof copy.domain === "object") {
        canonicalizeDomainObject(copy.domain as Record<string, unknown>);
      }
      if (Array.isArray(copy.coveredContentDigests)) {
        sortStringSet(copy.coveredContentDigests as string[]);
      }
      break;
    }
    case DOMAINS.decision: {
      delete copy.decisionDigest;
      materializeNull(copy, ["selectedAlternativeId"]);
      if (Array.isArray(copy.obligations)) {
        for (const obl of copy.obligations as Record<string, unknown>[]) {
          if (Array.isArray(obl.acceptedWitnessDigests)) {
            sortStringSet(obl.acceptedWitnessDigests as string[]);
          }
        }
      }
      break;
    }
    case DOMAINS.observedValues: {
      delete copy.observedValuesDigest;
      materializeTypedFields(copy.schema);
      if (copy.orderSemantics === "unorderedBag" && Array.isArray(copy.rows)) {
        const seenValues = new Set<string>();
        for (const row of copy.rows as Record<string, unknown>[]) {
          const valsJcs = canonicalizeJcs(row.values);
          if (seenValues.has(valsJcs)) {
            throw new Error(`duplicate observedRowValues: ${valsJcs}`);
          }
          seenValues.add(valsJcs);
        }
        (copy.rows as unknown[]).sort((a, b) =>
          cmpUtf8(canonicalizeJcs(a), canonicalizeJcs(b)),
        );
      }
      break;
    }
    default:
      throw new Error(`unknown domain ${domain}`);
  }

  const canonical = canonicalizeJcs(copy);
  const digest = domainDigestHex(domain, canonical);
  return { canonical, digest };
}

const vectorsPath = resolve(import.meta.dir, "evidence_v1.json");
const doc = JSON.parse(readFileSync(vectorsPath, "utf8")) as {
  vectors: { id: string; domain: string; input: string; canonical: string; digest: string }[];
};

let passed = 0;
for (const v of doc.vectors) {
  checkRawJsonIntegers(v.input);
  const parsed = JSON.parse(v.input);
  const { canonical, digest } = canonicalizeEvidenceRecord(v.domain, parsed);
  if (canonical !== v.canonical) {
    console.error(`FAIL ${v.id}: canonical mismatch\n  expected: ${v.canonical}\n  actual:   ${canonical}`);
    process.exit(1);
  }
  if (digest !== v.digest) {
    console.error(`FAIL ${v.id}: digest mismatch\n  expected: ${v.digest}\n  actual:   ${digest}`);
    process.exit(1);
  }
  passed++;
}

console.log(`TS evidence golden vectors: ${passed}/${doc.vectors.length} passed`);
