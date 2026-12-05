import { decodeUtf8Fatal } from "./cbor.ts";

/**
 * One admission for an evidence file and a pin file, before any member is used.
 * 262144 bytes is enough for a hybrid wrapper whose hex fields sit at the
 * 131072-character envelope cap, and smaller than a second copy of that cap.
 * Depth 0 is the top-level value. A value at depth greater than 64 is refused,
 * including a value inside a member the verifier does not read.
 */
export const PRESENTED_JSON_MAX_BYTES = 262144;
export const PRESENTED_JSON_MAX_DEPTH = 64;

const WS = new Set([" ", "\t", "\n", "\r"]);

type Cursor = { text: string; i: number };

function skip(p: Cursor): void {
  const text = p.text;
  while (p.i < text.length && WS.has(text[p.i]!)) p.i += 1;
}

function skipString(p: Cursor): void {
  const text = p.text;
  if (p.i >= text.length || text[p.i] !== '"') return;
  p.i += 1;
  while (p.i < text.length) {
    const c = text[p.i]!;
    if (c === '"') {
      p.i += 1;
      return;
    }
    if (c === "\\") {
      p.i += 1;
      if (p.i >= text.length) return;
      if (text[p.i] === "u") {
        p.i += 1;
        for (let k = 0; k < 4 && p.i < text.length; k += 1) p.i += 1;
      } else {
        p.i += 1;
      }
      continue;
    }
    p.i += 1;
  }
}

function atom(p: Cursor): void {
  const text = p.text;
  while (p.i < text.length) {
    const c = text[p.i]!;
    if (WS.has(c) || c === "," || c === "]" || c === "}") return;
    p.i += 1;
  }
}

/**
 * The same depth rule as the Go reader: the value about to be read is refused
 * when its depth is greater than 64. The caller has already skipped whitespace.
 */
function value(p: Cursor, depth: number): void {
  if (depth > PRESENTED_JSON_MAX_DEPTH) {
    throw new Error("presented-json-depth");
  }
  if (p.i >= p.text.length) return;
  const c = p.text[p.i]!;
  if (c === '"') {
    skipString(p);
    return;
  }
  if (c === "{") {
    object(p, depth);
    return;
  }
  if (c === "[") {
    array(p, depth);
    return;
  }
  if (c === "t" || c === "f" || c === "n" || c === "-" || (c >= "0" && c <= "9")) {
    atom(p);
  }
}

function object(p: Cursor, depth: number): void {
  p.i += 1;
  let count = 0;
  for (;;) {
    skip(p);
    if (p.i >= p.text.length) return;
    if (p.text[p.i] === "}") {
      p.i += 1;
      return;
    }
    if (count > 0) {
      if (p.text[p.i] !== ",") return;
      p.i += 1;
      skip(p);
      if (p.i >= p.text.length) return;
    }
    if (p.text[p.i] !== '"') return;
    const before = p.i;
    skipString(p);
    if (p.i === before) return;
    skip(p);
    if (p.i >= p.text.length || p.text[p.i] !== ":") return;
    p.i += 1;
    skip(p);
    value(p, depth + 1);
    count += 1;
  }
}

function array(p: Cursor, depth: number): void {
  p.i += 1;
  let count = 0;
  for (;;) {
    skip(p);
    if (p.i >= p.text.length) return;
    if (p.text[p.i] === "]") {
      p.i += 1;
      return;
    }
    if (count > 0) {
      if (p.text[p.i] !== ",") return;
      p.i += 1;
      skip(p);
      if (p.i >= p.text.length) return;
    }
    value(p, depth + 1);
    count += 1;
  }
}

/**
 * Admit a presented evidence file or pin file. The bytes are the file.
 * Invalid UTF-8 throws from the fatal decoder. Overlong forms are invalid
 * UTF-8. A leading BOM is kept, so `JSON.parse` refuses it.
 */
export function readPresentedJson(bytes: Uint8Array): unknown {
  if (bytes.byteLength > PRESENTED_JSON_MAX_BYTES) {
    throw new Error("presented-too-large");
  }
  const text = decodeUtf8Fatal(bytes);
  const p: Cursor = { text, i: 0 };
  skip(p);
  value(p, 0);
  return JSON.parse(text);
}
