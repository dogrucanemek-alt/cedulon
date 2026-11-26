/**
 * camt.053 (BkToCstmrStmt) → Cedulon Rail Extract.
 *
 * Lives in interop/, next to mizan-ig: an offline reading of a file a bank
 * already produces. A new workspace package would be another published
 * package, and publishing is outside this work. examples/ is the demo.
 *
 * The XML parser is local. This repository does not depend on an XML library.
 * The JSON is the RFC 8785 encoding `canonical` already implements.
 *
 * Missing and ambiguous fields are refused by name. A refusal throws; nothing
 * is emitted for the entries that parsed cleanly before it.
 */
import { canonical } from "@cedulon/core";

/**
 * Where a receipt's rail reference is written, per channel.
 * Sources are quoted; field names that are not in those sources are not here.
 */
export const REFERENCE_RULES = [
  {
    channel: "SEPA Credit Transfer",
    field: "EndToEndId",
    camtPath: "Ntry/NtryDtls/TxDtls/Refs/EndToEndId",
    source:
      'EPC115-06 (2025 Version 1.0), SEPA Credit Transfer Scheme Inter-PSP Implementation Guidelines, Payment Identification / End To End Identification, XML tag EndToEndId, SEPA Rulebook AT-T014: "A customer reference that must be passed on in the end-to-end chain. In the event that no reference was given, "NOTPROVIDED" must be used." The same row quotes the ISO definition: "This identification is passed on, unchanged, throughout the entire end-to-end chain." Betaalvereniging IG Bank-to-Customer Statement CAMT.053 v2.0, Annex C, maps index 2.148 EndToEndIdentification to pain.001 index 2.30 and rulebook attribute AT-41, the Originator\'s Reference. ING\'s camt.053.001.08 format description, which presents itself as an addition to the ISO 20022 message definition, gives the statement path /Document/BkToCstmrStmt/Stmt/Ntry/NtryDtls/TxDtls/Refs/EndToEndId.',
  },
  {
    channel: "card",
    field: "TxRef",
    camtPath: "Ntry/NtryDtls/TxDtls/CardTx/Tx/Indv/TxId/TxRef",
    source:
      'SWIFT CGI-MP WG2, ISO 20022 camt.05x.001.08 Best Practices Version 1.1 (August 2023): card transaction details are reported at Transaction Details, path /TxDtls/CardTx, for a debit where the account owner is the card owner. The camt.053 schema names that group CardTx; its transaction choice is Aggtd or Indv; the individual form carries TxId of type TransactionIdentifier1, whose two elements are TxDtTm and TxRef (Max35Text). TxRef is the transaction reference. SaleRefNb is a different optional element and is not this reference. An aggregated card entry (Aggtd) is not one TxRef.',
  },
  {
    channel: "x402",
    field: "txHash:logIndex",
    camtPath: null,
    source:
      'draft-dogru-cedulon-core-05, Spend Receipt: x402PaymentRef is "Rail payment reference, or null", and a settled receipt must carry it (MUST-T4-7). Rail Extract record schema: ref is "string (rail payment reference)". MUST-T10-3: a settled Spend Receipt whose x402PaymentRef is not on the extract is a completeness failure. The Base profile of that reference, packages/base-extract/src/index.ts, spells ref as txHash + ":" + logIndex, because a bare transaction hash collides when one transaction emits two Transfer events. docs/LIVE_TESTNET_DEMO.md states the same spelling. It is not an ISO 20022 element, and this converter does not read it out of camt.053.',
  },
] as const;

/** The rules the converter applies. The report and the tests read these sentences. */
export const CONVERTER_RULES = {
  railId:
    "railId is the constant camt.053. The statement does not name a Cedulon rail, and a bank product name is not invented for it.",
  window:
    "FrToDt/FrDtTm and FrToDt/ToDtTm become windowStartMs and windowEndMs. The Cedulon window is half-open, [windowStartMs, windowEndMs). ToDtTm is the exclusive end. No millisecond is added or removed. A date element (FrDt, ToDt) is not a datetime.",
  direction:
    "Only a DBIT row is a settlement. It is money leaving the account, and it is the row a spend receipt can match. A CRDT row is listed on credits and is not a settlement, so an incoming amount cannot close a receipt. camt amounts are unsigned; the Rail Extract amount is minor units, grammar 0|[1-9][0-9]*. The ISO code is kept as the extra member cdtDbtInd on either list. core-05 matches a settlement on ref, amount and currency and does not read cdtDbtInd (MUST-T10-1). The direction code is required on the Ntry. A missing Ntry code, a code other than CRDT or DBIT, or a TxDtls code that disagrees with its Ntry, is refused. A code on TxDtls does not fill in a code the Ntry omitted.",
  partial:
    "An Ntry with no TxDtls is partial-entry: the booking has no transaction reference, and NtryRef, AcctSvcrRef and AddtlNtryInf are not used as one. Each TxDtls is one settlement or one credit, following its direction. Their minor-unit amounts must sum to the Ntry amount; a short or long sum is partial-entry-amount. One TxDtls that omits Amt inherits the Ntry amount. Two or more TxDtls of which one omits Amt is missing-txdtls-amount. When StmtPgntn is present, PgNb must be 1 and LastPgInd must be true or 1; anything else is partial-statement, because a later or unfinished page is not the whole window.",
  reference:
    "CardTx present: the ref is CardTx/Tx/Indv/TxId/TxRef, and an EndToEndId on the same TxDtls is ambiguous-ref. CardTx/Tx/Aggtd is ambiguous-card-tx. Otherwise the ref is Refs/EndToEndId. Absence, an empty value, or the EPC sentinel NOTPROVIDED is missing-endtoendid. The sentinel is compared only after the text is a single Max35Text token: leading or trailing whitespace, a control character, or a length above 35 is malformed-ref. A CardTx with no individual TxRef is missing-card-txref. InstrId, Refs/TxId, AcctSvcrRef, PmtInfId, UETR, MndtId and remittance information are not the receipt reference.",
  timestamp:
    "The row time is TxDtls/RltdDts/TxDtTm when that element is present, otherwise Ntry/BookgDt/DtTm. A batch may book once and carry a time on each TxDtls, so those two are not required to be equal. BookgDt/Dt without a time, and a row with neither TxDtTm nor BookgDt/DtTm, is missing-booking-datetime. BookgDt carrying both Dt and DtTm is ambiguous-timestamp. A datetime with no zone is malformed-datetime. A fractional second of more than three digits is malformed-datetime.",
  outsideWindow:
    "A TxDtls whose time falls outside [windowStartMs, windowEndMs) is still emitted. Dropping it would hide a booking. extract-scope-mismatch (core-05 MUST-T10-10) is reported when the body is presented as a rail extract, whether or not a rail key is pinned. Rows presented alone have no declared window, so the unsigned audit does not name extract-scope-mismatch; its summary is audit: balanced, and its guarantee stays conditional because the statement is unsigned.",
  status:
    "Only Sts/Cd = BOOK is booked. A missing status or any other code is unbooked-entry. RvslInd other than false or 0 is reversal-entry: the sign of a reversal is not guessed.",
  currency:
    "Minor units use the ISO 4217 exponent. EUR, USD, GBP, CHF and TRY have 2; JPY has 0. The decimal text must have exactly that many digits after the point (or none, when the exponent is 0). Any other currency is unknown-currency. The account Ccy, when present, must equal every entry currency.",
  failClosed:
    "A missing or repeated field this profile reads is refused by name. The function throws. It does not return the rows that were valid earlier in the file. An input that is not a string, or a document nested more than 64 elements deep, is malformed-xml. An element name with a prefix, or an attribute name with a prefix other than a namespace binding, is malformed-xml. The document element must carry xmlns urn:iso:std:iso:20022:tech:xsd:camt.053.001.08; any other namespace is unsupported-version. An IBAN that is empty is missing-account-iban. An IBAN that is not an uppercase 15 to 34 character IBAN, or that fails the ISO 13616 mod-97 check, is malformed-iban.",
} as const;

export const CAMT053_RAIL_ID = "camt.053";

/** Past this the parser refuses by name. A camt.053.001.08 statement stays far under it. */
const MAX_XML_DEPTH = 64;

const CAMT053_XMLNS = "urn:iso:std:iso:20022:tech:xsd:camt.053.001.08";

/** ISO 4217 minor-unit exponents. Unlisted currencies are refused, not assumed. */
const CURRENCY_EXPONENT: Readonly<Record<string, number>> = {
  EUR: 2,
  USD: 2,
  GBP: 2,
  CHF: 2,
  TRY: 2,
  JPY: 0,
};

export type Camt053Settlement = {
  ref: string;
  amount: string;
  currency: string;
  timestampMs: number;
  cdtDbtInd: "CRDT" | "DBIT";
};

export type Camt053Extract = {
  accountId: string;
  railId: typeof CAMT053_RAIL_ID;
  windowStartMs: number;
  windowEndMs: number;
  settlements: Camt053Settlement[];
  /** Booked credits. Not settlements, so they cannot match a spend receipt. */
  credits: Camt053Settlement[];
};

export type Camt053Refusal = Error & { code: string };

export function isCamt053Refusal(err: unknown): err is Camt053Refusal {
  return (
    err instanceof Error &&
    err.name === "Camt053Refusal" &&
    typeof (err as { code?: unknown }).code === "string"
  );
}

function refuse(code: string, detail?: string): never {
  const err = new Error(detail === undefined ? code : `${code}: ${detail}`) as Camt053Refusal;
  err.name = "Camt053Refusal";
  err.code = code;
  throw err;
}

type XmlElem = {
  name: string;
  attrs: Record<string, string>;
  children: XmlElem[];
  text: string;
  xmlns?: string;
};

type Parse = { s: string; i: number };

function peek(p: Parse): string {
  return p.s[p.i] ?? "";
}

function starts(p: Parse, lit: string): boolean {
  return p.s.startsWith(lit, p.i);
}

function skipSpace(p: Parse): void {
  while (p.i < p.s.length && /\s/.test(peek(p))) p.i += 1;
}

function readName(p: Parse): { raw: string; local: string } {
  const start = p.i;
  if (!/[A-Za-z_:]/.test(peek(p))) refuse("malformed-xml", "name");
  p.i += 1;
  while (/[A-Za-z0-9._:-]/.test(peek(p))) p.i += 1;
  const raw = p.s.slice(start, p.i);
  const colon = raw.indexOf(":");
  if (colon !== raw.lastIndexOf(":")) refuse("malformed-xml", "name");
  const local = colon < 0 ? raw : raw.slice(colon + 1);
  if (local.length === 0) refuse("malformed-xml", "name");
  return { raw, local };
}

function entity(p: Parse): string {
  if (peek(p) !== "&") refuse("malformed-xml", "entity");
  const semi = p.s.indexOf(";", p.i);
  if (semi < 0 || semi - p.i > 16) refuse("malformed-xml", "entity");
  const body = p.s.slice(p.i + 1, semi);
  p.i = semi + 1;
  if (body === "lt") return "<";
  if (body === "gt") return ">";
  if (body === "amp") return "&";
  if (body === "quot") return '"';
  if (body === "apos") return "'";
  if (body.startsWith("#")) {
    const hex = body[1] === "x" || body[1] === "X";
    const digits = hex ? body.slice(2) : body.slice(1);
    if (digits.length === 0 || !/^[0-9A-Fa-f]+$/.test(digits)) refuse("malformed-xml", "entity");
    const cp = Number.parseInt(digits, hex ? 16 : 10);
    if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      refuse("malformed-xml", "entity");
    }
    return String.fromCodePoint(cp);
  }
  refuse("unsupported-entity", body);
}

function quoted(p: Parse): string {
  const q = peek(p);
  if (q !== '"' && q !== "'") refuse("malformed-xml", "attribute");
  p.i += 1;
  let out = "";
  while (p.i < p.s.length && peek(p) !== q) {
    if (peek(p) === "<") refuse("malformed-xml", "attribute");
    if (peek(p) === "&") out += entity(p);
    else {
      out += peek(p);
      p.i += 1;
    }
  }
  if (peek(p) !== q) refuse("malformed-xml", "attribute");
  p.i += 1;
  return out;
}

function pi(p: Parse): void {
  if (!starts(p, "<?")) refuse("malformed-xml", "processing instruction");
  const end = p.s.indexOf("?>", p.i + 2);
  if (end < 0) refuse("malformed-xml", "processing instruction");
  const body = p.s.slice(p.i + 2, end);
  if (/^xml\b/i.test(body)) {
    const enc = /encoding\s*=\s*["']([^"']+)["']/i.exec(body);
    if (enc && enc[1]!.toLowerCase() !== "utf-8") refuse("malformed-xml", "encoding");
  }
  p.i = end + 2;
}

function comment(p: Parse): void {
  if (!starts(p, "<!--")) refuse("malformed-xml", "comment");
  const end = p.s.indexOf("-->", p.i + 4);
  if (end < 0) refuse("malformed-xml", "comment");
  if (p.s.slice(p.i + 4, end).includes("--")) refuse("malformed-xml", "comment");
  p.i = end + 3;
}

function charData(p: Parse): string {
  let out = "";
  while (p.i < p.s.length && peek(p) !== "<") {
    if (peek(p) === "&") out += entity(p);
    else {
      out += peek(p);
      p.i += 1;
    }
  }
  return out;
}

function element(p: Parse, depth: number): XmlElem {
  if (depth > MAX_XML_DEPTH) refuse("malformed-xml", "depth");
  if (peek(p) !== "<") refuse("malformed-xml", "element");
  p.i += 1;
  if (peek(p) === "!" || peek(p) === "?") refuse("malformed-xml", "element");
  const opened = readName(p);
  if (opened.raw.includes(":")) refuse("malformed-xml", "prefixed name");
  const name = opened.raw;
  const attrs = Object.create(null) as Record<string, string>;
  let xmlns: string | undefined;
  for (;;) {
    skipSpace(p);
    if (starts(p, "/>")) {
      p.i += 2;
      return { name, attrs, children: [], text: "", xmlns };
    }
    if (peek(p) === ">") {
      p.i += 1;
      break;
    }
    const raw = readName(p);
    skipSpace(p);
    if (peek(p) !== "=") refuse("malformed-xml", "attribute");
    p.i += 1;
    skipSpace(p);
    const value = quoted(p);
    if (raw.raw === "xmlns" || raw.raw.startsWith("xmlns:")) {
      if (raw.raw === "xmlns") {
        if (xmlns !== undefined) refuse("malformed-xml", "duplicate attribute");
        if (value !== CAMT053_XMLNS) refuse("unsupported-version", value);
        xmlns = value;
      }
      continue;
    }
    if (raw.raw.includes(":")) refuse("malformed-xml", "prefixed name");
    if (Object.hasOwn(attrs, raw.raw)) refuse("malformed-xml", "duplicate attribute");
    attrs[raw.raw] = value;
  }
  const children: XmlElem[] = [];
  let text = "";
  for (;;) {
    if (p.i >= p.s.length) refuse("malformed-xml", "unclosed element");
    if (starts(p, "</")) {
      p.i += 2;
      const close = readName(p);
      if (close.raw.includes(":")) refuse("malformed-xml", "prefixed name");
      if (close.raw !== name) refuse("malformed-xml", "end tag");
      skipSpace(p);
      if (peek(p) !== ">") refuse("malformed-xml", "end tag");
      p.i += 1;
      break;
    }
    if (peek(p) === "<") {
      if (starts(p, "<!--")) {
        comment(p);
        continue;
      }
      if (starts(p, "<?")) {
        pi(p);
        continue;
      }
      if (starts(p, "<![CDATA[")) refuse("unsupported-cdata");
      if (starts(p, "<!")) refuse("unsupported-doctype");
      children.push(element(p, depth + 1));
      continue;
    }
    text += charData(p);
  }
  if (children.length > 0) {
    if (text.trim() !== "") refuse("malformed-xml", "mixed content");
    text = "";
  }
  return { name, attrs, children, text, xmlns };
}

function skipMisc(p: Parse): void {
  for (;;) {
    skipSpace(p);
    if (starts(p, "<?")) pi(p);
    else if (starts(p, "<!--")) comment(p);
    else if (starts(p, "<!")) refuse("unsupported-doctype");
    else break;
  }
}

function parseXml(input: string): XmlElem {
  if (typeof input !== "string") refuse("malformed-xml", "type");
  if (input.includes("\0")) refuse("malformed-xml", "nul");
  const s = input.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const p: Parse = { s, i: 0 };
  skipMisc(p);
  if (p.i >= s.length) refuse("malformed-xml", "empty");
  const root = element(p, 1);
  skipMisc(p);
  if (p.i < s.length) refuse("malformed-xml", "trailing");
  if (root.xmlns !== CAMT053_XMLNS) refuse("unsupported-version", root.xmlns ?? "absent");
  return root;
}

function kids(el: XmlElem, name: string): XmlElem[] {
  return el.children.filter((child) => child.name === name);
}

function maybe(el: XmlElem, name: string, ambiguous: string): XmlElem | undefined {
  const found = kids(el, name);
  if (found.length > 1) refuse(ambiguous, name);
  return found[0];
}

function one(el: XmlElem, name: string, missing: string, ambiguous: string): XmlElem {
  const found = maybe(el, name, ambiguous);
  if (!found) refuse(missing, name);
  return found;
}

function isoDateTimeToMs(text: string): number {
  const m =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?(Z|[+-]\d{2}:\d{2})$/.exec(text);
  if (!m) refuse("malformed-datetime", text);
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const frac = m[7] ?? "";
  const zone = m[8]!;
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) {
    refuse("malformed-datetime", text);
  }
  const ms = frac === "" ? 0 : Number(frac) * 10 ** (3 - frac.length);
  let off = 0;
  if (zone !== "Z") {
    const sign = zone.startsWith("+") ? 1 : -1;
    const oh = Number(zone.slice(1, 3));
    const om = Number(zone.slice(4, 6));
    if (oh > 23 || om > 59) refuse("malformed-datetime", text);
    off = sign * ((oh * 60 + om) * 60_000);
  }
  const utc = Date.UTC(year, month - 1, day, hour, minute, second, ms) - off;
  if (!Number.isSafeInteger(utc)) refuse("malformed-datetime", text);
  const check = new Date(utc + off);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day ||
    check.getUTCHours() !== hour ||
    check.getUTCMinutes() !== minute ||
    check.getUTCSeconds() !== second ||
    check.getUTCMilliseconds() !== ms
  ) {
    refuse("malformed-datetime", text);
  }
  return utc;
}

function toMinor(amount: string, ccy: string): string {
  const exp = CURRENCY_EXPONENT[ccy];
  if (exp === undefined) refuse("unknown-currency", ccy);
  if (!/^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(amount)) refuse("malformed-amount", amount);
  const [whole, frac = ""] = amount.split(".");
  if (frac.length !== exp) refuse("malformed-amount", amount);
  const digits = `${whole}${frac}`.replace(/^0+(?=\d)/, "");
  if (!/^(?:0|[1-9]\d*)$/.test(digits)) refuse("malformed-amount", amount);
  return digits;
}

function readAmount(el: XmlElem): { minor: string; ccy: string } | undefined {
  const amt = maybe(el, "Amt", "ambiguous-amount");
  if (!amt) return undefined;
  const ccy = amt.attrs.Ccy;
  if (ccy === undefined || ccy === "") refuse("missing-currency");
  if (!/^[A-Z]{3}$/.test(ccy)) refuse("unknown-currency", ccy);
  return { minor: toMinor(amt.text, ccy), ccy };
}

function indicator(el: XmlElem): "CRDT" | "DBIT" | undefined {
  const node = maybe(el, "CdtDbtInd", "ambiguous-cdtdbtind");
  if (!node) return undefined;
  if (node.text !== "CRDT" && node.text !== "DBIT") refuse("malformed-cdtdbtind", node.text);
  return node.text;
}

function cardRef(card: XmlElem): string {
  const tx = one(card, "Tx", "missing-card-txref", "ambiguous-card-tx");
  const aggregated = maybe(tx, "Aggtd", "ambiguous-card-tx");
  const individual = maybe(tx, "Indv", "ambiguous-card-tx");
  if (aggregated) refuse("ambiguous-card-tx");
  if (!individual) refuse("missing-card-txref");
  const txId = one(individual, "TxId", "missing-card-txref", "ambiguous-card-tx");
  const txDt = one(txId, "TxDtTm", "missing-card-txref", "ambiguous-card-tx");
  isoDateTimeToMs(txDt.text);
  const txRef = one(txId, "TxRef", "missing-card-txref", "ambiguous-card-tx");
  if (txRef.text === "") refuse("missing-card-txref");
  refuseMalformedRef(txRef.text);
  return txRef.text;
}

/** Max35Text. The NOTPROVIDED sentinel is compared only after this accepts the text. */
function refuseMalformedRef(text: string): void {
  if (text.length > 35 || text !== text.trim()) refuse("malformed-ref");
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    if (c <= 0x1f || (c >= 0x7f && c <= 0x9f)) refuse("malformed-ref");
  }
}

function rowRef(tx: XmlElem): string {
  const card = maybe(tx, "CardTx", "ambiguous-card-tx");
  const refs = maybe(tx, "Refs", "ambiguous-ref");
  const endToEnd = refs ? maybe(refs, "EndToEndId", "ambiguous-endtoendid") : undefined;
  if (card) {
    if (endToEnd) refuse("ambiguous-ref");
    return cardRef(card);
  }
  if (!endToEnd || endToEnd.text === "") refuse("missing-endtoendid");
  refuseMalformedRef(endToEnd.text);
  if (endToEnd.text === "NOTPROVIDED") refuse("missing-endtoendid");
  return endToEnd.text;
}

function rowTime(ntry: XmlElem, tx: XmlElem): number {
  const related = maybe(tx, "RltdDts", "ambiguous-timestamp");
  const txDt = related ? maybe(related, "TxDtTm", "ambiguous-timestamp") : undefined;
  const booking = maybe(ntry, "BookgDt", "ambiguous-timestamp");
  const bookingTime = booking ? maybe(booking, "DtTm", "ambiguous-timestamp") : undefined;
  const bookingDate = booking ? maybe(booking, "Dt", "ambiguous-timestamp") : undefined;
  if (bookingTime && bookingDate) refuse("ambiguous-timestamp");
  if (txDt) return isoDateTimeToMs(txDt.text);
  if (bookingTime) return isoDateTimeToMs(bookingTime.text);
  refuse("missing-booking-datetime");
}

function directionOf(ntry: XmlElem, tx: XmlElem): "CRDT" | "DBIT" {
  const entry = indicator(ntry);
  const detail = indicator(tx);
  if (!entry) refuse("missing-cdtdbtind");
  if (detail && detail !== entry) refuse("ambiguous-cdtdbtind");
  return entry;
}

function statementOf(root: XmlElem): XmlElem {
  const body = root.name === "Document"
    ? one(root, "BkToCstmrStmt", "missing-bktocstmrstmt", "ambiguous-statement")
    : root.name === "BkToCstmrStmt"
      ? root
      : refuse("missing-bktocstmrstmt");
  const stmts = kids(body, "Stmt");
  if (stmts.length === 0) refuse("missing-statement");
  if (stmts.length > 1) refuse("ambiguous-statement");
  return stmts[0]!;
}

function accountIban(stmt: XmlElem): { iban: string; ccy: string | undefined } {
  const acct = one(stmt, "Acct", "missing-account-iban", "ambiguous-account-iban");
  const id = one(acct, "Id", "missing-account-iban", "ambiguous-account-iban");
  if (maybe(id, "Othr", "ambiguous-account-iban")) refuse("ambiguous-account-iban");
  const iban = one(id, "IBAN", "missing-account-iban", "ambiguous-account-iban");
  const ccy = maybe(acct, "Ccy", "ambiguous-currency");
  return { iban: requireIban(iban.text), ccy: ccy?.text };
}

function requireIban(text: string): string {
  if (text === "") refuse("missing-account-iban");
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(text)) refuse("malformed-iban");
  const rearranged = `${text.slice(4)}${text.slice(0, 4)}`;
  let rest = 0;
  for (const ch of rearranged) {
    const chunk = ch >= "A" && ch <= "Z" ? String(ch.charCodeAt(0) - 55) : ch;
    for (const digit of chunk) rest = (rest * 10 + (digit.charCodeAt(0) - 48)) % 97;
  }
  if (rest !== 1) refuse("malformed-iban");
  return text;
}

function requireCompletePage(stmt: XmlElem): void {
  const pages = kids(stmt, "StmtPgntn");
  if (pages.length === 0) return;
  if (pages.length !== 1) refuse("partial-statement");
  const page = pages[0]!;
  const numbers = kids(page, "PgNb");
  const lasts = kids(page, "LastPgInd");
  if (numbers.length !== 1 || lasts.length !== 1) refuse("partial-statement");
  const last = lasts[0]!.text;
  if (numbers[0]!.text !== "1" || (last !== "true" && last !== "1")) refuse("partial-statement");
}

function windowOf(stmt: XmlElem): { windowStartMs: number; windowEndMs: number } {
  const period = one(stmt, "FrToDt", "missing-window-frdttm", "ambiguous-window");
  if (maybe(period, "FrDt", "ambiguous-window") || maybe(period, "ToDt", "ambiguous-window")) {
    refuse("ambiguous-window");
  }
  const from = one(period, "FrDtTm", "missing-window-frdttm", "ambiguous-window");
  const to = one(period, "ToDtTm", "missing-window-todttm", "ambiguous-window");
  const windowStartMs = isoDateTimeToMs(from.text);
  const windowEndMs = isoDateTimeToMs(to.text);
  if (windowEndMs <= windowStartMs) refuse("malformed-window");
  return { windowStartMs, windowEndMs };
}

function entrySettlements(
  ntry: XmlElem,
  index: number,
  accountCcy: string | undefined,
): Camt053Settlement[] {
  const status = maybe(ntry, "Sts", "unbooked-entry");
  if (!status) refuse("unbooked-entry", `ntry ${index}`);
  const code = one(status, "Cd", "unbooked-entry", "unbooked-entry");
  if (code.text !== "BOOK") refuse("unbooked-entry", code.text);
  const reversal = maybe(ntry, "RvslInd", "reversal-entry");
  if (reversal && reversal.text !== "false" && reversal.text !== "0") refuse("reversal-entry");

  const entryAmount = readAmount(ntry);
  if (!entryAmount) refuse("missing-entry-amount", `ntry ${index}`);
  if (accountCcy !== undefined && accountCcy !== entryAmount.ccy) refuse("ambiguous-currency");

  const details = kids(ntry, "NtryDtls").flatMap((block) => kids(block, "TxDtls"));
  if (details.length === 0) refuse("partial-entry", `ntry ${index}`);

  let sum = 0n;
  const rows: Camt053Settlement[] = [];
  for (const tx of details) {
    let amount = readAmount(tx);
    if (!amount) {
      if (details.length !== 1) refuse("missing-txdtls-amount", `ntry ${index}`);
      amount = entryAmount;
    }
    if (amount.ccy !== entryAmount.ccy) refuse("ambiguous-currency");
    sum += BigInt(amount.minor);
    rows.push({
      ref: rowRef(tx),
      amount: amount.minor,
      currency: amount.ccy,
      timestampMs: rowTime(ntry, tx),
      cdtDbtInd: directionOf(ntry, tx),
    });
  }
  if (sum !== BigInt(entryAmount.minor)) refuse("partial-entry-amount", `ntry ${index}`);
  return rows;
}

/** The Rail Extract body for one camt.053 statement. Throws Camt053Refusal. */
export function camt053ToRailExtract(xml: string): Camt053Extract {
  const stmt = statementOf(parseXml(xml));
  requireCompletePage(stmt);
  const account = accountIban(stmt);
  const window = windowOf(stmt);
  const settlements: Camt053Settlement[] = [];
  const credits: Camt053Settlement[] = [];
  const seen = new Set<string>();
  kids(stmt, "Ntry").forEach((ntry, index) => {
    for (const row of entrySettlements(ntry, index, account.ccy)) {
      if (seen.has(row.ref)) refuse("duplicate-ref", row.ref);
      seen.add(row.ref);
      if (row.cdtDbtInd === "CRDT") credits.push(row);
      else settlements.push(row);
    }
  });
  return {
    accountId: account.iban,
    railId: CAMT053_RAIL_ID,
    windowStartMs: window.windowStartMs,
    windowEndMs: window.windowEndMs,
    settlements,
    credits,
  };
}

/** RFC 8785 canonical JSON of the Rail Extract body. */
export function camt053ToCanonical(xml: string): string {
  return canonical(camt053ToRailExtract(xml));
}
