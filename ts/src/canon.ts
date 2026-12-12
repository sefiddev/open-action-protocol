// Canonical JSON (spec §4.6, RFC 8785 JCS): keys sorted by UTF-16 code units, no whitespace, numbers in their
// shortest round-trip form (what JSON.stringify already writes), strings with only the escapes JCS requires.
// Both sides sign and verify these exact bytes, so this must match the Go SDK byte for byte.

export type JSONValue = null | boolean | number | string | JSONValue[] | { [k: string]: JSONValue };

function str(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += "\\\\";
    else if (c === 0x08) out += "\\b";
    else if (c === 0x0c) out += "\\f";
    else if (c === 0x0a) out += "\\n";
    else if (c === 0x0d) out += "\\r";
    else if (c === 0x09) out += "\\t";
    else if (c < 0x20) out += "\\u" + c.toString(16).padStart(4, "0");
    else out += s[i];
  }
  return out + '"';
}

/** The canonical form of a value. */
export function canonicalOf(v: unknown): string {
  if (v === null || v === undefined) return "null";
  switch (typeof v) {
    case "boolean":
      return v ? "true" : "false";
    case "number":
      if (!Number.isFinite(v)) throw new Error("open action: number out of range");
      return Object.is(v, -0) ? "0" : JSON.stringify(v);
    case "string":
      return str(v);
    case "object": {
      if (Array.isArray(v)) return "[" + v.map(canonicalOf).join(",") + "]";
      const o = v as Record<string, unknown>;
      // plain string comparison is by UTF-16 code units, as JCS wants; undefined fields are left out, as in JSON
      const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort();
      return "{" + keys.map((k) => str(k) + ":" + canonicalOf(o[k])).join(",") + "}";
    }
  }
  throw new Error("open action: not JSON");
}

/** The canonical form of JSON text. */
export function canonical(text: string): string {
  checkJSON(text);
  return canonicalOf(JSON.parse(text));
}

/** §4.6 (I-JSON, RFC 7493): throws on JSON two correct parsers could read differently: a key twice in one object, an
 *  integer whose double does not print back as the same digits (9007199254740993), an unpaired UTF-16 surrogate escape.
 *  One pass, no decoding: it runs on every request. Text that is not JSON at all is left to JSON.parse. */
export function checkJSON(text: string): void {
  const stack: { obj: boolean; wantKey: boolean; keys: string[] }[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x7b) stack.push({ obj: true, wantKey: true, keys: [] });
    else if (c === 0x5b) stack.push({ obj: false, wantKey: false, keys: [] });
    else if (c === 0x7d || c === 0x5d) stack.pop();
    else if (c === 0x2c) {
      const top = stack[stack.length - 1];
      if (top?.obj) top.wantKey = true;
    } else if (c === 0x22) {
      let j = i + 1,
        esc = false;
      for (; j < text.length; j++) {
        const d = text.charCodeAt(j);
        if (d === 0x22) break;
        if (d === 0x5c) {
          esc = true;
          if (text[j + 1] === "u") {
            const u = parseInt(text.slice(j + 2, j + 6), 16);
            if (u >= 0xd800 && u <= 0xdbff) {
              const lo = text[j + 6] === "\\" && text[j + 7] === "u" ? parseInt(text.slice(j + 8, j + 12), 16) : NaN;
              if (!(lo >= 0xdc00 && lo <= 0xdfff)) throw new Error("dcp: an unpaired UTF-16 surrogate in a JSON string");
              j += 11;
              continue;
            }
            if (u >= 0xdc00 && u <= 0xdfff) throw new Error("dcp: an unpaired UTF-16 surrogate in a JSON string");
            j += 5;
            continue;
          }
          j++;
        }
      }
      if (j >= text.length) return; // no closing quote: JSON.parse refuses it
      const top = stack[stack.length - 1];
      if (top?.obj && top.wantKey) {
        let key = text.slice(i + 1, j);
        if (esc) {
          try {
            key = JSON.parse(text.slice(i, j + 1)) as string;
          } catch {
            return;
          }
        }
        if (top.keys.includes(key)) throw new Error("dcp: a key twice in one JSON object: " + key);
        top.keys.push(key);
        top.wantKey = false;
      }
      i = j;
    } else if (c === 0x2d || (c >= 0x30 && c <= 0x39)) {
      let j = i;
      while (j < text.length && "+-0123456789.eE".includes(text[j]!)) j++;
      const n = text.slice(i, j);
      if (j - i >= 16 && !/[.eE]/.test(n)) {
        const digits = n.replace(/^-/, "").replace(/^0+/, "");
        if (digits.length >= 16 && String(Number(digits)) !== digits) throw new Error("dcp: an integer a double cannot hold exactly: " + n);
      }
      i = j - 1;
    }
  }
}

/** The canonical form of a JSON object without one top-level field: what a signature field signs. */
export function canonicalWithout(obj: Record<string, unknown>, field: string): string {
  const { [field]: _drop, ...rest } = obj;
  return canonicalOf(rest);
}
