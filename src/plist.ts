// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
/**
 * 纯 TypeScript 的 PropertyList 解析器（XML 与 bplist00 二进制两种格式）。
 *
 * 设计约束：
 * - 不依赖 DOMParser / atob 之外的浏览器专有 API，node 下的单元测试与浏览器跑同一份实现；
 * - 每一次读取都先做边界检查：损坏的文件得到结构化的 PlistParseError，而不是悬挂或裸异常；
 * - 只解析调用方真正需要的字节（ipa.ts 只把 Info.plist 传进来），不做全局扫描。
 */

export type PlistParseErrorCode =
  | "EMPTY"
  | "BAD_MAGIC"
  | "UNSUPPORTED_VERSION"
  | "TRUNCATED"
  | "CORRUPT"
  | "NOT_PLIST";

export class PlistParseError extends Error {
  constructor(readonly code: PlistParseErrorCode, message: string) {
    super(message);
    this.name = "PlistParseError";
  }
}

function fail(code: PlistParseErrorCode, message: string): never {
  throw new PlistParseError(code, message);
}

function hasAsciiPrefix(bytes: Uint8Array, from: number, text: string): boolean {
  if (from + text.length > bytes.byteLength) return false;
  return Array.from(text).every((ch, i) => bytes[from + i] === ch.charCodeAt(0));
}

/** Info.plist 的实际嵌套深度只有个位数；上限只用来拦住恶意构造的深嵌套，防止递归爆栈。 */
const MAX_DEPTH = 64;

/** 解析一份 plist（自动识别 XML 与 bplist00 二进制），返回 JS 值；失败抛 PlistParseError。 */
export function parsePlist(bytes: Uint8Array): unknown {
  if (bytes.byteLength === 0) fail("EMPTY", "plist is empty");
  let start = 0;
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) start = 3; // UTF-8 BOM
  let first = start;
  while (first < bytes.byteLength && (bytes[first] === 0x20 || bytes[first] === 0x09 || bytes[first] === 0x0a || bytes[first] === 0x0d)) first += 1;
  if (first < bytes.byteLength && bytes[first] === 0x3c) {
    return parseXml(new TextDecoder("utf-8").decode(bytes.subarray(start)));
  }
  if (hasAsciiPrefix(bytes, start, "bplist")) return parseBinary(bytes.subarray(start));
  fail("NOT_PLIST", "neither an XML plist nor a binary plist");
}

/* ------------------------------------------------------------------ */
/* XML plist                                                          */
/* ------------------------------------------------------------------ */

const NAMED_ENTITIES: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'" };

function decodeEntities(text: string): string {
  if (!text.includes("&")) return text;
  return text.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z][a-zA-Z0-9]*);/g, (match, body: string) => {
    if (body[0] === "#") {
      const code = body[1] === "x" ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
    }
    return NAMED_ENTITIES[body] ?? match;
  });
}

type TagKind = "open" | "close" | "self";

class XmlPlistScanner {
  private pos = 0;

  constructor(private readonly src: string) {}

  atEnd(): boolean {
    return this.pos >= this.src.length;
  }

  posChar(): number {
    return this.pos;
  }

  private skipSpace() {
    while (this.pos < this.src.length && /\s/.test(this.src[this.pos])) this.pos += 1;
  }

  /** 跳过元素之间的空白、注释、处理指令与 DOCTYPE 声明。 */
  skipMisc() {
    for (;;) {
      this.skipSpace();
      if (this.src.startsWith("<!--", this.pos)) {
        const end = this.src.indexOf("-->", this.pos + 4);
        if (end < 0) fail("TRUNCATED", "unfinished XML comment");
        this.pos = end + 3;
        continue;
      }
      if (this.src.startsWith("<?", this.pos)) {
        const end = this.src.indexOf("?>", this.pos + 2);
        if (end < 0) fail("TRUNCATED", "unfinished XML processing instruction");
        this.pos = end + 2;
        continue;
      }
      if (this.src.startsWith("<!", this.pos)) {
        let bracketDepth = 0;
        let i = this.pos + 2;
        for (; i < this.src.length; i += 1) {
          const ch = this.src[i];
          if (ch === "[") bracketDepth += 1;
          else if (ch === "]") bracketDepth -= 1;
          else if (ch === ">" && bracketDepth <= 0) break;
        }
        if (i >= this.src.length) fail("TRUNCATED", "unfinished XML declaration");
        this.pos = i + 1;
        continue;
      }
      return;
    }
  }

  peekClose(): boolean {
    return this.src[this.pos] === "<" && this.src[this.pos + 1] === "/";
  }

  readTag(): { name: string; kind: TagKind } {
    if (this.atEnd()) fail("TRUNCATED", "unexpected end of XML");
    if (this.src[this.pos] !== "<") fail("CORRUPT", `expected an element at offset ${this.pos}`);
    const close = this.src[this.pos + 1] === "/";
    const start = this.pos + (close ? 2 : 1);
    const name = /^[^\s/>]+/.exec(this.src.slice(start, start + 64))?.[0];
    if (!name) fail("CORRUPT", "malformed element name");
    let i = start + name.length;
    let quote = "";
    while (i < this.src.length) {
      const ch = this.src[i];
      if (quote) {
        if (ch === quote) quote = "";
      } else if (ch === "\"" || ch === "'") {
        quote = ch;
      } else if (ch === ">") {
        break;
      }
      i += 1;
    }
    if (i >= this.src.length) fail("TRUNCATED", "unfinished XML tag");
    const self = !close && this.src[i - 1] === "/";
    this.pos = i + 1;
    return { name, kind: close ? "close" : self ? "self" : "open" };
  }

  /** 读取到下一个 "<" 为止的文本（实体已解码）。 */
  readText(): string {
    const end = this.src.indexOf("<", this.pos);
    if (end < 0) fail("TRUNCATED", "unexpected end of XML text");
    const text = this.src.slice(this.pos, end);
    this.pos = end;
    return decodeEntities(text);
  }

  /** 消费 `<name/>` 或 `<name>…</name>` 的闭合部分。 */
  private closeLeaf(name: string) {
    if (this.atEnd()) fail("TRUNCATED", `unexpected end inside <${name}>`);
    const tag = this.readTag();
    if (tag.kind !== "close" || tag.name !== name) fail("CORRUPT", `expected </${name}>, found <${tag.name}>`);
  }

  /** `<true/>` 这类空元素；也容忍 `<true></true>` 写法。 */
  private readEmptyElement(tag: { name: string; kind: TagKind }) {
    if (tag.kind === "self") return;
    this.skipSpace();
    this.closeLeaf(tag.name);
  }

  private readScalar(tag: { name: string; kind: TagKind }, transform: (raw: string) => unknown): unknown {
    if (tag.kind === "self") return transform("");
    const raw = this.readText();
    this.closeLeaf(tag.name);
    return transform(raw.trim());
  }

  /** 未知元素：整棵子树跳过（宽容处理）。子树里的自由文本一并跳过。 */
  skipSubtree(tag: { name: string; kind: TagKind }) {
    if (tag.kind !== "open") return;
    let depth = 1;
    while (depth > 0) {
      this.skipMisc();
      if (this.src[this.pos] !== "<") {
        const nextTag = this.src.indexOf("<", this.pos);
        if (nextTag < 0) fail("TRUNCATED", "unexpected end of XML");
        this.pos = nextTag;
      }
      const next = this.readTag();
      if (next.kind === "open") depth += 1;
      else if (next.kind === "close") depth -= 1;
    }
  }

  parseValue(depth: number): unknown {
    if (depth > MAX_DEPTH) fail("CORRUPT", "plist nesting is too deep");
    this.skipMisc();
    const tag = this.readTag();
    switch (tag.name) {
      case "true":
        this.readEmptyElement(tag);
        return true;
      case "false":
        this.readEmptyElement(tag);
        return false;
      case "string":
        // 字符串正文保留原样：不 trim，多行/首尾空白原样返回。
        if (tag.kind === "self") return "";
        return this.readLeafPreservingWhitespace(tag.name);
      case "integer":
        return this.readScalar(tag, raw => {
          if (!/^[+-]?\d+$/.test(raw)) fail("CORRUPT", `invalid integer: ${raw.slice(0, 32)}`);
          return Number(raw);
        });
      case "real":
        return this.readScalar(tag, raw => {
          if (!/^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/.test(raw)) fail("CORRUPT", `invalid real: ${raw.slice(0, 32)}`);
          return Number(raw);
        });
      case "data":
        return this.readScalar(tag, decodeBase64);
      case "date":
        return this.readScalar(tag, raw => {
          const date = new Date(raw);
          if (Number.isNaN(date.getTime())) fail("CORRUPT", `invalid date: ${raw.slice(0, 32)}`);
          return date;
        });
      case "dict":
        return this.readDict(tag, depth);
      case "array":
        return this.readArray(tag, depth);
      default:
        this.skipSubtree(tag);
        return null;
    }
  }

  private readLeafPreservingWhitespace(name: string): string {
    const text = this.readText();
    this.closeLeaf(name);
    return text;
  }

  private readDict(tag: { name: string; kind: TagKind }, depth: number): Record<string, unknown> {
    // 无原型的对象：plist 里的键名来自文件本身，像 __proto__ 这样的键只能当成普通键，不能改到对象的原型。
    const result: Record<string, unknown> = Object.create(null);
    for (;;) {
      this.skipMisc();
      if (this.atEnd()) fail("TRUNCATED", "unexpected end inside <dict>");
      if (this.peekClose()) {
        const close = this.readTag();
        if (close.name !== tag.name) fail("CORRUPT", `expected </${tag.name}>, found </${close.name}>`);
        return result;
      }
      const next = this.readTag();
      if (next.name === "key") {
        const key = next.kind === "self" ? "" : this.readText();
        if (next.kind !== "self") this.closeLeaf("key");
        result[key] = this.parseValue(depth + 1);
      } else {
        // 未知/非法子元素：跳过整棵子树，保持宽容。
        this.skipSubtree(next);
      }
    }
  }

  private readArray(tag: { name: string; kind: TagKind }, depth: number): unknown[] {
    const items: unknown[] = [];
    for (;;) {
      this.skipMisc();
      if (this.atEnd()) fail("TRUNCATED", "unexpected end inside <array>");
      if (this.peekClose()) {
        const close = this.readTag();
        if (close.name !== tag.name) fail("CORRUPT", `expected </${tag.name}>, found </${close.name}>`);
        return items;
      }
      items.push(this.parseValue(depth + 1));
    }
  }
}

function parseXml(src: string): unknown {
  const scanner = new XmlPlistScanner(src);
  scanner.skipMisc();
  if (scanner.atEnd()) fail("NOT_PLIST", "no XML content found");
  if (src[scanner.posChar()] !== "<") fail("NOT_PLIST", "document does not start with an XML element");
  const root = scanner.readTag();
  if (root.name !== "plist" || root.kind !== "open") fail("NOT_PLIST", `root element is <${root.name}>, not <plist>`);
  const value = scanner.parseValue(1);
  scanner.skipMisc();
  const close = scanner.readTag();
  if (close.kind !== "close" || close.name !== "plist") fail("CORRUPT", "missing </plist> after the root value");
  return value;
}

function decodeBase64(raw: string): Uint8Array {
  const clean = raw.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) fail("CORRUPT", "invalid base64 in <data>");
  if (clean.length === 0) return new Uint8Array(0);
  try {
    return Uint8Array.from(atob(clean), ch => ch.charCodeAt(0));
  } catch {
    fail("CORRUPT", "invalid base64 in <data>");
  }
}

/* ------------------------------------------------------------------ */
/* binary plist (bplist00)                                            */
/* ------------------------------------------------------------------ */

const BPLIST_EPOCH_OFFSET_MS = 978_307_200 * 1000; // 2001-01-01T00:00:00Z，Apple 纪元

function beUint(view: DataView, start: number, size: number): number {
  let value = 0;
  for (let i = 0; i < size; i += 1) value = value * 256 + view.getUint8(start + i);
  return value;
}

function beInt(view: DataView, start: number, size: number): number {
  const unsigned = beUint(view, start, size);
  const signBit = 2 ** (size * 8 - 1);
  return unsigned >= signBit ? unsigned - 2 ** (size * 8) : unsigned;
}

function decodeLatin1(view: DataView, start: number, count: number): string {
  let out = "";
  for (let i = 0; i < count; i += 1) out += String.fromCharCode(view.getUint8(start + i));
  return out;
}

function decodeUtf16be(view: DataView, start: number, units: number): string {
  let out = "";
  for (let i = 0; i < units; i += 1) out += String.fromCharCode(view.getUint16(start + i * 2, false));
  return out;
}

function parseBinary(bytes: Uint8Array): unknown {
  const length = bytes.byteLength;
  const hasPrefix = (text: string) => Array.from(text).every((ch, i) => bytes[i] === ch.charCodeAt(0));
  if (length < 8) {
    if (length >= 6 && hasPrefix("bplist")) fail("BAD_MAGIC", "binary plist header is cut off");
    fail("TRUNCATED", "file is too short to be a binary plist");
  }
  if (!hasPrefix("bplist00")) {
    if (hasPrefix("bplist0")) fail("UNSUPPORTED_VERSION", "unsupported binary plist version");
    fail("BAD_MAGIC", "not a binary plist (bplist00)");
  }
  if (length < 8 + 32) fail("TRUNCATED", "binary plist trailer is missing");

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const trailer = length - 32;
  // trailer（32 字节）：前 6 字节保留，offsetIntSize@6，objectRefSize@7，
  // numObjects@8，topObject@16，offsetTableOffset@24（均为大端）。
  const offsetIntSize = view.getUint8(trailer + 6);
  const objectRefSize = view.getUint8(trailer + 7);
  const numObjects = Number(view.getBigUint64(trailer + 8, false));
  const topObject = Number(view.getBigUint64(trailer + 16, false));
  const offsetTableOffset = Number(view.getBigUint64(trailer + 24, false));

  if (offsetIntSize < 1 || offsetIntSize > 8 || objectRefSize < 1 || objectRefSize > 8) {
    fail("CORRUPT", "invalid offset/reference sizes in trailer");
  }
  if (numObjects < 1 || !Number.isFinite(numObjects)) fail("CORRUPT", "invalid object count in trailer");
  if (topObject >= numObjects) fail("CORRUPT", "top object index is outside the object table");
  if (offsetTableOffset < 8 || offsetTableOffset > length) fail("CORRUPT", "offset table is outside the file");

  const offsets: number[] = [];
  for (let i = 0; i < numObjects; i += 1) {
    const at = offsetTableOffset + i * offsetIntSize;
    if (at + offsetIntSize > length) fail("CORRUPT", "offset table extends beyond the file");
    const offset = beUint(view, at, offsetIntSize);
    if (offset < 8 || offset >= length) fail("CORRUPT", `object ${i} offset is outside the file`);
    offsets.push(offset);
  }

  const memo = new Map<number, unknown>();
  const visiting = new Set<number>();

  const need = (start: number, size: number) => {
    if (start < 0 || size < 0 || start + size > length) fail("CORRUPT", `read of ${size} bytes at ${start} is outside the file`);
  };

  /** marker 里的变长整数；返回数值与整个头部（marker + 长度续字节）占用的字节数。 */
  const readLength = (markerOffset: number, info: number): { length: number; headerSize: number } => {
    if (info < 0xf) return { length: info, headerSize: 1 };
    const contMarker = view.getUint8(markerOffset + 1);
    if (contMarker >> 4 !== 0x1) fail("CORRUPT", "invalid length continuation marker");
    const sizeBytes = 1 << (contMarker & 0xf);
    if (sizeBytes > 8) fail("CORRUPT", "length continuation is too large");
    need(markerOffset + 2, sizeBytes);
    return { length: beUint(view, markerOffset + 2, sizeBytes), headerSize: 2 + sizeBytes };
  };

  function parseObject(index: number, depth: number): unknown {
    if (index < 0 || index >= numObjects) fail("CORRUPT", `object reference ${index} is outside the object table`);
    if (memo.has(index)) return memo.get(index);
    if (visiting.has(index)) fail("CORRUPT", "cyclic object reference");
    if (depth > MAX_DEPTH) fail("CORRUPT", "plist nesting is too deep");
    const offset = offsets[index];
    const marker = view.getUint8(offset);
    const type = marker >> 4;
    const info = marker & 0xf;
    visiting.add(index);
    try {
      let value: unknown;
      switch (type) {
        case 0x0: // null / false / true / fill
          if (info === 0x0 || info === 0xf) value = null;
          else if (info === 0x8) value = false;
          else if (info === 0x9) value = true;
          else fail("CORRUPT", `unknown singleton marker 0x${marker.toString(16)}`);
          break;
        case 0x1: { // 整数：1/2/4/8 字节有符号，16 字节按无符号处理（>2^53 会丢精度，Info.plist 用不到）
          const size = 1 << info;
          if (info > 4) fail("CORRUPT", "integer size is too large");
          need(offset + 1, size);
          value = info === 4
            ? Number(Array.from({ length: 16 }, (_, i) => BigInt(view.getUint8(offset + 1 + i))).reduce((acc, byte) => (acc << 8n) | byte, 0n))
            : beInt(view, offset + 1, size);
          break;
        }
        case 0x2: { // 浮点数
          const size = 1 << info;
          if (info !== 2 && info !== 3) fail("CORRUPT", "unsupported float size");
          need(offset + 1, size);
          value = size === 4 ? view.getFloat32(offset + 1, false) : view.getFloat64(offset + 1, false);
          break;
        }
        case 0x3: { // 日期
          if (info !== 3) fail("CORRUPT", "unsupported date size");
          need(offset + 1, 8);
          const seconds = view.getFloat64(offset + 1, false);
          const ms = (seconds + 978_307_200) * 1000;
          if (!Number.isFinite(ms)) fail("CORRUPT", "date value is out of range");
          value = new Date(ms);
          break;
        }
        case 0x4: { // data
          const { length: size, headerSize } = readLength(offset, info);
          need(offset + headerSize, size);
          value = bytes.slice(offset + headerSize, offset + headerSize + size);
          break;
        }
        case 0x5: { // ASCII 字符串（按 Latin-1 解码，不会因高位字节抛错）
          const { length: size, headerSize } = readLength(offset, info);
          need(offset + headerSize, size);
          value = decodeLatin1(view, offset + headerSize, size);
          break;
        }
        case 0x6: { // UTF-16BE 字符串，length 以 code unit 计
          const { length: units, headerSize } = readLength(offset, info);
          need(offset + headerSize, units * 2);
          value = decodeUtf16be(view, offset + headerSize, units);
          break;
        }
        case 0x8: { // UID（keyed archive 专用；Info.plist 一般用不到，按数字返回）
          need(offset + 1, info + 1);
          value = beUint(view, offset + 1, info + 1);
          break;
        }
        // 集合类标记以 Apple CFBinaryPlist.c 为准：0xA 数组、0xC 集合、0xD 字典。
        case 0xa: // array
        case 0xc: { // set（Info.plist 里基本不出现；按 array 处理）
          const { length: count, headerSize } = readLength(offset, info);
          const refsAt = offset + headerSize;
          need(refsAt, count * objectRefSize);
          const items: unknown[] = [];
          for (let i = 0; i < count; i += 1) items.push(parseObject(beUint(view, refsAt + i * objectRefSize, objectRefSize), depth + 1));
          value = items;
          break;
        }
        case 0xd: { // dict：先全部 key 引用，再全部 value 引用
          const { length: count, headerSize } = readLength(offset, info);
          const keysAt = offset + headerSize;
          const valuesAt = keysAt + count * objectRefSize;
          need(keysAt, count * objectRefSize * 2);
          const result: Record<string, unknown> = Object.create(null);
          const keys = Array.from({ length: count }, (_, i) => parseObject(beUint(view, keysAt + i * objectRefSize, objectRefSize), depth + 1));
          for (let i = 0; i < count; i += 1) {
            const key = keys[i];
            if (typeof key !== "string") fail("CORRUPT", "dictionary key is not a string");
            result[key] = parseObject(beUint(view, valuesAt + i * objectRefSize, objectRefSize), depth + 1);
          }
          value = result;
          break;
        }
        default:
          fail("CORRUPT", `unknown object type 0x${type.toString(16)}`);
      }
      memo.set(index, value);
      return value;
    } finally {
      visiting.delete(index);
    }
  }

  return parseObject(topObject, 0);
}
