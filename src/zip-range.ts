// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
/**
 * 按需读取 ZIP：只读文件末尾的目录区（条目名单）和被点名的那个条目，不把整个文件读进内存。
 *
 * 一个 IPA 动辄几百 MB，而检查只需要目录和其中一个几 KB 的 Info.plist。这里通过
 * ByteSource（Blob 用 slice()，内存里的字节用 subarray）只取这两小块，内存占用与
 * 文件大小无关——这是手机浏览器不崩标签页的前提。解压在 inflate.ts；格式依据 PKWARE APPNOTE。
 */

export type ZipReadErrorKind =
  | "corrupt"
  | "encrypted"
  | "unreadable"
  | "unsupported_method"
  | "plist_too_large";

export class ZipReadError extends Error {
  readonly kind: ZipReadErrorKind;

  constructor(kind: ZipReadErrorKind, message: string) {
    super(message);
    this.name = "ZipReadError";
    this.kind = kind;
  }
}

/** 可按区间读取的字节来源。区间为 [start, end)，必须落在 0..size 内。 */
export interface ByteSource {
  size: number;
  read(start: number, end: number): Promise<Uint8Array>;
}

export interface ZipEntryInfo {
  name: string;
  /** 通用标志位：bit0 加密，bit3 带数据描述符，bit11 文件名为 UTF-8。 */
  flags: number;
  method: number;
  compressedSize: number;
  uncompressedSize: number;
  /** 本地文件头相对 ZIP 起点的偏移（不含 archive.base）。 */
  localOffset: number;
}

export interface ZipDirectory {
  source: ByteSource;
  /** 条目偏移的基准：普通 ZIP 为 0；前面带附加数据（如自解压头）的档案不为 0。 */
  base: number;
  entries: ZipEntryInfo[];
}

const END_SIGNATURE = 0x06054b50;
const END_BYTES = 22;
const MAX_COMMENT_BYTES = 0xffff;
const ZIP64_END_SIGNATURE = 0x06064b50;
const ZIP64_END_BYTES = 56;
const ZIP64_LOCATOR_SIGNATURE = 0x07064b50;
const ZIP64_LOCATOR_BYTES = 20;
const CENTRAL_SIGNATURE = 0x02014b50;
const CENTRAL_BYTES = 46;
const LOCAL_SIGNATURE = 0x04034b50;
const LOCAL_BYTES = 30;
const ZIP64_EXTRA_ID = 0x0001;
const ENCRYPTED_FLAG = 0x0001;
const ZIP64_PLACEHOLDER = 0xffffffff;

export const STORED_METHOD = 0;
export const DEFLATE_METHOD = 8;
/** 目录区封顶 32 MiB（够放下三十多万个条目），防止伪造的目录把内存吃光。 */
export const MAX_CENTRAL_DIRECTORY_BYTES = 32 * 1024 * 1024;
/** 单个条目最多读这么多压缩字节；这里只是兜底，调用方会按需给更紧的上限。 */
export const MAX_ENTRY_BYTES = 64 * 1024 * 1024;

const nameDecoder = new TextDecoder();
const u16 = (bytes: Uint8Array, at: number) => bytes[at] | (bytes[at + 1] << 8);
const u32 = (bytes: Uint8Array, at: number) =>
  (bytes[at] | (bytes[at + 1] << 8) | (bytes[at + 2] << 16) | (bytes[at + 3] << 24)) >>> 0;

function u64(bytes: Uint8Array, at: number): number {
  const value = u32(bytes, at + 4) * 0x100000000 + u32(bytes, at);
  if (!Number.isSafeInteger(value)) throw new ZipReadError("corrupt", "an archive field is too large to process");
  return value;
}

/** 把输入统一成可按区间读取的来源：Blob 按需切片，已在内存里的字节直接切视图的副本。 */
export function sourceOf(input: Blob | ArrayBuffer | Uint8Array | ByteSource): ByteSource {
  // 已经是按区间读取的来源就直接用（测试用它模拟几百 MB 的大文件而不用真分配内存）。
  const candidate = input as Partial<ByteSource> | null;
  if (candidate && typeof candidate.size === "number" && typeof candidate.read === "function") {
    return candidate as ByteSource;
  }
  if (input instanceof Blob) {
    const blob = input;
    return {
      size: blob.size,
      read: async (start, end) => new Uint8Array(await blob.slice(start, end).arrayBuffer()),
    };
  }
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input as ArrayBuffer | Uint8Array);
  return { size: bytes.byteLength, read: async (start, end) => bytes.slice(start, end) };
}

/** 读取一段必须完整落在文件内的区间；越界算档案损坏，读不出来算文件不可读。 */
export async function readExact(source: ByteSource, start: number, end: number): Promise<Uint8Array> {
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end < start || end > source.size) {
    throw new ZipReadError("corrupt", "the archive structure points outside the file");
  }
  let bytes: Uint8Array;
  try {
    bytes = await source.read(start, end);
  } catch (error) {
    throw new ZipReadError("unreadable", error instanceof Error ? error.message : "the file could not be read");
  }
  if (bytes.byteLength !== end - start) throw new ZipReadError("corrupt", "the file is shorter than its directory claims");
  return bytes;
}

/** 读文件开头的 ZIP 签名，用来区分“根本不是压缩包”和“压缩包损坏”。 */
export async function looksLikeZip(source: ByteSource): Promise<boolean> {
  if (source.size < 2) return false;
  const head = await readExact(source, 0, 2);
  return head[0] === 0x50 && head[1] === 0x4b;
}

export async function readCentralDirectory(source: ByteSource): Promise<ZipDirectory> {
  // 结束记录在文件末尾，前面可能有注释、ZIP64 定位记录和 ZIP64 结束记录，一次把它们都读进来。
  const tailBytes = Math.min(source.size, END_BYTES + MAX_COMMENT_BYTES + ZIP64_LOCATOR_BYTES + ZIP64_END_BYTES);
  const tailStart = source.size - tailBytes;
  const tail = await readExact(source, tailStart, source.size);

  // 从末尾往前找结束记录。注释里也可能出现同样的签名字节，所以优先认“记录正好在文件末尾结束”的
  // 那一个；实在没有（结束记录后面被追加过数据）才退而取离末尾最近的那个。
  let endAt = -1;
  let nearestAt = -1;
  for (let at = tail.byteLength - END_BYTES; at >= 0; at -= 1) {
    if (u32(tail, at) !== END_SIGNATURE) continue;
    const commentBytes = u16(tail, at + 20);
    if (at + END_BYTES + commentBytes === tail.byteLength) {
      endAt = at;
      break;
    }
    if (nearestAt < 0 && at + END_BYTES + commentBytes <= tail.byteLength) nearestAt = at;
  }
  if (endAt < 0) endAt = nearestAt;
  if (endAt < 0) throw new ZipReadError("corrupt", "no end-of-central-directory record at the end of the file");
  if (u16(tail, endAt + 4) !== 0 || u16(tail, endAt + 6) !== 0) throw new ZipReadError("corrupt", "multi-disk archives are not supported");

  const endOffset = tailStart + endAt;
  let directoryEnd = endOffset;
  let directorySize = u32(tail, endAt + 12);
  let directoryOffset = u32(tail, endAt + 16);
  if (directorySize === ZIP64_PLACEHOLDER || directoryOffset === ZIP64_PLACEHOLDER || u16(tail, endAt + 10) === 0xffff) {
    // ZIP64：结束记录里只是占位值，真实的位置和大小在它前面的 ZIP64 结束记录里。
    const locator = await readExact(source, endOffset - ZIP64_LOCATOR_BYTES, endOffset);
    if (u32(locator, 0) !== ZIP64_LOCATOR_SIGNATURE || u32(locator, 4) !== 0) {
      throw new ZipReadError("corrupt", "invalid ZIP64 end-of-central-directory locator");
    }
    const zip64EndOffset = u64(locator, 8);
    const zip64End = await readExact(source, zip64EndOffset, zip64EndOffset + ZIP64_END_BYTES);
    if (u32(zip64End, 0) !== ZIP64_END_SIGNATURE || u32(zip64End, 16) !== 0 || u32(zip64End, 20) !== 0) {
      throw new ZipReadError("corrupt", "invalid ZIP64 end-of-central-directory record");
    }
    directorySize = u64(zip64End, 40);
    directoryOffset = u64(zip64End, 48);
    directoryEnd = zip64EndOffset;
  }
  if (directorySize > MAX_CENTRAL_DIRECTORY_BYTES) throw new ZipReadError("corrupt", "the central directory is implausibly large");

  // 目录区紧挨着结束记录；差值就是 ZIP 起点前面的附加数据长度。
  const base = directoryEnd - directorySize - directoryOffset;
  if (base < 0) throw new ZipReadError("corrupt", "the central directory is located before the start of the file");
  const directoryStart = base + directoryOffset;
  const bytes = await readExact(source, directoryStart, directoryStart + directorySize);
  return { source, base, entries: parseCentralDirectory(bytes) };
}

function parseCentralDirectory(bytes: Uint8Array): ZipEntryInfo[] {
  const entries: ZipEntryInfo[] = [];
  let at = 0;
  while (at < bytes.byteLength) {
    if (bytes.byteLength - at < CENTRAL_BYTES || u32(bytes, at) !== CENTRAL_SIGNATURE) {
      throw new ZipReadError("corrupt", "the central directory is truncated or damaged");
    }
    const flags = u16(bytes, at + 8);
    const method = u16(bytes, at + 10);
    let compressedSize = u32(bytes, at + 20);
    let uncompressedSize = u32(bytes, at + 24);
    const nameBytes = u16(bytes, at + 28);
    const extraBytes = u16(bytes, at + 30);
    const commentBytes = u16(bytes, at + 32);
    let localOffset = u32(bytes, at + 42);
    const end = at + CENTRAL_BYTES + nameBytes + extraBytes + commentBytes;
    if (end > bytes.byteLength) throw new ZipReadError("corrupt", "a central directory entry runs past the end of the directory");

    if (uncompressedSize === ZIP64_PLACEHOLDER || compressedSize === ZIP64_PLACEHOLDER || localOffset === ZIP64_PLACEHOLDER) {
      // ZIP64 扩展字段按固定顺序补全被写成占位值的项：解压大小、压缩大小、本地文件头偏移。
      let extra = at + CENTRAL_BYTES + nameBytes;
      const extraEnd = extra + extraBytes;
      let found = false;
      while (extra + 4 <= extraEnd) {
        const id = u16(bytes, extra);
        const size = u16(bytes, extra + 2);
        if (extra + 4 + size > extraEnd) break;
        if (id === ZIP64_EXTRA_ID) {
          let field = extra + 4;
          const take = () => {
            if (field + 8 > extra + 4 + size) throw new ZipReadError("corrupt", "the ZIP64 extended field is too short");
            const value = u64(bytes, field);
            field += 8;
            return value;
          };
          if (uncompressedSize === ZIP64_PLACEHOLDER) uncompressedSize = take();
          if (compressedSize === ZIP64_PLACEHOLDER) compressedSize = take();
          if (localOffset === ZIP64_PLACEHOLDER) localOffset = take();
          found = true;
          break;
        }
        extra += 4 + size;
      }
      if (!found) throw new ZipReadError("corrupt", "a ZIP64 entry is missing its extended field");
    }

    entries.push({
      name: nameDecoder.decode(bytes.subarray(at + CENTRAL_BYTES, at + CENTRAL_BYTES + nameBytes)),
      flags,
      method,
      compressedSize,
      uncompressedSize,
      localOffset,
    });
    at = end;
  }
  return entries;
}

/** 读出一个条目的压缩字节。大小以目录区为准，所以带数据描述符的条目也能正确读出。 */
export async function readEntryData(directory: ZipDirectory, entry: ZipEntryInfo): Promise<Uint8Array> {
  if (entry.flags & ENCRYPTED_FLAG) throw new ZipReadError("encrypted", "the entry is password-protected");
  if (entry.method !== STORED_METHOD && entry.method !== DEFLATE_METHOD) {
    throw new ZipReadError("unsupported_method", `compression method ${entry.method} is not supported`);
  }
  if (entry.compressedSize > MAX_ENTRY_BYTES) throw new ZipReadError("corrupt", "the entry is implausibly large");
  return readEntryDataRange(directory, entry, entry.compressedSize);
}

/**
 * 只读一个条目压缩数据的前缀（最多 maxBytes 字节）：主程序头部按需解压用。
 * 绝不读整个条目——主程序可以有几百 MB，而头部只要开头一小段。
 */
export async function readEntryDataPrefix(directory: ZipDirectory, entry: ZipEntryInfo, maxBytes: number): Promise<Uint8Array> {
  if (entry.flags & ENCRYPTED_FLAG) throw new ZipReadError("encrypted", "the entry is password-protected");
  if (entry.method !== STORED_METHOD && entry.method !== DEFLATE_METHOD) {
    throw new ZipReadError("unsupported_method", `compression method ${entry.method} is not supported`);
  }
  return readEntryDataRange(directory, entry, Math.min(entry.compressedSize, maxBytes));
}

async function readEntryDataRange(directory: ZipDirectory, entry: ZipEntryInfo, length: number): Promise<Uint8Array> {
  const { source, base } = directory;
  const headerOffset = base + entry.localOffset;
  const header = await readExact(source, headerOffset, headerOffset + LOCAL_BYTES);
  if (u32(header, 0) !== LOCAL_SIGNATURE) throw new ZipReadError("corrupt", "a local file header does not match its directory entry");
  const dataStart = headerOffset + LOCAL_BYTES + u16(header, 26) + u16(header, 28);
  return readExact(source, dataStart, dataStart + length);
}
