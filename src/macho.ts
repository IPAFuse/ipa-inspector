// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
import { inflateEntry, inflateHead } from "./inflate";
import { IPA_MAX_EXECUTABLE_HEAD_BYTES, IPA_MAX_EXECUTABLE_PREFIX_BYTES } from "./limits";
import {
  DEFLATE_METHOD,
  STORED_METHOD,
  readEntryData,
  readEntryDataPrefix,
  type ZipDirectory,
  type ZipEntryInfo,
} from "./zip-range";

/**
 * 主可执行文件（Mach-O）的“二进制事实”：是否 FairPlay 加密、架构、编译平台、有无签名块。
 *
 * 这是 IPA 签名前最该知道的一件事：加密的 IPA（cryptid=1，多为 App Store 导出包）重签后无法运行。
 *
 * 内存行为：不管主程序有几百 MB，这里只读它开头的一小段——压缩流最多读
 * IPA_MAX_EXECUTABLE_PREFIX_BYTES 字节，解压输出一够 IPA_MAX_EXECUTABLE_HEAD_BYTES 就停
 * （inflate.ts 的流式上限）。内存占用与 IPA 体积无关，与主程序体积也无关。
 *
 * fat 多架构包： fat 头里有全部切片的架构表，所以架构能完整列出；但只有第一个切片的
 * 头部会被真正解析（后续切片在文件靠后的位置），加密标志以第一个切片为准。
 *
 * 隐私：不发任何网络请求；解析失败只给出结构化的 status，绝不影响 Info.plist 的结果。
 */

const MH_MAGIC = 0xfeedface;
const MH_MAGIC_64 = 0xfeedfacf;
const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;

const LC_CODE_SIGNATURE = 0x1d;
const LC_ENCRYPTION_INFO = 0x21;
const LC_ENCRYPTION_INFO_64 = 0x2c;
const LC_VERSION_MIN_MACOSX = 0x24;
const LC_VERSION_MIN_IPHONEOS = 0x25;
const LC_VERSION_MIN_TVOS = 0x2f;
const LC_VERSION_MIN_WATCHOS = 0x30;
const LC_BUILD_VERSION = 0x32;

/** LC_ENCRYPTION_INFO(_64) 与 LC_BUILD_VERSION 的结构体长度（含 cmd 与 cmdsize 本身）。 */
const ENCRYPTION_CMD_BYTES = 20;
const BUILD_CMD_BYTES = 24;
const VERSION_MIN_CMD_BYTES = 16;
const CODE_SIGNATURE_CMD_BYTES = 12;

/** Mach-O thin 头的大小：32 位 28 字节、64 位 32 字节（多一个保留字段）；比 28 还短读不出任何头。 */
const THIN_HEADER_32_BYTES = 28;
const THIN_HEADER_64_BYTES = 32;
/** fat 切片数超过这个数就不认（Java class 文件同样以 cafebabe 开头，版本号会被这一步拦下）。 */
const MAX_FAT_SLICES = 8;
/** load commands 条数上限：真实应用几十条，伪造的大 ncmds 到这里为止。 */
const MAX_LOAD_COMMANDS = 8192;

const CPU_X86 = 0x00000007;
const CPU_X86_64 = 0x01000007;
const CPU_ARM = 0x0000000c;
const CPU_ARM64 = 0x0100000c;
const CPU_POWERPC = 0x00000012;
const CPU_POWERPC64 = 0x01000012;
/** cpusubtype 的高 4 位是能力位（如 arm64e 的 pointer auth），比较时要去掉。 */
const CPU_SUBTYPE_MASK = 0x0fffffff;

export type MachoSlice = {
  /** lipo 风格的架构名：arm64 / arm64e / armv7 / x86_64 / i386…；认不出时是 cputype_0x…。 */
  arch: string;
  cputype: number;
  cpusubtype: number;
  /** LC_ENCRYPTION_INFO(_64) 的 cryptid：0 未加密、1 FairPlay 加密；null = 该切片没有这条命令。 */
  cryptid: number | null;
  cryptSize: number | null;
  /** load commands 里声明了 LC_CODE_SIGNATURE（只看头部声明，不解析签名内容本身）。 */
  hasCodeSignature: boolean;
  platform: string | null;
  minOsVersion: string | null;
  sdkVersion: string | null;
  /** 该切片的 Mach-O 头是否真的被读到并解析过；fat 的后续切片只有架构名单。 */
  inspected: boolean;
};

export type ExecutableStatus =
  | "ok"
  | "no_name"
  | "no_entry"
  | "too_small"
  | "not_macho"
  | "unreadable"
  | "no_decompressor";

export type ExecutableFact = {
  status: ExecutableStatus;
  fat: boolean;
  slices: MachoSlice[];
  /** 实际解析过 Mach-O 头的切片数（fat 包通常只有第一个）。 */
  inspectedSliceCount: number;
  /** 读取被头部上限截断（或第一个切片在上限之外），load commands 可能没有读完。 */
  headTruncated: boolean;
};

/** 加密三态：解析过至少一个切片才谈得上加密与否；任何切片 cryptid=1 都按加密警示。 */
export function encryptionState(fact: ExecutableFact): "encrypted" | "unencrypted" | "unknown" {
  const inspected = fact.slices.filter(slice => slice.inspected);
  if (fact.status !== "ok" || inspected.length === 0) return "unknown";
  return inspected.some(slice => slice.cryptid === 1) ? "encrypted" : "unencrypted";
}

const PLATFORMS: Record<number, string> = {
  1: "macOS",
  2: "iOS",
  3: "tvOS",
  4: "watchOS",
  5: "bridgeOS",
  6: "macCatalyst",
  7: "ios-simulator",
  8: "tvos-simulator",
  9: "watchos-simulator",
  10: "visionOS",
};

function platformName(value: number): string | null {
  return PLATFORMS[value] ?? (value === LC_VERSION_MIN_MACOSX
    ? "macOS"
    : value === LC_VERSION_MIN_IPHONEOS
      ? "iOS"
      : value === LC_VERSION_MIN_TVOS
        ? "tvOS"
        : value === LC_VERSION_MIN_WATCHOS ? "watchOS" : null);
}

/** X.Y.Z 打包成的 u32（minos / sdk），还原成点分版本号。 */
function formatVersion(packed: number): string {
  return `${(packed >>> 16) & 0xff}.${(packed >>> 8) & 0xff}.${packed & 0xff}`;
}

function archName(cputype: number, cpusubtype: number): string {
  const subtype = cpusubtype & CPU_SUBTYPE_MASK;
  switch (cputype) {
    case CPU_X86:
      return "i386";
    case CPU_X86_64:
      return "x86_64";
    case CPU_ARM:
      if (subtype === 6) return "armv6";
      if (subtype === 9) return "armv7";
      if (subtype === 11) return "armv7s";
      if (subtype === 12) return "armv7k";
      return "arm";
    case CPU_ARM64:
      return subtype === 2 ? "arm64e" : "arm64";
    case CPU_POWERPC:
      return "powerpc";
    case CPU_POWERPC64:
      return "powerpc64";
    default:
      return `cputype_0x${cputype.toString(16)}`;
  }
}

function emptySlice(cputype: number, cpusubtype: number, inspected: boolean): MachoSlice {
  return {
    arch: archName(cputype, cpusubtype),
    cputype,
    cpusubtype,
    cryptid: null,
    cryptSize: null,
    hasCodeSignature: false,
    platform: null,
    minOsVersion: null,
    sdkVersion: null,
    inspected,
  };
}

type ThinParse = { slice: MachoSlice; headTruncated: boolean } | { invalid: "magic" } | { invalid: "short" };

/** 解析 offset 处的一个 thin Mach-O 头；只读 header + load commands，越界即停。 */
function parseThinAt(bytes: Uint8Array, offset: number): ThinParse {
  if (offset < 0 || offset + 4 > bytes.byteLength) return { invalid: "short" };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const leMagic = view.getUint32(offset, true);
  const beMagic = view.getUint32(offset, false);
  let le: boolean;
  let is64: boolean;
  if (leMagic === MH_MAGIC || leMagic === MH_MAGIC_64) {
    le = true;
    is64 = leMagic === MH_MAGIC_64;
  } else if (beMagic === MH_MAGIC || beMagic === MH_MAGIC_64) {
    le = false;
    is64 = beMagic === MH_MAGIC_64;
  } else {
    return { invalid: "magic" };
  }
  const headerSize = is64 ? THIN_HEADER_64_BYTES : THIN_HEADER_32_BYTES;
  if (offset + headerSize > bytes.byteLength) return { invalid: "short" };

  const u32 = (at: number) => view.getUint32(offset + at, le);
  const cputype = u32(4);
  const cpusubtype = u32(8);
  const ncmds = u32(16);
  const sizeofcmds = u32(20);
  const slice = emptySlice(cputype, cpusubtype, true);

  const sliceBytesAvailable = bytes.byteLength - offset;
  let at = headerSize;
  let seen = 0;
  while (seen < Math.min(ncmds, MAX_LOAD_COMMANDS) && at + 8 <= sliceBytesAvailable && at + 8 <= headerSize + sizeofcmds) {
    const cmd = u32(at);
    const size = u32(at + 4);
    // cmdsize 至少 8 字节且必须落在声明的命令区内：伪造的 size 到这里就停，已经读到的照常上报。
    if (size < 8 || at + size > headerSize + sizeofcmds || at + size > sliceBytesAvailable) break;
    const body = at + 8;
    if ((cmd === LC_ENCRYPTION_INFO || cmd === LC_ENCRYPTION_INFO_64) && size >= ENCRYPTION_CMD_BYTES) {
      slice.cryptSize = u32(body + 4);
      slice.cryptid = u32(body + 8);
    } else if (cmd === LC_CODE_SIGNATURE && size >= CODE_SIGNATURE_CMD_BYTES) {
      slice.hasCodeSignature = true;
    } else if (cmd === LC_BUILD_VERSION && size >= BUILD_CMD_BYTES) {
      slice.platform = platformName(u32(body));
      slice.minOsVersion = formatVersion(u32(body + 4));
      slice.sdkVersion = formatVersion(u32(body + 8));
    } else if (
      (cmd === LC_VERSION_MIN_MACOSX || cmd === LC_VERSION_MIN_IPHONEOS || cmd === LC_VERSION_MIN_TVOS || cmd === LC_VERSION_MIN_WATCHOS)
      && size >= VERSION_MIN_CMD_BYTES
    ) {
      slice.platform = platformName(cmd);
      slice.minOsVersion = formatVersion(u32(body));
      slice.sdkVersion = formatVersion(u32(body + 4));
    }
    at += size;
    seen += 1;
  }
  const commandsComplete = sizeofcmds <= sliceBytesAvailable - headerSize && seen >= ncmds && ncmds <= MAX_LOAD_COMMANDS;
  return { slice, headTruncated: !commandsComplete };
}

type FatArch = { cputype: number; cpusubtype: number; offset: number; size: number };

/** fat 头的切片表；结构不合理（含 Java class 冒充）返回 null。 */
function parseFatTable(bytes: Uint8Array): FatArch[] | null {
  if (bytes.byteLength < 8) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const beMagic = view.getUint32(0, false);
  const leMagic = view.getUint32(0, true);
  let big: boolean;
  let is64: boolean;
  if (beMagic === FAT_MAGIC || beMagic === FAT_MAGIC_64) {
    big = true;
    is64 = beMagic === FAT_MAGIC_64;
  } else if (leMagic === FAT_MAGIC || leMagic === FAT_MAGIC_64) {
    big = false;
    is64 = leMagic === FAT_MAGIC_64;
  } else {
    return null;
  }
  // DataView 的第二个参数是 littleEndian：fat 头按大端存，所以 big 时要传 false。
  const little = !big;
  const count = view.getUint32(4, little);
  if (count < 1 || count > MAX_FAT_SLICES) return null;
  const entrySize = is64 ? 32 : 20;
  if (bytes.byteLength < 8 + count * entrySize) return null;
  const archs: FatArch[] = [];
  for (let index = 0; index < count; index += 1) {
    const at = 8 + index * entrySize;
    const cputype = view.getUint32(at, little);
    const cpusubtype = view.getUint32(at + 4, little);
    const offset = is64 ? Number(view.getBigUint64(at + 8, little)) : view.getUint32(at + 8, little);
    const size = is64 ? Number(view.getBigUint64(at + 16, little)) : view.getUint32(at + 12, little);
    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(size)) return null;
    archs.push({ cputype, cpusubtype, offset, size });
  }
  return archs;
}

export type MachoHeadParse =
  | { kind: "thin"; slice: MachoSlice; headTruncated: boolean }
  | { kind: "fat"; slices: MachoSlice[]; inspectedSliceCount: number; headTruncated: boolean }
  | { kind: "too_small" }
  | { kind: "not_macho"; detail: string };

/**
 * 解析主程序开头的一段字节。fat 包列出全部切片的架构、解析第一个切片；
 * thin 包解析唯一切片；既不是 thin 也不是结构合理的 fat，就给出 not_macho / too_small。
 */
export function parseMachoHead(bytes: Uint8Array): MachoHeadParse {
  if (bytes.byteLength < 4) return { kind: "too_small" };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const beMagic = view.getUint32(0, false);
  const leMagic = view.getUint32(0, true);
  const fatMagic = beMagic === FAT_MAGIC || beMagic === FAT_MAGIC_64 || leMagic === FAT_MAGIC || leMagic === FAT_MAGIC_64;

  if (fatMagic) {
    const table = parseFatTable(bytes);
    if (!table) return { kind: "not_macho", detail: "the fat header structure is implausible" };
    const slices = table.map(arch => emptySlice(arch.cputype, arch.cpusubtype, false));
    let inspectedSliceCount = 0;
    let headTruncated = true;
    const first = table[0];
    // 第一个切片通常紧跟在 fat 头后面（页对齐）；在已读取的头部范围内才能解析。
    if (first.offset <= 0x7fffffff && first.offset + 4 <= bytes.byteLength) {
      const parsed = parseThinAt(bytes, first.offset);
      if (parsed && !("invalid" in parsed)) {
        slices[0] = { ...parsed.slice, inspected: true };
        inspectedSliceCount = 1;
        headTruncated = parsed.headTruncated;
      }
    }
    return { kind: "fat", slices, inspectedSliceCount, headTruncated };
  }

  const thin = parseThinAt(bytes, 0);
  if (!("invalid" in thin)) return { kind: "thin", slice: thin.slice, headTruncated: thin.headTruncated };
  // 比 28 字节还短的输入连一个头都放不下（thin 32 位 28 字节、fat 表 28 字节起），按“太小”而不是“格式不对”。
  if (bytes.byteLength < THIN_HEADER_32_BYTES) return { kind: "too_small" };
  return { kind: "not_macho", detail: `header magic 0x${beMagic.toString(16)} is not a Mach-O magic` };
}

const hasBuiltInDecompressor = (): boolean =>
  typeof (globalThis as { DecompressionStream?: unknown }).DecompressionStream === "function";

/**
 * 从 ZIP 里读出主程序头部并解析。只按需读头部这一小段（见文件头注释）；
 * 任何失败都以结构化的 status 返回，由调用方决定展示方式。
 */
export async function inspectExecutable(directory: ZipDirectory, entry: ZipEntryInfo): Promise<ExecutableFact> {
  const skipped = (status: ExecutableStatus): ExecutableFact => ({
    status,
    fat: false,
    slices: [],
    inspectedSliceCount: 0,
    headTruncated: false,
  });
  try {
    let head: Uint8Array | null;
    if (entry.method === STORED_METHOD) {
      // 未压缩条目直接从文件里取头部区间，精确且便宜。
      head = await readEntryDataPrefix(directory, entry, IPA_MAX_EXECUTABLE_HEAD_BYTES);
    } else if (entry.method === DEFLATE_METHOD) {
      if (hasBuiltInDecompressor()) {
        // 只解压头部：压缩流最多读 1 MiB，解压输出一够上限就停，绝不碰整个条目。
        const prefix = await readEntryDataPrefix(directory, entry, IPA_MAX_EXECUTABLE_PREFIX_BYTES);
        head = await inflateHead(prefix, IPA_MAX_EXECUTABLE_HEAD_BYTES);
      } else if (entry.uncompressedSize <= IPA_MAX_EXECUTABLE_HEAD_BYTES) {
        // 老浏览器没有内建解压：只有当条目整体不超过头部上限时才走 JSZip 整体解压的退路。
        head = await inflateEntry(entry, await readEntryData(directory, entry), IPA_MAX_EXECUTABLE_HEAD_BYTES);
      } else {
        return skipped("no_decompressor");
      }
    } else {
      return skipped("unreadable");
    }

    const parsed = parseMachoHead(head ?? new Uint8Array(0));
    switch (parsed.kind) {
      case "thin":
        return { status: "ok", fat: false, slices: [parsed.slice], inspectedSliceCount: 1, headTruncated: parsed.headTruncated };
      case "fat":
        return {
          status: "ok",
          fat: true,
          slices: parsed.slices,
          inspectedSliceCount: parsed.inspectedSliceCount,
          headTruncated: parsed.headTruncated,
        };
      case "too_small":
        return skipped("too_small");
      default:
        return skipped("not_macho");
    }
  } catch {
    // 压缩流损坏、条目不可读等都按“读不出”处理：二进制事实只是附加信息，不能拖垮 Info.plist 的结果。
    return skipped("unreadable");
  }
}
