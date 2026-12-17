// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
/**
 * 纯浏览器端的 .ipa 静态检查（client-only，不经过任何服务端）。
 *
 * 内存行为：不把整个 .ipa 读进内存。只按需读文件末尾的中央目录（条目名单）和 Info.plist
 * 这一个条目的字节（zip-range.ts）；解压只针对 Info.plist，输出一超过上限就停止
 * （inflate.ts）。内存占用与 IPA 体积无关，所以几百 MB 到 1 GB 以上的包在手机上也能查。
 *
 * 隐私：函数不发起任何网络请求，也不会把文件内容写进日志/上报。
 */
import { PlistParseError, parsePlist } from "./plist";
import { IPA_MAX_FILE_BYTES, IPA_MAX_INFO_PLIST_BYTES } from "./limits";
import { inflateEntry } from "./inflate";
import { inspectExecutable, type ExecutableFact, type ExecutableStatus } from "./macho";
import {
  ZipReadError,
  looksLikeZip,
  readCentralDirectory,
  readEntryData,
  sourceOf,
  type ByteSource,
  type ZipEntryInfo,
} from "./zip-range";

// 开源包的演示页（outputs/oss-ipa-partner-search）也用同一个入口拿加密三态。
export { encryptionState } from "./macho";

export type IpaInspectFailure =
  | "IPA_TOO_LARGE"
  | "NOT_A_ZIP"
  | "ZIP_ENCRYPTED"
  | "ZIP_CORRUPT"
  | "NO_APP_BUNDLE"
  | "INFO_PLIST_MISSING"
  | "INFO_PLIST_EMPTY"
  | "INFO_PLIST_TOO_LARGE"
  | "PLIST_UNSUPPORTED"
  | "FILE_UNREADABLE";

export type IpaInfo = {
  /** 例如 "Payload/Demo.app"。 */
  appBundlePath: string;
  /** CFBundleDisplayName，缺失时回退 CFBundleName。 */
  appName: string | null;
  bundleId: string | null;
  /** CFBundleShortVersionString。 */
  version: string | null;
  build: string | null;
  minimumOsVersion: string | null;
  supportedPlatforms: string[];
  sdkName: string | null;
  platformVersion: string | null;
  executableName: string | null;
  fileSizeBytes: number;
  /** .app 根下是否存在 embedded.mobileprovision（仅按 ZIP 条目名判断的静态事实）。 */
  hasMobileprovision: boolean;
  /** .app 根下是否存在 _CodeSignature 目录（仅按 ZIP 条目名判断的静态事实）。 */
  hasCodeSignature: boolean;
  /**
   * 主程序（Mach-O）头部的二进制事实：FairPlay 加密、架构、平台、签名块。
   * 只按需读主程序开头一小段；任何解析失败都只体现在 binary.status 上，
   * 绝不影响上面从 Info.plist 读出的字段。
   */
  binary: ExecutableFact;
};

export type IpaInspection =
  | { ok: true; info: IpaInfo }
  | { ok: false; reason: IpaInspectFailure; detail?: string };

export type IpaInspectOptions = {
  maxFileBytes?: number;
  maxInfoPlistBytes?: number;
};

/** 压缩后的 Info.plist 最多比声明的大小多出这么多字节；再多就不读进内存。 */
const COMPRESSED_SLACK_BYTES = 64 * 1024;

function pickString(fields: Record<string, unknown>, key: string): string | null {
  const value = fields[key];
  return typeof value === "string" && value.length > 0 ? value : null;
}

/** CFBundleVersion 偶尔会被写成整数；字符串化后展示。 */
function pickStringOrNumber(fields: Record<string, unknown>, key: string): string | null {
  const value = fields[key];
  if (typeof value === "string" && value.length > 0) return value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return null;
}

function failure(reason: IpaInspectFailure, detail?: string): IpaInspection {
  return detail === undefined ? { ok: false, reason } : { ok: false, reason, detail };
}

function detailOf(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 160);
}

function zipFailure(error: unknown): IpaInspection {
  if (!(error instanceof ZipReadError)) return failure("ZIP_CORRUPT", detailOf(error));
  switch (error.kind) {
    case "encrypted":
      return failure("ZIP_ENCRYPTED");
    case "unreadable":
      return failure("FILE_UNREADABLE");
    case "unsupported_method":
      return failure("PLIST_UNSUPPORTED", error.message.slice(0, 160));
    case "plist_too_large":
      return failure("INFO_PLIST_TOO_LARGE", error.message.slice(0, 160));
    default:
      return failure("ZIP_CORRUPT", error.message.slice(0, 160));
  }
}

const isFile = (entry: ZipEntryInfo | undefined): entry is ZipEntryInfo => Boolean(entry && !entry.name.endsWith("/"));

export async function inspectIpa(input: Blob | ArrayBuffer | Uint8Array | ByteSource, options: IpaInspectOptions = {}): Promise<IpaInspection> {
  const maxFileBytes = options.maxFileBytes ?? IPA_MAX_FILE_BYTES;
  const maxInfoPlistBytes = options.maxInfoPlistBytes ?? IPA_MAX_INFO_PLIST_BYTES;

  let source: ByteSource;
  try {
    source = sourceOf(input);
  } catch {
    return failure("FILE_UNREADABLE");
  }
  if (source.size > maxFileBytes) return failure("IPA_TOO_LARGE", `${source.size} bytes`);

  let directory: Awaited<ReturnType<typeof readCentralDirectory>>;
  try {
    // 不是 ZIP 的输入（没有 PK 签名）提前拒绝，让“根本不是压缩包”与“压缩包损坏”区分开；
    // 空文件按“不是压缩包”处理。
    if (!(await looksLikeZip(source))) return failure("NOT_A_ZIP");
    directory = await readCentralDirectory(source);
  } catch (error) {
    return zipFailure(error);
  }

  // 同名条目以后出现的为准。
  const entries = new Map(directory.entries.map(entry => [entry.name, entry] as const));
  const names = [...entries.keys()];
  const appDir = names.map(name => /^Payload\/[^/]+\.app\//.exec(name)?.[0]).find(Boolean);
  if (!appDir) return failure("NO_APP_BUNDLE");

  const hasMobileprovision = isFile(entries.get(`${appDir}embedded.mobileprovision`));
  const hasCodeSignature = names.some(name => name.startsWith(`${appDir}_CodeSignature/`));

  const infoEntry = entries.get(`${appDir}Info.plist`);
  if (!isFile(infoEntry)) return failure("INFO_PLIST_MISSING");

  // 先看目录里声明的大小，再看压缩字节数：两者都可能撒谎，真正的兜底在解压时的输出上限。
  if (infoEntry.uncompressedSize > maxInfoPlistBytes) return failure("INFO_PLIST_TOO_LARGE", `${infoEntry.uncompressedSize} bytes`);
  if (infoEntry.compressedSize > maxInfoPlistBytes + COMPRESSED_SLACK_BYTES) {
    return failure("INFO_PLIST_TOO_LARGE", `${infoEntry.compressedSize} compressed bytes`);
  }

  let plistBytes: Uint8Array;
  try {
    plistBytes = await inflateEntry(infoEntry, await readEntryData(directory, infoEntry), maxInfoPlistBytes);
  } catch (error) {
    return zipFailure(error);
  }
  if (plistBytes.byteLength === 0) return failure("INFO_PLIST_EMPTY");

  let root: unknown;
  try {
    root = parsePlist(plistBytes);
  } catch (error) {
    const detail = error instanceof PlistParseError ? `${error.code}: ${error.message}` : String(error).slice(0, 160);
    return failure("PLIST_UNSUPPORTED", detail);
  }
  if (root === null || typeof root !== "object" || Array.isArray(root)) {
    return failure("PLIST_UNSUPPORTED", "Info.plist root is not a dictionary");
  }
  const fields = root as Record<string, unknown>;

  const rawPlatforms = fields["CFBundleSupportedPlatforms"];
  const supportedPlatforms = Array.isArray(rawPlatforms)
    ? rawPlatforms.filter((value): value is string => typeof value === "string")
    : typeof rawPlatforms === "string" ? [rawPlatforms] : [];

  const executableName = pickString(fields, "CFBundleExecutable");
  const binary = await executableFact(directory, entries, appDir, executableName);

  return {
    ok: true,
    info: {
      appBundlePath: appDir.replace(/\/$/, ""),
      appName: pickString(fields, "CFBundleDisplayName") ?? pickString(fields, "CFBundleName"),
      bundleId: pickString(fields, "CFBundleIdentifier"),
      version: pickString(fields, "CFBundleShortVersionString"),
      build: pickStringOrNumber(fields, "CFBundleVersion"),
      minimumOsVersion: pickString(fields, "MinimumOSVersion"),
      supportedPlatforms,
      sdkName: pickString(fields, "DTSDKName"),
      platformVersion: pickString(fields, "DTPlatformVersion"),
      executableName,
      fileSizeBytes: source.size,
      hasMobileprovision,
      hasCodeSignature,
      binary
    }
  };
}

/**
 * 主程序条目的二进制事实。找不到主程序（没写 CFBundleExecutable、ZIP 里没有对应条目）时
 * 给出对应的 status；真正的解析与读取失败由 inspectExecutable 兜底成 unreadable。
 */
async function executableFact(
  directory: Awaited<ReturnType<typeof readCentralDirectory>>,
  entries: Map<string, ZipEntryInfo>,
  appDir: string,
  executableName: string | null
): Promise<ExecutableFact> {
  const skipped = (status: ExecutableStatus): ExecutableFact => ({
    status,
    fat: false,
    slices: [],
    inspectedSliceCount: 0,
    headTruncated: false
  });
  if (!executableName) return skipped("no_name");
  const entry = entries.get(`${appDir}${executableName}`);
  if (!isFile(entry)) return skipped("no_entry");
  return inspectExecutable(directory, entry);
}
