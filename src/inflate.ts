// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
import { DEFLATE_METHOD, STORED_METHOD, ZipReadError } from "./zip-range";

/**
 * 解压一个 ZIP 条目，解压结果超过 maxBytes 就以 plist_too_large 失败。
 *
 * 优先用浏览器内建的 DecompressionStream：流式处理，输出一超限立即停止，
 * “声明很小、实际很大”的压缩数据撑不爆内存。
 *
 * 老浏览器没有它时才退回 JSZip。这条路要等整个条目解压完才检查大小，挡不住恶意构造的
 * 超大解压结果，所以只在确实没有内建解压时才走；它还依赖目录里声明的大小（JSZip 解压完
 * 会核对，对不上就交不出内容），声明造假的档案在这条路上按损坏处理。
 */

type EntryShape = { method: number; uncompressedSize: number };
type RawInflator = new (format: string) => TransformStream<Uint8Array, Uint8Array>;

const TOO_LARGE = (maxBytes: number) => new ZipReadError("plist_too_large", `the decompressed entry exceeds ${maxBytes} bytes`);

/** 限制一条流的总输出：超过 maxBytes 的那一块不再往下传，并让整条流失败。 */
export function createOutputLimiter(maxBytes: number): TransformStream<Uint8Array, Uint8Array> {
  let produced = 0;
  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      produced += chunk.byteLength;
      if (produced > maxBytes) {
        controller.error(TOO_LARGE(maxBytes));
        return;
      }
      controller.enqueue(chunk);
    }
  });
}

async function inflateWithStream(data: Uint8Array, maxBytes: number): Promise<Uint8Array | null> {
  const RawInflate = (globalThis as { DecompressionStream?: RawInflator }).DecompressionStream;
  if (typeof RawInflate !== "function") return null;
  let decompressor: TransformStream<Uint8Array, Uint8Array>;
  try {
    decompressor = new RawInflate("deflate-raw");
  } catch {
    return null;
  }

  const chunks: Uint8Array[] = [];
  let produced = 0;
  const sink = new WritableStream<Uint8Array>({
    write(chunk) {
      chunks.push(chunk);
      produced += chunk.byteLength;
    }
  });
  const writer = decompressor.writable.getWriter();
  const piped = decompressor.readable.pipeThrough(createOutputLimiter(maxBytes)).pipeTo(sink);
  // 失败时错误会同时从写入端和管道两端冒出来；先兜住管道那一端，避免留下没人处理的拒绝。
  piped.catch(() => undefined);
  try {
    await writer.write(data);
    await writer.close();
    await piped;
  } catch (error) {
    throw error instanceof ZipReadError ? error : new ZipReadError("corrupt", "the deflate stream is damaged");
  } finally {
    try {
      writer.releaseLock();
    } catch {
      // 流已出错时解锁可能失败，不影响已经得到的结果。
    }
  }

  const output = new Uint8Array(produced);
  let at = 0;
  for (const chunk of chunks) {
    output.set(chunk, at);
    at += chunk.byteLength;
  }
  return output;
}

/** 把一段原始 deflate 数据包成只含一个条目的最小 ZIP，交给 JSZip 解压。 */
function wrapAsSingleEntryZip(data: Uint8Array, uncompressedSize: number): Uint8Array {
  const name = "i";
  const centralAt = 30 + name.length + data.byteLength;
  const zip = new Uint8Array(centralAt + 46 + name.length + 22);
  const view = new DataView(zip.buffer);
  const w16 = (at: number, value: number) => view.setUint16(at, value, true);
  const w32 = (at: number, value: number) => view.setUint32(at, value, true);

  w32(0, 0x04034b50);
  w16(4, 20);
  w16(8, DEFLATE_METHOD);
  w32(18, data.byteLength);
  w32(22, uncompressedSize);
  w16(26, name.length);
  zip.set(new TextEncoder().encode(name), 30);
  zip.set(data, 30 + name.length);

  w32(centralAt, 0x02014b50);
  w16(centralAt + 4, 20);
  w16(centralAt + 6, 20);
  w16(centralAt + 10, DEFLATE_METHOD);
  w32(centralAt + 20, data.byteLength);
  w32(centralAt + 24, uncompressedSize);
  w16(centralAt + 28, name.length);
  w32(centralAt + 42, 0);
  zip.set(new TextEncoder().encode(name), centralAt + 46);

  const endAt = centralAt + 46 + name.length;
  w32(endAt, 0x06054b50);
  w16(endAt + 8, 1);
  w16(endAt + 10, 1);
  w32(endAt + 12, 46 + name.length);
  w32(endAt + 16, centralAt);
  return zip;
}

async function inflateWithJsZip(data: Uint8Array, declaredSize: number, maxBytes: number): Promise<Uint8Array> {
  const { default: JSZip } = await import("jszip");
  let output: Uint8Array;
  try {
    const zip = await JSZip.loadAsync(wrapAsSingleEntryZip(data, declaredSize));
    output = (await zip.file("i")?.async("uint8array")) ?? new Uint8Array(0);
  } catch (error) {
    throw new ZipReadError("corrupt", error instanceof Error ? error.message : "the entry could not be decompressed");
  }
  // JSZip 发现实际大小和声明的不一致时不会报错，只是交不出内容。
  if (output.byteLength !== declaredSize) {
    throw new ZipReadError("corrupt", "the entry does not match the size recorded in its directory");
  }
  if (output.byteLength > maxBytes) throw TOO_LARGE(maxBytes);
  return output;
}

export async function inflateEntry(entry: EntryShape, data: Uint8Array, maxBytes: number): Promise<Uint8Array> {
  if (entry.method === STORED_METHOD) {
    if (data.byteLength > maxBytes) throw TOO_LARGE(maxBytes);
    return data;
  }
  if (entry.method !== DEFLATE_METHOD) {
    throw new ZipReadError("unsupported_method", `compression method ${entry.method} is not supported`);
  }
  const streamed = await inflateWithStream(data, maxBytes);
  return streamed ?? inflateWithJsZip(data, entry.uncompressedSize, maxBytes);
}

/**
 * 只解压一段压缩数据的开头，最多返回 wantBytes 字节：攒够就立刻取消流，绝不碰剩余数据。
 * 用于主程序头部（Mach-O 头 + load commands）的按需读取——整段解压几百 MB 的主程序会破坏
 * “内存占用与体积无关”的约定。没有内建 DecompressionStream 时返回 null（调用方自己决定退路，
 * 不做整条解压的 JSZip 回退）。
 *
 * 输入通常是截断的压缩流：攒够 wantBytes 时主动取消；流先结束或报错时，交出已解出的部分
 * （完全没解出来才按损坏处理）。
 */
export async function inflateHead(data: Uint8Array, wantBytes: number): Promise<Uint8Array | null> {
  const RawInflate = (globalThis as { DecompressionStream?: RawInflator }).DecompressionStream;
  if (typeof RawInflate !== "function") return null;
  let decompressor: TransformStream<Uint8Array, Uint8Array>;
  try {
    decompressor = new RawInflate("deflate-raw");
  } catch {
    return null;
  }

  const chunks: Uint8Array[] = [];
  let produced = 0;
  let streamFailed = false;
  const reader = decompressor.readable.getReader();
  const writer = decompressor.writable.getWriter();
  // 读取循环先启动：写入端只有在有人消费输出时才不会因背压卡住。
  const drained = (async () => {
    for (;;) {
      let next: ReadableStreamReadResult<Uint8Array>;
      try {
        next = await reader.read();
      } catch {
        streamFailed = true;
        return;
      }
      if (next.done) return;
      chunks.push(next.value);
      produced += next.value.byteLength;
      if (produced >= wantBytes) return;
    }
  })();
  const flushed = writer.write(data)
    .then(() => writer.close())
    .catch(() => {
      streamFailed = true;
    });
  await Promise.race([drained, flushed]);
  if (produced >= wantBytes) {
    // 攒够了：两头一起掐掉，剩余的输入和输出都不再消费。
    reader.cancel().catch(() => undefined);
    writer.abort().catch(() => undefined);
  } else {
    await drained;
  }
  if (produced === 0 && streamFailed) {
    throw new ZipReadError("corrupt", "the deflate stream is damaged");
  }
  const output = new Uint8Array(Math.min(produced, wantBytes));
  let at = 0;
  for (const chunk of chunks) {
    if (at >= output.byteLength) break;
    output.set(chunk.subarray(0, output.byteLength - at), at);
    at += chunk.byteLength;
  }
  return output;
}
