// Synced from the IPAFuse website source. Edit upstream, then re-run the export.
/**
 * IPA Inspector 的体积上限。集中在这一处，tests/ipa-inspector-ipa.test.ts 会直接引用。
 */

/**
 * 单个 .ipa 文件的大小上限：1.5 GiB（覆盖绝大多数 App Store / 越狱商店安装包）。
 * 读取只取目录和 Info.plist，内存占用与文件大小无关，所以这个上限只是兜底，不是内存边界。
 * 页面文案写的是同一个数字：改它要同步改 14 本词典里的 limitsNote 和 failures.IPA_TOO_LARGE。
 */
export const IPA_MAX_FILE_BYTES = 1.5 * 1024 * 1024 * 1024;

/**
 * Info.plist 解压后的大小上限：16 MiB（真实 Info.plist 一般只有几 KB）。
 * 目录里声明的大小只用于预检；解压过程中输出一旦超过这个值就立即停止。
 */
export const IPA_MAX_INFO_PLIST_BYTES = 16 * 1024 * 1024;

/**
 * 主程序头部解压后的读取上限：4 MiB（Mach-O 头 + load commands，真实应用通常只有几十 KB）。
 * 只影响主程序开头这一小块：输出一够就停止解压，内存占用与 IPA 体积、主程序体积都无关。
 */
export const IPA_MAX_EXECUTABLE_HEAD_BYTES = 4 * 1024 * 1024;

/**
 * 主程序压缩流最多读这么多字节去解压头部：1 MiB。
 * 高压缩比的内容用不到这么多，低压缩比的大程序会提前被头部上限截断（结果如实标注不完整）。
 */
export const IPA_MAX_EXECUTABLE_PREFIX_BYTES = 1 * 1024 * 1024;
