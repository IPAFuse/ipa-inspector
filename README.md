# IPA Inspector

Check an `.ipa` file in your browser before you sign or install it. The file never leaves your device: there is no upload, no account and no analytics.

**Live version:** https://ipafuse.com/en/tools/ipa-inspector

## What it reads

From the archive's `Payload/*.app/Info.plist` (XML or binary plist):

| Field | Source |
|---|---|
| App name | `CFBundleDisplayName`, falling back to `CFBundleName` |
| Bundle ID | `CFBundleIdentifier` |
| Version and build | `CFBundleShortVersionString`, `CFBundleVersion` |
| Minimum iOS | `MinimumOSVersion` |
| Platforms and SDK | `CFBundleSupportedPlatforms`, `DTSDKName`, `DTPlatformVersion` |
| Executable | `CFBundleExecutable` |

It also reports whether the app bundle contains `embedded.mobileprovision` and a `_CodeSignature` folder. That is a file-name check only.

From the main executable (the file named by `CFBundleExecutable`), it reads only the first bytes of the binary — the Mach-O header and its load commands. The facts land on `result.info.binary`, and `encryptionState(result.info.binary)` collapses them into `encrypted`, `unencrypted` or `unknown`:

| Fact | Source |
|---|---|
| FairPlay encryption | `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` (`cryptid`) |
| Architectures | the Mach-O header; fat binaries list every slice and inspect only the first |
| Build platform, minimum OS, SDK | `LC_BUILD_VERSION` or `LC_VERSION_MIN_*` |
| Embedded signature block | presence of `LC_CODE_SIGNATURE` |

The encryption flag is the fact that matters most before signing: a binary with `cryptid = 1` is FairPlay encrypted (typically an App Store export) and will not run after re-signing. When the executable cannot be read — not a Mach-O binary, missing entry, damaged stream, or an oversized entry on a browser without streaming decompression — the report says so explicitly instead of failing the whole inspection.

## What it does not tell you

A static check cannot prove that an app will install or run. The encryption flag is what the binary declares about itself: a hand-patched `cryptid`, a broken signature or a bad provisioning profile can still fail on a device. The inspector does not validate signatures, read entitlements, decrypt FairPlay data, or check whether a certificate is revoked. Whether an app installs on your device depends on the certificate, provisioning profile, device registration and iOS version. Test on a real device.

## How it stays light

The inspector reads only the ZIP central directory, the single `Info.plist` entry and the first bytes of the main executable, using `Blob.slice`. Memory use does not grow with the size of the IPA or of the executable. Decompression uses the browser's built-in `DecompressionStream` and stops as soon as the output passes the limit, so a ZIP bomb cannot exhaust memory. The executable head is read the same way: decompression halts once the header is covered, and only a prefix of the compressed stream is read from disk. Older browsers without `DecompressionStream` fall back to JSZip, which only checks the size after decompressing; a large executable is skipped there rather than loaded whole.

Limits (see `src/limits.ts`): IPA up to 1.5 GiB, `Info.plist` up to 16 MiB, executable head up to 4 MiB (at most 1 MiB of compressed input).

## Use it

Open `index.html` from a local web server (ES modules do not load from `file://` in most browsers):

```sh
npx serve .
```

Or use the module directly:

```js
import { inspectIpa, encryptionState } from "./dist/ipa-inspector.js";

const result = await inspectIpa(fileInput.files[0]);
if (result.ok) {
  console.log(result.info.bundleId, result.info.minimumOsVersion);
  console.log(encryptionState(result.info.binary), result.info.binary.slices.map((slice) => slice.arch));
} else console.warn(result.reason);
```

Failure reasons: `IPA_TOO_LARGE`, `NOT_A_ZIP`, `ZIP_ENCRYPTED`, `ZIP_CORRUPT`, `NO_APP_BUNDLE`, `INFO_PLIST_MISSING`, `INFO_PLIST_EMPTY`, `INFO_PLIST_TOO_LARGE`, `PLIST_UNSUPPORTED`, `FILE_UNREADABLE`. Unreadable executables do not fail the inspection; they surface as `result.info.binary.status` (`no_name`, `no_entry`, `too_small`, `not_macho`, `unreadable`, `no_decompressor`).

## Only inspect files you may use

Use this tool on IPA files you built, own, or are allowed to test. It does not download, mirror or redistribute apps.

## About

Maintained by [IPAFuse](https://ipafuse.com), which sells per-device iOS signing certificates. The inspector works fully without buying anything. For vendor-neutral background on certificates, provisioning profiles and sideloading, see the [iOS sideloading guide](https://github.com/ds0515/ios-sideload-guide).

Bug reports are welcome as GitHub issues. Please do not attach IPA files, certificates, passwords or device identifiers. See [SECURITY.md](SECURITY.md) for vulnerability reports.
