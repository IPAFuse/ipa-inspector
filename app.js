import { inspectIpa, encryptionState } from "./dist/ipa-inspector.js";

const out = document.getElementById("out");
const input = document.getElementById("file");
const drop = document.getElementById("drop");
let current = 0;

const REASONS = {
  IPA_TOO_LARGE: "The file is larger than the 1.5 GiB limit.",
  NOT_A_ZIP: "This is not a ZIP archive, so it is not a valid IPA.",
  ZIP_ENCRYPTED: "The archive is password-protected.",
  ZIP_CORRUPT: "The archive is damaged or incomplete. Download it again.",
  NO_APP_BUNDLE: "No Payload/*.app folder was found.",
  INFO_PLIST_MISSING: "The app has no Info.plist.",
  INFO_PLIST_EMPTY: "Info.plist is empty.",
  INFO_PLIST_TOO_LARGE: "Info.plist is unusually large and was not read.",
  PLIST_UNSUPPORTED: "Info.plist uses a format this tool cannot read.",
  FILE_UNREADABLE: "The browser could not read the file.",
};

function row(label, value) {
  const tr = document.createElement("tr");
  const th = document.createElement("th");
  const td = document.createElement("td");
  th.textContent = label;
  td.textContent = value ?? "Not set";
  tr.append(th, td);
  return tr;
}

function section(title, rows) {
  const h = document.createElement("h2");
  h.textContent = title;
  const table = document.createElement("table");
  table.append(...rows);
  return [h, table];
}

function binarySections(i) {
  const b = i.binary;
  const state = encryptionState(b);
  const encryption =
    state === "encrypted" ? "Encrypted (FairPlay) — will not run after re-signing"
    : state === "unencrypted" ? "Not encrypted (re-signable)"
    : "Unknown";
  const architectures = b.slices.map((s) => s.arch).join(" + ") || null;
  const inspected = b.slices.find((s) => s.inspected) ?? null;
  const platform = inspected && (inspected.platform || inspected.minOsVersion || inspected.sdkVersion)
    ? [inspected.platform, inspected.minOsVersion, inspected.sdkVersion ? "SDK " + inspected.sdkVersion : null].filter(Boolean).join(" ")
    : null;
  const note =
    b.status !== "ok" ? "Not read: " + b.status
    : b.fat && b.slices.length > 1 ? "Fat binary: all slices listed, only the first inspected."
    : b.headTruncated ? "Only the first bytes of the executable were read."
    : null;
  const rows = [
    row("Encryption", encryption),
    row("Architectures", architectures),
    row("Build platform", platform),
    row("Embedded signature block", inspected ? (inspected.hasCodeSignature ? "Present" : "Absent") : null),
  ];
  if (note) rows.push(row("Note", note));
  return section("Main executable (Mach-O)", rows);
}

function render(result) {
  out.replaceChildren();
  if (!result.ok) {
    const p = document.createElement("p");
    p.className = "error";
    p.textContent = REASONS[result.reason] ?? result.reason;
    out.append(p);
    return;
  }
  const i = result.info;
  out.append(
    ...section("Read from Info.plist", [
      row("App name", i.appName),
      row("Bundle ID", i.bundleId),
      row("Version", i.version),
      row("Build", i.build),
      row("Minimum iOS", i.minimumOsVersion),
      row("Platforms", i.supportedPlatforms.join(", ") || null),
      row("SDK", i.sdkName),
      row("Executable", i.executableName),
    ]),
    ...binarySections(i),
    ...section("File-name checks only", [
      row("embedded.mobileprovision present", i.hasMobileprovision ? "Yes" : "No"),
      row("_CodeSignature folder present", i.hasCodeSignature ? "Yes" : "No"),
    ]),
    ...section("Not checked here, test on a device", [
      row("Signature validity", "Unknown"),
      row("Entitlements", "Unknown"),
      row("Will it install and open?", "Unknown"),
    ]),
  );
}

async function handle(file) {
  if (!file) return;
  const ticket = ++current;
  out.textContent = "Reading…";
  const result = await inspectIpa(file);
  if (ticket === current) render(result);
}

input.addEventListener("change", () => handle(input.files[0]));
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); handle(e.dataTransfer.files[0]); });
