#!/usr/bin/env node
/**
 * Cargo.lock および package-lock.json から THIRD_PARTY_LICENSES を生成するスクリプト。
 *
 * 実行方法:
 *   node scripts/generate-third-party-licenses.mjs
 *
 * 仕組み:
 * - Rust クレート: src-tauri/Cargo.lock の全ロック対象を抽出し、
 *   `cargo metadata --manifest-path src-tauri/Cargo.toml --format-version 1 --locked`
 *   から各クレートの SPDX ライセンス表記を解決する。
 * - npm 依存: package-lock.json（lockfileVersion 3）の packages から
 *   名称・バージョン・SPDX ライセンス表記を抽出する。
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

const cargoLockPath = path.join(repoRoot, "src-tauri", "Cargo.lock");
const cargoTomlPath = path.join(repoRoot, "src-tauri", "Cargo.toml");
const packageLockPath = path.join(repoRoot, "package-lock.json");
const outputPath = path.join(repoRoot, "THIRD_PARTY_LICENSES");

/**
 * Cargo.lock（TOML）から [[package]] の name / version ペアをすべて抽出する。
 */
function parseCargoLockPackages(lockContent) {
  const packages = [];
  const blocks = lockContent.split(/^\[\[package\]\]\s*$/m).slice(1);
  for (const block of blocks) {
    const nameMatch = block.match(/^name\s*=\s*"([^"]+)"/m);
    const versionMatch = block.match(/^version\s*=\s*"([^"]+)"/m);
    const sourceMatch = block.match(/^source\s*=\s*"([^"]+)"/m);
    if (!nameMatch || !versionMatch) continue;
    // ルートクレート本体（source がないローカルパッケージ）は除外
    if (!sourceMatch) continue;
    packages.push({
      name: nameMatch[1],
      version: versionMatch[1],
    });
  }
  return packages;
}

/**
 * cargo metadata (--locked) から (name, version) -> license 情報を取得する。
 */
function loadCargoMetadataLicenses() {
  const stdout = execFileSync(
    "cargo",
    [
      "metadata",
      "--manifest-path",
      cargoTomlPath,
      "--format-version",
      "1",
      "--locked",
    ],
    {
      cwd: repoRoot,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    }
  );
  const metadata = JSON.parse(stdout);
  const map = new Map();
  for (const pkg of metadata.packages ?? []) {
    const key = `${pkg.name}@${pkg.version}`;
    let license = pkg.license ?? null;
    if (!license && pkg.license_file) {
      license = `SEE LICENSE IN ${pkg.license_file}`;
    }
    map.set(key, {
      license: license ?? "UNKNOWN",
      repository: pkg.repository ?? null,
    });
  }
  return map;
}

/**
 * package-lock.json（v3）から npm 依存（runtime / dev）を抽出する。
 */
function parsePackageLockDependencies(lockJson) {
  const entries = new Map();
  const packages = lockJson.packages ?? {};
  for (const [pkgPath, info] of Object.entries(packages)) {
    if (!pkgPath || !pkgPath.startsWith("node_modules/")) continue;
    if (!info || !info.version) continue;

    // 最後の node_modules/ 以降がパッケージ名（スコープ付き @scope/name 含む）
    const lastIdx = pkgPath.lastIndexOf("node_modules/");
    const name = pkgPath.slice(lastIdx + "node_modules/".length);
    if (!name) continue;

    let license = info.license;
    if (!license) {
      const pkgJsonPath = path.join(repoRoot, pkgPath, "package.json");
      if (fs.existsSync(pkgJsonPath)) {
        try {
          const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
          if (typeof pkgJson.license === "string") {
            license = pkgJson.license;
          } else if (pkgJson.license && typeof pkgJson.license.type === "string") {
            license = pkgJson.license.type;
          }
        } catch {
          // 読み取り失敗時は UNKNOWN にフォールバック
        }
      }
    }

    const key = `${name}@${info.version}`;
    const isDev = Boolean(info.dev);
    const existing = entries.get(key);
    if (!existing) {
      entries.set(key, {
        name,
        version: info.version,
        license: license || "UNKNOWN",
        scope: isDev ? "dev" : "runtime",
      });
    } else if (existing.scope === "dev" && !isDev) {
      // 同一バージョンが runtime と dev の両方で使われる場合は runtime 扱い
      existing.scope = "runtime";
    }
  }
  return Array.from(entries.values());
}

function sortByNameVersion(a, b) {
  if (a.name < b.name) return -1;
  if (a.name > b.name) return 1;
  if (a.version < b.version) return -1;
  if (a.version > b.version) return 1;
  return 0;
}

function main() {
  const cargoLockText = fs.readFileSync(cargoLockPath, "utf8");
  const lockedRust = parseCargoLockPackages(cargoLockText).sort(sortByNameVersion);
  const cargoMetaMap = loadCargoMetadataLicenses();

  const rustRows = lockedRust.map((pkg) => {
    const meta = cargoMetaMap.get(`${pkg.name}@${pkg.version}`);
    return {
      name: pkg.name,
      version: pkg.version,
      license: meta ? meta.license : "UNKNOWN",
    };
  });

  const pkgLockJson = JSON.parse(fs.readFileSync(packageLockPath, "utf8"));
  const npmRows = parsePackageLockDependencies(pkgLockJson).sort(sortByNameVersion);

  const npmRuntime = npmRows.filter((r) => r.scope === "runtime");
  const npmDev = npmRows.filter((r) => r.scope === "dev");

  const lines = [
    "THIRD-PARTY SOFTWARE LICENSES",
    "=============================",
    "",
    "CertKura incorporates or is built with the following third-party open-source",
    "components. This file is generated from `src-tauri/Cargo.lock` (with SPDX",
    "metadata resolved via `cargo metadata --locked`) and `package-lock.json`.",
    "",
    "License identifiers follow SPDX license expressions where provided by upstream",
    "package metadata.",
    "",
    `## Rust Crates (${rustRows.length} packages from src-tauri/Cargo.lock)`,
    "",
    ...rustRows.map((r) => `- ${r.name} ${r.version} | ${r.license}`),
    "",
    `## npm Runtime Dependencies (${npmRuntime.length} packages from package-lock.json)`,
    "",
    ...npmRuntime.map((r) => `- ${r.name} ${r.version} | ${r.license}`),
    "",
    `## npm Development / Build Dependencies (${npmDev.length} packages from package-lock.json)`,
    "",
    ...npmDev.map((r) => `- ${r.name} ${r.version} | ${r.license}`),
    "",
  ];

  fs.writeFileSync(outputPath, `${lines.join("\n")}`, "utf8");

  const unknownRust = rustRows.filter((r) => r.license === "UNKNOWN" || r.license.startsWith("SEE LICENSE"));
  const unknownNpm = npmRows.filter((r) => r.license === "UNKNOWN");
  console.log(
    JSON.stringify(
      {
        rustCount: rustRows.length,
        npmRuntimeCount: npmRuntime.length,
        npmDevCount: npmDev.length,
        rustNonSpdx: unknownRust,
        npmUnknown: unknownNpm,
      },
      null,
      2
    )
  );
}

main();
