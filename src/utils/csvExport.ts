import {
  TARGET_KIND_LABELS,
  type CsvExportRow,
  type CsvValueSource,
  type TargetEntry,
} from "../types/models";
import {
  formatMonthDay,
  hasDirectCert,
  type CtColumnBadge,
  type TargetListDisplay,
} from "./ctDisplay";
import type { TargetListRow } from "./listView";

/**
 * 既定の CSV ファイル名（`certkura-YYYYMMDD.csv`、ローカル日付基準）を生成する。
 */
export function buildDefaultCsvFilename(now: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  const y = now.getFullYear();
  const m = pad(now.getMonth() + 1);
  const d = pad(now.getDate());
  return `certkura-${y}${m}${d}.csv`;
}

/**
 * 一覧表示値の出所区分（直接取得 / CT代表値 / なし）を解決する。
 */
export function resolveCsvValueSource(
  entry: TargetEntry,
  display: TargetListDisplay
): CsvValueSource {
  if (display.isCtPrimary) {
    return "ct_representative";
  }
  if (hasDirectCert(entry.latestSnapshot)) {
    return "direct";
  }
  return "none";
}

/**
 * 一覧の主表示に対応する発行者文字列を解決する（欠損時は undefined）。
 */
export function resolveCsvIssuer(
  entry: TargetEntry,
  display: TargetListDisplay
): string | undefined {
  const raw = display.isCtPrimary
    ? entry.latestSnapshot?.ctResult?.representative?.candidate.issuerDisplay ||
      entry.latestSnapshot?.ctResult?.representative?.candidate.issuerName
    : entry.latestSnapshot?.issuer;
  const trimmed = raw?.trim();
  return trimmed ? trimmed : undefined;
}

/**
 * CT 照合列の表示バッジを CSV の「CT状態」列向け文字列へ変換する（対象外は空欄）。
 */
export function formatCtStatusForCsv(
  badge: CtColumnBadge
): string | undefined {
  switch (badge.kind) {
    case "not_applicable":
      return undefined;
    case "not_checked":
      return `CT未照合（${badge.reason}）`;
    case "failed":
      return `照合失敗（${badge.summary}）`;
    case "no_records":
      return "記録なし（不明）";
    case "no_valid_records":
      return "有効な発行記録なし（不明）";
    case "ok":
      return badge.fromCache && badge.cacheFetchedAt
        ? `CT照合済（${formatMonthDay(badge.cacheFetchedAt)}キャッシュ）`
        : "CT照合済";
  }
}

function formatCsvDateShort(iso?: string): string | undefined {
  const trimmed = iso?.trim();
  if (!trimmed) return undefined;
  return trimmed.length >= 10 ? trimmed.slice(0, 10) : trimmed;
}

function formatCsvDateTime(iso?: string): string | undefined {
  const trimmed = iso?.trim();
  if (!trimmed) return undefined;
  const d = new Date(trimmed);
  if (Number.isNaN(d.getTime())) return trimmed;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(
    d.getHours()
  )}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/**
 * フィルタ・ソート済みの一覧行配列を、Rust 側 `export_csv` コマンドへ渡す行モデルへ変換する。
 */
export function buildCsvExportRows(
  rows: readonly TargetListRow[]
): CsvExportRow[] {
  return rows.map(({ entry, display }) => ({
    fqdn: entry.fqdn,
    port: entry.port,
    kind: TARGET_KIND_LABELS[entry.kind],
    status: display.primaryStatusLabel,
    daysRemaining: display.daysRemaining,
    notAfter: formatCsvDateShort(display.notAfter),
    issuer: resolveCsvIssuer(entry, display),
    valueSource: resolveCsvValueSource(entry, display),
    ctStatus: formatCtStatusForCsv(display.ctBadge),
    memo: entry.memo,
    checkedAt: formatCsvDateTime(entry.latestSnapshot?.checkedAt),
  }));
}
