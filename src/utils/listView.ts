import {
  TARGET_KIND_LABELS,
  type CertSnapshot,
  type ListSortKey,
  type SortDirection,
  type TargetEntry,
  type TargetKind,
} from "../types/models.ts";
import type {
  ListPrimaryStatusTone,
  TargetListDisplay,
} from "./ctDisplay.ts";

/**
 * 一覧テーブルの 1 行（対象エントリ＋解決済み表示値）。
 */
export interface TargetListRow {
  entry: TargetEntry;
  display: TargetListDisplay;
}

/**
 * 発行者不明グループの内部キー（実発行者キーのプレフィックス `issuer:` と衝突しない）。
 */
export const UNKNOWN_ISSUER_GROUP_KEY = "unknown";

/**
 * 発行者不明グループの表示名。
 */
export const UNKNOWN_ISSUER_DISPLAY_NAME = "発行者不明";

const ISSUER_KEY_PREFIX = "issuer:";

/**
 * 状態列の深刻度順（昇順時の順位。降順は逆順）。
 * 期限切れ → 重大（残り7日以内）→ 警告（残り30日以内）→ エラー系 → 直接取得不可（CTのみ）→ CT不明 → 未チェック → 正常
 */
const STATUS_SEVERITY_RANK: Record<ListPrimaryStatusTone, number> = {
  expired: 0,
  critical: 1,
  warning: 2,
  error: 3,
  direct_unreachable: 4,
  neutral_ct: 5,
  unchecked: 6,
  ok: 7,
};

/**
 * 種別列の固定順（昇順時の順位）。
 * 通常 → Cloudflare 配下 → 内部
 */
const KIND_SORT_RANK: Record<TargetKind, number> = {
  standard: 0,
  cloudflare: 1,
  internal: 2,
};

function compareStringsAsc(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * 共通の同値タイブレーク: FQDN 昇順 → ポート昇順 → 登録順（id）。
 */
export function compareTargetTieBreak(
  a: TargetEntry,
  b: TargetEntry
): number {
  const fqdnCmp = compareStringsAsc(
    a.fqdn.toLowerCase(),
    b.fqdn.toLowerCase()
  );
  if (fqdnCmp !== 0) return fqdnCmp;

  if (a.port !== b.port) {
    return a.port - b.port;
  }

  return compareStringsAsc(a.id, b.id);
}

/**
 * RFC 3339 等の有効期限文字列をミリ秒タイムスタンプへ変換する（取得不可・不正時は null）。
 */
export function parseNotAfterMs(notAfter?: string): number | null {
  if (!notAfter) return null;
  const ms = Date.parse(notAfter);
  return Number.isNaN(ms) ? null : ms;
}

/**
 * 列見出しクリック時の次のソート状態（キー・向き）を算出する。
 */
export function nextSortState(
  currentKey: ListSortKey,
  currentDirection: SortDirection,
  clickedKey: ListSortKey
): { key: ListSortKey; direction: SortDirection } {
  if (currentKey === clickedKey) {
    return {
      key: clickedKey,
      direction: currentDirection === "asc" ? "desc" : "asc",
    };
  }
  return {
    key: clickedKey,
    direction: "asc",
  };
}

/**
 * 解決済み表示値（listDisplay）を用いて 2 行を比較する。
 * - 残り日数・有効期限が取れない行はその列のソートでは昇順・降順とも常に末尾に寄せる
 * - 同値時は共通タイブレーク（FQDN 昇順 → ポート昇順 → id）で安定化する
 */
export function compareTargetRows(
  a: TargetListRow,
  b: TargetListRow,
  sortKey: ListSortKey,
  direction: SortDirection
): number {
  const dirSign = direction === "asc" ? 1 : -1;
  let primaryCmp = 0;

  switch (sortKey) {
    case "days_remaining": {
      const da = a.display.daysRemaining;
      const db = b.display.daysRemaining;
      const aValid = da !== undefined && Number.isFinite(da);
      const bValid = db !== undefined && Number.isFinite(db);
      if (!aValid && !bValid) {
        primaryCmp = 0;
      } else if (!aValid) {
        return 1;
      } else if (!bValid) {
        return -1;
      } else {
        primaryCmp = (da - db) * dirSign;
      }
      break;
    }
    case "not_after": {
      const ma = parseNotAfterMs(a.display.notAfter);
      const mb = parseNotAfterMs(b.display.notAfter);
      if (ma === null && mb === null) {
        primaryCmp = 0;
      } else if (ma === null) {
        return 1;
      } else if (mb === null) {
        return -1;
      } else {
        primaryCmp = (ma - mb) * dirSign;
      }
      break;
    }
    case "fqdn": {
      primaryCmp =
        compareStringsAsc(
          a.entry.fqdn.toLowerCase(),
          b.entry.fqdn.toLowerCase()
        ) * dirSign;
      break;
    }
    case "kind": {
      primaryCmp =
        (KIND_SORT_RANK[a.entry.kind] - KIND_SORT_RANK[b.entry.kind]) * dirSign;
      break;
    }
    case "status": {
      primaryCmp =
        (STATUS_SEVERITY_RANK[a.display.primaryStatusTone] -
          STATUS_SEVERITY_RANK[b.display.primaryStatusTone]) *
        dirSign;
      break;
    }
  }

  if (primaryCmp !== 0) {
    return primaryCmp;
  }
  return compareTargetTieBreak(a.entry, b.entry);
}

/**
 * 一覧行配列を指定キー・向きでソートした新しい配列を返す。
 */
export function sortTargetRows(
  rows: readonly TargetListRow[],
  sortKey: ListSortKey,
  direction: SortDirection
): TargetListRow[] {
  return [...rows].sort((a, b) =>
    compareTargetRows(a, b, sortKey, direction)
  );
}

/**
 * 検索文字列と種別フィルタで監視対象を絞り込む。
 */
export function filterTargetEntries(
  targets: readonly TargetEntry[],
  searchQuery: string,
  kindFilter: "all" | TargetKind
): TargetEntry[] {
  const q = searchQuery.trim().toLowerCase();
  return targets.filter((item) => {
    if (kindFilter !== "all" && item.kind !== kindFilter) {
      return false;
    }
    if (!q) return true;
    return (
      item.fqdn.toLowerCase().includes(q) ||
      item.memo.toLowerCase().includes(q) ||
      TARGET_KIND_LABELS[item.kind].toLowerCase().includes(q)
    );
  });
}

/**
 * 発行者表示文字列を表示用に軽く正規化する（前後空白除去・連続空白圧縮）。
 * 空になる場合は null を返す。
 */
export function normalizeIssuerDisplayLabel(rawIssuer?: string): string | null {
  if (!rawIssuer) return null;
  const collapsed = rawIssuer.trim().replace(/\s+/g, " ");
  return collapsed.length > 0 ? collapsed : null;
}

/**
 * 発行者表示文字列からグルーピング用の軽い正規化文字列（前後空白除去・連続空白圧縮・小文字化）を返す。
 */
export function normalizeIssuerKeyPart(rawIssuer?: string): string | null {
  const label = normalizeIssuerDisplayLabel(rawIssuer);
  return label ? label.toLowerCase() : null;
}

export interface ResolvedIssuerGroupMeta {
  /** 内部キー（不明は `unknown`、既知は `issuer:<normalized>`） */
  key: string;
  /** 画面表示用の発行者名 */
  displayName: string;
  /** 発行者不明グループか */
  isUnknown: boolean;
}

/**
 * 一覧の主表示に使っている証明書の発行者表示文字列から、グルーピング用の内部キーと表示名を決定する。
 * - `display.isCtPrimary` が true の場合は CT 代表候補の `issuerDisplay`（空なら `issuerName`）を使用
 * - それ以外は直接取得スナップショットの `issuer` を使用
 * - いずれも無い場合は「発行者不明」グループ（内部キーと表示名を分離）とする
 */
export function resolvePrimaryIssuerGroup(
  entry: TargetEntry,
  display: TargetListDisplay
): ResolvedIssuerGroupMeta {
  const rawIssuer = display.isCtPrimary
    ? entry.latestSnapshot?.ctResult?.representative?.candidate.issuerDisplay ||
      entry.latestSnapshot?.ctResult?.representative?.candidate.issuerName
    : entry.latestSnapshot?.issuer;

  const displayLabel = normalizeIssuerDisplayLabel(rawIssuer);
  if (!displayLabel) {
    return {
      key: UNKNOWN_ISSUER_GROUP_KEY,
      displayName: UNKNOWN_ISSUER_DISPLAY_NAME,
      isUnknown: true,
    };
  }

  return {
    key: `${ISSUER_KEY_PREFIX}${displayLabel.toLowerCase()}`,
    displayName: displayLabel,
    isUnknown: false,
  };
}

export interface IssuerGroup {
  key: string;
  displayName: string;
  isUnknown: boolean;
  earliestNotAfterMs: number | null;
  rows: TargetListRow[];
}

/**
 * 絞り込み済みの一覧行を発行者ごとにグループ化し、グループ見出しとグループ内行を並び替える。
 * - 0 件のグループは生成しない（絞り込み後件数と一致）
 * - グループ内は指定ソート（sortKey / direction）が効く
 * - グループ見出しは「グループ内の最速の有効期限の昇順」
 *   （期限が取れない行だけのグループは後ろ、「発行者不明」は常に最後）
 */
export function groupTargetRowsByIssuer(
  rows: readonly TargetListRow[],
  sortKey: ListSortKey,
  direction: SortDirection
): IssuerGroup[] {
  const bucketMap = new Map<
    string,
    {
      key: string;
      displayName: string;
      displayNameAnchor: TargetEntry;
      isUnknown: boolean;
      earliestNotAfterMs: number | null;
      rows: TargetListRow[];
    }
  >();

  for (const row of rows) {
    const meta = resolvePrimaryIssuerGroup(row.entry, row.display);
    const rowNotAfterMs = parseNotAfterMs(row.display.notAfter);
    const existing = bucketMap.get(meta.key);

    if (!existing) {
      bucketMap.set(meta.key, {
        key: meta.key,
        displayName: meta.displayName,
        displayNameAnchor: row.entry,
        isUnknown: meta.isUnknown,
        earliestNotAfterMs: rowNotAfterMs,
        rows: [row],
      });
    } else {
      existing.rows.push(row);
      if (
        rowNotAfterMs !== null &&
        (existing.earliestNotAfterMs === null ||
          rowNotAfterMs < existing.earliestNotAfterMs)
      ) {
        existing.earliestNotAfterMs = rowNotAfterMs;
      }
      if (
        !meta.isUnknown &&
        compareTargetTieBreak(row.entry, existing.displayNameAnchor) < 0
      ) {
        existing.displayNameAnchor = row.entry;
        existing.displayName = meta.displayName;
      }
    }
  }

  const groups: IssuerGroup[] = Array.from(bucketMap.values()).map((bucket) => ({
    key: bucket.key,
    displayName: bucket.displayName,
    isUnknown: bucket.isUnknown,
    earliestNotAfterMs: bucket.earliestNotAfterMs,
    rows: sortTargetRows(bucket.rows, sortKey, direction),
  }));

  groups.sort((a, b) => {
    if (a.isUnknown !== b.isUnknown) {
      return a.isUnknown ? 1 : -1;
    }
    if (a.earliestNotAfterMs === null && b.earliestNotAfterMs !== null) {
      return 1;
    }
    if (a.earliestNotAfterMs !== null && b.earliestNotAfterMs === null) {
      return -1;
    }
    if (
      a.earliestNotAfterMs !== null &&
      b.earliestNotAfterMs !== null &&
      a.earliestNotAfterMs !== b.earliestNotAfterMs
    ) {
      return a.earliestNotAfterMs - b.earliestNotAfterMs;
    }
    return compareStringsAsc(a.key, b.key);
  });

  return groups;
}

export interface SnapshotDiff {
  status: boolean;
  issuer: boolean;
  notAfter: boolean;
  serialNumber: boolean;
  hasAnyChange: boolean;
}

function normalizeOptionalField(value?: string): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * 最新スナップショットと前回スナップショットの差分（状態・発行者・有効期限・シリアル番号）を判定する。
 * 前回スナップショットが無い場合はすべて false を返す。
 */
export function computeSnapshotDiff(
  latest?: CertSnapshot,
  previous?: CertSnapshot
): SnapshotDiff {
  if (!latest || !previous) {
    return {
      status: false,
      issuer: false,
      notAfter: false,
      serialNumber: false,
      hasAnyChange: false,
    };
  }

  const status = latest.status !== previous.status;
  const issuer =
    normalizeOptionalField(latest.issuer) !==
    normalizeOptionalField(previous.issuer);
  const notAfter =
    normalizeOptionalField(latest.notAfter) !==
    normalizeOptionalField(previous.notAfter);
  const serialNumber =
    normalizeOptionalField(latest.serialNumber) !==
    normalizeOptionalField(previous.serialNumber);

  return {
    status,
    issuer,
    notAfter,
    serialNumber,
    hasAnyChange: status || issuer || notAfter || serialNumber,
  };
}
