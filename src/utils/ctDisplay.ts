import {
  CHECK_STATUS_LABELS,
  type AppSettings,
  type CertSnapshot,
  type CheckStatus,
  type CtLookupResult,
  type TargetEntry,
} from "../types/models";

/**
 * 二重ガード条件を満たさない場合の未照合理由を返す。
 * すべての条件を満たす場合は `null` を返す。
 */
export function getCtIneligibleReason(
  entry: TargetEntry,
  settings: AppSettings
): string | null {
  if (entry.kind === "standard") {
    return "対象外";
  }
  if (!settings.ctMasterEnabled) {
    return "全体設定OFF";
  }
  if (!entry.ctOptIn) {
    return "オプトインOFF";
  }
  if (entry.kind === "internal" && !settings.ctConsentByKind.internal) {
    return "初回同意未済";
  }
  return null;
}

/**
 * 二重ガードにより CT 照合対象になるかを判定する（Rust `is_ct_eligible` と同一条件）。
 */
export function isCtEligible(
  entry: TargetEntry,
  settings: AppSettings
): boolean {
  return getCtIneligibleReason(entry, settings) === null;
}

/**
 * スナップショットに実証明書（直接取得した証明書情報）が含まれるかを判定する。
 */
export function hasDirectCert(snapshot?: CertSnapshot): boolean {
  if (!snapshot) return false;
  return Boolean(
    snapshot.notAfter ||
      snapshot.daysRemaining !== undefined ||
      snapshot.serialNumber ||
      snapshot.subject
  );
}

/**
 * RFC 3339 日時文字列から現在時刻基準の残り日数を算出する。
 * Rust 側 `calculate_days_remaining` と同じフロア除算（期限超過は必ず負数）。
 */
export function calculateDaysRemainingFromIso(
  notAfterIso?: string,
  nowMs: number = Date.now()
): number | undefined {
  if (!notAfterIso) return undefined;
  const targetMs = Date.parse(notAfterIso);
  if (Number.isNaN(targetMs)) return undefined;
  return Math.floor((targetMs - nowMs) / 86_400_000);
}

/**
 * 残り日数から有効期限ステータスを分類する（既定しきい値: 危険 7 日以下 / 警告 30 日以下）。
 */
export function classifyExpiryDays(days: number): CheckStatus {
  if (days < 0) return "expired";
  if (days <= 7) return "critical";
  if (days <= 30) return "warning";
  return "ok";
}

/**
 * RFC 3339 日時文字列を「○月○日」形式へ整形する（キャッシュ取得時点表示用）。
 */
export function formatMonthDay(iso?: string): string {
  if (!iso) return "不明";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.getMonth() + 1}月${d.getDate()}日`;
}

/**
 * 一覧の CT 照合失敗チップ向けにエラー理由を簡潔に要約する。
 */
export function summarizeCtError(errorMessage?: string): string {
  const msg = errorMessage?.trim();
  if (!msg) return "詳細不明";

  const httpMatch = msg.match(/HTTP\s*(\d{3})/i);
  if (httpMatch) {
    return `HTTP ${httpMatch[1]}`;
  }
  if (msg.includes("タイムアウト")) return "タイムアウト";
  if (msg.includes("HTML")) return "HTML応答";
  if (msg.includes("空（0 バイト）") || msg.includes("空")) return "空応答";
  if (msg.includes("上限")) return "サイズ超過";
  if (msg.includes("JSON")) return "JSON不正";
  if (msg.includes("UTF-8")) return "文字コード不正";
  if (msg.includes("プロキシ")) return "プロキシエラー";
  if (msg.includes("通信")) return "通信エラー";
  if (msg.includes("レコード")) return "レコード不正";

  return msg.length > 18 ? `${msg.slice(0, 18)}…` : msg;
}

/**
 * 現在の設定・対象条件のもとで有効な CT 結果を取得する。
 * 二重ガード不成立時は未照合扱い（マスク）として `undefined` を返す。
 */
export function getEffectiveCtResult(
  entry: TargetEntry,
  settings: AppSettings
): CtLookupResult | undefined {
  if (!isCtEligible(entry, settings)) {
    return undefined;
  }
  return entry.latestSnapshot?.ctResult;
}

export type CtColumnBadge =
  | { kind: "not_applicable" }
  | { kind: "not_checked"; reason: string }
  | {
      kind: "failed";
      summary: string;
      fullMessage: string;
      hasStaleFallback: boolean;
    }
  | { kind: "no_records" }
  | { kind: "no_valid_records" }
  | {
      kind: "ok";
      subtle: boolean;
      candidateCount: number;
      earlyExpiryWarning: boolean;
      fromCache: boolean;
      cacheFetchedAt?: string;
    };

export type ListPrimaryStatusTone = CheckStatus | "neutral_ct";

export interface TargetListDisplay {
  /** 状態列に表示するチップのトーン */
  primaryStatusTone: ListPrimaryStatusTone;
  /** 状態列に表示する文言 */
  primaryStatusLabel: string;
  /** サマリ件数集計用のバケット */
  summaryBucket: "ok" | "warning" | "danger" | "neutral";
  /** 一覧の残り日数・有効期限に CT 代表値を使用しているか */
  isCtPrimary: boolean;
  /** 一覧に表示する残り日数 */
  daysRemaining?: number;
  /** 一覧に表示する有効期限（RFC 3339） */
  notAfter?: string;
  /** 早期期限切れ警告（内部種別で CT 代表値より先に切れる有効候補がある） */
  earlyExpiryWarning: boolean;
  /** 早期期限切れ警告時の最短有効期限（RFC 3339） */
  earliestValidNotAfter?: string;
  /** CT 照合列の表示情報 */
  ctBadge: CtColumnBadge;
}

function toSummaryBucket(
  status: CheckStatus
): "ok" | "warning" | "danger" | "neutral" {
  if (status === "ok") return "ok";
  if (status === "warning") return "warning";
  if (status === "critical" || status === "expired" || status === "error") {
    return "danger";
  }
  return "neutral";
}

function buildCtColumnBadge(
  entry: TargetEntry,
  settings: AppSettings,
  effectiveCt?: CtLookupResult
): CtColumnBadge {
  if (entry.kind === "standard") {
    return { kind: "not_applicable" };
  }

  const ineligibleReason = getCtIneligibleReason(entry, settings);
  if (ineligibleReason) {
    return { kind: "not_checked", reason: ineligibleReason };
  }

  if (!effectiveCt || effectiveCt.status === "not_checked") {
    return { kind: "not_checked", reason: "未実行" };
  }

  if (effectiveCt.status === "failed") {
    const fullMessage =
      effectiveCt.errorMessage ?? "CT 照合に失敗しました";
    return {
      kind: "failed",
      summary: summarizeCtError(fullMessage),
      fullMessage,
      hasStaleFallback: Boolean(entry.latestSnapshot?.ctStaleCacheFallback),
    };
  }

  if (effectiveCt.status === "no_records") {
    return { kind: "no_records" };
  }

  if (effectiveCt.status === "no_valid_records") {
    return { kind: "no_valid_records" };
  }

  return {
    kind: "ok",
    // Cloudflare 配下では一覧は控えめな印に留め、候補詳細は詳細ペインで示す
    subtle: entry.kind === "cloudflare",
    candidateCount: effectiveCt.candidates.length,
    earlyExpiryWarning: Boolean(effectiveCt.representative?.earlyExpiryWarning),
    fromCache: Boolean(effectiveCt.cacheMeta?.fromCache),
    cacheFetchedAt: effectiveCt.cacheMeta?.fetchedAt,
  };
}

/**
 * 監視対象 1 件分の一覧表示およびサマリ集計用の表示モデルを解決する。
 *
 * - 直接取得できた対象（内部種別含む）は実証明書を優先表示する
 * - Cloudflare 配下は一覧の主表示を直接取得エッジ証明書とし、CT は控えめな印に留める
 * - 内部種別で直接取得できていない場合は、CT 代表値（残日数・有効期限）と早期期限切れ警告を一覧に出す
 * - 有効な発行記録がない場合は中立グレーの「有効な発行記録なし（不明）」とし、赤色にしない
 */
export function resolveTargetListDisplay(
  entry: TargetEntry,
  settings: AppSettings,
  nowMs: number = Date.now()
): TargetListDisplay {
  const snapshot = entry.latestSnapshot;
  const directStatus: CheckStatus = snapshot?.status ?? "unchecked";
  const directAvailable = hasDirectCert(snapshot);
  const effectiveCt = getEffectiveCtResult(entry, settings);
  const ctBadge = buildCtColumnBadge(entry, settings, effectiveCt);

  // 直接取得できた対象（通常・Cloudflare・内部すべて含む）および非内部種別は実証明書を優先表示
  if (directAvailable || entry.kind !== "internal") {
    return {
      primaryStatusTone: directStatus,
      primaryStatusLabel: CHECK_STATUS_LABELS[directStatus],
      summaryBucket: toSummaryBucket(directStatus),
      isCtPrimary: false,
      daysRemaining: snapshot?.daysRemaining,
      notAfter: snapshot?.notAfter,
      earlyExpiryWarning: false,
      earliestValidNotAfter: undefined,
      ctBadge,
    };
  }

  // 内部種別かつ直接証明書を取得できていない場合: CT 結果を主情報源として扱う
  if (effectiveCt?.status === "ok" && effectiveCt.representative) {
    const rep = effectiveCt.representative;
    const ctDays = calculateDaysRemainingFromIso(rep.candidate.notAfter, nowMs);
    const ctStatus: CheckStatus =
      ctDays !== undefined ? classifyExpiryDays(ctDays) : "direct_unreachable";

    // 直接取得側が明確なエラー（プロキシ不備・TLS ハンドシェイク異常など）ならエラー状態を隠さない
    const keepDirectError = directStatus === "error";
    const tone: ListPrimaryStatusTone = keepDirectError
      ? "error"
      : ctStatus;
    const label = keepDirectError
      ? CHECK_STATUS_LABELS.error
      : `${CHECK_STATUS_LABELS[ctStatus]}（CT）`;

    return {
      primaryStatusTone: tone,
      primaryStatusLabel: label,
      summaryBucket: keepDirectError ? "danger" : toSummaryBucket(ctStatus),
      isCtPrimary: true,
      daysRemaining: ctDays,
      notAfter: rep.candidate.notAfter,
      earlyExpiryWarning: rep.earlyExpiryWarning,
      earliestValidNotAfter: rep.earliestValidNotAfter,
      ctBadge,
    };
  }

  // 内部種別かつ直接取得不可/未確認で、有効な発行記録がない・記録がない場合は中立グレー（赤にしない）
  if (
    directStatus !== "error" &&
    effectiveCt?.status === "no_valid_records"
  ) {
    return {
      primaryStatusTone: "neutral_ct",
      primaryStatusLabel: "有効な発行記録なし（不明）",
      summaryBucket: "neutral",
      isCtPrimary: false,
      daysRemaining: undefined,
      notAfter: undefined,
      earlyExpiryWarning: false,
      earliestValidNotAfter: undefined,
      ctBadge,
    };
  }

  if (directStatus !== "error" && effectiveCt?.status === "no_records") {
    return {
      primaryStatusTone: "neutral_ct",
      primaryStatusLabel: "記録なし（不明）",
      summaryBucket: "neutral",
      isCtPrimary: false,
      daysRemaining: undefined,
      notAfter: undefined,
      earlyExpiryWarning: false,
      earliestValidNotAfter: undefined,
      ctBadge,
    };
  }

  return {
    primaryStatusTone: directStatus,
    primaryStatusLabel: CHECK_STATUS_LABELS[directStatus],
    summaryBucket: toSummaryBucket(directStatus),
    isCtPrimary: false,
    daysRemaining: snapshot?.daysRemaining,
    notAfter: snapshot?.notAfter,
    earlyExpiryWarning: false,
    earliestValidNotAfter: undefined,
    ctBadge,
  };
}
