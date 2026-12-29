import type {
  AppSettings,
  CtIssuerGroup,
  CtLookupResult,
  CtRepresentative,
  TargetEntry,
} from "../types/models";
import {
  calculateDaysRemainingFromIso,
  formatMonthDay,
  getCtIneligibleReason,
  getEffectiveCtResult,
  hasDirectCert,
} from "../utils/ctDisplay";

export interface CtRefreshFeedback {
  targetId: string;
  kind: "denied" | "error" | "info";
  message: string;
}

interface CtDetailSectionProps {
  target: TargetEntry;
  settings: AppSettings;
  isRunning: boolean;
  refreshingTargetId: string | null;
  refreshFeedback: CtRefreshFeedback | null;
  onRefreshCt: (target: TargetEntry) => void;
  formatDateShort: (iso?: string) => string;
  formatDateTime: (iso?: string) => string;
  formatDaysRemaining: (days?: number) => string;
}

const CT_DISCLAIMER_TEXT =
  "発行記録であり、実際に配備されている証明書とは限りません";

function isRepresentativeCandidate(
  serialNumber: string,
  issuerDisplay: string,
  representative?: CtRepresentative
): boolean {
  if (!representative) return false;
  return (
    representative.candidate.serialNumber === serialNumber &&
    representative.candidate.issuerDisplay === issuerDisplay
  );
}

function CtIssuerGroupsTable({
  issuerGroups,
  representative,
  formatDateShort,
}: {
  issuerGroups: CtIssuerGroup[];
  representative?: CtRepresentative;
  formatDateShort: (iso?: string) => string;
}) {
  return (
    <div className="ct-candidates-block">
      <p className="ct-disclaimer" role="note">
        {CT_DISCLAIMER_TEXT}
      </p>

      {issuerGroups.map((group) => (
        <div key={group.issuerKey} className="ct-issuer-group">
          <div className="ct-issuer-group-header">
            <span className="ct-issuer-group-name" title={group.issuerDisplay}>
              {group.issuerDisplay}
            </span>
            <span className="ct-issuer-group-count">
              {group.candidates.length}件
            </span>
          </div>

          <div className="ct-mini-table-wrap">
            <table className="ct-mini-table">
              <thead>
                <tr>
                  <th>発行者</th>
                  <th>有効期間</th>
                  <th>シリアル</th>
                </tr>
              </thead>
              <tbody>
                {group.candidates.map((cand) => {
                  const isRep = isRepresentativeCandidate(
                    cand.serialNumber,
                    cand.issuerDisplay,
                    representative
                  );
                  return (
                    <tr
                      key={`${group.issuerKey}-${cand.serialNumber}-${cand.notBefore}`}
                      className={!cand.isValidNow ? "ct-row-inactive" : undefined}
                    >
                      <td className="ct-col-issuer" title={cand.issuerName}>
                        {cand.issuerDisplay}
                      </td>
                      <td className="ct-col-validity mono">
                        <div>{formatDateShort(cand.notBefore)}</div>
                        <div>〜 {formatDateShort(cand.notAfter)}</div>
                        <div className="ct-row-badges">
                          {isRep && (
                            <span className="ct-inline-tag ct-inline-tag-rep">
                              代表
                            </span>
                          )}
                          {!cand.isValidNow && (
                            <span className="ct-inline-tag ct-inline-tag-neutral">
                              期間外
                            </span>
                          )}
                        </div>
                      </td>
                      <td
                        className="ct-col-serial mono"
                        title={cand.serialNumber}
                      >
                        {cand.serialNumber}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ))}
    </div>
  );
}

function CtStatusChip({
  ctResult,
  ineligibleReason,
}: {
  ctResult?: CtLookupResult;
  ineligibleReason: string | null;
}) {
  if (ineligibleReason) {
    return (
      <span className="ct-chip ct-chip-neutral">
        CT未照合（{ineligibleReason}）
      </span>
    );
  }
  if (!ctResult || ctResult.status === "not_checked") {
    return <span className="ct-chip ct-chip-neutral">CT未照合（未実行）</span>;
  }
  if (ctResult.status === "failed") {
    return <span className="ct-chip ct-chip-danger">照合失敗</span>;
  }
  if (ctResult.status === "no_records") {
    return <span className="ct-chip ct-chip-neutral">記録なし（不明）</span>;
  }
  if (ctResult.status === "no_valid_records") {
    return (
      <span className="ct-chip ct-chip-neutral">
        有効な発行記録なし（不明）
      </span>
    );
  }
  return (
    <span className="ct-chip ct-chip-ok">
      <span className="status-dot-ok" aria-hidden="true" />
      <span>照合済み</span>
    </span>
  );
}

export function CtDetailSection({
  target,
  settings,
  isRunning,
  refreshingTargetId,
  refreshFeedback,
  onRefreshCt,
  formatDateShort,
  formatDateTime,
  formatDaysRemaining,
}: CtDetailSectionProps) {
  const isThisRefreshing = refreshingTargetId === target.id;
  const isAnyBusy = isRunning || refreshingTargetId !== null;
  const snapshot = target.latestSnapshot;
  const ineligibleReason = getCtIneligibleReason(target, settings);
  const ctResult = getEffectiveCtResult(target, settings);
  const staleFallback =
    ctResult?.status === "failed" ? snapshot?.ctStaleCacheFallback : undefined;
  const feedbackForTarget =
    refreshFeedback && refreshFeedback.targetId === target.id
      ? refreshFeedback
      : null;

  if (target.kind === "standard") {
    return (
      <section className="detail-section">
        <div className="detail-section-header">
          <h3>CT照合（crt.sh）</h3>
        </div>
        <p className="muted-note">通常種別の対象は CT 照合の対象外です。</p>
      </section>
    );
  }

  const directAvailable = hasDirectCert(snapshot);
  const rep = ctResult?.representative;
  const repDays = rep
    ? calculateDaysRemainingFromIso(rep.candidate.notAfter)
    : undefined;

  return (
    <section className="detail-section">
      <div className="detail-section-header">
        <h3>CT照合（crt.sh）</h3>
        <button
          type="button"
          className="btn btn-sm"
          onClick={() => onRefreshCt(target)}
          disabled={isAnyBusy}
        >
          {isThisRefreshing ? "CT照合中..." : "CTを再照合"}
        </button>
      </div>

      {/* ガード不成立・再照合エラー時の理由表示 */}
      {feedbackForTarget && (
        <div
          className={`ct-feedback-box ct-feedback-${feedbackForTarget.kind}`}
          role="status"
        >
          {feedbackForTarget.message}
        </div>
      )}

      {/* ステータスとキャッシュ取得時点 */}
      <div className="ct-meta-row">
        <CtStatusChip
          ctResult={ctResult}
          ineligibleReason={ineligibleReason}
        />
        {ctResult?.cacheMeta && (
          <span
            className="ct-cache-meta"
            title={`取得日時: ${formatDateTime(ctResult.cacheMeta.fetchedAt)}`}
          >
            {ctResult.cacheMeta.fromCache
              ? `CT照合: ${formatMonthDay(ctResult.cacheMeta.fetchedAt)}時点のキャッシュ`
              : `取得日時: ${formatDateTime(ctResult.cacheMeta.fetchedAt)}`}
          </span>
        )}
      </div>

      {/* 照合失敗時の理由 */}
      {ctResult?.status === "failed" && (
        <div className="ct-error-detail" role="alert">
          {ctResult.errorMessage ?? "CT 照合に失敗しました。"}
        </div>
      )}

      {/* 直接取得証明書との不一致（弱い注記・強い警告にしない） */}
      {ctResult &&
        ctResult.status !== "not_checked" &&
        ctResult.status !== "failed" &&
        ctResult.directCertMatched === false && (
          <p className="ct-weak-note">直近の CT 照合では一致する記録なし</p>
        )}

      {/* Cloudflare などでエッジ証明書と一致して除外した件数の補足 */}
      {ctResult &&
        ctResult.status !== "not_checked" &&
        ctResult.status !== "failed" &&
        ctResult.directCertMatched === true &&
        ctResult.excludedDirectCount > 0 && (
          <p className="ct-weak-note">
            直接取得証明書と一致した {ctResult.excludedDirectCount} 件を候補一覧から除外しています
          </p>
        )}

      {/* 早期期限切れ警告（代表より先に切れる有効候補がある場合） */}
      {rep?.earlyExpiryWarning && (
        <div className="ct-early-expiry-banner" role="status">
          <span className="ct-chip ct-chip-warn">早期期限切れ注意</span>
          <span>
            代表候補より先に期限を迎える有効な発行記録があります
            {rep.earliestValidNotAfter
              ? `（最短: ${formatDateShort(rep.earliestValidNotAfter)}）`
              : ""}
            。
          </span>
        </div>
      )}

      {/* 内部種別かつ直接取得不可の場合の代表値サマリ */}
      {target.kind === "internal" && !directAvailable && rep && (
        <dl className="kv-list ct-rep-summary">
          <dt>CT代表 残り日数</dt>
          <dd className="mono">{formatDaysRemaining(repDays)}</dd>
          <dt>CT代表 有効期限</dt>
          <dd className="mono">{formatDateShort(rep.candidate.notAfter)}</dd>
          <dt>CT代表 発行者</dt>
          <dd>{rep.candidate.issuerDisplay}</dd>
        </dl>
      )}

      {/* 状態別の本文表示 */}
      {ineligibleReason ? (
        <p className="muted-note">
          二重ガード条件（{ineligibleReason}）のため未照合です。
        </p>
      ) : !ctResult || ctResult.status === "not_checked" ? (
        <p className="muted-note">
          まだ CT 照合が実行されていません。「確認実行」または「CTを再照合」から取得できます。
        </p>
      ) : ctResult.status === "no_records" ? (
        <p className="muted-note neutral-note">
          crt.sh に該当する発行記録はありませんでした（不明）。
        </p>
      ) : ctResult.status === "no_valid_records" ? (
        <>
          <p className="muted-note neutral-note">
            有効な発行記録はありません（不明）。
          </p>
          {ctResult.issuerGroups.length > 0 && (
            <CtIssuerGroupsTable
              issuerGroups={ctResult.issuerGroups}
              formatDateShort={formatDateShort}
            />
          )}
        </>
      ) : ctResult.status === "ok" ? (
        ctResult.issuerGroups.length > 0 ? (
          <CtIssuerGroupsTable
            issuerGroups={ctResult.issuerGroups}
            representative={rep}
            formatDateShort={formatDateShort}
          />
        ) : (
          <p className="muted-note neutral-note">
            表示対象の CT 候補はありません。
          </p>
        )
      ) : null}

      {/* 期限切れキャッシュ＋再照合失敗時の旧キャッシュフォールバック併記 */}
      {staleFallback && (
        <div className="ct-stale-fallback">
          <div className="ct-stale-fallback-header">
            <span className="ct-stale-fallback-title">
              期限切れキャッシュの参考情報
            </span>
            <span
              className="ct-cache-meta"
              title={`取得日時: ${formatDateTime(staleFallback.fetchedAt)}`}
            >
              CT照合: {formatMonthDay(staleFallback.fetchedAt)}時点のキャッシュ
            </span>
          </div>

          {staleFallback.result.representative?.earlyExpiryWarning && (
            <div className="ct-early-expiry-banner" role="status">
              <span className="ct-chip ct-chip-warn">早期期限切れ注意</span>
              <span>
                旧キャッシュ内で代表より先に期限を迎える候補があります
                {staleFallback.result.representative.earliestValidNotAfter
                  ? `（最短: ${formatDateShort(
                      staleFallback.result.representative.earliestValidNotAfter
                    )}）`
                  : ""}
                。
              </span>
            </div>
          )}

          {staleFallback.result.issuerGroups.length > 0 ? (
            <CtIssuerGroupsTable
              issuerGroups={staleFallback.result.issuerGroups}
              representative={staleFallback.result.representative}
              formatDateShort={formatDateShort}
            />
          ) : (
            <p className="muted-note neutral-note">
              旧キャッシュ内に該当する発行記録はありません（
              {staleFallback.result.status === "no_records"
                ? "記録なし"
                : "有効な発行記録なし"}
              ）。
            </p>
          )}
        </div>
      )}
    </section>
  );
}
