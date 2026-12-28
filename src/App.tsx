import { useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { DUMMY_TARGETS } from "./data/dummyTargets";
import {
  CHECK_STATUS_LABELS,
  TARGET_KIND_LABELS,
  type BootstrapInfo,
  type CheckStatus,
  type TargetEntry,
  type TargetKind,
} from "./types/models";
import "./App.css";

function getEntryStatus(entry: TargetEntry): CheckStatus {
  return entry.latestSnapshot?.status ?? "unchecked";
}

function formatDateShort(iso?: string): string {
  if (!iso) return "—";
  return iso.slice(0, 10);
}

function formatDaysRemaining(days?: number): string {
  if (days === undefined) return "—";
  if (days < 0) return `${Math.abs(days)}日超過`;
  return `残り ${days} 日`;
}

function App() {
  const [targets] = useState<TargetEntry[]>(DUMMY_TARGETS);
  const [selectedId, setSelectedId] = useState<string>(DUMMY_TARGETS[0]?.id ?? "");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [kindFilter, setKindFilter] = useState<"all" | TargetKind>("all");
  const [bootstrap, setBootstrap] = useState<BootstrapInfo | null>(null);
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string>(
    "P0 雛形モード（ダミーデータを表示中）"
  );

  useEffect(() => {
    let active = true;
    invoke<BootstrapInfo>("get_bootstrap_info")
      .then((info) => {
        if (!active) return;
        setBootstrap(info);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setBootstrapError(String(err));
      });
    return () => {
      active = false;
    };
  }, []);

  const filteredTargets = useMemo(() => {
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
  }, [targets, searchQuery, kindFilter]);

  const selectedTarget = useMemo(() => {
    return (
      filteredTargets.find((t) => t.id === selectedId) ??
      targets.find((t) => t.id === selectedId) ??
      filteredTargets[0] ??
      null
    );
  }, [filteredTargets, targets, selectedId]);

  const summary = useMemo(() => {
    let ok = 0;
    let attention = 0;
    let expired = 0;
    for (const item of targets) {
      const status = getEntryStatus(item);
      if (status === "ok") ok += 1;
      else if (status === "warning" || status === "critical") attention += 1;
      else if (status === "expired" || status === "error") expired += 1;
    }
    return { total: targets.length, ok, attention, expired };
  }, [targets]);

  const handlePlannedAction = (label: string) => {
    setNoticeMessage(`「${label}」は次工程（P1以降）で実装予定です。`);
  };

  return (
    <div className="app-shell">
      {/* 1. ツールバー */}
      <header className="toolbar">
        <div className="toolbar-left">
          <div className="brand">
            <span className="brand-name">CertKura</span>
            <span className="brand-badge">P0 土台</span>
          </div>
          <div className="toolbar-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => handlePlannedAction("一括チェック")}
            >
              一括チェック
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => handlePlannedAction("FQDN追加")}
            >
              FQDN追加
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => handlePlannedAction("CSV出力")}
            >
              CSV出力
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => handlePlannedAction("設定")}
            >
              設定
            </button>
          </div>
        </div>

        <div className="toolbar-right">
          <input
            type="search"
            className="search-input"
            placeholder="FQDN・メモで絞り込み..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            aria-label="FQDN・メモ検索"
          />
          <select
            className="kind-select"
            value={kindFilter}
            onChange={(e) => setKindFilter(e.target.value as "all" | TargetKind)}
            aria-label="種別フィルタ"
          >
            <option value="all">すべての種別</option>
            <option value="standard">通常</option>
            <option value="cloudflare">Cloudflare配下</option>
            <option value="internal">内部</option>
          </select>
        </div>
      </header>

      {/* 破損退避リカバリ通知（発生時のみ表示） */}
      {bootstrap && bootstrap.recoveryNotices.length > 0 && (
        <div className="recovery-banner" role="alert">
          破損した設定/一覧ファイルを退避し、初期状態で起動しました:{" "}
          {bootstrap.recoveryNotices.map((n) => n.backupPath).join(" / ")}
        </div>
      )}

      {/* プロキシパスワード移行未完了通知（失敗時のみ表示） */}
      {bootstrap && bootstrap.proxyPasswordMigration.state === "pending" && (
        <div className="recovery-banner" role="alert">
          プロキシパスワードの Windows Credential Manager 移行が未完了です（次回起動時に再試行します）
          {bootstrap.proxyPasswordMigration.errorMessage
            ? `: ${bootstrap.proxyPasswordMigration.errorMessage}`
            : ""}
        </div>
      )}

      {/* サマリバー */}
      <div className="summary-strip">
        <div className="summary-counts">
          <span className="chip">全 {summary.total} 件</span>
          <span className="chip chip-ok">正常 {summary.ok}</span>
          <span className="chip chip-warn">注意/間近 {summary.attention}</span>
          <span className="chip chip-danger">期限切れ/エラー {summary.expired}</span>
        </div>
        <div className="notice-text">{noticeMessage}</div>
      </div>

      {/* 2. 一覧テーブル + 3. 詳細ペイン */}
      <main className="workspace-split">
        <section className="list-pane" aria-label="FQDN一覧テーブル">
          <div className="table-scroll">
            <table className="target-table">
              <thead>
                <tr>
                  <th>状態</th>
                  <th>FQDN : ポート</th>
                  <th>種別</th>
                  <th>残り日数</th>
                  <th>有効期限</th>
                  <th>CT照合</th>
                  <th>メモ</th>
                </tr>
              </thead>
              <tbody>
                {filteredTargets.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="empty-cell">
                      条件に一致する FQDN がありません。
                    </td>
                  </tr>
                ) : (
                  filteredTargets.map((entry) => {
                    const status = getEntryStatus(entry);
                    const isSelected = selectedTarget?.id === entry.id;
                    return (
                      <tr
                        key={entry.id}
                        className={isSelected ? "selected-row" : undefined}
                        onClick={() => setSelectedId(entry.id)}
                      >
                        <td>
                          <span className={`status-badge status-${status}`}>
                            {CHECK_STATUS_LABELS[status]}
                          </span>
                        </td>
                        <td className="mono">
                          {entry.fqdn}
                          <span className="port-suffix">:{entry.port}</span>
                        </td>
                        <td>
                          <span className={`kind-tag kind-${entry.kind}`}>
                            {TARGET_KIND_LABELS[entry.kind]}
                          </span>
                        </td>
                        <td className="mono">
                          {formatDaysRemaining(entry.latestSnapshot?.daysRemaining)}
                        </td>
                        <td className="mono">
                          {formatDateShort(entry.latestSnapshot?.notAfter)}
                        </td>
                        <td>{entry.ctOptIn ? "有効" : "無効"}</td>
                        <td className="memo-cell" title={entry.memo}>
                          {entry.memo || "—"}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>

        <aside className="detail-pane" aria-label="証明書詳細ペイン">
          {!selectedTarget ? (
            <div className="detail-empty">
              一覧から FQDN を選択すると詳細が表示されます。
            </div>
          ) : (
            <div className="detail-content">
              <div className="detail-header">
                <div>
                  <h2 className="detail-fqdn mono">
                    {selectedTarget.fqdn}:{selectedTarget.port}
                  </h2>
                  <div className="detail-tags">
                    <span
                      className={`status-badge status-${getEntryStatus(selectedTarget)}`}
                    >
                      {CHECK_STATUS_LABELS[getEntryStatus(selectedTarget)]}
                    </span>
                    <span className={`kind-tag kind-${selectedTarget.kind}`}>
                      {TARGET_KIND_LABELS[selectedTarget.kind]}
                    </span>
                  </div>
                </div>
              </div>

              <section className="detail-section">
                <h3>監視対象情報</h3>
                <dl className="kv-list">
                  <dt>FQDN</dt>
                  <dd className="mono">{selectedTarget.fqdn}</dd>
                  <dt>ポート</dt>
                  <dd className="mono">{selectedTarget.port}</dd>
                  <dt>種別</dt>
                  <dd>{TARGET_KIND_LABELS[selectedTarget.kind]}</dd>
                  <dt>CT照合オプトイン</dt>
                  <dd>{selectedTarget.ctOptIn ? "有効（ON）" : "無効（OFF）"}</dd>
                  <dt>メモ</dt>
                  <dd>{selectedTarget.memo || "（未記入）"}</dd>
                </dl>
              </section>

              <section className="detail-section">
                <h3>最新スナップショット</h3>
                {!selectedTarget.latestSnapshot ? (
                  <p className="muted-note">まだチェックが実行されていません。</p>
                ) : (
                  <dl className="kv-list">
                    <dt>取得日時</dt>
                    <dd className="mono">{selectedTarget.latestSnapshot.checkedAt}</dd>
                    <dt>Subject</dt>
                    <dd className="mono">
                      {selectedTarget.latestSnapshot.subject ?? "—"}
                    </dd>
                    <dt>Issuer</dt>
                    <dd className="mono">
                      {selectedTarget.latestSnapshot.issuer ?? "—"}
                    </dd>
                    <dt>有効期間</dt>
                    <dd className="mono">
                      {formatDateShort(selectedTarget.latestSnapshot.notBefore)} 〜{" "}
                      {formatDateShort(selectedTarget.latestSnapshot.notAfter)}
                    </dd>
                    <dt>残り日数</dt>
                    <dd className="mono">
                      {formatDaysRemaining(selectedTarget.latestSnapshot.daysRemaining)}
                    </dd>
                    <dt>シリアル番号</dt>
                    <dd className="mono">
                      {selectedTarget.latestSnapshot.serialNumber ?? "—"}
                    </dd>
                    <dt>SAN</dt>
                    <dd className="mono">
                      {selectedTarget.latestSnapshot.san.length > 0
                        ? selectedTarget.latestSnapshot.san.join(", ")
                        : "—"}
                    </dd>
                    <dt>チェーン検証</dt>
                    <dd>
                      {selectedTarget.latestSnapshot.chainVerified === undefined
                        ? "—"
                        : selectedTarget.latestSnapshot.chainVerified
                        ? "検証OK"
                        : "検証NG"}
                    </dd>
                    <dt>CT照合</dt>
                    <dd>{selectedTarget.latestSnapshot.ctStatus ?? "未実行"}</dd>
                    {selectedTarget.latestSnapshot.errorMessage && (
                      <>
                        <dt>エラー</dt>
                        <dd className="error-text">
                          {selectedTarget.latestSnapshot.errorMessage}
                        </dd>
                      </>
                    )}
                  </dl>
                )}
              </section>

              <section className="detail-section">
                <h3>前回スナップショット（1世代保持）</h3>
                {!selectedTarget.previousSnapshot ? (
                  <p className="muted-note">前回スナップショットはありません。</p>
                ) : (
                  <dl className="kv-list">
                    <dt>前回取得日時</dt>
                    <dd className="mono">
                      {selectedTarget.previousSnapshot.checkedAt}
                    </dd>
                    <dt>前回ステータス</dt>
                    <dd>
                      {CHECK_STATUS_LABELS[selectedTarget.previousSnapshot.status]}
                    </dd>
                    <dt>前回有効期限</dt>
                    <dd className="mono">
                      {formatDateShort(selectedTarget.previousSnapshot.notAfter)}
                    </dd>
                    <dt>前回シリアル</dt>
                    <dd className="mono">
                      {selectedTarget.previousSnapshot.serialNumber ?? "—"}
                    </dd>
                  </dl>
                )}
              </section>
            </div>
          )}
        </aside>
      </main>

      {/* ステータスバー（保存先パス解決・設定読み込み確認） */}
      <footer className="status-bar">
        <div className="status-item">
          <span className="status-label">保存先:</span>
          <span className="mono">
            {bootstrap
              ? bootstrap.dataDir
              : bootstrapError
              ? `読み込み失敗 (${bootstrapError})`
              : "確認中..."}
          </span>
        </div>
        <div className="status-item">
          <span className="status-label">CTキャッシュ保持:</span>
          <span>
            {bootstrap ? `${bootstrap.settings.ctCacheRetentionDays}日` : "7日"}
          </span>
        </div>
        <div className="status-item">
          <span className="status-label">プロキシ:</span>
          <span>
            {bootstrap?.settings.manualProxy
              ? `${bootstrap.settings.manualProxy.host}:${bootstrap.settings.manualProxy.port}${
                  bootstrap.settings.proxyPasswordConfigured ? " (認証済)" : ""
                }`
              : "未設定"}
          </span>
        </div>
      </footer>
    </div>
  );
}

export default App;
