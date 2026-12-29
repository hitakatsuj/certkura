import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  CHECK_PROGRESS_EVENT,
  CHECK_STATUS_LABELS,
  DEFAULT_APP_SETTINGS,
  TARGET_KIND_LABELS,
  type AppSettings,
  type BootstrapInfo,
  type CheckProgressEventPayload,
  type CheckResultsSnapshot,
  type CheckRunResult,
  type CheckStatus,
  type CorruptBackupInfo,
  type ProxyPasswordMigrationStatus,
  type TargetEntry,
  type TargetKind,
  type TargetsLoadResponse,
  type TargetsStore,
} from "./types/models";
import { TargetModal, type TargetFormPayload } from "./components/TargetModal";
import { DeleteTargetModal } from "./components/DeleteTargetModal";
import { BulkImportModal } from "./components/BulkImportModal";
import { SettingsModal } from "./components/SettingsModal";
import "./App.css";

function getEntryStatus(entry: TargetEntry): CheckStatus {
  return entry.latestSnapshot?.status ?? "unchecked";
}

function formatDateShort(iso?: string): string {
  if (!iso) return "—";
  return iso.slice(0, 10);
}

function formatDateTime(iso?: string): string {
  if (!iso) return "未実行";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(
    d.getHours()
  )}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function formatDaysRemaining(days?: number): string {
  if (days === undefined) return "—";
  if (days < 0) return `${Math.abs(days)}日超過`;
  return `残り ${days} 日`;
}

function generateId(prefix: string): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

function StatusChip({ status }: { status: CheckStatus }) {
  return (
    <span className={`status-chip status-${status}`}>
      {status === "ok" && <span className="status-dot-ok" aria-hidden="true" />}
      <span>{CHECK_STATUS_LABELS[status]}</span>
    </span>
  );
}

function App() {
  const [targets, setTargets] = useState<TargetEntry[]>([]);
  const [schemaVersion, setSchemaVersion] = useState<number>(1);
  const [lastRunAt, setLastRunAt] = useState<string | undefined>(undefined);
  const [selectedId, setSelectedId] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [kindFilter, setKindFilter] = useState<"all" | TargetKind>("all");

  const [settings, setSettings] = useState<AppSettings>(DEFAULT_APP_SETTINGS);
  const [dataDir, setDataDir] = useState<string>("");
  const [recoveryNotices, setRecoveryNotices] = useState<CorruptBackupInfo[]>(
    []
  );
  const [proxyMigration, setProxyMigration] =
    useState<ProxyPasswordMigrationStatus | null>(null);
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string>(
    "データを読み込んでいます..."
  );

  // モーダル状態
  const [targetModalOpen, setTargetModalOpen] = useState(false);
  const [editingTarget, setEditingTarget] = useState<TargetEntry | null>(null);
  const [deletingTarget, setDeletingTarget] = useState<TargetEntry | null>(
    null
  );
  const [deletingBusy, setDeletingBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [bulkImportOpen, setBulkImportOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  // 実行状態（二重実行防止・進捗表示・キャンセル時遅延イベント破棄）
  const [isRunning, setIsRunning] = useState(false);
  const [isCancelling, setIsCancelling] = useState(false);
  const [runProgress, setRunProgress] = useState<{
    completed: number;
    total: number;
  } | null>(null);
  const activeRunIdRef = useRef<string | null>(null);
  const cancelledRunIdRef = useRef<string | null>(null);

  const applyTargetsStore = useCallback((store: TargetsStore) => {
    setSchemaVersion(store.schemaVersion);
    setTargets(store.targets);
    setLastRunAt(store.lastRunAt);
    setSelectedId((prev) => {
      if (prev && store.targets.some((t) => t.id === prev)) {
        return prev;
      }
      return store.targets[0]?.id ?? "";
    });
  }, []);

  const applyResultsSnapshot = useCallback((snapshot: CheckResultsSnapshot) => {
    setLastRunAt(snapshot.lastRunAt);
    const byId = new Map(snapshot.results.map((r) => [r.targetId, r]));
    setTargets((prev) =>
      prev.map((entry) => {
        const res = byId.get(entry.id);
        if (!res) return entry;
        return {
          ...entry,
          latestSnapshot: res.latestSnapshot,
          previousSnapshot: res.previousSnapshot,
        };
      })
    );
  }, []);

  // 初期データ読み込み
  useEffect(() => {
    let active = true;
    invoke<BootstrapInfo>("get_bootstrap_info")
      .then((info) => {
        if (!active) return;
        setDataDir(info.dataDir);
        setSettings(info.settings);
        setRecoveryNotices(info.recoveryNotices);
        setProxyMigration(info.proxyPasswordMigration);
        applyTargetsStore(info.targetsStore);
        setBootstrapError(null);
        setNoticeMessage(
          info.targetsStore.targets.length > 0
            ? `${info.targetsStore.targets.length} 件の監視対象を読み込みました。`
            : "監視対象がまだ登録されていません。「対象を追加」または「一括取り込み」から登録してください。"
        );
      })
      .catch((err: unknown) => {
        if (!active) return;
        setBootstrapError(String(err));
        setNoticeMessage("初期データの読み込みに失敗しました。");
      });
    return () => {
      active = false;
    };
  }, [applyTargetsStore]);

  // D2a 進捗シンク（Tauri イベント）購読
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;

    listen<CheckProgressEventPayload>(CHECK_PROGRESS_EVENT, (event) => {
      const payload = event.payload;
      // 現在の実行世代以外のイベント、および中止指示後に遅れて届いたイベントは破棄
      if (!activeRunIdRef.current || payload.runId !== activeRunIdRef.current) {
        return;
      }
      if (cancelledRunIdRef.current === payload.runId) {
        return;
      }
      if (payload.cancelled || !payload.snapshot) {
        return;
      }

      setRunProgress({
        completed: payload.completed,
        total: payload.total,
      });

      const incomingSnapshot = payload.snapshot;
      setTargets((prev) =>
        prev.map((entry) =>
          entry.id === payload.targetId
            ? { ...entry, latestSnapshot: incomingSnapshot }
            : entry
        )
      );
    })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {
        // 非 Tauri 環境（ブラウザプレビュー等）では無視
      });

    return () => {
      disposed = true;
      if (unlisten) {
        unlisten();
      }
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
    let warning = 0;
    let danger = 0;
    let neutral = 0;
    for (const item of targets) {
      const status = getEntryStatus(item);
      if (status === "ok") {
        ok += 1;
      } else if (status === "warning") {
        warning += 1;
      } else if (
        status === "critical" ||
        status === "expired" ||
        status === "error"
      ) {
        danger += 1;
      } else {
        neutral += 1;
      }
    }
    return { total: targets.length, ok, warning, danger, neutral };
  }, [targets]);

  // 対象の追加・編集保存
  const handleSaveTarget = async (
    payload: TargetFormPayload,
    editingId?: string
  ) => {
    let nextTargets: TargetEntry[];
    let nextSelectedId: string;

    if (editingId) {
      nextTargets = targets.map((entry) =>
        entry.id === editingId
          ? {
              ...entry,
              fqdn: payload.fqdn,
              port: payload.port,
              kind: payload.kind,
              ctOptIn: payload.kind === "standard" ? false : payload.ctOptIn,
              memo: payload.memo,
            }
          : entry
      );
      nextSelectedId = editingId;
    } else {
      const newEntry: TargetEntry = {
        id: generateId("target"),
        fqdn: payload.fqdn,
        port: payload.port,
        kind: payload.kind,
        ctOptIn: payload.kind === "standard" ? false : payload.ctOptIn,
        memo: payload.memo,
      };
      nextTargets = [...targets, newEntry];
      nextSelectedId = newEntry.id;
    }

    const nextStore: TargetsStore = {
      schemaVersion,
      targets: nextTargets,
      lastRunAt,
    };

    await invoke<void>("save_targets", { targetsStore: nextStore });
    setTargets(nextTargets);
    setSelectedId(nextSelectedId);
    setNoticeMessage(
      editingId
        ? `${payload.fqdn}:${payload.port} の設定を更新しました。`
        : `${payload.fqdn}:${payload.port} を監視対象に追加しました。`
    );
  };

  // 対象の削除確定
  const handleConfirmDelete = async () => {
    if (!deletingTarget || isRunning) return;
    setDeletingBusy(true);
    setDeleteError(null);
    try {
      const removedLabel = `${deletingTarget.fqdn}:${deletingTarget.port}`;
      const nextTargets = targets.filter((t) => t.id !== deletingTarget.id);
      const nextStore: TargetsStore = {
        schemaVersion,
        targets: nextTargets,
        lastRunAt,
      };
      await invoke<void>("save_targets", { targetsStore: nextStore });
      setTargets(nextTargets);
      setSelectedId((prev) =>
        prev === deletingTarget.id ? (nextTargets[0]?.id ?? "") : prev
      );
      setDeletingTarget(null);
      setNoticeMessage(`${removedLabel} を削除しました。`);
    } catch (err: unknown) {
      setDeleteError(String(err));
    } finally {
      setDeletingBusy(false);
    }
  };

  // チェック実行（全件または選択対象）
  const handleStartCheckRun = async (targetIds?: string[]) => {
    if (isRunning) return;
    const count = targetIds ? targetIds.length : targets.length;
    if (count === 0) {
      setNoticeMessage("確認対象が登録されていません。");
      return;
    }

    const runId = generateId("run");
    activeRunIdRef.current = runId;
    cancelledRunIdRef.current = null;
    setIsRunning(true);
    setIsCancelling(false);
    setRunProgress({ completed: 0, total: count });
    setNoticeMessage(
      targetIds
        ? `選択対象（${count} 件）の確認を実行しています...`
        : `全対象（${count} 件）の確認を実行しています...`
    );

    try {
      const result = await invoke<CheckRunResult>("start_check_run", {
        request: {
          runId,
          targetIds,
        },
      });

      if (result.updates.length > 0) {
        const persisted = await invoke<CheckResultsSnapshot>("save_results", {
          request: {
            lastRunAt: result.finishedAt,
            updates: result.updates,
          },
        });
        applyResultsSnapshot(persisted);
        if (result.cancelled) {
          setNoticeMessage(
            `確認を中止しました（完了済みの ${result.completedCount} / ${result.total} 件を保存しました）。`
          );
        } else {
          setNoticeMessage(
            `確認が完了しました（${result.completedCount} / ${result.total} 件の結果を保存しました）。`
          );
        }
      } else {
        // 完了結果が 0 件のまま中止された場合は永続化済み状態を再反映して整合性を保つ
        const reloaded = await invoke<TargetsLoadResponse>("load_targets");
        applyTargetsStore(reloaded.targetsStore);
        setNoticeMessage(
          result.cancelled
            ? "確認を中止しました（保存対象の完了済み結果はありません）。"
            : "確認結果の更新はありませんでした。"
        );
      }
    } catch (err: unknown) {
      setNoticeMessage(`確認実行エラー: ${String(err)}`);
      try {
        const reloaded = await invoke<TargetsLoadResponse>("load_targets");
        applyTargetsStore(reloaded.targetsStore);
      } catch {
        // 読み込み失敗時は現状維持
      }
    } finally {
      activeRunIdRef.current = null;
      setIsRunning(false);
      setIsCancelling(false);
      setRunProgress(null);
    }
  };

  // チェック中止
  const handleCancelCheckRun = async () => {
    if (!isRunning || isCancelling) return;
    cancelledRunIdRef.current = activeRunIdRef.current;
    setIsCancelling(true);
    setNoticeMessage("確認を中止しています（完了済み結果を保存します）...");
    try {
      await invoke<boolean>("cancel_check_run");
    } catch (err: unknown) {
      setNoticeMessage(`中止要求エラー: ${String(err)}`);
    }
  };

  return (
    <div className="app-shell">
      {/* ヘッダ帯（藍紺 #2B304B / ブランド印に柿色 #CF4B21） */}
      <header className="app-header">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true" />
          <span className="brand-name">CertKura</span>
          <span className="brand-subtitle">TLS証明書一括期限チェッカー</span>
        </div>

        <div className="header-right">
          {isRunning && runProgress && (
            <div className="header-progress" role="status" aria-live="polite">
              <span>
                {isCancelling ? "中止中" : "確認中"}: {runProgress.completed} /{" "}
                {runProgress.total} 件
              </span>
            </div>
          )}
          <button
            type="button"
            className="btn btn-header"
            onClick={() => setSettingsOpen(true)}
            disabled={isRunning}
          >
            設定
          </button>
        </div>
      </header>

      {/* アクションバー */}
      <div className="action-bar">
        <div className="action-bar-left">
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => handleStartCheckRun()}
            disabled={isRunning || targets.length === 0}
          >
            確認実行
          </button>
          <button
            type="button"
            className="btn"
            onClick={() =>
              selectedTarget && handleStartCheckRun([selectedTarget.id])
            }
            disabled={isRunning || !selectedTarget}
          >
            選択対象を確認
          </button>
          {isRunning && (
            <button
              type="button"
              className="btn btn-danger-outline"
              onClick={handleCancelCheckRun}
              disabled={isCancelling}
            >
              {isCancelling ? "中止中..." : "中止"}
            </button>
          )}
          <span className="action-divider" aria-hidden="true" />
          <button
            type="button"
            className="btn"
            onClick={() => {
              setEditingTarget(null);
              setTargetModalOpen(true);
            }}
            disabled={isRunning}
          >
            対象を追加
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setBulkImportOpen(true)}
            disabled={isRunning}
          >
            一括取り込み
          </button>
        </div>

        <div className="action-bar-right">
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
      </div>

      {/* 起動時エラー・破損退避・資格情報移行バナー */}
      {bootstrapError && (
        <div className="alert-banner alert-banner-danger" role="alert">
          初期読み込みエラー: {bootstrapError}
        </div>
      )}

      {recoveryNotices.length > 0 && (
        <div className="alert-banner alert-banner-warn" role="alert">
          破損した設定／一覧ファイルを退避し、初期状態で起動しました:{" "}
          {recoveryNotices.map((n) => n.backupPath).join(" / ")}
        </div>
      )}

      {proxyMigration && proxyMigration.state === "pending" && (
        <div className="alert-banner alert-banner-warn" role="alert">
          プロキシパスワードの Windows Credential Manager
          移行が未完了です（次回起動時に再試行します）
          {proxyMigration.errorMessage ? `: ${proxyMigration.errorMessage}` : ""}
        </div>
      )}

      {/* サマリ・進捗バー */}
      <div className="summary-strip">
        <div className="summary-counts">
          <span className="summary-pill">全 {summary.total} 件</span>
          <span className="summary-pill summary-pill-ok">
            <span className="status-dot-ok" aria-hidden="true" />
            正常 {summary.ok}
          </span>
          <span className="summary-pill summary-pill-warn">
            警告 {summary.warning}
          </span>
          <span className="summary-pill summary-pill-danger">
            危険・期限切れ・失敗 {summary.danger}
          </span>
          <span className="summary-pill summary-pill-neutral">
            未確認・直接不可 {summary.neutral}
          </span>
        </div>

        <div className="summary-right">
          {isRunning && runProgress && (
            <div className="progress-inline">
              <div
                className="progress-track"
                role="progressbar"
                aria-valuenow={runProgress.completed}
                aria-valuemin={0}
                aria-valuemax={runProgress.total}
              >
                <div
                  className="progress-fill"
                  style={{
                    width: `${
                      runProgress.total > 0
                        ? Math.round(
                            (runProgress.completed / runProgress.total) * 100
                          )
                        : 0
                    }%`,
                  }}
                />
              </div>
              <span className="progress-count mono">
                {runProgress.completed}/{runProgress.total}
              </span>
            </div>
          )}
          <div className="notice-text">{noticeMessage}</div>
        </div>
      </div>

      {/* メイン領域: 一覧テーブル + 詳細ペイン */}
      <main className="workspace-split">
        <section className="list-pane" aria-label="監視対象一覧テーブル">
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
                  <th className="col-actions">操作</th>
                </tr>
              </thead>
              <tbody>
                {filteredTargets.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="empty-cell">
                      {targets.length === 0
                        ? "監視対象がありません。「対象を追加」または「一括取り込み」から追加してください。"
                        : "検索・フィルタ条件に一致する FQDN がありません。"}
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
                          <StatusChip status={status} />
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
                          {formatDaysRemaining(
                            entry.latestSnapshot?.daysRemaining
                          )}
                        </td>
                        <td className="mono">
                          {formatDateShort(entry.latestSnapshot?.notAfter)}
                        </td>
                        <td>
                          {entry.kind === "standard"
                            ? "—"
                            : entry.ctOptIn
                            ? "ON"
                            : "OFF"}
                        </td>
                        <td className="memo-cell" title={entry.memo}>
                          {entry.memo || "—"}
                        </td>
                        <td
                          className="row-actions-cell"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => {
                              setEditingTarget(entry);
                              setTargetModalOpen(true);
                            }}
                            disabled={isRunning}
                          >
                            編集
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger-outline"
                            onClick={() => {
                              setDeleteError(null);
                              setDeletingTarget(entry);
                            }}
                            disabled={isRunning}
                          >
                            削除
                          </button>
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
                <div className="detail-header-top">
                  <h2 className="detail-fqdn mono">
                    {selectedTarget.fqdn}:{selectedTarget.port}
                  </h2>
                  <div className="detail-header-actions">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        setEditingTarget(selectedTarget);
                        setTargetModalOpen(true);
                      }}
                      disabled={isRunning}
                    >
                      編集
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger-outline"
                      onClick={() => {
                        setDeleteError(null);
                        setDeletingTarget(selectedTarget);
                      }}
                      disabled={isRunning}
                    >
                      削除
                    </button>
                  </div>
                </div>
                <div className="detail-tags">
                  <StatusChip status={getEntryStatus(selectedTarget)} />
                  <span className={`kind-tag kind-${selectedTarget.kind}`}>
                    {TARGET_KIND_LABELS[selectedTarget.kind]}
                  </span>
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
                  <dt>CTオプトイン</dt>
                  <dd>
                    {selectedTarget.kind === "standard"
                      ? "対象外（通常種別は OFF 固定）"
                      : selectedTarget.ctOptIn
                      ? "ON（有効）"
                      : "OFF（無効）"}
                  </dd>
                  <dt>メモ</dt>
                  <dd>{selectedTarget.memo || "（未記入）"}</dd>
                </dl>
              </section>

              <section className="detail-section">
                <h3>最新スナップショット</h3>
                {!selectedTarget.latestSnapshot ? (
                  <p className="muted-note">まだ確認が実行されていません。</p>
                ) : (
                  <dl className="kv-list">
                    <dt>取得日時</dt>
                    <dd className="mono">
                      {formatDateTime(selectedTarget.latestSnapshot.checkedAt)}
                    </dd>
                    <dt>状態</dt>
                    <dd>
                      <StatusChip
                        status={selectedTarget.latestSnapshot.status}
                      />
                    </dd>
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
                      {formatDateShort(selectedTarget.latestSnapshot.notBefore)}{" "}
                      〜{" "}
                      {formatDateShort(selectedTarget.latestSnapshot.notAfter)}
                    </dd>
                    <dt>残り日数</dt>
                    <dd className="mono">
                      {formatDaysRemaining(
                        selectedTarget.latestSnapshot.daysRemaining
                      )}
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
                    <dd>
                      {selectedTarget.latestSnapshot.ctStatus ?? "未実行"}
                    </dd>
                    {selectedTarget.latestSnapshot.errorMessage && (
                      <>
                        <dt>詳細メッセージ</dt>
                        <dd
                          className={
                            selectedTarget.latestSnapshot.status ===
                            "direct_unreachable"
                              ? "neutral-note"
                              : "error-text"
                          }
                        >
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
                  <p className="muted-note">
                    前回スナップショットはありません。
                  </p>
                ) : (
                  <dl className="kv-list">
                    <dt>前回取得日時</dt>
                    <dd className="mono">
                      {formatDateTime(
                        selectedTarget.previousSnapshot.checkedAt
                      )}
                    </dd>
                    <dt>前回状態</dt>
                    <dd>
                      <StatusChip
                        status={selectedTarget.previousSnapshot.status}
                      />
                    </dd>
                    <dt>前回有効期限</dt>
                    <dd className="mono">
                      {formatDateShort(
                        selectedTarget.previousSnapshot.notAfter
                      )}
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

      {/* ステータスバー（保存先パスは常時表示しない — 設定ダイアログ内のみ表示） */}
      <footer className="status-bar">
        <div className="status-item">
          <span className="status-label">最終確認:</span>
          <span className="mono">{formatDateTime(lastRunAt)}</span>
        </div>
        <div className="status-item">
          <span className="status-label">実行設定:</span>
          <span>
            タイムアウト {settings.timeoutSecs}秒 / {settings.maxConcurrency}
            並列
          </span>
        </div>
        <div className="status-item">
          <span className="status-label">CTマスター:</span>
          <span>{settings.ctMasterEnabled ? "ON（設定保存のみ）" : "OFF"}</span>
        </div>
        <div className="status-item">
          <span className="status-label">プロキシ:</span>
          <span>
            {settings.manualProxy
              ? `${settings.manualProxy.host}:${settings.manualProxy.port}${
                  settings.proxyPasswordConfigured ? " (認証済)" : ""
                }`
              : "未使用"}
          </span>
        </div>
      </footer>

      {/* モーダル群 */}
      <TargetModal
        open={targetModalOpen}
        editingTarget={editingTarget}
        settings={settings}
        onSettingsUpdated={setSettings}
        onSave={handleSaveTarget}
        onClose={() => {
          setTargetModalOpen(false);
          setEditingTarget(null);
        }}
      />

      <DeleteTargetModal
        target={deletingTarget}
        deleting={deletingBusy}
        error={deleteError}
        onConfirm={handleConfirmDelete}
        onCancel={() => {
          setDeletingTarget(null);
          setDeleteError(null);
        }}
      />

      <BulkImportModal
        open={bulkImportOpen}
        onImported={(store) => {
          applyTargetsStore(store);
          setNoticeMessage(
            `一括取り込みを反映しました（現在 ${store.targets.length} 件）。`
          );
        }}
        onClose={() => setBulkImportOpen(false)}
      />

      <SettingsModal
        open={settingsOpen}
        settings={settings}
        dataDir={dataDir}
        onSettingsSaved={(updated) => {
          setSettings(updated);
          setNoticeMessage("設定を保存しました。");
        }}
        onClose={() => setSettingsOpen(false)}
      />
    </div>
  );
}

export default App;
