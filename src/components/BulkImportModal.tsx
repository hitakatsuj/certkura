import { useEffect, useState, type ChangeEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { formatUiError } from "../utils/errorMessages";
import type {
  BulkImportCommandResponse,
  BulkImportInput,
  BulkImportResult,
  TargetsStore,
} from "../types/models";

interface BulkImportModalProps {
  open: boolean;
  onImported: (store: TargetsStore) => void;
  onClose: () => void;
}

type ImportTab = "text" | "file";

export function BulkImportModal({
  open,
  onImported,
  onClose,
}: BulkImportModalProps) {
  const [tab, setTab] = useState<ImportTab>("text");
  const [textInput, setTextInput] = useState("");
  const [selectedFileName, setSelectedFileName] = useState<string | null>(null);
  const [selectedFileBytes, setSelectedFileBytes] = useState<number[] | null>(
    null
  );
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<BulkImportResult | null>(null);

  useEffect(() => {
    if (!open) return;
    setTab("text");
    setTextInput("");
    setSelectedFileName(null);
    setSelectedFileBytes(null);
    setImporting(false);
    setError(null);
    setResult(null);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !importing) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, importing, onClose]);

  if (!open) return null;

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    setError(null);
    setResult(null);
    const file = e.target.files?.[0];
    if (!file) {
      setSelectedFileName(null);
      setSelectedFileBytes(null);
      return;
    }
    try {
      const buffer = await file.arrayBuffer();
      setSelectedFileName(`${file.name} (${file.size.toLocaleString()} bytes)`);
      setSelectedFileBytes(Array.from(new Uint8Array(buffer)));
    } catch (err: unknown) {
      setSelectedFileName(null);
      setSelectedFileBytes(null);
      setError(
        `ファイルの読み込みに失敗しました: ${formatUiError(
          err,
          "ファイルを読み込めませんでした。"
        )}`
      );
    }
  };

  const handleRunImport = async () => {
    setError(null);
    setResult(null);

    let input: BulkImportInput;
    if (tab === "text") {
      if (!textInput.trim()) {
        setError("取り込む FQDN を 1 行以上入力してください。");
        return;
      }
      input = { source: "text", text: textInput };
    } else {
      if (!selectedFileBytes) {
        setError("取り込む .txt または .csv ファイルを選択してください。");
        return;
      }
      input = { source: "bytes", bytes: selectedFileBytes };
    }

    setImporting(true);
    try {
      const response = await invoke<BulkImportCommandResponse>(
        "bulk_import_targets",
        { input }
      );
      setResult(response.result);
      onImported(response.targetsStore);
    } catch (err: unknown) {
      setError(formatUiError(err, "一括取り込みに失敗しました。"));
    } finally {
      setImporting(false);
    }
  };

  const totalDuplicates = result
    ? result.duplicateExistingCount + result.duplicateInInputCount
    : 0;

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !importing) {
          onClose();
        }
      }}
    >
      <div
        className="modal-dialog modal-dialog-lg"
        role="dialog"
        aria-modal="true"
        aria-labelledby="bulk-import-title"
      >
        <div className="modal-header">
          <h2 id="bulk-import-title" className="modal-title">
            監視対象の一括取り込み
          </h2>
          <button
            type="button"
            className="modal-close-btn"
            onClick={onClose}
            disabled={importing}
            aria-label="閉じる"
          >
            ×
          </button>
        </div>

        <div className="modal-body">
          <p className="info-box">
            取り込まれた対象の初期設定は、種別「通常」・CT 照合「OFF」になります。
            1 行 1 件で解析し、空行・<code>#</code>{" "}
            始まりのコメント行は除去されます。CSV は 1
            列目のみを使用し、2 列目以降は無視します（UTF-8 のみ対応）。
          </p>

          <div className="tab-bar" role="tablist" aria-label="取り込み方法">
            <button
              type="button"
              role="tab"
              aria-selected={tab === "text"}
              className={`tab-btn${tab === "text" ? " tab-btn-active" : ""}`}
              onClick={() => {
                setTab("text");
                setError(null);
              }}
              disabled={importing}
            >
              テキスト貼り付け
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "file"}
              className={`tab-btn${tab === "file" ? " tab-btn-active" : ""}`}
              onClick={() => {
                setTab("file");
                setError(null);
              }}
              disabled={importing}
            >
              ファイル選択（.txt / .csv）
            </button>
          </div>

          {tab === "text" ? (
            <div className="form-field">
              <label htmlFor="bulk-text-input" className="field-label">
                FQDN リスト（1 行 1 件、ポート省略時は 443）
              </label>
              <textarea
                id="bulk-text-input"
                className="field-textarea mono"
                rows={7}
                placeholder={
                  "# 例:\nexample.com\napi.example.com:8443\ncdn.example.net,CSVの2列目以降は無視"
                }
                value={textInput}
                onChange={(e) => setTextInput(e.target.value)}
                disabled={importing}
              />
            </div>
          ) : (
            <div className="form-field">
              <label htmlFor="bulk-file-input" className="field-label">
                UTF-8 テキスト／CSV ファイル（.txt / .csv）
              </label>
              <div className="file-picker-box">
                <input
                  id="bulk-file-input"
                  type="file"
                  accept=".txt,.csv,text/plain,text/csv"
                  onChange={handleFileChange}
                  disabled={importing}
                />
                {selectedFileName && (
                  <div className="file-picker-meta mono">{selectedFileName}</div>
                )}
              </div>
              <p className="field-help">
                UTF-8 以外の文字コード（Shift_JIS 等）のファイルは取り込みエラーになります。
              </p>
            </div>
          )}

          {error && (
            <div className="form-error-banner" role="alert">
              {error}
            </div>
          )}

          {result && (
            <div className="import-result-panel" aria-live="polite">
              <h3 className="result-heading">取り込み結果</h3>
              <div className="result-summary-grid">
                <div className="result-stat">
                  <span className="result-stat-label">取り込み件数</span>
                  <span className="result-stat-value">
                    {result.imported.length} 件
                  </span>
                  <span className="result-stat-sub">種別: 通常 / CT: OFF</span>
                </div>
                <div className="result-stat">
                  <span className="result-stat-label">空行・コメント除去</span>
                  <span className="result-stat-value">
                    {result.skippedEmptyLines + result.skippedCommentLines} 件
                  </span>
                  <span className="result-stat-sub">
                    空行 {result.skippedEmptyLines} / コメント{" "}
                    {result.skippedCommentLines}
                  </span>
                </div>
                <div className="result-stat">
                  <span className="result-stat-label">重複除去</span>
                  <span className="result-stat-value">{totalDuplicates} 件</span>
                  <span className="result-stat-sub">
                    既存重複 {result.duplicateExistingCount} / 入力内重複{" "}
                    {result.duplicateInInputCount}
                  </span>
                </div>
                <div className="result-stat">
                  <span className="result-stat-label">不正行</span>
                  <span className="result-stat-value">
                    {result.invalidLines.length} 件
                  </span>
                  <span className="result-stat-sub">取り込み除外</span>
                </div>
              </div>

              {result.invalidLines.length > 0 && (
                <div className="result-detail-block">
                  <h4>不正行の内訳（行番号・理由）</h4>
                  <ul className="result-issue-list">
                    {result.invalidLines.map((line) => (
                      <li key={`inv-${line.lineNumber}`}>
                        <span className="line-no mono">{line.lineNumber}行目</span>
                        <span className="line-raw mono">{line.raw}</span>
                        <span className="line-reason line-reason-error">
                          {line.reason}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {result.duplicates.length > 0 && (
                <div className="result-detail-block">
                  <h4>重複として除去した行</h4>
                  <ul className="result-issue-list">
                    {result.duplicates.map((dup) => (
                      <li key={`dup-${dup.lineNumber}`}>
                        <span className="line-no mono">{dup.lineNumber}行目</span>
                        <span className="line-raw mono">
                          {dup.fqdn}:{dup.port}
                        </span>
                        <span className="line-reason">
                          {dup.kind === "existing"
                            ? "既存の登録対象と重複"
                            : "入力内の先行行と重複"}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="modal-footer">
          <button
            type="button"
            className="btn"
            onClick={onClose}
            disabled={importing}
          >
            閉じる
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleRunImport}
            disabled={importing}
          >
            {importing ? "取り込み中..." : "取り込み実行"}
          </button>
        </div>
      </div>
    </div>
  );
}
