import { useEffect } from "react";
import type { TargetEntry } from "../types/models";

interface DeleteTargetModalProps {
  target: TargetEntry | null;
  deleting: boolean;
  error: string | null;
  onConfirm: () => void;
  onCancel: () => void;
}

export function DeleteTargetModal({
  target,
  deleting,
  error,
  onConfirm,
  onCancel,
}: DeleteTargetModalProps) {
  useEffect(() => {
    if (!target) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !deleting) {
        onCancel();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [target, deleting, onCancel]);

  if (!target) return null;

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !deleting) {
          onCancel();
        }
      }}
    >
      <div
        className="modal-dialog modal-dialog-sm"
        role="dialog"
        aria-modal="true"
        aria-labelledby="delete-target-title"
      >
        <div className="modal-header">
          <h2 id="delete-target-title" className="modal-title">
            監視対象の削除確認
          </h2>
        </div>

        <div className="modal-body">
          <p className="modal-lead">次の監視対象を削除しますか？</p>
          <div className="target-delete-preview mono">
            {target.fqdn}:{target.port}
          </div>
          <p className="field-help">
            この対象に紐づくチェック結果スナップショット（最新・前回）もあわせて削除されます。この操作は元に戻せません。
          </p>
          {error && (
            <div className="form-error-banner" role="alert">
              {error}
            </div>
          )}
        </div>

        <div className="modal-footer">
          <button
            type="button"
            className="btn"
            onClick={onCancel}
            disabled={deleting}
          >
            キャンセル
          </button>
          <button
            type="button"
            className="btn btn-danger"
            onClick={onConfirm}
            disabled={deleting}
          >
            {deleting ? "削除中..." : "削除する"}
          </button>
        </div>
      </div>
    </div>
  );
}
