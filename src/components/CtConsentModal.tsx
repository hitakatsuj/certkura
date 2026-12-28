import { useEffect } from "react";

interface CtConsentModalProps {
  open: boolean;
  submitting: boolean;
  error: string | null;
  onConfirm: () => void;
  onCancel: () => void;
}

export function CtConsentModal({
  open,
  submitting,
  error,
  onConfirm,
  onCancel,
}: CtConsentModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !submitting) {
        onCancel();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, submitting, onCancel]);

  if (!open) return null;

  return (
    <div
      className="modal-backdrop modal-backdrop-elevated"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !submitting) {
          onCancel();
        }
      }}
    >
      <div
        className="modal-dialog modal-dialog-sm"
        role="dialog"
        aria-modal="true"
        aria-labelledby="ct-consent-title"
      >
        <div className="modal-header">
          <h2 id="ct-consent-title" className="modal-title">
            内部対象の CT 照合に関する初回確認
          </h2>
        </div>

        <div className="modal-body">
          <p className="consent-warning-box">
            内部の FQDN 名が crt.sh（外部の Certificate Transparency
            ログ検索サービス）へ送信されます。社外秘のホスト名や非公開の社内ドメイン名が含まれる場合は有効にしないでください。
          </p>
          <p className="field-help">
            同意すると「内部」種別に対する CT
            照合の初回同意が設定に記録され、以降は同じ確認を表示せずに切り替えできます。断った場合、CT
            オプトインは OFF のまま維持されます。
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
            disabled={submitting}
          >
            キャンセル（OFF のまま）
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={onConfirm}
            disabled={submitting}
          >
            {submitting ? "保存中..." : "理解したうえで有効にする"}
          </button>
        </div>
      </div>
    </div>
  );
}
