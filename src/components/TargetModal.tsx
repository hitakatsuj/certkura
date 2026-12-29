import { useEffect, useState, type FormEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { formatUiError } from "../utils/errorMessages";
import {
  TARGET_KIND_LABELS,
  type AppSettings,
  type TargetEntry,
  type TargetKind,
  type ValidateTargetResponse,
} from "../types/models";
import { CtConsentModal } from "./CtConsentModal";

export interface TargetFormPayload {
  fqdn: string;
  port: number;
  kind: TargetKind;
  ctOptIn: boolean;
  memo: string;
}

interface TargetModalProps {
  open: boolean;
  editingTarget: TargetEntry | null;
  settings: AppSettings;
  onSettingsUpdated: (settings: AppSettings) => void;
  onSave: (payload: TargetFormPayload, editingId?: string) => Promise<void>;
  onClose: () => void;
}

export function TargetModal({
  open,
  editingTarget,
  settings,
  onSettingsUpdated,
  onSave,
  onClose,
}: TargetModalProps) {
  const [fqdn, setFqdn] = useState("");
  const [port, setPort] = useState("443");
  const [kind, setKind] = useState<TargetKind>("standard");
  const [ctOptIn, setCtOptIn] = useState(false);
  const [memo, setMemo] = useState("");
  const [fqdnError, setFqdnError] = useState<string | null>(null);
  const [portError, setPortError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [consentOpen, setConsentOpen] = useState(false);
  const [consentSubmitting, setConsentSubmitting] = useState(false);
  const [consentError, setConsentError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    if (editingTarget) {
      setFqdn(editingTarget.fqdn);
      setPort(String(editingTarget.port));
      setKind(editingTarget.kind);
      setCtOptIn(
        editingTarget.kind === "standard" ? false : editingTarget.ctOptIn
      );
      setMemo(editingTarget.memo);
    } else {
      setFqdn("");
      setPort("443");
      setKind("standard");
      setCtOptIn(false);
      setMemo("");
    }
    setFqdnError(null);
    setPortError(null);
    setSubmitError(null);
    setSaving(false);
    setConsentOpen(false);
    setConsentSubmitting(false);
    setConsentError(null);
  }, [open, editingTarget]);

  useEffect(() => {
    if (!open || consentOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !saving) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, consentOpen, saving, onClose]);

  if (!open) return null;

  const isStandard = kind === "standard";
  const internalConsentRecorded = settings.ctConsentByKind.internal;

  const handleKindChange = (nextKind: TargetKind) => {
    setKind(nextKind);
    if (nextKind === "standard") {
      setCtOptIn(false);
      return;
    }
    if (nextKind === "internal" && ctOptIn && !internalConsentRecorded) {
      // Cloudflare 等から内部へ切り替えた際に未同意なら OFF に戻し初回同意ダイアログを出す
      setCtOptIn(false);
      setConsentError(null);
      setConsentOpen(true);
    }
  };

  const handleCtToggle = (checked: boolean) => {
    if (isStandard) return;
    if (!checked) {
      setCtOptIn(false);
      return;
    }
    if (kind === "internal" && !internalConsentRecorded) {
      setConsentError(null);
      setConsentOpen(true);
      return;
    }
    setCtOptIn(true);
  };

  const handleConsentConfirm = async () => {
    setConsentSubmitting(true);
    setConsentError(null);
    try {
      const updated = await invoke<AppSettings>("record_ct_consent", {
        kind: "internal",
      });
      onSettingsUpdated(updated);
      setCtOptIn(true);
      setConsentOpen(false);
    } catch (err: unknown) {
      setConsentError(formatUiError(err, "初回同意の記録に失敗しました。"));
    } finally {
      setConsentSubmitting(false);
    }
  };

  const handleConsentCancel = () => {
    setConsentOpen(false);
    setConsentError(null);
    setCtOptIn(false);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setFqdnError(null);
    setPortError(null);
    setSubmitError(null);
    setSaving(true);

    try {
      const validation = await invoke<ValidateTargetResponse>(
        "validate_target_input",
        {
          request: {
            fqdn,
            port,
            editingId: editingTarget?.id,
          },
        }
      );

      if (
        !validation.ok ||
        !validation.normalizedFqdn ||
        !validation.normalizedPort
      ) {
        setFqdnError(validation.fqdnError ?? null);
        setPortError(validation.portError ?? null);
        if (!validation.fqdnError && !validation.portError) {
          setSubmitError("入力内容を確認してください。");
        }
        return;
      }

      await onSave(
        {
          fqdn: validation.normalizedFqdn,
          port: validation.normalizedPort,
          kind,
          ctOptIn: kind === "standard" ? false : ctOptIn,
          memo: memo.trim(),
        },
        editingTarget?.id
      );
      onClose();
    } catch (err: unknown) {
      setSubmitError(formatUiError(err, "監視対象の保存に失敗しました。"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <div
        className="modal-backdrop"
        onMouseDown={(e) => {
          if (e.target === e.currentTarget && !saving) {
            onClose();
          }
        }}
      >
        <div
          className="modal-dialog"
          role="dialog"
          aria-modal="true"
          aria-labelledby="target-modal-title"
        >
          <div className="modal-header">
            <h2 id="target-modal-title" className="modal-title">
              {editingTarget ? "監視対象の編集" : "監視対象の追加"}
            </h2>
            <button
              type="button"
              className="modal-close-btn"
              onClick={onClose}
              disabled={saving}
              aria-label="閉じる"
            >
              ×
            </button>
          </div>

          <form onSubmit={handleSubmit} noValidate>
            <div className="modal-body">
              <div className="form-row">
                <div className="form-field form-field-grow">
                  <label htmlFor="target-fqdn" className="field-label">
                    FQDN <span className="required-mark">必須</span>
                  </label>
                  <input
                    id="target-fqdn"
                    type="text"
                    className={`field-input mono${fqdnError ? " field-input-error" : ""}`}
                    placeholder="example.com"
                    value={fqdn}
                    onChange={(e) => {
                      setFqdn(e.target.value);
                      if (fqdnError) setFqdnError(null);
                    }}
                    disabled={saving}
                    autoFocus
                  />
                  {fqdnError ? (
                    <p className="field-error" role="alert">
                      {fqdnError}
                    </p>
                  ) : (
                    <p className="field-help">
                      ホスト名のみ入力してください（URL 形式・パス付き不可、IDN は
                      Punycode へ正規化されます）。
                    </p>
                  )}
                </div>

                <div className="form-field form-field-port">
                  <label htmlFor="target-port" className="field-label">
                    ポート
                  </label>
                  <input
                    id="target-port"
                    type="text"
                    inputMode="numeric"
                    className={`field-input mono${portError ? " field-input-error" : ""}`}
                    placeholder="443"
                    value={port}
                    onChange={(e) => {
                      setPort(e.target.value);
                      if (portError) setPortError(null);
                    }}
                    disabled={saving}
                  />
                  {portError && (
                    <p className="field-error" role="alert">
                      {portError}
                    </p>
                  )}
                </div>
              </div>

              <div className="form-field">
                <span className="field-label">種別</span>
                <div className="radio-group" role="radiogroup" aria-label="対象種別">
                  {(["standard", "cloudflare", "internal"] as TargetKind[]).map(
                    (k) => (
                      <label key={k} className="radio-option">
                        <input
                          type="radio"
                          name="target-kind"
                          value={k}
                          checked={kind === k}
                          onChange={() => handleKindChange(k)}
                          disabled={saving}
                        />
                        <span>{TARGET_KIND_LABELS[k]}</span>
                      </label>
                    )
                  )}
                </div>
              </div>

              <div className="form-field">
                <label
                  className={`toggle-row${isStandard ? " toggle-row-disabled" : ""}`}
                >
                  <input
                    type="checkbox"
                    checked={!isStandard && ctOptIn}
                    disabled={isStandard || saving}
                    onChange={(e) => handleCtToggle(e.target.checked)}
                  />
                  <span className="toggle-label-text">
                    CT 照合をオプトイン（ON にする）
                  </span>
                </label>
                {isStandard ? (
                  <p className="field-help">
                    種別が「通常」の場合は CT
                    照合オプトインを選択できません（Cloudflare
                    配下・内部のみ選択可能です）。
                  </p>
                ) : kind === "internal" ? (
                  <p className="field-help">
                    {internalConsentRecorded
                      ? "内部種別の CT 照合は初回同意済みです。"
                      : "内部種別で初めて ON にするときは、外部送信（crt.sh）に関する確認ダイアログが表示されます。"}
                  </p>
                ) : (
                  <p className="field-help">
                    Cloudflare 配下の対象は同意ダイアログなしで CT
                    オプトインを切り替えられます。
                  </p>
                )}
              </div>

              <div className="form-field">
                <label htmlFor="target-memo" className="field-label">
                  メモ（任意）
                </label>
                <input
                  id="target-memo"
                  type="text"
                  className="field-input"
                  placeholder="用途や担当部署など"
                  value={memo}
                  onChange={(e) => setMemo(e.target.value)}
                  disabled={saving}
                />
              </div>

              {submitError && (
                <div className="form-error-banner" role="alert">
                  {submitError}
                </div>
              )}
            </div>

            <div className="modal-footer">
              <button
                type="button"
                className="btn"
                onClick={onClose}
                disabled={saving}
              >
                キャンセル
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={saving}
              >
                {saving
                  ? "保存中..."
                  : editingTarget
                  ? "変更を保存"
                  : "追加する"}
              </button>
            </div>
          </form>
        </div>
      </div>

      <CtConsentModal
        open={consentOpen}
        submitting={consentSubmitting}
        error={consentError}
        onConfirm={handleConsentConfirm}
        onCancel={handleConsentCancel}
      />
    </>
  );
}
