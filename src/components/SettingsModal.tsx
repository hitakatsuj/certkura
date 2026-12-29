import { useEffect, useRef, useState, type FormEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { formatUiError } from "../utils/errorMessages";
import type {
  AppSettings,
  ProxyPasswordUpdate,
  SaveSettingsRequest,
} from "../types/models";

interface SettingsModalProps {
  open: boolean;
  settings: AppSettings;
  dataDir: string;
  onSettingsSaved: (settings: AppSettings) => void;
  onClose: () => void;
}

export function SettingsModal({
  open,
  settings,
  dataDir,
  onSettingsSaved,
  onClose,
}: SettingsModalProps) {
  const [timeoutSecs, setTimeoutSecs] = useState("10");
  const [maxConcurrency, setMaxConcurrency] = useState("10");
  const [ctMasterEnabled, setCtMasterEnabled] = useState(false);
  const [ctCacheRetentionDays, setCtCacheRetentionDays] = useState("7");

  const [useProxy, setUseProxy] = useState(false);
  const [proxyHost, setProxyHost] = useState("");
  const [proxyPort, setProxyPort] = useState("8080");
  const [proxyUsername, setProxyUsername] = useState("");
  const [proxyPassword, setProxyPassword] = useState("");
  const [passwordConfigured, setPasswordConfigured] = useState(false);

  const [saving, setSaving] = useState(false);
  const [deletingPw, setDeletingPw] = useState(false);
  const [pwNotice, setPwNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (wasOpenRef.current) {
      return;
    }
    wasOpenRef.current = true;

    setTimeoutSecs(String(settings.timeoutSecs));
    setMaxConcurrency(String(settings.maxConcurrency));
    setCtMasterEnabled(settings.ctMasterEnabled);
    setCtCacheRetentionDays(String(settings.ctCacheRetentionDays));

    const hasProxy = Boolean(settings.manualProxy);
    setUseProxy(hasProxy);
    setProxyHost(settings.manualProxy?.host ?? "");
    setProxyPort(
      settings.manualProxy?.port ? String(settings.manualProxy.port) : "8080"
    );
    setProxyUsername(settings.manualProxy?.username ?? "");
    // パスワード欄は開いたとき常に空欄
    setProxyPassword("");
    setPasswordConfigured(settings.proxyPasswordConfigured);

    setSaving(false);
    setDeletingPw(false);
    setPwNotice(null);
    setError(null);
  }, [open, settings]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !saving && !deletingPw) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, saving, deletingPw, onClose]);

  if (!open) return null;

  const handleDeletePassword = async () => {
    setDeletingPw(true);
    setError(null);
    setPwNotice(null);
    try {
      const updated = await invoke<AppSettings>("delete_proxy_password");
      setPasswordConfigured(updated.proxyPasswordConfigured);
      setProxyPassword("");
      onSettingsSaved(updated);
      setPwNotice(
        "Credential Manager からプロキシパスワードを削除しました。"
      );
    } catch (err: unknown) {
      setError(formatUiError(err, "プロキシパスワードの削除に失敗しました。"));
    } finally {
      setDeletingPw(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setPwNotice(null);

    const parsedTimeout = Number.parseInt(timeoutSecs.trim(), 10);
    if (!Number.isFinite(parsedTimeout) || parsedTimeout < 1 || parsedTimeout > 300) {
      setError("全体タイムアウトは 1〜300 秒の整数で指定してください。");
      return;
    }

    const parsedConcurrency = Number.parseInt(maxConcurrency.trim(), 10);
    if (
      !Number.isFinite(parsedConcurrency) ||
      parsedConcurrency < 1 ||
      parsedConcurrency > 50
    ) {
      setError("並列数は 1〜50 の整数で指定してください。");
      return;
    }

    const parsedRetention = Number.parseInt(ctCacheRetentionDays.trim(), 10);
    if (
      !Number.isFinite(parsedRetention) ||
      parsedRetention < 1 ||
      parsedRetention > 3650
    ) {
      setError("CT キャッシュ保持日数は 1〜3650 日の整数で指定してください。");
      return;
    }

    let manualProxy: SaveSettingsRequest["manualProxy"] = undefined;
    if (useProxy) {
      const host = proxyHost.trim();
      if (!host) {
        setError("プロキシを使う場合はホスト名を入力してください。");
        return;
      }
      const parsedProxyPort = Number.parseInt(proxyPort.trim(), 10);
      if (
        !Number.isFinite(parsedProxyPort) ||
        parsedProxyPort < 1 ||
        parsedProxyPort > 65535
      ) {
        setError("プロキシポート番号は 1〜65535 の整数で指定してください。");
        return;
      }
      manualProxy = {
        host,
        port: parsedProxyPort,
        username: proxyUsername.trim() ? proxyUsername.trim() : undefined,
      };
    }

    // 空欄のまま保存＝変更なし（プロキシを使わないにしても資格情報は自動削除しない）
    const passwordUpdate: ProxyPasswordUpdate =
      useProxy && proxyPassword.length > 0
        ? { mode: "set", password: proxyPassword }
        : { mode: "keep" };

    const request: SaveSettingsRequest = {
      schemaVersion: settings.schemaVersion,
      manualProxy,
      ctCacheRetentionDays: parsedRetention,
      proxyPassword: passwordUpdate,
      timeoutSecs: parsedTimeout,
      maxConcurrency: parsedConcurrency,
      ctMasterEnabled,
      ctConsentByKind: settings.ctConsentByKind,
      listSortKey: settings.listSortKey,
      listSortDirection: settings.listSortDirection,
      groupByIssuer: settings.groupByIssuer,
    };

    setSaving(true);
    try {
      const updated = await invoke<AppSettings>("save_settings", { request });
      onSettingsSaved(updated);
      onClose();
    } catch (err: unknown) {
      setError(formatUiError(err, "設定の保存に失敗しました。"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !saving && !deletingPw) {
          onClose();
        }
      }}
    >
      <div
        className="modal-dialog modal-dialog-lg"
        role="dialog"
        aria-modal="true"
        aria-labelledby="settings-modal-title"
      >
        <div className="modal-header">
          <h2 id="settings-modal-title" className="modal-title">
            設定
          </h2>
          <button
            type="button"
            className="modal-close-btn"
            onClick={onClose}
            disabled={saving || deletingPw}
            aria-label="閉じる"
          >
            ×
          </button>
        </div>

        <form onSubmit={handleSubmit} noValidate>
          <div className="modal-body settings-sections">
            {/* 実行設定 */}
            <section className="settings-group">
              <h3 className="settings-group-title">チェック実行</h3>
              <div className="form-row">
                <div className="form-field form-field-half">
                  <label htmlFor="setting-timeout" className="field-label">
                    全体タイムアウト（秒）
                  </label>
                  <input
                    id="setting-timeout"
                    type="number"
                    min={1}
                    max={300}
                    className="field-input mono"
                    value={timeoutSecs}
                    onChange={(e) => setTimeoutSecs(e.target.value)}
                    disabled={saving}
                  />
                  <p className="field-help">
                    1 対象あたりの接続〜検証の制限時間（既定 10 秒、内部種別は最大 3
                    秒に制限されます）。
                  </p>
                </div>

                <div className="form-field form-field-half">
                  <label htmlFor="setting-concurrency" className="field-label">
                    並列数
                  </label>
                  <input
                    id="setting-concurrency"
                    type="number"
                    min={1}
                    max={50}
                    className="field-input mono"
                    value={maxConcurrency}
                    onChange={(e) => setMaxConcurrency(e.target.value)}
                    disabled={saving}
                  />
                  <p className="field-help">
                    同時にチェックを実行する最大数（1〜50、既定 10）。
                  </p>
                </div>
              </div>
            </section>

            {/* CT 設定 */}
            <section className="settings-group">
              <h3 className="settings-group-title">CT 照合</h3>
              <div className="form-field">
                <label className="toggle-row">
                  <input
                    type="checkbox"
                    checked={ctMasterEnabled}
                    onChange={(e) => setCtMasterEnabled(e.target.checked)}
                    disabled={saving}
                  />
                  <span className="toggle-label-text">
                    CT マスタースイッチ（ON / OFF）
                  </span>
                </label>
                <p className="field-help">
                  ON にすると、CT オプトインが有効な「Cloudflare配下」「内部」種別の対象に対して
                  crt.sh 照合を実行します（内部種別は初回同意が必要です）。
                </p>
              </div>

              <div className="form-field form-field-half">
                <label htmlFor="setting-ct-retention" className="field-label">
                  CT キャッシュ保持日数（日）
                </label>
                <input
                  id="setting-ct-retention"
                  type="number"
                  min={1}
                  max={3650}
                  className="field-input mono"
                  value={ctCacheRetentionDays}
                  onChange={(e) => setCtCacheRetentionDays(e.target.value)}
                  disabled={saving}
                />
                <p className="field-help">
                  1〜3650 日（既定 7 日）。内部種別の CT 初回同意:{" "}
                  {settings.ctConsentByKind.internal ? "同意済み" : "未同意"}
                </p>
              </div>
            </section>

            {/* プロキシ設定 */}
            <section className="settings-group">
              <h3 className="settings-group-title">プロキシ設定</h3>
              <div className="form-field">
                <div
                  className="radio-group"
                  role="radiogroup"
                  aria-label="手動プロキシの使用有無"
                >
                  <label className="radio-option">
                    <input
                      type="radio"
                      name="use-proxy"
                      checked={!useProxy}
                      onChange={() => setUseProxy(false)}
                      disabled={saving}
                    />
                    <span>使わない（システム環境変数または直接接続）</span>
                  </label>
                  <label className="radio-option">
                    <input
                      type="radio"
                      name="use-proxy"
                      checked={useProxy}
                      onChange={() => setUseProxy(true)}
                      disabled={saving}
                    />
                    <span>使う（手動 HTTP CONNECT プロキシ）</span>
                  </label>
                </div>
                {!useProxy && passwordConfigured && (
                  <p className="field-help">
                    プロキシを「使わない」にしても、保存済みのパスワードは自動では削除されません。不要な場合は下の「パスワードを削除」ボタンから消去してください。
                  </p>
                )}
              </div>

              {useProxy && (
                <>
                  <div className="form-row">
                    <div className="form-field form-field-grow">
                      <label htmlFor="setting-proxy-host" className="field-label">
                        ホスト <span className="required-mark">必須</span>
                      </label>
                      <input
                        id="setting-proxy-host"
                        type="text"
                        className="field-input mono"
                        placeholder="proxy.corp.local"
                        value={proxyHost}
                        onChange={(e) => setProxyHost(e.target.value)}
                        disabled={saving}
                      />
                    </div>
                    <div className="form-field form-field-port">
                      <label htmlFor="setting-proxy-port" className="field-label">
                        ポート <span className="required-mark">必須</span>
                      </label>
                      <input
                        id="setting-proxy-port"
                        type="text"
                        inputMode="numeric"
                        className="field-input mono"
                        placeholder="8080"
                        value={proxyPort}
                        onChange={(e) => setProxyPort(e.target.value)}
                        disabled={saving}
                      />
                    </div>
                  </div>

                  <div className="form-row">
                    <div className="form-field form-field-half">
                      <label htmlFor="setting-proxy-user" className="field-label">
                        ユーザー名（任意）
                      </label>
                      <input
                        id="setting-proxy-user"
                        type="text"
                        className="field-input mono"
                        value={proxyUsername}
                        onChange={(e) => setProxyUsername(e.target.value)}
                        disabled={saving}
                        autoComplete="off"
                      />
                    </div>
                    <div className="form-field form-field-half">
                      <label htmlFor="setting-proxy-pass" className="field-label">
                        パスワード（任意）
                      </label>
                      <input
                        id="setting-proxy-pass"
                        type="password"
                        className="field-input mono"
                        placeholder={
                          passwordConfigured
                            ? "変更する場合のみ入力（空欄で維持）"
                            : "未設定"
                        }
                        value={proxyPassword}
                        onChange={(e) => setProxyPassword(e.target.value)}
                        disabled={saving}
                        autoComplete="new-password"
                      />
                    </div>
                  </div>
                </>
              )}

              <div className="credential-row">
                <div className="credential-status">
                  <span className="field-label">プロキシ認証パスワード: </span>
                  <span>
                    {passwordConfigured
                      ? "設定済み（Windows Credential Manager）"
                      : "未設定"}
                  </span>
                </div>
                <button
                  type="button"
                  className="btn btn-danger-outline"
                  onClick={handleDeletePassword}
                  disabled={!passwordConfigured || deletingPw || saving}
                >
                  {deletingPw ? "削除中..." : "パスワードを削除"}
                </button>
              </div>
              {pwNotice && (
                <p className="field-success" role="status">
                  {pwNotice}
                </p>
              )}
            </section>

            {/* データ保存フォルダ（読み取り専用） */}
            <section className="settings-group">
              <h3 className="settings-group-title">データ保存フォルダ</h3>
              <div className="readonly-path-box mono" aria-readonly="true">
                {dataDir || "（未取得）"}
              </div>
              <p className="field-help">
                監視対象一覧と設定ファイルの保存場所です（読み取り専用表示）。
              </p>
            </section>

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
              onClick={onClose}
              disabled={saving || deletingPw}
            >
              キャンセル
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={saving || deletingPw}
            >
              {saving ? "保存中..." : "設定を保存"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
