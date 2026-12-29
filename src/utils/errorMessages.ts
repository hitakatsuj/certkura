/**
 * UI 向けにエラー値を日本語メッセージへ整形する。
 *
 * バックエンドで既に日本語化されたエラー文言はそのまま返し、
 * JavaScript / WebView / Tauri IPC 等の英語内部エラーは詳細をコンソールログに残したうえで
 * 利用者向けの日本語案内へ置き換える。
 */
export function formatUiError(
  err: unknown,
  fallback = "処理中にエラーが発生しました。もう一度お試しください。"
): string {
  const raw =
    err instanceof Error
      ? err.message || err.name
      : typeof err === "string"
        ? err
        : String(err ?? "");
  const trimmed = raw.trim();

  if (!trimmed) {
    return fallback;
  }

  // 日本語文字を含む場合は既に利用者向けに整備された文言としてそのまま表示する
  if (/[\u3040-\u30ff\u3400-\u9fff]/.test(trimmed)) {
    return trimmed;
  }

  // 英語の内部エラー詳細は開発・調査用にコンソールへ残す
  console.error("[CertKura] internal error detail:", err);

  const lower = trimmed.toLowerCase();
  if (
    lower.includes("permission") ||
    lower.includes("access denied") ||
    lower.includes("not allowed")
  ) {
    return "アクセス権限が不足しているため処理を完了できませんでした。";
  }
  if (lower.includes("not found") || lower.includes("no such file")) {
    return "対象のファイルまたはデータが見つかりませんでした。";
  }
  if (lower.includes("timeout") || lower.includes("timed out")) {
    return "処理がタイムアウトしました。時間をおいて再度お試しください。";
  }
  if (
    lower.includes("network") ||
    lower.includes("connection") ||
    lower.includes("dns")
  ) {
    return "通信エラーが発生しました。ネットワーク接続とプロキシ設定を確認してください。";
  }
  if (
    lower.includes("notreadable") ||
    lower.includes("failed to read") ||
    lower.includes("file")
  ) {
    return "ファイルの読み込みに失敗しました。ファイルが他のアプリで使用中でないか確認してください。";
  }
  if (
    lower.includes("invalid args") ||
    lower.includes("deserialize") ||
    lower.includes("serialize")
  ) {
    return "入力データの形式が正しくありません。内容を確認してください。";
  }
  if (lower.includes("invoke") || lower.includes("__tauri")) {
    return "アプリ本体との通信に失敗しました。アプリを再起動してお試しください。";
  }

  return fallback;
}
