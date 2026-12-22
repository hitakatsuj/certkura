# CertKura

TLS 証明書の一括期限チェッカー（Windows 向けポータブルアプリ / Tauri 2 + Rust + React TypeScript）。

## 現在のステータス（P0: 雛形・土台）

- Tauri 2 + React (TypeScript) の最小構成
- Rust モジュール骨格: `tls_fetch` / `x509` / `chain_verify` / `store` / `runner` / `ct` / `csv_export`
- JSON 永続化基盤（保存先 `%LOCALAPPDATA%\CertKura` を `store::paths` に集約、Windows 置換セマンティクス対応アトミック書き込み、破損ファイル退避リカバリ）
- FQDN 一覧（前回スナップショット 1 世代保持）および設定（手動プロキシ、CT キャッシュ保持日数 既定 7 日）のデータモデル
- 日本語 3 区画レイアウト（ツールバー・一覧テーブル・詳細ペイン）

## 開発コマンド

```powershell
# フロントエンドビルド
npm.cmd run build

# Rust チェック・ユニットテスト
cargo check --manifest-path src-tauri/Cargo.toml
cargo test --manifest-path src-tauri/Cargo.toml

# 開発起動
npm.cmd run tauri dev
```
