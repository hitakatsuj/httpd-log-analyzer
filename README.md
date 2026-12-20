# httpd Log Analyzer

クソデカい Apache のアクセスログを、外部のサービスに送らず手元で集計したい。そのための Windows 向けフリーソフトです。

ログファイルをドラッグ＆ドロップすると、トラフィック・国/ASN・コンテンツ/クライアント・セキュリティ/Bot の観点で集計して表示します。解析はすべてローカルで完結し、ログの内容が外部に送信されることはありません（GeoIP データベースの更新時のみ DB-IP へ接続します）。

<!-- スクリーンショット: サンプルログで撮影した Traffic Overview を1枚。実IP・実URLが映らないことを確認してから置く -->

## 使い方

1. Releases から `portable.zip` をダウンロードして展開する
2. `httpd-log-analyzer.exe` を起動する（インストール不要）
3. ログファイルを画面へドラッグ＆ドロップする

初回起動時に SmartScreen の警告（「Windows によって PC が保護されました」）が出ることがあります。配布用 exe にコード署名をしていないためです。その場合は「詳細情報」→「実行」を選んでください。zip の SHA-256 は Release ページに記載しています。

## できること

- 対応形式: Apache combined 形式（VirtualHost 付き・拡張形式を含む）。`.log` / `.txt` / `.gz` / `.zip` / `.tar.gz` / `.tgz`、フォルダ一括投入、複数ファイルの自動マージ
- Traffic Overview: リクエスト数、ユニークビジター数、転送量、時系列グラフ（1分/1時間/1日の自動粒度）、ステータスコード・メソッド・プロトコル・VirtualHost の内訳
- Geography & ASN: 同梱の DB-IP Lite（City + ASN）による世界地図、国別・都市別・ASN 別ランキング。アプリ内から DB-IP の最新版へ更新でき、任意の `.mmdb` への差し替えも可能
- Content & Clients: 人気パス、コンテンツ種別、リファラー、ブラウザ/OS/デバイス、上位 User-Agent
- Security & Bots: Bot 分類（AIクローラー、検索エンジン、スキャナ等）、不審リクエスト検知（SQLi、XSS、パストラバーサル、`.env` 探索等）、高頻度 IP 検知
- CSV エクスポート（数式インジェクション対策済み）
- 解析結果は `data/analytics.db`（SQLite）に保存。書き込みできないフォルダに置いた場合は `%LOCALAPPDATA%\httpd-log-analyzer` へ自動で切り替えます

## 動作環境

- Windows 10 / 11（64bit、WebView2 ランタイムが必要。通常は標準で入っています）

## 既知の制限

- 国・ステータス・メソッドのフィルタは、概要・時系列・国別集計に適用されます。パス・都市・ASN・クライアント等は、期間・Bot・検索フィルタで絞り込まれます
- GeoIP の再マッピング対象は保存済み IP 一覧のみです。地図・国・都市・ASN の集計へ反映するには、ログの再取り込みが必要です
- ダークモード時、Geography 画面の visualMap の最小・最大値ラベルが見えにくい場合があります

## サポートについて

- 本ソフトウェアは無償・自己責任・無保証です。動作保証、特定目的への適合性保証はしません
- 個別環境の調査、ログ形式の個別カスタマイズ、設定代行などの個別サポートは行いません
- 不具合報告は Issue で受け付けます。修正・機能改善はベストエフォートで、対応可否と期限は約束しません
- 脆弱性を発見した場合は、メールではなく、このリポジトリの Security タブにある「Report a vulnerability」から報告してください

## ライセンス

- 本体: MIT License（[LICENSE](LICENSE)）
- 同梱 OSS・データ: [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt)
- GeoIP データ: IP Geolocation by [DB-IP](https://db-ip.com) — Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
- 本ソフトウェアは Apache Software Foundation とは無関係の独立したプロジェクトです

## 開発・ビルド

```powershell
npm install
npm run build
cd src-tauri
cargo build --release --features custom-protocol
cd ..
powershell -ExecutionPolicy Bypass -File .\scripts\pack-portable.ps1
```
