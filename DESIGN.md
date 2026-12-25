# DESIGN.md

Sigilune の現在の設計・境界・データの流れ・不変条件をまとめる。運用手順は [AGENTS.md](AGENTS.md)、利用者向けの説明は [README.md](README.md) を参照する。

## 目的と範囲

- Certum SimplySign のクラウドにあるコード署名用の鍵で、signtool が扱えるすべての形式に Authenticode 署名する。
- SimplySign Desktop と手入力のワンタイムコードを不要にし、ビルドスクリプトや Velopack などから1コマンドで呼べるようにする。
- signtool では署名できない ClickOnce / VSTO マニフェストにも、同じクラウド鍵で XML 署名する。
- 対象は Windows x64。本人の PC のほか、ブランチを制限した Environment の Secrets で GitHub Actions からも署名できる（Sigilune 自身の CI はテスト鍵だけを使う）。

## 構成

| 構成要素 | 種類 | 役割 |
| --- | --- | --- |
| `sigilune-core` | lib | 資格情報（Credential Manager）、DPAPI、セッション、証明書、signtool の起動、WinVerifyTrust による検証 |
| `sigilune` | bin (`sigilune.exe`) | CLI：`setup` / `login` / `status` / `logout` / `sign` / `verify` / `cert` / `sign-manifest` / `verify-manifest` / `sign-hash` |
| `sigilune-dlib` | cdylib (`sigilune_dlib.dll`) | signtool `/dlib` 用：`AuthenticodeDigestSignEx` と `…WithFileHandle` |
| `dotnet/Sigilune.Manifest` | .NET Framework 4.8 exe (`sigilune-manifest.exe`) | ClickOnce / VSTO マニフェストの XML 署名・参照更新・検証。`sigilune sign-manifest` / `verify-manifest` から起動される |

クラウドとの HTTPS 通信は `ssign-core`（MIT, Le-Syl21/ssign）の公開関数 `auth::login` / `card::fetch` / `sign::request` / `client::client` を使う。`ssign-core` 自身の平文トークンキャッシュ（`CloudSession`）は使わない。

## 署名の流れ

1. `sigilune sign` が対象を確認する（存在・重複・`WinVerifyTrust` で未署名か。署名済みは `--replace`（上書き）か `--skip-signed`（有効な署名なら対象から外す。無効な署名は拒否）がなければ拒否。入れ子署名（`/as`）は検証が先頭の署名しか見ないため未提供）。
2. `session::acquire` でセッションを得る（下記）。署名者の CN をここで確定する。
3. `signtool sign /fd SHA256 /td SHA256 /tr <TSA> /dlib sigilune_dlib.dll <files>` を1回で実行する。
4. signtool（SignerSignEx3）が形式ごとに署名データを組み立て、認証属性のダイジェスト（SHA-256, 32バイト）を dlib へ渡す。
5. dlib が同じセッションを取得してクラウドに署名させ、RSA PKCS#1 v1.5 署名（big-endian）・署名者証明書・中間証明書を返す。
6. signtool が RFC 3161 タイムスタンプを付けて埋め込む。
7. `sigilune sign` が全ファイルを `WinVerifyTrust` で検証する（有効・署名者 CN 一致・タイムスタンプあり）。

## マニフェスト署名（ClickOnce / VSTO）

signtool はマニフェストの XML 署名を作れないため、MSBuild の `mansign2.cs` を移植した補助ツールが XML を組み立て、RSA 署名だけを `sigilune sign-hash` に任せる。手順・検証方法・net48 を使う理由は [docs/design/manifest-signing.md](docs/design/manifest-signing.md) を参照する。

## セッションと秘密情報

登録情報は資格情報マネージャー（CI では環境変数）、セッションは DPAPI で保護したファイルに置き、ログインは名前付きミューテックスで直列化して並列プロセスで共有する。保存先・有効期間・排他の範囲は [docs/design/session-and-secrets.md](docs/design/session-and-secrets.md) を参照する。

## リリースと配布

main のコミットに付けた軽量タグ `v<version>` の push で署名し、Cloudflare R2 だけで配布する（GitHub Release は使わない）。タグの検査、移動タグ `v1`、R2 の配置と後退防止、`install.ps1` / `action.yml` の版の決め方は [docs/design/release-and-distribution.md](docs/design/release-and-distribution.md) を参照する。

## 不変条件

- 秘密値（otpauth URI・TOTP コード・トークン）を引数・標準出力・ログに出さない。`setup` は URI を非表示入力・標準入力・JSON ファイルからだけ受け取る。
- 同じ TOTP の時間枠を二度ログインに使わない。枠は送信前に記録し、残り5秒未満の枠は使わない。記録の枠が先にあって60秒を超えて待つ場合（PC の時計が戻された、または `state.json` の破損）は、記録を書き換えずロックを持ったまま待ち続けることもせず、理由を示して失敗する。`state.json` があるのに読めない・解釈できない場合も、未使用とみなさず失敗する。
- ログイン失敗時に自動再試行しない（アカウントロック・不正検知を避ける）。
- `sign --no-login` は、署名の途中でセッションが切れてもログインしない。CLI が signtool の環境変数 `SIGILUNE_NO_LOGIN=1` で dlib へ伝える。
- `logout --forget` は、登録を消してからセッションを消す（割り込んだ別プロセスが残っている登録でログインし直さないようにする）。
- dlib は SHA-256 の32バイトダイジェスト以外を `NTE_BAD_ALGID` で拒否する。パニックを FFI 境界の外へ出さず `E_FAIL` にする。
- dlib は、署名器（通信スレッドを持つ）を作る前に自分自身をプロセス終了まで固定する（`GET_MODULE_HANDLE_EX_FLAG_PIN`）。signtool はファイルごとに dlib を `FreeLibrary` して読み込み直すため、固定しないと残ったスレッドが消えたコードを実行して signtool ごと落ちる（0xC0000005）。署名器はファイル間で使い回し、残り120秒以下になったら取り直す。
- dlib の出力メモリは `HeapAlloc(GetProcessHeap())`、証明書は所有権を移した `CERT_CONTEXT`（呼出し元が解放）。
- 同梱の中間証明書は署名者の発行者と一致したものだけをチェーン用ストアへ追加する。
- `ssign-core` は完全一致（`=0.1.9`）で固定する。上げるときは本番アカウントで exe と MSIX の署名・検証をやり直す。
- テスト用ローカル鍵バックエンドは dlib のメタデータ（`/dmdf`）で `local_key_pem` と `local_cert` を両方指定したときだけ使われる。

## 検証状況

テスト鍵と本番証明書で確認した形式・経路と、未確認の範囲は [docs/design/verification-status.md](docs/design/verification-status.md) にまとめる。

## 採用しなかった案

- **SimplySign Desktop の画面へ TOTP を自動入力する方式**：Windows 限定で UI の言語・版に弱く、配布に向かない。
- **PE などの署名データを自前で組み立てる方式（ssign 本体）**：MSIX などに対応できない。signtool に任せる `/dlib` 方式なら全形式に対応できる。
- **マニフェスト署名を Rust で自前実装する案**：publicKeyToken・issuerKeyHash・Authenticode ライセンスの計算を .NET Framework の内部実装と完全に一致させる必要があり、MSBuild の実装を移植した方が確実で、`mage.exe` との一致も検証できる。
- **MCP サーバーを本体にする案**：ビルドスクリプトから呼べず、任意ファイルへの署名窓口になるため。必要になれば CLI の上に状態確認だけの薄い層として追加する。
