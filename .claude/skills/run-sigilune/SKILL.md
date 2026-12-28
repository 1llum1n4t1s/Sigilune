---
name: run-sigilune
description: Sigilune（Certum SimplySign で Authenticode 署名する Windows x64 専用 Rust CLI）のビルド・起動・実行・テスト・動作確認・署名の検証（verify）。実署名やログインをせずに確かめるときに使う。
---

Windows の CLI（画面なし）。`smoke.mjs` がビルドし、認証の要らないコマンドだけを実行して照合する。
パスはリポジトリ直下から。

**`setup` / `login` / `sign` / `sign-manifest` / `sign-hash` / `cert` / `logout` は実行しない**（本番アカウントと本人の資格情報を使う）。
実署名の確認は AGENTS.md の「実署名での確認」に従う。

## 実行（driver）

```bash
bun --no-env-file .claude/skills/run-sigilune/smoke.mjs
```

すべて `OK` で終了コード0。`--version`・`--help`・`status`（登録なし・セッションなし）と、`verify` が
署名済みの複製で成功し、1バイト変えた複製と未署名の exe で失敗する（1）ことを確かめる。
成功すると作業フォルダー（`%TEMP%\sigilune-smoke-*`）は消え、失敗すると残る。

## 単発の実行

```bash
cargo build --locked
./target/debug/sigilune.exe --help
./target/debug/sigilune.exe verify --help
```

`status` は本人の登録（メールアドレス）を表示するので、単発では実行せず driver を使う
（driver は `SIGILUNE_HOME` と `SIGILUNE_CREDENTIAL` を存在しない専用の値にする）。

## テスト（1モジュールだけ）

```bash
cargo test --locked -p sigilune-core paths::
```

`1 passed`。
