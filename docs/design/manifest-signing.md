# マニフェスト署名の流れ（ClickOnce / VSTO）

[DESIGN.md](../../DESIGN.md) から分けた詳細。`dotnet/Sigilune.Manifest` と `sign-manifest` / `verify-manifest` の設計を扱う。

signtool はマニフェストの XML 署名を作れないため、MSBuild の `mansign2.cs`（MIT）を移植した補助ツールで署名する。

1. `sigilune sign-manifest` がセッションを得て、署名者証明書と発行元の中間証明書（同梱 DER から発行者一致で選ぶ）を一時フォルダーへ書き出す。補助ツールが同じセッションを使えるよう、起動前にミューテックスを手放す。
2. `sigilune-manifest.exe sign --sigilune <sigilune.exe> --cert ... --intermediate ... [--application <app>] <files>` を起動する。
3. 補助ツールは公開鍵だけを持つ `DelegatingRsa` を使い、mansign2 と同じ順序（既存署名の除去 → publicKeyToken 置換 → publisherIdentity 挿入 → Authenticode ライセンス署名 + RFC 3161 タイムスタンプ → 強名署名）で XML を組み立てる。RSA 署名が必要になるたびに `sigilune sign-hash --no-login <hex>` を呼び、返った署名を公開鍵で検証してから使う。
4. `--application` があれば先にアプリケーション マニフェストへ署名し、配置マニフェスト内の参照（size・DigestValue・publicKeyToken）を更新してから配置マニフェストへ署名する。途中で失敗したときに署名前後のファイルが混ざらないよう、書き込めることを署名の前に確かめ、全件の署名が済んでから書き込む。書き込むときは全ファイルを開いて必要な大きさを確保してから上書きし、途中で失敗したら全件を元の内容へ戻す（戻せなかったファイルは標準エラーへ示す。書込み中の強制終了・電源断には対応しない）。
5. `verify` で検証する。System.Deployment の `SignedCmiManifest2.Verify` は成功時も TRUST_E_FAIL を残し、タイムスタンプ時刻を返さず、信頼された発行元ストアへの登録を前提にするため、同じ内部処理（強名署名・ライセンス署名・証明書・失効・タイムスタンプ・publisherIdentity）をリフレクションで個別に呼ぶ。信頼された発行元ストアへの登録は情報として表示するだけで合否に含めない。

- 公開鍵トークン・発行者鍵ハッシュは .NET Framework の `clr.dll` 内部関数でしか計算できないため、補助ツールは net48 を対象にする（Windows 10 1903 以降は標準搭載）。
- 署名アルゴリズムは rsa-sha256 だけ。タイムスタンプなしの署名は `--no-timestamp`（テスト用、CLI からは使わない）。
- 改行・空白は入力を保つ（`XmlTextReader` + `PreserveWhitespace`）。テスト鍵では `mage.exe -Sign` の出力とバイト単位で一致する（`tests/Test-ManifestSigning.ps1`、CI で実行）。
