# 検証済みの事実と未確認の範囲

[DESIGN.md](../../DESIGN.md) から分けた詳細。確認できた事実は 2026-11-13 時点、未確認の範囲は 2026-12-25 時点。

- テスト鍵で exe / msi / ps1 / msix を `/dlib` 経由で署名し、WinVerifyTrust が署名値を受理（ルート不信頼のみ）することを結合テストで確認。
- 本番証明書で exe / msix / ps1 / msi に署名し、`signtool verify /pa /all` と `Get-AuthenticodeSignature` で Valid・タイムスタンプありを確認。チェーンは Certum Trusted Network CA → CA 2 → Code Signing 2021 CA → 署名者。
- セッション破棄後に3プロセスを並列起動し、ログインが1回だけで全件成功することを確認。
- クラウドへ直接ログインしても、同じ PC の SimplySign Desktop の接続（鍵の利用）は維持された。
- 本番署名した exe と msix の署名データに、署名者と「Certum Code Signing 2021 CA」が埋め込まれていることを確認（チェーンを利用者側のストアに頼らない）。
- 本番証明書で VSTO アドインの `.dll.manifest` と `.vsto` に `sign-manifest` で署名し、publicKeyToken・issuerKeyHash がローカル証明書ストアでの署名（`mage` / MSBuild）と同一、Certum のタイムスタンプ付き、改ざんで検証失敗となることを確認。
- 未確認：`ssign-core` 0.1.9 と 2026-12-25 の依存更新後の本番署名（上の本番証明書での確認は 0.1.8 まで）。次のリリース前に exe と MSIX で確認する。
- 未確認：Velopack `--signTemplate` 経由、`.cab` / `.cat` / `.dll` / `.appx`、signtool を直接呼んだ場合の dlib 内ログイン。
