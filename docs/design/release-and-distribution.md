# リリースと配布

[DESIGN.md](../../DESIGN.md) から分けた詳細。リリースの起動条件、R2 での配布、導入経路の不変条件を扱う。

- GitHub Release は使わない。リリース（`release.yml`）は main のコミットに付けた軽量タグ `v<version>` の push（と、同じタグでの手動再実行 `gh workflow run release.yml --ref v<version>`）でだけ起動する。Environment も Secrets も持たない `guard` ジョブが、タグであること・厳密な `v<x.y.z>` の形・軽量タグで SHA が一致すること・既定ブランチ（main）の祖先であること・`Cargo.toml` の版との一致を確かめ、通らなければ止める。署名・配信用 Secrets（`SIGILUNE_EMAIL`・`SIGILUNE_TOTP_URI`・`CLOUDFLARE_API_TOKEN`）は Environment `release`（版タグ `v[0-9]*.[0-9]*.[0-9]*` だけ許可）にだけ置く。
- 移動タグ `v1` は、その版の R2 配信が成功した commit へだけ動かす（配信前・失敗した commit へは動かさない。`release.yml` は動かさず、リリース担当が成功を確認してから動かす）。他リポジトリの `uses: 1llum1n4t1s/Sigilune@v1` はこのタグを指す。`v1` は版タグの形ではないので `release.yml` は起動しない。
- 配布は Cloudflare R2（バケット `sigilune-updates`、公開 `https://sigilune.kagayoi.com`）が唯一の入口。置き場は `<ver>/sigilune-<ver>-win-x64.zip` と `.sha256`（版付き・不変）、固定名フィード `latest.json`（`{"version","zip","sha256"}`。zip と sha256 は公開 URL からの相対キー）。`scripts/Publish-R2.ps1` が、版付きファイル → 公開 URL での照合 → `latest.json` の順に置き、固定名だけ purge する。同じ版が既にあって内容が違えば上書きせず失敗（同一なら成功で再実行できる）、R2 の `latest.json` が今回より新しい版なら更新しない（後退防止。版の比較とフィードの書込みの間に別の版が割り込まないよう、`release.yml` は版が違っても同時に1本だけ動かす）。転送の実装は Edictora と同じ `R2Transfer.Core.cs` / `R2Distribution.Common.ps1` の同梱コピー。
- `install.ps1` は R2 から取る（`-Version` 指定なら版付きの zip と `.sha256`、未指定なら `latest.json`）。https 限定（テスト用のループバックだけ http 可）、リダイレクトは辿らず、`.sha256` と署名者（CN）の照合は維持する。`action.yml` は `$GITHUB_ACTION_PATH` の `Cargo.toml` の版を入れる（`inputs.version` 優先）ため、`uses: …@v1`（移動タグ）が指す commit の版が入る（完全固定したい利用者は `@<SHA>`）。`github.action_ref` は使わない。
