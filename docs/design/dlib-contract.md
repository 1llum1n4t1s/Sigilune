# dlib の契約と不変条件

[DESIGN.md](../../DESIGN.md) から分けた詳細。`sigilune_dlib.dll` が signtool の中で守る条件を扱う。

- dlib は SHA-256 の32バイトダイジェスト以外を `NTE_BAD_ALGID` で拒否する。パニックを FFI 境界の外へ出さず `E_FAIL` にする。
- dlib は、署名器（通信スレッドを持つ）を作る前に自分自身をプロセス終了まで固定する（`GET_MODULE_HANDLE_EX_FLAG_PIN`）。signtool はファイルごとに dlib を `FreeLibrary` して読み込み直すため、固定しないと残ったスレッドが消えたコードを実行して signtool ごと落ちる（0xC0000005）。署名器はファイル間で使い回し、残り120秒以下になったら取り直す。
- dlib の出力メモリは `HeapAlloc(GetProcessHeap())`、証明書は所有権を移した `CERT_CONTEXT`（呼出し元が解放）。
- 同梱の中間証明書は署名者の発行者と一致したものだけをチェーン用ストアへ追加する。
- テスト用ローカル鍵バックエンドは dlib のメタデータ（`/dmdf`）で `local_key_pem` と `local_cert` を両方指定したときだけ使われる。
