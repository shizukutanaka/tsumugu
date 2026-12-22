# Tsumugu

Back up your important files as encrypted shards on the devices of people you trust.

Pick a file and Tsumugu encrypts it on your device, then splits the ciphertext into N shards (erasure coding: any K of them restore the file — defaults N=5, K=3). Each shard goes to one trusted person's device. No single shard can be read: it is a fragment of ciphertext, and the passphrase never leaves your device. Lose one or two of the holding devices and the file still comes back.

- No server, no account, no phone number. The developer holds no user data; the software runs only on your device and the devices you choose.
- Standard cryptography only (AES-GCM, key derived from your passphrase with PBKDF2). The erasure coding is Reed-Solomon over GF(256), implemented in the open.
- Free and open source (MIT).

## Status

Under construction. **Stage 1 (this repository's current state): the core round trip on one device** — file → encrypt → split into shards with a versioned JSON manifest → restore from any K shards → byte-identical. Later stages: handing shards between two devices (stage 2), Android/desktop shells (stage 3), re-placement when devices meet (stage 4).

---

# Tsumugu（紡ぐ）

大事なファイルを、信頼する相手の端末へ、暗号化した断片として分散保管するバックアップソフトです。

ファイルを選ぶと、端末の中で暗号化してから N 個の断片に分けます（消失訂正符号。うち K 個が集まれば復元できます。既定は N=5, K=3）。断片は信頼する相手の端末に1つずつ預けます。どの断片も暗号文の欠片なので、預かった相手には中身が読めません。合言葉は端末の外に出ません。預け先が1〜2台失くなっても、ファイルは戻ってきます。

- サーバーなし、アカウントなし、電話番号なし。開発者は利用者のデータを持たず、動くのは自分の端末と自分が選んだ相手の端末だけです。
- 暗号は標準方式のみ（AES-GCM、鍵は合言葉から PBKDF2 で導出）。消失訂正は GF(256) 上の Reed-Solomon で、実装は公開されています。
- 無料・オープンソース（MIT）。

## 状態

構築中。**段階1（現在の状態）：1台の中で完結する核の往復** — ファイル→暗号化→版つき JSON マニフェスト付きの断片化→任意の K 個の断片からの復元→バイト単位で一致。後の段階：2台の端末間での断片の受け渡し（段階2）、Android／デスクトップの殻（段階3）、会えたときの再配置（段階4）。
