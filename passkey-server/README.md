# passkey-server

Passkey 認証 (WebAuthn) のための Rust 製 API サーバーです。

## 主要な技術スタック

- [axum](https://github.com/tokio-rs/axum): Web アプリケーションフレームワーク
- [webauthn-rs](https://github.com/kanrar/webauthn-rs): WebAuthn のサーバーサイド実装
- [tokio](https://tokio.rs/): 非同期ランタイム

## API エンドポイント

エンドポイントは WebAuthn のチャレンジ発行（options）と応答検証（verify/finish）の 2 段階フローを提供します。現状の簡易名はそのまま有効ですが、リソース指向の命名を推奨します。

- 推奨（リソース指向）:

  - `POST /webauthn/registration/options` — 登録用チャレンジを発行します。
  - `POST /webauthn/registration/verify` — 登録応答を検証してユーザーを登録します。
  - `POST /webauthn/authentication/options` — 認証用チャレンジを発行します。
  - `POST /webauthn/authentication/verify` — 認証応答を検証してログインを完了します。

- 現行の簡易名（互換）:
  - `POST /register_start`
  - `POST /register_finish`
  - `POST /login_start`
  - `POST /login_finish`

各エンドポイントの入出力例（概要）:

- `POST /webauthn/registration/options` (response)

```json
{
  "challenge": "base64url...",
  "rp": { "name": "Example RP", "id": "example.com" },
  "user": { "id": "base64url-userid", "name": "alice", "displayName": "Alice" },
  "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }]
}
```

- `POST /webauthn/registration/verify` (request)

```json
{
  "id": "...",
  "rawId": "...",
  "response": {
    "clientDataJSON": "...",
    "attestationObject": "..."
  }
}
```

- `POST /webauthn/authentication/options` (response)

```json
{
  "challenge": "base64url...",
  "allowCredentials": [{ "type": "public-key", "id": "base64url-credid" }]
}
```

- `POST /webauthn/authentication/verify` (request)

```json
{
  "id": "...",
  "rawId": "...",
  "response": {
    "clientDataJSON": "...",
    "authenticatorData": "...",
    "signature": "..."
  }
}
```

レスポンス例（共通）:

```json
{ "ok": true, "userId": "..." }
```

エラーは構造化して返してください（例: `{ "error": "説明", "code": "INVALID_CHALLENGE" }`）。

セキュリティ・運用上の注意:

- TLS（HTTPS）を必須にしてください（WebAuthn は必須）。
- 発行したチャレンジはサーバー側で短期間保存し、ワンタイムで検証後に破棄してください（有効期限を設定）。
- Origin と RP ID の検証を必ず行ってください。
- CORS は許可済みオリジンに限定し、`SameSite`/`Secure` クッキーを利用してください。
- ログに敏感情報を出力しない（challenge やフルアテステーションは除外）。
- レート制限と異常検知を導入してください。

README には上記の JSON スキーマ例とセキュリティ要件の簡潔な説明を記載しています。実装コード側で命名を変える場合はルーティングに合わせて更新してください。

## 実装スニペット（axum — 簡易例）

以下は `axum` を使った最小限のハンドラ例です。実用ではエラーハンドリング、詳細な検証、永続化、TLS 設定、レート制限などを追加してください。

```rust
// README example — not production-ready
use axum::{routing::post, Router, Json, extract::State};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::{Arc, Mutex}};

type ChallengeStore = Arc<Mutex<HashMap<String, String>>>;

#[derive(Serialize)]
struct OptionsResponse {
  challenge: String,
}

async fn registration_options(State(store): State<ChallengeStore>, Json(req): Json<serde_json::Value>) -> Json<OptionsResponse> {
  // 1) チャレンジを生成
  let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&[0u8; 32]); // 擬似例

  // 2) サーバ側にチャレンジを保存（短期間、ワンタイム）
  let user_id = req.get("user").and_then(|u| u.get("id")).and_then(|v| v.as_str()).unwrap_or("anon");
  store.lock().unwrap().insert(user_id.to_string(), challenge.clone());

  // 3) PublicKeyCredentialCreationOptions に必要なフィールドを返す
  Json(OptionsResponse { challenge })
}

async fn registration_verify(State(store): State<ChallengeStore>, Json(payload): Json<serde_json::Value>) -> Json<serde_json::Value> {
  // payload.response.attestationObject / clientDataJSON を検証
  // サーバ保存のチャレンジと照合 → 登録処理（DBへ credential 登録）
  // 省略: 実際は webauthn-rs 等で検証を行う
  Json(serde_json::json!({ "ok": true, "userId": "example-user" }))
}

pub fn make_router(store: ChallengeStore) -> Router {
  Router::new()
    .route("/webauthn/registration/options", post(registration_options))
    .route("/webauthn/registration/verify", post(registration_verify))
    .with_state(store)
}
```

短い補足:

- `ChallengeStore` はサンプル用のインメモリ実装。実運用では Redis や DB、あるいはセッションに紐付けて保存してください。
- 実際の検証（attestation, signature, origin, rpId 等）は `webauthn-rs` やライブラリの提供する検証ルーチンを必ず使ってください。
- フロントエンドは `navigator.credentials.create()` / `navigator.credentials.get()` を呼び、返却した `response` を上記 `verify` エンドポイントへ送ります。

## 起動方法

```bash
cargo run
```

サーバーは `http://localhost:3002` で起動します。
