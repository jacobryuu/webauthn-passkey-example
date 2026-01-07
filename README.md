# Passkey Demo Project

これは、Passkey (WebAuthn) を利用した認証のデモプロジェクトです。

## 構成

- **Frontend:** React (Create React App)
- **Backend:** Rust (Axum, webauthn-rs)

## 起動方法

### passkey-server (Backend)

1.  `passkey-server` ディレクトリに移動します。
    ```bash
    cd passkey-server
    ```
2.  依存関係をインストールし、サーバーを起動します。
    ```bash
    cargo run
    ```
    サーバーは `http://localhost:3002` で起動します。

### passkey-client (Frontend)

1.  別のターミナルで `passkey-client` ディレクトリに移動します。
    ```bash
    cd passkey-client
    ```
2.  依存関係をインストールします。
    ```bash
    npm install
    ```
3.  開発サーバーを起動します。
    ```bash
    npm start
    ```
    フロントエンドは `http://localhost:3000` で起動し、ブラウザが自動的に開きます。

    (ポートが衝突する場合は、プロンプトに従って別のポートで起動してください。)
