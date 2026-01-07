mod auth;
mod webauthn_integration;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::{
    routing::{get, post},
    Router,
};
use tower_http::cors::{Any, CorsLayer};

use crate::auth::{login_finish, login_start, register_finish, register_start, AppState};

async fn handler() -> &'static str {
    "Hello, World!"
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter("passkey_demo=debug,tower_http=debug")
        .init();

    // simplified AppState without WebAuthn for now
    let state = AppState {
        users: Arc::new(Mutex::new(HashMap::new())),
        pending_registrations: Arc::new(Mutex::new(HashMap::new())),
        pending_logins: Arc::new(Mutex::new(HashMap::new())),
    };

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let app = Router::new()
        .route("/", get(handler))
        // compatibility (existing) routes
        .route("/register_start", post(register_start))
        .route("/register_finish", post(register_finish))
        .route("/login_start", post(login_start))
        .route("/login_finish", post(login_finish))
        // Recommended resource-oriented routes (mirror existing handlers)
        .route("/webauthn/registration/options", post(register_start))
        .route("/webauthn/registration/verify", post(register_finish))
        .route("/webauthn/authentication/options", post(login_start))
        .route("/webauthn/authentication/verify", post(login_finish))
        .layer(cors)
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 3002));
    tracing::debug!("listening on {}", addr);
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app.into_make_service())
        .await
        .unwrap();
}
