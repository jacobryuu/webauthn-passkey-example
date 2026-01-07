use crate::webauthn_integration::{verify_assertion, verify_attestation};
use axum::{extract::State, http::StatusCode, Json};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

// keep a small local Passkey struct for in-memory dev use
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Passkey {
    pub credential_id: String,
    pub public_key: String,
    pub sign_count: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    // store the webauthn-rs Passkey in-memory; not serialized safely for persistence
    #[serde(skip)]
    pub passkey: Option<Passkey>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ChallengeUser {
    pub id: String,
    pub username: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ChallengeObj {
    pub challenge: String,
    pub user: ChallengeUser,
}

#[derive(Clone)]
pub struct AppState {
    pub users: Arc<Mutex<HashMap<String, User>>>,
    // challenge -> (user_id, username)
    pub pending_registrations: Arc<Mutex<HashMap<String, (String, String)>>>,
    // challenge -> (user_id, username)
    pub pending_logins: Arc<Mutex<HashMap<String, (String, String)>>>,
}

#[derive(Deserialize)]
pub struct RegisterStartRequest {
    pub username: String,
}

#[derive(Serialize)]
pub struct RegisterStartResponse {
    pub challenge: ChallengeObj,
    pub user_id: String,
    pub username: String,
}

pub async fn register_start(
    State(state): State<AppState>,
    Json(request): Json<RegisterStartRequest>,
) -> Result<Json<RegisterStartResponse>, (StatusCode, String)> {
    let mut users = state.users.lock().unwrap();

    if let Some(existing) = users.get(&request.username) {
        let user_id = existing.id.to_string();
        let username = existing.username.clone();
        let challenge_value = Uuid::new_v4().to_string();
        let challenge_obj = ChallengeObj {
            challenge: challenge_value.clone(),
            user: ChallengeUser {
                id: user_id.clone(),
                username: username.clone(),
            },
        };

        tracing::debug!(
            "register_start existing: {}, {}, {}",
            user_id,
            username,
            challenge_value
        );

        let mut pending = state.pending_registrations.lock().unwrap();
        pending.insert(challenge_value.clone(), (user_id.clone(), username.clone()));

        return Ok(Json(RegisterStartResponse {
            challenge: challenge_obj,
            user_id,
            username,
        }));
    }

    let user = User {
        id: Uuid::new_v4(),
        username: request.username.clone(),
        passkey: None,
    };

    let user_id = user.id.to_string();
    let username = user.username.clone();
    users.insert(request.username.clone(), user);

    let challenge_value = Uuid::new_v4().to_string();
    let challenge_obj = ChallengeObj {
        challenge: challenge_value.clone(),
        user: ChallengeUser {
            id: user_id.clone(),
            username: username.clone(),
        },
    };

    {
        let mut pending = state.pending_registrations.lock().unwrap();
        pending.insert(challenge_value.clone(), (user_id.clone(), username.clone()));
    }

    tracing::debug!(
        "register_start created: {}, {}, {}",
        user_id,
        username,
        challenge_value
    );

    Ok(Json(RegisterStartResponse {
        challenge: challenge_obj,
        user_id,
        username,
    }))
}

#[derive(Serialize)]
pub struct RegisterFinishResponse {
    pub success: bool,
}

fn decode_challenge_from_clientdata(b64: &str) -> Option<String> {
    URL_SAFE_NO_PAD
        .decode(b64)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|json| json.get("challenge")?.as_str().map(|s| s.to_string()))
}

pub async fn register_finish(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> Result<Json<RegisterFinishResponse>, (StatusCode, String)> {
    tracing::debug!("register_finish payload: {}", payload);

    let username_opt = payload
        .get("username")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let user_id_opt = payload
        .get("user_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            payload
                .get("userId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });

    let credential_id = payload
        .get("id")
        .and_then(|v| v.as_str())
        .or_else(|| payload.get("rawId").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();

    let att_obj = payload
        .get("response")
        .and_then(|r| r.get("attestationObject").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();

    // Verify attestation using webauthn integration shim
    if let Err(e) = verify_attestation(&payload) {
        tracing::warn!("attestation verification failed: {}", e);
        return Err((
            StatusCode::BAD_REQUEST,
            format!("attestation verify failed: {}", e),
        ));
    }

    let mut users = state.users.lock().unwrap();

    // Try resolving user id from username or provided user_id
    let resolved_uid = if let Some(username) = username_opt.clone() {
        users.get(&username).map(|u| u.id.to_string())
    } else {
        user_id_opt.clone()
    };

    // If we have a resolved user id, check for persisted PasskeyRegistration
    if let Some(uid) = resolved_uid.clone() {
        let mut pending = state.pending_registrations.lock().unwrap();
        if let Some(_pr) = pending.remove(&uid) {
            // find user by username or uid and attach passkey
            if let Some(username) = username_opt.clone() {
                if let Some(user) = users.get_mut(&username) {
                    user.passkey = Some(Passkey {
                        credential_id: credential_id.clone(),
                        public_key: att_obj.clone(),
                        sign_count: 0,
                    });
                    return Ok(Json(RegisterFinishResponse { success: true }));
                }
            }

            for (_k, v) in users.iter_mut() {
                if v.id.to_string() == uid {
                    v.passkey = Some(Passkey {
                        credential_id: credential_id.clone(),
                        public_key: att_obj.clone(),
                        sign_count: 0,
                    });
                    return Ok(Json(RegisterFinishResponse { success: true }));
                }
            }
        }
    }

    // Try by username
    if let Some(username) = username_opt.clone() {
        if let Some(user) = users.get_mut(&username) {
            user.passkey = Some(Passkey {
                credential_id: credential_id.clone(),
                public_key: att_obj.clone(),
                sign_count: 0,
            });
            return Ok(Json(RegisterFinishResponse { success: true }));
        }
    }

    // Try by user_id
    if let Some(uid) = user_id_opt.clone() {
        for (_k, v) in users.iter_mut() {
            if v.id.to_string() == uid {
                v.passkey = Some(Passkey {
                    credential_id: credential_id.clone(),
                    public_key: att_obj.clone(),
                    sign_count: 0,
                });
                return Ok(Json(RegisterFinishResponse { success: true }));
            }
        }
    }

    // Try to extract challenge
    let challenge_opt = payload
        .get("challenge")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            payload
                .get("response")
                .and_then(|r| r.get("clientDataJSON").and_then(|v| v.as_str()))
                .and_then(|b| decode_challenge_from_clientdata(b))
        });

    if let Some(challenge) = challenge_opt {
        let mut pending = state.pending_registrations.lock().unwrap();
        if let Some((uid, uname)) = pending.remove(&challenge) {
            if let Some(user) = users.get_mut(&uname) {
                user.passkey = Some(Passkey {
                    credential_id: credential_id.clone(),
                    public_key: att_obj.clone(),
                    sign_count: 0,
                });
                return Ok(Json(RegisterFinishResponse { success: true }));
            }
            for (_k, v) in users.iter_mut() {
                if v.id.to_string() == uid {
                    v.passkey = Some(Passkey {
                        credential_id: credential_id.clone(),
                        public_key: att_obj.clone(),
                        sign_count: 0,
                    });
                    return Ok(Json(RegisterFinishResponse { success: true }));
                }
            }
        }

        // Also try decoded challenge-in-challenge (some clients double-encode)
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(challenge.as_bytes()) {
            if let Ok(s) = String::from_utf8(decoded) {
                if let Some((_uid, uname)) = pending.remove(&s) {
                    if let Some(user) = users.get_mut(&uname) {
                        user.passkey = Some(Passkey {
                            credential_id: credential_id.clone(),
                            public_key: att_obj.clone(),
                            sign_count: 0,
                        });
                        return Ok(Json(RegisterFinishResponse { success: true }));
                    }
                }
            }
        }
    }

    Err((StatusCode::BAD_REQUEST, "user not found".to_string()))
}

#[derive(Deserialize)]
pub struct LoginStartRequest {
    pub username: String,
}

#[derive(Serialize)]
pub struct LoginStartResponse {
    pub challenge: ChallengeObj,
    pub user_id: String,
    pub username: String,
}

pub async fn login_start(
    State(state): State<AppState>,
    Json(request): Json<LoginStartRequest>,
) -> Result<Json<LoginStartResponse>, (StatusCode, String)> {
    let users = state.users.lock().unwrap();

    if let Some(user) = users.get(&request.username) {
        let user_id = user.id.to_string();
        let username = user.username.clone();
        let challenge_value = Uuid::new_v4().to_string();
        let challenge_obj = ChallengeObj {
            challenge: challenge_value.clone(),
            user: ChallengeUser {
                id: user_id.clone(),
                username: username.clone(),
            },
        };

        let mut pending = state.pending_logins.lock().unwrap();
        pending.insert(challenge_value.clone(), (user_id.clone(), username.clone()));

        return Ok(Json(LoginStartResponse {
            challenge: challenge_obj,
            user_id,
            username,
        }));
    }

    Err((StatusCode::BAD_REQUEST, "user not found".to_string()))
}

pub async fn login_finish(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> Result<Json<RegisterFinishResponse>, (StatusCode, String)> {
    tracing::debug!("login_finish payload: {}", payload);

    let username_opt = payload
        .get("username")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let user_id_opt = payload
        .get("user_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            payload
                .get("userId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });

    let credential_id = payload
        .get("id")
        .and_then(|v| v.as_str())
        .or_else(|| payload.get("rawId").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();

    let users = state.users.lock().unwrap();

    // Try resolving user id from username or provided user_id
    let resolved_uid = if let Some(username) = username_opt.clone() {
        users.get(&username).map(|u| u.id.to_string())
    } else {
        user_id_opt.clone()
    };

    // If we have a resolved user id, check for persisted PasskeyAuthentication
    if let Some(uid) = resolved_uid.clone() {
        let mut pending = state.pending_logins.lock().unwrap();
        if let Some(_pa) = pending.remove(&uid) {
            // Verify assertion using webauthn integration shim (or replace with webauthn.finish)
            if let Err(e) = verify_assertion(&payload) {
                tracing::warn!("assertion verification failed: {}", e);
                return Err((
                    StatusCode::UNAUTHORIZED,
                    format!("assertion verify failed: {}", e),
                ));
            }

            return Ok(Json(RegisterFinishResponse { success: true }));
        }
    }

    // username/user_id direct match
    if let Some(username) = username_opt.clone() {
        if let Some(user) = users.get(&username) {
            if let Some(pk) = &user.passkey {
                if pk.credential_id == credential_id || credential_id.is_empty() {
                    return Ok(Json(RegisterFinishResponse { success: true }));
                }
            }
        }
    }

    if let Some(uid) = user_id_opt.clone() {
        for (_k, v) in users.iter() {
            if v.id.to_string() == uid {
                if let Some(pk) = &v.passkey {
                    if pk.credential_id == credential_id || credential_id.is_empty() {
                        return Ok(Json(RegisterFinishResponse { success: true }));
                    }
                }
            }
        }
    }

    // challenge-based match
    let challenge_opt = payload
        .get("challenge")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            payload
                .get("response")
                .and_then(|r| r.get("clientDataJSON").and_then(|v| v.as_str()))
                .and_then(|b| decode_challenge_from_clientdata(b))
        });

    if let Some(challenge) = challenge_opt {
        let mut pending = state.pending_logins.lock().unwrap();
        if let Some((uid, uname)) = pending.remove(&challenge) {
            if let Some(user) = users.get(&uname) {
                if user.passkey.is_some() {
                    // Verify assertion using webauthn integration shim
                    if let Err(e) = verify_assertion(&payload) {
                        tracing::warn!("assertion verification failed: {}", e);
                        return Err((
                            StatusCode::UNAUTHORIZED,
                            format!("assertion verify failed: {}", e),
                        ));
                    }

                    return Ok(Json(RegisterFinishResponse { success: true }));
                }
            }
            for (_k, v) in users.iter() {
                if v.id.to_string() == uid {
                    if v.passkey.is_some() {
                        if let Err(e) = verify_assertion(&payload) {
                            tracing::warn!("assertion verification failed: {}", e);
                            return Err((
                                StatusCode::UNAUTHORIZED,
                                format!("assertion verify failed: {}", e),
                            ));
                        }

                        return Ok(Json(RegisterFinishResponse { success: true }));
                    }
                }
            }
        }

        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(challenge.as_bytes()) {
            if let Ok(s) = String::from_utf8(decoded) {
                if let Some((_, uname)) = state.pending_logins.lock().unwrap().remove(&s) {
                    if let Some(user) = users.get(&uname) {
                        if user.passkey.is_some() {
                            return Ok(Json(RegisterFinishResponse { success: true }));
                        }
                    }
                }
            }
        }
    }

    Err((StatusCode::BAD_REQUEST, "login failed".to_string()))
}
