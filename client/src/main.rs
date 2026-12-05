//! The OAuth client (http://localhost:9000).
//!
//! It gets an access token from the authorization server using the
//! authorization code grant, then uses it to call the protected resource.
//! When the access token stops working, it gets a new one with the
//! refresh token. Each browser gets its own session (chapter 7). It isn't
//! typed into the authorization server: it registers itself the first time
//! someone logs in (chapter 12).
//!
//! Run it with:  cargo run -p client

use std::{
    collections::HashMap,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use axum::{
    Extension, Router,
    extract::{Query, Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{COOKIE, REFERRER_POLICY, SET_COOKIE},
    },
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use oauth_common::{
    build_url, context, encode_client_credentials, param, pkce_challenge, random_string, render,
};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower_http::set_header::SetResponseHeaderLayer;

// authorization server information
struct AuthServer {
    authorization_endpoint: &'static str,
    token_endpoint: &'static str,
    revocation_endpoint: &'static str,
    /// Where we introduce ourselves (RFC 7591).
    registration_endpoint: &'static str,
}

const AUTH_SERVER: AuthServer = AuthServer {
    authorization_endpoint: "http://localhost:9001/authorize",
    token_endpoint: "http://localhost:9001/token",
    revocation_endpoint: "http://localhost:9001/revoke",
    registration_endpoint: "http://localhost:9001/register",
};

/// How long we wait for the authorization server to register us. Every login
/// waits behind a registration in progress, so not long.
const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(3);

/// What we tell /register about ourselves. The `client_id` and secret are the
/// server's to hand out: see `Registration`.
struct ClientInfo {
    client_name: &'static str,
    redirect_uris: &'static [&'static str],
    /// The scopes we ask for, separated by spaces.
    scope: &'static str,
}

const CLIENT: ClientInfo = ClientInfo {
    client_name: "OAuth in Action web client",
    redirect_uris: &["http://localhost:9000/callback"],
    scope: "foo bar read write delete fruit veggies meats movies foods music",
};

/// What /register gave us: our identity at the authorization server.
#[derive(Clone)]
struct Registration {
    client_id: String,
    client_secret: String,
}

impl Registration {
    /// The `Authorization` header for /token and /revoke: HTTP Basic, the
    /// `client_secret_basic` we registered (RFC 6749 §2.3.1).
    fn basic_auth(&self) -> String {
        let credentials = encode_client_credentials(&self.client_id, &self.client_secret);
        format!("Basic {credentials}")
    }
}

const PROTECTED_RESOURCE: &str = "http://localhost:9002/resource";
const WORDS_API: &str = "http://localhost:9002/words";
const PRODUCE_API: &str = "http://localhost:9002/produce";
const FAVORITES_API: &str = "http://localhost:9002/favorites";

/// What the client knows about one browser. The JS keeps these in global
/// variables (`var state = null;` etc.), which mixes everyone up; here each
/// browser has its own. `Option<String>` plays the role of "string or null".
#[derive(Default)]
struct ClientState {
    /// The `state` of the login this browser has in progress, if any.
    state: Option<String>,
    /// That login's PKCE code verifier (chapter 10).
    code_verifier: Option<String>,
    access_token: Option<String>,
    scope: Option<String>,
    refresh_token: Option<String>,
}

/// One browser's state. Its own lock, so a slow request for one browser
/// doesn't hold up the others.
type Session = Arc<Mutex<ClientState>>;

/// Every browser's session, by the id in its `session` cookie. The map's
/// lock is only held to look a session up, never across an `.await`.
#[derive(Clone, Default)]
struct AppState {
    sessions: Arc<StdMutex<HashMap<String, Session>>>,
    /// Our registration, once we have one. A tokio lock, held across the
    /// request to /register, so two logins that start together register
    /// once (R7).
    registration: Arc<Mutex<Option<Registration>>>,
}

/// Our registration: the one we have, or a new one if this is the first
/// login. After a restart of the authorization server it's gone there, so
/// restart the client too.
async fn registration(app: &AppState) -> Result<Registration, String> {
    let mut registration = app.registration.lock().await;
    if let Some(registration) = registration.as_ref() {
        return Ok(registration.clone());
    }

    let metadata = json!({
        "client_name": CLIENT.client_name,
        "redirect_uris": CLIENT.redirect_uris,
        "scope": CLIENT.scope,
        "grant_types": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_method": "client_secret_basic",
    });
    let answer = reqwest::Client::new()
        .post(AUTH_SERVER.registration_endpoint)
        .timeout(REGISTRATION_TIMEOUT)
        .json(&metadata)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|err| format!("Couldn't register with the authorization server: {err}"))?;
    let body: Value = answer.json().await.unwrap_or_default();

    let (Some(client_id), Some(client_secret)) =
        (body["client_id"].as_str(), body["client_secret"].as_str())
    else {
        return Err(format!(
            "The registration answer had no client_id or secret: {body}"
        ));
    };
    println!("Registered as client {client_id}");
    let new = Registration {
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
    };
    *registration = Some(new.clone());
    Ok(new)
}

const SESSION_COOKIE: &str = "session";

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// Middleware: finds this browser's session (or starts one), hands it to the
/// handler as `Extension<Session>`, and sets the cookie on a new session.
async fn with_session(State(app): State<AppState>, mut req: Request, next: Next) -> Response {
    let (id, session, is_new) = {
        let mut sessions = app.sessions.lock().unwrap_or_else(|p| p.into_inner());
        // Only ids we handed out count. Adopting one the browser made up
        // would let an attacker plant a session id they know.
        let known = cookie(req.headers(), SESSION_COOKIE)
            .and_then(|id| sessions.get(&id).map(|s| (id, s.clone())));
        match known {
            Some((id, session)) => (id, session, false),
            None => {
                let id = random_string(32);
                let session = Session::default();
                sessions.insert(id.clone(), session.clone());
                (id, session, true)
            }
        }
    };

    req.extensions_mut().insert(session);
    let mut res = next.run(req).await;

    if is_new {
        // Lax, not Strict: the authorization server sends the browser back to
        // /callback from another site, and the cookie has to come along.
        let cookie = format!("{SESSION_COOKIE}={id}; Path=/; HttpOnly; SameSite=Lax");
        res.headers_mut().append(
            SET_COOKIE,
            HeaderValue::from_str(&cookie).expect("cookie is ASCII"),
        );
    }
    res
}

/// The value of one cookie from the request's `Cookie` headers.
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_string())
}

/// The error page, with status 400.
fn error_page(error: &str) -> Response {
    let mut page = render("error", context! { error => error });
    *page.status_mut() = StatusCode::BAD_REQUEST;
    page
}

/// The home page, showing the tokens we currently hold.
fn show_tokens(s: &ClientState) -> Response {
    render(
        "index",
        context! { access_token => s.access_token, scope => s.scope, refresh_token => s.refresh_token },
    )
}

async fn index(Extension(session): Extension<Session>) -> Response {
    show_tokens(&*session.lock().await)
}

async fn authorize(
    State(app): State<AppState>,
    Extension(session): Extension<Session>,
) -> Response {
    // before taking this browser's lock: registering may take a moment
    let registration = match registration(&app).await {
        Ok(registration) => registration,
        Err(err) => return error_page(&err),
    };
    let mut s = session.lock().await;
    s.access_token = None;
    s.scope = None;

    let state = random_string(32);
    s.state = Some(state.clone());

    // PKCE: the server only ever sees the challenge until we redeem the code.
    let code_verifier = random_string(64);
    let code_challenge = pkce_challenge(&code_verifier);
    s.code_verifier = Some(code_verifier);

    let authorize_url = build_url(
        AUTH_SERVER.authorization_endpoint,
        &[
            ("response_type", "code"),
            ("scope", CLIENT.scope),
            ("client_id", &registration.client_id),
            ("redirect_uri", CLIENT.redirect_uris[0]),
            ("state", &state),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
        ],
    );

    println!("redirect {authorize_url}");
    Redirect::to(&authorize_url).into_response()
}

async fn callback(
    State(app): State<AppState>,
    Extension(session): Extension<Session>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let registration = match registration(&app).await {
        Ok(registration) => registration,
        Err(err) => return error_page(&err),
    };
    let mut s = session.lock().await;

    // A state (and its verifier) is good for one callback, whatever happens next.
    let expected_state = s.state.take();
    let code_verifier = s.code_verifier.take().unwrap_or_default();
    if expected_state.is_none() || params.get("state") != expected_state.as_ref() {
        println!(
            "State DOES NOT MATCH: expected {expected_state:?} got {:?}",
            params.get("state")
        );
        return error_page("State value did not match");
    }

    if let Some(error) = params.get("error") {
        // it's an error response, act accordingly
        return error_page(error);
    }

    let code = params.get("code").map(String::as_str).unwrap_or("");

    println!("Requesting access token for code {code}");

    let tok_res = reqwest::Client::new()
        .post(AUTH_SERVER.token_endpoint)
        .header("Authorization", registration.basic_auth())
        // `.form(...)` sends the body as application/x-www-form-urlencoded
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", CLIENT.redirect_uris[0]),
            ("code_verifier", &code_verifier),
        ])
        .send()
        .await;

    // Unlike JS, Rust makes us handle "the server didn't answer at all".
    let tok_res = match tok_res {
        Ok(res) => res,
        Err(err) => return error_page(&format!("Token request failed: {err}")),
    };

    if !tok_res.status().is_success() {
        return error_page(&format!(
            "Unable to fetch access token, server response: {}",
            tok_res.status().as_u16()
        ));
    }

    let body: Value = tok_res.json().await.unwrap_or_default();

    s.access_token = body["access_token"].as_str().map(String::from);
    println!("Got access token: {:?}", s.access_token);

    if let Some(refresh_token) = body["refresh_token"].as_str() {
        s.refresh_token = Some(refresh_token.to_string());
        println!("Got refresh token: {refresh_token}");
    }

    s.scope = body["scope"].as_str().map(String::from);
    println!("Got scope: {:?}", s.scope);

    // Send the browser on, so the code leaves the address bar and the history.
    Redirect::to("/").into_response()
}

async fn fetch_resource(
    State(app): State<AppState>,
    Extension(session): Extension<Session>,
) -> Response {
    let mut s = session.lock().await;

    let Some(access_token) = s.access_token.clone() else {
        return render("error", context! { error => "Missing Access Token" });
    };

    println!("Making request with access token {access_token}");

    let resource = reqwest::Client::new()
        .post(PROTECTED_RESOURCE)
        .header("Authorization", format!("Bearer {access_token}"))
        .send()
        .await;

    match resource {
        Ok(res) if res.status().is_success() => {
            let body: Value = res.json().await.unwrap_or_default();
            render("data", context! { resource => body })
        }
        Ok(res) => {
            // The access token didn't work (maybe it expired). Try to get a
            // new one with the refresh token, if we have one.
            s.access_token = None;
            if s.refresh_token.is_none() {
                return render("error", context! { error => res.status().as_u16() });
            }
            let refreshed = match registration(&app).await {
                Ok(registration) => refresh_tokens(&mut s, &registration).await,
                Err(err) => Err(err),
            };
            match refreshed {
                // try again
                Ok(()) => Redirect::to("/fetch_resource").into_response(),
                Err(err) => render("error", context! { error => err }),
            }
        }
        Err(err) => render(
            "error",
            context! { error => format!("Resource request failed: {err}") },
        ),
    }
}

/// Tells the authorization server we're done with our tokens (RFC 7009), then
/// forgets them.
async fn revoke(State(app): State<AppState>, Extension(session): Extension<Session>) -> Response {
    // Only a registration we already have: holding tokens means we registered,
    // and pressing Revoke without any shouldn't register us.
    let registration = app.registration.lock().await.clone();
    let mut s = session.lock().await;
    // the refresh token first: it takes its whole grant with it
    for token in [s.refresh_token.take(), s.access_token.take()]
        .into_iter()
        .flatten()
    {
        let Some(registration) = &registration else {
            println!("Forgetting token {token}: we aren't registered, so it can't be ours");
            continue;
        };
        let answer = reqwest::Client::new()
            .post(AUTH_SERVER.revocation_endpoint)
            .header("Authorization", registration.basic_auth())
            .form(&[("token", token.as_str())])
            .send()
            .await;
        match answer {
            Ok(res) if res.status().is_success() => println!("Revoked token {token}"),
            Ok(res) => println!("Couldn't revoke token {token}: {}", res.status()),
            Err(err) => println!("Couldn't revoke token {token}: {err}"),
        }
    }
    s.scope = None;
    Redirect::to("/").into_response()
}

/// The Refresh button (R8): a new access token now, with our registration,
/// then back to the home page.
async fn refresh(State(app): State<AppState>, Extension(session): Extension<Session>) -> Response {
    let registration = match registration(&app).await {
        Ok(registration) => registration,
        Err(err) => return error_page(&err),
    };
    let mut s = session.lock().await;
    if s.refresh_token.is_none() {
        return error_page("No refresh token: log in first");
    }
    match refresh_tokens(&mut s, &registration).await {
        Ok(()) => Redirect::to("/").into_response(),
        Err(err) => error_page(&err),
    }
}

/// Trades our refresh token for a new access token, and keeps the new
/// refresh token the server rotated in (11-5). If it fails, the refresh
/// token is forgotten and the user has to log in again.
async fn refresh_tokens(s: &mut ClientState, registration: &Registration) -> Result<(), String> {
    let refresh_token = s.refresh_token.clone().unwrap_or_default();
    println!("Refreshing token {refresh_token}");

    let tok_res = reqwest::Client::new()
        .post(AUTH_SERVER.token_endpoint)
        .header("Authorization", registration.basic_auth())
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
        ])
        .send()
        .await;

    match tok_res {
        Ok(res) if res.status().is_success() => {
            let body: Value = res.json().await.unwrap_or_default();

            s.access_token = body["access_token"].as_str().map(String::from);
            println!("Got access token: {:?}", s.access_token);

            if let Some(new_refresh_token) = body["refresh_token"].as_str() {
                s.refresh_token = Some(new_refresh_token.to_string());
                println!("Got refresh token: {new_refresh_token}");
            }

            s.scope = body["scope"].as_str().map(String::from);
            println!("Got scope: {:?}", s.scope);
            Ok(())
        }
        _ => {
            println!("Refreshing failed, asking the user to get a new access token");
            s.refresh_token = None;
            Err("Unable to refresh token.".into())
        }
    }
}

// ---------------------------------------------------------------------------
// Words API (chapter 4)
// ---------------------------------------------------------------------------

/// The `Authorization` header value for calling the protected resource.
fn bearer(s: &ClientState) -> String {
    format!("Bearer {}", s.access_token.as_deref().unwrap_or(""))
}

/// Shows the Words page. `result` says which button was pressed and whether
/// it worked ("get", "noget", "add", "noadd", "rm", "norm"), or is "".
fn words_page(words: &str, timestamp: u64, result: &str) -> Response {
    render(
        "words",
        context! { words => words, timestamp => timestamp, result => result },
    )
}

async fn words() -> Response {
    words_page("", 0, "")
}

async fn get_words(Extension(session): Extension<Session>) -> Response {
    let s = session.lock().await;
    let res = reqwest::Client::new()
        .get(WORDS_API)
        .header("Authorization", bearer(&s))
        .send()
        .await;

    match res {
        Ok(res) if res.status().is_success() => {
            let body: Value = res.json().await.unwrap_or_default();
            let words = body["words"].as_str().unwrap_or("");
            words_page(words, body["timestamp"].as_u64().unwrap_or(0), "get")
        }
        _ => words_page("", 0, "noget"),
    }
}

async fn add_word(
    Extension(session): Extension<Session>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let s = session.lock().await;
    let res = reqwest::Client::new()
        .post(WORDS_API)
        .header("Authorization", bearer(&s))
        .form(&[("word", param(&params, "word"))])
        .send()
        .await;

    let worked = matches!(&res, Ok(r) if r.status().is_success());
    words_page("", 0, if worked { "add" } else { "noadd" })
}

async fn delete_word(Extension(session): Extension<Session>) -> Response {
    let s = session.lock().await;
    let res = reqwest::Client::new()
        .delete(WORDS_API)
        .header("Authorization", bearer(&s))
        .send()
        .await;

    let worked = matches!(&res, Ok(r) if r.status().is_success());
    words_page("", 0, if worked { "rm" } else { "norm" })
}

// ---------------------------------------------------------------------------
// Produce API (chapter 4)
// ---------------------------------------------------------------------------

async fn produce(Extension(session): Extension<Session>) -> Response {
    let s = session.lock().await;
    let res = reqwest::Client::new()
        .get(PRODUCE_API)
        .header("Authorization", bearer(&s))
        .send()
        .await;

    let data: Value = match res {
        Ok(res) if res.status().is_success() => res.json().await.unwrap_or_default(),
        _ => json!({ "fruit": [], "veggies": [], "meats": [] }),
    };
    render("produce", context! { scope => s.scope, data => data })
}

// ---------------------------------------------------------------------------
// Favorites API (chapter 4)
// ---------------------------------------------------------------------------

async fn favorites(Extension(session): Extension<Session>) -> Response {
    let s = session.lock().await;
    let res = reqwest::Client::new()
        .get(FAVORITES_API)
        .header("Authorization", bearer(&s))
        .send()
        .await;

    let data: Value = match res {
        Ok(res) if res.status().is_success() => res.json().await.unwrap_or_default(),
        _ => json!({ "user": "", "favorites": { "movies": [], "foods": [], "music": [] } }),
    };
    println!("Got data: {data}");
    render("favorites", context! { scope => s.scope, data => data })
}

// ---------------------------------------------------------------------------
// Browser-only client (chapter 6)
// ---------------------------------------------------------------------------

/// A client that lives entirely in the browser. This only serves the page:
/// the JavaScript in it does the OAuth work.
async fn implicit() -> Response {
    render("implicit", context! {})
}

#[tokio::main]
async fn main() {
    oauth_common::set_views_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/templates"));

    let state = AppState::default();
    let app = Router::new()
        .route("/", get(index))
        .route("/authorize", get(authorize))
        .route("/callback", get(callback))
        .route("/fetch_resource", get(fetch_resource))
        .route("/revoke", post(revoke))
        .route("/refresh", post(refresh))
        .route("/words", get(words))
        .route("/get_words", get(get_words))
        .route("/add_word", get(add_word))
        .route("/delete_word", get(delete_word))
        .route("/produce", get(produce))
        .route("/favorites", get(favorites))
        .route("/implicit", get(implicit))
        .layer(middleware::from_fn_with_state(state.clone(), with_session))
        // Keep codes and tokens in URLs out of the Referer header (RFC 9700 §4.2).
        .layer(SetResponseHeaderLayer::overriding(
            REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .with_state(state);

    oauth_common::serve(app, 9000, "OAuth Client").await;
}
