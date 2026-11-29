//! Web UI and JSON API for persons.
//!
//! - The pages are a `SvelteKit` application (`web/` in the repository) that
//!   runs inside this process through fetchlet: Rust serves its assets and
//!   hands every other request to its server code ([`pages`]). The pages
//!   read and change state only through the in-process [UI API](ui), which
//!   no browser can reach. Rust tells that API who is asking through a
//!   trusted context that JavaScript can neither read nor forge.
//! - Sign-in, sign-out and the JSON API are Rust routes.
//! - Sessions live in an encrypted, HTTP-only cookie. Every request re-checks
//!   that the sign-in identity still belongs to the person, that the person
//!   is active (not suspended) and holds a role, so a suspension or a config
//!   change ends their access at once.
//! - Every state-changing request must come from this site: page forms by
//!   their origin, the sign-out form and the JSON API by the per-session
//!   CSRF token.
//! - A decision counts as `fresh-auth` only while the identity provider's
//!   `auth_time` is within `server.fresh_auth_window`. When a policy needs
//!   more than the session offers, the user is sent through a fresh login
//!   (`prompt=login`) and back.
//! - Members see what they could decide or answer, what they took part in,
//!   and what they or their workloads asked for; auditors and admins see
//!   everything. Confidential question content is shown only to that
//!   question's responders, and only while it is kept.

mod api;
mod auth;
mod pages;
mod push;
mod session;
mod ui;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{FromRef, Request as HttpRequest};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Key;
use serde::{Deserialize, Serialize};

use countersign_core::{AnswerError, Authenticator, TransitionError};

use crate::engine::{Engine, EngineError};
use crate::link::LinkCodes;

pub use pages::{Pages, PagesError, UI_ORIGIN, built_in as pages_built_in, origin_of, visit_context};
pub use push::WebPush;
pub use ui::ui_router;

/// Settings for the web layer, derived from `[server]`.
#[derive(Debug, Clone)]
pub struct WebSettings {
    pub secure_cookies: bool,
    pub session_ttl: Duration,
    pub fresh_auth_window: Duration,
    /// `scheme://host[:port]` of `server.public_url`: what browsers send as
    /// `Origin`, and what the pages see as their own.
    pub public_origin: String,
}

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Engine>,
    pub auth: Option<Arc<dyn Authenticator>>,
    pub links: Arc<LinkCodes>,
    pub key: Key,
    pub settings: Arc<WebSettings>,
    /// The pages, once started ([`Pages::start`]). Without them only
    /// sign-in, the JSON API and `/healthz` answer.
    pub pages: Option<Pages>,
    /// The Web Push channel, when one is configured.
    pub push: Option<Arc<dyn WebPush>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("settings", &self.settings)
            .field("pages", &self.pages.is_some())
            .field("push", &self.push.is_some())
            .finish_non_exhaustive()
    }
}

impl FromRef<AppState> for Key {
    fn from_ref(s: &AppState) -> Self {
        s.key.clone()
    }
}

pub fn router(state: AppState) -> Router {
    let pages = state.pages.clone();
    let rust = Router::new()
        .route("/login", get(auth::login))
        .route("/auth/callback", get(auth::callback))
        .route("/logout", post(auth::logout))
        .route("/api/me", get(api::me))
        .route("/api/requests", get(api::list))
        .route("/api/requests/{id}", get(api::get))
        .route("/api/requests/{id}/decision", post(api::decide))
        .route("/api/requests/{id}/break-glass", post(api::break_glass))
        .route("/api/questions", get(api::questions))
        .route("/api/questions/{id}", get(api::question))
        .route("/api/questions/{id}/answer", post(api::answer))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state);
    let app = match pages {
        Some(p) => rust.merge(p.router()),
        None => rust.fallback(|| async {
            (StatusCode::SERVICE_UNAVAILABLE, "The web UI is not built into this countersignd.")
        }),
    };
    app.layer(middleware::from_fn(security_headers))
}

/// The baseline headers. Pages set their own content security policy, with
/// nonces for their scripts, and assets their own caching.
async fn security_headers(req: HttpRequest, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
        );
    }
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Not `no-referrer`: under it browsers send `Origin: null` with form
    // posts, and the pages accept a post only from their own origin.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    res
}

/// What happened when signing in or out. Only the kind: the page says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NoticeKind {
    /// Signed out on purpose.
    SignedOut,
    /// The sign-out form's token was not this session's: still signed in.
    SignOutRefused,
    /// No identity provider is configured.
    NoIdp,
    /// The identity provider could not be reached to start signing in.
    IdpUnreachable,
    /// The sign-in took too long, or started in another browser.
    SignInExpired,
    /// The identity provider refused; `detail` is what it said.
    SignInRefused,
    /// The callback lacked its code or state.
    SignInIncomplete,
    /// The provider's answer could not be verified.
    SignInUnverified,
    /// Signed in as an identity that is not a person; `detail` is it.
    UnknownIdentity,
    /// A person who is suspended or holds no role.
    NoRole,
}

/// What `/notice` shows after signing in or out.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notice {
    kind: NoticeKind,
    /// What the provider said, or the identity to add.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    /// Where the main button goes, when not just home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry: Option<String>,
}

impl Notice {
    fn new(kind: NoticeKind) -> Self {
        Self { kind, detail: None, retry: None }
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    fn retry(mut self, url: String) -> Self {
        self.retry = Some(url);
        self
    }
}

/// Show `notice` on the `/notice` page, which the pages serve at its own
/// address: hand it over in a short-lived encrypted cookie and go there.
fn notice(state: &AppState, jar: PrivateCookieJar, notice: Notice) -> Response {
    let jar = match session::notice_cookie(notice, jiff::Timestamp::now(), state.settings.secure_cookies) {
        Some(c) => jar.add(c),
        None => jar,
    };
    (jar, Redirect::to("/notice")).into_response()
}

fn human_error(e: &EngineError) -> (StatusCode, String) {
    match e {
        EngineError::UnknownRequest(_) | EngineError::UnknownQuestion(_) => (StatusCode::NOT_FOUND, e.to_string()),
        EngineError::Forbidden(_)
        | EngineError::Refused(_)
        | EngineError::Transition(
            TransitionError::NotEligible | TransitionError::Inactive | TransitionError::Excluded(_),
        )
        | EngineError::Answer(AnswerError::NotEligible | AnswerError::Inactive | AnswerError::SelfAnswer) => {
            (StatusCode::FORBIDDEN, e.to_string())
        }
        EngineError::Invalid(_) | EngineError::Answer(AnswerError::Invalid(_) | AnswerError::MustStayConfidential) => {
            (StatusCode::BAD_REQUEST, e.to_string())
        }
        EngineError::Transition(_) | EngineError::Answer(_) | EngineError::Busy => {
            (StatusCode::CONFLICT, e.to_string())
        }
        EngineError::Backend(_) => {
            tracing::warn!(error = %e, "backend error handling web request");
            (StatusCode::BAD_GATEWAY, "backend error".to_owned())
        }
        EngineError::Store(_) | EngineError::UnknownBackend(_) => {
            tracing::error!(error = %e, "internal error handling web request");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_owned())
        }
    }
}

fn clean_comment(c: Option<String>) -> Option<String> {
    c.map(|c| c.trim().chars().take(500).collect::<String>()).filter(|c| !c.is_empty())
}
