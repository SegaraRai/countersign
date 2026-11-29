//! Signing in through the identity provider, and out.

use std::collections::BTreeSet;

use axum::Form;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::PrivateCookieJar;
use jiff::Timestamp;
use serde::Deserialize;
use tracing::{info, warn};

use countersign_core::{IdpSnapshot, Purpose};

use super::session::{
    LOGIN_COOKIE, LOGIN_TTL, LoginData, SESSION_COOKIE, SessionData, cookie, current_session, login_url, random_token,
    removal, safe_next, same,
};
use super::{AppState, Notice, NoticeKind, notice};

#[derive(Debug, Deserialize)]
pub(super) struct LoginQuery {
    next: Option<String>,
    fresh: Option<String>,
}

fn no_idp(state: &AppState, jar: PrivateCookieJar) -> Response {
    let n = Notice::new(NoticeKind::NoIdp);
    notice(state, jar, n)
}

pub(super) async fn login(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    Query(q): Query<LoginQuery>,
) -> Response {
    let Some(auth) = &state.auth else {
        return no_idp(&state, jar);
    };
    let fresh = q.fresh.as_deref().is_some_and(|f| f == "1" || f == "true");
    match auth.begin(fresh).await {
        Ok(start) => {
            let data = LoginData {
                state: start.state,
                next: safe_next(q.next.as_deref()),
                issued: Timestamp::now().as_second(),
            };
            let Ok(value) = serde_json::to_string(&data) else {
                return (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
            };
            let jar = jar.add(cookie(LOGIN_COOKIE, value, state.settings.secure_cookies));
            (jar, Redirect::to(&start.redirect_url)).into_response()
        }
        Err(e) => {
            warn!(error = %e, "starting login failed");
            let n = Notice::new(NoticeKind::IdpUnreachable).retry(login_url(&safe_next(q.next.as_deref()), fresh));
            notice(&state, jar, n)
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub(super) async fn callback(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(auth) = &state.auth else {
        return no_idp(&state, jar);
    };
    let now = Timestamp::now();
    let saved: Option<LoginData> = jar.get(LOGIN_COOKIE).and_then(|c| serde_json::from_str(c.value()).ok());
    let jar = jar.remove(removal(LOGIN_COOKIE));
    let max_age = i64::try_from(LOGIN_TTL.as_secs()).unwrap_or(600);
    let Some(saved) = saved.filter(|s| now.as_second() < s.issued.saturating_add(max_age)) else {
        let n = Notice::new(NoticeKind::SignInExpired).retry(login_url("/", false));
        return notice(&state, jar, n);
    };
    if let Some(err) = q.error {
        let n = Notice::new(NoticeKind::SignInRefused).detail(err).retry(login_url(&saved.next, false));
        return notice(&state, jar, n);
    }
    let (Some(code), Some(returned)) = (q.code, q.state) else {
        let n = Notice::new(NoticeKind::SignInIncomplete).retry(login_url(&saved.next, false));
        return notice(&state, jar, n);
    };
    let login = match auth.complete(&saved.state, &returned, &code).await {
        Ok(l) => l,
        Err(e) => {
            warn!(error = %e, "completing login failed");
            let n = Notice::new(NoticeKind::SignInUnverified).retry(login_url(&saved.next, false));
            return notice(&state, jar, n);
        }
    };
    let rules = state.engine.rules();
    let Some(person) = rules.directory.by_identity(&login.identity, Purpose::SignIn).map(|a| a.id.clone()) else {
        info!(identity = %login.identity, "sign-in by an identity that is not a person");
        let n = Notice::new(NoticeKind::UnknownIdentity).detail(login.identity).retry(login_url(&saved.next, true));
        return notice(&state, jar, n);
    };

    // Remember the groups the provider reported now (none if it sent no
    // groups claim), replacing the previous sign-in's.
    let (provider, groups) = login.groups.clone().unwrap_or_else(|| {
        let provider = login.identity.rsplit_once('#').map_or(login.identity.as_str(), |(p, _)| p).to_owned();
        (provider, BTreeSet::new())
    });
    let snapshot = IdpSnapshot { provider, groups, at: now };
    if let Err(e) = state.engine.store().save_idp_snapshot(&person, &snapshot).await {
        warn!(error = %e, "saving sign-in groups failed");
    }

    let data = SessionData {
        person: person.to_string(),
        identity: login.identity,
        auth_time: login.auth_time.map(Timestamp::as_second),
        issued: now.as_second(),
        csrf: random_token(),
    };
    let Ok(value) = serde_json::to_string(&data) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
    };
    let jar = jar.add(cookie(SESSION_COOKIE, value, state.settings.secure_cookies));
    if current_session(&state, &jar, now).await.is_none() {
        info!(%person, "sign-in by a person who is suspended or holds no role");
        let n = Notice::new(NoticeKind::NoRole).retry(login_url(&saved.next, true));
        return notice(&state, jar.remove(removal(SESSION_COOKIE)), n);
    }
    info!(%person, "signed in");
    (jar, Redirect::to(&safe_next(Some(&saved.next)))).into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct CsrfForm {
    csrf: String,
}

pub(super) async fn logout(
    State(state): State<AppState>,
    jar: PrivateCookieJar,
    Form(form): Form<CsrfForm>,
) -> Response {
    match current_session(&state, &jar, Timestamp::now()).await {
        Some(s) if !same(&form.csrf, &s.data.csrf) => {
            let n = Notice::new(NoticeKind::SignOutRefused);
            notice(&state, jar, n)
        }
        _ => {
            let n = Notice::new(NoticeKind::SignedOut).retry(login_url("/", false));
            notice(&state, jar.remove(removal(SESSION_COOKIE)), n)
        }
    }
}
