//! The web interface: static files embedded in the binary and served under `/ui`.
//!
//! No build step and no external requests. The files carry no data: everything the page
//! shows comes from authenticated calls to the REST door (`/v1/...`) made with the
//! visitor's own token, so serving the assets without authentication leaks nothing.
//! A strict Content-Security-Policy backs up the code's own rules (no inline script or
//! style, no framing, same-origin connections only).

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

const INDEX: &str = include_str!("ui/index.html");
const CSS: &str = include_str!("ui/app.css");
const JS: &str = include_str!("ui/app.js");
const FAVICON: &str = include_str!("ui/favicon.svg");

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn asset(body: &'static str, content_type: &'static str) -> Response {
    let mut r = (StatusCode::OK, body).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    r
}

pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        // The bare address of an instance used to answer an empty 404 (a white page in a browser). Temporary redirect, so a landing
        // page can take its place later without clients having cached it.
        .route(
            "/",
            get(|| async { axum::response::Redirect::temporary("/ui/") }),
        )
        .route(
            "/ui",
            get(|| async { axum::response::Redirect::permanent("/ui/") }),
        )
        .route(
            "/ui/",
            get(|| async { asset(INDEX, "text/html; charset=utf-8") }),
        )
        .route(
            "/ui/app.css",
            get(|| async { asset(CSS, "text/css; charset=utf-8") }),
        )
        .route(
            "/ui/app.js",
            get(|| async { asset(JS, "text/javascript; charset=utf-8") }),
        )
        .route(
            "/ui/favicon.svg",
            get(|| async { asset(FAVICON, "image/svg+xml") }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rules the CSP enforces must also hold for the shipped files.
    #[test]
    fn assets_follow_their_own_security_rules() {
        assert!(
            !INDEX.contains("<script>") && !INDEX.contains("onclick") && !INDEX.contains("style=")
        );
        assert!(INDEX.contains("<script src=\"/ui/app.js\">"));
        for (name, text) in [("index.html", INDEX), ("app.css", CSS), ("app.js", JS)] {
            for external in ["http://", "https://"] {
                for line in text.lines().filter(|l| l.contains(external)) {
                    // the only allowed absolute link is the docs reference in the settings page
                    assert!(
                        line.contains("handtrixx.github.io/rustyMind")
                            || line.trim_start().starts_with("//")
                            || line.trim_start().starts_with("/*")
                            || line.contains("w3.org"),
                        "{name}: external reference: {line}"
                    );
                }
            }
        }
        assert!(
            !JS.contains("innerHTML")
                && !JS.contains("outerHTML")
                && !JS.contains("insertAdjacentHTML")
                && !JS.contains("document.write")
                && !JS.contains("eval("),
            "app.js must never turn data into HTML"
        );
        assert!(
            !JS.contains("localStorage") && !JS.contains("document.cookie"),
            "the token lives in sessionStorage only"
        );
        assert!(!CSS.contains("@import") && !CSS.contains("url(http"));
    }

    #[test]
    fn csp_is_strict() {
        for must in [
            "default-src 'none'",
            "script-src 'self'",
            "frame-ancestors 'none'",
            "connect-src 'self'",
        ] {
            assert!(CSP.contains(must), "{must}");
        }
        assert!(
            !CSP.contains("unsafe-inline") && !CSP.contains("unsafe-eval") && !CSP.contains('*')
        );
    }
}
