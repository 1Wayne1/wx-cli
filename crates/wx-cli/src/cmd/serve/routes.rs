use std::sync::Arc;

use axum::middleware;
use axum::routing::get;
use axum::Router;

use super::auth;
use super::handlers;
use super::state::AppState;

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/v1/health", get(handlers::handler_health))
        .route("/api/v1/sessions", get(handlers::handler_sessions))
        .route("/api/v1/contacts", get(handlers::handler_contacts))
        .route("/api/v1/messages", get(handlers::handler_messages))
        .route("/api/v1/timeline", get(handlers::handler_timeline))
        .route("/api/v1/media", get(handlers::handler_media))
        .route("/api/v1/search", get(handlers::handler_search))
        .route("/api/v1/events", get(handlers::handler_sse))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::bearer_auth,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use lru::LruCache;
    use std::num::NonZeroUsize;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use tokio::sync::{broadcast, mpsc};
    use tokio_util::sync::CancellationToken;
    use tower::ServiceExt;

    #[tokio::test]
    async fn does_not_emit_wildcard_cors_header() {
        let tmp = tempfile::tempdir().unwrap();
        let db_root = tmp.path().join("db_storage");
        std::fs::create_dir_all(db_root.join("contact")).unwrap();
        std::fs::create_dir_all(db_root.join("session")).unwrap();
        let c = rusqlite::Connection::open(db_root.join("contact/contact.db")).unwrap();
        wx_db::test_ddl::create_test_contact_table(&c);
        drop(c);
        let s = rusqlite::Connection::open(db_root.join("session/session.db")).unwrap();
        wx_db::test_ddl::create_test_session_table(&s);
        drop(s);

        let db = wx_db::WechatDb::open_core(&db_root).unwrap();
        let resolver = wx_context::ContactResolver::build(&db).unwrap();
        let (broadcast_tx, _) = broadcast::channel(4);
        let (refresh_tx, _) = mpsc::channel(4);

        let state = Arc::new(AppState {
            db: Arc::new(std::sync::Mutex::new(db)),
            self_wxid: "wxid_self".into(),
            current_account: super::super::state::CurrentAccount {
                wxid: "wxid_self".into(),
                name: "Self".into(),
            },
            worker_id: "worker-test".into(),
            cli_version: "0.7.4".into(),
            resolver: Arc::new(resolver),
            visibility: Arc::new(wx_context::VisibilityIndex::empty()),
            broadcast_tx,
            auth_token: None,
            ready: AtomicBool::new(true),
            refresh_tx,
            shutdown: CancellationToken::new(),
            fts_conn: None,
            attach_dir: PathBuf::new(),
            media_db_dir: PathBuf::new(),
            file_dir: PathBuf::new(),
            video_dir: PathBuf::new(),
            hardlink_db_path: PathBuf::new(),
            hardlink_db_conn: Arc::new(std::sync::Mutex::new(None)),
            db_key: None,
            dat_decrypt: wx_media::DatDecryptOptions::default(),
            voice_cache: Arc::new(std::sync::Mutex::new(LruCache::new(
                NonZeroUsize::new(4).unwrap(),
            ))),
            image_xor_cache: Arc::new(std::sync::Mutex::new(LruCache::new(
                NonZeroUsize::new(4).unwrap(),
            ))),
            name2id_cache: Arc::new(std::sync::Mutex::new(None)),
            media_db_paths: Arc::new(std::sync::Mutex::new(None)),
        });

        let router = build_router(state);
        let req = Request::builder()
            .uri("/api/v1/health")
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
            "localhost API must not expose Access-Control-Allow-Origin: *"
        );
    }
}
