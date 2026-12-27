//! Resource limits for the browser and requester routes on the direct listener.
use axum::{
    Router,
    extract::Request,
    http::StatusCode,
    middleware::{Next, from_fn},
    response::IntoResponse as _,
};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const PER_PEER: usize = 32;

pub(super) struct Connections {
    total: Arc<Semaphore>,
    peers: BTreeMap<IpAddr, Arc<Semaphore>>,
}

impl Connections {
    pub(super) fn new() -> Self {
        Self {
            total: Arc::new(Semaphore::new(256)),
            peers: BTreeMap::new(),
        }
    }

    pub(super) fn acquire(
        &mut self,
        peer: IpAddr,
    ) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let total = self.total.clone().try_acquire_owned().ok()?;
        // Only the accept loop inserts entries. Never retain addresses for
        // more peers than we can currently serve.
        self.peers
            .retain(|_, slots| slots.available_permits() != PER_PEER);
        let slots = self
            .peers
            .entry(peer)
            .or_insert_with(|| Arc::new(Semaphore::new(PER_PEER)));
        let local = slots.clone().try_acquire_owned().ok()?;
        Some((total, local))
    }
}

// Bound request handling through response headers. Waiting for a verdict
// happens in the response stream, outside this shorter upload deadline.
pub(super) fn request_deadline(app: Router, deadline: Duration) -> Router {
    app.layer(from_fn(move |request: Request, next: Next| async move {
        tokio::time::timeout(deadline, next.run(request))
            .await
            .unwrap_or_else(|_| StatusCode::REQUEST_TIMEOUT.into_response())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, Bytes},
        routing::{get, post},
    };
    use futures::stream;
    use tower::ServiceExt as _;

    #[test]
    fn a_busy_peer_leaves_room_for_other_browsers_and_releases_its_slots() {
        let mut limits = Connections::new();
        let first = "100.64.0.1".parse().unwrap();
        let second = "100.64.0.2".parse().unwrap();
        let held: Vec<_> = (0..PER_PEER)
            .map(|_| limits.acquire(first).unwrap())
            .collect();
        assert!(limits.acquire(first).is_none());
        assert!(limits.acquire(second).is_some());
        drop(held);
        assert!(limits.acquire(first).is_some());
    }

    fn stalled() -> Body {
        Body::from_stream(stream::pending::<std::io::Result<Bytes>>())
    }

    #[tokio::test]
    async fn slow_uploads_expire_but_streaming_replies_can_still_wait() {
        let routes = Router::new()
            .route("/upload", post(|_: Bytes| async { StatusCode::NO_CONTENT }))
            .route("/wait", get(|| async { stalled() }));
        let app = request_deadline(routes, Duration::from_millis(20));
        let upload = Request::post("/upload").body(stalled()).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(1), app.clone().oneshot(upload))
            .await
            .expect("an incomplete request body should time out")
            .unwrap();
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        let wait = Request::get("/wait").body(Body::empty()).unwrap();
        let reply = app.oneshot(wait).await.unwrap();
        assert_eq!(reply.status(), StatusCode::OK);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(40),
                axum::body::to_bytes(reply.into_body(), 128)
            )
            .await
            .is_err()
        );
    }
}
