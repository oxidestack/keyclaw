//! Stack headroom of debug builds.

/// The future `start` builds, moved to the heap from a frame of its own.
///
/// Debug builds give every temporary of a poll function its own stack slot: awaiting `f(..)` inline keeps two or three
/// copies of `f`'s whole future in the caller's frame for each call site, and `Box::pin(f(..))` still builds the future
/// in the caller's frame before moving it. A request's chain of such frames outgrew a Tokio worker's 2 MiB stack on
/// `login-actions/required-action`; awaited through `boxed`, a call site costs the caller a closure of
/// references and a pointer.
pub fn boxed<F: std::future::Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}
