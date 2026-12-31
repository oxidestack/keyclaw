//! Stack headroom of debug builds.

/// The future `start` builds, moved to the heap from a frame of its own, in debug builds only.
///
/// Debug builds give every temporary of a poll function its own stack slot: awaiting `f(..)` inline keeps two or three
/// copies of `f`'s whole future in the caller's frame for each call site, and `Box::pin(f(..))` still builds the future
/// in the caller's frame before moving it. Awaited through this, a call site costs the caller a closure of references
/// and a pointer.
///
/// Release builds overlap those slots, so there the future itself is returned: no allocation, no indirection. A call
/// site that must be boxed in release too (recursion, or a chain too deep for a release worker) uses
/// `main_plane::boxed` or one of its copies instead.
#[cfg(debug_assertions)]
pub fn debug_boxed<F: std::future::Future>(
    start: impl FnOnce() -> F,
) -> impl std::future::Future<Output = F::Output> {
    Box::pin(start())
}

/// See the debug build's `debug_boxed`: the bare future, at no cost.
#[cfg(not(debug_assertions))]
#[inline(always)]
pub fn debug_boxed<F: std::future::Future>(
    start: impl FnOnce() -> F,
) -> impl std::future::Future<Output = F::Output> {
    start()
}
