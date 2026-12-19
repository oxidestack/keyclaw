//! The records of `JtaTransactionWrapper` (`org.keycloak.transaction.JtaTransactionWrapper`), the transaction each
//! `KeycloakSession` enlists: one when it begins, one at commit or rollback and one at its end, each naming the
//! session's `RequestContextHelper` context (`HTTP <method> <path>` inside a request, `Non-HTTP task` for a
//! `KeycloakModelUtils.runJobInTransaction` job). Upstream logs them at DEBUG; with TRACE enabled it logs the
//! "detailed" form at DEBUG instead (`Request context: ...` with the decoded form parameters, then the Narayana
//! transaction).
//!
//! Only the records are ported: keyclaw's stores have their own transactions. Where
//! upstream nests one job in another (`KeycloakApplication.bootstrap` inside the startup job), the inner transaction
//! suspends the outer and resumes it at its end, with the records that says. Narayana's `TransactionImple < ... >`
//! description of a transaction is JVM-library text: keyclaw names its own transaction instead
//! ([`Transaction::description`]), and leaves it out of the detailed form (`docs/divergences.md`).

use std::sync::atomic::{AtomicU64, Ordering};

use crate::logging::{self, Level};

const CATEGORY: &str = "org.keycloak.transaction.JtaTransactionWrapper";

/// `RequestContextHelper.getContextInfo` of the session a transaction belongs to.
pub enum Context<'a> {
    /// A `KeycloakSessionTask` run outside a request (`KeycloakSessionTask.useExistingSession` default name).
    Task,
    /// A request: its method and its raw path, printed decoded (`HttpRequest.getUri().getPath()`).
    Http { method: &'a str, path: &'a str },
}

impl Context<'_> {
    fn info(&self) -> String {
        match self {
            Context::Task => "Non-HTTP task".into(),
            Context::Http { method, path } => {
                format!("HTTP {method} {}", crate::realm::http::percent_decode(path))
            }
        }
    }
}

/// A begun `JtaTransactionWrapper`: [`begin`] logged its creation; [`Transaction::commit`] or
/// [`Transaction::rollback`] logs its outcome and its end.
pub struct Transaction<'a> {
    context: Context<'a>,
    thread: &'a str,
    id: u64,
    /// The description of the transaction this one suspended, resumed at its end.
    suspended: Option<String>,
}

/// The transactions begun in this process, numbering each one's [`Transaction::description`].
static BEGUN: AtomicU64 = AtomicU64::new(0);

/// `new JtaTransactionWrapper(session, tm)` on `thread` with no transaction bound to it: nothing is suspended
/// (`Was existing transaction suspended: false`) and nothing is resumed at the end.
pub fn begin<'a>(context: Context<'a>, thread: &'a str) -> Transaction<'a> {
    let transaction = Transaction {
        context,
        thread,
        id: BEGUN.fetch_add(1, Ordering::Relaxed) + 1,
        suspended: None,
    };
    transaction.log_message("new JtaTransactionWrapper. Was existing transaction suspended: false");
    transaction
}

impl<'a> Transaction<'a> {
    /// `new JtaTransactionWrapper(session, tm)` while this transaction is the thread's: `tm.suspend()` takes it off
    /// the thread, the new one begins, and its [`Transaction::commit`] or [`Transaction::rollback`] resumes this one
    /// after its end (`JtaTransactionWrapper.java:45-66`, `:164-175`). The suspended transaction must outlive the new
    /// one, which the borrow says.
    pub fn suspend_for(&self, context: Context<'a>) -> Transaction<'a> {
        let suspended = self.description();
        let message = format!(
            "new JtaTransactionWrapper. Was existing transaction suspended: true Suspended transaction: {suspended}. "
        );
        let transaction = Transaction {
            context,
            thread: self.thread,
            id: BEGUN.fetch_add(1, Ordering::Relaxed) + 1,
            suspended: Some(suspended),
        };
        transaction.log_message(&message);
        transaction
    }

    /// How a record names this transaction where upstream prints Narayana's `TransactionImple < ac, BasicAction:
    /// <uid> status: ActionStatus.RUNNING >`: its number among the process's transactions, and that it is active.
    pub fn description(&self) -> String {
        format!("Transaction #{} (active)", self.id)
    }

    /// `commit()`: `JtaTransactionWrapper  commit.` (two spaces, as upstream), then [`Transaction::end`].
    pub fn commit(self) {
        self.log_message("JtaTransactionWrapper  commit.");
        self.end();
    }

    /// `rollback()`: `JtaTransactionWrapper rollback.`, then [`Transaction::end`].
    pub fn rollback(self) {
        self.log_message("JtaTransactionWrapper rollback.");
        self.end();
    }

    /// `end()`: `JtaTransactionWrapper end.`, then the suspended transaction resumed, recorded without the request
    /// context (`logger.debugf`, not `logMessage`).
    fn end(self) {
        self.log_message("JtaTransactionWrapper end.");
        if let Some(suspended) = &self.suspended {
            debug(self.thread, || {
                format!("JtaTransactionWrapper resuming suspended user transaction: {suspended}")
            });
        }
    }

    /// `logMessage`: the detailed message when TRACE is enabled (still at DEBUG), else the short one; nothing below
    /// DEBUG.
    fn log_message(&self, base: &str) {
        if logging::enabled(Level::Trace, CATEGORY) {
            debug(self.thread, || {
                format!("{base} Request context: {}", self.context.info())
            });
        } else {
            debug(self.thread, || {
                format!("{base} Request Context: {}", self.context.info())
            });
        }
    }
}

fn debug(thread: &str, message: impl FnOnce() -> String) {
    logging::log_lazy(
        Level::Debug,
        CATEGORY,
        thread,
        u64::from(thread == "main"),
        message,
    );
}
