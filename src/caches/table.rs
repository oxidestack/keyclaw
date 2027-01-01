//! `JGROUPS_PING` on PostgreSQL, through the server's own connection pool (`KEYCLOAK_JDBC_PING2.getConnection` takes
//! them from the `JpaConnectionProviderFactory`'s datasource).

use std::fmt::Write as _;

use jgroups::protocols::discovery::ping_table::{
    PingConnection, PingRow, PingTable, SqlParam, TableError,
};
use jgroups::stack::BoxFuture;
use tokio_postgres::types::ToSql;

use crate::storage::postgres::{driver_message, pool};

pub(super) struct Postgres;

impl PingTable for Postgres {
    fn connection<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn PingConnection>, TableError>> {
        Box::pin(async {
            let taken = pool::get().await.ok_or("no PostgreSQL datasource");
            let client = taken
                .map_err(|e| TableError(e.into()))?
                .map_err(TableError)?;
            Ok(Box::new(Connection {
                client: Some(client),
                in_transaction: false,
            }) as Box<dyn PingConnection>)
        })
    }
}

struct Connection {
    /// Taken only when the connection drops.
    client: Option<pool::Connection>,
    in_transaction: bool,
}

/// A connection dropped inside its transaction (the channel stopped in the middle of a write) does not go back to the
/// pool, where the next request would continue that transaction: it is closed, and PostgreSQL rolls back.
impl Drop for Connection {
    fn drop(&mut self) {
        if self.in_transaction
            && let Some(client) = self.client.take()
        {
            drop(pool::Connection::take(client));
        }
    }
}

fn failed(e: tokio_postgres::Error) -> TableError {
    TableError(driver_message(&e))
}

/// JDBC's `?` as PostgreSQL's `$n`. The statements are `jdbc_ping`'s own: no `?` of theirs is inside a literal, and a
/// schema's name with one is not supported by JDBC either.
fn numbered(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len() + 8);
    for (i, part) in sql.split('?').enumerate() {
        if i > 0 {
            let _ = write!(out, "${i}");
        }
        out.push_str(part);
    }
    out
}

/// A parameter as the driver takes it.
fn value<'a>(param: &'a SqlParam<'_>) -> &'a (dyn ToSql + Sync) {
    match param {
        SqlParam::Text(text) => text,
        SqlParam::Bool(flag) => flag,
    }
}

impl Connection {
    fn client(&self) -> &pool::Connection {
        self.client.as_ref().expect("taken only by drop")
    }

    async fn transaction(&mut self, statement: &'static str, open: bool) -> Result<(), TableError> {
        // Set before the statement: one that fails or is cancelled leaves the connection in an unknown state.
        self.in_transaction = true;
        self.client()
            .batch_execute(statement)
            .await
            .map_err(failed)?;
        self.in_transaction = open;
        Ok(())
    }
}

impl PingConnection for Connection {
    fn execute<'a>(
        &'a mut self,
        sql: &'a str,
        params: &'a [SqlParam<'a>],
    ) -> BoxFuture<'a, Result<(), TableError>> {
        Box::pin(async move {
            let values: Vec<_> = params.iter().map(value).collect();
            let run = self.client().execute(numbered(sql).as_str(), &values).await;
            run.map(|_| ()).map_err(failed)
        })
    }

    fn query<'a>(
        &'a mut self,
        sql: &'a str,
        params: &'a [SqlParam<'a>],
    ) -> BoxFuture<'a, Result<Vec<PingRow>, TableError>> {
        Box::pin(async move {
            let values: Vec<_> = params.iter().map(value).collect();
            let rows = self.client().query(numbered(sql).as_str(), &values).await;
            Ok(rows
                .map_err(failed)?
                .iter()
                .map(|row| PingRow {
                    address: row.get(0),
                    name: row.get(1),
                    ip: row.get(2),
                    // `ResultSet.getBoolean`: NULL is false.
                    coord: row.get::<_, Option<bool>>(3).unwrap_or(false),
                })
                .collect())
        })
    }

    fn auto_commit(&self) -> bool {
        !self.in_transaction
    }

    fn begin<'a>(&'a mut self) -> BoxFuture<'a, Result<(), TableError>> {
        Box::pin(self.transaction("BEGIN", true))
    }

    fn commit<'a>(&'a mut self) -> BoxFuture<'a, Result<(), TableError>> {
        Box::pin(self.transaction("COMMIT", false))
    }

    fn rollback<'a>(&'a mut self) -> BoxFuture<'a, Result<(), TableError>> {
        Box::pin(self.transaction("ROLLBACK", false))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parameters_are_numbered() {
        assert_eq!(
            super::numbered("INSERT INTO t values (?, ?)"),
            "INSERT INTO t values ($1, $2)"
        );
        assert_eq!(super::numbered("SELECT 1"), "SELECT 1");
    }
}
