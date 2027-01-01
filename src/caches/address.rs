//! The node's address: the next value of `SERVER_CONFIG`'s `JGROUPS_ADDRESS_SEQUENCE`, entered in `JGROUPS_PING` before
//! the channel starts (`JGroupsConfigurator.prepareJGroupsAddress`). Members compare by address, so of nodes that start
//! at once the one with the lowest coordinates and the others see it in the table and wait for it.

use std::time::Duration;

use jgroups::protocols::discovery::ping_text::{address_from_string, address_to_string};
use jgroups::wire::address::Address;

use crate::storage::postgres::{driver_message, pool};

const SEQUENCE: &str = "JGROUPS_ADDRESS_SEQUENCE";

/// `Retry.call(.., 50, 10)`: two nodes that take the same value fail one of them, which tries again.
const ATTEMPTS: u32 = 50;
const PAUSE: Duration = Duration::from_millis(10);

/// The address of this start, its `(starting)` row written. `qualifier` is the schema's prefix of a table name.
pub(super) async fn prepare(qualifier: &str, cluster: &str) -> Result<Address, String> {
    let mut attempt = 1;
    loop {
        match take(qualifier, cluster).await {
            Ok(address) => return Ok(address),
            Err(e) if attempt == ATTEMPTS => return Err(e),
            Err(_) => attempt += 1,
        }
        tokio::time::sleep(PAUSE).await;
    }
}

/// One attempt. Each statement commits by itself: the sequence moves on even when the row cannot be written, as
/// `getNextSequence`'s own transaction makes it, so a retry makes progress.
async fn take(q: &str, cluster: &str) -> Result<Address, String> {
    let failed = |e: tokio_postgres::Error| driver_message(&e);
    let connection = pool::get()
        .await
        .ok_or("no PostgreSQL datasource for the cluster's discovery table")??;
    // `findHighestSequenceInTable`: a table that is ahead of the sequence (a restored database) moves it on.
    let highest = connection
        .query(
            &format!("SELECT address FROM {q}JGROUPS_PING WHERE cluster_name=$1"),
            &[&cluster],
        )
        .await
        .map_err(failed)?
        .iter()
        .filter_map(|row| sequential(row.get(0)))
        .fold(-1, i64::max);

    let stored = connection
        .query_opt(
            &format!("SELECT VALUE, VERSION FROM {q}SERVER_CONFIG WHERE SERVER_CONFIG_KEY=$1"),
            &[&SEQUENCE],
        )
        .await
        .map_err(failed)?;
    let (last, version) = match &stored {
        Some(row) => {
            let text: Option<&str> = row.get(0);
            (parse(text)?, Some(row.get::<_, i32>(1)))
        }
        None => (0, None),
    };
    let value = next(highest, last)?;
    let text = value.to_string();
    // The entity's `@Version`: of two nodes that read the same row one changes it, the other finds it changed. A new
    // row is stored at version 0 and replaced in the same transaction, which leaves it at version 1.
    let changed = match version {
        Some(version) => connection
            .execute(
                &format!(
                    "UPDATE {q}SERVER_CONFIG SET VALUE=$1, VERSION=VERSION+1 WHERE SERVER_CONFIG_KEY=$2 AND VERSION=$3"
                ),
                &[&text, &SEQUENCE, &version],
            )
            .await,
        None => connection
            .execute(
                &format!(
                    "INSERT INTO {q}SERVER_CONFIG (SERVER_CONFIG_KEY, VALUE, VERSION) VALUES ($1, $2, 1)"
                ),
                &[&SEQUENCE, &text],
            )
            .await,
    }
    .map_err(failed)?;
    if changed != 1 {
        return Err(format!("{SEQUENCE} was changed by another node"));
    }

    let address = Address::uuid(0, value);
    connection
        .execute(
            &format!("INSERT INTO {q}JGROUPS_PING values ($1, $2, $3, $4, $5)"),
            &[
                &address_to_string(&address),
                &"(starting)",
                &cluster,
                &"127.0.0.1:0",
                &false,
            ],
        )
        .await
        .map_err(failed)?;
    Ok(Address::ExtendedUuid {
        most_sig_bits: 0,
        least_sig_bits: value,
        flags: 0,
        entries: Vec::new(),
    })
}

/// The sequence value of a row's address; `None` for an address of another kind, a random UUID among them.
fn sequential(address: &str) -> Option<i64> {
    match address_from_string(address)? {
        Address::Uuid {
            most_sig_bits: 0,
            least_sig_bits,
        } => Some(least_sig_bits),
        _ => None,
    }
}

fn parse(stored: Option<&str>) -> Result<i64, String> {
    stored
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("{SEQUENCE} is not a number: {stored:?}"))
}

fn next(highest: i64, last: i64) -> Result<i64, String> {
    highest
        .max(last)
        .checked_add(1)
        .ok_or_else(|| format!("{SEQUENCE} has no next value"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_next_value_follows_the_table_and_the_sequence() {
        assert_eq!(next(-1, 0), Ok(1));
        assert_eq!(next(3, 3), Ok(4));
        assert_eq!(next(9, 3), Ok(10));
        assert!(next(i64::MAX, 0).is_err());
        assert!(parse(None).is_err() && parse(Some("x")).is_err());
    }

    #[test]
    fn only_sequential_addresses_count() {
        let row = |text| sequential(text);
        assert_eq!(row("uuid://00000000-0000-0000-0000-00000000000b"), Some(11));
        assert_eq!(row("uuid://00000000-0000-0001-0000-00000000000b"), None);
        assert_eq!(row("ip://127.0.0.1:7800"), None);
        assert_eq!(row("?"), None);
    }
}
