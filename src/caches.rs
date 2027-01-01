//! Keycloak's embedded cache container (`model/infinispan`): so far the node's place in the cluster, without a cache.
//! [`channel`] starts and stops the JGroups channel, [`jdbc_ping`] is the discovery over the `JGROUPS_PING` table,
//! [`address`] the sequential node addresses and [`table`] the PostgreSQL side of both. [`mtls`] encrypts the channel
//! with the [`certificate`] the nodes share or with the operator's [`stores`].

mod address;
mod certificate;
pub mod channel;
pub mod jdbc_ping;
mod mtls;
mod stores;
mod table;

/// The node's logical name, one per process: what `Node name:` prints, what the view's members are called and what the
/// discovery row holds (`Util.generateLocalName`: the host's name and a random number).
pub(crate) fn node_name() -> &'static str {
    use rand::Rng;
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        let number = rand::thread_rng().gen_range(1..=65535);
        format!("{}-{number}", crate::realm::local_host_name())
    })
}
