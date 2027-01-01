//! The cluster messages of the `work` cache: task locks, the event envelope and the cluster-wide events.

use super::Wrapped;

enumeration! {
    /// `WrapperClusterEvent.SiteFilter`.
    65544 SiteFilter "WrapperClusterEvent.SiteFilter" {
        0 All "ALL",
        1 Local "LOCAL",
        2 Remote "REMOTE",
    }
}

messages! {
    65541 LockEntry {
        1 node "node": Option<String>,
    }

    65542 LockEntryPredicate {
        1 removed_nodes_addresses "removedNodesAddresses": Vec<String>,
    }

    65543 WrapperClusterEvent {
        1 event_key "eventKey": Option<String>,
        2 sender_address "senderAddress": Option<String>,
        3 sender_site "senderSite": Option<String>,
        4 site_filter "siteFilter": Option<SiteFilter>,
        5 event_ps "eventPS": Vec<Wrapped>,
    }

    65545 PublicKeyStorageInvalidationEvent {
        1 id "id": Option<String>,
    }

    65604 ClearCacheEvent {}

    65615 ReloadCertificateFunction {}
}
