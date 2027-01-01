//! The events that tell other nodes to drop sessions and login failures.

messages! {
    65562 RealmRemovedSessionEvent {
        1 realm_id "realmId": Option<String>,
        2 event_key "eventKey": Option<String>,
        4 site_id "siteId": Option<String>,
        5 node_id "nodeId": Option<String>,
    }

    65563 RemoveAllUserLoginFailuresEvent {
        1 realm_id "realmId": Option<String>,
        2 event_key "eventKey": Option<String>,
        4 site_id "siteId": Option<String>,
        5 node_id "nodeId": Option<String>,
    }

    65564 RemoveUserSessionsEvent {
        1 realm_id "realmId": Option<String>,
        2 event_key "eventKey": Option<String>,
        4 site_id "siteId": Option<String>,
        5 node_id "nodeId": Option<String>,
    }
}
