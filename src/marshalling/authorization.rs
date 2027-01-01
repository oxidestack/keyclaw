//! Authorization cache invalidation events and the predicates of its caches.

messages! {
    65546 PolicyUpdatedEvent {
        1 id "id": Option<String>,
        2 name "name": Option<String>,
        3 resources "resources": Vec<String>,
        4 resource_types "resourceTypes": Vec<String>,
        5 scopes "scopes": Vec<String>,
        6 server_id "serverId": Option<String>,
    }

    65547 PolicyRemovedEvent {
        1 id "id": Option<String>,
        2 name "name": Option<String>,
        3 resources "resources": Vec<String>,
        4 resource_types "resourceTypes": Vec<String>,
        5 scopes "scopes": Vec<String>,
        6 server_id "serverId": Option<String>,
    }

    65548 ResourceUpdatedEvent {
        1 id "id": Option<String>,
        2 name "name": Option<String>,
        3 owner "owner": Option<String>,
        4 server_id "serverId": Option<String>,
        5 r#type "type": Option<String>,
        6 uris "uris": Vec<String>,
        7 scopes "scopes": Vec<String>,
    }

    65549 ResourceRemovedEvent {
        1 id "id": Option<String>,
        2 name "name": Option<String>,
        3 owner "owner": Option<String>,
        4 server_id "serverId": Option<String>,
        5 r#type "type": Option<String>,
        6 uris "uris": Vec<String>,
        7 scopes "scopes": Vec<String>,
    }

    65550 ResourceServerUpdatedEvent {
        1 id "id": Option<String>,
    }

    65551 ResourceServerRemovedEvent {
        1 id "id": Option<String>,
    }

    65552 ScopeUpdatedEvent {
        1 id "id": Option<String>,
        2 name "name": Option<String>,
        3 server_id "serverId": Option<String>,
    }

    65553 ScopeRemovedEvent {
        1 id "id": Option<String>,
        2 name "name": Option<String>,
        3 server_id "serverId": Option<String>,
    }

    65559 InResourcePredicate {
        1 resource_id "resourceId": Option<String>,
    }

    65560 InResourceServerPredicate {
        1 server_id "serverId": Option<String>,
    }

    65561 InScopePredicate {
        1 scope_id "scopeId": Option<String>,
    }

    65613 PermissionTicketRemovedEvent {
        1 id "id": Option<String>,
        2 owner "owner": Option<String>,
        3 requester "requester": Option<String>,
        4 resource "resource": Option<String>,
        5 resource_name "resourceName": Option<String>,
        6 scope "scope": Option<String>,
        7 server_id "serverId": Option<String>,
    }

    65614 PermissionTicketUpdatedEvent {
        1 id "id": Option<String>,
        2 owner "owner": Option<String>,
        3 requester "requester": Option<String>,
        4 resource "resource": Option<String>,
        5 resource_name "resourceName": Option<String>,
        6 scope "scope": Option<String>,
        7 server_id "serverId": Option<String>,
    }
}
