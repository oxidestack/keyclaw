//! The invalidation events of the realm and user caches.

messages! {
    65574 AuthenticationSessionAuthNoteUpdateEvent {
        1 auth_session_id "authSessionId": Option<String>,
        2 tab_id "tabId": Option<String>,
        3 auth_notes_fragment "authNotesFragment": Vec<(String, String)>,
    }

    65575 ClientAddedEvent {
        1 id "id": Option<String>,
        2 realm_id "realmId": Option<String>,
    }

    65576 ClientUpdatedEvent {
        1 id "id": Option<String>,
        2 realm_id "realmId": Option<String>,
        3 client_id "clientId": Option<String>,
    }

    65577 ClientRemovedEvent {
        1 id "id": Option<String>,
        2 realm_id "realmId": Option<String>,
        3 client_id "clientId": Option<String>,
        4 client_roles "clientRoles": Vec<(String, String)>,
    }

    65578 ClientScopeAddedEvent {
        1 id "id": Option<String>,
        2 realm_id "realmId": Option<String>,
    }

    65579 ClientScopeRemovedEvent {
        1 id "id": Option<String>,
        2 realm_id "realmId": Option<String>,
    }

    65580 GroupAddedEvent {
        1 id "id": Option<String>,
        2 realm_id "realmId": Option<String>,
        3 parent_id "parentId": Option<String>,
    }

    65581 GroupMovedEvent {
        1 id "id": Option<String>,
        2 new_parent_id "newParentId": Option<String>,
        3 old_parent_id "oldParentId": Option<String>,
        4 realm_id "realmId": Option<String>,
    }

    65582 GroupRemovedEvent {
        1 id "id": Option<String>,
        2 realm_id "realmId": Option<String>,
        3 parent_id "parentId": Option<String>,
    }

    65583 GroupUpdatedEvent {
        1 id "id": Option<String>,
    }

    65584 RealmUpdatedEvent {
        1 id "id": Option<String>,
        2 realm_name "realmName": Option<String>,
    }

    65585 RealmRemovedEvent {
        1 id "id": Option<String>,
        2 realm_name "realmName": Option<String>,
    }

    65586 RoleAddedEvent {
        1 id "id": Option<String>,
        2 container_id "containerId": Option<String>,
        3 role_name "roleName": Option<String>,
    }

    65587 RoleUpdatedEvent {
        1 id "id": Option<String>,
        2 container_id "containerId": Option<String>,
        3 role_name "roleName": Option<String>,
    }

    65588 RoleRemovedEvent {
        1 id "id": Option<String>,
        2 container_id "containerId": Option<String>,
        3 role_name "roleName": Option<String>,
    }

    65589 UserCacheRealmInvalidationEvent {
        1 id "id": Option<String>,
    }

    65590 UserConsentsUpdatedEvent {
        1 id "id": Option<String>,
    }

    65591 UserFederationLinkRemovedEvent {
        1 id "id": Option<String>,
        2 realm_id "realmId": Option<String>,
        3 identity_provider_id "identityProviderId": Option<String>,
        4 social_user_id "socialUserId": Option<String>,
    }

    65592 UserFederationLinkUpdatedEvent {
        1 id "id": Option<String>,
    }

    65593 UserFullInvalidationEvent {
        1 id "id": Option<String>,
        2 username "username": Option<String>,
        3 email "email": Option<String>,
        4 realm_id "realmId": Option<String>,
        5 identity_federation_enabled "identityFederationEnabled": bool,
        6 federated_identities "federatedIdentities": Vec<(String, String)>,
    }

    65594 UserUpdatedEvent {
        1 id "id": Option<String>,
        2 username "username": Option<String>,
        3 email "email": Option<String>,
        4 realm_id "realmId": Option<String>,
    }

    65603 CacheKeyInvalidatedEvent {
        1 id "id": Option<String>,
    }
}
