//! The model types: the two enums of the entities and the user storage provider a cluster event carries.

enumeration! {
    /// `UserSessionModel.State`.
    65536 State "State" {
        0 LoggedIn "LOGGED_IN",
        1 LoggingOut "LOGGING_OUT",
        2 LoggedOut "LOGGED_OUT",
        3 LoggedOutUnconfirmed "LOGGED_OUT_UNCONFIRMED",
    }
}

enumeration! {
    /// `CommonClientSessionModel.ExecutionStatus`.
    65537 ExecutionStatus "ExecutionStatus" {
        0 Failed "FAILED",
        1 Success "SUCCESS",
        2 SetupRequired "SETUP_REQUIRED",
        3 Attempted "ATTEMPTED",
        4 Skipped "SKIPPED",
        5 Challenged "CHALLENGED",
        6 EvaluatedTrue "EVALUATED_TRUE",
        7 EvaluatedFalse "EVALUATED_FALSE",
    }
}

messages! {
    65538 MultiMapEntry {
        1 key "key": Option<String>,
        2 value "value": Vec<String>,
    }

    65539 UserStorageProviderModel {
        1 id "id": Option<String>,
        2 name "name": Option<String>,
        3 provider_id "providerId": Option<String>,
        4 provider_type "providerType": Option<String>,
        5 parent_id "parentId": Option<String>,
        6 sub_type "subType": Option<String>,
        7 config_proto "configProto": Vec<MultiMapEntry>,
    }

    65540 UserStorageProviderClusterEvent {
        1 removed "removed": bool,
        2 realm_id "realmId": Option<String>,
        3 storage_provider "storageProvider": Option<UserStorageProviderModel>,
    }
}
