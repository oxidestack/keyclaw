//! The user and client session entities and what replaces them (`models.sessions.infinispan`).

use infinispan::protostream::types::Uuid;

use super::{State, Wrapped};

messages! {
    65555 SessionEntityWrapper {
        1 version "version": Option<Uuid>,
        2 entity_ps "entityPS": Option<Wrapped>,
        3 local_metadata "localMetadata": Vec<(String, String)>,
    }

    65558 SessionData {
        1 realm_id "realmId": Option<String>,
        2 last_session_refresh "lastSessionRefresh": i32,
    }

    65595 AuthenticatedClientSessionStore {
        1 authenticated_client_session_ids "authenticatedClientSessionIds": Vec<(String, Uuid)>,
    }

    65596 AuthenticatedClientSessionEntity {
        1 realm_id "realmId": Option<String>,
        2 auth_method "authMethod": Option<String>,
        3 redirect_uri "redirectUri": Option<String>,
        4 timestamp "timestamp": i32,
        5 action "action": Option<String>,
        6 notes "notes": Vec<(String, String)>,
        8 user_session_id "userSessionId": Option<String>,
        9 client_id "clientId": Option<String>,
        10 user_id "userId": Option<String>,
    }

    65602 UserSessionEntity {
        1 realm_id "realmId": Option<String>,
        2 id "id": Option<String>,
        3 user "user": Option<String>,
        4 login_username "loginUsername": Option<String>,
        5 ip_address "ipAddress": Option<String>,
        6 auth_method "authMethod": Option<String>,
        7 remember_me "rememberMe": bool,
        8 started "started": i32,
        9 last_session_refresh "lastSessionRefresh": i32,
        10 notes "notes": Vec<(String, String)>,
        12 state "state": Option<State>,
        13 broker_session_id "brokerSessionId": Option<String>,
        14 broker_user_id "brokerUserId": Option<String>,
        15 client_sessions "clientSessions": Vec<String>,
    }

    65605 RemoteUserSessionEntity {
        1 user_session_id "userSessionId": Option<String>,
        2 auth_method "authMethod": Option<String>,
        3 broker_session_id "brokerSessionId": Option<String>,
        4 broker_user_id "brokerUserId": Option<String>,
        5 ip_address "ipAddress": Option<String>,
        6 last_session_refresh "lastSessionRefresh": i32,
        7 login_username "loginUsername": Option<String>,
        8 notes "notes": Vec<(String, String)>,
        9 realm_id "realmId": Option<String>,
        10 remember_me "rememberMe": bool,
        11 started "started": i32,
        12 state "state": Option<State>,
        13 user_id "userId": Option<String>,
    }

    65606 ClientSessionKey {
        1 user_session_id "userSessionId": Option<String>,
        2 client_id "clientId": Option<String>,
    }

    65607 RemoteAuthenticatedClientSessionEntity {
        1 client_id "clientId": Option<String>,
        2 user_id "userId": Option<String>,
        3 user_session_id "userSessionId": Option<String>,
        4 realm_id "realmId": Option<String>,
        5 notes "notes": Vec<(String, String)>,
        6 action "action": Option<String>,
        7 protocol "protocol": Option<String>,
        8 redirect_uri "redirectUri": Option<String>,
        9 timestamp "timestamp": i32,
        10 started "started": i32,
    }

    65616 EmbeddedClientSessionKey {
        1 user_session_id "userSessionId": Option<String>,
        2 client_id "clientId": Option<String>,
    }

    65656 ReplaceFunction {
        1 expected_version "expectedVersion": Option<Uuid>,
        2 new_value "newValue": Option<SessionEntityWrapper>,
    }
}
