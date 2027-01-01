//! Authentication sessions, single-use objects and login failures.

use super::ExecutionStatus;

messages! {
    65597 AuthenticationSessionEntity {
        1 client_uuid "clientUUID": Option<String>,
        2 auth_user_id "authUserId": Option<String>,
        3 timestamp "timestamp": i32,
        4 redirect_uri "redirectUri": Option<String>,
        5 action "action": Option<String>,
        6 client_scopes "clientScopes": Vec<String>,
        7 execution_status "executionStatus": Vec<(String, ExecutionStatus)>,
        8 protocol "protocol": Option<String>,
        9 client_notes "clientNotes": Vec<(String, String)>,
        10 required_actions "requiredActions": Vec<String>,
        11 user_session_notes "userSessionNotes": Vec<(String, String)>,
        12 auth_notes "authNotes": Vec<(String, String)>,
    }

    65598 LoginFailureEntity {
        1 realm_id "realmId": Option<String>,
        2 user_id "userId": Option<String>,
        3 failed_login_not_before "failedLoginNotBefore": i32,
        4 num_failures "numFailures": i32,
        5 num_temporary_lockouts "numTemporaryLockouts": i32,
        6 last_failure "lastFailure": i64,
        7 last_ip_failure "lastIPFailure": Option<String>,
    }

    65599 LoginFailureKey {
        1 realm_id "realmId": Option<String>,
        2 user_id "userId": Option<String>,
    }

    65600 RootAuthenticationSessionEntity {
        1 realm_id "realmId": Option<String>,
        2 id "id": Option<String>,
        3 timestamp "timestamp": i32,
        4 authentication_sessions "authenticationSessions": Vec<(String, AuthenticationSessionEntity)>,
    }

    65601 SingleUseObjectValueEntity {
        1 notes "notes": Vec<(String, String)>,
    }
}
