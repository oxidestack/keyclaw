//! The predicates, mappers, collectors and consumers a node ships to the owners of the session caches. Their
//! behaviour belongs to the cache container; these are the messages.

messages! {
    65565 SessionPredicate {
        1 realm_id "realmId": Option<String>,
    }

    65566 SessionWrapperPredicate {
        1 realm_id "realmId": Option<String>,
    }

    65567 UserSessionPredicate {
        1 user_id "userId": Option<String>,
        2 broker_session_id "brokerSessionId": Option<String>,
        3 broker_user_id "brokerUserId": Option<String>,
        4 realm "realm": Option<String>,
        5 client "client": Option<String>,
    }

    65608 AuthClientSessionSetMapper {}

    65609 CollectionToStreamMapper {}

    65610 GroupAndCountCollectorSupplier {}

    65611 MapEntryToKeyMapper {}

    65612 SessionUnwrapMapper {}

    65617 ClientSessionFilterByUser {
        1 realm_id "realmId": Option<String>,
        2 user_id "userId": Option<String>,
    }

    65618 RemoveKeyConsumer {}

    65619 ValueIdentityBiFunction {}

    65620 LoginFailuresLifespanUpdate {
        1 max_delta_time_millis "maxDeltaTimeMillis": i64,
        2 max_temporary_lockouts "maxTemporaryLockouts": i32,
        3 permanent_lockout "permanentLockout": bool,
    }
}
