//! The predicates of the realm and user caches.

messages! {
    65568 GroupListPredicate {
        1 realm "realm": Option<String>,
    }

    65569 HasRolePredicate {
        1 role "role": Option<String>,
    }

    65570 InClientPredicate {
        1 client_id "clientId": Option<String>,
    }

    65571 InGroupPredicate {
        1 group "group": Option<String>,
    }

    65572 InIdentityProviderPredicate {
        1 id "id": Option<String>,
    }

    65573 InRealmPredicate {
        1 realm "realm": Option<String>,
    }
}
