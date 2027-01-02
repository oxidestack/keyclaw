//! The query and fragment parameters of a redirect URI, read one way by everything that handles one: the check of a
//! requested redirect URI (`RedirectUtils.containsForbiddenOidcParameters`, [`crate::admin::redirect_uri`]) and the
//! answer built on it (`OIDCRedirectUriBuilder`, [`super::browser::redirect_with`]). Both follow Keycloak 26.8.4, which
//! keeps the names of an OpenID Connect answer to the server. A parameter's name is read decoded and without the `?`
//! and `#` it starts with (keycloak/keycloak#55777, not in a release yet).

use std::borrow::Cow;

/// `RedirectUtils.FORBIDDEN_OIDC_PARAMS`.
pub const RESPONSE_PARAMS: [&str; 13] = [
    "code",
    "id_token",
    "access_token",
    "token_type",
    "expires_in",
    "state",
    "iss",
    "error",
    "error_description",
    "session_state",
    "response",
    "kc_action",
    "kc_action_status",
];

/// A URI cut at its first `#`, and what precedes that at its first `?`, as `java.net.URI` cuts a hierarchical one. An
/// opaque URI (`app:cb?a=b`) is cut the same way: a browser and the application read a query there too.
#[derive(Debug, PartialEq, Eq)]
pub struct Parts<'a> {
    pub base: &'a str,
    pub query: Option<Cow<'a, str>>,
    pub fragment: Option<Cow<'a, str>>,
}

impl<'a> Parts<'a> {
    pub fn of(uri: &'a str) -> Parts<'a> {
        let (rest, fragment) = match uri.split_once('#') {
            Some((rest, fragment)) => (rest, Some(Cow::Borrowed(fragment))),
            None => (uri, None),
        };
        let (base, query) = match rest.split_once('?') {
            Some((base, query)) => (base, Some(Cow::Borrowed(query))),
            None => (rest, None),
        };
        Parts {
            base,
            query,
            fragment,
        }
    }

    /// The first parameter named as one of an OpenID Connect answer, letter case aside, and the part it stands in.
    pub fn response_param(&self) -> Option<(String, &'static str)> {
        let find = |params: &str| {
            params
                .split('&')
                .map(name)
                .find(|n| RESPONSE_PARAMS.contains(&n.to_lowercase().as_str()))
                .map(Cow::into_owned)
        };
        let query = self.query.as_deref().and_then(find);
        query.map(|n| (n, "query")).or_else(|| {
            let fragment = self.fragment.as_deref().and_then(find);
            fragment.map(|n| (n, "fragment"))
        })
    }

    /// Whether the query has a parameter of that name.
    pub fn query_has(&self, wanted: &str) -> bool {
        let query = self.query.as_deref().unwrap_or_default();
        query.split('&').any(|p| name(p) == wanted)
    }

    /// `removeQueryParamByDecodedName` and `removeFragmentParamByDecodedName` for each of `names`. A query left empty
    /// goes with its `?`.
    pub fn remove(&mut self, names: &[&str]) {
        self.query = self.query.take().and_then(|q| without(q, names));
        // `KeycloakUriBuilder` keeps an empty fragment it was given.
        if self.fragment.as_deref().is_some_and(|f| !f.is_empty()) {
            self.fragment = self.fragment.take().and_then(|f| without(f, names));
        }
    }
}

impl std::fmt::Display for Parts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.base)?;
        if let Some(query) = &self.query {
            write!(f, "?{query}")?;
        }
        if let Some(fragment) = &self.fragment {
            write!(f, "#{fragment}")?;
        }
        Ok(())
    }
}

/// The name of `param` (`name=value`): `URLDecoder.decode`d, then `UriUtils.stripLeadingQueryDelimiters`.
fn name(param: &str) -> Cow<'_, str> {
    let raw = param.split_once('=').map_or(param, |(name, _)| name);
    if !raw.contains(['%', '+']) {
        return Cow::Borrowed(raw.trim_start_matches(['?', '#']));
    }
    let decoded = crate::java::uri::decode(&raw.replace('+', " "));
    Cow::Owned(decoded.trim_start_matches(['?', '#']).to_owned())
}

/// `KeycloakUriBuilder.removeParams`: the parameters whose name is none of `names`, empty ones dropped; `None` when none
/// is left.
pub fn without<'a>(params: Cow<'a, str>, names: &[&str]) -> Option<Cow<'a, str>> {
    let keep = |p: &&str| !p.is_empty() && !names.contains(&name(p).as_ref());
    if params.split('&').all(|p| keep(&p)) {
        return Some(params);
    }
    let kept: Vec<&str> = params.split('&').filter(keep).collect();
    (!kept.is_empty()).then(|| Cow::Owned(kept.join("&")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn removed(uri: &str, names: &[&str]) -> String {
        let mut parts = Parts::of(uri);
        parts.remove(names);
        parts.to_string()
    }

    /// `KeycloakUriBuilderTest.testRemoveQueryParamByDecodedName` and `testRemoveFragmentParamByDecodedName`.
    #[test]
    fn parameters_are_removed_by_their_decoded_name() {
        for (uri, name, expected) in [
            (
                "http://localhost/path?state=val&other=keep",
                "state",
                "http://localhost/path?other=keep",
            ),
            (
                "http://localhost/path?st%61te=val&other=keep",
                "state",
                "http://localhost/path?other=keep",
            ),
            (
                "http://localhost/path?state=val",
                "state",
                "http://localhost/path",
            ),
            (
                "http://localhost/path?state=val",
                "other",
                "http://localhost/path?state=val",
            ),
            (
                "http://localhost/path??code=val&other=keep",
                "code",
                "http://localhost/path?other=keep",
            ),
            (
                "http://localhost/path?%3Fcode=val&other=keep",
                "code",
                "http://localhost/path?other=keep",
            ),
            (
                "http://localhost/path#state=val&other=keep",
                "state",
                "http://localhost/path#other=keep",
            ),
            (
                "http://localhost/path#st%61te=val&other=keep",
                "state",
                "http://localhost/path#other=keep",
            ),
            (
                "http://localhost/path#other=keep&%73%74%61%74%65=val",
                "state",
                "http://localhost/path#other=keep",
            ),
            (
                "http://localhost/path#state=val",
                "state",
                "http://localhost/path",
            ),
            (
                "http://localhost/path#state=val",
                "other",
                "http://localhost/path#state=val",
            ),
            (
                "http://localhost/path#?code=val&other=keep",
                "code",
                "http://localhost/path#other=keep",
            ),
            (
                "http://localhost/path?a=1&&b=2",
                "code",
                "http://localhost/path?a=1&b=2",
            ),
            (
                "http://localhost/path?State=val",
                "state",
                "http://localhost/path?State=val",
            ),
            ("app:cb?code=val#part", "code", "app:cb#part"),
        ] {
            assert_eq!(removed(uri, &[name]), expected, "{uri} without {name}");
        }
    }

    #[test]
    fn the_first_response_parameter_is_named_with_its_part() {
        let found = |uri: &str| Parts::of(uri).response_param();
        assert_eq!(
            found("https://a/b?x=1&CODE=2"),
            Some(("CODE".to_owned(), "query"))
        );
        assert_eq!(
            found("https://a/b?x=1#?iss"),
            Some(("iss".to_owned(), "fragment"))
        );
        assert_eq!(found("https://a/code=1?x=state#part"), None);
        for name in RESPONSE_PARAMS {
            assert!(found(&format!("https://a/b?{name}=1")).is_some(), "{name}");
        }
    }
}
