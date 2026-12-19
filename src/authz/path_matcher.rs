//! `org.keycloak.common.util.PathMatcher`: the resource a request URI matches among resource URIs, with `*` wildcards
//! (`/a/*`), suffix patterns (`/*.html`) and `{param}` templates. `ResourceSetService.find` runs it for `matchingUri`
//! and the UMA grant for `permission_resource_matching_uri`.

const WILDCARD: char = '*';

/// Java's `String.split(regex)` on a single literal character: trailing empty strings removed, `""` gives `[""]`.
fn java_split(s: &str, sep: char) -> Vec<&str> {
    if s.is_empty() {
        return vec![""];
    }
    let mut parts: Vec<&str> = s.split(sep).collect();
    while parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.len() == 1 && parts[0].is_empty() {
        // Every part was empty (`"/"`, `"//"`): Java gives an empty array.
        return Vec::new();
    }
    parts
}

/// `PathMatcher.matches`: the entry whose path matches `target` best; `entries` are `(path, value)` in iteration order.
pub fn matches<'a, P>(entries: &'a [(String, P)], target: &str) -> Option<&'a P> {
    let mut pattern_count = 0usize;
    let mut brackets_pattern_count = 0usize;
    let mut matching_path: Option<&P> = None;
    let mut matching_any_path: Option<(&str, &P)> = None;
    let mut matching_any_suffix_path: Option<&P> = None;
    for (expected, entry) in entries {
        let expected = expected.as_str();
        let mut matching_uri: Option<String> = None;
        if exact_match(expected, target) {
            matching_uri = Some(expected.to_owned());
        }
        if expected.contains('{') {
            if let Some(template_uri) = build_uri_from_template(expected, target, false) {
                let length = java_split(expected, '/').len();
                let brackets_length = java_split(expected, '{').len();
                if exact_match(&template_uri, target)
                    && (pattern_count == 0
                        || length > pattern_count
                        || brackets_length < brackets_pattern_count)
                {
                    matching_uri = Some(template_uri);
                    pattern_count = length;
                    brackets_pattern_count = brackets_length;
                }
            }
        }
        let Some(matching_uri) = matching_uri else {
            continue;
        };
        let mut path = expected.to_owned();
        if let Some(i) = path.find("/*") {
            path.truncate(i);
        }
        if let Some(i) = path.find('{') {
            path.truncate(i);
        }
        if path.is_empty() {
            path = "/".into();
        }
        if matching_uri == target || path == target {
            if pattern_count == 0 {
                return Some(entry);
            }
            matching_path = Some(entry);
        }
        if expected.ends_with(WILDCARD) {
            match matching_any_path {
                None => matching_any_path = Some((expected, entry)),
                Some((p, _)) => {
                    if java_split(p, '/').len() < java_split(&matching_uri, '/').len() {
                        matching_any_path = Some((expected, entry));
                    }
                }
            }
        } else if let Some(i) = expected.find("*.") {
            if target.ends_with(&expected[i + 1..]) {
                matching_any_suffix_path = Some(entry);
            }
        }
    }
    matching_path
        .or(matching_any_suffix_path)
        .or(matching_any_path.map(|(_, e)| e))
}

fn exact_match(expected: &str, target: &str) -> bool {
    if target == expected {
        return true;
    }
    if expected.ends_with(WILDCARD) {
        let root = &expected[..expected.len() - 1];
        if target.starts_with(root) {
            return true;
        }
        // `rootPath.substring(0, rootPath.length() - 1)`: a bare `*` throws in Java; nothing matches here.
        return !root.is_empty() && target == &root[..root.len() - 1];
    }
    match expected.find("/*.") {
        Some(i) => target.ends_with(&expected[i + 2..]),
        None => false,
    }
}

/// `PathMatcher.buildUriFromTemplate`.
fn build_uri_from_template(template: &str, target: &str, only_first_param: bool) -> Option<String> {
    let mut uri: Vec<char> = template.chars().collect();
    let mut expected: &str = template;
    let target_chars: Vec<char> = target.chars().collect();
    let pattern_start = expected.chars().position(|c| c == '{');
    if expected.ends_with("/*") {
        expected = &expected[..expected.len() - 2];
    }
    let pattern_start = pattern_start?;
    if pattern_start >= target_chars.len() {
        return None;
    }
    if java_split(expected, '/').len() > java_split(target, '/').len() {
        return None;
    }
    let expected_chars: Vec<char> = expected.chars().collect();
    let prefix: Vec<char> = expected_chars[..pattern_start.min(expected_chars.len())].to_vec();
    let mut last = prefix.len();
    let target_params: String = target_chars[pattern_start..].iter().collect();
    let target_prefix: Vec<char> = (0..prefix.len())
        .map(|i| target_chars.get(i).copied().unwrap_or('\0'))
        .collect();
    if prefix != target_prefix {
        return None;
    }
    let mut matching: Vec<char> = prefix.clone();
    matching.resize(target_chars.len(), '\0');
    let mut param_index = 0usize;
    let mut last_pattern = 0usize;
    let index_of = |hay: &[char], needle: &[char], from: usize| -> Option<usize> {
        if needle.is_empty() {
            return Some(from.min(hay.len()));
        }
        (from..hay.len().saturating_sub(needle.len() - 1))
            .find(|&i| hay[i..i + needle.len()] == *needle)
    };
    let mut i = pattern_start;
    while i < expected_chars.len() {
        if last >= matching.len() {
            break;
        }
        let c = expected_chars[i];
        if c == '{' || c == '*' {
            let params = java_split(&target_params, '/');
            let upper = if c == '*' { params.len() } else { param_index };
            let mut k = param_index;
            while k <= upper {
                if k == params.len() {
                    break;
                }
                let value: Vec<char> = params[k].chars().collect();
                if last + value.len() > matching.len() {
                    return None;
                }
                for v in &value {
                    matching[last] = *v;
                    last += 1;
                }
                if c == '{' {
                    let open = index_of(&uri, &['{'], last_pattern)?;
                    let close = index_of(&uri, &['}'], last_pattern)?;
                    uri.splice(open..close + 1, value.iter().copied());
                }
                if value.last() == Some(&'}') {
                    last_pattern = index_of(&uri, &value, 0).map_or(0, |p| p + value.len());
                }
                if c == '*' && last < matching.len() {
                    matching[last] = '/';
                    last += 1;
                }
                k += 1;
            }
            if c == '{' {
                // `expectedUri.indexOf('}', i)`: -1 restarts the loop at 0 after `i++`.
                match expected_chars[i..].iter().position(|ch| *ch == '}') {
                    Some(p) => i += p,
                    None => i = usize::MAX,
                }
            }
            let last_close = expected_chars.iter().rposition(|ch| *ch == '}');
            if only_first_param && Some(i) == last_close {
                return Some(matching[..last].iter().collect());
            }
            if i == usize::MAX {
                i = 0;
                continue;
            }
        } else {
            if c == '/' {
                param_index += 1;
            }
            matching[last] = c;
            last += 1;
        }
        i += 1;
    }
    Some(uri.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The resources of upstream's `ResourceManagementWithAuthzClientTest.testFindMatchingUri` and its expectations.
    #[test]
    fn matching_uri_as_upstream_tests_it() {
        let uris = [
            "/*",
            "/resources/*",
            "/resources-a/*",
            "/resources-b/{pattern}",
            "/resources-c/{pattern}/*",
            "/resources/{pattern}/{pattern}/*",
            "/resources/{pattern}/sub-resources/{pattern}/*",
            "/rest/{version}/loader/loadTwo",
            "/rest/{version}/loader/load",
            "/rest/{version}/carts/{cartId}/cartactions/{actionId}",
            "/rest/v1/carts/{cartId}/cartactions/123",
            "/dummy/605dc7ff310256017a2ec84f",
            "/dummy/605dc7ff310256017a2ec84f/*",
        ];
        let entries: Vec<(String, &str)> = uris.iter().map(|u| (u.to_string(), *u)).collect();
        let m = |t: &str| matches(&entries, t).copied();
        assert_eq!(m("/test"), Some("/*"));
        assert_eq!(m("/resources-a/test"), Some("/resources-a/*"));
        assert_eq!(m("/resources"), Some("/resources/*"));
        assert_eq!(m("/resources/"), Some("/resources/*"));
        assert_eq!(m("/resources-b/a"), Some("/resources-b/{pattern}"));
        assert_eq!(m("/resources-c/a/b"), Some("/resources-c/{pattern}/*"));
        assert_eq!(
            m("/resources/a/b/c"),
            Some("/resources/{pattern}/{pattern}/*")
        );
        assert_eq!(
            m("/resources/a/sub-resources/c/d"),
            Some("/resources/{pattern}/sub-resources/{pattern}/*")
        );
        assert_eq!(
            m("/rest/v1/loader/load"),
            Some("/rest/{version}/loader/load")
        );
        assert_eq!(
            m("/rest/v2/carts/123/cartactions/123"),
            Some("/rest/{version}/carts/{cartId}/cartactions/{actionId}")
        );
        assert_eq!(
            m("/rest/v2/carts/{cartId}/cartactions/123"),
            Some("/rest/{version}/carts/{cartId}/cartactions/{actionId}")
        );
        assert_eq!(
            m("/rest/{version}/carts/123/cartactions/123"),
            Some("/rest/{version}/carts/{cartId}/cartactions/{actionId}")
        );
        assert_eq!(
            m("/rest/v1/carts/123/cartactions/123"),
            Some("/rest/v1/carts/{cartId}/cartactions/123")
        );
        assert_eq!(
            m("/rest/v1/carts/{cartId}/cartactions/123"),
            Some("/rest/v1/carts/{cartId}/cartactions/123")
        );
        assert_eq!(
            m("/rest/v1/carts/345/cartactions/123"),
            Some("/rest/v1/carts/{cartId}/cartactions/123")
        );
        assert_eq!(
            m("/rest/v2/carts/345/cartactions/123"),
            Some("/rest/{version}/carts/{cartId}/cartactions/{actionId}")
        );
        assert!(
            m("/dummy/605dc7ff310256017a2ec84f/nestedObject/605dc7fe310256017a2ec84c")
                .is_some_and(|u| u.starts_with("/dummy/605dc7ff310256017a2ec84f"))
        );
    }
}
