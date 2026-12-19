//! `DeviceRepresentationProviderImpl.deviceRepresentation`: the device, browser (`<ua-parser family>/<version>`), OS
//! and OS version of the request's `User-Agent`, and `DeviceActivityManager.attachDevice`'s `KC_DEVICE_NOTE` made of
//! them. The parser is uap-java 1.6.1's (Keycloak's
//! `ua-parser.version`), with the `regexes.yaml` that jar bundles, copied verbatim from the oracle image.

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, OnceLock};

use lru::LruCache;

use uaparser::{Parser, UserAgentParser};

use crate::http1::Request;

/// `DeviceRepresentationProviderImpl.USER_AGENT_MAX_LENGTH`.
const USER_AGENT_MAX_LENGTH: usize = 512;

/// `ua_parser/regexes.yaml` from `com.github.ua-parser.uap-java-1.6.1.jar`.
const REGEXES: &[u8] = include_bytes!("regexes.yaml");

/// Java's `Pattern` classes (`\d`, `\w`, `\s`) are ASCII, hence no Unicode classes.
fn parser() -> &'static UserAgentParser {
    static PARSER: OnceLock<UserAgentParser> = OnceLock::new();
    PARSER.get_or_init(|| {
        UserAgentParser::builder()
            .with_unicode_support(false)
            .build_from_bytes(REGEXES)
            .expect("uap-java's regexes.yaml compiles")
    })
}

/// `DeviceRepresentationProviderFactoryImpl.DEFAULT_CACHE_SIZE`.
const CACHE_SIZE: usize = 2048;

/// Builds the parser, as the factory's static `UA_PARSER` is built when the class loads: the server calls it during
/// startup so no request pays for compiling the 1179 regexes.
pub fn warm() {
    parser();
}

/// The factory's `userAgent` local cache: parsed agents by `User-Agent` string, at most `CACHE_SIZE`.
fn cache() -> &'static Mutex<LruCache<String, Arc<Parsed>>> {
    static CACHE: OnceLock<Mutex<LruCache<String, Arc<Parsed>>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(LruCache::new(
            NonZeroUsize::new(CACHE_SIZE).expect("non-zero"),
        ))
    })
}

/// The cached part of a `Device`: everything the parser yields.
#[derive(Debug)]
struct Parsed {
    device: String,
    browser: String,
    os: String,
    os_version: Option<String>,
}

fn parse_cached(user_agent: &str) -> Arc<Parsed> {
    if let Some(hit) = cache().lock().unwrap().get(user_agent) {
        return hit.clone();
    }
    // Parsed outside the lock: a miss must not block other requests while the regexes run.
    let client = parser().parse(user_agent);
    let ua = &client.user_agent;
    let version = join_version([
        ua.major.as_deref(),
        ua.minor.as_deref(),
        ua.patch.as_deref(),
        None,
    ]);
    let os = &client.os;
    let parsed = Arc::new(Parsed {
        device: client.device.family.to_string(),
        // `setBrowser(family, version)`.
        browser: format!("{}/{}", ua.family, version.as_deref().unwrap_or("Unknown")),
        os: os.family.to_string(),
        os_version: join_version([
            os.major.as_deref(),
            os.minor.as_deref(),
            os.patch.as_deref(),
            os.patch_minor.as_deref(),
        ]),
    });
    cache()
        .lock()
        .unwrap()
        .put(user_agent.to_owned(), parsed.clone());
    parsed
}

/// `DeviceRepresentation.getBrowser()` for the request, or `None` when the provider returns no representation (no
/// `User-Agent`, or one longer than 512 characters).
pub fn browser(request: &Request) -> Option<String> {
    let user_agent = request.header("User-Agent")?;
    browser_of(user_agent)
}

fn browser_of(user_agent: &str) -> Option<String> {
    device_of(user_agent, None).map(|d| d.browser)
}

/// `DeviceRepresentation` as the provider fills it (`id`, `lastAccess`, `current` and `sessions` stay unset).
#[derive(Debug, PartialEq, Eq)]
pub struct Device {
    pub device: String,
    pub browser: String,
    pub os: String,
    /// The raw `osVersion`, `None` when `os.major` was null and nothing followed (`getOsVersion()` then says `Unknown`).
    pub os_version: Option<String>,
    pub ip_address: Option<String>,
    pub mobile: bool,
}

/// Java's `String v = major; if (minor != null) v += "." + minor; ...`: a null `major` concatenates as `null`.
fn join_version(parts: [Option<&str>; 4]) -> Option<String> {
    let mut version = parts[0].map(str::to_owned);
    for part in parts[1..].iter().flatten() {
        let head = version.as_deref().unwrap_or("null");
        version = Some(format!("{head}.{part}"));
    }
    version
}

/// `deviceRepresentation()` for a `User-Agent` value: `None` above 512 characters.
pub fn device_of(user_agent: &str, ip_address: Option<String>) -> Option<Device> {
    if user_agent.encode_utf16().count() > USER_AGENT_MAX_LENGTH {
        return None;
    }
    let parsed = parse_cached(user_agent);
    Some(Device {
        device: parsed.device.clone(),
        browser: parsed.browser.clone(),
        os: parsed.os.clone(),
        os_version: parsed.os_version.clone(),
        ip_address,
        mobile: user_agent.to_lowercase().contains("mobile"),
    })
}

impl Device {
    /// Jackson's `DeviceRepresentation` (non-null members, declaration order; `getOsVersion()` answers `Unknown` for a
    /// null) as `DeviceActivityManager.attachDevice` base64-encodes it.
    pub fn note(&self) -> String {
        use base64::Engine;
        let text = |v: &str| serde_json::Value::String(v.to_owned()).to_string();
        let mut json = String::from("{");
        if let Some(ip) = &self.ip_address {
            json.push_str(&format!("\"ipAddress\":{},", text(ip)));
        }
        json.push_str(&format!(
            "\"os\":{},\"osVersion\":{},\"browser\":{},\"device\":{},\"lastAccess\":0,\"mobile\":{}}}",
            text(&self.os),
            text(self.os_version.as_deref().unwrap_or("Unknown")),
            text(&self.browser),
            text(&self.device),
            self.mobile
        ));
        base64::engine::general_purpose::STANDARD.encode(json)
    }
}

/// The `KC_DEVICE_NOTE` value `DeviceActivityManager.attachDevice` sets for the request, `None` without a usable
/// `User-Agent`.
pub fn note(request: &Request) -> Option<String> {
    let user_agent = request.header("User-Agent")?;
    device_of(user_agent, request.remote_host()).map(|d| d.note())
}

/// `DeviceActivityManager.getCurrentDevice` for a stored note.
pub fn from_note(note: &str) -> Option<serde_json::Value> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(note.trim())
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::{browser_of, device_of, parse_cached};

    #[test]
    fn a_parsed_agent_is_served_from_the_cache() {
        let ua = "cache-probe/1.0 (X11; Linux x86_64) Firefox/125.0";
        let first = parse_cached(ua);
        assert!(std::sync::Arc::ptr_eq(&first, &parse_cached(ua)));
    }

    /// User-Agent strings recorded from the oracle's account REST `sessions/devices` (`account_device_note`):
    /// os, osVersion, device, browser, mobile.
    #[test]
    fn devices_as_the_oracle_computes_them() {
        for (ua, os, os_version, device, browser, mobile) in [
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                "Mac OS X",
                "10.15.7",
                "Mac",
                "Chrome/124.0.0",
                false,
            ),
            (
                "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
                "Ubuntu",
                "Unknown",
                "Other",
                "Firefox/125.0",
                false,
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
                "iOS",
                "17.4.1",
                "iPhone",
                "Mobile Safari/17.4",
                true,
            ),
            (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36",
                "Android",
                "14",
                "Pixel 8",
                "Chrome Mobile/124.0.6367",
                true,
            ),
            (
                "curl/8.7.1",
                "Other",
                "Unknown",
                "Other",
                "curl/8.7.1",
                false,
            ),
            (
                "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)",
                "Windows",
                "XP",
                "Other",
                "IE/6.0",
                false,
            ),
        ] {
            let d = device_of(ua, None).unwrap();
            assert_eq!(
                (
                    d.os.as_str(),
                    d.os_version.as_deref().unwrap_or("Unknown"),
                    d.device.as_str(),
                    d.browser.as_str(),
                    d.mobile
                ),
                (os, os_version, device, browser, mobile),
                "{ua}"
            );
        }
    }

    #[test]
    fn browsers() {
        for (ua, browser) in [
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) \
                 Version/17.4 Safari/605.1.15",
                "Safari/17.4",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) \
                 Version/17.4 Mobile/15E148 Safari/604.1",
                "Mobile Safari/17.4",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) \
                 Chrome/124.0.0.0 Safari/537.36",
                "Chrome/124.0.0",
            ),
            ("Safari", "Other/Unknown"),
            ("curl/8.7.1", "curl/8.7.1"),
        ] {
            assert_eq!(browser_of(ua).as_deref(), Some(browser), "{ua}");
        }
        assert_eq!(browser_of(&"a".repeat(513)), None);
    }
}
