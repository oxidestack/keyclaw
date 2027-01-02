//! A SAML client's keys from its metadata descriptor (`saml.useMetadataDescriptorUrl`, `saml.metadataDescriptorUrl`):
//! `SamlMetadataPublicKeyLoader` (`SamlAbstractMetadataPublicKeyLoader` with `forIdP` false) and the public key
//! storage it is cached in (`InfinispanPublicKeyStorageProvider.getFirstPublicKey` and `getKeys`).
//!
//! The loader fetches the descriptor (`HttpClientProvider.getString`), takes the first `EntityDescriptor` (the first
//! one of an `EntitiesDescriptor`) and its first `SPSSODescriptor`, and makes a key of every `KeyDescriptor` whose
//! `KeyInfo` holds an `X509Certificate`: the first `KeyName` is its kid (else the certificate's subject), `use`
//! `signing` or `encryption` its use (none: both). `cacheDuration` and `validUntil` (the entity's, else the SP
//! descriptor's) set the entry's expiration.
//!
//! The entry of a client lives under `<realm id>::client::<clientId>::keyuse::SIG` (upstream passes the clientId where
//! `getClientModelCacheKey` names the uuid, so the client invalidation events, which use the uuid, never drop it).
//! A lookup that misses reloads the keys at most every `minTimeBetweenRequests` (10 s); a listing reloads an expired
//! entry, or one without expiration after `maxCacheTime` (24 h). A load that fails is the `RuntimeException`
//! `Error when loading public keys: <cause>` of `reloadKeys`.

use std::collections::HashMap;
use std::sync::Mutex;

use super::signature::{Certificate, PublicKey};

/// `minTimeBetweenRequests` (seconds; `InfinispanPublicKeyStorageProviderFactory` default).
const MIN_TIME_BETWEEN_REQUESTS: i64 = 10;
/// `maxCacheTime` (seconds).
const MAX_CACHE_TIME: i64 = 24 * 60 * 60;
/// `KEYS_CACHE_MAX_IDLE_SECONDS`, in milliseconds.
const MAX_IDLE_MILLIS: i64 = 3600 * 1000;

const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

/// `KeyUse`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Use {
    Sig,
    Enc,
}

/// A `KeyWrapper` the loader made.
#[derive(Clone)]
pub struct MetadataKey {
    pub kid: String,
    /// `None`: valid for both uses.
    pub usage: Option<Use>,
    pub certificate: Certificate,
}

impl MetadataKey {
    /// `SamlMetadataKeyLocator.isSameUse && isValidCertificate`.
    pub fn usable(&self, wanted: Use, now_millis: i64) -> bool {
        self.usage.is_none_or(|u| u == wanted) && self.certificate.valid_at(now_millis)
    }

    pub fn key(&self) -> &PublicKey {
        &self.certificate.key
    }
}

/// `PublicKeysWrapper`.
#[derive(Clone)]
pub struct Loaded {
    pub keys: Vec<MetadataKey>,
    /// Epoch milliseconds.
    pub expiration: Option<i64>,
}

#[derive(Clone)]
struct Entry {
    /// Seconds.
    last_request: i64,
    loaded: Loaded,
    /// When the cache last served the entry (the caches' clock, ms).
    used: i64,
}

static KEYS: Mutex<Option<HashMap<String, Entry>>> = Mutex::new(None);

/// `PublicKeyStorageUtils.getClientModelCacheKey(realmId, clientId)` as `createKeyLocatorForClient` calls it.
pub fn model_key(realm_id: &str, client_id: &str) -> String {
    format!("{realm_id}::client::{client_id}::keyuse::SIG")
}

fn cached(model: &str) -> Option<Entry> {
    let now = crate::clock::cache_time_millis();
    let mut keys = KEYS.lock().unwrap();
    let keys = keys.get_or_insert_with(HashMap::new);
    // An entry with an expiration is put with that epoch value as its lifespan (`keys.put(modelKey, entry,
    // expirationTime, MILLISECONDS)`), so only max idle drops it; `isExpired` reads the expiration.
    if keys
        .get(model)
        .is_some_and(|e| e.used + MAX_IDLE_MILLIS <= now)
    {
        keys.remove(model);
        return None;
    }
    let entry = keys.get_mut(model)?;
    entry.used = now;
    Some(entry.clone())
}

/// The live entries' model keys (the metadata keys share the `keys` cache with [`crate::oidc::key_storage`], whose
/// `testing/cache/keys` listings include them), gone ones dropped.
pub fn model_keys() -> Vec<String> {
    let now = crate::clock::cache_time_millis();
    let mut keys = KEYS.lock().unwrap();
    let Some(keys) = keys.as_mut() else {
        return Vec::new();
    };
    keys.retain(|_, e| e.used + MAX_IDLE_MILLIS > now);
    keys.keys().cloned().collect()
}

/// `keysCache.containsKey(model)`, moving the entry's last use to now.
pub fn contains(model: &str) -> bool {
    cached(model).is_some()
}

/// `keysCache.clear()`.
pub fn clear() {
    *KEYS.lock().unwrap() = None;
}

/// `keysCache.remove(model)`.
pub fn remove(model: &str) {
    if let Some(keys) = KEYS.lock().unwrap().as_mut() {
        keys.remove(model);
    }
}

/// `isExpired`: no entry, or past its expiration (compared in seconds).
fn is_expired(entry: Option<&Entry>, now: i64) -> bool {
    match entry {
        None => true,
        Some(e) => e.loaded.expiration.is_some_and(|x| now > x / 1000),
    }
}

/// `reloadKeys(modelKey, entry, currentTime, loader)`: `Ok(None)` when the last request is too recent.
fn reload(
    model: &str,
    entry: Option<&Entry>,
    now: i64,
    loader: &dyn Fn() -> Result<Loaded, String>,
) -> Result<Option<Entry>, String> {
    if entry.is_some_and(|e| now <= e.last_request + MIN_TIME_BETWEEN_REQUESTS) {
        crate::logging::request_record(
            crate::logging::Level::Warn,
            "org.keycloak.keys.infinispan.InfinispanPublicKeyStorageProvider",
            &format!(
                "Won't load the keys for model '{model}'. Last request time was {}",
                entry.map_or(0, |e| e.last_request)
            ),
        );
        return Ok(None);
    }
    let loaded = loader().map_err(|cause| format!("Error when loading public keys: {cause}"))?;
    let entry = Entry {
        last_request: now,
        loaded,
        used: crate::clock::cache_time_millis(),
    };
    KEYS.lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(model.to_owned(), entry.clone());
    Ok(Some(entry))
}

/// `reloadKeys(modelKey, loader)` over the descriptor at `url`: whether a new entry was loaded (not when the last request
/// is too recent).
pub fn reload_keys(model: &str, url: &str, for_idp: bool) -> Result<bool, String> {
    let entry = cached(model);
    let loader = || load(url, for_idp);
    Ok(reload(model, entry.as_ref(), crate::clock::current_time(), &loader)?.is_some())
}

/// `getFirstPublicKey(modelKey, predicate, loader)`.
pub fn first_key(
    model: &str,
    predicate: &dyn Fn(&MetadataKey) -> bool,
    loader: &dyn Fn() -> Result<Loaded, String>,
) -> Result<Option<MetadataKey>, String> {
    let entry = cached(model);
    let now = crate::clock::current_time();
    if !is_expired(entry.as_ref(), now)
        && let Some(found) = entry
            .as_ref()
            .and_then(|e| e.loaded.keys.iter().find(|k| predicate(k)))
    {
        return Ok(Some(found.clone()));
    }
    let reloaded = reload(model, entry.as_ref(), now, loader)?;
    Ok(reloaded.and_then(|e| e.loaded.keys.into_iter().find(|k| predicate(k))))
}

/// `getKeys(modelKey, loader)`.
pub fn keys(
    model: &str,
    loader: &dyn Fn() -> Result<Loaded, String>,
) -> Result<Vec<MetadataKey>, String> {
    let mut entry = cached(model);
    let now = crate::clock::current_time();
    let no_expiration = entry.as_ref().is_none_or(|e| e.loaded.expiration.is_none());
    if is_expired(entry.as_ref(), now)
        || (no_expiration
            && entry
                .as_ref()
                .is_some_and(|e| now > e.last_request + MAX_CACHE_TIME))
    {
        if let Some(updated) = reload(model, entry.as_ref(), now, loader)? {
            entry = Some(updated);
        }
    }
    Ok(entry.map(|e| e.loaded.keys).unwrap_or_default())
}

/// `SamlMetadataPublicKeyLoader.loadKeys`: `Err` is the `toString()` of the exception it throws.
pub fn load(url: &str, for_idp: bool) -> Result<Loaded, String> {
    let body = crate::outgoing::blocking(|| crate::outgoing::get_string(url)).map_err(|trace| {
        trace
            .split("\nCaused by: ")
            .next()
            .unwrap_or_default()
            .to_owned()
    })?;
    parse(&body, crate::clock::current_time_millis(), for_idp)
}

/// `PublicKeyStorageUtils.getIdpModelCacheKey`.
pub fn idp_model_key(realm_id: &str, internal_id: &str) -> String {
    format!("{realm_id}::idp::{internal_id}")
}

/// `loadKeys` over a fetched descriptor.
pub fn parse(descriptor: &str, now_millis: i64, for_idp: bool) -> Result<Loaded, String> {
    let descriptor = descriptor.strip_prefix('\u{feff}').unwrap_or(descriptor);
    let doc = roxmltree::Document::parse(descriptor)
        .map_err(|e| format!("org.keycloak.saml.common.exceptions.ParsingException: {e}"))?;
    let is = |n: &roxmltree::Node, ns: &str, name: &str| {
        n.is_element() && n.tag_name().name() == name && n.tag_name().namespace() == Some(ns)
    };
    let root = doc.root_element();
    let entity = if is(&root, MD, "EntitiesDescriptor") {
        root.children().find(|c| is(c, MD, "EntityDescriptor"))
    } else if is(&root, MD, "EntityDescriptor") {
        Some(root)
    } else {
        None
    }
    .ok_or_else(|| {
        format!(
            "java.lang.ClassCastException: the descriptor's {} is not an EntityDescriptor",
            root.tag_name().name()
        )
    })?;
    let mut expiration = expiration_of(&entity, now_millis);
    let role = if for_idp {
        "IDPSSODescriptor"
    } else {
        "SPSSODescriptor"
    };
    // `locateSSODescriptorType`: the last descriptor of the role wins.
    let sp = entity.children().rfind(|c| is(c, MD, role));
    let mut keys = Vec::new();
    if let Some(sp) = sp {
        if expiration.is_none() {
            expiration = expiration_of(&sp, now_millis);
        }
        for descriptor in sp.children().filter(|c| is(c, MD, "KeyDescriptor")) {
            let Some(info) = descriptor.children().find(|c| is(c, DS, "KeyInfo")) else {
                continue;
            };
            let usage = match descriptor.attribute("use") {
                Some("signing") => Some(Use::Sig),
                Some("encryption") => Some(Use::Enc),
                _ => None,
            };
            let mut kid = None;
            let mut certificate = None;
            for xs in info.children().filter(roxmltree::Node::is_element) {
                if kid.is_none() && is(&xs, DS, "KeyName") {
                    kid = Some(xs.text().unwrap_or_default().trim().to_owned());
                } else if certificate.is_none() && is(&xs, DS, "X509Data") {
                    // Only the first X509Certificate is the signer; the rest are its chain.
                    certificate = xs
                        .children()
                        .find(|c| is(c, DS, "X509Certificate"))
                        .map(|c| c.text().unwrap_or_default().to_owned());
                }
                if kid.is_some() && certificate.is_some() {
                    break;
                }
            }
            // A certificate the KeyInfo cannot give is a `MarshalException`, skipped.
            let Some(certificate) = certificate.and_then(|c| Certificate::from_base64(&c).ok())
            else {
                continue;
            };
            let kid = kid.unwrap_or_else(|| certificate.subject_rfc2253());
            keys.push(MetadataKey {
                kid,
                usage,
                certificate,
            });
        }
    }
    Ok(Loaded { keys, expiration })
}

/// `getExpirationTime(validUntil, cacheDuration)`: now plus the cache duration, capped by `validUntil`.
fn expiration_of(n: &roxmltree::Node, now_millis: i64) -> Option<i64> {
    let mut exp = n
        .attribute("cacheDuration")
        .and_then(|d| duration_millis(d, now_millis))
        .map(|d| now_millis.saturating_add(d));
    if let Some(until) = n.attribute("validUntil").and_then(date_time_millis) {
        exp = Some(exp.map_or(until, |e| e.min(until)));
    }
    exp
}

/// `Duration.getTimeInMillis(new Date(now))` of an `xs:duration` (`[-]PnYnMnDTnHnMnS`): years and months as calendar
/// steps from `now`.
fn duration_millis(text: &str, now_millis: i64) -> Option<i64> {
    let text = text.trim();
    let (negative, rest) = match text.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, text),
    };
    let rest = rest.strip_prefix('P')?;
    let (date, time) = rest.split_once('T').unwrap_or((rest, ""));
    let (mut months, mut millis) = (0i64, 0f64);
    let mut number = String::new();
    for c in date.chars() {
        match c {
            '0'..='9' => number.push(c),
            'Y' => months += 12 * i64::from(number.parse::<u32>().ok()?),
            'M' => months += i64::from(number.parse::<u32>().ok()?),
            'D' => millis += number.parse::<f64>().ok()? * 86_400_000.0,
            _ => return None,
        }
        if !c.is_ascii_digit() {
            number.clear();
        }
    }
    for c in time.chars() {
        match c {
            '0'..='9' | '.' => number.push(c),
            'H' => millis += number.parse::<f64>().ok()? * 3_600_000.0,
            'M' => millis += number.parse::<f64>().ok()? * 60_000.0,
            'S' => millis += number.parse::<f64>().ok()? * 1000.0,
            _ => return None,
        }
        if !(c.is_ascii_digit() || c == '.') {
            number.clear();
        }
    }
    if !number.is_empty() {
        return None;
    }
    let sign = if negative { -1 } else { 1 };
    let calendar = if months == 0 {
        0
    } else {
        add_months(now_millis, sign * months).saturating_sub(now_millis)
    };
    Some(calendar.saturating_add(sign * millis as i64))
}

/// `now` plus `months` calendar months (UTC), the day clamped to the month's length.
fn add_months(now_millis: i64, months: i64) -> i64 {
    let day_millis = 86_400_000;
    let days = now_millis.div_euclid(day_millis);
    let rest = now_millis.rem_euclid(day_millis);
    let (y, m, d) = civil(days);
    let total = y * 12 + (m - 1) + months;
    let (ny, nm) = (total.div_euclid(12), total.rem_euclid(12) + 1);
    let leap = (ny % 4 == 0 && ny % 100 != 0) || ny % 400 == 0;
    let len = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][(nm - 1) as usize];
    days_from_civil(ny, nm, d.min(len))
        .saturating_mul(day_millis)
        .saturating_add(rest)
}

/// Days since the epoch of a proleptic Gregorian date (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of a day since the epoch (`civil_from_days`).
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// An `xs:dateTime` (`YYYY-MM-DDThh:mm:ss[.fff][Z|(+|-)hh:mm]`; no zone is UTC) as epoch milliseconds.
fn date_time_millis(v: &str) -> Option<i64> {
    let (date, time) = v.trim().split_once('T')?;
    let mut d = date.splitn(3, '-');
    let (year, month, day): (i64, i64, i64) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let (clock, offset_minutes) = if let Some(c) = time.strip_suffix('Z') {
        (c, 0)
    } else if let Some(i) = time.rfind(['+', '-']).filter(|i| *i >= 8) {
        let (c, z) = time.split_at(i);
        let sign = if z.starts_with('-') { -1 } else { 1 };
        let (h, m) = z[1..].split_once(':')?;
        (
            c,
            sign * (i64::from(h.parse::<u32>().ok()?) * 60 + i64::from(m.parse::<u32>().ok()?)),
        )
    } else {
        (time, 0)
    };
    let mut t = clock.splitn(3, ':');
    let (h, m): (i64, i64) = (t.next()?.parse().ok()?, t.next()?.parse().ok()?);
    let s = t.next()?;
    let (sec, frac) = s.split_once('.').unwrap_or((s, ""));
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sec: i64 = sec.parse().ok()?;
    let millis: i64 = format!("{frac:0<3}").get(..3)?.parse().ok()?;
    if !(0..1_000_000).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=24).contains(&h)
        || !(0..=59).contains(&m)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(((days * 24 + h) * 60 + m - offset_minutes) * 60_000 + sec * 1000 + millis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_step_months_on_the_calendar() {
        // 2026-01-31 + P1M is 2026-02-28.
        let jan31 = date_time_millis("2026-01-31T00:00:00Z").unwrap();
        let feb28 = date_time_millis("2026-02-28T00:00:00Z").unwrap();
        assert_eq!(duration_millis("P1M", jan31), Some(feb28 - jan31));
        assert_eq!(duration_millis("PT1H30M", 0), Some(5_400_000));
        assert_eq!(duration_millis("P1DT0.5S", 0), Some(86_400_500));
        assert_eq!(duration_millis("PT", 0), Some(0));
        assert_eq!(duration_millis("1H", 0), None);
    }

    #[test]
    fn every_text_is_an_instant_a_duration_or_neither() {
        use crate::crypto::damaged;
        for valid in ["2026-01-31T00:00:00.123+01:00", "2026-01-31T00:00:00Z"] {
            for text in damaged::variants(valid) {
                let read = date_time_millis(&text);
                assert!(text.trim().is_ascii() || read.is_none(), "{text:?}");
            }
        }
        for valid in ["-P1Y2M3DT4H5M6.789S", "P1M", "PT1H"] {
            for text in damaged::variants(valid) {
                let read = duration_millis(&text, 1_767_225_600_000);
                assert!(text.trim().is_ascii() || read.is_none(), "{text:?}");
            }
        }
    }

    #[test]
    fn a_descriptor_without_an_sp_descriptor_has_no_keys() {
        let md = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"
            validUntil="2030-01-01T00:00:00Z" cacheDuration="PT1H"/>"#;
        let loaded = parse(md, 0, false).unwrap();
        assert!(loaded.keys.is_empty());
        assert_eq!(
            loaded.expiration,
            Some(
                date_time_millis("2030-01-01T00:00:00Z")
                    .unwrap()
                    .min(3_600_000)
            )
        );
    }
}
