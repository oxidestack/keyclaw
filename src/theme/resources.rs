//! HTTP answers of the theme layer:
//!
//! - `ThemeResource.getResource` (`GET /resources/{version}/{themeType}/{themeName}/{path}`,
//!   `upstream/keycloak/services/src/main/java/org/keycloak/services/resources/ThemeResource.java:91`): the
//!   resource through the theme chain with `MimeTypeUtil`'s content type and `CacheControlUtil`'s cache control; a
//!   wrong version (`rolling-updates:v2` is off), an unknown type or a missing resource is a bare 404.
//! - The authorization endpoint's error page for a request without exactly one `client_id`
//!   (`AuthorizationEndpointRequestParserProcessor.getClientId`): the `LOGIN_ERROR` event and the login theme's
//!   `error.ftl` (400), or, when the template fails, the error handler's 500.

use super::login_forms::{
    AttributeValue, ClientView, FormMessage, LoginForms, MessageType, Page, RealmView,
};
use super::messages::locale::LocaleInputs;
use super::{ThemeType, resources_version};
use crate::http1::{Request, Response};
use crate::oidc::login_actions::detached_info;
use crate::realm::http::{html_security_headers, percent_decode, security_headers};

/// Quarkus REST's `output-buffer-size`: a larger entity is streamed chunked.
const OUTPUT_BUFFER_SIZE: usize = 8191;

const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;

/// The answer for `/resources/{version}/{type}/{theme}/{path}`, or `None` for other paths.
pub fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/resources/")?;
    let mut parts = rest.splitn(4, '/');
    let (version, theme_type, theme_name) = (parts.next()?, parts.next()?, parts.next()?);
    let Some(path) = parts.next() else {
        return Some(localization_texts(request, version, theme_type, theme_name));
    };
    let head = match request.method.as_str() {
        "GET" => false,
        "HEAD" => true,
        _ => {
            return Some(
                Response::new(405)
                    .header("content-length", METHOD_NOT_ALLOWED.len().to_string())
                    .header("Content-Type", "application/json")
                    .body(METHOD_NOT_ALLOWED),
            );
        }
    };
    let (version, theme_type, theme_name, path) = (
        percent_decode(version),
        percent_decode(theme_type),
        percent_decode(theme_name),
        percent_decode(path),
    );
    let not_found = || {
        let r = security_headers(Response::new(404), None, false);
        if head {
            r
        } else {
            r.header("content-length", "0")
        }
    };
    let rolling = crate::realm::features::enabled_version("rolling-updates", 2);
    if version != resources_version() && !rolling {
        return Some(not_found());
    }
    let Some(theme_type) = ThemeType::parse(&theme_type) else {
        return Some(not_found());
    };
    let theme = super::theme(&theme_name, theme_type);
    let has_content_hash = theme.has_content_hash(&path);
    if rolling {
        // `Profile.Feature.ROLLING_UPDATES_V2`: a version that is not a five-character tag is a 404 (no open
        // redirect); another version than the server's is redirected to the server's, unless the resource has a
        // content hash.
        if version.len() != 5
            || !version
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        {
            return Some(not_found());
        }
        if version != resources_version() && !has_content_hash {
            // The raw path must be what `UriBuilder` builds from the decoded values: nothing needing no encoding is
            // encoded, or it is a 404 (no half-open redirect).
            let tail = format!(
                "/{}/{}/{}/{}",
                encode_path_segment(&version, false),
                encode_path_segment(&theme_type_name(request), false),
                encode_path_segment(&theme_name, false),
                encode_path_segment(&path, true)
            );
            let Some(raw) = request.path().strip_prefix("/resources") else {
                return Some(not_found());
            };
            if !raw.starts_with(&tail) || path.split('/').any(|s| s == "." || s == "..") {
                return Some(not_found());
            }
            let current = resources_version();
            let query = request
                .target
                .split_once('?')
                .map(|(_, q)| format!("?{q}"))
                .unwrap_or_default();
            let location = format!(
                "{}/resources/{}/{}/{}/{}{query}",
                crate::hostname::request_origin(request),
                current,
                encode_path_segment(&theme_type_name(request), false),
                encode_path_segment(&theme_name, false),
                encode_path_segment(&path, true)
            );
            let r = security_headers(
                Response::new(307)
                    .reason("Temporary Redirect")
                    .header("Location", location),
                None,
                false,
            );
            return Some(if head {
                r
            } else {
                r.header("content-length", "0")
            });
        }
        if has_content_hash && request.header("If-None-Match") == Some(resources_version().as_str())
        {
            let cache_control = match super::static_max_age() {
                Some(age) => format!("max-age={age}"),
                None => "no-cache".to_owned(),
            };
            return Some(security_headers(
                Response::new(304)
                    .reason("Not Modified")
                    .header("Cache-Control", cache_control)
                    .header("ETag", resources_version()),
                None,
                false,
            ));
        }
    }
    let content_type = content_type(&path);
    let encoding = super::cache_enabled()
        .then(|| gzip_accepted(request, content_type))
        .flatten();
    let body = match encoding {
        Some(_) => {
            gzip_encode_path_segment(theme_type, &theme_name, &path, || theme.resource(&path))
        }
        None => theme.resource(&path),
    };
    let Some(body) = body else {
        return Some(not_found());
    };
    let chunked = body.len() > OUTPUT_BUFFER_SIZE;
    let mut r = Response::new(200);
    if !head {
        r = if chunked {
            r.header("transfer-encoding", "chunked")
        } else {
            r.header("content-length", body.len().to_string())
        };
    }
    let cache_control = match super::static_max_age() {
        Some(age) => format!("max-age={age}"),
        None => "no-cache".to_owned(),
    };
    r = r.header("Cache-Control", cache_control);
    if let Some(encoding) = encoding {
        r = r.header("Content-Encoding", encoding);
    }
    r = r.header("Content-Type", content_type);
    if rolling && has_content_hash {
        // All items with a content hash receive an etag, so a not-modified response can follow.
        r = r.header("ETag", resources_version());
    }
    // `DefaultSecurityHeadersProvider` by the answer's media type: the REST set for JSON (`X-Frame-Options` added),
    // the HTML set for `text/html`, the generic set otherwise.
    r = match content_type {
        "application/json" => security_headers(r, None, true),
        "text/html" => {
            // The oracle sends `Content-Security-Policy` ahead of `Content-Type`.
            let mut r = html_security_headers(r, None);
            if let Some(ct) = r.headers.iter().position(|(n, _)| *n == "Content-Type") {
                let entry = r.headers.remove(ct);
                let at = r
                    .headers
                    .iter()
                    .rposition(|(n, _)| n.starts_with("Content-Security-Policy"))
                    .map_or(ct, |i| i + 1);
                r.headers.insert(at.max(ct), entry);
            }
            r
        }
        _ => security_headers(r, None, false),
    };
    if head {
        return Some(r);
    }
    Some(if chunked {
        r.body(chunk(&body))
    } else {
        r.body(body)
    })
}

/// The `{themeType}` of a `/resources/{version}/{themeType}/...` request path, still encoded.
fn theme_type_name(request: &Request) -> String {
    let rest = request.path().strip_prefix("/resources/").unwrap_or("");
    percent_decode(rest.split('/').nth(1).unwrap_or(""))
}

/// `UriBuilder`'s encoding of a path template value: everything but unreserved characters, sub-delimiters, `:` and `@`
/// (and `/`, when `slashes`) is `%XX` of its UTF-8 bytes, upper case.
fn encode_path_segment(value: &str, slashes: bool) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        let plain = b.is_ascii_alphanumeric()
            || b"-._~!$&'()*+,;=:@".contains(&b)
            || (slashes && b == b'/');
        if plain {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `ResourceEncodingHelper.getResourceEncodingProvider`: the `Accept-Encoding` entries in order (split on `,`,
/// trimmed, matched case-sensitively against the provider ids); the first entry that is no provider, or whose
/// provider excludes `content_type` (`GzipResourceEncodingProviderFactory`'s `excludedContentTypes` default
/// `image/png image/jpeg`), ends the search without encoding. `gzip` is the only provider.
fn gzip_accepted(request: &Request, content_type: &str) -> Option<&'static str> {
    let accept = request.header("Accept-Encoding")?;
    // Every entry either is `gzip` (the answer) or ends the search.
    let first = accept.split(',').next()?.trim();
    (first == "gzip" && !matches!(content_type, "image/png" | "image/jpeg")).then_some("gzip")
}

/// Whether the gzip cache holds the encoding of `path` of the theme (Keycloak: the `kc-gzip-cache/<version>/<type>/<theme>/
/// <path>.gz` file exists in the platform's tmp directory).
pub fn gzip_cached(theme_type: ThemeType, theme_name: &str, path: &str) -> bool {
    gzip_cache()
        .lock()
        .is_ok_and(|c| c.contains_key(&(theme_type, theme_name.to_owned(), path.to_owned())))
}

type GzipCache = std::sync::Mutex<std::collections::HashMap<(ThemeType, String, String), Vec<u8>>>;

fn gzip_cache() -> &'static GzipCache {
    static CACHE: std::sync::OnceLock<GzipCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(GzipCache::default)
}

/// `GzipResourceEncodingProvider.getEncodedStream`: the resource gzipped once (`GZIPOutputStream`, default level) and
/// kept for the server's lifetime under its type, theme and path, as the oracle keeps `kc-gzip-cache/<version>/`;
/// `None` when the resource is missing.
fn gzip_encode_path_segment(
    theme_type: ThemeType,
    theme_name: &str,
    path: &str,
    resource: impl FnOnce() -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let cache = gzip_cache();
    let key = (theme_type, theme_name.to_owned(), path.to_owned());
    if let Some(encoded) = cache.lock().ok()?.get(&key) {
        return Some(encoded.clone());
    }
    let encoded = java_gzip(&resource()?)?;
    cache.lock().ok()?.insert(key, encoded.clone());
    Some(encoded)
}

/// `new GZIPOutputStream(out)` over `plain`: the JDK's ten-byte header (no name, no time, `OS_UNKNOWN`), stock zlib's
/// raw deflate at the default level (`Deflater.DEFAULT_COMPRESSION`, window 15, memory level 8), then the CRC-32 and
/// the length, both little-endian. `None` when zlib fails.
fn java_gzip(plain: &[u8]) -> Option<Vec<u8>> {
    use libz_sys as z;
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::ffi::{c_int, c_void};

    // zlib's allocator hooks over Rust's allocator: each block carries its size ahead of it.
    const HEADER: usize = 16;
    unsafe extern "C" fn zalloc(_: *mut c_void, items: z::uInt, size: z::uInt) -> *mut c_void {
        let Some(len) = (items as usize)
            .checked_mul(size as usize)
            .and_then(|n| n.checked_add(HEADER))
        else {
            return std::ptr::null_mut();
        };
        let Ok(layout) = Layout::from_size_align(len, HEADER) else {
            return std::ptr::null_mut();
        };
        // SAFETY: `layout` has a non-zero size; the block starts with room for the size.
        unsafe {
            let p = alloc_zeroed(layout);
            if p.is_null() {
                return std::ptr::null_mut();
            }
            p.cast::<usize>().write(len);
            p.add(HEADER).cast()
        }
    }
    unsafe extern "C" fn zfree(_: *mut c_void, address: *mut c_void) {
        if address.is_null() {
            return;
        }
        // SAFETY: `address` came from `zalloc`, which put the block's size `HEADER` bytes before it.
        unsafe {
            let p = address.cast::<u8>().sub(HEADER);
            let len = p.cast::<usize>().read();
            dealloc(p, Layout::from_size_align_unchecked(len, HEADER));
        }
    }

    let input_len = z::uInt::try_from(plain.len()).ok()?;
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let header = out.len();
    let mut stream = z::z_stream {
        next_in: plain.as_ptr().cast_mut(),
        avail_in: input_len,
        total_in: 0,
        next_out: std::ptr::null_mut(),
        avail_out: 0,
        total_out: 0,
        msg: std::ptr::null_mut(),
        state: std::ptr::null_mut(),
        zalloc,
        zfree,
        opaque: std::ptr::null_mut(),
        data_type: 0,
        adler: 0,
        reserved: 0,
    };
    // SAFETY: `stream` is initialised as `deflateInit2_` requires (allocator hooks set, `state` null), `next_in`
    // points at `avail_in` readable bytes that zlib only reads, `next_out` at `avail_out` writable bytes of `out`,
    // and `deflateEnd` releases the state on every path after a successful init.
    unsafe {
        let version = z::zlibVersion();
        let size = c_int::try_from(std::mem::size_of::<z::z_stream>()).ok()?;
        if z::deflateInit2_(
            &mut stream,
            z::Z_DEFAULT_COMPRESSION,
            z::Z_DEFLATED,
            -15,
            8,
            z::Z_DEFAULT_STRATEGY,
            version,
            size,
        ) != z::Z_OK
        {
            return None;
        }
        let bound = z::deflateBound(&mut stream, input_len.into()) as usize;
        out.resize(header + bound, 0);
        stream.next_out = out.as_mut_ptr().add(header);
        stream.avail_out = z::uInt::try_from(bound).unwrap_or(z::uInt::MAX);
        let status = z::deflate(&mut stream, z::Z_FINISH);
        let written = stream.total_out as usize;
        z::deflateEnd(&mut stream);
        if status != z::Z_STREAM_END {
            return None;
        }
        out.truncate(header + written);
        let crc = z::crc32(0, plain.as_ptr(), input_len) as u32;
        out.extend_from_slice(&crc.to_le_bytes());
    }
    out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    Some(out)
}

/// `ThemeResource.getLocalizationTexts` (`GET /resources/{realm}/{themeType}/{locale}`) and its CORS preflight: the
/// theme (`theme`, else the realm's theme of the type) and its messages for the locale as `KeySource` objects. With
/// `source=true`, the theme's merged messages (`getMessages`) as `THEME` and the realm's localization texts of each
/// applicable locale as `REALM`, all kept (an identity `HashSet`: a key the realm overrides appears twice); otherwise
/// the enhanced messages (`getEnhancedMessages`), without `source`. The list's order is a hash map's, not contract
/// . CORS for any origin.
fn localization_texts(request: &Request, realm: &str, theme_type: &str, locale: &str) -> Response {
    use super::messages::{Locale, RealmLocales};
    match request.method.as_str() {
        "GET" | "HEAD" => {}
        "OPTIONS" => {
            let mut r = Response::new(200);
            if let Some(origin) = request.header("Origin") {
                r = r
                    .header("Access-Control-Allow-Origin", origin)
                    .header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
                    .header("Access-Control-Allow-Credentials", "true")
                    .header(
                        "Access-Control-Allow-Headers",
                        format!("{}, Authorization", crate::oidc::allowed_headers()),
                    )
                    .header("Access-Control-Max-Age", "3600");
            }
            return security_headers(r, None, false).header("content-length", "0");
        }
        _ => {
            return Response::new(405)
                .header("content-length", METHOD_NOT_ALLOWED.len().to_string())
                .header("Content-Type", "application/json")
                .body(METHOD_NOT_ALLOWED);
        }
    }
    let head = request.method == "HEAD";
    let not_found = || {
        let r = security_headers(Response::new(404), None, false);
        if head {
            r
        } else {
            r.header("content-length", "0")
        }
    };
    let Some(realm) = crate::realm::realm(&percent_decode(realm)) else {
        return not_found();
    };
    let Some(theme_type) = ThemeType::parse(&percent_decode(theme_type)) else {
        return not_found();
    };
    let query = request.target.split_once('?').map_or("", |(_, q)| q);
    let param = |name: &str| {
        query
            .split(crate::realm::http::QUERY_SEPARATORS)
            .find_map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (percent_decode(&k.replace('+', " ")) == name)
                    .then(|| percent_decode(&v.replace('+', " ")))
            })
    };
    let name = param("theme").unwrap_or_else(|| {
        let column = match theme_type {
            ThemeType::Login => "login_theme",
            ThemeType::Account => "account_theme",
            ThemeType::Email => "email_theme",
            ThemeType::Admin => "admin_theme",
            ThemeType::Welcome => return super::welcome_theme_name(),
            ThemeType::Common => return super::default_theme_name(theme_type),
        };
        realm
            .column_str(column)
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| super::default_theme_name(theme_type))
    });
    // `@QueryParam boolean`: `Boolean.valueOf`, `true` in any case.
    let show_source = param("source").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let theme = super::theme(&name, theme_type);
    let locale = Locale::for_language_tag(&percent_decode(locale));
    let locales = RealmLocales {
        internationalization_enabled: realm.column_bool("internationalization_enabled"),
        default_locale: realm.column_str("default_locale").map(str::to_owned),
    };
    let realm_texts = block_on(crate::email::templates::localization_texts(&realm.id))
        .and_then(Result::ok)
        .unwrap_or_default();
    let entry = |key: &str, value: &str, source: Option<&str>| {
        let mut o = serde_json::Map::new();
        o.insert("key".into(), key.into());
        o.insert("value".into(), value.into());
        if let Some(source) = source {
            o.insert("source".into(), source.into());
        }
        serde_json::Value::Object(o)
    };
    let mut entries = Vec::new();
    if show_source {
        let messages = super::messages::locale::enhanced_messages(
            &theme,
            &locale,
            &locales,
            &std::collections::HashMap::new(),
        );
        for (k, v) in &messages.0 {
            entries.push(entry(k, v, Some("THEME")));
        }
        for l in super::messages::applicable_locales(&locale, &locales) {
            for (k, v) in realm_texts.get(&l.to_language_tag()).into_iter().flatten() {
                entries.push(entry(k, v, Some("REALM")));
            }
        }
    } else {
        let messages =
            super::messages::locale::enhanced_messages(&theme, &locale, &locales, &realm_texts);
        for (k, v) in &messages.0 {
            entries.push(entry(k, v, None));
        }
    }
    let body = serde_json::Value::Array(entries).to_string().into_bytes();
    let chunked = body.len() > OUTPUT_BUFFER_SIZE;
    let mut r =
        crate::oidc::reply::cors(Response::new(200), request, crate::oidc::CorsMode::All, &[]);
    if !head {
        r = if chunked {
            r.header("transfer-encoding", "chunked")
        } else {
            r.header("content-length", body.len().to_string())
        };
    }
    r = r.header("Content-Type", "application/json;charset=UTF-8");
    r = security_headers(r, Some(&realm), true);
    if head {
        r
    } else if chunked {
        r.body(chunk(&body))
    } else {
        r.body(body)
    }
}

fn chunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 64);
    for c in body.chunks(OUTPUT_BUFFER_SIZE) {
        out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
        out.extend_from_slice(c);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// `MimeTypeUtil.getContentType(path)`: Keycloak's own types over `jakarta.activation`'s `mimetypes.default`, by the
/// text after the last `.` (case-sensitive), `application/octet-stream` otherwise.
pub fn content_type(path: &str) -> &'static str {
    let Some(dot) = path.rfind('.') else {
        return "application/octet-stream";
    };
    let ext = &path[dot + 1..];
    match ext {
        "css" | "CSS" => "text/css",
        "js" | "JS" => "text/javascript",
        "json" | "JSON" => "application/json",
        "png" | "PNG" => "image/png",
        "svg" | "SVG" => "image/svg+xml",
        "html" | "htm" | "HTML" | "HTM" => "text/html",
        "wasm" | "WASM" => "application/wasm",
        // META-INF/mimetypes.default of jakarta.activation-api 2.1.3.
        "txt" | "text" | "TXT" | "TEXT" => "text/plain",
        "gif" | "GIF" => "image/gif",
        "ief" => "image/ief",
        "jpeg" | "jpg" | "jpe" | "JPG" => "image/jpeg",
        "tiff" | "tif" => "image/tiff",
        "xwd" => "image/x-xwindowdump",
        "ai" | "eps" | "ps" => "application/postscript",
        "rtf" => "application/rtf",
        "tex" => "application/x-tex",
        "texinfo" | "texi" => "application/x-texinfo",
        "t" | "tr" | "roff" => "application/x-troff",
        "au" => "audio/basic",
        "midi" | "mid" => "audio/midi",
        "aifc" => "audio/x-aifc",
        "aif" | "aiff" => "audio/x-aiff",
        "mpeg" | "mpg" => "video/mpeg",
        "mpe" => "video/mpeg",
        "wav" => "audio/x-wav",
        "qt" | "mov" => "video/quicktime",
        "avi" => "video/x-msvideo",
        _ => "application/octet-stream",
    }
}

/// `GET`/`POST /realms/{realm}/protocol/openid-connect/auth` without exactly one `client_id`; `None` for any other
/// request (the endpoint itself is `oidc::authorize`).
pub async fn authorization_without_client_id(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if tail != "protocol/openid-connect/auth" && tail != "protocol/openid-connect/auth/" {
        return None;
    }
    if request.method != "GET" {
        return None;
    }
    let query = request.target.split_once('?').map_or("", |(_, q)| q);
    let client_ids = query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .filter(|p| !p.is_empty())
        .filter(|p| {
            percent_decode(&p.split_once('=').map_or(*p, |(k, _)| k).replace('+', " "))
                == "client_id"
        })
        .count();
    if client_ids == 1 {
        return None;
    }
    let realm = crate::realm::realm(&percent_decode(name))?;
    let reason = "Parameter 'client_id' not present or present multiple times in the HTTP request parameters";
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.protocol.oidc.endpoints.request.AuthorizationEndpointRequestParserProcessor",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: reason,
    });
    let mut event = crate::oidc::event::EventBuilder::new(&realm, request);
    event
        .event("LOGIN")
        .detail("reason", Some(reason))
        .error("invalid_request");
    event.flush().await;
    Some(error_page(&realm, request, 400, "invalidRequestMessage"))
}

/// `ErrorPage.error(session, null, status, message)`: the login theme's `error.ftl`, or the error handler's 500 when
/// the template fails.
pub fn error_page(
    realm: &crate::realm::Realm,
    request: &Request,
    status: u16,
    message: &str,
) -> Response {
    error_page_with(realm, request, None, status, message, &[])
}

/// [`error_page`] with the message's parameters: `ErrorPage.error(session, null, ...)` with the context's `client`,
/// a page without authentication session ([`detached_page`]), its cookies first.
pub fn error_page_with(
    realm: &crate::realm::Realm,
    request: &Request,
    client: Option<&crate::realm::model::Client>,
    status: u16,
    message: &str,
    parameters: &[&str],
) -> Response {
    let mut cookies = crate::oidc::cookies::Cookies::new(request, realm);
    let page = DetachedPage {
        client,
        ..DetachedPage::error(
            status,
            message,
            parameters.iter().map(|p| (*p).to_owned()).collect(),
        )
    };
    let mut r = detached_page(realm, request, &mut cookies, &page);
    for (i, c) in cookies.into_headers().into_iter().enumerate() {
        r.headers.insert(i, ("Set-Cookie", c));
    }
    r
}

/// An info or error page of `FreeMarkerLoginFormsProvider` without authentication session
/// (`isDetachedAuthenticationSession`).
pub struct DetachedPage<'a> {
    /// `session.getContext().getClient()`.
    pub client: Option<&'a crate::realm::model::Client>,
    /// [`Page::Error`] (`createErrorPage`) or [`Page::Info`] (`createInfoPage`).
    pub page: Page,
    pub message_type: MessageType,
    /// The answer's status; `None` for an info page (200, no `statusCode`).
    pub status: Option<u16>,
    pub message: String,
    pub parameters: Vec<String>,
    /// The `skipLink` attribute.
    pub skip_link: bool,
    /// The `locale_user_requested` session attribute (`LocaleUtil.processLocaleParam` without authentication session).
    pub user_requested: Option<String>,
    /// More template attributes (`forms.setAttribute`).
    pub attributes: Vec<(String, AttributeValue)>,
    /// `forms.setExecution`.
    pub execution: Option<String>,
    /// A page without a message (the device grant's user code form before an error).
    pub no_message: bool,
    /// The `messageHeader` attribute: a message key, set as its text in the page's locale
    /// (`forms.getMessage(key)`).
    pub header: Option<String>,
}

impl DetachedPage<'_> {
    /// `setError(message, parameters).createErrorPage(status)`.
    pub fn error(status: u16, message: &str, parameters: Vec<String>) -> DetachedPage<'static> {
        DetachedPage {
            client: None,
            page: Page::Error,
            message_type: MessageType::Error,
            status: Some(status),
            message: message.to_owned(),
            parameters,
            skip_link: false,
            user_requested: None,
            attributes: Vec::new(),
            execution: None,
            no_message: false,
            header: None,
        }
    }
}

/// `page` rendered without authentication session: the locale from the request (the session attribute, the
/// `KEYCLOAK_LOCALE` cookie, `Accept-Language`), the realm's localization texts and, in a realm with
/// internationalization, the `KC_STATE_CHECKER` cookie in `cookies` and the language links to `detached-info`
/// (`DetachedInfoStateChecker.generateAndSetCookie`). The template's failure is the error handler's 500.
pub fn detached_page(
    realm: &crate::realm::Realm,
    request: &Request,
    cookies: &mut crate::oidc::cookies::Cookies<'_>,
    page: &DetachedPage<'_>,
) -> Response {
    page_response(realm, request, Some(cookies), page)
}

/// `ErrorPage.error(session, authSession, status, message)` with the tab of an authentication session: the
/// language links keep the request's path (`getDefaultPageUriForLocale`), no state cookie; `user_requested` is the
/// tab's `locale_user_requested` note.
pub fn session_error_page(
    realm: &crate::realm::Realm,
    request: &Request,
    client: Option<&crate::realm::model::Client>,
    status: u16,
    message: &str,
    user_requested: Option<String>,
) -> Response {
    let page = DetachedPage {
        client,
        user_requested,
        ..DetachedPage::error(status, message, Vec::new())
    };
    page_response(realm, request, None, &page)
}

/// [`detached_page`], or with `cookies` `None` the page of an authentication session.
fn page_response(
    realm: &crate::realm::Realm,
    request: &Request,
    cookies: Option<&mut crate::oidc::cookies::Cookies<'_>>,
    page: &DetachedPage<'_>,
) -> Response {
    let mut forms = LoginForms::new(RealmView::of(realm));
    if let Some(texts) =
        block_on(crate::email::templates::localization_texts(&realm.id)).and_then(Result::ok)
    {
        forms.realm.localization_texts = texts;
    }
    forms.client = page.client.map(|c| {
        ClientView::of(c).with_auth_base(&crate::hostname::frontend(request, Some(realm)))
    });
    let mut form_message = FormMessage::new(&page.message);
    form_message.parameters = page.parameters.clone();
    if !page.no_message {
        forms.messages = vec![form_message];
    }
    forms.message_type = page.message_type;
    forms.status = page.status;
    forms.attributes.extend(page.attributes.iter().cloned());
    forms.execution.clone_from(&page.execution);
    if page.skip_link {
        forms
            .attributes
            .push(("skipLink".to_owned(), AttributeValue::Bool(true)));
    }
    forms.locale_inputs = LocaleInputs {
        user_requested: page.user_requested.clone(),
        cookie: crate::oidc::identity::request_cookie(request, crate::oidc::cookies::LOCALE),
        accept_language: request.header("Accept-Language").map(str::to_owned),
        ..LocaleInputs::default()
    };
    forms.request_path = Some(request.path().to_owned());
    if let Some(key) = &page.header {
        match forms.get_message(key, &[]) {
            Ok(text) => forms
                .attributes
                .push(("messageHeader".to_owned(), AttributeValue::Str(text))),
            Err(e) => {
                crate::oidc::log_uncaught(&e);
                return server_error(realm, &page.message);
            }
        }
    }
    // `createErrorPage` answers a JSON request before `createResponse`: no page, no state cookie.
    if page.page == Page::Error && is_json_request(request) {
        let parameters: Vec<&str> = page.parameters.iter().map(String::as_str).collect();
        return json_error_page(
            realm,
            request,
            &forms,
            page.status.unwrap_or(200),
            &page.message,
            &parameters,
        );
    }
    if let Some(cookies) = cookies
        && forms.realm.internationalization_enabled
    {
        match detached_info::generate_and_set_cookie(
            request,
            realm,
            cookies,
            &page.message,
            page.message_type,
            page.status,
            page.client.map(|c| c.id.as_str()),
            &page.parameters,
        ) {
            Ok(state) => forms.detached_state = Some(state),
            Err(e) => {
                crate::oidc::log_uncaught(&e);
                return server_error(realm, "unknown_error");
            }
        }
    }
    let locale = forms.locale();
    let status = page.status.unwrap_or(200);
    match forms.render(page.page) {
        Ok(html) => html_page(realm, status, &locale.to_language_tag(), html),
        Err(e) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Error,
                category: "org.keycloak.forms.login.freemarker.FreeMarkerLoginFormsProvider",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: &format!(
                    "Failed to process template: org.keycloak.theme.FreeMarkerException: Failed to process template {}\n{}: {}",
                    page.page.template(),
                    e.class,
                    e.message
                ),
            });
            server_error(realm, &page.message)
        }
    }
}

/// `KeycloakErrorHandler.getResponse` for a `status` exception of a request to `realm`: `None` unless the request
/// is an HTML one (`MediaTypeMatcher.isHtmlRequest`: an `Accept` media type other than `*/*` compatible with
/// `text/html`), else the login theme's `error.ftl` with `initAttributes` (the handler's own 500 when it fails).
pub fn error_handler_page(
    request: &Request,
    realm: &crate::realm::Realm,
    status: u16,
) -> Option<Response> {
    if !is_html_request(request) {
        return None;
    }
    let mut forms = LoginForms::new(RealmView::of(realm));
    if let Some(texts) =
        block_on(crate::email::templates::localization_texts(&realm.id)).and_then(Result::ok)
    {
        forms.realm.localization_texts = texts;
    }
    forms.locale_inputs = LocaleInputs {
        cookie: crate::oidc::identity::request_cookie(request, crate::oidc::cookies::LOCALE),
        accept_language: request.header("Accept-Language").map(str::to_owned),
        ..LocaleInputs::default()
    };
    let base = format!("{}/", crate::hostname::frontend(request, Some(realm)));
    let request_uri = format!("{}{}", base.trim_end_matches('/'), request.target);
    let response = match forms.render_error_handler(status, &base, &request_uri) {
        Ok((html, _)) => {
            let mut headers: Vec<(&'static str, String)> =
                html_security_headers(Response::new(status), Some(realm)).headers;
            headers.push(("Content-Type", "text/html;charset=utf-8".to_owned()));
            headers.sort_by(|a, b| a.0.cmp(b.0));
            let mut r = Response::new(status).header("content-length", html.len().to_string());
            for (k, v) in headers {
                r = r.header(k, v);
            }
            r.body(html)
        }
        Err(e) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Error,
                category: "org.keycloak.services.error.KeycloakErrorHandler",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: &format!("Failed to create error page\n{}: {}", e.class, e.message),
            });
            Response::new(500).header("content-length", "0")
        }
    };
    Some(response)
}

/// `MediaTypeMatcher.isHtmlRequest`.
fn is_html_request(request: &Request) -> bool {
    let Some(accept) = request.header("Accept") else {
        return false;
    };
    accept.split(',').any(|m| {
        let range = m
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let (ty, sub) = range.split_once('/').unwrap_or((range.as_str(), ""));
        ty != "*" && ty == "text" && (sub == "html" || sub == "*")
    })
}

/// `MediaTypeMatcher.isJsonRequest`: an `Accept` media type, other than a wildcard type (`*/...`), compatible with
/// `application/json` (`application/json` or `application/*`).
pub fn is_json_request(request: &Request) -> bool {
    let Some(accept) = request.header("Accept") else {
        return false;
    };
    accept.split(',').any(|m| {
        let range = m
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let (ty, sub) = range.split_once('/').unwrap_or((range.as_str(), ""));
        ty == "application" && (sub == "json" || sub == "*")
    })
}

/// `FreeMarkerLoginFormsProvider.createErrorPage`'s body for a JSON request ([`is_json_request`]): the
/// `OAuth2ErrorRepresentation` whose `error` is the first message formatted with `forms`' locale and bundle (the
/// key itself when the bundle lacks it).
pub fn json_error_body(forms: &LoginForms, message: &str, parameters: &[&str]) -> String {
    let text = forms
        .get_message(message, parameters)
        .unwrap_or_else(|_| message.to_owned());
    format!(r#"{{"error":{}}}"#, crate::json::json_string(&text))
}

/// [`json_error_body`] answered with the page's status, as a JSON entity ([`crate::oidc::browser::Headers::json`]).
pub fn json_error_page(
    realm: &crate::realm::Realm,
    request: &Request,
    forms: &LoginForms,
    status: u16,
    message: &str,
    parameters: &[&str],
) -> Response {
    let body = json_error_body(forms, message, parameters);
    crate::oidc::browser::Headers::default().json(request, realm, status, body)
}

/// [`json_error_body`] of a page whose `LoginForms` already holds its messages (`setError` / `setErrors` before
/// `createErrorPage`): the first one (`getFirstMessage`) with its parameters. `None` without a message.
pub fn json_error_of(forms: &LoginForms) -> Option<String> {
    let first = forms.messages.first()?;
    let parameters: Vec<&str> = first.parameters.iter().map(String::as_str).collect();
    Some(json_error_body(forms, &first.message, &parameters))
}

/// A future run to completion from synchronous code on the multi-thread runtime (`block_in_place`); `None` elsewhere.
fn block_on<F: std::future::Future>(f: F) -> Option<F::Output> {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
            Some(tokio::task::block_in_place(|| h.block_on(f)))
        }
        _ => None,
    }
}

/// An HTML page as `processTemplate` answers it: `text/html;charset=utf-8`, `Content-Language`, and the HTML
/// security headers, sorted by name after the length.
pub fn html_page(
    realm: &crate::realm::Realm,
    status: u16,
    language: &str,
    html: String,
) -> Response {
    let mut headers: Vec<(&'static str, String)> =
        html_security_headers(Response::new(status), Some(realm)).headers;
    headers.push(("Content-Language", language.to_owned()));
    headers.push(("Content-Type", "text/html;charset=utf-8".to_owned()));
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(status).header("content-length", html.len().to_string());
    for (k, v) in headers {
        r = r.header(k, v);
    }
    // A template page goes through RESTEasy's output stream: Vert.x computes the length.
    r.body(html).length_by_vertx()
}

/// `KeycloakErrorHandler`'s answer to the error page exception whose page failed: 500 with the message key as the
/// error.
pub fn server_error(realm: &crate::realm::Realm, message: &str) -> Response {
    let body = format!(
        r#"{{"error":{},"error_description":"For more on this error consult the server log."}}"#,
        crate::json::json_string(message)
    );
    let r = Response::new(500)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    security_headers(r, Some(realm), true).body(body)
}

#[cfg(test)]
mod tests {
    use super::content_type;

    #[test]
    fn content_types() {
        assert_eq!(content_type("css/styles.css"), "text/css");
        assert_eq!(content_type("img/favicon.ico"), "application/octet-stream");
        assert_eq!(
            content_type("lib/pficon/pficon.woff2"),
            "application/octet-stream"
        );
        assert_eq!(content_type("img/logo.svg"), "image/svg+xml");
        assert_eq!(content_type("js/x.js"), "text/javascript");
        assert_eq!(content_type("css"), "application/octet-stream");
        assert_eq!(content_type("a.Css"), "application/octet-stream");
    }
}
