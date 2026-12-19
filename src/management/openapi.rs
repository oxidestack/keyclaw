//! SmallRye OpenAPI's document and Quarkus' Swagger UI on the management interface (`openapi-enabled`,
//! `openapi-ui-enabled`).
//!
//! The files are the oracle's own build output, served as 26.5.3 serves them (verbatim): `openapi.yaml` and
//! `openapi.json` are the document `GET /openapi` and `GET /openapi.json` answer with the `openapi` and
//! `client-admin-api:v2` features on (the build-time document, `META-INF/quarkus-generated-openapi-doc.*`, after
//! Keycloak's runtime filter), and `ui/` is `META-INF/resources/openapi-ui/` of the augmented
//! `lib/quarkus/generated-bytecode.jar` (io.smallrye:smallrye-open-api-ui, Swagger UI, Apache-2.0), its
//! `index.html` rendered by `SwaggerUiProcessor` for the default paths.

/// What the options turn on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OpenApi {
    /// `openapi-ui-enabled`.
    pub ui: bool,
    /// The document lists the admin API's paths only while `http-relative-path` is `/`: under another root the oracle
    /// answers the same schemas with `paths: {}` (`management_openapi_relative_path`).
    pub paths: bool,
}

const YAML: &str = include_str!("openapi/openapi.yaml");
const JSON: &str = include_str!("openapi/openapi.json");
/// The same document under a non-root `http-relative-path`.
const YAML_NO_PATHS: &str = include_str!("openapi/openapi-no-paths.yaml");
const JSON_NO_PATHS: &str = include_str!("openapi/openapi-no-paths.json");

/// `quarkus.swagger-ui.path`'s files, by name.
const UI: &[(&str, &[u8])] = &[
    ("favicon.ico", include_bytes!("openapi/ui/favicon.ico")),
    ("index.html", include_bytes!("openapi/ui/index.html")),
    ("logo.png", include_bytes!("openapi/ui/logo.png")),
    (
        "oauth2-redirect.html",
        include_bytes!("openapi/ui/oauth2-redirect.html"),
    ),
    ("style.css", include_bytes!("openapi/ui/style.css")),
    (
        "swagger-ui-bundle.js",
        include_bytes!("openapi/ui/swagger-ui-bundle.js"),
    ),
    (
        "swagger-ui-bundle.js.map",
        include_bytes!("openapi/ui/swagger-ui-bundle.js.map"),
    ),
    (
        "swagger-ui-standalone-preset.js",
        include_bytes!("openapi/ui/swagger-ui-standalone-preset.js"),
    ),
    (
        "swagger-ui-standalone-preset.js.map",
        include_bytes!("openapi/ui/swagger-ui-standalone-preset.js.map"),
    ),
    (
        "swagger-ui.css",
        include_bytes!("openapi/ui/swagger-ui.css"),
    ),
    (
        "swagger-ui.css.map",
        include_bytes!("openapi/ui/swagger-ui.css.map"),
    ),
    (
        "theme-feeling-blue.css",
        include_bytes!("openapi/ui/theme-feeling-blue.css"),
    ),
];

use crate::http1::{Request, Response};

/// SmallRye OpenAPI's document formats, with the media types `OpenApiDocumentHandler` answers.
#[derive(Clone, Copy, PartialEq)]
enum Format {
    Yaml,
    Json,
}

/// The answer for Vert.x's normalised `path` on the management interface, or `None` when no OpenAPI route takes it.
/// The routes sit at the interface's root whatever its relative path.
pub fn route(request: &Request, path: &str, openapi: &OpenApi) -> Option<Response> {
    if let Some(format) = document_format(request, path) {
        return Some(document(request, format, openapi));
    }
    if !openapi.ui {
        return None;
    }
    if path == UI_PATH {
        // Quarkus' swagger-ui handler redirects the path without its slash to the directory.
        let redirect = Response::new(302).header("location", format!("{UI_PATH}/"));
        // The oracle's HEAD answer carries no content-length.
        return Some(if request.method == "HEAD" {
            redirect
        } else {
            redirect.header("content-length", "0")
        });
    }
    let name = path.strip_prefix(UI_PATH)?.strip_prefix('/')?;
    ui_file(request, if name.is_empty() { "index.html" } else { name })
}

const DOCUMENT_PATH: &str = "/openapi";
const UI_PATH: &str = "/openapi/ui";

/// `OpenApiDocumentHandler`: any method; the format from the path's extension, else the `format` query parameter,
/// else the `Accept` header, YAML by default.
fn document_format(request: &Request, path: &str) -> Option<Format> {
    let rest = path.strip_prefix(DOCUMENT_PATH)?;
    match rest {
        ".json" => return Some(Format::Json),
        ".yaml" | ".yml" => return Some(Format::Yaml),
        "" | "/" => {}
        _ => return None,
    }
    let query = request.target.split_once('?').map(|(_, q)| q).unwrap_or("");
    let format = query
        .split('&')
        .filter_map(|pair| pair.split_once('=').or(Some((pair, ""))))
        .find(|(name, _)| *name == "format")
        .map(|(_, value)| value);
    Some(match format {
        Some(value) if value.eq_ignore_ascii_case("json") => Format::Json,
        Some(_) => Format::Yaml,
        None if request
            .header("accept")
            .is_some_and(|accept| accept.contains("application/json")) =>
        {
            Format::Json
        }
        None => Format::Yaml,
    })
}

fn document(request: &Request, format: Format, openapi: &OpenApi) -> Response {
    let (content_type, body) = match (format, openapi.paths) {
        (Format::Yaml, true) => ("application/yaml;charset=UTF-8", YAML),
        (Format::Json, true) => ("application/json;charset=UTF-8", JSON),
        (Format::Yaml, false) => ("application/yaml;charset=UTF-8", YAML_NO_PATHS),
        (Format::Json, false) => ("application/json;charset=UTF-8", JSON_NO_PATHS),
    };
    let response = Response::new(200).header("Content-Type", content_type);
    if request.method == "HEAD" {
        // The oracle's HEAD answer carries no content-length.
        return response;
    }
    response
        .header("content-length", body.len().to_string())
        .body(body)
}

/// Vert.x's `StaticHandler` over the UI's files: GET and HEAD only, cached for a day, `last-modified` the time the
/// files were first served (the oracle extracts them then).
fn ui_file(request: &Request, name: &str) -> Option<Response> {
    if request.method != "GET" && request.method != "HEAD" {
        return None;
    }
    let (_, bytes) = UI.iter().find(|(file, _)| *file == name)?;
    static FIRST_SERVED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let now = std::time::SystemTime::now();
    let last_modified = FIRST_SERVED.get_or_init(|| httpdate::fmt_http_date(now));
    let response = Response::new(200)
        .header("accept-ranges", "bytes")
        .header("content-length", bytes.len().to_string())
        .header("cache-control", "public, immutable, max-age=86400")
        .header("last-modified", last_modified.clone())
        .header("date", httpdate::fmt_http_date(now));
    if request.method == "HEAD" {
        // The oracle's HEAD answers carry no content-type.
        return Some(response);
    }
    let response = match content_type(name) {
        Some(content_type) => response.header("content-type", content_type),
        None => response,
    };
    Some(response.body(*bytes))
}

/// Vert.x's `MimeMapping` by extension, `text/*` with the handler's default charset; a source map has none (oracle).
fn content_type(name: &str) -> Option<&'static str> {
    Some(match name.rsplit_once('.')?.1 {
        "html" => "text/html;charset=UTF-8",
        "css" => "text/css;charset=UTF-8",
        "js" => "text/javascript;charset=UTF-8",
        "png" => "image/png",
        "ico" => "image/x-icon",
        _ => return None,
    })
}
