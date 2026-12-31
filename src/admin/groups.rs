//! `GroupsResource` and `GroupResource`: the realm's groups (list and search, count, create), one group (read,
//! update, delete, children, members) and its role mappings.
//!
//! Groups are realm groups (`KEYCLOAK_GROUP.TYPE = 0`); top-level groups have the parent `" "`
//! (`GroupEntity.TOP_PARENT_ID`). Every list is ordered by name, as the JPA queries (`order by name`) and
//! `GroupModel.COMPARE_BY_NAME` order them.

use serde_json::{Value, json};

use super::auth::{AdminAuth, Permissions};
use super::clients::{commit, event, relative_path};
use super::events::Operation;
use super::roles::{java_cmp, paginate, text_of};
use super::users::{bool_param, int_param, server_error};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{Class, Json, Shape};
use crate::realm::Realm;
use crate::realm::index::GroupScope;
use crate::store::{self, Write};

/// `GroupEntity.TOP_PARENT_ID`.
pub const TOP_PARENT: &str = " ";

static STRINGS: Shape = Shape::Str;
static STRING_LIST: Shape = Shape::List(&STRINGS);
static BOOLS: Shape = Shape::Bool;
static GROUP: Shape = Shape::Class(&GROUP_REP);

/// `GroupRepresentation`, properties in declaration order.
pub static GROUP_REP: Class = Class {
    name: "GroupRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("path", Shape::Str),
        ("parentId", Shape::Str),
        ("subGroupCount", Shape::Long),
        ("subGroups", Shape::List(&GROUP)),
        ("attributes", Shape::Map(&STRING_LIST)),
        ("realmRoles", Shape::List(&STRINGS)),
        ("clientRoles", Shape::Map(&STRING_LIST)),
        ("access", Shape::Map(&BOOLS)),
    ],
};

/// `JpaGroupProviderFactory.groupSearchableAttributes`: the `searchable-attributes` array option of the JPA group
/// provider; empty means every attribute is searchable.
static SEARCHABLE: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// `JpaGroupProviderFactory.init`: reads the option by its current and legacy names. `Config.Scope.getArray` splits on
/// unescaped commas (`\,` is a literal comma) and drops empty items.
pub fn init(config: &crate::config::Config) {
    let option = config
        .value("spi-group--jpa--searchable-attributes")
        .or_else(|| config.value("spi-group-jpa-searchable-attributes"));
    let mut items = Vec::new();
    if let Some(value) = option {
        let mut item = String::new();
        let mut chars = value.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' if chars.peek() == Some(&',') => item.push(chars.next().unwrap_or(',')),
                ',' => items.push(std::mem::take(&mut item)),
                _ => item.push(c),
            }
        }
        items.push(item);
        items.retain(|i| !i.is_empty());
    }
    let _ = SEARCHABLE.set(items);
    let escape = config
        .value("spi-group--jpa--escape-slashes-in-group-path")
        .or_else(|| config.value("spi-group-jpa-escape-slashes-in-group-path"))
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let _ = ESCAPE_SLASHES.set(escape);
}

/// `JpaGroupProviderFactory.escapeSlashesInGroupPath` (`GroupProvider.DEFAULT_ESCAPE_SLASHES`, false, when unset).
static ESCAPE_SLASHES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// `KeycloakModelUtils.GROUP_PATH_ESCAPE`.
const PATH_ESCAPE: char = '~';

/// `KeycloakModelUtils.escapeSlashesInGroupPath(session)`.
pub fn escape_slashes() -> bool {
    ESCAPE_SLASHES.get().copied().unwrap_or(false)
}

/// `KeycloakModelUtils.buildGroupPath`: `/` before each name, top-level first; with the option on each name's `/`
/// becomes `~/`.
pub fn build_path<S: AsRef<str>>(names: &[S]) -> String {
    build_path_with(escape_slashes(), names)
}

fn build_path_with<S: AsRef<str>>(escape: bool, names: &[S]) -> String {
    let mut path = String::new();
    for name in names {
        path.push('/');
        let name = name.as_ref();
        if escape {
            path.push_str(&name.replace('/', "~/"));
        } else {
            path.push_str(name);
        }
    }
    if names.is_empty() {
        path.push('/');
    }
    path
}

/// `KeycloakModelUtils.splitPath`: one leading and one trailing `/` dropped, then `String.split("/")` (with the
/// option on, the regex `(?<!~)/` and `~/` → `/` in each segment); a split with at least one match drops its trailing
/// empty segments, a split without one keeps the whole input.
pub fn split_path(path: &str) -> Vec<String> {
    split_path_with(escape_slashes(), path)
}

fn split_path_with(escape: bool, path: &str) -> Vec<String> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let path = path.strip_suffix('/').unwrap_or(path);
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut previous = None;
    for c in path.chars() {
        if c == '/' && !(escape && previous == Some(PATH_ESCAPE)) {
            segments.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
        previous = Some(c);
    }
    let matched = !segments.is_empty();
    segments.push(current);
    if matched {
        while segments.last().is_some_and(String::is_empty) {
            segments.pop();
        }
    }
    if escape {
        for s in &mut segments {
            *s = s.replace("~/", "/");
        }
    }
    segments
}

/// `KeycloakModelUtils.findGroupByPath(session, realm, path)` → `getGroupModel`: from the top, each level takes the
/// first name that `by_name(parent, name)` finds among the next segment, the next two joined by `/`, and so on, then
/// goes on below it without backtracking. `parent` is `None` at the top. Returns the group id.
pub fn find_id_by_path<F>(path: &str, by_name: F) -> Option<String>
where
    F: Fn(Option<&str>, &str) -> Option<String>,
{
    let split = split_path(path);
    if split.is_empty() {
        return None;
    }
    let mut parent: Option<String> = None;
    let mut index = 0;
    'level: loop {
        let mut name = String::new();
        for i in index..split.len() {
            name.push_str(&split[i]);
            if let Some(id) = by_name(parent.as_deref(), &name) {
                if i < split.len() - 1 {
                    parent = Some(id);
                    index = i + 1;
                    continue 'level;
                }
                return Some(id);
            }
            name.push('/');
        }
        return None;
    }
}

/// One stored realm group.
#[derive(Debug, Clone)]
pub struct GroupData {
    pub id: String,
    pub name: String,
    /// `None` for a top-level group.
    pub parent: Option<String>,
    pub description: Option<String>,
}

fn row_to_group(g: crate::realm::Row<'_>) -> Option<GroupData> {
    (g.value("type").as_i64().unwrap_or(0) == 0).then(|| GroupData {
        id: g.str("id").to_owned(),
        name: g.str("name").to_owned(),
        parent: g
            .opt("parent_group")
            .filter(|p| !p.trim().is_empty())
            .map(str::to_owned),
        description: g.opt("description").map(str::to_owned),
    })
}

/// The realm's groups, ordered by name.
pub async fn load_all(target: &Realm) -> Result<Vec<GroupData>, String> {
    let rows = store::backend()
        .select("keycloak_group", &[("realm_id", json!(target.id))])
        .await?;
    let mut groups: Vec<GroupData> = rows.iter().filter_map(row_to_group).collect();
    groups.sort_by(|a, b| java_cmp(&a.name, &b.name));
    Ok(groups)
}

/// The realm's groups under `parent` (`None`: top level), named `name` when given: a sibling check, a path step or a
/// subtree reads only these rather than every group of the realm. The dev stores read them from
/// the group index (in name order), PostgreSQL by `(realm_id, parent_group, name)` (`SIBLING_NAMES`).
async fn load_children(
    target: &Realm,
    parent: Option<&str>,
    name: Option<&str>,
) -> Result<Vec<GroupData>, String> {
    if let store::Backend::Memory(tables) = store::backend() {
        let tables = tables.lock().unwrap_or_else(|e| e.into_inner());
        let Some((t, c)) = group_table(&tables) else {
            return Ok(Vec::new());
        };
        let mut found = Vec::new();
        memory_walk(
            &tables,
            t,
            &c,
            &target.id,
            GroupScope::Under(parent),
            name,
            &mut |p| {
                found.push(c.data(&t.rows[p]));
                true
            },
        );
        return Ok(found);
    }
    let mut key = vec![
        ("realm_id", json!(target.id)),
        ("parent_group", json!(parent.unwrap_or(TOP_PARENT))),
    ];
    if let Some(n) = name {
        key.push(("name", json!(n)));
    }
    let rows =
        crate::stack::debug_boxed(|| store::backend().select("keycloak_group", &key)).await?;
    Ok(rows
        .iter()
        .filter_map(row_to_group)
        .filter(|g| g.parent.as_deref() == parent)
        .collect())
}

/// A realm group (`TYPE = 0`) of the realm by id: `load_all`'s reading of one group.
async fn load_realm_group(target: &Realm, id: &str) -> Result<Option<GroupData>, String> {
    let rows = store::backend()
        .select(
            "keycloak_group",
            &[("id", json!(id)), ("realm_id", json!(target.id))],
        )
        .await?;
    Ok(rows.iter().find_map(row_to_group))
}

/// Whether a realm group other than `except` named `name` sits under `parent` (`None`: top level).
async fn sibling_exists(
    target: &Realm,
    parent: Option<&str>,
    name: &str,
    except: Option<&str>,
) -> Result<bool, String> {
    Ok(
        crate::stack::debug_boxed(|| load_children(target, parent, Some(name)))
            .await?
            .iter()
            .any(|g| Some(g.id.as_str()) != except),
    )
}

/// The group and every group below it, the group first, each level read by key.
async fn load_subtree(target: &Realm, group: &GroupData) -> Result<Vec<GroupData>, String> {
    let mut all = vec![group.clone()];
    let mut seen: std::collections::HashSet<String> =
        std::collections::HashSet::from([group.id.clone()]);
    let mut i = 0;
    while i < all.len() {
        let id = all[i].id.clone();
        for c in crate::stack::debug_boxed(|| load_children(target, Some(&id), None)).await? {
            if seen.insert(c.id.clone()) {
                all.push(c);
            }
        }
        i += 1;
    }
    Ok(all)
}

/// `RealmModel.getGroupById` as the admin resources see it: a realm group, or also an organization's internal group
/// while the `organization` feature is disabled (`Organizations.canManageOrganizationGroup` answers true then, so
/// the group, member and default-group endpoints serve it like a realm group; listings still filter on
/// `TYPE = 0`).
pub async fn load_group(target: &Realm, id: &str) -> Result<Option<GroupData>, String> {
    let rows = store::backend()
        .select(
            "keycloak_group",
            &[("id", json!(id)), ("realm_id", json!(target.id))],
        )
        .await?;
    let organization_off = !crate::realm::features::enabled("organization");
    Ok(rows.first().and_then(|g| {
        let served = match g.value("type").as_i64().unwrap_or(0) {
            0 => true,
            ORGANIZATION_TYPE => organization_off,
            _ => false,
        };
        served.then(|| GroupData {
            id: g.str("id").to_owned(),
            name: g.str("name").to_owned(),
            parent: g
                .opt("parent_group")
                .filter(|p| !p.trim().is_empty())
                .map(str::to_owned),
            description: g.opt("description").map(str::to_owned),
        })
    }))
}

/// The `KEYCLOAK_GROUP.TYPE` of `GroupModel.Type.ORGANIZATION`.
const ORGANIZATION_TYPE: i64 = 1;

/// `RealmModel.getGroupById` for a group that `Organizations.canManageOrganizationGroup` refuses outside an
/// organization's own operations: an organization's internal group while the `organization` feature is enabled (an
/// admin request never resolves an organization). Such a group is invisible to [`load_group`], so callers ask this
/// only where that answered `None`.
pub async fn load_organization_group(
    target: &Realm,
    id: &str,
) -> Result<Option<GroupData>, String> {
    if !crate::realm::features::enabled("organization") {
        return Ok(None);
    }
    let rows = store::backend()
        .select(
            "keycloak_group",
            &[("id", json!(id)), ("realm_id", json!(target.id))],
        )
        .await?;
    Ok(rows
        .first()
        .filter(|g| g.value("type").as_i64() == Some(ORGANIZATION_TYPE))
        .map(|g| GroupData {
            id: g.str("id").to_owned(),
            name: g.str("name").to_owned(),
            parent: g
                .opt("parent_group")
                .filter(|p| !p.trim().is_empty())
                .map(str::to_owned),
            description: g.opt("description").map(str::to_owned),
        }))
}

/// `GroupsResource.getGroupById`: the locator refuses an organization's group before any sub-resource or permission.
fn organization_group_refused(target: &Realm) -> Response {
    error_message_in(
        Some(target),
        400,
        "Cannot manage organization related group via non Organization API.",
    )
}

/// `KeycloakErrorHandler` for the `ModelValidationException` ("Can not update organization group") that
/// `JpaOrganizationProviderFactory.handleEvents` throws on a `GroupEvent` of an organization's group: 400, the
/// generic code, no description. The transaction rolls back, so nothing is written.
pub fn organization_group_event_refused(target: &Realm) -> Response {
    error(Some(target), 400, r#"{"error":"unknown_error"}"#)
}

/// `KeycloakModelUtils.buildGroupPath`, from stored rows.
pub async fn path_of(target: &Realm, g: &GroupData) -> Result<String, String> {
    let mut names = vec![g.name.clone()];
    let mut next = g.parent.clone();
    while let Some(pid) = next.take() {
        let Some(p) = crate::stack::debug_boxed(|| load_group(target, &pid)).await? else {
            break;
        };
        names.push(p.name);
        next = p.parent;
        if names.len() > 100 {
            break;
        }
    }
    names.reverse();
    Ok(build_path(&names))
}

/// The identity-provider mapper config updates for a group whose name or parent changes from `before` to `after`
/// (`GroupPathChangeEvent`).
async fn path_change_writes(
    target: &Realm,
    before: &GroupData,
    after: &GroupData,
) -> Result<Vec<Write>, String> {
    let previous = crate::stack::debug_boxed(|| path_of(target, before)).await?;
    let new = crate::stack::debug_boxed(|| path_of(target, after)).await?;
    Ok(crate::mappersync::group_path_changed(
        crate::mappersync::Vendor::current(),
        &target.name,
        &target.idp_mappers,
        &previous,
        &new,
    ))
}

fn children_of<'a>(all: &'a [GroupData], id: &str) -> Vec<&'a GroupData> {
    all.iter()
        .filter(|g| g.parent.as_deref() == Some(id))
        .collect()
}

/// `GroupPermissions.getAccess(group)`: five flags in the order the oracle writes the `HashMap`.
fn access(p: &Permissions, group: &str) -> String {
    format!(
        r#"{{"view":{},"viewMembers":{},"manageMembers":{},"manage":{},"manageMembership":{}}}"#,
        p.can_view_group(group),
        p.can_view_members(group),
        p.can_manage_members(group),
        p.can_manage_group(group),
        p.can_manage_membership(group)
    )
}

/// `PaginationUtils.paginateQuery`'s bounds as [`paginate`] applies them: the rows to skip, and at most how many to
/// take (`None`: no limit).
fn page_bounds(first: Option<i64>, max: Option<i64>) -> (usize, Option<usize>) {
    let mut max = max;
    let skip = match first {
        Some(f) if f >= 0 => {
            if max.is_none_or(|m| m < 0) {
                max = Some(super::roles::DEFAULT_MAX_RESULTS);
            }
            f as usize
        }
        _ => 0,
    };
    (skip, max.filter(|m| *m >= 0).map(|m| m as usize))
}

/// The columns of `KEYCLOAK_GROUP` a group read takes.
struct GroupCols {
    id: usize,
    name: usize,
    parent: usize,
    realm: usize,
    kind: Option<usize>,
    description: Option<usize>,
}

impl GroupCols {
    fn text(r: &[Value], i: usize) -> &str {
        r[i].as_str().unwrap_or_default()
    }

    /// The order a walk reads rows in: name (UTF-16, H2's `String.compareTo`), then position.
    fn order(&self, t: &crate::realm::Table, a: usize, b: usize) -> std::cmp::Ordering {
        let (ra, rb) = (&t.rows[a], &t.rows[b]);
        Self::text(ra, self.name)
            .encode_utf16()
            .cmp(Self::text(rb, self.name).encode_utf16())
            .then(a.cmp(&b))
    }

    /// `row_to_group` of a row known to be a realm group.
    fn data(&self, r: &[Value]) -> GroupData {
        GroupData {
            id: Self::text(r, self.id).to_owned(),
            name: Self::text(r, self.name).to_owned(),
            parent: r[self.parent]
                .as_str()
                .filter(|p| !p.trim().is_empty())
                .map(str::to_owned),
            description: self
                .description
                .and_then(|d| r[d].as_str())
                .map(str::to_owned),
        }
    }

    /// A realm group (`TYPE` 0) of `realm` in `scope`, named `name` when given.
    fn holds(&self, r: &[Value], realm: &str, scope: GroupScope<'_>, name: Option<&str>) -> bool {
        crate::realm::index::key(&r[self.realm]).as_deref() == Some(realm)
            && self.kind.is_none_or(|k| r[k].as_i64().unwrap_or(0) == 0)
            && match scope {
                GroupScope::Realm => true,
                GroupScope::Under(p) => {
                    let parent = r[self.parent].as_str().filter(|p| !p.trim().is_empty());
                    parent == p
                }
            }
            && name.is_none_or(|n| Self::text(r, self.name) == n)
    }
}

/// The dev stores' `KEYCLOAK_GROUP` and its columns.
fn group_table(tables: &crate::realm::Tables) -> Option<(&crate::realm::Table, GroupCols)> {
    let t = tables.table("keycloak_group")?;
    let col = |n: &str| t.columns.iter().position(|c| c == n);
    let c = GroupCols {
        id: col("id")?,
        name: col("name")?,
        parent: col("parent_group")?,
        realm: col("realm_id")?,
        kind: col("type"),
        description: col("description"),
    };
    Some((t, c))
}

/// Dev stores: calls `visit` with the positions of `realm_id`'s realm groups in `scope`, only those named `name` when
/// given, in H2's `ORDER BY NAME` order (`String.compareTo`, ties in physical order), until it answers false. On the
/// live tables through the ordered group index, reading only the entries visited; on any other
/// tables a scan and a stable sort. Debug builds check the visited positions against the scan.
fn memory_walk(
    tables: &crate::realm::Tables,
    t: &crate::realm::Table,
    c: &GroupCols,
    realm_id: &str,
    scope: GroupScope<'_>,
    name: Option<&str>,
    visit: &mut dyn FnMut(usize) -> bool,
) {
    let scanned = || {
        let mut found: Vec<usize> = (0..t.rows.len())
            .filter(|&p| c.holds(&t.rows[p], realm_id, scope, name))
            .collect();
        found.sort_by(|&a, &b| c.order(t, a, b));
        found
    };
    #[cfg(debug_assertions)]
    let mut visited = Vec::new();
    let indexed = crate::realm::index::group_walk(tables, t, realm_id, 0, scope, name, |p| {
        #[cfg(debug_assertions)]
        visited.push(p);
        visit(p)
    });
    match indexed {
        Some(()) => {
            #[cfg(debug_assertions)]
            {
                let all = scanned();
                assert_eq!(
                    visited,
                    all[..visited.len().min(all.len())],
                    "group walk ({scope:?}, {name:?}) differs from a scan"
                );
            }
        }
        None => {
            for p in scanned() {
                if !visit(p) {
                    break;
                }
            }
        }
    }
}

/// How a group query matches `KEYCLOAK_GROUP.NAME`.
enum NameMatch {
    /// No condition.
    Any,
    /// `name = :search` (`searchForGroupByNameStream` with `exact`).
    Equal(String),
    /// `name LIKE :pattern`, or `lower(name) LIKE lower(:pattern)` when `lower`: the pattern's `%` and `_` are
    /// wildcards and nothing escapes (the oracle matches a `\` literally, scenario `admin_groups_search_pages`).
    Like { pattern: String, lower: bool },
}

impl NameMatch {
    /// The `%search%` of a non-exact search (`lower(name) like lower('%' + search + '%')`).
    fn containing(search: &str) -> NameMatch {
        if search.is_empty() {
            return NameMatch::Any;
        }
        NameMatch::Like {
            pattern: format!("%{search}%"),
            lower: true,
        }
    }

    /// The exact name an ordered read can seek to, if any.
    fn equal(&self) -> Option<&str> {
        match self {
            NameMatch::Equal(n) => Some(n),
            _ => None,
        }
    }

    fn matcher(&self) -> Matcher {
        match self {
            NameMatch::Like { pattern, lower } => {
                let pattern = if *lower {
                    pattern.to_lowercase()
                } else {
                    pattern.clone()
                };
                let mut tokens = Vec::new();
                for ch in pattern.chars() {
                    tokens.push(match ch {
                        '%' => Token::Any,
                        '_' => Token::One,
                        other => Token::Char(other),
                    });
                }
                // `%literal%`, the common search: a substring test.
                let contains = match tokens.as_slice() {
                    [Token::Any, middle @ .., Token::Any]
                        if middle.iter().all(|t| matches!(t, Token::Char(_))) =>
                    {
                        Some(
                            middle
                                .iter()
                                .map(|t| if let Token::Char(c) = t { *c } else { ' ' })
                                .collect(),
                        )
                    }
                    _ => None,
                };
                Matcher::Like {
                    tokens,
                    lower: *lower,
                    contains,
                }
            }
            NameMatch::Equal(n) => Matcher::Equal(n.clone()),
            NameMatch::Any => Matcher::Any,
        }
    }

    /// The SQL condition on `name`, its parameter numbered `n`.
    fn sql(&self, n: usize) -> Option<(String, &str)> {
        match self {
            NameMatch::Any => None,
            NameMatch::Equal(v) => Some((format!(" AND name = ${n}"), v)),
            NameMatch::Like {
                pattern,
                lower: true,
            } => Some((
                format!(" AND lower(name) LIKE lower(${n}) ESCAPE ''"),
                pattern,
            )),
            NameMatch::Like {
                pattern,
                lower: false,
            } => Some((format!(" AND name LIKE ${n} ESCAPE ''"), pattern)),
        }
    }
}

#[derive(Clone, Copy)]
enum Token {
    Char(char),
    One,
    Any,
}

/// A compiled [`NameMatch`] for the dev stores.
enum Matcher {
    Any,
    Equal(String),
    Like {
        tokens: Vec<Token>,
        lower: bool,
        contains: Option<String>,
    },
}

impl Matcher {
    fn matches(&self, name: &str) -> bool {
        match self {
            Matcher::Any => true,
            Matcher::Equal(n) => name == n,
            Matcher::Like {
                tokens,
                lower,
                contains,
            } => {
                // An ASCII name and literal: a case-blind byte search, without lowercasing a copy of the name.
                if let Some(c) = contains
                    && *lower
                    && c.is_ascii()
                    && name.is_ascii()
                {
                    let (n, c) = (name.as_bytes(), c.as_bytes());
                    return c.is_empty() || n.windows(c.len()).any(|w| w.eq_ignore_ascii_case(c));
                }
                let lowered;
                let name = if *lower {
                    lowered = name.to_lowercase();
                    lowered.as_str()
                } else {
                    name
                };
                match contains {
                    Some(c) => name.contains(c.as_str()),
                    None => like_tokens(&name.chars().collect::<Vec<_>>(), tokens),
                }
            }
        }
    }
}

/// `value LIKE pattern` over characters: the usual wildcard match, backtracking to the last `%`.
fn like_tokens(v: &[char], p: &[Token]) -> bool {
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while i < v.len() {
        match p.get(j) {
            Some(Token::Any) => {
                star = Some((j, i));
                j += 1;
            }
            Some(Token::One) => {
                i += 1;
                j += 1;
            }
            Some(Token::Char(c)) if *c == v[i] => {
                i += 1;
                j += 1;
            }
            _ => match star {
                Some((sj, si)) => {
                    j = sj + 1;
                    i = si + 1;
                    star = Some((sj, si + 1));
                }
                None => return false,
            },
        }
    }
    p[j.min(p.len())..].iter().all(|t| matches!(t, Token::Any))
}

/// One page of `target`'s realm groups in `scope` whose name matches `m` and that `filter` (the groups query's partial
/// evaluation) lets through, the first `skip` left out and at most `take` (`None`: all), ordered by name in the store's
/// collation: the oracle's queries (`JpaRealmProvider.getTopLevelGroupsStream`, `searchForGroupByNameStream`,
/// `GroupAdapter.getSubGroupsStream`: `... ORDER BY name` with `OFFSET`/`LIMIT`), read without loading every group of
/// the realm. The dev stores walk the ordered group index and stop once the page is full (a name
/// condition other than equality is tested on each entry walked, as the oracle's `LIKE` is); PostgreSQL runs the query.
async fn group_query(
    target: &Realm,
    scope: GroupScope<'_>,
    m: &NameMatch,
    filter: Option<&crate::authz::evaluation::IdFilter>,
    skip: usize,
    take: Option<usize>,
) -> Result<Vec<GroupData>, String> {
    if take == Some(0) {
        return Ok(Vec::new());
    }
    match store::backend() {
        store::Backend::Memory(tables) => {
            let tables = tables.lock().unwrap_or_else(|e| e.into_inner());
            let Some((t, c)) = group_table(&tables) else {
                return Ok(Vec::new());
            };
            let matcher = m.matcher();
            let mut page = Vec::new();
            let mut matched = 0usize;
            memory_walk(&tables, t, &c, &target.id, scope, m.equal(), &mut |p| {
                let r = &t.rows[p];
                if !matcher.matches(GroupCols::text(r, c.name))
                    || !filter.is_none_or(|f| f.allows(GroupCols::text(r, c.id)))
                {
                    return true;
                }
                matched += 1;
                if matched > skip {
                    page.push(c.data(r));
                }
                take.is_none_or(|n| page.len() < n)
            });
            Ok(page)
        }
        store::Backend::Database(store::Database::Postgres(store::Postgres {
            client,
            qualifier,
            ..
        })) => {
            use tokio_postgres::types::{ToSql, Type};
            let mut sql = format!(
                "SELECT id::text, name::text, description::text, parent_group::text FROM {qualifier}keycloak_group \
                 WHERE realm_id = $1 AND type = 0"
            );
            let mut texts: Vec<&str> = vec![&target.id];
            match scope {
                GroupScope::Under(p) => {
                    texts.push(p.unwrap_or(TOP_PARENT));
                    sql.push_str(&format!(" AND parent_group = ${}", texts.len()));
                }
                GroupScope::Realm => {}
            }
            if let Some((condition, value)) = m.sql(texts.len() + 1) {
                texts.push(value);
                sql.push_str(&condition);
            }
            sql.push_str(" ORDER BY name");
            let paged = filter.is_none();
            let offset = skip as i64;
            let limit = take.map(|t| t.min(i64::MAX as usize) as i64);
            let mut params: Vec<(&(dyn ToSql + Sync), Type)> = texts
                .iter()
                .map(|t| (t as &(dyn ToSql + Sync), Type::TEXT))
                .collect();
            if paged {
                sql.push_str(&format!(
                    " OFFSET ${} LIMIT ${}",
                    params.len() + 1,
                    params.len() + 2
                ));
                params.push((&offset, Type::INT8));
                params.push((&limit, Type::INT8));
            }
            let rows = client
                .lock()
                .await
                .query_typed(&sql, &params)
                .await
                .map_err(|e| e.to_string())?;
            let groups = rows.iter().map(|r| GroupData {
                id: r.get(0),
                name: r.get(1),
                description: r.get(2),
                parent: r
                    .get::<_, Option<String>>(3)
                    .filter(|p| !p.trim().is_empty()),
            });
            Ok(if paged {
                groups.collect()
            } else {
                groups
                    .filter(|g| filter.is_none_or(|f| f.allows(&g.id)))
                    .skip(skip)
                    .take(take.unwrap_or(usize::MAX))
                    .collect()
            })
        }
        store::Backend::Database(
            store::Database::MySql(_) | store::Database::MsSql(_) | store::Database::Oracle(_),
        ) => {
            let matcher = m.matcher();
            let mut groups =
                crate::stack::debug_boxed(|| selected_groups(target, scope, m.equal())).await?;
            groups.retain(|g| matcher.matches(&g.name));
            crate::stack::debug_boxed(|| {
                crate::storage::collation::sort_by_key(&mut groups, |g| &g.name)
            })
            .await?;
            Ok(groups
                .into_iter()
                .filter(|g| filter.is_none_or(|f| f.allows(&g.id)))
                .skip(skip)
                .take(take.unwrap_or(usize::MAX))
                .collect())
        }
    }
}

/// How many of `target`'s realm groups in `scope` match `m` and pass `filter` ([`group_query`] counted).
async fn group_query_count(
    target: &Realm,
    scope: GroupScope<'_>,
    m: &NameMatch,
    filter: Option<&crate::authz::evaluation::IdFilter>,
) -> Result<usize, String> {
    match store::backend() {
        store::Backend::Memory(tables) => {
            let tables = tables.lock().unwrap_or_else(|e| e.into_inner());
            let Some((t, c)) = group_table(&tables) else {
                return Ok(0);
            };
            let matcher = m.matcher();
            let mut n = 0;
            memory_walk(&tables, t, &c, &target.id, scope, m.equal(), &mut |p| {
                let r = &t.rows[p];
                if matcher.matches(GroupCols::text(r, c.name))
                    && filter.is_none_or(|f| f.allows(GroupCols::text(r, c.id)))
                {
                    n += 1;
                }
                true
            });
            Ok(n)
        }
        store::Backend::Database(store::Database::Postgres(store::Postgres {
            client,
            qualifier,
            ..
        })) if filter.is_none() => {
            use tokio_postgres::types::{ToSql, Type};
            let mut sql = format!(
                "SELECT count(id) FROM {qualifier}keycloak_group WHERE realm_id = $1 AND type = 0"
            );
            let mut texts: Vec<&str> = vec![&target.id];
            if let GroupScope::Under(p) = scope {
                texts.push(p.unwrap_or(TOP_PARENT));
                sql.push_str(&format!(" AND parent_group = ${}", texts.len()));
            }
            if let Some((condition, value)) = m.sql(texts.len() + 1) {
                texts.push(value);
                sql.push_str(&condition);
            }
            let params: Vec<(&(dyn ToSql + Sync), Type)> = texts
                .iter()
                .map(|t| (t as &(dyn ToSql + Sync), Type::TEXT))
                .collect();
            let rows = client
                .lock()
                .await
                .query_typed(&sql, &params)
                .await
                .map_err(|e| e.to_string())?;
            Ok(rows.first().map_or(0, |r| r.get::<_, i64>(0) as usize))
        }
        store::Backend::Database(_) => {
            Ok(
                crate::stack::debug_boxed(|| group_query(target, scope, m, filter, 0, None))
                    .await?
                    .len(),
            )
        }
    }
}

/// `GroupAdapter.getSubGroupsCount`: the group's realm subgroups that the groups query's partial evaluation lets
/// through, counted by key.
async fn child_count(p: &Permissions<'_>, target: &Realm, id: &str) -> Result<usize, String> {
    let filter = p.id_filter(crate::authz::evaluation::GROUPS);
    if filter.is_none()
        && let store::Backend::Memory(tables) = store::backend()
    {
        let tables = tables.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((t, _)) = group_table(&tables)
            && let Some(n) =
                crate::realm::index::group_children_count(&tables, t, &target.id, Some(id), 0)
        {
            return Ok(n);
        }
    }
    crate::stack::debug_boxed(|| {
        group_query_count(
            target,
            GroupScope::Under(Some(id)),
            &NameMatch::Any,
            filter.as_ref(),
        )
    })
    .await
}

/// [`child_count`] of each of `ids`.
async fn child_counts(
    p: &Permissions<'_>,
    target: &Realm,
    ids: Vec<String>,
) -> Result<std::collections::HashMap<String, usize>, String> {
    let mut counts = std::collections::HashMap::new();
    for id in ids {
        if !counts.contains_key(&id) {
            let n = crate::stack::debug_boxed(|| child_count(p, target, &id)).await?;
            counts.insert(id, n);
        }
    }
    Ok(counts)
}

/// `JpaRealmProvider.searchGroupsByAttributes`: the realm groups holding, for each searchable non-empty key of `q`
/// (`SearchQueryUtils.getFields`, a map: a repeated key keeps its last value), an attribute of that name and value
/// (one join per key), ordered by name and paged in the query; partially evaluated. Read from the attribute rows of
/// those names and values (`IDX_GROUP_ATT_BY_NAME_VALUE`), not from every group of the realm.
async fn attribute_query(
    target: &Realm,
    q: &str,
    filter: Option<&crate::authz::evaluation::IdFilter>,
    skip: usize,
    take: Option<usize>,
) -> Result<Vec<GroupData>, String> {
    let searchable = SEARCHABLE.get().map(Vec::as_slice).unwrap_or_default();
    let mut wanted: Vec<(String, String)> = Vec::new();
    for (k, v) in super::users::query_fields(q) {
        match wanted.iter_mut().find(|(n, _)| *n == k) {
            Some(entry) => entry.1 = v,
            None => wanted.push((k, v)),
        }
    }
    wanted.retain(|(k, _)| !k.is_empty() && (searchable.is_empty() || searchable.contains(k)));
    if wanted.is_empty() {
        return crate::stack::debug_boxed(|| {
            group_query(
                target,
                GroupScope::Realm,
                &NameMatch::Any,
                filter,
                skip,
                take,
            )
        })
        .await;
    }
    if take == Some(0) {
        return Ok(Vec::new());
    }
    match store::backend() {
        store::Backend::Memory(tables) => {
            let tables = tables.lock().unwrap_or_else(|e| e.into_inner());
            let (Some((t, c)), Some(attrs)) =
                (group_table(&tables), tables.table("group_attribute"))
            else {
                return Ok(Vec::new());
            };
            let col = |n: &str| attrs.columns.iter().position(|x| x == n);
            let (Some(a_group), Some(a_name), Some(a_value)) =
                (col("group_id"), col("name"), col("value"))
            else {
                return Ok(Vec::new());
            };
            // Rows where `column` holds `value`: through the column index on the live tables, else a scan.
            let rows_where = |table: &crate::realm::Table,
                              column: usize,
                              value: &str|
             -> Vec<usize> {
                match crate::realm::index::positions(&tables, table, &table.columns[column], value)
                {
                    Some(found) => found.into_iter().map(|p| p as usize).collect(),
                    None => (0..table.rows.len())
                        .filter(|&p| {
                            crate::realm::index::key(&table.rows[p][column]).as_deref()
                                == Some(value)
                        })
                        .collect(),
                }
            };
            // group id -> how many joined rows it gives (the product over the keys of its matching attribute rows).
            let mut joined: Option<std::collections::HashMap<&str, usize>> = None;
            for (k, v) in &wanted {
                let by_value = rows_where(attrs, a_value, v);
                let by_name = rows_where(attrs, a_name, k);
                let rows = if by_value.len() <= by_name.len() {
                    by_value
                } else {
                    by_name
                };
                let mut these: std::collections::HashMap<&str, usize> =
                    std::collections::HashMap::new();
                for p in rows {
                    let r = &attrs.rows[p];
                    if GroupCols::text(r, a_name) == k && r[a_value].as_str() == Some(v.as_str()) {
                        *these.entry(GroupCols::text(r, a_group)).or_default() += 1;
                    }
                }
                joined = Some(match joined {
                    None => these,
                    Some(before) => before
                        .into_iter()
                        .filter_map(|(g, n)| these.get(g).map(|m| (g, n * m)))
                        .collect(),
                });
            }
            let mut found: Vec<(usize, usize)> = Vec::new();
            for (gid, n) in joined.unwrap_or_default() {
                for p in rows_where(t, c.id, gid) {
                    if c.holds(&t.rows[p], &target.id, GroupScope::Realm, None)
                        && filter.is_none_or(|f| f.allows(gid))
                    {
                        found.push((p, n));
                    }
                }
            }
            found.sort_by(|&(a, _), &(b, _)| c.order(t, a, b));
            Ok(found
                .into_iter()
                .flat_map(|(p, n)| std::iter::repeat_n(p, n))
                .skip(skip)
                .take(take.unwrap_or(usize::MAX))
                .map(|p| c.data(&t.rows[p]))
                .collect())
        }
        store::Backend::Database(store::Database::Postgres(store::Postgres {
            client,
            qualifier,
            ..
        })) => {
            use tokio_postgres::types::{ToSql, Type};
            let mut joins = String::new();
            let mut conditions = String::new();
            let mut texts: Vec<&str> = vec![&target.id];
            for (i, (k, v)) in wanted.iter().enumerate() {
                joins.push_str(&format!(
                    " JOIN {qualifier}group_attribute a{i} ON a{i}.group_id = g.id"
                ));
                texts.push(k);
                texts.push(v);
                conditions.push_str(&format!(
                    " AND a{i}.name = ${} AND a{i}.value = ${}",
                    texts.len() - 1,
                    texts.len()
                ));
            }
            let mut sql = format!(
                "SELECT g.id::text, g.name::text, g.description::text, g.parent_group::text FROM {qualifier}keycloak_group g\
                 {joins} WHERE g.realm_id = $1 AND g.type = 0{conditions} ORDER BY g.name"
            );
            let offset = skip as i64;
            let limit = take.map(|t| t.min(i64::MAX as usize) as i64);
            let mut params: Vec<(&(dyn ToSql + Sync), Type)> = texts
                .iter()
                .map(|t| (t as &(dyn ToSql + Sync), Type::TEXT))
                .collect();
            let paged = filter.is_none();
            if paged {
                sql.push_str(&format!(
                    " OFFSET ${} LIMIT ${}",
                    params.len() + 1,
                    params.len() + 2
                ));
                params.push((&offset, Type::INT8));
                params.push((&limit, Type::INT8));
            }
            let rows = client
                .lock()
                .await
                .query_typed(&sql, &params)
                .await
                .map_err(|e| e.to_string())?;
            let groups = rows.iter().map(|r| GroupData {
                id: r.get(0),
                name: r.get(1),
                description: r.get(2),
                parent: r
                    .get::<_, Option<String>>(3)
                    .filter(|p| !p.trim().is_empty()),
            });
            Ok(if paged {
                groups.collect()
            } else {
                groups
                    .filter(|g| filter.is_none_or(|f| f.allows(&g.id)))
                    .skip(skip)
                    .take(take.unwrap_or(usize::MAX))
                    .collect()
            })
        }
        store::Backend::Database(
            store::Database::MySql(_) | store::Database::MsSql(_) | store::Database::Oracle(_),
        ) => {
            crate::stack::debug_boxed(|| {
                selected_attribute_query(target, &wanted, filter, skip, take)
            })
            .await
        }
    }
}

/// `JpaRealmProvider.getGroupsCount(realm, onlyTopGroups)` without a partial-evaluation filter: the realm's groups
/// (`TYPE = 0`), only the top-level ones when `top`, counted without loading them.
async fn group_count(target: &Realm, top: bool) -> Result<usize, String> {
    match store::backend() {
        store::Backend::Memory(tables) => {
            let tables = tables.lock().unwrap_or_else(|e| e.into_inner());
            let Some(t) = tables.table("keycloak_group") else {
                return Ok(0);
            };
            let col = |n: &str| t.columns.iter().position(|c| c == n);
            let (Some(parent), Some(realm)) = (col("parent_group"), col("realm_id")) else {
                return Ok(0);
            };
            let kind = col("type");
            let counted = |r: &[Value]| {
                crate::realm::index::key(&r[realm]).as_deref() == Some(target.id.as_str())
                    && kind.is_none_or(|k| r[k].as_i64().unwrap_or(0) == 0)
                    && (!top || r[parent].as_str().is_none_or(|p| p.trim().is_empty()))
            };
            let indexed = crate::realm::index::group_count(&tables, t, &target.id, 0, top);
            #[cfg(debug_assertions)]
            if let Some(n) = indexed {
                assert_eq!(
                    n,
                    t.rows.iter().filter(|r| counted(r)).count(),
                    "group count differs from a scan"
                );
            }
            Ok(indexed.unwrap_or_else(|| t.rows.iter().filter(|r| counted(r)).count()))
        }
        store::Backend::Database(store::Database::Postgres(store::Postgres {
            client,
            qualifier,
            ..
        })) => {
            use tokio_postgres::types::{ToSql, Type};
            let top_only = if top { " AND parent_group = ' '" } else { "" };
            let sql = format!(
                "SELECT count(id) FROM {qualifier}keycloak_group WHERE realm_id = $1 AND type = 0{top_only}"
            );
            let params: [(&(dyn ToSql + Sync), Type); 1] = [(&target.id, Type::TEXT)];
            let rows = client
                .lock()
                .await
                .query_typed(&sql, &params)
                .await
                .map_err(|e| e.to_string())?;
            Ok(rows.first().map_or(0, |r| r.get::<_, i64>(0) as usize))
        }
        store::Backend::Database(
            store::Database::MySql(_) | store::Database::MsSql(_) | store::Database::Oracle(_),
        ) => {
            let scope = if top {
                GroupScope::Under(None)
            } else {
                GroupScope::Realm
            };
            Ok(
                crate::stack::debug_boxed(|| selected_groups(target, scope, None))
                    .await?
                    .len(),
            )
        }
    }
}

/// The realm groups of `target` in `scope`, named `name` when given, read through the store's `select` (MariaDB/MySQL,
/// the vendors without statements of their own here), in the table's order.
async fn selected_groups(
    target: &Realm,
    scope: GroupScope<'_>,
    name: Option<&str>,
) -> Result<Vec<GroupData>, String> {
    let mut key = vec![("realm_id", json!(target.id))];
    if let GroupScope::Under(p) = scope {
        key.push(("parent_group", json!(p.unwrap_or(TOP_PARENT))));
    }
    if let Some(n) = name {
        key.push(("name", json!(n)));
    }
    let rows =
        crate::stack::debug_boxed(|| store::backend().select("keycloak_group", &key)).await?;
    Ok(rows.iter().filter_map(row_to_group).collect())
}

/// [`attribute_query`] through the store's `select` (MariaDB/MySQL): the groups holding each wanted attribute, one
/// joined row per combination of matching attribute rows, ordered by name in the database's collation, then paged.
async fn selected_attribute_query(
    target: &Realm,
    wanted: &[(String, String)],
    filter: Option<&crate::authz::evaluation::IdFilter>,
    skip: usize,
    take: Option<usize>,
) -> Result<Vec<GroupData>, String> {
    let backend = store::backend();
    let mut joined: Option<std::collections::HashMap<String, usize>> = None;
    for (k, v) in wanted {
        let rows = backend
            .select(
                "group_attribute",
                &[("name", json!(k)), ("value", json!(v))],
            )
            .await?;
        let mut these: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for r in rows.iter() {
            *these.entry(r.str("group_id").to_owned()).or_default() += 1;
        }
        joined = Some(match joined {
            None => these,
            Some(before) => before
                .into_iter()
                .filter_map(|(g, n)| these.get(&g).map(|m| (g, n * m)))
                .collect(),
        });
    }
    let mut found: Vec<(GroupData, usize)> = Vec::new();
    for (gid, n) in joined.unwrap_or_default() {
        if !filter.is_none_or(|f| f.allows(&gid)) {
            continue;
        }
        let rows = backend
            .select(
                "keycloak_group",
                &[("id", json!(gid)), ("realm_id", json!(target.id))],
            )
            .await?;
        found.extend(rows.iter().filter_map(row_to_group).map(|g| (g, n)));
    }
    crate::stack::debug_boxed(|| {
        crate::storage::collation::sort_by_key(&mut found, |(g, _)| &g.name)
    })
    .await?;
    Ok(found
        .into_iter()
        .flat_map(|(g, n)| std::iter::repeat_n(g, n))
        .skip(skip)
        .take(take.unwrap_or(usize::MAX))
        .collect())
}

/// A group's representation: `ModelToRepresentation.toRepresentation(group, full)` with `access`
/// (`GroupUtils.toRepresentation`), `subGroupCount` when given and the `subGroups` written already.
async fn rep_with(
    target: &Realm,
    p: Option<&Permissions<'_>>,
    g: &GroupData,
    full: bool,
    sub_count: Option<usize>,
    sub_groups: &[String],
) -> Result<String, String> {
    let mut parts = vec![
        format!("\"id\":{}", json_string(&g.id)),
        format!("\"name\":{}", json_string(&g.name)),
    ];
    if let Some(d) = &g.description {
        parts.push(format!("\"description\":{}", json_string(d)));
    }
    parts.push(format!(
        "\"path\":{}",
        json_string(&path_of(target, g).await?)
    ));
    if let Some(pid) = &g.parent {
        parts.push(format!("\"parentId\":{}", json_string(pid)));
    }
    if let Some(n) = sub_count {
        parts.push(format!("\"subGroupCount\":{n}"));
    }
    parts.push(format!("\"subGroups\":[{}]", sub_groups.join(",")));
    if full {
        let attrs = crate::stack::debug_boxed(|| attributes(&g.id)).await?;
        let items: Vec<String> = attrs
            .iter()
            .map(|(k, vs)| {
                let vs: Vec<String> = vs.iter().map(|v| json_string(v)).collect();
                format!("{}:[{}]", json_string(k), vs.join(","))
            })
            .collect();
        parts.push(format!("\"attributes\":{{{}}}", items.join(",")));
        let (realm_roles, client_roles) =
            crate::stack::debug_boxed(|| role_names(target, &g.id)).await?;
        let realm_roles: Vec<String> = realm_roles.iter().map(|n| json_string(n)).collect();
        parts.push(format!("\"realmRoles\":[{}]", realm_roles.join(",")));
        let clients: Vec<String> = client_roles
            .iter()
            .map(|(c, ns)| {
                let ns: Vec<String> = ns.iter().map(|n| json_string(n)).collect();
                format!("{}:[{}]", json_string(c), ns.join(","))
            })
            .collect();
        parts.push(format!("\"clientRoles\":{{{}}}", clients.join(",")));
    }
    if let Some(p) = p {
        parts.push(format!("\"access\":{}", access(p, &g.id)));
    }
    Ok(format!("{{{}}}", parts.join(",")))
}

/// The representation `GET roles/{name}/groups` writes (`ModelToRepresentation.toRepresentation(g, full)`).
pub async fn representation(target: &Realm, g: &GroupData, full: bool) -> Result<String, String> {
    crate::stack::debug_boxed(|| rep_with(target, None, g, full, None, &[])).await
}

/// `GroupAdapter.getAttributes`: name to values, in stored order.
async fn attributes(group: &str) -> Result<Vec<(String, Vec<String>)>, String> {
    let rows = store::backend()
        .select("group_attribute", &[("group_id", json!(group))])
        .await?;
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for a in rows.iter() {
        let (n, v) = (
            a.str("name").to_owned(),
            a.opt("value").unwrap_or_default().to_owned(),
        );
        match out.iter_mut().find(|(k, _)| *k == n) {
            Some((_, vs)) => vs.push(v),
            None => out.push((n, vec![v])),
        }
    }
    Ok(out)
}

/// The group's directly mapped roles: realm role names, and client role names by `clientId` (a `HashSet` of roles
/// iterated: no order).
async fn role_names(
    target: &Realm,
    group: &str,
) -> Result<(Vec<String>, Vec<(String, Vec<String>)>), String> {
    let rows = store::backend()
        .select("group_role_mapping", &[("group_id", json!(group))])
        .await?;
    let mut realm_roles = Vec::new();
    let mut client_roles: Vec<(String, Vec<String>)> = Vec::new();
    for m in rows.iter() {
        let Some(role) = target.roles.get(m.str("role_id")) else {
            continue;
        };
        match &role.client {
            None => realm_roles.push(role.name.clone()),
            Some(c) => {
                let client_id = target
                    .client_by_id(c)
                    .map(|c| c.client_id.clone())
                    .unwrap_or_default();
                match client_roles.iter_mut().find(|(k, _)| *k == client_id) {
                    Some((_, v)) => v.push(role.name.clone()),
                    None => client_roles.push((client_id, vec![role.name.clone()])),
                }
            }
        }
    }
    Ok((realm_roles, client_roles))
}

fn not_found(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        404,
        format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

fn mismatch(target: &Realm, method: &str) -> Response {
    if matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
        error(Some(target), 404, NOT_FOUND)
    } else {
        error(Some(target), 405, METHOD_NOT_ALLOWED)
    }
}

/// Everything under `/admin/realms/{realm}/groups`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let segments: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('/')
            .map(crate::realm::http::percent_decode)
            .collect()
    };
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    let p = auth.on(target);
    match (segs.as_slice(), method) {
        ([], "GET") => crate::stack::debug_boxed(|| list(request, &p, target)).await,
        ([], "POST") => crate::stack::debug_boxed(|| create(request, auth, target, None)).await,
        ([], _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
        (["count"], "GET") => crate::stack::debug_boxed(|| count(request, &p, target)).await,
        ([id, tail @ ..], _) => {
            let group = match crate::stack::debug_boxed(|| load_group(target, id)).await {
                Ok(Some(g)) => g,
                Ok(None) => {
                    let thrown =
                        match crate::stack::debug_boxed(|| load_organization_group(target, id))
                            .await
                        {
                            Ok(Some(_)) => organization_group_refused(target),
                            Ok(None) => not_found(target, "Could not find group by id"),
                            Err(e) => server_error(&e),
                        };
                    return thrown.thrown_by("GroupsResource", "{group-id}");
                }
                Err(e) => return server_error(&e),
            };
            if let Some(r) =
                super::consumes::refused(request, Some(target), super::consumes::Scope::Group, tail)
            {
                return r;
            }
            match (tail, method) {
                ([], "GET") => {
                    if let Err(r) = p.require(p.can_view_group(&group.id)) {
                        return r;
                    }
                    let n = match crate::stack::debug_boxed(|| child_count(&p, target, &group.id))
                        .await
                    {
                        Ok(n) => n,
                        Err(e) => return server_error(&e),
                    };
                    match crate::stack::debug_boxed(|| {
                        rep_with(target, Some(&p), &group, true, Some(n), &[])
                    })
                    .await
                    {
                        Ok(j) => entity(Some(target), j),
                        Err(e) => server_error(&e),
                    }
                }
                ([], "PUT") => {
                    crate::stack::debug_boxed(|| update(request, auth, target, &group)).await
                }
                ([], "DELETE") => {
                    crate::stack::debug_boxed(|| delete(request, auth, target, &group)).await
                }
                ([], _) => mismatch(target, method),
                (["children"], "GET") => {
                    crate::stack::debug_boxed(|| children(request, &p, target, &group)).await
                }
                (["children"], "POST") => {
                    crate::stack::debug_boxed(|| create(request, auth, target, Some(&group))).await
                }
                (["children"], _) => mismatch(target, method),
                (["members"], "GET") => {
                    crate::stack::debug_boxed(|| members(request, &p, target, &group)).await
                }
                (["members"], _) => mismatch(target, method),
                (["role-mappings", rest @ ..], _) => {
                    let owner = super::role_mappings::Owner::Group(group.clone());
                    crate::stack::debug_boxed(|| {
                        super::role_mappings::handle(request, auth, target, owner, rest, method)
                    })
                    .await
                }
                (["management", "permissions"], "GET" | "PUT") => {
                    use super::roles::{
                        ManagementRequest, bind_management, management_answer,
                        require_management_feature,
                    };
                    let req = match bind_management(request, method) {
                        Ok(r) => r,
                        Err(r) => return r,
                    };
                    if let Err(r) = require_management_feature(target) {
                        return r;
                    }
                    let allowed = match req {
                        ManagementRequest::Get => p.can_view_group(&group.id),
                        ManagementRequest::Put(_) => p.can_manage_group(&group.id),
                    };
                    if let Err(r) = p.require(allowed) {
                        return r;
                    }
                    crate::stack::debug_boxed(|| {
                        management_answer(
                            target,
                            crate::authz::admin_permissions_v1::Object::Group(&group.id),
                            req,
                        )
                    })
                    .await
                }
                (["management", "permissions"], _) => mismatch(target, method),
                _ => error(Some(target), 404, NOT_FOUND),
            }
        }
    }
}

/// `RealmAdminResource.getGroupByPath` (`group-by-path/{path: .*}`): `KeycloakModelUtils.findGroupByPath`, whose
/// greedy name building also finds names holding a `/`.
pub async fn by_path(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return mismatch(target, request.method.as_str());
    }
    let path = crate::realm::http::percent_decode(rest);
    let group = match crate::stack::debug_boxed(|| find_by_path(target, &path)).await {
        Ok(Some(g)) => g,
        Ok(None) => return not_found(target, "Group path does not exist"),
        Err(e) => return server_error(&e),
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_group(&group.id)) {
        return r;
    }
    let n = match crate::stack::debug_boxed(|| child_count(&p, target, &group.id)).await {
        Ok(n) => n,
        Err(e) => return server_error(&e),
    };
    match crate::stack::debug_boxed(|| rep_with(target, None, &group, true, Some(n), &[])).await {
        Ok(j) => entity(Some(target), j),
        Err(e) => server_error(&e),
    }
}

/// [`find_id_by_path`] over the realm groups, each step a keyed read of the parent's children by name.
async fn find_by_path(target: &Realm, path: &str) -> Result<Option<GroupData>, String> {
    let split = split_path(path);
    if split.is_empty() {
        return Ok(None);
    }
    let mut parent: Option<String> = None;
    let mut index = 0;
    'level: loop {
        let mut name = String::new();
        for i in index..split.len() {
            name.push_str(&split[i]);
            if let Some(g) =
                crate::stack::debug_boxed(|| load_children(target, parent.as_deref(), Some(&name)))
                    .await?
                    .into_iter()
                    .next()
            {
                if i < split.len() - 1 {
                    parent = Some(g.id);
                    index = i + 1;
                    continue 'level;
                }
                return Ok(Some(g));
            }
            name.push('/');
        }
        return Ok(None);
    }
}

/// `RealmAdminResource` `default-groups` (list) and `default-groups/{groupId}` (add, remove).
pub async fn default_groups(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    rest: &str,
) -> Response {
    let p = auth.on(target);
    let method = if request.method == "HEAD" {
        "GET"
    } else {
        request.method.as_str()
    };
    let id = crate::realm::http::percent_decode(rest);
    match (id.as_str(), method) {
        ("", "GET") => {
            if let Err(r) = p.require(p.can_view_realm()) {
                return r;
            }
            let rows = match store::backend()
                .select("realm_default_groups", &[("realm_id", json!(target.id))])
                .await
            {
                Ok(r) => r,
                Err(e) => return server_error(&e),
            };
            let mut items = Vec::new();
            for r in rows.iter() {
                match crate::stack::debug_boxed(|| load_group(target, r.str("group_id"))).await {
                    Ok(Some(g)) => {
                        match crate::stack::debug_boxed(|| representation(target, &g, false)).await
                        {
                            Ok(j) => items.push(j),
                            Err(e) => return server_error(&e),
                        }
                    }
                    Ok(None) => {}
                    Err(e) => return server_error(&e),
                }
            }
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        ("", _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
        (gid, "PUT" | "DELETE") if !gid.contains('/') => {
            if let Err(r) = p.require(p.can_manage_realm()) {
                return r;
            }
            let group = match crate::stack::debug_boxed(|| load_group(target, gid)).await {
                Ok(Some(g)) => g,
                Ok(None) => {
                    match crate::stack::debug_boxed(|| load_organization_group(target, gid)).await {
                        // `RealmAdapter.addDefaultGroup` fires `GroupUpdatedEvent` (refused); an organization's group is
                        // never a default group, so `removeDefaultGroup` finds nothing to remove and fires nothing.
                        Ok(Some(_)) if method == "PUT" => {
                            return organization_group_event_refused(target);
                        }
                        Ok(Some(g)) => g,
                        Ok(None) => return not_found(target, "Group not found"),
                        Err(e) => return server_error(&e),
                    }
                }
                Err(e) => return server_error(&e),
            };
            let key = vec![
                ("realm_id", json!(target.id)),
                ("group_id", json!(group.id)),
            ];
            let present = match crate::stack::debug_boxed(|| {
                store::backend().select("realm_default_groups", &key)
            })
            .await
            {
                Ok(r) => !r.is_empty(),
                Err(e) => return server_error(&e),
            };
            let (writes, op) = if method == "PUT" {
                let w = if present {
                    Vec::new()
                } else {
                    vec![Write::Insert {
                        table: "realm_default_groups",
                        values: key,
                    }]
                };
                (w, Operation::Create)
            } else {
                let w = if present {
                    vec![Write::Delete {
                        table: "realm_default_groups",
                        key,
                    }]
                } else {
                    Vec::new()
                };
                (w, Operation::Delete)
            };
            let ev = event(
                request,
                auth,
                target,
                "GROUP",
                op,
                &relative_path(request, target),
            );
            if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
                return r;
            }
            super::no_content_with(request, Some(target), true)
        }
        (gid, _) if !gid.contains('/') => mismatch(target, method),
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// Ensures `first`/`max` parse as `Integer` (a failure is 404, as JAX-RS answers it).
fn paging(request: &Request) -> Result<(Option<i64>, Option<i64>), ()> {
    match (int_param(request, "first"), int_param(request, "max")) {
        (Ok(f), Ok(m)) => Ok((f, m)),
        _ => Err(()),
    }
}

/// `@DefaultValue("true") boolean` (`Boolean.valueOf`): true only when absent or `true`.
fn default_true(request: &Request, name: &str) -> bool {
    super::realms::query_param(request, name).is_none_or(|v| v.eq_ignore_ascii_case("true"))
}

/// `GET groups`: top-level groups, a name search (with the hierarchy above each match), or an attribute query.
async fn list(request: &Request, p: &Permissions<'_>, target: &Realm) -> Response {
    let Ok((first, max)) = paging(request) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    if let Err(r) = p.require(p.can_list_groups()) {
        return r;
    }
    // An empty `search` or `q` is no parameter: the oracle answers `search=` and `q=` with the top-level list
    // (scenario `admin_groups_search_pages`).
    let search = super::realms::query_param(request, "search").filter(|s| !s.is_empty());
    let q = super::realms::query_param(request, "q").filter(|s| !s.is_empty());
    let exact = bool_param(request, "exact").unwrap_or(false);
    let brief = default_true(request, "briefRepresentation");
    let hierarchy = default_true(request, "populateHierarchy");
    let sub_count = default_true(request, "subGroupsCount");
    let filter = p.id_filter(crate::authz::evaluation::GROUPS);
    if search.is_none() && q.is_none() && filter.is_none() {
        return crate::stack::debug_boxed(|| {
            top_level_list(p, target, first, max, brief, sub_count)
        })
        .await;
    }
    // The queries order by name in the database collation and page there (`JpaRealmProvider.java:776`, `:1404`,
    // `:1446`); the name search and the top-level list then sort the page with `GroupModel.COMPARE_BY_NAME`
    // (`:783`, `:1410`), which is Java order. Each reads only its page.
    let (skip, take) = page_bounds(first, max);
    let java_sorted = |mut page: Vec<GroupData>| {
        page.sort_by(|a, b| java_cmp(&a.name, &b.name));
        page
    };
    let selected = if let Some(q) = q {
        crate::stack::debug_boxed(|| attribute_query(target, &q, filter.as_ref(), skip, take)).await
    } else if let Some(s) = search {
        let s = s.trim();
        let m = if exact {
            NameMatch::Equal(s.to_owned())
        } else {
            NameMatch::containing(s)
        };
        crate::stack::debug_boxed(|| {
            group_query(target, GroupScope::Realm, &m, filter.as_ref(), skip, take)
        })
        .await
        .map(java_sorted)
    } else {
        crate::stack::debug_boxed(|| {
            group_query(
                target,
                GroupScope::Under(None),
                &NameMatch::Any,
                filter.as_ref(),
                skip,
                take,
            )
        })
        .await
        .map(java_sorted)
    };
    let selected = match selected {
        Ok(s) => s,
        Err(e) => return server_error(&e),
    };
    // `GroupUtils.populateGroupHierarchyFromSubGroups`: each match under its ancestors (read by id), merged.
    let mut roots: Vec<Node> = Vec::new();
    if hierarchy {
        for g in &selected {
            let mut chain = vec![g.clone()];
            let mut next = g.parent.clone();
            while let Some(pid) = next.take() {
                let parent =
                    match crate::stack::debug_boxed(|| load_realm_group(target, &pid)).await {
                        Ok(Some(parent)) => parent,
                        Ok(None) => break,
                        Err(e) => return server_error(&e),
                    };
                next = parent.parent.clone();
                chain.push(parent);
                if chain.len() > 1000 {
                    break;
                }
            }
            chain.reverse();
            insert_chain(&mut roots, &chain);
        }
    }
    let counts = if sub_count {
        let mut ids: Vec<String> = Vec::new();
        if hierarchy {
            fn collect(nodes: &[Node], ids: &mut Vec<String>) {
                for n in nodes {
                    ids.push(n.group.id.clone());
                    collect(&n.children, ids);
                }
            }
            collect(&roots, &mut ids);
        } else {
            ids.extend(selected.iter().map(|g| g.id.clone()));
        }
        match crate::stack::debug_boxed(|| child_counts(p, target, ids)).await {
            Ok(c) => c,
            Err(e) => return server_error(&e),
        }
    } else {
        std::collections::HashMap::new()
    };
    let count = |id: &str| sub_count.then(|| counts.get(id).copied().unwrap_or(0));
    let mut items = Vec::new();
    if hierarchy {
        // Roots by name.
        roots.sort_by(|a, b| java_cmp(&a.group.name, &b.group.name));
        for n in &roots {
            match crate::stack::debug_boxed(|| render_node(target, p, n, !brief, &count)).await {
                Ok(j) => items.push(j),
                Err(e) => return server_error(&e),
            }
        }
    } else {
        for g in &selected {
            match crate::stack::debug_boxed(|| {
                rep_with(target, Some(p), g, !brief, count(&g.id), &[])
            })
            .await
            {
                Ok(j) => items.push(j),
                Err(e) => return server_error(&e),
            }
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `GET groups` without `search`, `q` or a partial-evaluation filter: one page of top-level groups
/// ([`group_query`]) sorted with `GroupModel.COMPARE_BY_NAME`. `populateHierarchy` changes nothing here: each
/// group is its own root, with no subgroups.
async fn top_level_list(
    p: &Permissions<'_>,
    target: &Realm,
    first: Option<i64>,
    max: Option<i64>,
    brief: bool,
    sub_count: bool,
) -> Response {
    let (skip, take) = page_bounds(first, max);
    let mut page = match crate::stack::debug_boxed(|| {
        group_query(
            target,
            GroupScope::Under(None),
            &NameMatch::Any,
            None,
            skip,
            take,
        )
    })
    .await
    {
        Ok(g) => g,
        Err(e) => return server_error(&e),
    };
    page.sort_by(|a, b| java_cmp(&a.name, &b.name));
    let counts = if sub_count {
        match crate::stack::debug_boxed(|| {
            child_counts(p, target, page.iter().map(|g| g.id.clone()).collect())
        })
        .await
        {
            Ok(c) => Some(c),
            Err(e) => return server_error(&e),
        }
    } else {
        None
    };
    let mut items = Vec::with_capacity(page.len());
    for g in &page {
        let n = counts.as_ref().map(|c| c.get(&g.id).copied().unwrap_or(0));
        match crate::stack::debug_boxed(|| rep_with(target, Some(p), g, !brief, n, &[])).await {
            Ok(j) => items.push(j),
            Err(e) => return server_error(&e),
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// A group of the search hierarchy and the subgroups found under it, in the order they were added.
struct Node {
    group: GroupData,
    children: Vec<Node>,
}

fn insert_chain(nodes: &mut Vec<Node>, chain: &[GroupData]) {
    let Some((head, rest)) = chain.split_first() else {
        return;
    };
    let i = match nodes.iter().position(|n| n.group.id == head.id) {
        Some(i) => i,
        None => {
            nodes.push(Node {
                group: head.clone(),
                children: Vec::new(),
            });
            nodes.len() - 1
        }
    };
    insert_chain(&mut nodes[i].children, rest);
}

fn render_node<'a>(
    target: &'a Realm,
    p: &'a Permissions<'_>,
    n: &'a Node,
    full: bool,
    count: &'a (dyn Fn(&str) -> Option<usize> + Sync),
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>> {
    Box::pin(async move {
        let mut subs = Vec::new();
        for c in &n.children {
            subs.push(crate::stack::debug_boxed(|| render_node(target, p, c, full, count)).await?);
        }
        crate::stack::debug_boxed(|| {
            rep_with(target, Some(p), &n.group, full, count(&n.group.id), &subs)
        })
        .await
    })
}

/// `GET groups/count`.
async fn count(request: &Request, p: &Permissions<'_>, target: &Realm) -> Response {
    if let Err(r) = p.require(p.can_list_groups()) {
        return r;
    }
    let search = super::realms::query_param(request, "search");
    if search.is_none() && p.id_filter(crate::authz::evaluation::GROUPS).is_none() {
        let top = bool_param(request, "top").unwrap_or(false);
        return match crate::stack::debug_boxed(|| group_count(target, top)).await {
            Ok(n) => entity(Some(target), format!(r#"{{"count":{n}}}"#)),
            Err(e) => server_error(&e),
        };
    }
    // `getGroupsCountByNameContaining` (`searchForGroupByNameStream(...).count()`) or `getGroupsCount`, partially
    // evaluated: counted over the entries in scope, without loading the groups.
    let filter = p.id_filter(crate::authz::evaluation::GROUPS);
    let counted = match search {
        Some(s) => {
            group_query_count(
                target,
                GroupScope::Realm,
                &NameMatch::containing(&s),
                filter.as_ref(),
            )
            .await
        }
        None => {
            let scope = if bool_param(request, "top").unwrap_or(false) {
                GroupScope::Under(None)
            } else {
                GroupScope::Realm
            };
            crate::stack::debug_boxed(|| {
                group_query_count(target, scope, &NameMatch::Any, filter.as_ref())
            })
            .await
        }
    };
    match counted {
        Ok(n) => entity(Some(target), format!(r#"{{"count":{n}}}"#)),
        Err(e) => server_error(&e),
    }
}

/// `GET groups/{id}/children`.
async fn children(
    request: &Request,
    p: &Permissions<'_>,
    target: &Realm,
    group: &GroupData,
) -> Response {
    let first = match int_param(request, "first") {
        Ok(f) => f.unwrap_or(0),
        Err(()) => return error(Some(target), 404, NOT_FOUND),
    };
    let max = match int_param(request, "max") {
        Ok(m) => m.unwrap_or(10),
        Err(()) => return error(Some(target), 404, NOT_FOUND),
    };
    if let Err(r) = p.require(p.can_view_group(&group.id)) {
        return r;
    }
    // `GroupAdapter.getSubGroupsStream(search, exact, -1, -1)`: `ORDER BY name` in the database collation, partially
    // evaluated, not re-sorted; then `paginatedStream` skips `first` and takes at most `max` (a negative value is
    // ignored). Only the group's children are read, and only until the page is full.
    let filter = p.id_filter(crate::authz::evaluation::GROUPS);
    let search = super::realms::query_param(request, "search").unwrap_or_default();
    let exact = bool_param(request, "exact").unwrap_or(false);
    let brief = bool_param(request, "briefRepresentation").unwrap_or(false);
    let sub_count = default_true(request, "subGroupsCount");
    let m = if exact {
        NameMatch::Like {
            pattern: search,
            lower: false,
        }
    } else {
        NameMatch::containing(&search)
    };
    let skip = first.max(0) as usize;
    let take = (max >= 0).then_some(max as usize);
    let subs = match crate::stack::debug_boxed(|| {
        group_query(
            target,
            GroupScope::Under(Some(&group.id)),
            &m,
            filter.as_ref(),
            skip,
            take,
        )
    })
    .await
    {
        Ok(s) => s,
        Err(e) => return server_error(&e),
    };
    let counts = if sub_count {
        match crate::stack::debug_boxed(|| {
            child_counts(p, target, subs.iter().map(|g| g.id.clone()).collect())
        })
        .await
        {
            Ok(c) => Some(c),
            Err(e) => return server_error(&e),
        }
    } else {
        None
    };
    let mut items = Vec::new();
    for g in &subs {
        let n = counts.as_ref().map(|c| c.get(&g.id).copied().unwrap_or(0));
        match crate::stack::debug_boxed(|| rep_with(target, Some(p), g, !brief, n, &[])).await {
            Ok(j) => items.push(j),
            Err(e) => return server_error(&e),
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `GET groups/{id}/members`: direct members ordered by username.
async fn members(
    request: &Request,
    p: &Permissions<'_>,
    target: &Realm,
    group: &GroupData,
) -> Response {
    let Ok((first, max)) = paging(request) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    if let Err(r) = p.require(p.can_view_members(&group.id)) {
        return r;
    }
    let brief = bool_param(request, "briefRepresentation").unwrap_or(false);
    let rows = match store::backend()
        .select("user_group_membership", &[("group_id", json!(group.id))])
        .await
    {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let mut users = Vec::new();
    for m in rows.iter() {
        // The local storage's members, unvalidated: `importValidation` runs over the page (`members_json`).
        match crate::stack::debug_boxed(|| crate::users::stored_in(&target.id, m.str("user_id")))
            .await
        {
            Ok(Some(u)) => users.push(u),
            Ok(_) => {}
            Err(e) => return server_error(&e),
        }
    }
    // `ORDER BY username` (`JpaUserProvider.java:713`), in the store's collation.
    if let Err(e) = crate::stack::debug_boxed(|| {
        crate::storage::collation::sort_by_key(&mut users, |u| u.username.as_str())
    })
    .await
    {
        return server_error(&e);
    }
    // `UserStorageManager.getGroupMembersStream`: the local members, then the `user-password-map-arq` providers'
    match crate::stack::debug_boxed(|| {
        crate::providers::custom_storage::group_members(&target.id, &group.id)
    })
    .await
    {
        Ok(more) => users.extend(more),
        Err(e) => return server_error(&e),
    }
    // ... and each `ldap` component's group mappers'.
    match crate::stack::debug_boxed(|| {
        crate::ldap::mapper_members(target, &group.name, Some(&group.id), false)
    })
    .await
    {
        Ok(more) => users.extend(more),
        Err(e) => return server_error(&e),
    }
    // Then the federated storage's (`JpaUserFederatedStorageProvider.getMembershipStream`): users of a storage
    // provider joined through `fed_user_group_membership`, each loaded by its `f:` id (a provider that no longer
    // answers drops the member, as `importValidation` does).
    let fed = match store::backend()
        .select(
            "fed_user_group_membership",
            &[("group_id", json!(group.id))],
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let mut fed_ids: Vec<&str> = fed.iter().map(|m| m.str("user_id")).collect();
    // The membership query has no `ORDER BY`; the oracle's store answers in primary key (user id) order.
    fed_ids.sort_unstable();
    for id in fed_ids {
        if !id.starts_with("f:") || users.iter().any(|u| u.id == id) {
            continue;
        }
        match crate::stack::debug_boxed(|| crate::users::by_id(id)).await {
            Ok(Some(u)) => users.push(u),
            Ok(None) => {}
            Err(e) => return server_error(&e),
        }
    }
    // `getGroupMembersStream`: the users query's partial evaluation predicates.
    if let Some(f) = p.users_filter() {
        users.retain(|u| {
            let groups: Vec<String> = u.groups.iter().map(|g| g.id.clone()).collect();
            f.allows(&u.id, &groups)
        });
    }
    let users = paginate(
        users,
        Some(first.unwrap_or(0)),
        Some(max.unwrap_or(super::roles::DEFAULT_MAX_RESULTS)),
    );
    let items =
        match crate::stack::debug_boxed(|| super::users::members_json(target, p, &users, brief))
            .await
        {
            Ok(items) => items,
            Err(e) => return super::users::server_error(&e),
        };
    entity(Some(target), format!("[{}]", items.join(",")))
}

fn bind_group(request: &Request) -> Result<Option<Json>, Response> {
    super::clients::bind(request, &GROUP_REP)
}

/// The event representation of a group body (`JsonSerialization` of the bound `GroupRepresentation`), `id` set
/// when given.
fn group_event_json(body: &Json, id: Option<&str>) -> String {
    let mut members: Vec<(String, Json)> = body.members().map(<[_]>::to_vec).unwrap_or_default();
    if let Some(id) = id {
        members.retain(|(k, _)| k != "id");
        members.insert(0, ("id".into(), Json::String(id.to_owned())));
    }
    if super::clients::member(&members, "subGroups").is_none() {
        members.push(("subGroups".into(), Json::Array(Vec::new())));
    }
    super::clients::serialize(&Json::Object(members), GROUP, &|_, _, t| Some(t)).unwrap_or_default()
}

/// `Map<String, List<String>>` member as (key, values): a repeated key keeps its first position and last value.
fn string_lists(members: &[(String, Json)], name: &str) -> Option<Vec<(String, Vec<String>)>> {
    let Json::Object(entries) = super::clients::member(members, name)? else {
        return None;
    };
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for (k, v) in entries {
        let values: Vec<String> = match v {
            Json::Array(items) => items
                .iter()
                .map(|i| match i.value() {
                    Value::String(s) => s,
                    Value::Null => "null".into(),
                    other => other.to_string(),
                })
                .collect(),
            _ => Vec::new(),
        };
        match out.iter_mut().find(|(x, _)| x == k) {
            Some((_, vs)) => *vs = values,
            None => out.push((k.clone(), values)),
        }
    }
    Some(out)
}

fn attribute_insert(group: &str, name: &str, value: &str) -> Write {
    Write::Insert {
        table: "group_attribute",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("name", json!(name)),
            ("value", json!(value)),
            ("group_id", json!(group)),
        ],
    }
}

/// `GroupResource.updateGroup(rep, model)` for an existing group: name, attributes (when given), description.
async fn update_writes(
    group: &GroupData,
    members: &[(String, Json)],
) -> Result<Vec<Write>, String> {
    let mut writes = Vec::new();
    let mut set: Vec<(&'static str, Value)> = Vec::new();
    if let Some(n) = text_of(members, "name")
        && n != group.name
    {
        set.push(("name", json!(n)));
    }
    if let Some(attrs) = string_lists(members, "attributes") {
        let current = crate::stack::debug_boxed(|| attributes(&group.id)).await?;
        for (k, vs) in &attrs {
            let now: Vec<String> = current
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            // `collectionEquals`: unchanged values are left as stored.
            let mut a = now.clone();
            let mut b = vs.clone();
            a.sort();
            b.sort();
            if a == b {
                continue;
            }
            writes.push(Write::Delete {
                table: "group_attribute",
                key: vec![("group_id", json!(group.id)), ("name", json!(k))],
            });
            for v in vs {
                writes.push(attribute_insert(&group.id, k, v));
            }
        }
        for (k, _) in current
            .iter()
            .filter(|(k, _)| !attrs.iter().any(|(a, _)| a == k))
        {
            writes.push(Write::Delete {
                table: "group_attribute",
                key: vec![("group_id", json!(group.id)), ("name", json!(k))],
            });
        }
    }
    set.push((
        "description",
        text_of(members, "description").map_or(Value::Null, Value::String),
    ));
    writes.insert(
        0,
        Write::Update {
            table: "keycloak_group",
            key: vec![("id", json!(group.id))],
            set,
        },
    );
    Ok(writes)
}

/// `rep.getName()` of a JSON `null` group (`addTopLevelGroup`, `addChild`, `updateGroup`).
fn null_group() -> Response {
    super::uncaught_null(
        None,
        "org.keycloak.representations.idm.GroupRepresentation.getName()",
        "rep",
    )
}

/// `POST groups` (`addTopLevelGroup`) and `POST groups/{id}/children` (`addChild`): a new group, or an existing one
/// (by `id`) moved under the parent.
async fn create(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    parent: Option<&GroupData>,
) -> Response {
    let body = match bind_group(request) {
        Ok(Some(b)) => b,
        Ok(None) => return null_group(),
        Err(r) => return r,
    };
    let p = auth.on(target);
    // `GroupsResource.addTopLevelGroup`: `requireManage()`; `GroupResource.addChild`: `requireManage(group)`.
    let allowed = match parent {
        Some(g) => p.can_manage_group(&g.id),
        None => p.can_manage_groups(),
    };
    if let Err(r) = p.require(allowed) {
        return r;
    }
    let members = body.members().unwrap_or_default();
    let name = text_of(members, "name").unwrap_or_default();
    if name.trim().is_empty() {
        return error_message_in(Some(target), 400, "Group name is missing");
    }
    // A move reads the moved group by id, and a create or a move the namesakes among the new siblings.
    let parent_id = parent.map(|g| g.id.clone());
    let duplicate = || match parent {
        None => error_message_in(
            Some(target),
            409,
            &format!("Top level group named '{name}' already exists."),
        ),
        Some(_) => error_message_in(
            Some(target),
            409,
            &format!("Sibling group named '{name}' already exists."),
        ),
    };
    let path = relative_path(request, target);
    if let Some(id) = text_of(members, "id") {
        // Move an existing group.
        let child = match crate::stack::debug_boxed(|| load_realm_group(target, &id)).await {
            Ok(c) => c,
            Err(e) => return server_error(&e),
        };
        let Some(child) = &child else {
            let org_group =
                match crate::stack::debug_boxed(|| load_organization_group(target, &id)).await {
                    Ok(Some(g)) => g,
                    Ok(None) => return not_found(target, "Could not find child by id"),
                    Err(e) => return server_error(&e),
                };
            // An organization's group is top-level: "moving" it to the top changes nothing and fires no event, so
            // the answer and the admin event are a plain move's. Under a parent, `JpaRealmProvider.moveGroup`
            // flushes (a sibling of the same name is a 409 first) and then fires `GroupPathChangeEvent`, which the
            // organization provider refuses.
            if org_group.parent == parent_id {
                let ev = event(request, auth, target, "GROUP", Operation::Update, &path)
                    .representation(group_event_json(&body, None));
                if let Err(r) =
                    crate::stack::debug_boxed(|| commit(target, Vec::new(), Some(&ev))).await
                {
                    return r;
                }
                return super::no_content(request, Some(target));
            }
            match crate::stack::debug_boxed(|| {
                sibling_exists(
                    target,
                    parent_id.as_deref(),
                    &org_group.name,
                    Some(&org_group.id),
                )
            })
            .await
            {
                Ok(true) => return duplicate(),
                Ok(false) => {}
                Err(e) => return server_error(&e),
            }
            return organization_group_event_refused(target);
        };
        let mut writes = Vec::new();
        let moves = child.parent != parent_id && parent_id.as_deref() != Some(child.id.as_str());
        if moves {
            match crate::stack::debug_boxed(|| {
                sibling_exists(target, parent_id.as_deref(), &child.name, Some(&child.id))
            })
            .await
            {
                Ok(true) => return duplicate(),
                Ok(false) => {}
                Err(e) => return server_error(&e),
            }
            writes.push(Write::Update {
                table: "keycloak_group",
                key: vec![("id", json!(child.id))],
                set: vec![(
                    "parent_group",
                    json!(parent_id.as_deref().unwrap_or(TOP_PARENT)),
                )],
            });
            // `JpaRealmProvider.moveGroup` fires `GroupPathChangeEvent`.
            let moved = GroupData {
                parent: parent_id.clone(),
                ..child.clone()
            };
            match crate::stack::debug_boxed(|| path_change_writes(target, child, &moved)).await {
                Ok(w) => writes.extend(w),
                Err(e) => return server_error(&e),
            }
        }
        let ev = event(request, auth, target, "GROUP", Operation::Update, &path)
            .representation(group_event_json(&body, None));
        if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
            return r;
        }
        return match parent {
            None => super::no_content(request, Some(target)),
            Some(_) => {
                let mut moved = child.clone();
                if moves {
                    moved.parent = parent_id.clone();
                }
                match crate::stack::debug_boxed(|| {
                    rep_with(target, Some(&p), &moved, true, None, &[])
                })
                .await
                {
                    Ok(j) => json_answer(target, 204, j, None),
                    Err(e) => server_error(&e),
                }
            }
        };
    }
    let taken = match crate::stack::debug_boxed(|| {
        sibling_exists(target, parent_id.as_deref(), &name, None)
    })
    .await
    {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    if taken {
        // `SIBLING_NAMES` fails at the flush of the new group's insert.
        crate::stack::debug_boxed(|| {
            crate::storage::h2::flush_violation(
                crate::storage::h2::statements::GROUP_INSERT,
                vec![
                    ("realm_id", json!(target.id)),
                    (
                        "parent_group",
                        json!(parent_id.as_deref().unwrap_or(TOP_PARENT)),
                    ),
                    ("name", json!(name)),
                ],
                Vec::new(),
            )
        })
        .await;
        return duplicate();
    }
    let id = crate::crypto::uuid_v4();
    let description = text_of(members, "description");
    let mut writes = vec![Write::Insert {
        table: "keycloak_group",
        values: vec![
            ("id", json!(id)),
            ("name", json!(name)),
            (
                "parent_group",
                json!(parent_id.as_deref().unwrap_or(TOP_PARENT)),
            ),
            ("realm_id", json!(target.id)),
            ("type", json!(0)),
            (
                "description",
                description.clone().map_or(Value::Null, Value::String),
            ),
        ],
    }];
    if let Some(attrs) = string_lists(members, "attributes") {
        for (k, vs) in attrs {
            for v in vs {
                writes.push(attribute_insert(&id, &k, &v));
            }
        }
    }
    let ev_path = match parent {
        None => format!("{path}/{id}"),
        Some(_) => path.clone(),
    };
    let ev = event(request, auth, target, "GROUP", Operation::Create, &ev_path)
        .representation(group_event_json(&body, Some(&id)));
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    // `GroupsResource.addTopLevelGroup`: `getAbsolutePathBuilder().path(id)`; `GroupResource.addChild`: the target
    // realm's frontend base, then `/admin/realms/{realm}/groups/{id}`.
    let location = match parent {
        None => super::location::below(request, &id),
        Some(_) => super::location::frontend(
            request,
            Some(target),
            &format!(
                "/admin/realms/{}/groups/{id}",
                crate::realm::http::path_segment(&target.name)
            ),
        ),
    };
    match parent {
        None => {
            super::security_headers_only(Response::new(201).header("Location", location), request)
        }
        Some(_) => {
            let created = GroupData {
                id: id.clone(),
                name: name.clone(),
                parent: parent_id.clone(),
                description,
            };
            match crate::stack::debug_boxed(|| {
                rep_with(target, Some(&p), &created, true, None, &[])
            })
            .await
            {
                Ok(j) => json_answer(target, 201, j, Some(location)),
                Err(e) => server_error(&e),
            }
        }
    }
}

/// An entity answer of `addChild` (`@NoCache`, `type(APPLICATION_JSON_TYPE)`: no charset); a 204 drops the entity
/// and its length.
fn json_answer(target: &Realm, status: u16, body: String, location: Option<String>) -> Response {
    let mut r = Response::new(status);
    if status != 204 {
        r = r.header("content-length", body.len().to_string());
    }
    r = r
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "application/json");
    if let Some(l) = location {
        r = r.header("Location", l);
    }
    let r = crate::realm::http::security_headers(r, Some(target), true);
    if status == 204 { r } else { r.body(body) }
}

/// `PUT groups/{id}`.
async fn update(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    group: &GroupData,
) -> Response {
    let body = match bind_group(request) {
        Ok(Some(b)) => b,
        Ok(None) => return null_group(),
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_group(&group.id)) {
        return r;
    }
    let members = body.members().unwrap_or_default();
    let name = text_of(members, "name").unwrap_or_default();
    if name.trim().is_empty() {
        return error_message_in(Some(target), 400, "Group name is missing");
    }
    if let Some(id) = text_of(members, "id")
        && id != group.id
    {
        return error_message_in(Some(target), 400, "Invalid group id");
    }
    if name != group.name {
        // The group's namesakes among its siblings, read by key.
        let taken = match crate::stack::debug_boxed(|| {
            sibling_exists(target, group.parent.as_deref(), &name, Some(&group.id))
        })
        .await
        {
            Ok(t) => t,
            Err(e) => return server_error(&e),
        };
        if taken {
            return error_message_in(
                Some(target),
                409,
                &format!("Sibling group named '{name}' already exists."),
            );
        }
    }
    let mut writes = match crate::stack::debug_boxed(|| update_writes(group, members)).await {
        Ok(w) => w,
        Err(e) => return server_error(&e),
    };
    if name != group.name {
        // `GroupPathChangeEvent` → `GroupConfigPropertyByPathSynchronizer`.
        let renamed = GroupData {
            name: name.clone(),
            ..group.clone()
        };
        match crate::stack::debug_boxed(|| path_change_writes(target, group, &renamed)).await {
            Ok(w) => writes.extend(w),
            Err(e) => return server_error(&e),
        }
    }
    let ev = event(
        request,
        auth,
        target,
        "GROUP",
        Operation::Update,
        &relative_path(request, target),
    )
    .representation(group_event_json(&body, None));
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// `JpaRealmProvider.removeGroup`: memberships, default group, the subgroups (depth first), role mappings,
/// attributes, the group.
pub(crate) fn removal_writes(all: &[GroupData], group: &GroupData, writes: &mut Vec<Write>) {
    let by = |table: &'static str, column: &'static str| Write::Delete {
        table,
        key: vec![(column, json!(group.id))],
    };
    writes.push(by("user_group_membership", "group_id"));
    writes.push(by("fed_user_group_membership", "group_id"));
    writes.push(by("realm_default_groups", "group_id"));
    for c in children_of(all, &group.id) {
        removal_writes(all, c, writes);
    }
    writes.push(by("group_role_mapping", "group_id"));
    writes.push(by("group_attribute", "group_id"));
    writes.push(by("keycloak_group", "id"));
}

/// `DELETE groups/{id}`.
async fn delete(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    group: &GroupData,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_group(&group.id)) {
        return r;
    }
    // The group and the groups below it, each level read by key.
    let all = match crate::stack::debug_boxed(|| load_subtree(target, group)).await {
        Ok(a) => a,
        Err(e) => return server_error(&e),
    };
    // `UserStorageManager.preRemove(realm, group)`: each enabled `user-password-map-arq` component counts it.
    crate::users::pre_remove(&target.id, crate::users::Removal::Group);
    let mut writes = Vec::new();
    // `GroupRemovedEvent` -> `GroupSynchronizer`, for the group and each group below it.
    let removed: Vec<_> = all
        .iter()
        .map(|g| crate::authz::stored::Removed::Group(&g.id))
        .collect();
    match crate::stack::debug_boxed(|| {
        crate::authz::stored::object_removal_writes(target, &removed)
    })
    .await
    {
        Ok(w) => writes.extend(w),
        Err(e) => return server_error(&e),
    }
    removal_writes(&all, group, &mut writes);
    let rep = format!(
        "{{\"id\":{},\"name\":{},\"subGroups\":[]}}",
        json_string(&group.id),
        json_string(&group.name)
    );
    let ev = event(
        request,
        auth,
        target,
        "GROUP",
        Operation::Delete,
        &relative_path(request, target),
    )
    .representation(rep);
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content(request, Some(target))
}

#[cfg(test)]
mod tests {
    use super::{build_path_with, split_path_with};

    /// `KeycloakModelUtilsTest.testSplitPath`.
    #[test]
    fn split_path_follows_keycloak_model_utils() {
        assert_eq!(split_path_with(true, "/parent/child"), ["parent", "child"]);
        assert_eq!(
            split_path_with(true, "/parent~/slash/child"),
            ["parent/slash", "child"]
        );
        assert_eq!(
            split_path_with(true, "/parent~/slash/child~/slash"),
            ["parent/slash", "child/slash"]
        );
        assert_eq!(
            split_path_with(true, "/parent~~/slash/child~/slash"),
            ["parent~/slash", "child/slash"]
        );
        assert_eq!(split_path_with(false, "/parent/child"), ["parent", "child"]);
        assert_eq!(
            split_path_with(false, "/parent~/slash/child"),
            ["parent~", "slash", "child"]
        );
        assert_eq!(
            split_path_with(false, "/parent~/slash/child~/slash"),
            ["parent~", "slash", "child~", "slash"]
        );
        assert_eq!(
            split_path_with(false, "/parent~~/slash/child~/slash"),
            ["parent~~", "slash", "child~", "slash"]
        );
        // `String.split`: no match keeps the input, a match drops trailing empty segments.
        assert_eq!(split_path_with(true, ""), [""]);
        assert_eq!(split_path_with(false, "/"), [""]);
        assert!(split_path_with(false, "///").is_empty());
        assert_eq!(split_path_with(false, "a//"), ["a"]);
    }

    /// `KeycloakModelUtilsTest.testBuildGroupPath`.
    #[test]
    fn build_path_follows_keycloak_model_utils() {
        assert_eq!(build_path_with(true, &["parent", "child"]), "/parent/child");
        assert_eq!(
            build_path_with(true, &["parent/slash", "child/slash"]),
            "/parent~/slash/child~/slash"
        );
        assert_eq!(
            build_path_with(true, &["parent~/slash", "child/slash"]),
            "/parent~~/slash/child~/slash"
        );
        assert_eq!(
            build_path_with(false, &["parent", "child"]),
            "/parent/child"
        );
        assert_eq!(
            build_path_with(false, &["parent/slash", "child/slash"]),
            "/parent/slash/child/slash"
        );
        assert_eq!(
            build_path_with(false, &["parent~/slash", "child/slash"]),
            "/parent~/slash/child/slash"
        );
    }
}
