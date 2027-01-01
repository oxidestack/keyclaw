//! The old suite's LDAP run-on-server lambdas: `org.keycloak.testsuite.federation.ldap.*`, matched by
//! capturing class and synthetic method name (`javap -p` over `integration-arquillian-tests-base-26.5.3-tests.jar`;
//! javac numbers a method's serializable lambdas of one signature hash in source order, `$1` first).
//!
//! Each lambda is a short program of [`Step`]s over `LDAPTestContext.init(session)` (the realm `test` and its first
//! `ldap` provider, whatever realm the request names) and `LDAPTestUtils` (`testsuite-providers`'s
//! `org.keycloak.testsuite.util.LDAPTestUtils`), so a lambda is a table row, not code. `realm.updateComponent` is
//! the component's configuration rows rewritten and the realm reloaded, as the testing endpoints' LDAP setups do
//! ([`super::ldap`]).
//!
//! Boundary: the lambdas of the classes not listed in [`recognise`] answer `ClassNotFoundException`, as before; a
//! body whose Java original throws a Keycloak exception (`ModelException`) answers 500 here (no serialized form is
//! kept for it), where Keycloak serializes the exception.

use std::sync::Arc;

use serde_json::json;

use crate::java::jser::Value;
use crate::json::json_string;
use crate::providers::lambdas::Stop;
use crate::providers::run_on_server::{Answer, Thrown};
use crate::realm::Realm;
use crate::realm::keys::{self, Config};
use crate::realm::model::Component;
use crate::store::Write;

use super::junit4;

const PROVIDERS_INTEGRATION: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPProvidersIntegrationTest";

/// `AbstractLDAPTest.TEST_REALM_NAME`.
const TEST_REALM: &str = "test";

/// `LDAPConstants`' configuration keys the lambdas write.
const SYNC_REGISTRATIONS: &str = "syncRegistrations";
const USERS_DN: &str = "usersDn";
const SEARCH_SCOPE: &str = "searchScope";
const RELATIVE_CREATE_DN: &str = "relativeCreateDn";
const IMPORT_ENABLED: &str = "importEnabled";
const CUSTOM_USER_SEARCH_FILTER: &str = "customUserSearchFilter";
const TRUST_EMAIL: &str = "trustEmail";
const CACHE_POLICY: &str = "cachePolicy";
const MAX_LIFESPAN: &str = "maxLifespan";

/// testSearchWithCustomLDAPFilter's filter.
const USER5_OR_USER6: &str = "(|(mail=user5@email.org)(mail=user6@email.org))";

/// `UserModel.SEARCH`.
const SEARCH_KEY: &str = "keycloak.session.realm.users.query.search";

/// `UserAttributeLDAPStorageMapper`'s keys.
const LDAP_ATTRIBUTE: &str = "ldap.attribute";
const IS_MANDATORY_IN_LDAP: &str = "is.mandatory.in.ldap";
const FORCE_DEFAULT_VALUE: &str = "attribute.force.default";
const ATTRIBUTE_DEFAULT_VALUE: &str = "attribute.default.value";

/// One configuration change: `putSingle(key, value)`, or `remove(key)` for `None`.
type Change = (&'static str, Option<&'static str>);

/// One step of a lambda's body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// `LDAPTestUtils.addLocalUser(session, realm, username, email, password)`.
    AddLocalUser(&'static str, &'static str, &'static str),
    /// `user.setFirstName(first)`, `user.setLastName(last)` of the local user `username`.
    LocalNames(&'static str, &'static str, &'static str),
    /// `session.users().searchForUserStream(realm, new HashMap<>())` each removed (`removeUser`): every local user.
    RemoveAllLocalUsers,
    /// `appRealm.setEditUsernameAllowed(value)`.
    EditUsernameAllowed(bool),
    /// `LDAPTestUtils.addZipCodeLDAPMapper(realm, ldapModel)`.
    ZipCodeMapper,
    /// `LDAPTestUtils.addUserAttributeMapper(realm, ldapModel, name, userModelAttribute, ldapAttribute)`.
    UserAttributeMapper(&'static str, &'static str, &'static str),
    /// `LDAPTestUtils.addOrUpdateGroupMapper(realm, ldapModel, mode, getGroupDescriptionLDAPAttrName(provider))`.
    GroupMapper(&'static str),
    /// `LDAPTestUtils.removeAllLDAPGroups(session, realm, ldapModel, name)` of a group mapper.
    RemoveAllLdapGroups(&'static str),
    /// The first mapper of `provider_id` changed and updated, when the provider has one.
    MapperOfTypeConfig(&'static str, &'static [Change]),
    /// `ctx.getLdapModel().getConfig().putSingle(key, Boolean.toString(<the captured boolean>))`, updated.
    ProviderFlag(&'static str),
    /// `testCommaInUsername`'s fetch: unless the directory is MSAD with `sAMAccountName` usernames (`true`, skip), the
    /// two users added and `false` answered.
    CommaUsers(LdapUser, LdapUser),
    /// [`Step::AddLdapUser`] of the first user when the captured `boolean` is true, else of the second.
    AddLdapUserIf(LdapUser, LdapUser),
    /// `KeycloakModelUtils.createComponentModel(name, ldapModel.getId(), providerId, LDAPStorageMapper, config…)`
    /// and `realm.addComponentModel`.
    AddMapper {
        name: &'static str,
        provider_id: &'static str,
        config: &'static [(&'static str, &'static str)],
    },
    /// [`Step::AddMapper`] after the mapper factory's `validateConfiguration` (`realm.addComponentModel`): a refusal
    /// is thrown as a `ComponentValidationException` and nothing is added.
    AddMapperValidated {
        name: &'static str,
        provider_id: &'static str,
        config: &'static [(&'static str, &'static str)],
    },
    /// `realm.removeComponent(getSubcomponentByName(realm, ldapModel, name))`.
    RemoveMapper(&'static str),
    /// `LDAPTestUtils.removeAllLDAPUsers(ldapProvider, realm)`.
    RemoveAllLdapUsers,
    /// `LDAPTestUtils.removeLDAPUserByUsername(ldapProvider, realm, config, username)`.
    RemoveLdapUser(&'static str),
    /// `LDAPTestUtils.addLDAPUser(ldapProvider, realm, username, first, last, email, null, postalCode…)`, then
    /// `updateLDAPPassword` when a password is given.
    AddLdapUser(LdapUser),
    /// `realm.getClientByClientId(clientId).setDirectAccessGrantsEnabled(true)`.
    DirectGrants(&'static str),
    /// `ctx.getLdapModel()` changed, then `realm.updateComponent(ldapModel)`.
    ProviderConfig(&'static [Change]),
    /// `getSubcomponentByName(realm, ldapModel, name)` changed, then `realm.updateComponent(mapper)`.
    MapperConfig(&'static str, &'static [Change]),
    /// `assertEquals(ldapModel.getId(), session.users().getUserByUsername(realm, username).getFederationLink())`.
    AssertLinked(&'static str),
    /// `assertNull(userLocalStorage(session).getUserByUsername(realm, username))`.
    AssertNoLocalUser(&'static str),
    /// `assertNotNull(user)` and `assertNull(user.getFederationLink())` of `session.users().getUserByUsername`.
    AssertUnlinked(&'static str),
    /// `session.users().searchForUserStream(realm, Map.of(USERNAME, username)).findAny()`: not null, with that
    /// username and email.
    AssertSearchedUser {
        search: &'static str,
        username: &'static str,
        email: &'static str,
    },
    /// The fetch's answer: `ldapProvider.searchForUserStream(realm, Map.of(), -1, -1).count()` as an `Integer`.
    FetchCount,
    /// The fetch's answer: `loadLDAPUserByUsername(realm, username).getAttributeAsString(<the mapper's
    /// ldap.attribute>)`.
    FetchMapperAttribute {
        mapper: &'static str,
        username: &'static str,
    },
    /// The fetch's answer: the entry at the captured DN (base scope), its attribute `name` as a string.
    FetchAttributeAtCapturedDn(&'static str),
    /// `UserStorageUtil.userCache(session).clear()`.
    ClearUserCache,
    /// `session.users().searchForUserStream(realm, Map.of(UserModel.SEARCH, query))` consumed (`count()`), its users
    /// kept for the next [`Step::AssertFirstLoaded`]; with `Some(n)`, `assertEquals(n, <the count>)`.
    Search(&'static str, Option<i64>),
    /// `LDAPTestAsserts.assertLoaded(users.get(0), …)` of the last [`Step::Search`]'s users (`Collectors.toList()`).
    AssertFirstLoaded(Loaded),
    /// `searchForUserStream(realm, Map.of(SEARCH, query)).findFirst().get()`, then `assertLoaded` of it.
    AssertFoundLoaded(&'static str, Loaded),
    /// `LDAPTestAsserts.assertUserImported(provider, realm, username, …)`: `local` reads
    /// `UserStoragePrivateUtil.userLocalStorage(session)` (the stored user, no validation, no provider lookup),
    /// otherwise `session.users()`.
    AssertImported { local: bool, loaded: Loaded },
    /// `assertTrue(searchForUserStream(realm, Map.of(SEARCH, query)).findFirst().get().isEmailVerified())` (or
    /// `assertFalse` for `false`).
    AssertEmailVerified(&'static str, bool),
    /// `ldapProvider.searchForUserByUserAttributeStream(realm, attribute, value)`: `assertEquals(count, size)`, then
    /// each user's `getAttributeStream(attribute)` is exactly `[value]`.
    SearchByAttribute {
        attribute: &'static str,
        value: &'static str,
        count: i64,
    },
    /// The fetch's answer: `session.users().getUserByUsername(realm, username).getId()` (null dereferenced throws).
    FetchUserId(&'static str),
    /// `session.users().getUserById(realm, <captured string n>)`: `assertNotNull` when `present`, else `assertNull`.
    AssertUserByCapturedId(usize, bool),
    /// `assertNotNull(session.users().getUserByUsername(realm, username))`.
    AssertUserExists(&'static str),
    /// `assertNull(session.users().getUserByUsername(realm, username))`.
    AssertNoUser(&'static str),
    /// `session.users().getUserById(realm, <captured string n>)` (`getUserByUsername` of the name for
    /// [`Cached::Username`]) `instanceof CachedUserModel`: `assertTrue` when `cached`, else `assertFalse`.
    AssertCached(Cached, bool),
    /// `(CachedUserModel) session.users().getUserByUsername(realm, username)`, then `assertEquals(postalCode,
    /// user.getFirstAttribute("postal_code"))` and `assertEquals(email, user.getEmail())`.
    AssertCachedProfile {
        username: &'static str,
        postal_code: &'static str,
        email: &'static str,
    },
    /// `loadLDAPUserByUsername(realm, username)`, `setSingleAttribute(attribute, value)` and
    /// `getLdapIdentityStore().update(...)`.
    SetLdapAttribute {
        username: &'static str,
        attribute: &'static str,
        value: &'static str,
    },
    /// `assertEquals([message,] value, session.users().getUserByUsername(realm, username).getFirstAttribute(name))`.
    AssertUserAttribute {
        username: &'static str,
        attribute: &'static str,
        value: Option<&'static str>,
    },
    /// `assertNotNull(user.getAttributes().get(attribute))` (`assertNull` when not `present`) of the user
    /// `session.users()` loads (`local`: of `userLocalStorage(session)`'s stored user).
    AssertAttributePresent {
        username: &'static str,
        attribute: &'static str,
        local: bool,
        present: bool,
    },
    /// `session.users().getUserByUsername(realm, username).removeAttribute(attribute)`: the stored attribute rows go
    /// (a read-only mapper's value stays in the directory).
    RemoveUserAttribute(&'static str, &'static str),
    /// `session.users().searchForUserByUserAttributeStream(realm, attribute, value)`: `assertEquals(1, size)`, the
    /// user's `getAttributes().get(shown)` not null, then the stored user's `shown` attribute null (the search did
    /// not re-import him).
    SearchByAttributeNoReimport {
        attribute: &'static str,
        value: &'static str,
        shown: &'static str,
    },
    /// `assertEquals(message, value, loadLDAPUserByUsername(realm, username).getAttributeAsString(attribute))`.
    AssertLdapAttribute {
        username: &'static str,
        attribute: &'static str,
        value: &'static str,
        message: &'static str,
    },
    /// `UserStorageUtil.userCache(session).evict(realm, session.users().getUserByUsername(realm, username))`.
    EvictUser(&'static str),
    /// testHardcodedAttributeMapperTest's check: `description` null, `desc` not null, starting with `some-` and 35
    /// characters long (`some-` and a random UUID).
    AssertRandomDesc(&'static str),
    /// `getUserByUsername(realm, username).setSingleAttribute(UserModel.USERNAME, value)`: Keycloak stores the
    /// username lower-cased, so a value differing only in case changes nothing.
    SetUsernameCase(&'static str, &'static str),
    /// updateLDAPUsernameTest's fetch: the local `from` asserted, its entry's username attribute set to `to` and its
    /// email to `email` (a rename), the password written; the answer is the local user's id.
    RenameLdapUser {
        from: &'static str,
        to: &'static str,
        email: &'static str,
        password: &'static str,
    },
    /// `assertEquals(<captured string n without quotes>, session.users().getUserByUsername(realm, username).getId())`.
    AssertUserIdIsCaptured(&'static str, usize),
    /// testFullNameMapperWriteOnly's fetch: the mapper `name` (a `user-attribute-ldap-mapper`) removed, a writable
    /// `full-name-ldap-mapper` named `full name` on its LDAP attribute added; the answer is the removed mapper's
    /// `ModelToRepresentation.toRepresentation(session, mapper, true)`.
    FirstNameToFullName(&'static str),
    /// `getUserByUsername(realm, username)`, then `setFirstName(first)` and `setLastName(last)`.
    SetNames(&'static str, &'static str, &'static str),
    /// `assertTrue(session.users().removeUser(realm, session.users().getUserByUsername(realm, username)))`.
    RemoveUser(&'static str),
    /// testReadonly's setters: `setEmail`, `setLastName`, `setFirstName` and `credentialManager().updateCredential`
    /// of the user each throw `ReadOnlyException`, else `Assert.fail("should fail")`.
    AssertReadOnly(&'static str),
    /// `assertEquals(value, realm.getComponent(ldapModel.getId()).getConfig().getFirst(key))`.
    AssertProviderConfig(&'static str, &'static str),
    /// testUnsynced: the user is linked to the provider, `updateCredential(password(value))` stores it locally (a
    /// stored `password` credential that validates), and the directory still binds with `ldap_password`.
    UnsyncedPassword {
        username: &'static str,
        password: &'static str,
        ldap_password: &'static str,
    },
    /// `UserStoragePrivateUtil.userLocalStorage(session)` null for the user, `session.users()` finds it again.
    AssertReimported(&'static str),
    /// `session.users().getUserByUsername(realm, from).setUsername(to)` stored locally (`UNSYNCED`).
    SetLocalUsername(&'static str, &'static str),
    /// `realm.addRole(name)`.
    AddRealmRole(&'static str),
    /// `assertTrue` (`assertFalse` for `false`) of `getUserByUsername(realm, username).hasRole(realm.getRole(role))`.
    AssertHasRole(&'static str, &'static str, bool),
    /// `user.deleteRoleMapping(realm.getRole(role))` throws `ModelException`, else `Assert.fail("Didn't expected to
    /// remove role mapping")`.
    AssertRoleKept(&'static str, &'static str),
    /// `realm.createGroup(<captured string 0>, name)`.
    CreateGroupWithCapturedId(&'static str),
    /// `assertTrue` (`assertFalse`) of `getUserByUsername(realm, username).isMemberOf(realm.getGroupById(<captured
    /// string 0>))`.
    AssertMemberOfCaptured(&'static str, bool),
    /// `user.leaveGroup(realm.getGroupById(<captured string 0>))` throws `ModelException`, else
    /// `Assert.fail("Didn't expected to leave group")`.
    AssertGroupKept(&'static str),
    // The group mapper classes. A group is named by its path (`KeycloakModelUtils.findGroupByPath`),
    // a directory group by its mapper and name (`loadLDAPGroupByName`).
    /// `findGroupByPath(path)` joined (`joinGroup`) by `getUserByUsername(realm, username)`; a `ReadOnlyException` or
    /// `ModelException` is uncaught.
    JoinGroup(&'static str, &'static str),
    /// `leaveGroup` of the user and group.
    LeaveGroup(&'static str, &'static str),
    /// `joinGroup` throws `ReadOnlyException`, else `Assert.fail(...)`.
    AssertJoinReadOnly(&'static str, &'static str),
    /// `leaveGroup` throws `ModelException`, else `Assert.fail(...)`.
    AssertLeaveRefused(&'static str, &'static str),
    /// `assertEquals(name, findGroupByPath(path).getName())`.
    AssertGroupName(&'static str, &'static str),
    /// `assertNotNull(findGroupByPath(path))` (`assertNull` for `false`).
    AssertGroupPath(&'static str, bool),
    /// `user.getGroupsStream().collect(toSet())` (`local`: of `userLocalStorage(session)`'s user): its size when
    /// given, each `has` path in it and each `lacks` path not.
    AssertGroups {
        user: &'static str,
        local: bool,
        size: Option<i64>,
        has: &'static [&'static str],
        lacks: &'static [&'static str],
    },
    /// `assertEquals(count, user.getGroupsCount())`.
    AssertGroupsCount {
        user: &'static str,
        local: bool,
        count: i64,
    },
    /// `assertEquals(count, user.getGroupsStream(search, first, max).count())`.
    AssertGroupsPage {
        user: &'static str,
        local: bool,
        search: &'static str,
        first: i64,
        max: i64,
        count: i64,
    },
    /// `session.users().getGroupMembersStream(realm, findGroupByPath(path), first, max)`: `assertEquals(count, size)`,
    /// then each username among the members' (a set; collection order is not contract).
    AssertMembers {
        path: &'static str,
        first: i64,
        max: i64,
        count: i64,
        usernames: &'static [&'static str],
    },
    /// `groupMapper.addGroupMappingInLDAP` / `LDAPUtils.addMember` with the `groupsMapper`'s membership type and
    /// attributes: the user (by username) made a member of the directory group (by name).
    AddLdapGroupMapping(&'static str, &'static str),
    /// `groupMapper.deleteGroupMappingInLDAP(loadLDAPUserByUsername(username), loadLDAPGroupByName(name))`.
    DeleteLdapGroupMapping(&'static str, &'static str),
    /// `LDAPTestUtils.createLDAPGroup(mapper, session, realm, ldapModel, name[, descriptionAttr, description])`.
    CreateLdapGroup {
        mapper: &'static str,
        name: &'static str,
        description: Option<&'static str>,
    },
    /// `LDAPUtils.addMember(provider, DN, attribute, "not-used", parent, child)`.
    AddLdapMember(Ldap, &'static str, Ldap),
    /// `LDAPUtils.deleteMember(provider, DN, attribute, …, parent, child)`.
    DeleteLdapMember(Ldap, &'static str, Ldap),
    /// `searchObjectInBase(provider, dn, attribute)`: not null, the attribute holds exactly these DNs.
    AssertLdapMembers(Ldap, &'static str, &'static [Ldap]),
    /// `new GroupLDAPStorageMapperFactory().create(session, mapper).syncDataFromFederationProviderToKeycloak(realm)`
    /// (`syncDataFromKeycloakToFederationProvider` with `to_ldap`), the result asserted when given.
    SyncGroups {
        mapper: &'static str,
        to_ldap: bool,
        expect: Option<Counts>,
    },
    /// The sync from the directory throws `ModelException` whose message contains the text, else
    /// `Assert.fail("Not expected group sync to pass")`.
    AssertSyncFails(&'static str, &'static str),
    /// `realm.getTopLevelGroupsStream().forEach(realm::removeGroup)`.
    RemoveTopLevelGroups,
    /// `findGroupByPath(path).getSubGroupsStream()` collected, each `realm.removeGroup`.
    RemoveSubgroups(&'static str),
    /// `realm.createGroup(name[, findGroupByPath(parent)])`, then `setSingleAttribute(descriptionAttr, description)`.
    CreateGroup {
        parent: Option<&'static str>,
        name: &'static str,
        description: Option<&'static str>,
    },
    /// `assertEquals(count, findGroupByPath(path).getSubGroupsStream().count())`.
    AssertSubgroups(&'static str, i64),
    /// `assertEquals(description, findGroupByPath(path).getFirstAttribute(descriptionAttr))` (`assertNull`).
    AssertGroupDescription(&'static str, Option<&'static str>),
    /// `loadLDAPGroupByName(name)` of `groupsMapper`, its description set (`setAttribute(…, null)` for `None`) and
    /// `getLdapIdentityStore().update(group)`.
    SetLdapGroupDescription(&'static str, Option<&'static str>),
    /// `assertNotNull(getGroupMapper(mapper…).loadLDAPGroupByName(name))` (`assertNull` for `false`).
    AssertLdapGroup(&'static str, &'static str, bool),
    /// `assertEquals(getSubcomponentByName(realm, ldapModel, mapper).getConfig().getFirst(key), value)`.
    AssertMapperConfig(&'static str, &'static str, &'static str),
    /// `LDAPTestUtils.addOrUpdateGroupMapper(name, realm, ldapModel, mode, descriptionAttr, options…)`; `{baseDn}`
    /// in an option's value is the provider's base DN.
    GroupMapperWith {
        name: &'static str,
        mode: &'static str,
        options: &'static [(&'static str, &'static str)],
    },
    /// `LDAPTestUtils.addLdapOUinBaseDn(provider, name)`.
    AddOu(&'static str),
    /// `userLocalStorage(session).addUser(realm, username)`: a local user with the realm's defaults.
    AddUser(&'static str),
    /// [`Step::AddLdapUser`] whose `street` is the DN the [`Street`] names.
    AddLdapUserStreet(LdapUser, Street),
    /// `updateConfigOptions(ldapModel, key, <captured string 0>)` and `realm.updateComponent(ldapModel)`.
    ProviderConfigCaptured(&'static str),
    /// testCompositeGroups: `johnkeycloak` member of `hardcoded_group` and of its parent `parent_group`, and holding
    /// `admin-cli`'s `client_role` through them.
    HardcodedCompositeGroups,
    /// test04's fetch on `LDAPSpecialCharsTest`: the provider's `uuidLDAPAttribute` set to the username attribute and
    /// updated; the answer is the previous value.
    UuidIsUsername,
    /// test08: `count` users `user00`… added (`addLDAPUser` with the username as names, `<username>@email.org`,
    /// postal code 1234) and each made a member (`member`) of the directory group `name` of `groupsMapper`.
    AddNumberedMembers(&'static str, usize),
    /// test08's ranged read: `searchObjectInBase(group, member)` has the attribute, not range-complete, with fewer
    /// than `count` values and the current range the last index.
    AssertRangedMembers(&'static str, usize),
    /// test08's checks of the big group at `path`: each `user00`… has the group, `getGroupMembersStream(0, count)` is
    /// all of them, and pages of 10 add up to them.
    AssertNumberedMembers(&'static str, usize),
    // The role mapper classes. A role is named by [`RoleRef`]; a directory role by its mapper and name
    // (`loadLDAPRoleByName`).
    /// `realm.addClient(clientId)` / `session.clients().addClient(realm, clientId)`.
    AddClient(&'static str),
    /// `realm.removeClient(getClientByClientId(clientId).getId())`.
    RemoveClient(&'static str),
    /// `client.setClientId(to)` and `updateClient()` of the client `from`.
    RenameClient(&'static str, &'static str),
    /// `LDAPTestUtils.addOrUpdateRoleLDAPMappers(realm, ldapModel, mode)`: `realmRolesMapper` and `financeRolesMapper`.
    RoleMappers(&'static str),
    /// `LDAPTestUtils.removeAllLDAPRoles(session, realm, ldapModel, mapper)`.
    RemoveAllLdapRoles(&'static str),
    /// `LDAPTestUtils.createLDAPRole(session, realm, ldapModel, mapper, name)`.
    CreateLdapRole(&'static str, &'static str),
    /// `if (realm.getRole(name) == null) realm.addRole(name)`.
    EnsureRealmRole(&'static str),
    /// `getUserByUsername(realm, username).grantRole(role)`: the role mappers' proxy first, then the database.
    GrantRole(&'static str, RoleRef),
    /// `deleteRoleMapping(role)` likewise; a `ModelException` is uncaught.
    DeleteRole(&'static str, RoleRef),
    /// `deleteRoleMapping(role)` throws `ModelException`, else `Assert.fail(message)`.
    AssertDeleteRefused(&'static str, RoleRef, &'static str),
    /// The user's role mappings as a set (`local`: of `userLocalStorage(session)`'s user): its size when given, each
    /// `has` role in it and each `lacks` role not (`contains(null)` is false).
    AssertRoles {
        user: &'static str,
        local: bool,
        view: View,
        size: Option<i64>,
        has: &'static [RoleRef],
        lacks: &'static [RoleRef],
    },
    /// `assertThat(<the mappings' names as a set>, containsInAnyOrder(names))` (`empty()` for none).
    AssertRoleNames(&'static str, View, &'static [&'static str]),
    /// `assertNotNull(role)`, then `getRoleMembersStream(realm, role)`'s usernames as a set equal these.
    AssertRoleMembers(RoleRef, &'static [&'static str]),
    /// `assertThat(role, nullValue())`.
    AssertNoRole(RoleRef),
    /// `getRoleMapper(getSubcomponentByName(realm, ldapModel, mapper), …).addRoleMappingInLDAP(role,
    /// loadLDAPUserByUsername(realm, username))`.
    AddLdapRoleMapping(&'static str, &'static str, &'static str),
    /// `deleteRoleMappingInLDAP(ldapUser, loadLDAPRoleByName(role))` of that mapper.
    DeleteLdapRoleMapping(&'static str, &'static str, &'static str),
    /// `UserStoragePrivateUtil.runPeriodicSync(factory, new UserStorageProviderModel(ldapModel))`.
    PeriodicSync,
    /// [`Step::AddLdapUser`] whose `street` is the DN of the mapper's directory role.
    AddLdapUserRoleStreet(LdapUser, &'static str, &'static str),
    /// `session.users().addUser(realm, username)`: the `ldap` provider registers the user when it synchronises
    /// registrations (`LDAPStorageProvider.addUser`: the default role granted and the default groups joined through
    /// the proxy), else a local user.
    RegisterUser(&'static str),
    /// `realm.addToDefaultRoles(realm.getRole(name))`.
    AddDefaultRole(&'static str),
    /// `assertTrue` (`assertFalse`) of `getUserByUsername(realm, username).hasRole(role)`.
    AssertUserHasRole(&'static str, RoleRef, bool),
    /// testCompositeRoles: `hardcoded_role` is a composite of exactly `admin-cli`'s `client_role`.
    AssertHardcodedComposite,
    // `LDAPSyncTest`.
    /// `UserStoragePrivateUtil.runFullSync(factory, ldapModel)` (`runPeriodicSync` when not `full`), the result's
    /// counters asserted when given (`assertSyncEquals` or one `assertEquals`), and with `some_failed`
    /// `assertTrue(result.getFailed() > 0)`.
    UserSync {
        full: bool,
        expect: Counts,
        some_failed: bool,
    },
    /// test01: `assertTrue(ldapModel.getLastSync() > 0)`, then each of `getUserStorageProvidersStream()`: an `ldap`
    /// provider's `getLastSync() > 0`, any other's `assertEquals(0, …)`.
    AssertLastSync,
    /// `loadLDAPUserByUsername(realm, username)`, `setSingleAttribute(attribute, <captured string n>)`, `update`.
    SetLdapAttributeCaptured(&'static str, &'static str, usize),
    /// test03: `loadLDAPUserByUsername(realm, from)`, its `getUsernameLdapAttribute()` set to `to` and its `mail` to
    /// `email`, `update` (a rename of the entry).
    RenameLdapUsername {
        from: &'static str,
        to: &'static str,
        email: &'static str,
    },
    /// test03: `assertEquals(userLocalStorage.getUserByUsername(realm, username).getAttributeStream(LDAP_ID)
    /// .findFirst().get(), loadLDAPUserByUsername(realm, username).getUuid())`.
    AssertLdapIdIsUuid(&'static str),
    /// The fetch's answer: this string (a constant the Java body returns).
    AnswerString(&'static str),
    /// test08: `loadLDAPGroupByName(name)` of `groupsMapper`, its first RDN attribute set to `to`, its description
    /// set, `LDAPTestUtils.updateLDAPGroup` (a rename of the entry).
    RenameLdapGroup {
        name: &'static str,
        to: &'static str,
        description: &'static str,
    },
    /// test09's fetch: the answer is a `HashMap` of these provider configuration keys to their current first values
    /// (JSON; a missing value is `null`).
    FetchProviderConfig(&'static [&'static str]),
    /// `LDAPTestUtils.addLdapOU(provider, name)`: an `organizationalUnit` below the users DN.
    AddOuBelowUsers(&'static str),
    /// `ctx.getLdapModel().getConfig().putSingle(USERS_DN, prefix + usersDn)` and `updateComponent`.
    PrefixUsersDn(&'static str),
    /// test09: [`Step::AddLdapUser`] with the users DN prefixed by `ou=<ou>,` for it, the users DN put back after.
    AddLdapUserBelow(LdapUser, &'static str),
    /// `session.users().removeImportedUsers(realm, ldapModel.getId())`: the local users linked to the provider.
    RemoveImportedUsers,
    /// `LDAPIdentityStore.remove` of the entry at `prefix` + the captured map's `usersDn` (with what is below it).
    RemoveEntryBelowCapturedUsersDn(&'static str),
    /// Each entry of the captured map put on the provider's configuration (`remove` for a null value), updated.
    RestoreCapturedProviderConfig,
    /// test09: the `username` mapper's `ldap.attribute` set to the provider's `getUsernameLdapAttribute()`, updated.
    UsernameMapperToUsernameAttribute,
    /// `session.users().addUser(realm, username)` (`setEnabled(true)`): a bare local user, stored at once.
    AddBareLocalUser(&'static str),
    /// `session.users().removeUser(realm, session.users().getUserByUsername(realm, username))` of a local user.
    RemoveLocalUser(&'static str),
    /// `session.users().searchForUserStream(realm, Map.of(UserModel.SEARCH, query), 0, 10)`: `assertTrue` that the
    /// usernames contain each of these.
    AssertSearchContains(&'static str, &'static [&'static str]),
    /// testMultipleLDAPProviders: a copy of the first provider's model, named `name`, its users DN with `from`
    /// replaced by `to` (`String.replace`), added with `realm.addComponentModel` (`onCreate` gives it the default
    /// mappers), then the user added through the new provider (its own mappers).
    AddCopiedLdapProvider {
        name: &'static str,
        from: &'static str,
        to: &'static str,
        user: LdapUser,
    },
    // The attribute and mapper classes.
    /// The lambda captures this many arguments (strings) its steps do not read: a no-op that fixes the arity.
    Captures(usize),
    /// LDAPCountQueryTest: `realm.addComponentModel` of a `user-password-props-arq` provider named `user-props` with
    /// `priority` 1, `propertyFile` <captured string 1> and `federatedStorage` false.
    AddUserPropsProvider,
    /// `FlowUtil.inCurrentRealm(session).copyBrowserFlow(alias)`.
    CopyBrowserFlow(&'static str),
    /// LDAPUserMultipleCredentialTest: `selectFlow(alias).inForms(forms -> forms.clear()` a required username form and
    /// a required sub-flow of an alternative password form and an alternative OTP form`).defineAsBrowserFlow()`.
    AlternativeCredentialsFlow(&'static str),
    /// `getUserByUsername(realm, username).credentialManager().createStoredCredential(OTPCredentialModel.createHOTP(
    /// secret, 6, 0, "HmacSHA1"))`.
    AddHotp(&'static str, &'static str),
    /// `LDAPTestUtils.addLdapUser(session, realm, provider, username, null, user -> { setEnabled; setEmailVerified })`:
    /// `ldapProvider.addUser`, then the two setters through the mappers (`Boolean.toString` in their attributes).
    AddLdapUserFlags {
        username: &'static str,
        enabled: bool,
        email_verified: bool,
    },
    /// `getUserByUsername(realm, username)`: not null, then `isEnabled()` / `isEmailVerified()` when given.
    AssertUserFlags {
        username: &'static str,
        enabled: Option<bool>,
        email_verified: Option<bool>,
    },
    /// `assertTrue` (`assertFalse`) of `Boolean.parseBoolean(loadLDAPUserByUsername(username)
    /// .getAttributeAsString(attribute))`.
    AssertLdapBool(&'static str, &'static str, bool),
    /// `getUserByUsername(realm, username).setAttribute(name, values)` (`None` for null).
    SetUserAttribute {
        username: &'static str,
        attribute: &'static str,
        values: Option<&'static [&'static str]>,
    },
    /// `getUserByUsername(realm, username).getAttributeStream(name)`: with `ordered`, `assertEquals(values, list)`;
    /// otherwise the same size and each value in it (`containsInAnyOrder`; collection order is not contract).
    AssertUserValues {
        username: &'static str,
        attribute: &'static str,
        values: &'static [&'static str],
        ordered: bool,
    },
    /// LDAPMultipleAttributesTest.testModel: `getUserByUsername(realm, username)`, its email and first name equal
    /// these and its last name is one of `last`.
    AssertNames {
        username: &'static str,
        email: &'static str,
        first: &'static str,
        last: &'static [&'static str],
    },
    /// `loadLDAPUserByUsername(realm, username).setAttribute(attribute, values)` and `getLdapIdentityStore().update`.
    SetLdapValues(&'static str, &'static str, &'static [&'static str]),
    /// LDAPMultipleAttributesTest's `ldap-portal` client: OIDC, redirect URIs `/ldap-portal` and `/ldap-portal/*`,
    /// management URL `/ldap-portal`, the `postalCode` and `street` claim mappers, the realm role `user` in scope and
    /// the secret `password`.
    LdapPortalClient,
    /// `assertNull(userLocalStorage(session).getUserById(realm, getUserByUsername(realm, username).getId()))`.
    AssertNotStoredLocally(&'static str),
    /// `assumeThat(userLocalStorage(session).getUserByUsername(realm, username), is(not(nullValue())))`.
    AssertStoredLocally(&'static str),
    /// LDAPNoCacheTest: `put(ALWAYS_READ_VALUE_FROM_LDAP, true)` and `updateComponent` of each
    /// `user-attribute-ldap-mapper` of the provider.
    AlwaysReadAttributeMappers,
    /// LDAPNoCacheTest.checkEmailAddressMultipleVariants: the user named by captured string 0 is not null and its
    /// `getEmail()`, `getAttributes().get(EMAIL)` and `getAttributeStream(EMAIL)` are captured string 1.
    AssertEmailCaptured,
    /// The fetch's answer: `LDAPConstants.VENDOR_ACTIVE_DIRECTORY.equals(<the provider's vendor>)` as a `Boolean`.
    AnswerVendorIsAd,
    /// LDAPNoMSADTest: `loadLDAPUserByUsername(realm, username)`, `setRdnAttributeName(attribute)` (`add`: also
    /// `addRdnAttributeName`), `update`; then `assertEquals(rdn, john2.getDn().getFirstRdn().toString())`.
    SetRdn {
        username: &'static str,
        attribute: &'static str,
        add: bool,
        rdn: &'static str,
    },
    /// `getUserByUsername(realm, username)`, then `setEmail(email)`, `setFirstName(first)`, `setLastName(last)`.
    SetProfile {
        username: &'static str,
        email: &'static str,
        first: &'static str,
        last: &'static str,
    },
    /// `getUserByUsername(realm, from).setUsername(to)`.
    SetUsername(&'static str, &'static str),
    /// LdapUsernameAttributeTest: the user not null and federated, with this username, email, first and last name,
    /// and its entry's first RDN value the username.
    AssertLinkedProfile {
        username: &'static str,
        email: &'static str,
        first: &'static str,
        last: &'static str,
    },
    /// `assertNotNull(getUserByUsername(realm, username).getFederationLink())`.
    AssertFederated(&'static str),
    /// `LDAPTestUtils.updateLDAPPassword(provider, loadLDAPUserByUsername(username), password)`.
    SetLdapPassword(&'static str, &'static str),
    /// The mapper's configuration changed, then `realm.updateComponent(mapper)` throws `ComponentValidationException`
    /// (caught), else `Assert.fail("Not expected to successfully update mapper")`.
    AssertMapperUpdateRefused(&'static str, &'static [Change]),
    /// The fetch's answer: the id of the provider's mapper `name`.
    FetchMapperId(&'static str),
    /// LDAPBinaryAttributesTest.test02ReadOnly: `LDAPUtils.addUserToLDAP` of `johnphoto` (John Photo,
    /// john@photo.org) with its `jpegPhoto` model attribute the test's base64 JPEG.
    AddLdapPhotoUser,
    /// `assertThat(userLocalStorage(session).getUserById(realm, <captured string 0>).getAttributes().get(name),
    /// is(nullValue()))`.
    AssertNoLocalAttributeOfCaptured(&'static str),
    /// The lambda is a `RunOnServer`: whatever a fetch step left as the answer is dropped (204).
    DiscardAnswer,
    /// `session.users().removeUser(realm, getUserByUsername(realm, username))`, its result not asserted.
    RemoveUserUnchecked(&'static str),
}

/// A role a role mapper lambda names: `realm.getRole(name)` or `getClientByClientId(clientId).getRole(name)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoleRef {
    Realm(&'static str),
    Client(&'static str, &'static str),
}

/// Which of a user's role mappings [`Step::AssertRoles`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    /// `getRoleMappingsStream()`.
    All,
    /// `getRealmRoleMappingsStream()`.
    Realm,
    /// `getClientRoleMappingsStream(getClientByClientId(clientId))`.
    Client(&'static str),
}

/// A directory entry a group mapper lambda names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ldap {
    /// `loadLDAPGroupByName(name)` of the mapper.
    Group(&'static str, &'static str),
    /// `loadLDAPUserByUsername(realm, username)`.
    User(&'static str),
    /// A DN below the users DN with the provider's RDN attribute and this value (an entry that does not exist).
    UnderUsersDn(&'static str),
    /// `group.getDn().getParentDn()` with this first RDN added (an entry that does not exist).
    BesideGroup(&'static str, &'static str),
    /// `LDAPDn.fromString(dn)`.
    Dn(&'static str),
}

/// What [`Step::AddLdapUserStreet`] writes as the street.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Street {
    /// `loadLDAPGroupByName(name).getDn().toString()` of `groupsMapper`.
    GroupDn(&'static str),
    /// The prefix, then `groupsMapper`'s groups DN with `ou=Groups` replaced by `ou=OtherGroupBaseDN`.
    OtherBase(&'static str),
}

/// `LDAPTestAsserts.assertSyncEquals(result, added, updated, removed, failed)`; `None` is not asserted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Counts {
    added: Option<i32>,
    updated: Option<i32>,
    removed: Option<i32>,
    failed: Option<i32>,
}

const fn counts(added: i32, updated: i32, removed: i32, failed: i32) -> Option<Counts> {
    Some(Counts {
        added: Some(added),
        updated: Some(updated),
        removed: Some(removed),
        failed: Some(failed),
    })
}

/// Which user [`Step::AssertCached`] loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cached {
    /// `getUserById` of the captured string at this index.
    CapturedId(usize),
    /// `getUserByUsername`.
    Username(&'static str),
}

/// `LDAPTestAsserts.assertLoaded`'s expectations: the user is not null, then first name, last name, email and the
/// first `postal_code` attribute equal these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Loaded {
    username: &'static str,
    first: Option<&'static str>,
    last: Option<&'static str>,
    email: Option<&'static str>,
    postal_code: Option<&'static str>,
}

const fn loaded(
    username: &'static str,
    first: &'static str,
    last: &'static str,
    email: &'static str,
    postal_code: &'static str,
) -> Loaded {
    Loaded {
        username,
        first: Some(first),
        last: Some(last),
        email: Some(email),
        postal_code: Some(postal_code),
    }
}

/// `LDAPTestUtils.addLDAPUser(provider, realm, username, first, last, email, null, postalCode)` without a password.
const fn plain(
    username: &'static str,
    first: &'static str,
    last: &'static str,
    email: &'static str,
    postal_code: &'static str,
) -> Step {
    AddLdapUser(LdapUser::new(
        username,
        first,
        last,
        email,
        Some(postal_code),
        None,
    ))
}

/// `assertUserImported(userLocalStorage(session), …)` of [`plain`]'s user.
const fn imported_locally(
    username: &'static str,
    first: &'static str,
    last: &'static str,
    email: &'static str,
    postal_code: &'static str,
) -> Step {
    AssertImported {
        local: true,
        loaded: loaded(username, first, last, email, postal_code),
    }
}

use Step::*;

/// `LDAPTestUtils.addLDAPUser`'s arguments, and the password `updateLDAPPassword` writes after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LdapUser {
    username: &'static str,
    first: &'static str,
    last: &'static str,
    email: Option<&'static str>,
    street: Option<&'static str>,
    postal_code: Option<&'static str>,
    /// `otherAttrs`.
    other: &'static [(&'static str, &'static str)],
    password: Option<&'static str>,
}

impl LdapUser {
    const fn new(
        username: &'static str,
        first: &'static str,
        last: &'static str,
        email: &'static str,
        postal_code: Option<&'static str>,
        password: Option<&'static str>,
    ) -> LdapUser {
        LdapUser {
            username,
            first,
            last,
            email: Some(email),
            street: None,
            postal_code,
            other: &[],
            password,
        }
    }

    const fn street(mut self, street: &'static str) -> LdapUser {
        self.street = Some(street);
        self
    }

    const fn without_email(mut self) -> LdapUser {
        self.email = None;
        self
    }

    const fn other(mut self, other: &'static [(&'static str, &'static str)]) -> LdapUser {
        self.other = other;
        self
    }
}

/// `afterImportTestRealm` of `LDAPProvidersIntegrationTest` (and of its no-import subclass, which inherits it).
const INTEGRATION_SETUP: &[Step] = &[
    AddLocalUser("marykeycloak", "mary@test.com", "password-app"),
    ZipCodeMapper,
    RemoveAllLdapUsers,
    AddLdapUser(LdapUser::new(
        "johnkeycloak",
        "John",
        "Doe",
        "john@email.org",
        Some("1234"),
        Some("Password1"),
    )),
    AddLdapUser(LdapUser::new(
        "existing",
        "Existing",
        "Foo",
        "existing@email.org",
        Some("5678"),
        None,
    )),
    DirectGrants("test-app"),
];

/// `LDAPProvidersIntegrationTest`'s lambdas: synthetic method name to body.
const PROVIDERS_INTEGRATION_LAMBDAS: &[(&str, &[Step])] = &[
    ("lambda$afterImportTestRealm$26a8868a$1", INTEGRATION_SETUP),
    (
        "lambda$testSyncRegistrationOff$26a8868a$1",
        &[ProviderConfig(&[(SYNC_REGISTRATIONS, Some("false"))])],
    ),
    (
        "lambda$testSyncRegistrationOff$26a8868a$2",
        &[ProviderConfig(&[(SYNC_REGISTRATIONS, Some("true"))])],
    ),
    (
        "lambda$testSyncRegistrationWithCreateDNRelativeToBaseDN$26a8868a$1",
        &[ProviderConfig(&[
            (USERS_DN, Some("dc=keycloak,dc=org")),
            // `String.valueOf(SearchControls.SUBTREE_SCOPE)`.
            (SEARCH_SCOPE, Some("2")),
            (RELATIVE_CREATE_DN, Some("ou=People")),
        ])],
    ),
    (
        "lambda$testSyncRegistrationWithCreateDNRelativeToBaseDN$b0e94649$1",
        &[FetchCount],
    ),
    (
        "lambda$testSyncRegistrationWithCreateDNRelativeToBaseDN$26a8868a$2",
        &[ProviderConfig(&[
            (USERS_DN, Some("ou=People,dc=keycloak,dc=org")),
            (SEARCH_SCOPE, None),
            (RELATIVE_CREATE_DN, None),
        ])],
    ),
    (
        "lambda$testSyncRegistrationForceDefault$b12a6bb2$1",
        &[FetchMapperAttribute {
            mapper: "last name",
            username: "newuser1",
        }],
    ),
    (
        "lambda$testSyncRegistrationEmailRDNNoDefault$26a8868a$1",
        &[
            MapperConfig(
                "email",
                &[
                    (IS_MANDATORY_IN_LDAP, Some("true")),
                    (FORCE_DEFAULT_VALUE, Some("false")),
                ],
            ),
            AddMapper {
                name: "hardcodedAttr-description",
                provider_id: "hardcoded-ldap-attribute-mapper",
                config: &[
                    ("ldap.attribute.name", "description"),
                    ("ldap.attribute.value", "some-${RANDOM}"),
                ],
            },
        ],
    ),
    (
        "lambda$testSyncRegistrationEmailRDNNoDefault$62c99e41$1",
        &[FetchMapperAttribute {
            mapper: "email",
            username: "newuser1",
        }],
    ),
    (
        "lambda$testSyncRegistrationEmailRDNNoDefault$f4fd07dd$1",
        &[FetchAttributeAtCapturedDn("description")],
    ),
    (
        "lambda$testSyncRegistrationEmailRDNNoDefault$26a8868a$2",
        &[
            MapperConfig(
                "email",
                &[
                    (IS_MANDATORY_IN_LDAP, Some("false")),
                    (FORCE_DEFAULT_VALUE, None),
                ],
            ),
            RemoveMapper("hardcodedAttr-description"),
        ],
    ),
    (
        "lambda$testSyncRegistrationEmailRDNDefaultValue$26a8868a$1",
        &[MapperConfig(
            "email",
            &[
                (IS_MANDATORY_IN_LDAP, Some("true")),
                (ATTRIBUTE_DEFAULT_VALUE, Some("empty@keycloak.org")),
            ],
        )],
    ),
    (
        "lambda$testSyncRegistrationEmailRDNDefaultValue$62c99e41$1",
        &[FetchMapperAttribute {
            mapper: "email",
            username: "newuser1",
        }],
    ),
    (
        "lambda$testSyncRegistrationEmailRDNDefaultValue$26a8868a$2",
        &[MapperConfig(
            "email",
            &[
                (IS_MANDATORY_IN_LDAP, Some("false")),
                (ATTRIBUTE_DEFAULT_VALUE, None),
            ],
        )],
    ),
    (
        "lambda$testRemoveImportedUsers$26a8868a$1",
        &[AssertLinked("johnkeycloak")],
    ),
    (
        "lambda$testRemoveImportedUsers$26a8868a$2",
        &[AssertNoLocalUser("johnkeycloak")],
    ),
    (
        "lambda$zzTestUnlinkUsers$26a8868a$1",
        &[AssertLinked("johnkeycloak")],
    ),
    (
        "lambda$zzTestUnlinkUsers$26a8868a$2",
        &[AssertUnlinked("johnkeycloak")],
    ),
    (
        "lambda$caseInSensitiveImport$26a8868a$1",
        &[
            AddLdapUser(LdapUser::new(
                "JBrown2",
                "John",
                "Brown2",
                "jbrown2@email.org",
                Some("1234"),
                Some("Password1"),
            )),
            AddLdapUser(LdapUser::new(
                "jbrown3",
                "John",
                "Brown3",
                "JBrown3@email.org",
                Some("1234"),
                Some("Password1"),
            )),
        ],
    ),
    (
        "lambda$caseInsensitiveSearch$26a8868a$1",
        &[
            AddLdapUser(LdapUser::new(
                "JBrown4",
                "John",
                "Brown4",
                "jbrown4@email.org",
                Some("1234"),
                Some("Password1"),
            )),
            AddLdapUser(LdapUser::new(
                "jbrown5",
                "John",
                "Brown5",
                "JBrown5@Email.org",
                Some("1234"),
                Some("Password1"),
            )),
        ],
    ),
    (
        "lambda$testUsernameAndEmailCaseSensitiveIfImportDisabled$26a8868a$1",
        &[
            ProviderConfig(&[(IMPORT_ENABLED, Some("false"))]),
            AddLdapUser(LdapUser::new(
                "JBrown8",
                "John",
                "Brown8",
                "JBrown8@Email.org",
                Some("1234"),
                Some("Password1"),
            )),
            AssertSearchedUser {
                search: "JBrown8",
                username: "JBrown8",
                email: "JBrown8@Email.org",
            },
            ProviderConfig(&[(IMPORT_ENABLED, Some("true"))]),
        ],
    ),
    (
        "lambda$testUsernameAndEmailCaseInSensitiveIfImportEnabled$26a8868a$1",
        &[
            ProviderConfig(&[(IMPORT_ENABLED, Some("true"))]),
            AddLdapUser(LdapUser::new(
                "JBrown9",
                "John",
                "Brown9",
                "JBrown9@Email.org",
                Some("1234"),
                Some("Password1"),
            )),
            AssertSearchedUser {
                search: "JBrown9",
                username: "jbrown9",
                email: "jbrown9@email.org",
            },
        ],
    ),
    (
        "lambda$testCommaInUsername$861c4c91$1",
        &[CommaUsers(
            LdapUser::new(
                "john,comma",
                "John",
                "Comma",
                "johncomma@email.org",
                Some("12387"),
                Some("Password1"),
            ),
            LdapUser::new(
                "john+plus,comma",
                "John",
                "Plus",
                "johnplus@email.org",
                Some("12387"),
                Some("Password1"),
            ),
        )],
    ),
    (
        "lambda$testImportExistingUserFromLDAP$26a8868a$1",
        &[
            AddLdapUser(LdapUser::new(
                "marykeycloak",
                "Mary1",
                "Kelly1",
                "mary1@email.org",
                Some("123"),
                None,
            )),
            AddLdapUser(LdapUser::new(
                "mary-duplicatemail",
                "Mary2",
                "Kelly2",
                "mary@test.com",
                Some("123"),
                None,
            )),
            AddLdapUser(
                LdapUser::new(
                    "marynoemail",
                    "Mary1",
                    "Kelly1",
                    "",
                    Some("123"),
                    Some("Password1"),
                )
                .without_email(),
            ),
        ],
    ),
    ("lambda$deleteFederationLink$26a8868a$1", &[ZipCodeMapper]),
    (
        "lambda$testLDAPUserDeletionImport$26a8868a$1",
        &[
            RemoveLdapUser("maryjane"),
            AddLdapUser(LdapUser::new(
                "maryjane",
                "mary",
                "yram",
                "mj@testing.redhat.cz",
                Some("12398"),
                Some("Password1"),
            )),
        ],
    ),
    (
        "lambda$testLDAPUserDeletionImport$26a8868a$2",
        &[RemoveLdapUser("maryjane"), Search("mary yram", Some(0))],
    ),
    (
        "lambda$testSearch$26a8868a$1",
        &[
            plain("username1", "John1", "Doel1", "user1@email.org", "121"),
            plain("username2", "John2", "Doel2", "user2@email.org", "122"),
            plain("username3", "John3", "Doel3", "user3@email.org", "123"),
            plain("username4", "John4", "Doel4", "user4@email.org", "124"),
            plain("username11", "John11", "Doel11", "user11@email.org", "124"),
            AssertNoLocalUser("username1"),
            AssertNoLocalUser("username2"),
            AssertNoLocalUser("username3"),
            AssertNoLocalUser("username4"),
            Search("\"username1\"", Some(1)),
            imported_locally("username1", "John1", "Doel1", "user1@email.org", "121"),
            Search("user2@email.org", Some(1)),
            imported_locally("username2", "John2", "Doel2", "user2@email.org", "122"),
            Search("Doel3", Some(1)),
            imported_locally("username3", "John3", "Doel3", "user3@email.org", "123"),
            Search("John4 Doel4", Some(1)),
            imported_locally("username4", "John4", "Doel4", "user4@email.org", "124"),
            Search("*11*", Some(1)),
            imported_locally("username11", "John11", "Doel11", "user11@email.org", "124"),
            Search("John)", Some(0)),
        ],
    ),
    (
        "lambda$testSearchWithCustomLDAPFilter$26a8868a$1",
        &[ProviderConfig(&[(
            CUSTOM_USER_SEARCH_FILTER,
            Some(USER5_OR_USER6),
        )])],
    ),
    (
        "lambda$testSearchWithCustomLDAPFilter$26a8868a$2",
        &[
            plain("username5", "John5", "Doel5", "user5@email.org", "125"),
            plain("username6", "John6", "Doel6", "user6@email.org", "126"),
            plain("username7", "John7", "Doel7", "user7@email.org", "127"),
            Search("user5@email.org", None),
            imported_locally("username5", "John5", "Doel5", "user5@email.org", "125"),
            Search("John6 Doel6", None),
            imported_locally("username6", "John6", "Doel6", "user6@email.org", "126"),
            Search("user7@email.org", None),
            Search("John7 Doel7", None),
            AssertNoLocalUser("username7"),
            ProviderConfig(&[(CUSTOM_USER_SEARCH_FILTER, None)]),
        ],
    ),
    (
        "lambda$testSearchWithCustomLDAPFilter$21ed56d3$1",
        &[FetchUserId("username5")],
    ),
    (
        "lambda$testSearchWithCustomLDAPFilter$21ee3f91$1",
        &[FetchUserId("username7")],
    ),
    (
        "lambda$testSearchWithCustomLDAPFilter$26a8868a$3",
        &[
            ClearUserCache,
            ProviderConfig(&[(CUSTOM_USER_SEARCH_FILTER, Some(USER5_OR_USER6))]),
        ],
    ),
    (
        "lambda$testSearchWithCustomLDAPFilter$ae0de9a8$1",
        &[
            ClearUserCache,
            AssertUserByCapturedId(0, true),
            AssertUserByCapturedId(1, false),
            ProviderConfig(&[(CUSTOM_USER_SEARCH_FILTER, None)]),
        ],
    ),
    (
        "lambda$testSearchByAttributes$26a8868a$1",
        &[
            plain("username8", "John8", "Doel8", "user8@email.org", "80330340"),
            plain("username9", "John9", "Doel9", "user9@email.org", "80330340"),
            plain("username10", "John10", "Doel10", "user10@email.org", "1210"),
            AssertNoLocalUser("username8"),
            AssertNoLocalUser("username9"),
            AssertNoLocalUser("username10"),
            SearchByAttribute {
                attribute: "postal_code",
                value: "80330340",
                count: 2,
            },
            imported_locally("username8", "John8", "Doel8", "user8@email.org", "80330340"),
            imported_locally("username9", "John9", "Doel9", "user9@email.org", "80330340"),
            AssertNoLocalUser("username10"),
        ],
    ),
    (
        "lambda$testSearchWithPartiallyCachedUser$26a8868a$1",
        &[ClearUserCache],
    ),
    (
        "lambda$testSearchWithPartiallyCachedUser$26a8868a$2",
        &[AssertUserExists("johnkeycloak")],
    ),
    (
        "lambda$testEmailVerifiedFromImport$26a8868a$1",
        &[
            ProviderConfig(&[(TRUST_EMAIL, Some("true"))]),
            plain("testUserVerified", "John", "Email", "john@test.com", "1234"),
        ],
    ),
    (
        "lambda$testEmailVerifiedFromImport$26a8868a$2",
        &[AssertEmailVerified("john@test.com", true)],
    ),
    (
        "lambda$testEmailVerifiedFromImport$26a8868a$3",
        &[
            ProviderConfig(&[(TRUST_EMAIL, Some("false"))]),
            plain(
                "testUserNotVerified",
                "John",
                "Email",
                "john2@test.com",
                "1234",
            ),
        ],
    ),
    (
        "lambda$testEmailVerifiedFromImport$26a8868a$4",
        &[AssertEmailVerified("john2@test.com", false)],
    ),
    (
        "lambda$testCacheUser$2a62ccdc$1",
        &[
            ProviderConfig(&[(CACHE_POLICY, Some("NO_CACHE"))]),
            plain(
                "testCacheUser",
                "John",
                "Cached",
                "johndirect@test.com",
                "1234",
            ),
            FetchUserId("testCacheUser"),
        ],
    ),
    (
        "lambda$testCacheUser$704d859a$1",
        &[AssertCached(Cached::CapturedId(0), false)],
    ),
    ("lambda$testCacheUser$26a8868a$1", MAX_LIFESPAN_TEN_MINUTES),
    (
        "lambda$testCacheUser$704d859a$2",
        &[AssertCached(Cached::CapturedId(0), true)],
    ),
    (
        "lambda$testCacheUser$704d859a$3",
        &[AssertCached(Cached::CapturedId(0), true)],
    ),
    (
        "lambda$testCacheUser$26a8868a$2",
        &[AssertCached(Cached::Username("thor"), false)],
    ),
    (
        "lambda$testAlwaysReadValueFromLdapCached$26a8868a$1",
        &[john_sn("sn-modified")],
    ),
    (
        "lambda$testAlwaysReadValueFromLdapCached$26a8868a$2",
        &[john_sn("Doe")],
    ),
    (
        "lambda$testAlwaysReadValueFromLdapNoCache$26a8868a$1",
        &[ProviderConfig(&[(CACHE_POLICY, Some("NO_CACHE"))])],
    ),
    (
        "lambda$testAlwaysReadValueFromLdapNoCache$26a8868a$2",
        &[john_sn("sn-modified")],
    ),
    (
        "lambda$testAlwaysReadValueFromLdapNoCache$26a8868a$3",
        &[
            john_sn("Doe"),
            ProviderConfig(&[
                (CACHE_POLICY, Some("MAX_LIFESPAN")),
                (MAX_LIFESPAN, Some("600000")),
            ]),
        ],
    ),
    (
        "lambda$testLDAPUserRefreshCache$26a8868a$1",
        &[ClearUserCache],
    ),
    (
        "lambda$testLDAPUserRefreshCache$26a8868a$2",
        &[
            plain(
                "johndirect",
                "John",
                "Direct",
                "johndirect@email.org",
                "1234",
            ),
            AssertUserAttribute {
                username: "johndirect",
                attribute: "postal_code",
                value: Some("1234"),
            },
            RemoveLdapUser("johndirect"),
        ],
    ),
    (
        "lambda$testLDAPUserRefreshCache$26a8868a$3",
        &[AssertCachedProfile {
            username: "johndirect",
            postal_code: "1234",
            email: "johndirect@email.org",
        }],
    ),
    (
        "lambda$testLDAPUserRefreshCache$26a8868a$4",
        &[AssertNoUser("johndirect")],
    ),
    (
        "lambda$testCaseSensitiveAttributeName$26a8868a$1",
        &[
            plain("johnzip", "John", "Zip", "johnzip@email.org", "12398"),
            RemoveMapper("zipCodeMapper"),
            UserAttributeMapper("zipCodeMapper-cs", "postal_code", "POstalCode"),
            AssertUserAttribute {
                username: "johnzip",
                attribute: "postal_code",
                value: Some("12398"),
            },
        ],
    ),
    (
        "lambda$testCaseSensitiveAttributeName$26a8868a$2",
        &[AssertLdapAttribute {
            username: "johnzip",
            attribute: "POstalCode",
            value: "9876",
            message: "Incorrect postal code",
        }],
    ),
    (
        "lambda$testHardcodedAttributeMapperTest$26a8868a$1",
        &[AddMapper {
            name: "hardcodedAttr-description",
            provider_id: "hardcoded-ldap-attribute-mapper",
            config: &[
                ("ldap.attribute.name", "description"),
                ("ldap.attribute.value", "some-${RANDOM}"),
            ],
        }],
    ),
    (
        "lambda$testHardcodedAttributeMapperTest$26a8868a$2",
        &[
            AssertImported {
                local: false,
                loaded: Loaded {
                    username: "register123",
                    first: Some("firstName"),
                    last: Some("lastName"),
                    email: Some("email34@check.cz"),
                    postal_code: None,
                },
            },
            AssertUserAttribute {
                username: "register123",
                attribute: "desc",
                value: None,
            },
            AssertUserAttribute {
                username: "register123",
                attribute: "description",
                value: None,
            },
            RemoveMapper("hardcodedAttr-description"),
            UserAttributeMapper("desc-attribute-mapper", "desc", "description"),
            MapperConfig(
                "desc-attribute-mapper",
                &[("always.read.value.from.ldap", Some("true"))],
            ),
        ],
    ),
    (
        "lambda$testHardcodedAttributeMapperTest$26a8868a$3",
        &[
            EvictUser("register123"),
            AssertRandomDesc("register123"),
            RemoveMapper("desc-attribute-mapper"),
        ],
    ),
    (
        "lambda$testUserAttributeLDAPStorageMapperHandlingUsernameLowercasing$26a8868a$1",
        &[SetUsernameCase("johnkeycloak", "JohnKeycloak")],
    ),
    (
        "lambda$updateLDAPUsernameTest$26a8868a$1",
        &[AddLdapUser(LdapUser::new(
            "beckybecks",
            "Becky",
            "Becks",
            "becky-becks@email.org",
            Some("123"),
            Some("Password1"),
        ))],
    ),
    (
        "lambda$updateLDAPUsernameTest$29ccb6ca$1",
        &[RenameLdapUser {
            from: "beckybecks",
            to: "beckyupdated",
            email: "becky-updated@email.org",
            password: "MyChangedPassword11",
        }],
    ),
    (
        "lambda$updateLDAPUsernameTest$e955b108$1",
        &[
            AssertNoUser("beckybecks"),
            AssertUserIdIsCaptured("beckyupdated", 0),
        ],
    ),
    (
        "lambda$testHardcodedRoleMapper$26a8868a$1",
        &[
            AddRealmRole("hardcoded-role"),
            AssertHasRole("johnkeycloak", "hardcoded-role", false),
            AddMapper {
                name: "hardcoded role",
                provider_id: "hardcoded-ldap-role-mapper",
                config: &[("role", "hardcoded-role")],
            },
        ],
    ),
    (
        "lambda$testHardcodedRoleMapper$26a8868a$2",
        &[
            AssertHasRole("johnkeycloak", "hardcoded-role", true),
            AssertRoleKept("johnkeycloak", "hardcoded-role"),
            RemoveMapper("hardcoded role"),
        ],
    ),
    (
        "lambda$testHardcodedGroupMapper$59a09bc5$1",
        &[
            CreateGroupWithCapturedId("hardcoded-group"),
            AssertMemberOfCaptured("johnkeycloak", false),
            AddMapper {
                name: "hardcoded group",
                provider_id: "hardcoded-ldap-group-mapper",
                config: &[("group", "hardcoded-group")],
            },
        ],
    ),
    (
        "lambda$testHardcodedGroupMapper$59a09bc5$2",
        &[
            AssertMemberOfCaptured("johnkeycloak", true),
            AssertGroupKept("johnkeycloak"),
            RemoveMapper("hardcoded group"),
        ],
    ),
    (
        "lambda$testReadonly$26a8868a$1",
        &[ProviderConfig(&[(EDIT_MODE, Some("READ_ONLY"))])],
    ),
    (
        "lambda$testReadonly$26a8868a$2",
        &[AssertReadOnly("johnkeycloak"), RemoveUser("johnkeycloak")],
    ),
    (
        "lambda$testReadonly$26a8868a$3",
        &[
            ProviderConfig(&[(EDIT_MODE, Some("WRITABLE"))]),
            AssertProviderConfig(EDIT_MODE, "WRITABLE"),
        ],
    ),
    (
        "lambda$testUnsynced$26a8868a$1",
        &[ProviderConfig(&[(EDIT_MODE, Some("UNSYNCED"))])],
    ),
    (
        "lambda$testUnsynced$26a8868a$2",
        &[UnsyncedPassword {
            username: "johnkeycloak",
            password: "Candycand1",
            ldap_password: "Password1",
        }],
    ),
    (
        "lambda$testUnsynced$26a8868a$3",
        &[RemoveUser("johnkeycloak"), AssertReimported("johnkeycloak")],
    ),
    (
        "lambda$testUnsynced$26a8868a$4",
        &[SetLocalUsername("johnkeycloak", "johnkeycloak-renamed")],
    ),
    (
        "lambda$testUnsynced$26a8868a$5",
        &[
            ProviderConfig(&[(EDIT_MODE, Some("WRITABLE"))]),
            AssertProviderConfig(EDIT_MODE, "WRITABLE"),
        ],
    ),
];

/// `setCachePolicy(MAX_LIFESPAN)` and `setMaxLifespan(600000)`, updated.
const MAX_LIFESPAN_TEN_MINUTES: &[Step] = &[ProviderConfig(&[
    (CACHE_POLICY, Some("MAX_LIFESPAN")),
    (MAX_LIFESPAN, Some("600000")),
])];

/// The `sn` of `johnkeycloak`'s entry set directly in the directory.
const fn john_sn(value: &'static str) -> Step {
    SetLdapAttribute {
        username: "johnkeycloak",
        attribute: "sn",
        value,
    }
}

const PROVIDERS_INTEGRATION_NO_IMPORT: &str =
    "org.keycloak.testsuite.federation.ldap.noimport.LDAPProvidersIntegrationNoImportTest";

/// `LDAPProvidersIntegrationNoImportTest`'s own lambdas (the inherited ones are captured by the superclass).
const PROVIDERS_INTEGRATION_NO_IMPORT_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$testSearch$26a8868a$1",
        &[
            plain("username1", "John1", "Doel1", "user1@email.org", "121"),
            plain("username2", "John2", "Doel2", "user2@email.org", "122"),
            plain("username3", "John3", "Doel3", "user3@email.org", "123"),
            plain("username4", "John4", "Doel4", "user4@email.org", "124"),
            plain("username8", "John8", "Doel8", "user8@email.org", "124"),
            Search("username1", Some(1)),
            AssertFirstLoaded(loaded(
                "username1",
                "John1",
                "Doel1",
                "user1@email.org",
                "121",
            )),
            Search("user2@email.org", Some(1)),
            AssertFirstLoaded(loaded(
                "username2",
                "John2",
                "Doel2",
                "user2@email.org",
                "122",
            )),
            Search("Doel3", Some(1)),
            AssertFirstLoaded(loaded(
                "username3",
                "John3",
                "Doel3",
                "user3@email.org",
                "123",
            )),
            Search("John4 Doel4", Some(1)),
            AssertFirstLoaded(loaded(
                "username4",
                "John4",
                "Doel4",
                "user4@email.org",
                "124",
            )),
            Search("*8*", Some(1)),
            AssertFirstLoaded(loaded(
                "username8",
                "John8",
                "Doel8",
                "user8@email.org",
                "124",
            )),
        ],
    ),
    (
        "lambda$testFullNameMapperWriteOnly$78cdb781$1",
        &[
            AssertNoUser("fullname"),
            plain("fullname", "James Dee", "Dee", "fullname@email.org", "4578"),
            FirstNameToFullName("first name"),
        ],
    ),
    (
        "lambda$testFullNameMapperWriteOnly$26a8868a$1",
        &[
            AssertImported {
                local: false,
                loaded: loaded("fullname", "James", "Dee", "fullname@email.org", "4578"),
            },
            MapperConfig("full name", &[("write.only", Some("true"))]),
        ],
    ),
    (
        "lambda$testFullNameMapperWriteOnly$26a8868a$2",
        &[SetNames("fullname", "James2", "Dee2")],
    ),
    (
        "lambda$testFullNameMapperWriteOnly$26a8868a$3",
        &[
            AssertImported {
                local: false,
                loaded: Loaded {
                    username: "fullname",
                    first: None,
                    last: Some("Dee2"),
                    email: Some("fullname@email.org"),
                    postal_code: Some("4578"),
                },
            },
            RemoveUser("fullname"),
            RemoveMapper("full name"),
        ],
    ),
    (
        "lambda$testSearchWithCustomLDAPFilter$26a8868a$1",
        &[ProviderConfig(&[(
            CUSTOM_USER_SEARCH_FILTER,
            Some(USER5_OR_USER6),
        )])],
    ),
    (
        "lambda$testSearchWithCustomLDAPFilter$26a8868a$2",
        &[
            plain("username5", "John5", "Doel5", "user5@email.org", "125"),
            plain("username6", "John6", "Doel6", "user6@email.org", "126"),
            plain("username7", "John7", "Doel7", "user7@email.org", "127"),
            AssertFoundLoaded(
                "user5@email.org",
                loaded("username5", "John5", "Doel5", "user5@email.org", "125"),
            ),
            AssertFoundLoaded(
                "John6 Doel6",
                loaded("username6", "John6", "Doel6", "user6@email.org", "126"),
            ),
            Search("user7@email.org", Some(0)),
            Search("John7 Doel7", Some(0)),
            ProviderConfig(&[(CUSTOM_USER_SEARCH_FILTER, None)]),
        ],
    ),
];

const READ_ONLY_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPReadOnlyTest";
const ADMIN_REST_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPAdminRestApiTest";
const ACCOUNT_REST_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPAccountRestApiTest";
const USER_PROFILE_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPUserProfileTest";
const SAML_LETTER_CASE_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPSamlIdPInitiatedVaryingLetterCaseTest";
const PAGINATION_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPSearchForUsersPaginationTest";
const SYNC_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPSyncTest";

const EDIT_MODE: &str = "editMode";

/// `johnkeycloak` as most classes' setup adds him.
const JOHN: LdapUser = LdapUser::new(
    "johnkeycloak",
    "John",
    "Doe",
    "john@email.org",
    Some("1234"),
    Some("Password1"),
);

const READ_ONLY_LAMBDAS: &[(&str, &[Step])] = &[(
    "lambda$afterImportTestRealm$26a8868a$1",
    &[
        ZipCodeMapper,
        RemoveAllLdapUsers,
        AddLdapUser(JOHN),
        AddLdapUser(LdapUser::new(
            "existing",
            "Existing",
            "Foo",
            "existing@email.org",
            Some("5678"),
            None,
        )),
        DirectGrants("test-app"),
        MapperOfTypeConfig(
            "msad-user-account-control-mapper",
            &[("always.read.enabled.value.from.ldap", Some("false"))],
        ),
        ProviderConfig(&[(EDIT_MODE, Some("READ_ONLY"))]),
    ],
)];

const ADMIN_REST_LAMBDAS: &[(&str, &[Step])] = &[(
    "lambda$afterImportTestRealm$26a8868a$1",
    &[
        AddLocalUser("marykeycloak", "mary@test.com", "password-app"),
        ZipCodeMapper,
        RemoveAllLdapUsers,
        AddLdapUser(JOHN),
    ],
)];

const ACCOUNT_REST_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$e36983c5$1",
        &[
            RemoveAllLdapUsers,
            // `ldapRule.isEmbeddedServer()`: a `pwdChangedTime` in 2200, no postal code.
            AddLdapUserIf(
                LdapUser::new(
                    "johnkeycloak",
                    "John",
                    "Doe",
                    "john@email.org",
                    None,
                    Some("Password1"),
                )
                .other(&[("pwdChangedTime", "22000101000000Z")]),
                JOHN,
            ),
        ],
    ),
    (
        "lambda$testUpdateProfileSimple$26a8868a$1",
        &[EditUsernameAllowed(false)],
    ),
    (
        "lambda$testIgnoreReadOnlyAttributes$26a8868a$1",
        &[EditUsernameAllowed(false)],
    ),
];

const USER_PROFILE_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            AddLocalUser("marykeycloak", "mary@test.com", "Password1"),
            LocalNames("marykeycloak", "Mary", "Kelly"),
            ZipCodeMapper,
            RemoveAllLdapUsers,
            AddLdapUser(JOHN),
            AddLdapUser(LdapUser::new(
                "johnkeycloak2",
                "John",
                "Doe",
                "john2@email.org",
                Some("1234"),
                Some("Password1"),
            )),
        ],
    ),
    (
        "lambda$testMultipleLDAPProviders$26a8868a$1",
        &[AddCopiedLdapProvider {
            name: "other-ldap",
            from: "People",
            to: "OtherPeople",
            user: LdapUser::new(
                "anotherjohn",
                "AnotherJohn",
                "AnotherDoe",
                "anotherjohn@email.org",
                Some("1234"),
                Some("Password1"),
            ),
        }],
    ),
    (
        "lambda$setLDAPReadOnly$26a8868a$1",
        &[ProviderConfig(&[(EDIT_MODE, Some("READ_ONLY"))])],
    ),
    (
        "lambda$setLDAPWritable$26a8868a$1",
        &[ProviderConfig(&[(EDIT_MODE, Some("WRITABLE"))])],
    ),
    (
        "lambda$setLDAPImportDisabled$26a8868a$1",
        &[ProviderConfig(&[(IMPORT_ENABLED, Some("false"))])],
    ),
    (
        "lambda$setLDAPImportEnabled$26a8868a$1",
        &[ProviderConfig(&[(IMPORT_ENABLED, Some("true"))])],
    ),
    (
        "lambda$testUsernameRespectFormatFromExternalStore$8809bd7b$1",
        &[AnswerVendorIsAd],
    ),
    (
        "lambda$testUsernameRespectFormatFromExternalStoreAD$8809bd7b$1",
        &[AnswerVendorIsAd],
    ),
    (
        "lambda$testUsernameRespectFormatFromExternalStore$3e15afd0$1",
        &[
            UserAttributeMapper("givename-mapper", "username", "givenName"),
            MapperConfig("givename-mapper", &[(ALWAYS_READ, Some("true"))]),
            RemoveMapper("username"),
            ProviderConfig(&[
                (USERNAME_LDAP_ATTRIBUTE, Some("givenName")),
                (RDN_LDAP_ATTRIBUTE, Some("givenName")),
            ]),
            AddLdapUser(
                LdapUser::new(
                    "JOHNKEYCLOAK3",
                    "John",
                    "Doe",
                    "john3@email.org",
                    None,
                    Some("Password1"),
                )
                .other(&[("givenName", "JOHNKEYCLOAK3")]),
            ),
            Captures(1),
        ],
    ),
];

const SAML_LETTER_CASE_LAMBDAS: &[(&str, &[Step])] = &[(
    "lambda$afterImportTestRealm$26a8868a$1",
    &[
        RemoveAllLdapUsers,
        AddLdapUser(
            LdapUser::new(
                "JdOe",
                "Joe",
                "Doe",
                "jdoe@keycloak.org",
                Some("Post code"),
                Some("P@ssw0rd!"),
            )
            .street("Street"),
        ),
    ],
)];

/// `LDAPSearchForUsersPaginationTest`'s users: `john`, `john00`, `john01` with a street and a password, the rest
/// without.
const fn paged(
    username: &'static str,
    first: &'static str,
    last: &'static str,
    email: &'static str,
) -> Step {
    AddLdapUser(LdapUser::new(
        username,
        first,
        last,
        email,
        Some("1234"),
        None,
    ))
}

const fn paged_with_password(
    username: &'static str,
    first: &'static str,
    last: &'static str,
    email: &'static str,
) -> Step {
    AddLdapUser(
        LdapUser::new(username, first, last, email, Some("1234"), Some("password"))
            .street("Acacia Avenue"),
    )
}

const PAGINATION_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$setLDAPEnabled$4e7dae25$1",
        &[ProviderFlag("enabled")],
    ),
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            UserAttributeMapper("streetMapper", "street", "street"),
            RemoveAllLdapUsers,
            RemoveAllLocalUsers,
            paged_with_password("john", "Some", "Some", "john14@email.org"),
            paged_with_password("john00", "john", "Doe", "john0@email.org"),
            paged_with_password("john01", "john", "Doe", "john1@email.org"),
            paged("john02", "john", "Doe", "john2@email.org"),
            paged("john03", "john", "Doe", "john3@email.org"),
            paged("john04", "john", "Doe", "john4@email.org"),
            paged("john05", "Some", "john", "john5@email.org"),
            paged("john06", "Some", "john", "john6@email.org"),
            paged("john07", "Some", "john", "john7@email.org"),
            paged("john08", "Some", "john", "john8@email.org"),
            paged("john09", "Some", "john", "john9@email.org"),
            paged("john10", "Some", "Some", "john10@email.org"),
            paged("john11", "Some", "Some", "john11@email.org"),
            paged("john12", "Some", "Some", "john12@email.org"),
            paged("john13", "Some", "Some", "john13@email.org"),
        ],
    ),
    // testSearchByUserAttributeDoesNotTriggerUserReimport: `bwayne` is added to the directory, imported
    // by username with the mapper's `createTimestamp` removed from the stored user, then a by-attribute search finds
    // him without importing him again (GHI #32870).
    (
        "lambda$testSearchByUserAttributeDoesNotTriggerUserReimport$26a8868a$1",
        &[AddLdapUser(
            LdapUser::new(
                "bwayne",
                "Bruce",
                "Wayne",
                "bwayne@waynecorp.com",
                Some("666"),
                None,
            )
            .street("Gotham Avenue"),
        )],
    ),
    (
        "lambda$testSearchByUserAttributeDoesNotTriggerUserReimport$26a8868a$2",
        &[
            AssertNoLocalUser("bwayne"),
            AssertUserExists("bwayne"),
            AssertAttributePresent {
                username: "bwayne",
                attribute: "createTimestamp",
                local: false,
                present: true,
            },
            RemoveUserAttribute("bwayne", "createTimestamp"),
            AssertAttributePresent {
                username: "bwayne",
                attribute: "createTimestamp",
                local: true,
                present: false,
            },
        ],
    ),
    (
        "lambda$testSearchByUserAttributeDoesNotTriggerUserReimport$26a8868a$3",
        &[SearchByAttributeNoReimport {
            attribute: "street",
            value: "Gotham Avenue",
            shown: "createTimestamp",
        }],
    ),
];

const fn paged_street(
    username: &'static str,
    first: &'static str,
    last: &'static str,
    email: &'static str,
) -> Step {
    AddLdapUser(
        LdapUser::new(username, first, last, email, Some("1234"), None).street("Acacia Avenue"),
    )
}

const PAGINATION_NO_IMPORT_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.noimport.LDAPSearchForUsersPaginationNoImportTest";

/// `LDAPSearchForUsersPaginationNoImportTest`: the local users go first, no passwords are set.
const PAGINATION_NO_IMPORT_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$setLDAPEnabled$4e7dae25$1",
        &[ProviderFlag("enabled")],
    ),
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            UserAttributeMapper("streetMapper", "street", "street"),
            RemoveAllLocalUsers,
            RemoveAllLdapUsers,
            paged_street("john", "Some", "Some", "john14@email.org"),
            paged_street("john00", "john", "Doe", "john0@email.org"),
            paged_street("john01", "john", "Doe", "john1@email.org"),
            paged("john02", "john", "Doe", "john2@email.org"),
            paged("john03", "john", "Doe", "john3@email.org"),
            paged("john04", "john", "Doe", "john4@email.org"),
            paged("john05", "Some", "john", "john5@email.org"),
            paged("john06", "Some", "john", "john6@email.org"),
            paged("john07", "Some", "john", "john7@email.org"),
            paged("john08", "Some", "john", "john8@email.org"),
            paged("john09", "Some", "john", "john9@email.org"),
            paged("john10", "Some", "Some", "john10@email.org"),
            paged("john11", "Some", "Some", "john11@email.org"),
            paged("john12", "Some", "Some", "john12@email.org"),
            paged("john13", "Some", "Some", "john13@email.org"),
        ],
    ),
];

/// `LDAPSyncTest`'s `user1`..`user5` (`"User" + i + "FN"`, postal code `"12" + i`).
const fn sync_user(i: usize) -> Step {
    const NAMES: [(&str, &str, &str, &str, &str); 5] = [
        ("user1", "User1FN", "User1LN", "user1@email.org", "121"),
        ("user2", "User2FN", "User2LN", "user2@email.org", "122"),
        ("user3", "User3FN", "User3LN", "user3@email.org", "123"),
        ("user4", "User4FN", "User4LN", "user4@email.org", "124"),
        ("user5", "User5FN", "User5LN", "user5@email.org", "125"),
    ];
    let (u, f, l, e, p) = NAMES[i - 1];
    AddLdapUser(LdapUser::new(u, f, l, e, Some(p), Some("Password1")))
}

const SYNC_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            GroupMapper("LDAP_ONLY"),
            RemoveAllLdapGroups("groupsMapper"),
            ProviderConfig(&[(SYNC_REGISTRATIONS, Some("false"))]),
        ],
    ),
    (
        "lambda$afterImportTestRealm$26a8868a$2",
        &[
            AddLocalUser("marykeycloak", "mary@test.com", "password-app"),
            ZipCodeMapper,
            RemoveAllLdapUsers,
            sync_user(1),
            sync_user(2),
            sync_user(3),
            sync_user(4),
            sync_user(5),
        ],
    ),
    // test01LDAPSync. The `Awaitility` bodies (`$4`, `$6`, `$7`) are retried by the test until they pass.
    (
        "lambda$test01LDAPSync$26a8868a$1",
        &[full_sync(counts(5, 0, 0, 0))],
    ),
    (
        "lambda$test01LDAPSync$26a8868a$2",
        &[
            imported_locally("user1", "User1FN", "User1LN", "user1@email.org", "121"),
            imported_locally("user2", "User2FN", "User2LN", "user2@email.org", "122"),
            imported_locally("user3", "User3FN", "User3LN", "user3@email.org", "123"),
            imported_locally("user4", "User4FN", "User4LN", "user4@email.org", "124"),
            imported_locally("user5", "User5FN", "User5LN", "user5@email.org", "125"),
            AssertLastSync,
        ],
    ),
    (
        "lambda$test01LDAPSync$26a8868a$3",
        &[
            plain("user6", "User6FN", "User6LN", "user6@email.org", "126"),
            set_ldap("user5", MAIL, "user5Updated@email.org"),
            set_ldap("user5", POSTAL_CODE, "521"),
            imported_locally("user5", "User5FN", "User5LN", "user5@email.org", "125"),
            AssertNoLocalUser("user6"),
            changed_sync(counts(1, 1, 0, 0)),
        ],
    ),
    (
        "lambda$test01LDAPSync$26a8868a$4",
        &[changed_sync(counts(0, 0, 0, 0))],
    ),
    (
        "lambda$test01LDAPSync$26a8868a$5",
        &[
            set_ldap("user5", MAIL, "user5Updated@email.org"),
            set_ldap("user5", POSTAL_CODE, "5213"),
        ],
    ),
    (
        "lambda$test01LDAPSync$26a8868a$6",
        &[changed_sync(counts(0, 1, 0, 0))],
    ),
    (
        "lambda$test01LDAPSync$26a8868a$7",
        &[changed_sync(counts(0, 0, 0, 0))],
    ),
    (
        "lambda$test01LDAPSync$26a8868a$8",
        &[
            imported_locally(
                "user5",
                "User5FN",
                "User5LN",
                "user5updated@email.org",
                "5213",
            ),
            imported_locally("user6", "User6FN", "User6LN", "user6@email.org", "126"),
        ],
    ),
    // test02duplicateUsernameAndEmailSync.
    (
        "lambda$test02duplicateUsernameAndEmailSync$26a8868a$1",
        &[
            AddLocalUser("user7", "user7@email.org", "password"),
            plain(
                "user7",
                "User7FN",
                "User7LN",
                "user7-something@email.org",
                "126",
            ),
        ],
    ),
    (
        "lambda$test02duplicateUsernameAndEmailSync$26a8868a$2",
        &[
            full_sync(failed(1)),
            RemoveLdapUser("user7"),
            plain(
                "user7-something",
                "User7FNN",
                "User7LNL",
                "user7@email.org",
                "126",
            ),
        ],
    ),
    (
        "lambda$test02duplicateUsernameAndEmailSync$26a8868a$3",
        &[
            full_sync(failed(1)),
            AssertNoLocalUser("user7-something"),
            set_ldap("user7-something", MAIL, "user7-changed@email.org"),
            full_sync(failed(0)),
        ],
    ),
    (
        "lambda$test02duplicateUsernameAndEmailSync$26a8868a$4",
        &[imported_locally(
            "user7-something",
            "User7FNN",
            "User7LNL",
            "user7-changed@email.org",
            "126",
        )],
    ),
    // testSyncAfterDeletingUserInLDAPWithSameEmail: the postal codes are empty strings.
    (
        "lambda$testSyncAfterDeletingUserInLDAPWithSameEmail$26a8868a$1",
        &[
            plain("luser10", "User10", "User10", "luser10@email.org", ""),
            plain("luser11", "User11", "User11", "luser11@email.org", ""),
        ],
    ),
    (
        "lambda$testSyncAfterDeletingUserInLDAPWithSameEmail$26a8868a$2",
        &[RemoveLdapUser("luser11")],
    ),
    (
        "lambda$testSyncAfterDeletingUserInLDAPWithSameEmail$beb10e9c$1",
        &[SetLdapAttributeCaptured("luser10", MAIL, 0)],
    ),
    (
        "lambda$testSyncAfterDeletingUserInLDAPWithSameEmail$26a8868a$3",
        &[full_sync(failed(0))],
    ),
    // test03LDAPSyncWhenUsernameChanged.
    (
        "lambda$test03LDAPSyncWhenUsernameChanged$26a8868a$1",
        &[
            plain(
                "beckybecks",
                "Becky",
                "Becks",
                "becky-becks@email.org",
                "123",
            ),
            full_sync(failed(0)),
        ],
    ),
    (
        "lambda$test03LDAPSyncWhenUsernameChanged$26a8868a$2",
        &[
            RenameLdapUsername {
                from: "beckybecks",
                to: "beckyupdated",
                email: "becky-updated@email.org",
            },
            imported_locally(
                "beckybecks",
                "Becky",
                "Becks",
                "becky-becks@email.org",
                "123",
            ),
            changed_sync(failed(0)),
        ],
    ),
    (
        "lambda$test03LDAPSyncWhenUsernameChanged$26a8868a$3",
        &[
            AssertImported {
                local: false,
                loaded: loaded(
                    "beckyupdated",
                    "Becky",
                    "Becks",
                    "becky-updated@email.org",
                    "123",
                ),
            },
            AssertNoLocalUser("beckybecks"),
            AssertLdapIdIsUuid("beckyupdated"),
        ],
    ),
    // test04SameUUIDAndUsernameSync.
    (
        "lambda$test04SameUUIDAndUsernameSync$63e2454a$1",
        &[
            RemoveAllLocalUsers,
            UuidIsUsername,
            ProviderConfig(&[(BATCH_SIZE_FOR_SYNC, Some("10"))]),
        ],
    ),
    (
        "lambda$test04SameUUIDAndUsernameSync$26a8868a$1",
        &[full_sync(failed(0))],
    ),
    (
        "lambda$test04SameUUIDAndUsernameSync$26a8868a$2",
        &[
            AssertImported {
                local: false,
                loaded: loaded("user1", "User1FN", "User1LN", "user1@email.org", "121"),
            },
            AssertImported {
                local: false,
                loaded: loaded("user2", "User2FN", "User2LN", "user2@email.org", "122"),
            },
            AssertUserAttribute {
                username: "user1",
                attribute: "LDAP_ID",
                value: Some("user1"),
            },
        ],
    ),
    (
        "lambda$test04SameUUIDAndUsernameSync$26a8868a$3",
        &[RemoveAllLocalUsers],
    ),
    // test05MissingLDAPUsernameSync.
    (
        "lambda$test05MissingLDAPUsernameSync$3b8c0c8f$1",
        &[
            RemoveAllLocalUsers,
            STREET_MAPPER,
            AddLdapUser(
                LdapUser::new(
                    "user8",
                    "User8FN",
                    "User8LN",
                    "user8@email.org",
                    Some("126"),
                    None,
                )
                .street("user8street"),
            ),
            ProviderConfig(&[
                (USERNAME_LDAP_ATTRIBUTE, Some(STREET)),
                (BATCH_SIZE_FOR_SYNC, Some("10")),
            ]),
            // `origUsernameAttrNamee = LDAPConstants.UID`.
            AnswerString("uid"),
        ],
    ),
    (
        "lambda$test05MissingLDAPUsernameSync$26a8868a$1",
        &[
            UserSync {
                full: true,
                expect: Counts {
                    added: Some(1),
                    updated: None,
                    removed: None,
                    failed: None,
                },
                some_failed: true,
            },
            RemoveUser("user8street"),
        ],
    ),
    (
        "lambda$test05MissingLDAPUsernameSync$26a8868a$2",
        &[RemoveMapper("streetMapper")],
    ),
    // test08LDAPGroupSyncAfterGroupRename.
    (
        "lambda$test08LDAPGroupSyncAfterGroupRename$26a8868a$1",
        &[
            GroupMapper("READ_ONLY"),
            ldap_group("group1", Some("group1 - description")),
            ldap_group("group2", Some("group2 - description")),
            AddLdapMember(
                Ldap::Group(GROUPS_MAPPER, "group2"),
                MEMBER,
                Ldap::Group(GROUPS_MAPPER, "group1"),
            ),
            NO_PRESERVE,
            sync_from(None),
        ],
    ),
    (
        "lambda$test08LDAPGroupSyncAfterGroupRename$26a8868a$2",
        &[AssertGroupDescription(
            "/group1",
            Some("group1 - description"),
        )],
    ),
    (
        "lambda$test08LDAPGroupSyncAfterGroupRename$26a8868a$3",
        &[
            GroupMapper("LDAP_ONLY"),
            RenameLdapGroup {
                name: "group1",
                to: "group5",
                description: "group5 - description",
            },
            sync_from(Some(Counts {
                added: None,
                updated: None,
                removed: None,
                failed: Some(0),
            })),
        ],
    ),
    (
        "lambda$test08LDAPGroupSyncAfterGroupRename$26a8868a$4",
        &[AssertGroupDescription(
            "/group5",
            Some("group5 - description"),
        )],
    ),
    // test09MembershipUsingDifferentAttributes (KEYCLOAK-14696). The `LDAPRule`'s directory is ApacheDS, so the
    // username attribute is `uid` (`sAMAccountName` on MSAD).
    (
        "lambda$test09MembershipUsingDifferentAttributes$c0930f47$1",
        &[
            RemoveAllLocalUsers,
            FetchProviderConfig(&[RDN_LDAP_ATTRIBUTE, USERS_DN, USERNAME_LDAP_ATTRIBUTE]),
            AddOuBelowUsers("KC14696"),
            PrefixUsersDn("ou=KC14696,"),
            ProviderConfig(&[
                (RDN_LDAP_ATTRIBUTE, Some("cn")),
                (USERNAME_LDAP_ATTRIBUTE, Some("uid")),
            ]),
            MapperConfig("username", &[(LDAP_ATTRIBUTE, Some("uid"))]),
            UserAttributeMapper("cnMapper", "firstName", "cn"),
        ],
    ),
    (
        "lambda$test09MembershipUsingDifferentAttributes$26a8868a$1",
        &[
            AddLdapUser(USER8_KC14696),
            AddOuBelowUsers("sample-org"),
            AddLdapUserBelow(
                LdapUser::new(
                    "user8bis",
                    "User8FN",
                    "User8LN",
                    "user8bis@email.org",
                    Some("126"),
                    None,
                )
                .street("user8street"),
                "sample-org",
            ),
            ldap_group("user8group", Some("user8group - description")),
            AddLdapMember(
                Ldap::Group(GROUPS_MAPPER, "user8group"),
                MEMBER,
                Ldap::User("user8"),
            ),
        ],
    ),
    (
        "lambda$test09MembershipUsingDifferentAttributes$26a8868a$2",
        &[UserSync {
            full: true,
            expect: Counts {
                added: Some(2),
                updated: None,
                removed: None,
                failed: None,
            },
            some_failed: false,
        }],
    ),
    (
        "lambda$test09MembershipUsingDifferentAttributes$26a8868a$3",
        &[
            AssertGroupPath("/user8group", true),
            AssertUserExists("user8"),
            AssertUserExists("user8bis"),
            groups("user8", None, &["/user8group"], &[]),
            groups("user8bis", None, &[], &["/user8group"]),
            AssertMembers {
                path: "/user8group",
                first: -1,
                max: -1,
                count: 1,
                usernames: &["user8"],
            },
        ],
    ),
    (
        "lambda$test09MembershipUsingDifferentAttributes$cf1b5484$1",
        &[
            RemoveImportedUsers,
            RemoveLdapUser("user8"),
            RemoveLdapUser("user8bis"),
            RemoveEntryBelowCapturedUsersDn("ou=sample-org,ou=KC14696,"),
            RemoveEntryBelowCapturedUsersDn("ou=KC14696,"),
            RestoreCapturedProviderConfig,
            RemoveMapper("cnMapper"),
            UsernameMapperToUsernameAttribute,
        ],
    ),
];

/// test09's `user8`, created below `ou=KC14696`.
const USER8_KC14696: LdapUser = LdapUser::new(
    "user8",
    "User8FN",
    "User8LN",
    "user8@email.org",
    Some("126"),
    None,
)
.street("user8street");

/// `LDAPConstants.EMAIL` / `POSTAL_CODE` / `RDN_LDAP_ATTRIBUTE` / `USERNAME_LDAP_ATTRIBUTE`.
const MAIL: &str = "mail";
const POSTAL_CODE: &str = "postalCode";
const RDN_LDAP_ATTRIBUTE: &str = "rdnLDAPAttribute";
const USERNAME_LDAP_ATTRIBUTE: &str = "usernameLDAPAttribute";

const fn set_ldap(username: &'static str, attribute: &'static str, value: &'static str) -> Step {
    SetLdapAttribute {
        username,
        attribute,
        value,
    }
}

const fn full_sync(expect: Option<Counts>) -> Step {
    user_sync(true, expect)
}

const fn changed_sync(expect: Option<Counts>) -> Step {
    user_sync(false, expect)
}

const fn user_sync(full: bool, expect: Option<Counts>) -> Step {
    let expect = match expect {
        Some(c) => c,
        None => Counts {
            added: None,
            updated: None,
            removed: None,
            failed: None,
        },
    };
    UserSync {
        full,
        expect,
        some_failed: false,
    }
}

/// `assertEquals(n, result.getFailed())` alone.
const fn failed(n: i32) -> Option<Counts> {
    Some(Counts {
        added: None,
        updated: None,
        removed: None,
        failed: Some(n),
    })
}

// ---------------------------------------------------------------------------------------------------------------
// The group mapper classes

const GROUP_MAPPER_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPGroupMapperTest";
const GROUP_MAPPER_SYNC_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPGroupMapperSyncTest";
const GROUP_MAPPER_PATH_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPGroupMapperSyncWithGroupsPathTest";
const GROUP_MAPPER_2WAY_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPGroupMapper2WaySyncTest";
const GROUP_MAPPER_MEMBER_OF_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPGroupMapperCustomMemberOfTest";
const HARDCODED_GROUP_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPHardcodedGroupMapperTest";
const SPECIAL_CHARS_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPSpecialCharsTest";

/// The classes [`run`] reports a server-side failure of as an assertion.
const GROUP_CLASSES: [&str; 7] = [
    GROUP_MAPPER_TEST,
    GROUP_MAPPER_SYNC_TEST,
    GROUP_MAPPER_PATH_TEST,
    GROUP_MAPPER_2WAY_TEST,
    GROUP_MAPPER_MEMBER_OF_TEST,
    HARDCODED_GROUP_TEST,
    SPECIAL_CHARS_TEST,
];

/// `GroupMapperConfig`'s keys.
const MODE: &str = "mode";
const PRESERVE_INHERITANCE: &str = "preserve.group.inheritance";
const DROP_NON_EXISTING: &str = "drop.non.existing.groups.during.sync";
const RETRIEVE_STRATEGY: &str = "user.roles.retrieve.strategy";
const MEMBER_OF_ATTRIBUTE: &str = "memberof.ldap.attribute";
/// `LDAPConstants`.
const BATCH_SIZE_FOR_SYNC: &str = "batchSizeForSync";
const PAGINATION: &str = "pagination";
const MEMBER: &str = "member";
const STREET: &str = "street";
const EMPTY_MEMBER: &str = "cn=empty-membership-placeholder";

const LDAP_ONLY: Step = MapperConfig(GROUPS_MAPPER, &[(MODE, Some("LDAP_ONLY"))]);
const READ_ONLY: Step = MapperConfig(GROUPS_MAPPER, &[(MODE, Some("READ_ONLY"))]);
const IMPORT: Step = MapperConfig(GROUPS_MAPPER, &[(MODE, Some("IMPORT"))]);
const PRESERVE: Step = MapperConfig(GROUPS_MAPPER, &[(PRESERVE_INHERITANCE, Some("true"))]);
const NO_PRESERVE: Step = MapperConfig(GROUPS_MAPPER, &[(PRESERVE_INHERITANCE, Some("false"))]);

const fn join(user: &'static str, path: &'static str) -> Step {
    JoinGroup(user, path)
}

const fn leave(user: &'static str, path: &'static str) -> Step {
    LeaveGroup(user, path)
}

const fn page(
    user: &'static str,
    local: bool,
    search: &'static str,
    first: i64,
    max: i64,
    count: i64,
) -> Step {
    AssertGroupsPage {
        user,
        local,
        search,
        first,
        max,
        count,
    }
}

const fn members(path: &'static str, count: i64, usernames: &'static [&'static str]) -> Step {
    AssertMembers {
        path,
        first: 0,
        max: 10,
        count,
        usernames,
    }
}

const fn groups(
    user: &'static str,
    size: Option<i64>,
    has: &'static [&'static str],
    lacks: &'static [&'static str],
) -> Step {
    AssertGroups {
        user,
        local: false,
        size,
        has,
        lacks,
    }
}

const fn count(user: &'static str, local: bool, count: i64) -> Step {
    AssertGroupsCount { user, local, count }
}

const fn ldap_group(name: &'static str, description: Option<&'static str>) -> Step {
    CreateLdapGroup {
        mapper: GROUPS_MAPPER,
        name,
        description,
    }
}

const fn group_member(parent: &'static str, child: &'static str) -> Step {
    AddLdapMember(
        Ldap::Group(GROUPS_MAPPER, parent),
        MEMBER,
        Ldap::Group(GROUPS_MAPPER, child),
    )
}

const fn sync_from(expect: Option<Counts>) -> Step {
    SyncGroups {
        mapper: GROUPS_MAPPER,
        to_ldap: false,
        expect,
    }
}

const fn sync_to(expect: Option<Counts>) -> Step {
    SyncGroups {
        mapper: GROUPS_MAPPER,
        to_ldap: true,
        expect,
    }
}

const fn kc_group(
    parent: Option<&'static str>,
    name: &'static str,
    description: Option<&'static str>,
) -> Step {
    CreateGroup {
        parent,
        name,
        description,
    }
}

const JOHN_K: &str = "johnkeycloak";
const MARY: &str = "marykeycloak";
const ROB: &str = "robkeycloak";
const JAMES: &str = "jameskeycloak";
const G1: &str = "/group1";
const G11: &str = "/group1/group11";
const G12: &str = "/group1/group12";
const TEAM: &str = "Team 2016/2017";
const TEAM_CHILD: &str = "defaultGroup1/Team Child 2018/2019";

/// The street mapper's revert in test05's methods: `GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE` from `street`.
const MEMBER_OF_STREET: Step = MapperConfig(
    GROUPS_MAPPER,
    &[
        (
            RETRIEVE_STRATEGY,
            Some("GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE"),
        ),
        (MEMBER_OF_ATTRIBUTE, Some(STREET)),
    ],
);

const STREET_MAPPER: Step = UserAttributeMapper("streetMapper", STREET, STREET);

const fn alice() -> LdapUser {
    LdapUser::new(
        "alice",
        "Alice",
        "Jack",
        "alice@email.org",
        Some("1234"),
        Some("Password1"),
    )
}

/// `LDAPGroupMapperTest` (its no-import subclass runs the same lambdas: `test01_ldapOnlyGroupMappings(boolean)` and
/// `test02_readOnlyGroupMappings(boolean)` branch on import).
const GROUP_MAPPER_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$test01_ldapOnlyGroupMappings$81ac7514$1",
        &[
            LDAP_ONLY,
            join(JOHN_K, G1),
            join(MARY, G11),
            join(JOHN_K, G12),
            join(MARY, G12),
            join(JOHN_K, TEAM),
            join(MARY, TEAM),
            join(JOHN_K, TEAM_CHILD),
            join(MARY, TEAM_CHILD),
            AssertGroupName(
                "defaultGroup1/Team Child 2018/2019/Team SubChild 2020/2021",
                "Team SubChild 2020/2021",
            ),
            AssertGroupName(
                "defaultGroup13/Team SubChild 2022/2023/A/B/C/D/E/defaultGroup14",
                "defaultGroup14",
            ),
            AssertGroupName(
                "Team Root 2024/2025/A/B/C/D/defaultGroup15/Team SubChild 2026/2027",
                "Team SubChild 2026/2027",
            ),
        ],
    ),
    (
        "lambda$test01_ldapOnlyGroupMappings$81ac7514$2",
        &[
            AssertGroups {
                user: JOHN_K,
                local: true,
                size: Some(2),
                has: &[],
                lacks: &[],
            },
            page(JOHN_K, true, "Gr", 0, 10, 2),
            page(JOHN_K, true, "Gr", 1, 10, 1),
            page(JOHN_K, true, "Gr", 0, 1, 1),
            page(JOHN_K, true, "12", 0, 10, 1),
            count(JOHN_K, true, 2),
        ],
    ),
    (
        "lambda$test01_ldapOnlyGroupMappings$81ac7514$3",
        &[
            groups(JOHN_K, Some(4), &[G1, G12, TEAM, TEAM_CHILD], &[G11]),
            count(JOHN_K, false, 4),
            page(JOHN_K, false, "gr", 0, 10, 2),
            page(JOHN_K, false, "gr", 1, 10, 1),
            page(JOHN_K, false, "gr", 0, 1, 1),
            page(JOHN_K, false, "12", 0, 10, 1),
            page(JOHN_K, false, "2017", 0, 10, 1),
            page(JOHN_K, false, "2018", 0, 10, 1),
            members(G1, 1, &[JOHN_K]),
            members(G11, 1, &[MARY]),
            members(G12, 2, &[]),
            members(TEAM, 2, &[]),
            members(TEAM_CHILD, 2, &[]),
            leave(JOHN_K, G1),
            leave(JOHN_K, G12),
            leave(JOHN_K, TEAM),
            leave(JOHN_K, TEAM_CHILD),
            leave(MARY, G1),
            leave(MARY, G11),
            leave(MARY, G12),
            leave(MARY, TEAM),
            leave(MARY, TEAM_CHILD),
            groups(JOHN_K, Some(0), &[], &[]),
            count(JOHN_K, false, 0),
        ],
    ),
    (
        "lambda$test02_readOnlyGroupMappings$81ac7514$1",
        &[
            READ_ONLY,
            AddLdapGroupMapping(MARY, "group1"),
            AddLdapGroupMapping(MARY, "group11"),
        ],
    ),
    (
        "lambda$test02_readOnlyGroupMappings$81ac7514$2",
        &[
            join(MARY, G12),
            groups(MARY, Some(5), &[G1, G11, G12], &[]),
            count(MARY, false, 5),
            page(MARY, false, "gr", 0, 10, 5),
            page(MARY, false, "gr", 1, 10, 4),
            page(MARY, false, "gr", 0, 1, 1),
            page(MARY, false, "12", 0, 10, 2),
        ],
    ),
    (
        "lambda$test02_readOnlyGroupMappings$81ac7514$3",
        &[AssertJoinReadOnly(MARY, G12)],
    ),
    (
        "lambda$test02_readOnlyGroupMappings$81ac7514$4",
        &[
            groups(MARY, Some(4), &[G1, G11], &[G12]),
            count(MARY, false, 4),
            page(MARY, false, "gr", 0, 10, 4),
            page(MARY, false, "gr", 1, 10, 3),
            page(MARY, false, "gr", 0, 1, 1),
            page(MARY, false, "12", 0, 10, 1),
        ],
    ),
    (
        "lambda$test02_readOnlyGroupMappings$81ac7514$5",
        &[
            AssertGroups {
                user: MARY,
                local: true,
                size: None,
                has: &[G12],
                lacks: &[G1, G11],
            },
            page(MARY, true, "Gr", 0, 10, 3),
            page(MARY, true, "Gr", 1, 10, 2),
            page(MARY, true, "Gr", 0, 1, 1),
            page(MARY, true, "12", 0, 10, 2),
            count(MARY, true, 3),
            members(G12, 1, &[MARY]),
            leave(MARY, G12),
        ],
    ),
    (
        "lambda$test02_readOnlyGroupMappings$81ac7514$6",
        &[members(G12, 0, &[])],
    ),
    (
        "lambda$test02_readOnlyGroupMappings$81ac7514$7",
        &[
            members(G1, 1, &[MARY]),
            members(G11, 1, &[MARY]),
            AssertLeaveRefused(MARY, G1),
            DeleteLdapGroupMapping(MARY, "group1"),
            DeleteLdapGroupMapping(MARY, "group11"),
        ],
    ),
    (
        "lambda$test03_importGroupMappings$26a8868a$1",
        &[
            IMPORT,
            AddLdapGroupMapping(ROB, "group11"),
            AddLdapGroupMapping(ROB, "group12"),
            groups(ROB, None, &[G11, G12], &[G1]),
            page(ROB, false, "Gr", 0, 10, 4),
            page(ROB, false, "Gr", 1, 10, 3),
            page(ROB, false, "Gr", 0, 1, 1),
            page(ROB, false, "12", 0, 10, 2),
            count(ROB, false, 4),
            members(G1, 0, &[]),
            members(G11, 1, &[ROB]),
            members(G12, 1, &[ROB]),
            DeleteLdapGroupMapping(ROB, "group11"),
            DeleteLdapGroupMapping(ROB, "group12"),
            groups(ROB, None, &[G11, G12], &[]),
            members(G1, 0, &[]),
            members(G11, 1, &[ROB]),
            members(G12, 1, &[ROB]),
            leave(ROB, G11),
            leave(ROB, G12),
            groups(ROB, Some(2), &[], &[]),
        ],
    ),
    (
        "lambda$test04_groupReferencingNonExistentMember$26a8868a$1",
        &[
            LDAP_ONLY,
            ldap_group("group2", Some("group2 - description")),
            AddLdapMember(
                Ldap::Group(GROUPS_MAPPER, "group2"),
                MEMBER,
                Ldap::User(JAMES),
            ),
            AddLdapMember(
                Ldap::Group(GROUPS_MAPPER, "group2"),
                MEMBER,
                Ldap::UnderUsersDn("nonexistent"),
            ),
            AddLdapMember(Ldap::Group(GROUPS_MAPPER, "group2"), MEMBER, Ldap::Dn("")),
            sync_from(None),
            AssertMembers {
                path: "/group2",
                first: 0,
                max: 5,
                count: 1,
                usernames: &[JAMES],
            },
        ],
    ),
    (
        "lambda$test05_getGroupsFromUserMemberOfStrategyTest$26a8868a$1",
        &[
            STREET_MAPPER,
            AddLdapUserStreet(
                LdapUser::new(
                    "carloskeycloak",
                    "Carlos",
                    "Doel",
                    "carlos.doel@email.org",
                    Some("1234"),
                    Some("Password1"),
                ),
                Street::GroupDn("group1"),
            ),
            MEMBER_OF_STREET,
        ],
    ),
    (
        "lambda$test05_getGroupsFromUserMemberOfStrategyTest$26a8868a$2",
        &[
            groups("carloskeycloak", Some(1), &[G1], &[G11, G12]),
            members(G1, 1, &["carloskeycloak"]),
        ],
    ),
    (
        "lambda$test05_DoNotResolveGroupsIfMemberOfNotChildOfGroupBaseDN$26a8868a$1",
        &[
            STREET_MAPPER,
            AddLdapUserStreet(alice(), Street::OtherBase("cn=mygroup,")),
            MEMBER_OF_STREET,
        ],
    ),
    (
        "lambda$test05_DoNotResolveGroupsIfMemberOfNotChildOfGroupBaseDN$26a8868a$2",
        &[groups("alice", Some(0), &[], &[])],
    ),
    (
        "lambda$test05_DoNotResolveGroupsIfMemberOfNotChildOfGroupBaseDN$26a8868a$3",
        &[RemoveLdapUser("alice")],
    ),
    (
        "lambda$test05_DoNotResolveGroupsIfMemberOfHasEmptyValue$26a8868a$1",
        &[
            STREET_MAPPER,
            AddLdapUser(alice().street("")),
            MEMBER_OF_STREET,
        ],
    ),
    (
        "lambda$test05_DoNotResolveGroupsIfMemberOfHasEmptyValue$26a8868a$2",
        &[groups("alice", Some(0), &[], &[])],
    ),
    (
        "lambda$test05_DoNotResolveGroupsIfMemberOfHasEmptyValue$26a8868a$3",
        &[RemoveLdapUser("alice")],
    ),
    (
        "lambda$test06_addingUserToNewKeycloakGroup$26a8868a$1",
        &[
            kc_group(None, "group3", None),
            kc_group(Some("/group3"), "group31", None),
            kc_group(Some("/group3"), "group32", None),
            kc_group(None, "group4", None),
            kc_group(Some(G1), "group14", None),
        ],
    ),
    (
        "lambda$test06_addingUserToNewKeycloakGroup$26a8868a$2",
        &[
            join(JOHN_K, "/group4"),
            join(JOHN_K, "/group3/group31"),
            join(JOHN_K, "/group3/group32"),
            join(JOHN_K, "/group1/group14"),
        ],
    ),
    (
        "lambda$test06_addingUserToNewKeycloakGroup$26a8868a$3",
        &[
            groups(
                JOHN_K,
                None,
                &[
                    "/group1/group14",
                    "/group3/group31",
                    "/group3/group32",
                    "/group4",
                ],
                &["/group3"],
            ),
            count(JOHN_K, false, 4),
            page(JOHN_K, false, "3", 0, 10, 2),
            page(JOHN_K, false, "3", 1, 10, 1),
            page(JOHN_K, false, "3", 1, 1, 1),
            page(JOHN_K, false, "3", 1, 0, 0),
            page(JOHN_K, false, "Keycloak", 0, 10, 0),
        ],
    ),
    (
        "lambda$test07_newUserDefaultGroupsImportModeTest$26a8868a$1",
        &[
            IMPORT,
            // `session.users().addUser`: the test realm's provider synchronises registrations.
            RegisterUser("davidkeycloak"),
            AssertGroupPath("/defaultGroup1/defaultGroup11", true),
            AssertGroupPath("/defaultGroup1/defaultGroup12", true),
            AssertGroupPath("/group3/group31", true),
            AssertGroupPath("/group3/group32", true),
            AssertGroupPath("/group4", true),
            groups(
                "davidkeycloak",
                None,
                &[
                    "/defaultGroup1/defaultGroup11",
                    "/defaultGroup1/defaultGroup12",
                ],
                &["/group3/group31", "/group3/group32", "/group4"],
            ),
        ],
    ),
    (
        "lambda$test08_ldapOnlyGroupMappingsRanged$26a8868a$1",
        &[
            LDAP_ONLY,
            // `ctx.getLdapModel().getConfig().putSingle(MAX_CONDITIONS, "15")` is never updated: nothing stored.
            ldap_group("biggroup", Some("biggroup - description")),
            AddLdapMember(
                Ldap::Group(GROUPS_MAPPER, "biggroup"),
                MEMBER,
                Ldap::UnderUsersDn("nonexistent"),
            ),
            AddNumberedMembers("biggroup", 61),
            AssertRangedMembers("biggroup", 61),
            sync_from(None),
            AssertNumberedMembers("/biggroup", 61),
        ],
    ),
    (
        "lambda$test09_emptyMemberOnDeletionWorks$26a8868a$1",
        &[
            ldap_group("deletegroup", Some("deletegroup - description")),
            AddLdapMember(
                Ldap::Group(GROUPS_MAPPER, "deletegroup"),
                MEMBER,
                Ldap::User(MARY),
            ),
            DeleteLdapMember(
                Ldap::Group(GROUPS_MAPPER, "deletegroup"),
                MEMBER,
                Ldap::Dn(EMPTY_MEMBER),
            ),
            AssertLdapMembers(
                Ldap::Group(GROUPS_MAPPER, "deletegroup"),
                MEMBER,
                &[Ldap::User(MARY)],
            ),
            sync_from(None),
            AssertMembers {
                path: "/deletegroup",
                first: 0,
                max: 5,
                count: 1,
                usernames: &[MARY],
            },
            groups(MARY, Some(1), &["/deletegroup"], &[]),
            leave(MARY, "/deletegroup"),
            AssertLdapMembers(
                Ldap::Group(GROUPS_MAPPER, "deletegroup"),
                MEMBER,
                &[Ldap::Dn(EMPTY_MEMBER)],
            ),
        ],
    ),
    (
        "lambda$test10_multipleGroupMappersInDifferentPaths$26a8868a$1",
        &[RemoveMapper(GROUPS_MAPPER)],
    ),
    (
        "lambda$test10_multipleGroupMappersInDifferentPaths$26a8868a$2",
        &[
            kc_group(None, "ldap-groups-1", None),
            kc_group(None, "ldap-groups-2", None),
            AddOu("Groups1"),
            GroupMapperWith {
                name: "group-mapper-1",
                mode: "LDAP_ONLY",
                options: &[
                    ("groups.dn", "ou=Groups1,{baseDn}"),
                    ("groups.path", "/ldap-groups-1"),
                ],
            },
            AddOu("Groups2"),
            GroupMapperWith {
                name: "group-mapper-2",
                mode: "LDAP_ONLY",
                options: &[
                    ("groups.dn", "ou=Groups2,{baseDn}"),
                    ("groups.path", "/ldap-groups-2"),
                ],
            },
            CreateLdapGroup {
                mapper: "group-mapper-1",
                name: "GroupA",
                description: Some("GroupA Description"),
            },
            CreateLdapGroup {
                mapper: "group-mapper-1",
                name: "GroupB",
                description: Some("GroupB Description"),
            },
            CreateLdapGroup {
                mapper: "group-mapper-2",
                name: "GroupC",
                description: Some("GroupC Description"),
            },
            SyncGroups {
                mapper: "group-mapper-1",
                to_ldap: false,
                expect: None,
            },
            SyncGroups {
                mapper: "group-mapper-2",
                to_ldap: false,
                expect: None,
            },
        ],
    ),
    (
        "lambda$test10_multipleGroupMappersInDifferentPaths$26a8868a$3",
        &[
            join(JOHN_K, "/ldap-groups-1/GroupA"),
            join(JOHN_K, "/ldap-groups-2/GroupC"),
            join(MARY, "/ldap-groups-1/GroupB"),
            join(MARY, "/ldap-groups-2/GroupC"),
            groups(
                JOHN_K,
                Some(4),
                &["/ldap-groups-1/GroupA", "/ldap-groups-2/GroupC"],
                &["/ldap-groups-1/GroupB"],
            ),
            groups(
                MARY,
                Some(4),
                &["/ldap-groups-1/GroupB", "/ldap-groups-2/GroupC"],
                &["/ldap-groups-1/GroupA"],
            ),
            members("/ldap-groups-1/GroupA", 1, &[JOHN_K]),
            members("/ldap-groups-1/GroupB", 1, &[MARY]),
            members("/ldap-groups-2/GroupC", 2, &[JOHN_K, MARY]),
        ],
    ),
    (
        "lambda$test10_multipleGroupMappersInDifferentPaths$26a8868a$4",
        &[
            kc_group(None, "GroupA", None),
            AddUser("localuser"),
            join("localuser", "/GroupA"),
            members("/GroupA", 1, &["localuser"]),
        ],
    ),
    (
        "lambda$test11_fetchUsersGroupsWithPaginationAndInvalidBatchSize$26a8868a$1",
        &[ProviderConfig(&[(BATCH_SIZE_FOR_SYNC, Some("0"))])],
    ),
    (
        "lambda$test11_fetchUsersGroupsWithPaginationAndInvalidBatchSize$26a8868a$2",
        &[groups(JOHN_K, Some(4), &[], &[])],
    ),
    (
        "lambda$test11_fetchUsersGroupsWithPaginationAndInvalidBatchSize$6618ef9b$1",
        &[ProviderConfigCaptured(BATCH_SIZE_FOR_SYNC)],
    ),
];

/// `LDAPGroupMapperSyncTest.testSyncNoPreserveGroupInheritance`'s five lambdas (test01 and test02 call it).
const SYNC_NO_PRESERVE: [(&str, &[Step]); 5] = [
    (
        "lambda$testSyncNoPreserveGroupInheritance$26a8868a$1",
        &[
            group_member("group12", "group1"),
            AssertSyncFails(GROUPS_MAPPER, "Recursion detected"),
        ],
    ),
    (
        "lambda$testSyncNoPreserveGroupInheritance$26a8868a$2",
        &[NO_PRESERVE],
    ),
    (
        "lambda$testSyncNoPreserveGroupInheritance$26a8868a$3",
        &[sync_from(None)],
    ),
    (
        "lambda$testSyncNoPreserveGroupInheritance$26a8868a$4",
        &[
            AssertSubgroups(G1, 0),
            AssertGroupDescription(G1, Some("group1 - description")),
            AssertGroupDescription("/group11", None),
            AssertGroupDescription("/group12", Some("group12 - description")),
            DeleteLdapMember(
                Ldap::Group(GROUPS_MAPPER, "group12"),
                MEMBER,
                Ldap::Group(GROUPS_MAPPER, "group1"),
            ),
        ],
    ),
    (
        "lambda$testSyncNoPreserveGroupInheritance$26a8868a$5",
        &[PRESERVE],
    ),
];

/// `afterImportTestRealm` of `LDAPGroupMapperSyncTest` (and of the groups-path class after its groups path): the
/// group mapper, the three directory groups and their memberships.
const THREE_LDAP_GROUPS: [Step; 5] = [
    ldap_group("group1", Some("group1 - description")),
    ldap_group("group11", None),
    ldap_group("group12", Some("group12 - description")),
    group_member("group1", "group11"),
    group_member("group1", "group12"),
];

const GROUP_MAPPER_SYNC_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            GroupMapper("LDAP_ONLY"),
            RemoveAllLdapGroups(GROUPS_MAPPER),
            THREE_LDAP_GROUPS[0],
            THREE_LDAP_GROUPS[1],
            THREE_LDAP_GROUPS[2],
            THREE_LDAP_GROUPS[3],
            THREE_LDAP_GROUPS[4],
        ],
    ),
    ("lambda$before$26a8868a$1", &[RemoveTopLevelGroups]),
    SYNC_NO_PRESERVE[0],
    SYNC_NO_PRESERVE[1],
    SYNC_NO_PRESERVE[2],
    SYNC_NO_PRESERVE[3],
    SYNC_NO_PRESERVE[4],
    (
        "lambda$test02_syncNoPreserveGroupInheritanceWithOneGroupMissing$26a8868a$1",
        &[AddLdapMember(
            Ldap::Group(GROUPS_MAPPER, "group1"),
            MEMBER,
            Ldap::BesideGroup("group1", "uid=non-existent-child"),
        )],
    ),
    (
        "lambda$test03_syncWithGroupInheritance$26a8868a$1",
        &[
            AssertMapperConfig(GROUPS_MAPPER, PRESERVE_INHERITANCE, "true"),
            sync_from(counts(3, 0, 0, 0)),
            AssertGroupPath("/group11", false),
            AssertGroupPath("/group12", false),
            AssertSubgroups(G1, 2),
            AssertGroupDescription(G1, Some("group1 - description")),
            AssertGroupDescription(G11, None),
            AssertGroupDescription(G12, Some("group12 - description")),
            SetLdapGroupDescription("group1", Some("group1 - changed description")),
            SetLdapGroupDescription("group12", None),
            sync_from(counts(0, 3, 0, 0)),
            AssertGroupDescription(G1, Some("group1 - changed description")),
            AssertGroupDescription(G12, None),
        ],
    ),
    (
        "lambda$test04_syncWithDropNonExistingGroups$26a8868a$1",
        &[
            AssertMapperConfig(GROUPS_MAPPER, PRESERVE_INHERITANCE, "true"),
            sync_from(counts(3, 0, 0, 0)),
            AssertGroupPath(G11, true),
            AssertGroupPath(G12, true),
            AssertSubgroups(G1, 2),
            kc_group(None, "model1", None),
            kc_group(Some(G1), "model2", None),
            sync_from(counts(0, 3, 0, 0)),
            AssertGroupPath(G11, true),
            AssertGroupPath(G12, true),
            AssertGroupPath("/model1", true),
            AssertGroupPath("/group1/model2", true),
            MapperConfig(GROUPS_MAPPER, &[(DROP_NON_EXISTING, Some("true"))]),
            sync_from(Some(Counts {
                added: None,
                updated: Some(3),
                removed: Some(2),
                failed: None,
            })),
            AssertGroupPath(G11, true),
            AssertGroupPath(G12, true),
            AssertGroupPath("/model1", false),
            AssertGroupPath("/group1/model2", false),
        ],
    ),
    (
        "lambda$test05_syncNoPreserveGroupInheritanceWithLazySync$26a8868a$1",
        &[NO_PRESERVE],
    ),
    (
        "lambda$test05_syncNoPreserveGroupInheritanceWithLazySync$26a8868a$2",
        &[
            RemoveAllLdapUsers,
            AddLdapUser(LdapUser::new(
                JOHN_K,
                "John",
                "Doe",
                "john@email.org",
                Some("1234"),
                Some("Password1"),
            )),
            AddLdapGroupMapping(JOHN_K, "group11"),
            AssertGroupPath(G1, false),
            AssertGroupPath("/group11", false),
            AssertGroupPath("/group12", false),
            // `getUserByUsername` and `getGroupsStream()` create the groups john is a member of.
            groups(JOHN_K, Some(1), &["/group11"], &[]),
            AssertGroupPath(G1, false),
            AssertGroupPath("/group11", true),
            AssertGroupPath("/group12", false),
            leave(JOHN_K, "/group11"),
        ],
    ),
    (
        "lambda$test05_syncNoPreserveGroupInheritanceWithLazySync$26a8868a$3",
        &[PRESERVE],
    ),
    (
        "lambda$test08_flatSynchWithBatchSizeLessThanNumberOfGroups$26a8868a$1",
        &[
            ProviderConfig(&[(PAGINATION, Some("true")), (BATCH_SIZE_FOR_SYNC, Some("1"))]),
            NO_PRESERVE,
        ],
    ),
    (
        "lambda$test08_flatSynchWithBatchSizeLessThanNumberOfGroups$26a8868a$2",
        &[
            AssertProviderConfig(PAGINATION, "true"),
            AssertProviderConfig(BATCH_SIZE_FOR_SYNC, "1"),
            AssertMapperConfig(GROUPS_MAPPER, PRESERVE_INHERITANCE, "false"),
            sync_from(counts(3, 0, 0, 0)),
            AssertGroupPath(G1, true),
            AssertSubgroups(G1, 0),
            AssertGroupPath("/group11", true),
            AssertSubgroups("/group11", 0),
            AssertGroupPath("/group12", true),
            AssertSubgroups("/group12", 0),
            sync_from(counts(0, 3, 0, 0)),
        ],
    ),
    (
        "lambda$test08_flatSynchWithBatchSizeLessThanNumberOfGroups$26a8868a$3",
        &[
            ProviderConfig(&[(PAGINATION, Some("false")), (BATCH_SIZE_FOR_SYNC, None)]),
            NO_PRESERVE,
        ],
    ),
];

/// `LDAPGroupMapperSyncWithGroupsPathTest.LDAP_GROUPS_PATH`.
const APP1: &str = "/Applications/App1";

const GROUP_MAPPER_PATH_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            kc_group(None, "Applications", None),
            kc_group(Some("/Applications"), "App1", None),
            GroupMapperWith {
                name: GROUPS_MAPPER,
                mode: "LDAP_ONLY",
                options: &[("groups.path", APP1)],
            },
            RemoveAllLdapGroups(GROUPS_MAPPER),
            THREE_LDAP_GROUPS[0],
            THREE_LDAP_GROUPS[1],
            THREE_LDAP_GROUPS[2],
            THREE_LDAP_GROUPS[3],
            THREE_LDAP_GROUPS[4],
        ],
    ),
    ("lambda$before$26a8868a$1", &[RemoveSubgroups(APP1)]),
    (
        "lambda$test01_syncWithGroupInheritance$26a8868a$1",
        &[
            AssertMapperConfig(GROUPS_MAPPER, PRESERVE_INHERITANCE, "true"),
            sync_from(counts(3, 0, 0, 0)),
            AssertGroupPath("/Applications/App1/group11", false),
            AssertGroupPath("/Applications/App1/group12", false),
            AssertSubgroups("/Applications/App1/group1", 2),
            AssertGroupDescription("/Applications/App1/group1", Some("group1 - description")),
            AssertGroupDescription("/Applications/App1/group1/group11", None),
            AssertGroupDescription(
                "/Applications/App1/group1/group12",
                Some("group12 - description"),
            ),
            SetLdapGroupDescription("group1", Some("group1 - changed description")),
            SetLdapGroupDescription("group12", None),
            sync_from(counts(0, 3, 0, 0)),
            AssertGroupDescription(
                "/Applications/App1/group1",
                Some("group1 - changed description"),
            ),
            AssertGroupDescription("/Applications/App1/group1/group12", None),
        ],
    ),
    (
        "lambda$test02_syncWithDropNonExistingGroups$26a8868a$1",
        &[
            AssertMapperConfig(GROUPS_MAPPER, PRESERVE_INHERITANCE, "true"),
            sync_from(counts(3, 0, 0, 0)),
            AssertGroupPath("/Applications/App1/group1/group11", true),
            AssertGroupPath("/Applications/App1/group1/group12", true),
            AssertSubgroups("/Applications/App1/group1", 2),
            kc_group(Some(APP1), "model1", None),
            kc_group(Some("/Applications/App1/group1"), "model2", None),
            kc_group(None, "outside", None),
            sync_from(counts(0, 3, 0, 0)),
            AssertGroupPath("/Applications/App1/group1/group11", true),
            AssertGroupPath("/Applications/App1/group1/group12", true),
            AssertGroupPath("/Applications/App1/model1", true),
            AssertGroupPath("/Applications/App1/group1/model2", true),
            AssertGroupPath("/outside", true),
            MapperConfig(GROUPS_MAPPER, &[(DROP_NON_EXISTING, Some("true"))]),
            sync_from(Some(Counts {
                added: None,
                updated: Some(3),
                removed: Some(2),
                failed: None,
            })),
            AssertGroupPath("/Applications/App1/group1/group11", true),
            AssertGroupPath("/Applications/App1/group1/group12", true),
            AssertGroupPath("/Applications/App1/model1", false),
            AssertGroupPath("/Applications/App1/group1/model2", false),
            AssertGroupPath("/outside", true),
        ],
    ),
];

/// `LDAPGroupMapper2WaySyncTest.testDropNonExisting`.
const DROP_NON_EXISTING_TO_LDAP: [Step; 6] = [
    ldap_group("group3", None),
    sync_to(counts(0, 4, 0, 0)),
    AssertLdapGroup(GROUPS_MAPPER, "group3", true),
    MapperConfig(GROUPS_MAPPER, &[(DROP_NON_EXISTING, Some("true"))]),
    sync_to(counts(0, 4, 1, 0)),
    AssertLdapGroup(GROUPS_MAPPER, "group3", false),
];

const REMOVE_ALL_MODEL_GROUPS: &[Step] = &[
    RemoveTopLevelGroups,
    AssertGroupPath(G1, false),
    AssertGroupPath("/group11", false),
    AssertGroupPath("/group2", false),
];

const GROUP_MAPPER_2WAY_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[ProviderConfig(&[(BATCH_SIZE_FOR_SYNC, Some("4"))])],
    ),
    (
        "lambda$before$26a8868a$1",
        &[
            GroupMapper("LDAP_ONLY"),
            RemoveAllLdapGroups(GROUPS_MAPPER),
            RemoveTopLevelGroups,
            kc_group(None, "group1", Some("group1 - description1")),
            kc_group(Some(G1), "group11", None),
            kc_group(Some(G1), "group12", Some("group12 - description12")),
            kc_group(None, "group2", None),
        ],
    ),
    (
        "lambda$test01_syncNoPreserveGroupInheritance$26a8868a$1",
        &[NO_PRESERVE, sync_to(counts(4, 0, 0, 0))],
    ),
    (
        "lambda$test01_syncNoPreserveGroupInheritance$26a8868a$2",
        REMOVE_ALL_MODEL_GROUPS,
    ),
    (
        "lambda$test01_syncNoPreserveGroupInheritance$26a8868a$3",
        &[sync_from(counts(4, 0, 0, 0))],
    ),
    (
        "lambda$test01_syncNoPreserveGroupInheritance$26a8868a$4",
        &[
            AssertSubgroups(G1, 0),
            AssertGroupDescription(G1, Some("group1 - description1")),
            AssertGroupDescription("/group11", None),
            AssertGroupDescription("/group12", Some("group12 - description12")),
            AssertGroupDescription("/group2", None),
            DROP_NON_EXISTING_TO_LDAP[0],
            DROP_NON_EXISTING_TO_LDAP[1],
            DROP_NON_EXISTING_TO_LDAP[2],
            DROP_NON_EXISTING_TO_LDAP[3],
            DROP_NON_EXISTING_TO_LDAP[4],
            DROP_NON_EXISTING_TO_LDAP[5],
        ],
    ),
    (
        "lambda$test02_syncWithGroupInheritance$26a8868a$1",
        &[
            MapperConfig(
                GROUPS_MAPPER,
                &[
                    (PRESERVE_INHERITANCE, Some("true")),
                    (DROP_NON_EXISTING, Some("false")),
                ],
            ),
            sync_to(counts(4, 0, 0, 0)),
        ],
    ),
    (
        "lambda$test02_syncWithGroupInheritance$26a8868a$2",
        REMOVE_ALL_MODEL_GROUPS,
    ),
    (
        "lambda$test02_syncWithGroupInheritance$26a8868a$3",
        &[
            sync_from(counts(4, 0, 0, 0)),
            AssertSubgroups(G1, 2),
            AssertGroupDescription(G1, Some("group1 - description1")),
            AssertGroupDescription(G11, None),
            AssertGroupDescription(G12, Some("group12 - description12")),
            AssertGroupDescription("/group2", None),
            DROP_NON_EXISTING_TO_LDAP[0],
            DROP_NON_EXISTING_TO_LDAP[1],
            DROP_NON_EXISTING_TO_LDAP[2],
            DROP_NON_EXISTING_TO_LDAP[3],
            DROP_NON_EXISTING_TO_LDAP[4],
            DROP_NON_EXISTING_TO_LDAP[5],
        ],
    ),
];

const GROUP_MAPPER_MEMBER_OF_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$getGroupsFromUserMemberOfStrategyWithFilterTest$26a8868a$1",
        &[
            GroupMapperWith {
                name: GROUPS_MAPPER,
                mode: "LDAP_ONLY",
                options: &[
                    (RETRIEVE_STRATEGY, "GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE"),
                    (MEMBER_OF_ATTRIBUTE, STREET),
                    (PRESERVE_INHERITANCE, "false"),
                    ("groups.ldap.filter", "(cn=ldap-group2)"),
                ],
            },
            ldap_group("ldap-group1", Some("group1 - description")),
            ldap_group("ldap-group2", Some("group2 - description")),
            ldap_group("ldap-group3", Some("group3 - description")),
            AddLdapUser(
                LdapUser::new(
                    "carloskeycloak",
                    "Carlos",
                    "Doel",
                    "carlos.doel@email.org",
                    Some("1234"),
                    Some("Password1"),
                )
                .street(STREET),
            ),
            AddLdapMember(
                Ldap::User("carloskeycloak"),
                STREET,
                Ldap::Group(GROUPS_MAPPER, "ldap-group1"),
            ),
            AddLdapMember(
                Ldap::User("carloskeycloak"),
                STREET,
                Ldap::Group(GROUPS_MAPPER, "ldap-group2"),
            ),
            AddLdapMember(
                Ldap::User("carloskeycloak"),
                STREET,
                Ldap::Group(GROUPS_MAPPER, "ldap-group3"),
            ),
            sync_from(Some(Counts {
                added: Some(1),
                updated: None,
                removed: None,
                failed: None,
            })),
        ],
    ),
    (
        "lambda$getGroupsFromUserMemberOfStrategyWithFilterTest$26a8868a$2",
        &[groups("carloskeycloak", Some(1), &["/ldap-group2"], &[])],
    ),
];

const HARDCODED_GROUP_LAMBDAS: &[(&str, &[Step])] = &[(
    "lambda$testCompositeGroups$26a8868a$1",
    &[HardcodedCompositeGroups],
)];

/// `LDAPSpecialCharsTest`'s special-character user and groups.
const SPECIAL_USER: &str = "jamees,key*cložak)ppp";
const SPECIAL_GROUP: &str = "/group-spec,ia*l_characžter)s";
const SLASHES_GROUP: &str = "/group/with/three/slashes";

const SPECIAL_CHARS_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            ldap_group(
                "group-spec,ia*l_characžter)s",
                Some("group-special-characters"),
            ),
            ldap_group("group/with/three/slashes", Some("group-with-three-slashes")),
            sync_from(None),
            AddLdapUser(LdapUser::new(
                SPECIAL_USER,
                "James2",
                "Brown2",
                "james2@email.org",
                Some("89102"),
                Some("Password1"),
            )),
        ],
    ),
    (
        "lambda$test03_specialCharUserJoiningSpecialCharGroup$26a8868a$1",
        &[
            LDAP_ONLY,
            AssertUserExists(SPECIAL_USER),
            AssertGroupPath(SPECIAL_GROUP, true),
            join(SPECIAL_USER, SPECIAL_GROUP),
            AssertGroupPath(SLASHES_GROUP, true),
            join(SPECIAL_USER, SLASHES_GROUP),
            groups(SPECIAL_USER, Some(2), &[SPECIAL_GROUP], &[]),
            members(SPECIAL_GROUP, 1, &[SPECIAL_USER]),
            members(SLASHES_GROUP, 1, &[SPECIAL_USER]),
            leave(SPECIAL_USER, SPECIAL_GROUP),
            leave(SPECIAL_USER, SLASHES_GROUP),
            groups(SPECIAL_USER, Some(0), &[], &[]),
        ],
    ),
    (
        "lambda$test04_loginWithSpecialCharacterUsingSameUUIDThanUsernameAttribute$63e2454a$1",
        &[UuidIsUsername],
    ),
];

// ---------------------------------------------------------------------------------------------------------------
// The role mapper classes

const ROLE_MAPPINGS_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPRoleMappingsTest";
const ROLE_MAPPINGS_NO_IMPORT_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.noimport.LDAPRoleMappingsNoImportTest";
const ROLE_MAPPER_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPRoleMapperTest";
const HARDCODED_ROLE_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPHardcodedRoleMapperTest";

/// The classes [`run`] reports a server-side failure of as an assertion, as for [`GROUP_CLASSES`].
const ROLE_CLASSES: [&str; 4] = [
    ROLE_MAPPINGS_TEST,
    ROLE_MAPPINGS_NO_IMPORT_TEST,
    ROLE_MAPPER_TEST,
    HARDCODED_ROLE_TEST,
];

const REALM_ROLES: &str = "realmRolesMapper";
const FINANCE_ROLES: &str = "financeRolesMapper";
const R1: RoleRef = RoleRef::Realm("realmRole1");
const R2: RoleRef = RoleRef::Realm("realmRole2");
const R3: RoleRef = RoleRef::Realm("realmRole3");
const F1: RoleRef = RoleRef::Client("finance", "financeRole1");
const DAVID: &str = "davidkeycloak";
const JOHN_RM: &str = "johnrolemapper";

/// The first `afterImportTestRealm` lambda of both role mappings classes: pagination off.
const PAGINATION_OFF: &[Step] = &[ProviderConfig(&[(PAGINATION, Some("false"))])];

/// The second `afterImportTestRealm` lambda of both role mappings classes.
const ROLE_MAPPINGS_SETUP: &[Step] = &[
    AddLocalUser("mary", "mary@test.com", "password-app"),
    RemoveAllLdapUsers,
    AddClient("finance"),
    RoleMappers("LDAP_ONLY"),
    RemoveAllLdapRoles(REALM_ROLES),
    RemoveAllLdapRoles(FINANCE_ROLES),
    AddLdapUser(LdapUser::new(
        JOHN_K,
        "John",
        "Doe",
        "john@email.org",
        Some("1234"),
        Some("Password1"),
    )),
    AddLdapUser(LdapUser::new(
        MARY,
        "Mary",
        "Kelly",
        "mary@email.org",
        Some("5678"),
        Some("Password1"),
    )),
    AddLdapUser(LdapUser::new(
        ROB,
        "Rob",
        "Brown",
        "rob@email.org",
        Some("8910"),
        Some("Password1"),
    )),
    CreateLdapRole(REALM_ROLES, "realmRole1"),
    CreateLdapRole(REALM_ROLES, "realmRole2"),
    CreateLdapRole(FINANCE_ROLES, "financeRole1"),
    // `LDAPTestUtils.syncRolesFromLDAP`.
    SyncGroups {
        mapper: REALM_ROLES,
        to_ldap: false,
        expect: None,
    },
    SyncGroups {
        mapper: FINANCE_ROLES,
        to_ldap: false,
        expect: None,
    },
];

const fn roles(
    user: &'static str,
    view: View,
    size: Option<i64>,
    has: &'static [RoleRef],
    lacks: &'static [RoleRef],
) -> Step {
    AssertRoles {
        user,
        local: false,
        view,
        size,
        has,
        lacks,
    }
}

const fn local_roles(
    user: &'static str,
    view: View,
    has: &'static [RoleRef],
    lacks: &'static [RoleRef],
) -> Step {
    AssertRoles {
        user,
        local: true,
        view,
        size: None,
        has,
        lacks,
    }
}

const fn ldap_role_mapping(user: &'static str, role: &'static str) -> Step {
    AddLdapRoleMapping(REALM_ROLES, user, role)
}

const fn no_ldap_role_mapping(user: &'static str, role: &'static str) -> Step {
    DeleteLdapRoleMapping(REALM_ROLES, user, role)
}

const ALL_FOUR: &[RoleRef] = &[R1, R2, R3, F1];
const FINANCE: View = View::Client("finance");

/// test01_ldapOnlyRoleMappings's grants (and test02WriteMappings' without import).
const LDAP_ONLY_GRANTS: [Step; 6] = [
    GrantRole(JOHN_K, R1),
    GrantRole(MARY, R2),
    EnsureRealmRole("realmRole3"),
    GrantRole(JOHN_K, R3),
    GrantRole(MARY, R3),
    GrantRole(JOHN_K, F1),
];

/// Steps 3 and 4 of test01_ldapOnlyRoleMappings (and of test02WriteMappings' second lambda), with the cleanup.
const LDAP_ONLY_CHECKS: [Step; 9] = [
    roles(JOHN_K, View::All, None, &[R1, R3, F1], &[R2]),
    roles(JOHN_K, View::Realm, Some(2), &[R1, R3], &[]),
    roles(JOHN_K, FINANCE, Some(1), &[F1], &[]),
    DeleteRole(JOHN_K, R3),
    DeleteRole(JOHN_K, R1),
    DeleteRole(JOHN_K, F1),
    roles(JOHN_K, View::All, None, &[], ALL_FOUR),
    DeleteRole(MARY, R2),
    DeleteRole(MARY, R3),
];

const fn concat<const A: usize, const B: usize, const N: usize>(
    a: [Step; A],
    b: [Step; B],
) -> [Step; N] {
    let mut out = [ClearUserCache; N];
    let mut i = 0;
    while i < A {
        out[i] = a[i];
        i += 1;
    }
    while i < N {
        out[i] = b[i - A];
        i += 1;
    }
    out
}

const TEST01_LDAP_ONLY: [Step; 17] = concat(
    concat::<1, 6, 7>([RoleMappers("LDAP_ONLY")], LDAP_ONLY_GRANTS),
    concat::<1, 9, 10>(
        [local_roles(JOHN_K, View::All, &[], ALL_FOUR)],
        LDAP_ONLY_CHECKS,
    ),
);

const ROLE_MAPPINGS_LAMBDAS: &[(&str, &[Step])] = &[
    ("lambda$afterImportTestRealm$26a8868a$1", PAGINATION_OFF),
    (
        "lambda$afterImportTestRealm$26a8868a$2",
        ROLE_MAPPINGS_SETUP,
    ),
    (
        "lambda$test01_ldapOnlyRoleMappings$26a8868a$1",
        &TEST01_LDAP_ONLY,
    ),
    (
        "lambda$test02_readOnlyRoleMappings$26a8868a$1",
        &[
            RoleMappers("READ_ONLY"),
            EnsureRealmRole("realmRole3"),
            ldap_role_mapping(MARY, "realmRole1"),
            ldap_role_mapping(MARY, "realmRole2"),
            GrantRole(MARY, R3),
            roles(MARY, View::Realm, None, &[R1, R2, R3], &[]),
            local_roles(MARY, View::Realm, &[R3], &[R1, R2]),
            DeleteRole(MARY, R3),
            AssertDeleteRefused(
                MARY,
                R1,
                "It wasn't expected to successfully delete LDAP role mappings in READ_ONLY mode",
            ),
            no_ldap_role_mapping(MARY, "realmRole1"),
            no_ldap_role_mapping(MARY, "realmRole2"),
        ],
    ),
    (
        "lambda$test02_readOnlyRoleMappings$26a8868a$2",
        &[roles(MARY, View::Realm, None, &[], &[R1, R2, R3])],
    ),
    (
        "lambda$test03_importRoleMappings$26a8868a$1",
        &[
            RoleMappers("IMPORT"),
            ldap_role_mapping(ROB, "realmRole1"),
            ldap_role_mapping(ROB, "realmRole2"),
            EnsureRealmRole("realmRole3"),
            roles(ROB, View::Realm, None, &[R1, R2], &[R3]),
            GrantRole(ROB, R3),
            roles(ROB, View::Realm, None, &[R3], &[]),
            no_ldap_role_mapping(ROB, "realmRole1"),
            no_ldap_role_mapping(ROB, "realmRole2"),
            roles(ROB, View::Realm, None, &[R1, R2], &[]),
            DeleteRole(ROB, R1),
            DeleteRole(ROB, R2),
            DeleteRole(ROB, R3),
            roles(ROB, View::Realm, None, &[], &[R1, R2, R3]),
        ],
    ),
    (
        "lambda$test04_syncRoleMappings$26a8868a$1",
        &[
            AddLdapUser(LdapUser::new(
                JOHN_RM,
                "John",
                "RoleMapper",
                "johnrolemapper@email.org",
                Some("1234"),
                Some("Password1"),
            )),
            RoleMappers("LDAP_ONLY"),
            PeriodicSync,
        ],
    ),
    (
        "lambda$test04_syncRoleMappings$26a8868a$2",
        &[
            AssertUserExists(JOHN_RM),
            roles(JOHN_RM, View::Realm, Some(0), &[], &[]),
        ],
    ),
    (
        "lambda$test04_syncRoleMappings$26a8868a$3",
        &[
            ldap_role_mapping(JOHN_RM, "realmRole1"),
            ldap_role_mapping(JOHN_RM, "realmRole2"),
            roles(JOHN_RM, View::Realm, None, &[], &[R1, R2]),
        ],
    ),
    (
        "lambda$test04_syncRoleMappings$26a8868a$4",
        // Not Active Directory: the mappings are added again.
        &[
            ldap_role_mapping(JOHN_RM, "realmRole1"),
            ldap_role_mapping(JOHN_RM, "realmRole2"),
            PeriodicSync,
        ],
    ),
    (
        "lambda$test04_syncRoleMappings$26a8868a$5",
        &[roles(JOHN_RM, View::Realm, None, &[R1, R2], &[])],
    ),
    (
        "lambda$test05_getRolesFromUserMemberOfStrategyTest$26a8868a$1",
        &[
            STREET_MAPPER,
            AddLdapUserRoleStreet(
                LdapUser::new(
                    "carloskeycloak",
                    "Carlos",
                    "Doel",
                    "carlos.doel@email.org",
                    Some("1234"),
                    Some("Password1"),
                ),
                REALM_ROLES,
                "realmRole1",
            ),
            MapperConfig(
                REALM_ROLES,
                &[
                    (
                        RETRIEVE_STRATEGY,
                        Some("GET_ROLES_FROM_USER_MEMBEROF_ATTRIBUTE"),
                    ),
                    (MEMBER_OF_ATTRIBUTE, Some(STREET)),
                ],
            ),
        ],
    ),
    (
        "lambda$test05_getRolesFromUserMemberOfStrategyTest$26a8868a$2",
        &[roles("carloskeycloak", View::Realm, None, &[R1], &[R2])],
    ),
    (
        "lambda$test06_newUserDefaultRolesImportModeTest$26a8868a$1",
        &[
            RegisterUser(DAVID),
            AddDefaultRole("realmRole1"),
            roles(DAVID, View::Realm, None, &[], &[R1, R2]),
            AssertUserHasRole(DAVID, R1, true),
            AssertUserHasRole(DAVID, R2, false),
        ],
    ),
];

const NO_IMPORT_TEST02_1: [Step; 11] = concat(
    [
        ClearUserCache,
        RoleMappers("LDAP_ONLY"),
        AssertNoLocalUser(JOHN_K),
        AssertNoLocalUser(MARY),
    ],
    concat::<6, 1, 7>(LDAP_ONLY_GRANTS, [ClearUserCache]),
);

const NO_IMPORT_TEST02_2: [Step; 13] = concat(
    concat::<3, 9, 12>(
        [
            ClearUserCache,
            AssertNoLocalUser(JOHN_K),
            AssertNoLocalUser(MARY),
        ],
        LDAP_ONLY_CHECKS,
    ),
    [ClearUserCache],
);

const ROLE_MAPPINGS_NO_IMPORT_LAMBDAS: &[(&str, &[Step])] = &[
    ("lambda$afterImportTestRealm$26a8868a$1", PAGINATION_OFF),
    (
        "lambda$afterImportTestRealm$26a8868a$2",
        ROLE_MAPPINGS_SETUP,
    ),
    (
        "lambda$test01ReadMappings$26a8868a$1",
        &[
            RoleMappers("LDAP_ONLY"),
            ldap_role_mapping(MARY, "realmRole1"),
            ldap_role_mapping(MARY, "realmRole2"),
        ],
    ),
    (
        "lambda$test01ReadMappings$26a8868a$2",
        &[
            ClearUserCache,
            AssertUserExists(MARY),
            AssertNoLocalUser(MARY),
            roles(MARY, View::Realm, None, &[R1, R2], &[]),
            no_ldap_role_mapping(MARY, "realmRole1"),
            no_ldap_role_mapping(MARY, "realmRole2"),
        ],
    ),
    (
        "lambda$test01ReadMappings$26a8868a$3",
        &[
            ClearUserCache,
            roles(MARY, View::Realm, None, &[], &[R1, R2]),
        ],
    ),
    ("lambda$test02WriteMappings$26a8868a$1", &NO_IMPORT_TEST02_1),
    ("lambda$test02WriteMappings$26a8868a$2", &NO_IMPORT_TEST02_2),
    (
        "lambda$test03_newUserDefaultRolesNoImportModeTest$26a8868a$1",
        &[
            ClearUserCache,
            RoleMappers("LDAP_ONLY"),
            RegisterUser(DAVID),
            AssertNoLocalUser(DAVID),
            AddDefaultRole("realmRole1"),
            roles(DAVID, View::Realm, None, &[], &[R1, R2]),
            AssertUserHasRole(DAVID, R1, true),
            AssertUserHasRole(DAVID, R2, false),
            AssertUserHasRole(JOHN_K, R1, false),
        ],
    ),
];

const ROLES_MAPPER: &str = "rolesMapper";
const ROLES_CLIENT: &str = "role-mapper-client";
const ROLES_CLIENT_RENAMED: &str = "role-mapper-client-suffix";

/// test02 and test03's `updateConfigOptions(USE_REALM_ROLES_MAPPING false, CLIENT_ID role-mapper-client)`.
const CLIENT_ROLES: Step = MapperConfig(
    ROLES_MAPPER,
    &[
        ("use.realm.roles.mapping", Some("false")),
        ("client.id", Some(ROLES_CLIENT)),
    ],
);

/// `new RoleLDAPStorageMapperFactory().create(session, mapperModel).syncDataFromFederationProviderToKeycloak(realm)`.
const SYNC_ROLES_MAPPER: Step = SyncGroups {
    mapper: ROLES_MAPPER,
    to_ldap: false,
    expect: None,
};

const ROLE_MAPPER_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$test01RoleMapperRealmRoles$26a8868a$1",
        &[
            AssertUserExists(JOHN_K),
            AssertRoleNames(JOHN_K, View::Realm, &["group1", "group2"]),
            AssertUserExists(MARY),
            AssertRoleNames(MARY, View::Realm, &["group1", "group2"]),
            AssertUserExists(ROB),
            AssertRoleNames(ROB, View::Realm, &["group1"]),
            AssertUserExists(JAMES),
            AssertRoleNames(JAMES, View::Realm, &[]),
            AssertRoleMembers(RoleRef::Realm("group1"), &[JOHN_K, MARY, ROB]),
            AssertRoleMembers(RoleRef::Realm("group2"), &[JOHN_K, MARY]),
            AssertRoleMembers(RoleRef::Realm("group3"), &[]),
        ],
    ),
    (
        "lambda$test02RoleMapperClientRoles$26a8868a$1",
        &[
            AddClient(ROLES_CLIENT),
            CLIENT_ROLES,
            SYNC_ROLES_MAPPER,
            AssertUserExists(JOHN_K),
            AssertRoleNames(JOHN_K, View::Client(ROLES_CLIENT), &["group1", "group2"]),
            AssertUserExists(MARY),
            AssertRoleNames(MARY, View::Client(ROLES_CLIENT), &["group1", "group2"]),
            AssertUserExists(ROB),
            AssertRoleNames(ROB, View::Client(ROLES_CLIENT), &["group1"]),
            AssertUserExists(JAMES),
            AssertRoleNames(JAMES, View::Client(ROLES_CLIENT), &[]),
            AssertRoleMembers(
                RoleRef::Client(ROLES_CLIENT, "group1"),
                &[JOHN_K, MARY, ROB],
            ),
            AssertRoleMembers(RoleRef::Client(ROLES_CLIENT, "group2"), &[JOHN_K, MARY]),
            AssertRoleMembers(RoleRef::Client(ROLES_CLIENT, "group3"), &[]),
            // `finally`: the client removed.
            RemoveClient(ROLES_CLIENT),
        ],
    ),
    (
        "lambda$test03RoleMapperClientRoles$26a8868a$1",
        &[
            AddClient(ROLES_CLIENT),
            CLIENT_ROLES,
            RenameClient(ROLES_CLIENT, ROLES_CLIENT_RENAMED),
            SYNC_ROLES_MAPPER,
            AssertUserExists(JOHN_K),
            AssertRoleNames(JOHN_K, View::Client(ROLES_CLIENT_RENAMED), &[]),
            AssertUserExists(MARY),
            AssertRoleNames(MARY, View::Client(ROLES_CLIENT_RENAMED), &[]),
            AssertUserExists(ROB),
            AssertRoleNames(ROB, View::Client(ROLES_CLIENT_RENAMED), &[]),
            AssertUserExists(JAMES),
            AssertRoleNames(JAMES, View::Client(ROLES_CLIENT_RENAMED), &[]),
            AssertNoRole(RoleRef::Client(ROLES_CLIENT_RENAMED, "group1")),
            AssertNoRole(RoleRef::Client(ROLES_CLIENT_RENAMED, "group2")),
            AssertNoRole(RoleRef::Client(ROLES_CLIENT_RENAMED, "group3")),
            RemoveClient(ROLES_CLIENT_RENAMED),
        ],
    ),
];

const HARDCODED_ROLE_LAMBDAS: &[(&str, &[Step])] = &[(
    "lambda$testCompositeRoles$26a8868a$1",
    &[
        AssertUserExists(JOHN_K),
        AssertHardcodedComposite,
        AssertUserHasRole(JOHN_K, RoleRef::Realm("hardcoded_role"), true),
        AssertUserHasRole(JOHN_K, RoleRef::Client("admin-cli", "client_role"), true),
    ],
)];

// The attribute and mapper classes.
const MULTIPLE_ATTRIBUTES_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPMultipleAttributesTest";
const MULTIPLE_ATTRIBUTES_NO_IMPORT_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.noimport.LDAPMultipleAttributesNoImportTest";
const BINARY_ATTRIBUTES_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPBinaryAttributesTest";
const FULL_NAME_MAPPER_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPProvidersFullNameMapperTest";
const HARDCODED_ATTRIBUTE_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPHardcodedAttributeTest";
const USER_PROPERTIES_MAPPING_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPUserPropertiesMappingTest";
const USERNAME_ATTRIBUTE_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LdapUsernameAttributeTest";
const NO_MSAD_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPNoMSADTest";
const NO_CACHE_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPNoCacheTest";
const COUNT_QUERY_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPCountQueryTest";
const EXTERNAL_CHANGES_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPExternalChangesTest";
const LEGACY_IMPORT_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPLegacyImportTest";
const PASSWORD_MODIFY_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPPasswordModifyExtensionTest";
const MULTIPLE_CREDENTIAL_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.LDAPUserMultipleCredentialTest";
const USER_LOGIN_TEST: &str = "org.keycloak.testsuite.federation.ldap.LDAPUserLoginTest";
const GRACEFUL_DEGRADATION_TEST: &str =
    "org.keycloak.testsuite.federation.ldap.UserStorageGracefulDegradationLdapTest";

/// The classes [`run`] reports a server-side failure of as an assertion, as for [`GROUP_CLASSES`].
const ATTRIBUTE_CLASSES: [&str; 16] = [
    MULTIPLE_ATTRIBUTES_TEST,
    MULTIPLE_ATTRIBUTES_NO_IMPORT_TEST,
    BINARY_ATTRIBUTES_TEST,
    FULL_NAME_MAPPER_TEST,
    HARDCODED_ATTRIBUTE_TEST,
    USER_PROPERTIES_MAPPING_TEST,
    USERNAME_ATTRIBUTE_TEST,
    NO_MSAD_TEST,
    NO_CACHE_TEST,
    COUNT_QUERY_TEST,
    EXTERNAL_CHANGES_TEST,
    LEGACY_IMPORT_TEST,
    PASSWORD_MODIFY_TEST,
    MULTIPLE_CREDENTIAL_TEST,
    USER_LOGIN_TEST,
    GRACEFUL_DEGRADATION_TEST,
];

const POSTAL_ADDRESS: &str = "postalAddress";
const ALWAYS_READ: &str = "always.read.value.from.ldap";
const IS_BINARY: &str = "is.binary.attribute";
const JPEG_PHOTO: &str = "jpegPhoto";
const FULLNAME: &str = "fullname";

/// `addLDAPUser(provider, realm, "fullname", "James", "Dee", "fullname@email.org", null, "4578")`.
const FULLNAME_USER: Step = plain(FULLNAME, "James", "Dee", "fullname@email.org", "4578");

/// `assertUserImported(session.users(), realm, "fullname", first, last, "fullname@email.org", "4578")`.
const fn fullname_imported(first: &'static str, last: &'static str) -> Step {
    AssertImported {
        local: false,
        loaded: loaded(FULLNAME, first, last, "fullname@email.org", "4578"),
    }
}

const fn values(
    username: &'static str,
    attribute: &'static str,
    values: &'static [&'static str],
    ordered: bool,
) -> Step {
    AssertUserValues {
        username,
        attribute,
        values,
        ordered,
    }
}

const fn set_values(
    username: &'static str,
    attribute: &'static str,
    values: Option<&'static [&'static str]>,
) -> Step {
    SetUserAttribute {
        username,
        attribute,
        values,
    }
}

const MULTIPLE_ATTRIBUTES_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            ZipCodeMapper,
            UserAttributeMapper("streetMapper", "street", STREET),
            RemoveAllLdapUsers,
            AddLdapUser(LdapUser::new(
                "jbrown",
                "James",
                "Brown",
                "jbrown@keycloak.org",
                Some("88441"),
                Some("Password1"),
            )),
            // `addLDAPUser(…, "Elm 5", "88441", "77332")`: both postal codes; the password is written after `sn`.
            AddLdapUser(
                LdapUser::new(
                    "bwilson",
                    "Bruce",
                    "Wilson",
                    "bwilson@keycloak.org",
                    Some("88441"),
                    None,
                )
                .street("Elm 5")
                .other(&[("postal_code", "77332")]),
            ),
            SetLdapValues("bwilson", "sn", &["Wilson", "Schneider"]),
            SetLdapPassword("bwilson", "Password1"),
            LdapPortalClient,
        ],
    ),
    (
        "lambda$testUserImport$26a8868a$1",
        &[
            ClearUserCache,
            // `session.users().getUserByUsername(realm, "jbrown")` imports the user first.
            AssertUserExists("jbrown"),
            AssertImported {
                local: true,
                loaded: loaded("jbrown", "James", "Brown", "jbrown@keycloak.org", "88441"),
            },
        ],
    ),
    (
        "lambda$testModel$26a8868a$1",
        &[
            ClearUserCache,
            AssertNames {
                username: "bwilson",
                email: "bwilson@keycloak.org",
                first: "Bruce",
                last: &["Wilson", "Schneider"],
            },
            values("bwilson", "postal_code", &["88441", "77332"], false),
            set_values("bwilson", "postal_code", Some(&["88441"])),
        ],
    ),
    (
        "lambda$testModel$26a8868a$2",
        &[
            values("bwilson", "postal_code", &["88441"], false),
            set_values("bwilson", "postal_code", Some(&["88441", "77332"])),
        ],
    ),
    (
        "lambda$testModel$26a8868a$3",
        &[values("bwilson", "postal_code", &["88441", "77332"], false)],
    ),
];

const MULTIPLE_ATTRIBUTES_NO_IMPORT_LAMBDAS: &[(&str, &[Step])] = &[(
    "lambda$testUserImport$26a8868a$1",
    &[
        ClearUserCache,
        AssertUserExists("jbrown"),
        AssertNotStoredLocally("jbrown"),
        AssertImported {
            local: false,
            loaded: loaded("jbrown", "James", "Brown", "jbrown@keycloak.org", "88441"),
        },
    ],
)];

const BINARY_ATTRIBUTES_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[ZipCodeMapper, RemoveAllLdapUsers, DirectGrants("test-app")],
    ),
    (
        "lambda$test01InvalidMapperConfiguration$26a8868a$1",
        &[
            UserAttributeMapper("jpeg-mapper", JPEG_PHOTO, JPEG_PHOTO),
            AssertMapperUpdateRefused("jpeg-mapper", &[(IS_BINARY, Some("true"))]),
        ],
    ),
    (
        "lambda$addPhotoMapper$1728edc$1",
        &[
            UserAttributeMapper("jpeg-mapper", JPEG_PHOTO, JPEG_PHOTO),
            MapperConfig(
                "jpeg-mapper",
                &[(IS_BINARY, Some("true")), (ALWAYS_READ, Some("true"))],
            ),
            FetchMapperId("jpeg-mapper"),
        ],
    ),
    (
        "lambda$test02ReadOnly$e7162a64$1",
        &[
            AddLdapPhotoUser,
            MapperConfig("jpeg-mapper", &[("read.only", Some("true"))]),
            Captures(1),
        ],
    ),
    (
        "lambda$test03WritableMapper$c756d11d$1",
        &[AssertNoLocalAttributeOfCaptured(JPEG_PHOTO)],
    ),
];

const FULL_NAME_MAPPER_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            ZipCodeMapper,
            UserAttributeMapper("postalAddressMapper", POSTAL_ADDRESS, POSTAL_ADDRESS),
            RemoveAllLdapUsers,
            DirectGrants("test-app"),
            AssertNoUser(FULLNAME),
            FirstNameToFullName("first name"),
            DiscardAnswer,
        ],
    ),
    (
        "lambda$testUpdatingFirstNameAndLastNamePropagatesToFullnameMapper$26a8868a$1",
        &[
            AddLdapUser(
                LdapUser::new(
                    FULLNAME,
                    "James",
                    "Dee",
                    "fullname@email.org",
                    Some("4578"),
                    None,
                )
                .other(&[(POSTAL_ADDRESS, "123456"), (POSTAL_ADDRESS, "654321")]),
            ),
            fullname_imported("James", "Dee"),
            values(FULLNAME, POSTAL_ADDRESS, &["123456", "654321"], false),
        ],
    ),
    (
        "lambda$testUpdatingFirstNameAndLastNamePropagatesToFullnameMapper$26a8868a$2",
        &[
            SetNames(FULLNAME, "James2", "Dee2"),
            set_values(FULLNAME, POSTAL_ADDRESS, Some(&["1234", "2345", "3456"])),
        ],
    ),
    (
        "lambda$testUpdatingFirstNameAndLastNamePropagatesToFullnameMapper$26a8868a$3",
        &[
            fullname_imported("James2", "Dee2"),
            values(FULLNAME, POSTAL_ADDRESS, &["1234", "2345", "3456"], false),
            RemoveUserUnchecked(FULLNAME),
        ],
    ),
    (
        "lambda$testUpdatingAttributesWorksEvenWithEmptyAttributes$26a8868a$1",
        &[FULLNAME_USER, fullname_imported("James", "Dee")],
    ),
    (
        "lambda$testUpdatingAttributesWorksEvenWithEmptyAttributes$26a8868a$2",
        &[
            set_values(FULLNAME, "myAttribute", Some(&["test"])),
            set_values(FULLNAME, "myEmptyAttribute", Some(&[])),
            set_values(FULLNAME, "myNullAttribute", None),
            set_values(
                FULLNAME,
                "myAttrThreeValues",
                Some(&["one", "two", "three"]),
            ),
        ],
    ),
    (
        "lambda$testUpdatingAttributesWorksEvenWithEmptyAttributes$26a8868a$3",
        &[
            fullname_imported("James", "Dee"),
            values(FULLNAME, "myAttribute", &["test"], true),
            values(FULLNAME, "myEmptyAttribute", &[], true),
            values(FULLNAME, "myNullAttribute", &[], true),
            values(
                FULLNAME,
                "myAttrThreeValues",
                &["one", "two", "three"],
                false,
            ),
            RemoveUserUnchecked(FULLNAME),
        ],
    ),
    (
        "lambda$testMultiValuedAttributes$26a8868a$1",
        &[FULLNAME_USER],
    ),
    (
        "lambda$testMultiValuedAttributes$26a8868a$2",
        &[set_values(FULLNAME, "roles", Some(&["role1", "role2"]))],
    ),
    (
        "lambda$testMultiValuedAttributes$26a8868a$3",
        &[
            values(FULLNAME, "roles", &["role1", "role2"], true),
            RemoveUserUnchecked(FULLNAME),
        ],
    ),
];

const HARDCODED_ATTRIBUTE_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            AddMapper {
                name: "localeMapper",
                provider_id: "hardcoded-attribute-mapper",
                config: &[
                    ("user.model.attribute", "locale"),
                    ("attribute.value", "en"),
                ],
            },
            AddMapper {
                name: "emailVerifiedMapper",
                provider_id: "hardcoded-attribute-mapper",
                config: &[
                    ("user.model.attribute", "emailVerified"),
                    ("attribute.value", "true"),
                ],
            },
            RemoveAllLdapUsers,
            plain(JOHN_K, "John", "Doe", "john@email.org", "1234"),
        ],
    ),
    (
        "lambda$testConfigInvalid$26a8868a$1",
        &[AddMapperValidated {
            name: "usernameMapper",
            provider_id: "hardcoded-attribute-mapper",
            config: &[
                ("user.model.attribute", "username"),
                ("attribute.value", "foo"),
            ],
        }],
    ),
    (
        "lambda$testHarcodedMapper$26a8868a$1",
        &[
            AssertUserFlags {
                username: JOHN_K,
                enabled: None,
                email_verified: Some(true),
            },
            AssertUserAttribute {
                username: JOHN_K,
                attribute: "locale",
                value: Some("en"),
            },
        ],
    ),
];

const USER_PROPERTIES_MAPPING_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            ProviderConfig(&[(IMPORT_ENABLED, Some("false"))]),
            UserAttributeMapper("customEmailVerifiedMapper", "emailVerified", "l"),
            UserAttributeMapper("customEnabledMapper", "enabled", "o"),
            DirectGrants("test-app"),
            AddLdapUserFlags {
                username: "dietmar",
                enabled: true,
                email_verified: true,
            },
            AddLdapUserFlags {
                username: "stefan",
                enabled: false,
                email_verified: false,
            },
        ],
    ),
    (
        "lambda$createAndReadUser$26a8868a$1",
        &[
            AssertUserFlags {
                username: "dietmar",
                enabled: Some(true),
                email_verified: Some(true),
            },
            AssertUserFlags {
                username: "stefan",
                enabled: Some(false),
                email_verified: Some(false),
            },
            AssertLdapBool("dietmar", "l", true),
            AssertLdapBool("dietmar", "o", true),
            AssertLdapBool("stefan", "l", false),
            AssertLdapBool("stefan", "o", false),
        ],
    ),
];

const fn linked_profile(username: &'static str, email: &'static str) -> Step {
    AssertLinkedProfile {
        username,
        email,
        first: username,
        last: username,
    }
}

const USERNAME_ATTRIBUTE_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[EditUsernameAllowed(true)],
    ),
    (
        "lambda$testUsernameChange$26a8868a$1",
        &[
            RegisterUser("johndow"),
            SetProfile {
                username: "johndow",
                email: "johndow@email.cz",
                first: "johndow",
                last: "johndow",
            },
        ],
    ),
    (
        "lambda$testUsernameChange$26a8868a$2",
        &[linked_profile("johndow", "johndow@email.cz")],
    ),
    (
        "lambda$testUsernameChange$26a8868a$3",
        &[
            SetUsername("johndow", "johndow2"),
            SetProfile {
                username: "johndow2",
                email: "johndow2@email.cz",
                first: "johndow2",
                last: "johndow2",
            },
        ],
    ),
    (
        "lambda$testUsernameChange$26a8868a$4",
        &[
            AssertNoUser("johndow"),
            linked_profile("johndow2", "johndow2@email.cz"),
            RemoveUserUnchecked("johndow2"),
            AssertNoUser("johndow2"),
        ],
    ),
    (
        "lambda$testUsernameChangeAlreadyExists$26a8868a$1",
        &[
            RegisterUser("johndow"),
            // The body sets johndow's profile twice, the second time to johndow2's values.
            SetProfile {
                username: "johndow",
                email: "johndow2@email.cz",
                first: "johndow2",
                last: "johndow2",
            },
            RegisterUser("johndow2"),
        ],
    ),
    (
        "lambda$testUsernameChangeAlreadyExists$26a8868a$2",
        &[AssertFederated("johndow"), AssertFederated("johndow2")],
    ),
    (
        "lambda$testUsernameChangeAlreadyExists$26a8868a$3",
        &[SetUsername("johndow", "johndow2")],
    ),
    (
        "lambda$testUsernameChangeAlreadyExists$26a8868a$4",
        &[
            AssertUserExists("johndow"),
            AssertUserExists("johndow2"),
            RemoveUserUnchecked("johndow"),
            RemoveUserUnchecked("johndow2"),
            AssertNoUser("johndow"),
            AssertNoUser("johndow2"),
        ],
    ),
];

const NO_MSAD_LAMBDAS: &[(&str, &[Step])] = &[
    ("lambda$afterImportTestRealm$26a8868a$1", INTEGRATION_SETUP),
    (
        "lambda$testUpdateWithUnmappedRdnAttribute$26a8868a$1",
        &[
            plain("johnkeycloak2", "John2", "Doe2", "john2@email.org", "4321"),
            SetRdn {
                username: "johnkeycloak2",
                attribute: "sn",
                add: false,
                rdn: "sn=Doe2",
            },
            RemoveMapper("last name"),
        ],
    ),
    (
        "lambda$testUpdateWithUnmappedRdnAttribute$26a8868a$2",
        &[
            AssertUserExists("johnkeycloak2"),
            SetNames("johnkeycloak2", "foo2", "foo"),
        ],
    ),
    (
        "lambda$testMultivaluedRDN$26a8868a$1",
        &[
            plain("johnkeycloak3", "John3", "Doe3", "john3@email.org", "4321"),
            SetRdn {
                username: "johnkeycloak3",
                attribute: "sn",
                add: true,
                rdn: "sn=Doe3+uid=johnkeycloak3",
            },
        ],
    ),
];

const NO_CACHE_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            ProviderConfig(&[(CACHE_POLICY, Some("NO_CACHE"))]),
            AlwaysReadAttributeMappers,
            RemoveAllLdapUsers,
            AddLdapUser(LdapUser::new(
                JOHN_K,
                "John",
                "Doe",
                "john_old@email.org",
                Some("1234"),
                Some("Password1"),
            )),
        ],
    ),
    (
        "lambda$changeEmailAddressInLDAP$f83efe3$1",
        &[SetLdapAttributeCaptured(JOHN_K, MAIL, 0)],
    ),
    (
        "lambda$checkEmailAddressMultipleVariants$48224fad$1",
        &[AssertEmailCaptured],
    ),
    (
        "lambda$lookupByAttributeAfterImportWithAttributeValueAlwaysReadFromLdapMustSucceed$26a8868a$1",
        &[
            ProviderConfig(&[(IMPORT_ENABLED, Some("true"))]),
            AssertNoLocalUser(JOHN_K),
            SearchByAttribute {
                attribute: "email",
                value: "john_old@email.org",
                count: 1,
            },
            AssertStoredLocally(JOHN_K),
            SearchByAttribute {
                attribute: "email",
                value: "john_old@email.org",
                count: 1,
            },
        ],
    ),
];

const COUNT_QUERY_LAMBDAS: &[(&str, &[Step])] = &[(
    "lambda$afterImportTestRealm$f324cbcc$1",
    &[
        ProviderConfig(&[("priority", Some("0"))]),
        RemoveAllLocalUsers,
        AddLocalUser("user1", "user1@email", "password"),
        AddLocalUser("user2", "user2@email", "password"),
        RemoveAllLdapUsers,
        plain("john00", "john", "Doe", "john0@email.org", "1234"),
        plain("john01", "john", "Doe", "john1@email.org", "1234"),
        plain("john02", "john", "Doe", "john2@email.org", "1234"),
        AddUserPropsProvider,
    ],
)];

/// LDAPExternalChangesTest's setups: a `MAX_LIFESPAN` cache of 600000 ms, the user, direct grants.
const fn external_changes_setup(username: &'static str) -> [Step; 3] {
    [
        ProviderConfig(&[
            (CACHE_POLICY, Some("MAX_LIFESPAN")),
            (MAX_LIFESPAN, Some("600000")),
        ]),
        AddLdapUser(LdapUser::new(
            username,
            "John",
            "Doe",
            "john@email.org",
            Some("1234"),
            Some("Password1"),
        )),
        DirectGrants("test-app"),
    ]
}

const EXTERNAL_CHANGES_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$failAuthenticationIfEmailDifferentThanExternalStorage$26a8868a$1",
        &external_changes_setup(JOHN_K),
    ),
    (
        "lambda$failAuthenticationIfEmailDifferentThanExternalStorage$2aa4209f$1",
        &[SetLdapAttributeCaptured(JOHN_K, MAIL, 0)],
    ),
    (
        "lambda$failAuthenticationIfUsernameDifferentThanExternalStorage$ff76d39$1",
        &concat::<1, 3, 4>([Captures(1)], external_changes_setup("john")),
    ),
    (
        "lambda$failAuthenticationIfUsernameDifferentThanExternalStorage$b0377e18$1",
        // `LDAPConstants.UID`: the RDN of the embedded directory's users, so the entry is renamed.
        &[SetLdapAttributeCaptured("john", "uid", 1)],
    ),
];

const PASSWORD_MODIFY_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            ProviderConfig(&[("usePasswordModifyExtendedOp", Some("true"))]),
            AddMapper {
                name: "random initial password",
                provider_id: "hardcoded-ldap-attribute-mapper",
                config: &[
                    ("ldap.attribute.name", "userPassword"),
                    ("ldap.attribute.value", "${RANDOM}"),
                ],
            },
        ],
    ),
    (
        "lambda$afterImportTestRealm$26a8868a$2",
        &[
            RemoveAllLdapUsers,
            AddLdapUser(LdapUser::new(
                JOHN_K,
                "John",
                "Doe",
                "john@email.org",
                Some("1234"),
                Some("Password1"),
            )),
            DirectGrants("test-app"),
        ],
    ),
];

/// INTEGRATION_SETUP without the zip code mapper: the provider of `fed-provider-export.json` is used as imported.
const LEGACY_IMPORT_LAMBDAS: &[(&str, &[Step])] = &[(
    "lambda$afterImportTestRealm$26a8868a$1",
    &[
        AddLocalUser("marykeycloak", "mary@test.com", "password-app"),
        RemoveAllLdapUsers,
        AddLdapUser(JOHN),
        AddLdapUser(LdapUser::new(
            "existing",
            "Existing",
            "Foo",
            "existing@email.org",
            Some("5678"),
            None,
        )),
        DirectGrants("test-app"),
    ],
)];

const ALTERNATIVE_FLOW: &str = "browser - alternative";

const MULTIPLE_CREDENTIAL_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            RemoveAllLdapUsers,
            AddLdapUser(
                LdapUser::new(
                    "test-user",
                    "John",
                    "Doe",
                    "test-user@something.org",
                    Some("00000"),
                    Some("some-password"),
                )
                .street("some street"),
            ),
            AddLdapUser(
                LdapUser::new(
                    "test-user-with-otp",
                    "John",
                    "Doe",
                    "test-user-with-otp@something.org",
                    Some("00000"),
                    Some("some-other-password"),
                )
                .street("some street"),
            ),
            AddHotp("test-user-with-otp", "DJmQfC73VGFhw7D4QJ8A"),
        ],
    ),
    (
        "lambda$configureBrowserFlowWithAlternativeCredentials$a47537df$1",
        &[CopyBrowserFlow(ALTERNATIVE_FLOW)],
    ),
    (
        "lambda$configureBrowserFlowWithAlternativeCredentials$a47537df$2",
        &[AlternativeCredentialsFlow(ALTERNATIVE_FLOW)],
    ),
];

/// `LDAPUserLoginTest.DEFAULT_TEST_USERS`' `VALID_USER_PASSWORD`.
const LOGIN_PASSWORD: &str = "P@ssw0rd!";

const USER_LOGIN_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$afterImportTestRealm$26a8868a$1",
        &[
            RemoveAllLdapUsers,
            AddLdapUser(
                LdapUser::new(
                    "jdoe",
                    "John",
                    "Doe",
                    "jdoe@keycloak.org",
                    Some("12345"),
                    Some(LOGIN_PASSWORD),
                )
                .street("1th Avenue"),
            ),
        ],
    ),
    (
        "lambda$loginLDAPUserAuthenticationSimpleDeleteLDAPUser$26a8868a$1",
        &[AddLdapUser(
            LdapUser::new(
                "janedoe",
                "Jane",
                "Doe",
                "janedoe@keycloak.org",
                Some("09283"),
                Some(LOGIN_PASSWORD),
            )
            .street("2nd Avenue"),
        )],
    ),
    (
        "lambda$loginLDAPUserAuthenticationSimpleDeleteLDAPUser$26a8868a$2",
        &[RemoveLdapUser("janedoe")],
    ),
];

const CONNECTION_URL: &str = "connectionUrl";

const GRACEFUL_DEGRADATION_LAMBDAS: &[(&str, &[Step])] = &[
    (
        "lambda$testLoginWithEmbeddedLDAPFailure$26a8868a$1",
        &[AddLdapUser(LdapUser::new(
            "testldapuser",
            "Test",
            "LdapUser",
            "testldap@example.com",
            Some("12345"),
            Some("TestPassword123!"),
        ))],
    ),
    (
        "lambda$testLoginWithEmbeddedLDAPFailure$26a8868a$2",
        &[ProviderConfig(&[
            (CONNECTION_URL, Some("ldap://invalid-server:999")),
            (SYNC_REGISTRATIONS, Some("false")),
            (IMPORT_ENABLED, Some("false")),
        ])],
    ),
    (
        "lambda$testLoginWithEmbeddedLDAPFailure$cffd639a$1",
        &[
            ProviderConfigCaptured(CONNECTION_URL),
            ProviderConfig(&[
                (SYNC_REGISTRATIONS, Some("true")),
                (IMPORT_ENABLED, Some("true")),
            ]),
            RemoveLdapUser("testldapuser"),
        ],
    ),
];

/// `UserStorageGracefulDegradationLdapTest.testGracefulDegradationWhenLdapGoesDown` (a `@ModelTest`, run on the
/// server by `run-model-test-on-server`): two local users, an LDAP user found, then the connection URL broken and the
/// local users still found. The `finally` block's removals are [`GRACEFUL_LDAP_CLEANUP`].
const GRACEFUL_LDAP_MODEL: &[Step] = &[
    AddBareLocalUser("local-admin"),
    AddBareLocalUser("local-user"),
    AddLdapUser(LdapUser::new(
        "john",
        "John",
        "Doe",
        "john@example.com",
        Some("1234"),
        None,
    )),
    AssertSearchContains("john", &["john"]),
    ProviderConfig(&[(CONNECTION_URL, Some("ldap://invalid-server:999"))]),
    AssertSearchContains("local", &["local-user", "local-admin"]),
];
const GRACEFUL_LDAP_CLEANUP: &[Step] = &[
    RemoveLocalUser("local-admin"),
    RemoveLocalUser("local-user"),
];

/// The ported `@ModelTest` methods of the LDAP classes: the body's steps and the `finally` block's.
fn model_test(class: &str, method: &str) -> Option<(&'static [Step], &'static [Step])> {
    (class == GRACEFUL_DEGRADATION_TEST && method == "testGracefulDegradationWhenLdapGoesDown")
        .then_some((GRACEFUL_LDAP_MODEL, GRACEFUL_LDAP_CLEANUP))
}

/// Runs a [`model_test`]: the body, then the `finally` block whether the body threw or not; the body's failure
/// is the one reported.
pub(crate) async fn run_model_test(class: &str, method: &str) -> Result<(), Stop> {
    let Some((steps, cleanup)) = model_test(class, method) else {
        return Ok(());
    };
    let run = |steps| Recognised {
        steps,
        captured: Vec::new(),
        captured_map: Vec::new(),
        // `session.realms().getRealm("test")`.
        by_id: true,
    };
    let result = body(run(steps)).await.map(|_| ());
    let cleaned = body(run(cleanup)).await.map(|_| ());
    result.and(cleaned)
}

/// A recognised lambda: its steps and the strings it captured.
pub(super) struct Recognised {
    steps: &'static [Step],
    captured: Vec<String>,
    /// A captured `java.util.Map<String, String>` (test09's `previousConf`), in stream order (a `HashMap`'s order is
    /// not contract); a null value is `None`.
    captured_map: Vec<(String, Option<String>)>,
    /// The lambda looks the realm up with `session.realms().getRealm("test")`, by id, not `getRealmByName`.
    by_id: bool,
}

/// What a lambda captured at one index.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Capture {
    Str,
    /// A `boolean`, boxed as `java.lang.Boolean`.
    Bool,
    /// A `Map<String, String>`.
    Map,
}

/// The lambda's body when keyclaw ports it: the capturing class and method, and every captured argument a string
/// (the lambdas ported here capture strings only).
pub(super) fn recognise(capturing: &str, method: &str, args: &[Value]) -> Option<Recognised> {
    let table = match capturing {
        PROVIDERS_INTEGRATION => PROVIDERS_INTEGRATION_LAMBDAS,
        PROVIDERS_INTEGRATION_NO_IMPORT => PROVIDERS_INTEGRATION_NO_IMPORT_LAMBDAS,
        READ_ONLY_TEST => READ_ONLY_LAMBDAS,
        ADMIN_REST_TEST => ADMIN_REST_LAMBDAS,
        ACCOUNT_REST_TEST => ACCOUNT_REST_LAMBDAS,
        USER_PROFILE_TEST => USER_PROFILE_LAMBDAS,
        SAML_LETTER_CASE_TEST => SAML_LETTER_CASE_LAMBDAS,
        PAGINATION_TEST => PAGINATION_LAMBDAS,
        PAGINATION_NO_IMPORT_TEST => PAGINATION_NO_IMPORT_LAMBDAS,
        SYNC_TEST => SYNC_LAMBDAS,
        GROUP_MAPPER_TEST => GROUP_MAPPER_LAMBDAS,
        GROUP_MAPPER_SYNC_TEST => GROUP_MAPPER_SYNC_LAMBDAS,
        GROUP_MAPPER_PATH_TEST => GROUP_MAPPER_PATH_LAMBDAS,
        GROUP_MAPPER_2WAY_TEST => GROUP_MAPPER_2WAY_LAMBDAS,
        GROUP_MAPPER_MEMBER_OF_TEST => GROUP_MAPPER_MEMBER_OF_LAMBDAS,
        HARDCODED_GROUP_TEST => HARDCODED_GROUP_LAMBDAS,
        SPECIAL_CHARS_TEST => SPECIAL_CHARS_LAMBDAS,
        ROLE_MAPPINGS_TEST => ROLE_MAPPINGS_LAMBDAS,
        ROLE_MAPPINGS_NO_IMPORT_TEST => ROLE_MAPPINGS_NO_IMPORT_LAMBDAS,
        ROLE_MAPPER_TEST => ROLE_MAPPER_LAMBDAS,
        HARDCODED_ROLE_TEST => HARDCODED_ROLE_LAMBDAS,
        MULTIPLE_ATTRIBUTES_TEST => MULTIPLE_ATTRIBUTES_LAMBDAS,
        MULTIPLE_ATTRIBUTES_NO_IMPORT_TEST => MULTIPLE_ATTRIBUTES_NO_IMPORT_LAMBDAS,
        BINARY_ATTRIBUTES_TEST => BINARY_ATTRIBUTES_LAMBDAS,
        FULL_NAME_MAPPER_TEST => FULL_NAME_MAPPER_LAMBDAS,
        HARDCODED_ATTRIBUTE_TEST => HARDCODED_ATTRIBUTE_LAMBDAS,
        USER_PROPERTIES_MAPPING_TEST => USER_PROPERTIES_MAPPING_LAMBDAS,
        USERNAME_ATTRIBUTE_TEST => USERNAME_ATTRIBUTE_LAMBDAS,
        NO_MSAD_TEST => NO_MSAD_LAMBDAS,
        NO_CACHE_TEST => NO_CACHE_LAMBDAS,
        COUNT_QUERY_TEST => COUNT_QUERY_LAMBDAS,
        EXTERNAL_CHANGES_TEST => EXTERNAL_CHANGES_LAMBDAS,
        LEGACY_IMPORT_TEST => LEGACY_IMPORT_LAMBDAS,
        PASSWORD_MODIFY_TEST => PASSWORD_MODIFY_LAMBDAS,
        MULTIPLE_CREDENTIAL_TEST => MULTIPLE_CREDENTIAL_LAMBDAS,
        USER_LOGIN_TEST => USER_LOGIN_LAMBDAS,
        GRACEFUL_DEGRADATION_TEST => GRACEFUL_DEGRADATION_LAMBDAS,
        _ => return None,
    };
    let steps = table.iter().find(|(m, _)| *m == method)?.1;
    // Each captured argument by index.
    let mut wanted: Vec<Option<Capture>> = Vec::new();
    for step in steps {
        let (index, kind) = match *step {
            FetchAttributeAtCapturedDn(_) => (0, Capture::Str),
            AddLdapUserIf(..) | ProviderFlag(_) => (0, Capture::Bool),
            AssertUserByCapturedId(n, _)
            | AssertCached(Cached::CapturedId(n), _)
            | AssertUserIdIsCaptured(_, n)
            | SetLdapAttributeCaptured(_, _, n) => (n, Capture::Str),
            CreateGroupWithCapturedId(_)
            | AssertMemberOfCaptured(..)
            | AssertGroupKept(_)
            | ProviderConfigCaptured(_) => (0, Capture::Str),
            RemoveEntryBelowCapturedUsersDn(_) | RestoreCapturedProviderConfig => (0, Capture::Map),
            AssertNoLocalAttributeOfCaptured(_) => (0, Capture::Str),
            AddUserPropsProvider | AssertEmailCaptured => (1, Capture::Str),
            Captures(n) => {
                if wanted.len() < n {
                    wanted.resize(n, None);
                }
                continue;
            }
            _ => continue,
        };
        if wanted.len() <= index {
            wanted.resize(index + 1, None);
        }
        wanted[index] = Some(kind);
    }
    if args.len() != wanted.len() {
        return None;
    }
    let mut captured = Vec::new();
    let mut captured_map = Vec::new();
    for (a, kind) in args.iter().zip(wanted) {
        captured.push(match (a, kind.unwrap_or(Capture::Str)) {
            (Value::Str(s), Capture::Str) => s.clone(),
            (Value::Object { class, .. }, Capture::Bool) if class == "java.lang.Boolean" => {
                match a.field("value") {
                    Some(Value::Bool(b)) => b.to_string(),
                    _ => return None,
                }
            }
            (_, Capture::Map) => {
                captured_map = string_map(a)?;
                String::new()
            }
            _ => return None,
        });
    }
    Some(Recognised {
        steps,
        captured,
        captured_map,
        // `UserStorageGracefulDegradationLdapTest`'s lambdas use `getRealm("test")`; every other class's use
        // `getRealmByName("test")` (`LDAPTestUtils`, `AbstractLDAPTest.getTestRealm`).
        by_id: capturing == GRACEFUL_DEGRADATION_TEST,
    })
}

pub(super) async fn run(
    capturing: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Answer, String>> {
    let r = recognise(capturing, method, args)?;
    let group_class = GROUP_CLASSES.contains(&capturing)
        || ROLE_CLASSES.contains(&capturing)
        || ATTRIBUTE_CLASSES.contains(&capturing);
    Some(match body(r).await {
        Ok(a) => Ok(a),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        // The group mapper classes: a server-side failure in a lambda's step reaches the test as an
        // `AssertionError` naming it (the test reports nothing of a 500, and the old suite keeps no server log). A
        // lambda the oracle runs never takes this path.
        Err(Stop::Server(e)) if group_class => Ok(Answer::Thrown(Thrown::Assertion(format!(
            "keyclaw server error in {method}: {e}"
        )))),
        Err(Stop::Server(e)) => Err(e),
    })
}

/// `session.realms().getRealmByName("test")`; null makes `getLdapProviderModel` throw.
fn test_realm() -> Result<Arc<Realm>, Stop> {
    crate::realm::realm(TEST_REALM).ok_or(Stop::Thrown(Thrown::NullPointer))
}

/// `session.realms().getRealm("test")`: a lookup by id, so null unless the realm's id is `test`.
fn test_realm_by_id() -> Result<Arc<Realm>, Stop> {
    crate::realm::realm_by_id(TEST_REALM).ok_or(Stop::Thrown(Thrown::NullPointer))
}

/// `LDAPTestUtils.getLdapProviderModel(realm)`; null makes `new UserStorageProviderModel(null)` throw.
fn ldap_model(realm: &Realm) -> Result<&Component, Stop> {
    crate::ldap::first_provider(realm)
        .map(|p| p.component)
        .ok_or(Stop::Thrown(Thrown::NullPointer))
}

/// `getSubcomponentByName(realm, providerModel, name)`.
fn subcomponent<'a>(realm: &'a Realm, parent: &str, name: &str) -> Option<&'a Component> {
    realm
        .components
        .iter()
        .find(|c| c.parent_id.as_deref() == Some(parent) && c.name.as_deref() == Some(name))
}

fn config_rows(id: &str, config: &Config) -> Vec<Write> {
    let mut writes = vec![Write::Delete {
        table: "component_config",
        key: vec![("component_id", json!(id))],
    }];
    for (k, values) in config {
        for v in values {
            writes.push(Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(id)),
                    ("name", json!(k)),
                    ("value", json!(v)),
                ],
            });
        }
    }
    writes
}

/// `realm.updateComponent(model)` after `changes`: the stored configuration replaced, the realm reloaded and the
/// providers' per-session LDAP state dropped.
async fn update_component(component: &Component, changes: &[Change]) -> Result<(), Stop> {
    let mut config = component.config.clone();
    for (k, v) in changes {
        match v {
            Some(v) => keys::put(&mut config, k, (*v).to_owned()),
            None => config.retain(|(n, _)| n != k),
        }
    }
    commit(config_rows(&component.id, &config)).await
}

async fn commit(writes: Vec<Write>) -> Result<(), Stop> {
    crate::store::backend().execute(&writes).await?;
    crate::realm::reload().await?;
    crate::ldap::session::clear();
    Ok(())
}

/// `session.users().getUserByUsername(realm, username)`: the local user, else the LDAP provider's (imported with
/// `importEnabled`, served federated without).
async fn user_by_username(
    realm: &Realm,
    username: &str,
) -> Result<Option<crate::users::User>, Stop> {
    if let Some(u) = crate::users::by_username(&realm.id, username).await? {
        return Ok(Some(u));
    }
    Ok(
        match crate::ldap::found_by_username(&realm.id, username).await? {
            None => None,
            Some(crate::ldap::Found::Local(id)) => crate::users::by_id(&id).await?,
            Some(crate::ldap::Found::Federated(u)) => Some(*u),
        },
    )
}

/// JUnit 4's `assertEquals(Object, Object)` of two strings (`ComparisonFailure`'s message without its `[…]`
/// markers).
fn assert_equals_str(expected: Option<&str>, actual: Option<&str>) -> Result<(), Thrown> {
    if expected == actual {
        return Ok(());
    }
    Err(Thrown::Assertion(format!(
        "expected:<{}> but was:<{}>",
        expected.unwrap_or("null"),
        actual.unwrap_or("null")
    )))
}

/// `UserStoragePrivateUtil.userLocalStorage(session).getUserByUsername(realm, username)`: the stored user (usernames
/// are stored lower-cased), neither validated nor looked up in a provider.
async fn local_user(realm: &Realm, username: &str) -> Result<Option<crate::users::User>, Stop> {
    let rows = crate::store::backend()
        .select(
            "user_entity",
            &[
                ("realm_id", json!(realm.id)),
                ("username", json!(username.to_lowercase())),
            ],
        )
        .await?;
    match rows.first() {
        Some(r) => Ok(crate::users::stored_in(&realm.id, r.str("id")).await?),
        None => Ok(None),
    }
}

/// `session.users().searchForUserStream(realm, Map.of(UserModel.SEARCH, query))` without paging
/// (`UserStorageManager`): the stored users the JPA predicates match, each through `importValidation`, then the
/// `ldap` components' matching entries that are not local yet, imported (served federated without import).
async fn search_users(realm: &Realm, query: &str) -> Result<Vec<crate::users::User>, Stop> {
    let params = [(SEARCH_KEY.to_owned(), query.to_owned())];
    let mut users = Vec::new();
    for c in crate::admin::users::search(realm, &params).await? {
        if let Some(u) = crate::users::stored_in(&realm.id, &c.id).await? {
            users.extend(crate::users::validate_user(u).await?);
        }
    }
    let before = users.len();
    for found in crate::ldap::searched(realm, &params, before, None, None).await? {
        let user = match found {
            crate::ldap::Found::Local(id) => crate::users::imported_uncached(&id).await?,
            crate::ldap::Found::Federated(u) => Some(*u),
        };
        users.extend(user);
    }
    Ok(users)
}

/// `instanceof CachedUserModel`: `UserCacheSession` caches every user it loads by id, username or email, except those
/// of a `NO_CACHE` storage component (`getLifespan` 0) and those this request evicted; keyclaw keeps the `ldap`
/// components' users ([`crate::ldap::session`]) and reads local users from the store each time, which Keycloak's
/// cache would answer.
fn is_cached(user: &crate::users::User) -> bool {
    let ldap = user.federation_link.as_deref().is_some_and(|l| {
        crate::realm::realm_by_id(&user.realm_id)
            .is_some_and(|r| crate::ldap::provider(&r, l).is_some())
    });
    !ldap || crate::ldap::session::holds(&user.id)
}

/// `setFirstName(first)`, `setLastName(last)` of a loaded user: a `WRITABLE` `ldap` user's mappers write the entry
/// (`update_profile`); the stored user, when there is one, takes the names too.
async fn set_names(
    realm: &Realm,
    user: &crate::users::User,
    first: &str,
    last: &str,
) -> Result<(), Stop> {
    let before = crate::ldap::Registration {
        username: &user.username,
        email: user.email.as_deref(),
        first_name: user.first_name.as_deref(),
        last_name: user.last_name.as_deref(),
        enabled: user.enabled,
        email_verified: user.email_verified,
        attributes: &user.attributes,
    };
    let after = crate::ldap::Registration {
        first_name: Some(first),
        last_name: Some(last),
        ..before
    };
    crate::ldap::update_profile(realm, user, &before, &after)
        .await
        .map_err(|e| Stop::Server(format!("{}: {}", e.message, e.cause)))?;
    crate::ldap::session::evict(&user.id);
    if crate::providers::custom_storage::storage_id(&user.id).is_none() {
        commit(vec![Write::Update {
            table: "user_entity",
            key: vec![("id", json!(user.id))],
            set: vec![("first_name", json!(first)), ("last_name", json!(last))],
        }])
        .await?;
    }
    Ok(())
}

/// `PasswordCredentialProvider.createCredential` of a user without a stored password: a new `password` row after
/// the user's credentials.
async fn store_local_password(
    realm: &Realm,
    user: &crate::users::User,
    password: &str,
) -> Result<(), Stop> {
    let policy = crate::credential::PasswordPolicy::parse(realm.column_str("password_policy"));
    let (secret, data) = crate::credential::encode(&policy, password);
    let priority = user
        .credentials
        .iter()
        .map(|c| c.priority)
        .max()
        .map_or(10, |p| p + 10);
    commit(vec![Write::Insert {
        table: "credential",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("type", json!("password")),
            ("user_id", json!(user.id)),
            ("created_date", json!(crate::clock::current_time_millis())),
            ("user_label", serde_json::Value::Null),
            ("secret_data", json!(secret)),
            ("credential_data", json!(data)),
            ("priority", json!(priority)),
            ("version", json!(0)),
        ],
    }])
    .await
}

/// `UserModel.hasRole(role)` of a loaded user (`RoleUtils.hasRole` over the role mappings, composites expanded, and
/// the groups' roles with their ancestors').
async fn has_role(realm: &Realm, user: &crate::users::User, role_id: &str) -> Result<bool, Stop> {
    let mut ids = user.role_ids.clone();
    for g in &user.groups {
        ids.extend(crate::users::group_role_ids_with_parents(g).await?);
    }
    let mut seen = std::collections::HashSet::new();
    while let Some(id) = ids.pop() {
        if id == role_id {
            return Ok(true);
        }
        if seen.insert(id.clone())
            && let Some(r) = realm.roles.values().find(|r| r.id == id)
        {
            ids.extend(r.composites.iter().cloned());
        }
    }
    Ok(false)
}

/// `LDAPTestAsserts.assertLoaded(user, username, first, last, email, postalCode)`.
fn assert_loaded(user: Option<&crate::users::User>, expected: Loaded) -> Result<(), Thrown> {
    junit4::assert_not_null(user.is_some())?;
    let Some(user) = user else {
        return Err(Thrown::NullPointer);
    };
    assert_equals_str(expected.first, user.first_name.as_deref())?;
    assert_equals_str(expected.last, user.last_name.as_deref())?;
    assert_equals_str(expected.email, user.email.as_deref())?;
    let postal = user.first_attribute("postal_code");
    assert_equals_str(expected.postal_code, postal.as_deref())
}

/// The future `start` builds, moved to the heap from a frame of its own (`crate::main_plane::boxed`; a copy, not a use, so that this module takes no back edge into `main_plane`). Debug builds give every awaited
/// call its own stack slot, and the step groups' poll frames outgrew the 1.5 MiB worker stack on aarch64 Linux; boxed, a call site costs the group a closure and a pointer.
fn boxed<F: std::future::Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}

/// The future of one [`body`] step group.
type StepFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, Stop>> + Send + 'a>>;

/// Group 1 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_1<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            AddLocalUser(username, email, password) => {
                boxed(|| async {
                    super::super::ldap::add_local_user_now(&realm, username, email, password).await
                })
                .await?;
            }
            ZipCodeMapper => {
                boxed(|| async {
                    user_attribute_mapper(
                        &realm,
                        &model.id,
                        "zipCodeMapper",
                        "postal_code",
                        "postalCode",
                    )
                    .await
                })
                .await?;
            }
            UserAttributeMapper(name, model_attribute, ldap_attribute) => {
                boxed(|| async {
                    user_attribute_mapper(&realm, &model.id, name, model_attribute, ldap_attribute)
                        .await
                })
                .await?;
            }
            LocalNames(username, first, last) => {
                boxed(|| async {
                    commit(vec![Write::Update {
                        table: "user_entity",
                        key: vec![
                            ("realm_id", json!(realm.id)),
                            ("username", json!(username.to_lowercase())),
                        ],
                        set: vec![("first_name", json!(first)), ("last_name", json!(last))],
                    }])
                    .await
                })
                .await?;
            }
            RemoveAllLocalUsers => {
                let rows = boxed(|| async {
                    crate::store::backend()
                        .select("user_entity", &[("realm_id", json!(realm.id))])
                        .await
                })
                .await?;
                let mut writes = Vec::new();
                for r in rows.iter() {
                    writes.extend(
                        boxed(|| async { crate::admin::users::removal_writes(r.str("id")).await })
                            .await?,
                    );
                }
                boxed(|| async { commit(writes).await }).await?;
            }
            EditUsernameAllowed(value) => {
                boxed(|| async {
                    commit(vec![Write::Update {
                        table: "realm",
                        key: vec![("id", json!(realm.id))],
                        set: vec![("edit_username_allowed", json!(value))],
                    }])
                    .await
                })
                .await?;
            }
            GroupMapper(mode) => {
                const NAME: &str = "groupsMapper";
                match subcomponent(&realm, &model.id, NAME) {
                    Some(m) => {
                        boxed(|| async { update_component(m, &[("mode", Some(mode))]).await })
                            .await?
                    }
                    None => {
                        let base_dn = keys::get(&model.config, "baseDn").unwrap_or("null");
                        let groups_dn = format!("ou=Groups,{base_dn}");
                        let description = if p.get("vendor") == Some("ad") {
                            "displayName"
                        } else {
                            "description"
                        };
                        boxed(|| async {
                            add_mapper(
                                &realm,
                                &model.id,
                                NAME,
                                "group-ldap-mapper",
                                &[
                                    ("groups.dn", &groups_dn),
                                    ("mapped.group.attributes", description),
                                    ("preserve.group.inheritance", "true"),
                                    ("mode", mode),
                                    ("groups.path", "/"),
                                ],
                            )
                            .await
                        })
                        .await?;
                    }
                }
            }
            RemoveAllLdapGroups(name) => {
                boxed(|| async { super::super::ldap::remove_all_ldap_groups(&realm, name).await })
                    .await?;
            }
            MapperOfTypeConfig(provider_id, changes) => {
                let m = realm.components.iter().find(|c| {
                    c.parent_id.as_deref() == Some(model.id.as_str())
                        && c.provider_id.as_deref() == Some(provider_id)
                });
                if let Some(m) = m {
                    boxed(|| async { update_component(m, changes).await }).await?;
                }
            }
            CommaUsers(a, b) => {
                let skip = p.get("vendor") == Some("ad")
                    && keys::get(&model.config, "usernameLDAPAttribute") == Some("sAMAccountName");
                if !skip {
                    boxed(|| async { add_ldap_user(&p, a).await }).await?;
                    boxed(|| async { add_ldap_user(&p, b).await }).await?;
                }
                *answer = Answer::Json(skip.to_string());
            }
            ProviderFlag(key) => {
                let value = if r.captured.first().map(String::as_str) == Some("true") {
                    "true"
                } else {
                    "false"
                };
                boxed(|| async { update_component(model, &[(key, Some(value))]).await }).await?;
            }
            AddLdapUserIf(yes, no) => {
                let u = if r.captured.first().map(String::as_str) == Some("true") {
                    yes
                } else {
                    no
                };
                boxed(|| async { add_ldap_user(&p, u).await }).await?;
            }
            AddMapper {
                name,
                provider_id,
                config,
            } => {
                boxed(|| async { add_mapper(&realm, &model.id, name, provider_id, config).await })
                    .await?
            }
            AddMapperValidated {
                name,
                provider_id,
                config,
            } => {
                // The admin path's own validation (`ComponentResource`), not a copy of its messages.
                let mut stored = Config::new();
                for (k, v) in config {
                    keys::put(&mut stored, k, (*v).to_owned());
                }
                if let Some(Err(crate::admin::components::ldap::Refusal::Invalid(
                    keys::Invalid::Message(m),
                ))) = crate::admin::components::ldap::validate_mapper(
                    provider_id,
                    &stored,
                    &crate::admin::components::ldap::MapperRealm::unknown(),
                ) {
                    return Err(Thrown::ComponentValidation(m).into());
                }
                boxed(|| async { add_mapper(&realm, &model.id, name, provider_id, config).await })
                    .await?
            }
            RemoveMapper(name) => {
                // `realm.removeComponent(null)` throws.
                let m = subcomponent(&realm, &model.id, name).ok_or(Thrown::NullPointer)?;
                boxed(|| async {
                    commit(vec![
                        Write::Delete {
                            table: "component_config",
                            key: vec![("component_id", json!(m.id))],
                        },
                        Write::Delete {
                            table: "component",
                            key: vec![("id", json!(m.id))],
                        },
                    ])
                    .await
                })
                .await?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 2 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_2<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            RemoveAllLdapUsers => {
                let done =
                    boxed(|| async { p.remove_users(crate::ldap::Removal::All).await }).await;
                crate::ldap::session::clear();
                done?;
            }
            RemoveLdapUser(username) => {
                let done = boxed(|| async {
                    p.remove_users_typed(crate::ldap::Removal::Named(Some(username)))
                        .await
                })
                .await;
                // `LDAPQuery.getResultList` over a host that does not resolve: the provider's
                // `StorageUnavailableException` chain reaches the test.
                if let Err(e) = &done
                    && e.is_unknown_host()
                    && let Some((host, port)) = p.connection_address()
                {
                    crate::ldap::session::clear_managed();
                    return Err(Stop::Thrown(Thrown::LdapUnknownHost {
                        provider: p.name().to_owned(),
                        host,
                        port,
                    }));
                }
                let done = done.map_err(|e| match e {
                    crate::ldap::RemovalFailure::Directory(f) => f.message().to_owned(),
                    crate::ldap::RemovalFailure::Other(m) => m,
                });
                // The directory changes behind Keycloak's back: the user cache keeps what it holds
                // (testLDAPUserRefreshCache reads the removed user from it); only the request's entries go.
                crate::ldap::session::clear_managed();
                done?;
            }
            AddLdapUser(u) => boxed(|| async { add_ldap_user(&p, u).await }).await?,
            DirectGrants(client_id) => {
                // `getClientByClientId(...)` null: the setter throws.
                if !realm.clients.iter().any(|c| c.client_id == client_id) {
                    return Err(Thrown::NullPointer.into());
                }
                boxed(|| async {
                    commit(vec![Write::Update {
                        table: "client",
                        key: vec![
                            ("realm_id", json!(realm.id)),
                            ("client_id", json!(client_id)),
                        ],
                        set: vec![("direct_access_grants_enabled", json!(true))],
                    }])
                    .await
                })
                .await?;
            }
            ProviderConfig(changes) => {
                boxed(|| async { update_component(model, changes).await }).await?
            }
            MapperConfig(name, changes) => {
                let m = subcomponent(&realm, &model.id, name).ok_or(Thrown::NullPointer)?;
                boxed(|| async { update_component(m, changes).await }).await?;
            }
            AssertLinked(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                assert_equals_str(Some(&model.id), user.federation_link.as_deref())?;
            }
            AssertNoLocalUser(username) => {
                let user = boxed(|| async { local_user(&realm, username).await }).await?;
                junit4::assert_null(user.is_some().then_some("UserAdapter"))?;
            }
            ClearUserCache => crate::ldap::session::clear(),
            Search(query, count) => {
                *searched = boxed(|| async { search_users(&realm, query).await }).await?;
                if let Some(n) = count {
                    junit4::assert_equals(n, searched.len() as i64)?;
                }
            }
            AssertFirstLoaded(expected) => {
                let user = searched.first().ok_or(Thrown::ListIndexOutOfBounds {
                    index: 0,
                    length: 0,
                })?;
                assert_loaded(Some(user), expected)?;
            }
            AssertFoundLoaded(query, expected) => {
                let found = boxed(|| async { search_users(&realm, query).await }).await?;
                let user = found.first().ok_or(Thrown::NoValuePresent)?;
                assert_loaded(Some(user), expected)?;
            }
            AssertImported { local, loaded } => {
                let user = if local {
                    boxed(|| async { local_user(&realm, loaded.username).await }).await?
                } else {
                    boxed(|| async { user_by_username(&realm, loaded.username).await }).await?
                };
                assert_loaded(user.as_ref(), loaded)?;
            }
            AssertEmailVerified(query, expected) => {
                let found = boxed(|| async { search_users(&realm, query).await }).await?;
                let user = found.first().ok_or(Thrown::NoValuePresent)?;
                if user.email_verified != expected {
                    return Err(Thrown::AssertionNoMessage.into());
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 3 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_3<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            SearchByAttribute {
                attribute,
                value,
                count,
            } => {
                let mut users = Vec::new();
                for found in
                    boxed(|| async { p.test_search_by_attribute(attribute, value).await }).await?
                {
                    let user = match found {
                        crate::ldap::Found::Local(id) => {
                            boxed(|| async { crate::users::imported_uncached(&id).await }).await?
                        }
                        crate::ldap::Found::Federated(u) => Some(*u),
                    };
                    users.extend(user);
                }
                junit4::assert_equals(count, users.len() as i64)?;
                for u in &users {
                    let values = u.attribute_values(attribute);
                    junit4::assert_equals(1, values.len() as i64)?;
                    assert_equals_str(Some(value), values[0].as_deref())?;
                }
            }
            FetchUserId(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                *answer = Answer::Json(json_string(&user.id));
            }
            AssertUserByCapturedId(n, present) => {
                let id = r.captured.get(n).map(String::as_str).unwrap_or_default();
                let user = boxed(|| async { crate::users::by_id_in(&realm.id, id).await }).await?;
                if present {
                    junit4::assert_not_null(user.is_some())?;
                } else {
                    junit4::assert_null(user.is_some().then_some("UserAdapter"))?;
                }
            }
            AssertUserExists(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_not_null(user.is_some())?;
            }
            AssertNoUser(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_null(user.is_some().then_some("UserAdapter"))?;
            }
            AssertCached(which, expected) => {
                let user = match which {
                    Cached::CapturedId(n) => {
                        let id = r.captured.get(n).map(String::as_str).unwrap_or_default();
                        boxed(|| async { crate::users::by_id_in(&realm.id, id).await }).await?
                    }
                    Cached::Username(name) => {
                        boxed(|| async { user_by_username(&realm, name).await }).await?
                    }
                };
                let cached = user.as_ref().is_some_and(is_cached);
                if cached != expected {
                    return Err(Thrown::AssertionNoMessage.into());
                }
            }
            AssertCachedProfile {
                username,
                postal_code,
                email,
            } => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                if let Some(u) = &user
                    && !is_cached(u)
                {
                    // `(CachedUserModel)` of a user the cache does not hold: a `ClassCastException`, which keyclaw
                    // has no serialized form for.
                    return Err(Stop::Server(format!(
                        "java.lang.ClassCastException: user {username} is not a CachedUserModel"
                    )));
                }
                let user = user.ok_or(Thrown::NullPointer)?;
                let postal = user.first_attribute("postal_code");
                assert_equals_str(Some(postal_code), postal.as_deref())?;
                assert_equals_str(Some(email), user.email.as_deref())?;
            }
            SetLdapAttribute {
                username,
                attribute,
                value,
            } => {
                let entry = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async {
                    p.update_test_entry(&entry.dn, &[(attribute.to_owned(), value.to_owned())])
                        .await
                })
                .await?;
                crate::ldap::session::clear_managed();
            }
            AssertUserAttribute {
                username,
                attribute,
                value,
            } => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let actual = user.first_attribute(attribute);
                assert_equals_str(value, actual.as_deref())?;
            }
            AssertAttributePresent {
                username,
                attribute,
                local,
                present,
            } => {
                let user = if local {
                    boxed(|| async { local_user(&realm, username).await }).await?
                } else {
                    boxed(|| async { user_by_username(&realm, username).await }).await?
                };
                let user = user.ok_or(Thrown::NullPointer)?;
                let found = !user.attribute_values(attribute).is_empty();
                if present {
                    junit4::assert_not_null(found)?;
                } else {
                    junit4::assert_null(found.then_some("List"))?;
                }
            }
            RemoveUserAttribute(username, attribute) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                if boxed(|| async { crate::users::stored_in(&realm.id, &user.id).await })
                    .await?
                    .is_some()
                {
                    boxed(|| async {
                        commit(vec![Write::Delete {
                            table: "user_attribute",
                            key: vec![("user_id", json!(user.id)), ("name", json!(attribute))],
                        }])
                        .await
                    })
                    .await?;
                }
                crate::ldap::session::evict(&user.id);
            }
            SearchByAttributeNoReimport {
                attribute,
                value,
                shown,
            } => {
                let mut users = Vec::new();
                for found in
                    boxed(|| async { p.test_search_by_attribute(attribute, value).await }).await?
                {
                    let user = match found {
                        crate::ldap::Found::Local(id) => {
                            boxed(|| async { crate::users::imported_uncached(&id).await }).await?
                        }
                        crate::ldap::Found::Federated(u) => Some(*u),
                    };
                    users.extend(user);
                }
                junit4::assert_equals(1, users.len() as i64)?;
                // `proxy(realm, localUser, ldapObject, false)`: the mappers read the searched entry.
                p.proxy_search_result(&mut users[0]);
                junit4::assert_not_null(!users[0].attribute_values(shown).is_empty())?;
                let local =
                    boxed(|| async { local_user(&realm, &users[0].username).await }).await?;
                let local = local.ok_or(Thrown::NullPointer)?;
                junit4::assert_null((!local.attribute_values(shown).is_empty()).then_some("List"))?;
            }
            AssertLdapAttribute {
                username,
                attribute,
                value,
                message,
            } => {
                let entry = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                if let Err(Thrown::Assertion(m)) =
                    assert_equals_str(Some(value), entry.first(attribute))
                {
                    return Err(Thrown::Assertion(format!("{message} {m}")).into());
                }
            }
            EvictUser(username) => {
                // `evict(realm, null)` throws.
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                crate::ldap::session::evict(&user.id);
            }
            AssertRandomDesc(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                junit4::assert_null(user.first_attribute("description").as_deref())?;
                let desc = user.first_attribute("desc");
                junit4::assert_not_null(desc.is_some())?;
                let desc = desc.unwrap_or_default();
                if !desc.starts_with("some-") {
                    return Err(Thrown::AssertionNoMessage.into());
                }
                junit4::assert_equals(35, desc.chars().count() as i64)?;
            }
            SetUsernameCase(username, value) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                if !user.username.eq_ignore_ascii_case(value) {
                    return Err(Stop::Server(format!(
                        "keyclaw's lambda port renames no user ({} to {value})",
                        user.username
                    )));
                }
            }
            RenameLdapUser {
                from,
                to,
                email,
                password,
            } => {
                let local = boxed(|| async { local_user(&realm, from).await }).await?;
                junit4::assert_not_null(local.is_some())?;
                let local = local.ok_or(Thrown::NullPointer)?;
                let entry = boxed(|| async { p.test_entry_by_username(&local.username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                // `getConfig().getUsernameLdapAttribute()`: the vendor default for an empty setting.
                let username_attribute = p.username_attribute();
                let dn = boxed(|| async {
                    p.update_test_entry(
                        &entry.dn,
                        &[
                            (username_attribute, to.to_owned()),
                            ("mail".to_owned(), email.to_owned()),
                        ],
                    )
                    .await
                })
                .await?;
                boxed(|| async { p.update_test_password(&dn, password).await }).await?;
                crate::ldap::session::clear_managed();
                *answer = Answer::Json(json_string(&local.id));
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 4 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_4<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            AssertUserIdIsCaptured(username, n) => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_not_null(user.is_some())?;
                let user = user.ok_or(Thrown::NullPointer)?;
                let expected = r
                    .captured
                    .get(n)
                    .map(|s| s.replace('"', ""))
                    .unwrap_or_default();
                assert_equals_str(Some(&expected), Some(&user.id))?;
            }
            FirstNameToFullName(name) => {
                let m = subcomponent(&realm, &model.id, name).ok_or(Thrown::NullPointer)?;
                let attribute = keys::get(&m.config, LDAP_ATTRIBUTE)
                    .unwrap_or_default()
                    .to_owned();
                let representation = boxed(|| async {
                    crate::admin::components::internal_representation(&realm, &m.id).await
                })
                .await?
                .ok_or(Thrown::NullPointer)?;
                let id = m.id.clone();
                boxed(|| async {
                    commit(vec![
                        Write::Delete {
                            table: "component_config",
                            key: vec![("component_id", json!(id))],
                        },
                        Write::Delete {
                            table: "component",
                            key: vec![("id", json!(id))],
                        },
                    ])
                    .await
                })
                .await?;
                let realm = test_realm()?;
                let model = ldap_model(&realm)?;
                boxed(|| async {
                    add_mapper(
                        &realm,
                        &model.id,
                        "full name",
                        "full-name-ldap-mapper",
                        &[
                            ("ldap.full.name.attribute", &attribute),
                            ("read.only", "false"),
                        ],
                    )
                    .await
                })
                .await?;
                *answer = Answer::Json(representation);
            }
            SetNames(username, first, last) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async { set_names(&realm, &user, first, last).await }).await?;
            }
            RemoveUser(username) | RemoveUserUnchecked(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let removed = boxed(|| async { crate::ldap::remove_user(&realm, &user).await })
                    .await
                    .map_err(|e| Stop::Server(format!("{}: {}", e.message, e.cause)))?;
                if !removed && matches!(step, RemoveUser(_)) {
                    return Err(Thrown::AssertionNoMessage.into());
                }
                let writes = if crate::providers::custom_storage::storage_id(&user.id).is_some() {
                    boxed(|| async {
                        crate::providers::custom_storage::removal_writes(&user.id).await
                    })
                    .await?
                } else {
                    boxed(|| async { crate::admin::users::removal_writes(&user.id).await }).await?
                };
                crate::ldap::session::evict(&user.id);
                boxed(|| async { commit(writes).await }).await?;
            }
            AssertReadOnly(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_not_null(user.is_some())?;
                let user = user.ok_or(Thrown::NullPointer)?;
                // `ReadonlyLDAPUserModelDelegate` (`ReadOnlyUserModelDelegate` without import): every setter and the
                // password update of a `READ_ONLY` provider's user throw `ReadOnlyException`.
                let read_only = user
                    .federation_link
                    .as_deref()
                    .and_then(|l| crate::ldap::provider(&realm, l))
                    .is_some_and(|lp| lp.read_only());
                let password =
                    crate::ldap::password_update(&realm, user.federation_link.as_deref());
                if !read_only || !matches!(password, crate::ldap::PasswordUpdate::ReadOnly) {
                    return Err(Thrown::Assertion("should fail".to_owned()).into());
                }
            }
            AssertProviderConfig(key, value) => {
                assert_equals_str(Some(value), keys::get(&model.config, key))?;
            }
            UnsyncedPassword {
                username,
                password,
                ldap_password,
            } => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_not_null(user.is_some())?;
                let user = user.ok_or(Thrown::NullPointer)?;
                junit4::assert_not_null(user.federation_link.is_some())?;
                assert_equals_str(user.federation_link.as_deref(), Some(&model.id))?;
                if !matches!(
                    crate::ldap::password_update(&realm, user.federation_link.as_deref()),
                    crate::ldap::PasswordUpdate::Local
                ) {
                    return Err(Stop::Server(format!(
                        "the provider of {username} does not store passwords locally"
                    )));
                }
                boxed(|| async { store_local_password(&realm, &user, password).await }).await?;
                let stored = boxed(|| async { crate::users::stored_in(&realm.id, &user.id).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let credential = stored.password();
                junit4::assert_not_null(credential.is_some())?;
                let credential = credential.ok_or(Thrown::NullPointer)?;
                assert_equals_str(Some("password"), Some(&credential.kind))?;
                // `isValid`: the directory refuses the new password, the local password provider takes it.
                let valid = crate::credential::StoredPassword::parse(
                    &credential.secret_data,
                    &credential.credential_data,
                )
                .is_some_and(|sp| crate::credential::verify(password, &sp));
                if !valid {
                    return Err(Thrown::AssertionNoMessage.into());
                }
                // `validatePassword(ldapUser, "Password1")` throws `AuthenticationException` otherwise.
                if boxed(|| async {
                    crate::ldap::valid_password(&realm, &stored, Some(ldap_password)).await
                })
                .await?
                    != Some(true)
                {
                    return Err(Stop::Server(
                        "java.lang.RuntimeException: javax.naming.AuthenticationException"
                            .to_owned(),
                    ));
                }
            }
            AssertReimported(username) => {
                let local = boxed(|| async { local_user(&realm, username).await }).await?;
                junit4::assert_null(local.is_some().then_some("UserAdapter"))?;
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_not_null(user.is_some())?;
            }
            AddRealmRole(name) => boxed(|| async { add_realm_role(&realm, name).await }).await?,
            AssertHasRole(username, role, expected) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let role_id = realm
                    .roles
                    .values()
                    .find(|r| r.client.is_none() && r.name == role)
                    .map(|r| r.id.clone())
                    .ok_or(Thrown::NullPointer)?;
                if boxed(|| async { has_role(&realm, &user, &role_id).await }).await? != expected {
                    return Err(Thrown::AssertionNoMessage.into());
                }
            }
            AssertRoleKept(username, role) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let refused = matches!(
                    crate::ldap::route_role(&realm, &user, role, None, false).await,
                    Some(Ok(crate::ldap::Routed::Refused(_)))
                );
                if !refused {
                    return Err(Thrown::Assertion(
                        "Didn't expected to remove role mapping".to_owned(),
                    )
                    .into());
                }
            }
            CreateGroupWithCapturedId(name) => {
                let id = r.captured.first().cloned().unwrap_or_default();
                boxed(|| async {
                    commit(vec![Write::Insert {
                        table: "keycloak_group",
                        values: vec![
                            ("id", json!(id)),
                            ("name", json!(name)),
                            ("parent_group", json!(crate::admin::groups::TOP_PARENT)),
                            ("realm_id", json!(realm.id)),
                            ("type", json!(0)),
                            ("description", serde_json::Value::Null),
                        ],
                    }])
                    .await
                })
                .await?;
            }
            AssertMemberOfCaptured(username, expected) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let id = r.captured.first().map(String::as_str).unwrap_or_default();
                // `RoleUtils.isMember`: one of the user's groups (or its parent; deeper ancestors are not walked
                // here) is the group.
                let member = user
                    .groups
                    .iter()
                    .any(|g| g.id == id || g.parent.as_deref() == Some(id));
                if member != expected {
                    return Err(Thrown::AssertionNoMessage.into());
                }
            }
            AssertGroupKept(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let id = r.captured.first().map(String::as_str).unwrap_or_default();
                let group = crate::admin::groups::GroupData {
                    id: id.to_owned(),
                    name: user
                        .groups
                        .iter()
                        .find(|g| g.id == id)
                        .map(|g| g.name.clone())
                        .unwrap_or_default(),
                    parent: None,
                    description: None,
                };
                let refused = matches!(
                    crate::ldap::route_group(&realm, &user, &group, false).await,
                    Some(Ok(crate::ldap::Routed::Refused(_)))
                );
                if !refused {
                    return Err(
                        Thrown::Assertion("Didn't expected to leave group".to_owned()).into(),
                    );
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 5 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_5<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            SetLocalUsername(from, to) => {
                let user = boxed(|| async { user_by_username(&realm, from).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                crate::ldap::session::evict(&user.id);
                boxed(|| async {
                    commit(vec![Write::Update {
                        table: "user_entity",
                        key: vec![("id", json!(user.id))],
                        set: vec![("username", json!(to.to_lowercase()))],
                    }])
                    .await
                })
                .await?;
            }
            AssertUnlinked(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_not_null(user.is_some())?;
                let link = user.and_then(|u| u.federation_link);
                junit4::assert_null(link.as_deref())?;
            }
            AssertSearchedUser {
                search,
                username,
                email,
            } => {
                let params = [("username".to_owned(), search.to_owned())];
                let user =
                    match boxed(|| async { crate::users::by_username(&realm.id, search).await })
                        .await?
                    {
                        Some(u) => Some(u),
                        None => match boxed(|| async {
                            crate::ldap::searched(&realm, &params, 0, None, None).await
                        })
                        .await?
                        .into_iter()
                        .next()
                        {
                            None => None,
                            Some(crate::ldap::Found::Local(id)) => {
                                boxed(|| async { crate::users::by_id(&id).await }).await?
                            }
                            Some(crate::ldap::Found::Federated(u)) => Some(*u),
                        },
                    };
                junit4::assert_not_null(user.is_some())?;
                let user = user.ok_or(Thrown::NullPointer)?;
                // `model.getUsername()` / `getEmail()` through the mappers' `proxy`.
                let (got_username, got_email) = crate::ldap::model_username_email(&realm, &user);
                assert_equals_str(Some(username), Some(&got_username))?;
                assert_equals_str(Some(email), got_email.as_deref())?;
            }
            FetchCount => {
                let n = boxed(|| async { p.test_search_all().await }).await?.len();
                *answer = Answer::Json(n.to_string());
            }
            FetchMapperAttribute { mapper, username } => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                let attribute = keys::get(&m.config, LDAP_ATTRIBUTE)
                    .unwrap_or_default()
                    .to_owned();
                // `userLdap.getAttributeAsString(...)` on a null `loadLDAPUserByUsername` throws.
                let entry = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                *answer = string_answer(entry.first(&attribute));
            }
            FetchAttributeAtCapturedDn(name) => {
                let dn = r.captured.first().map(String::as_str).unwrap_or_default();
                let entry = boxed(|| async { p.test_entry_at(dn, &[name.to_owned()]).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                *answer = string_answer(entry.first(name));
            }
            JoinGroup(username, path) | LeaveGroup(username, path) => {
                let join = matches!(step, JoinGroup(..));
                match boxed(|| async { change_membership(&realm, username, path, join).await })
                    .await?
                {
                    None => {}
                    Some(Refusal::ReadOnly) => {
                        return Err(Stop::Server(format!(
                            "org.keycloak.storage.ReadOnlyException: user {username} is read-only"
                        )));
                    }
                    Some(Refusal::Model(m)) => {
                        return Err(Stop::Server(format!(
                            "org.keycloak.models.ModelException: {m}"
                        )));
                    }
                }
            }
            AssertJoinReadOnly(username, path) => {
                if !matches!(
                    change_membership(&realm, username, path, true).await?,
                    Some(Refusal::ReadOnly)
                ) {
                    return Err(Thrown::Assertion(
                        "Not expected to successfully add group12 in no-import mode and READ_ONLY mode of the group mapper"
                            .to_owned(),
                    )
                    .into());
                }
            }
            AssertLeaveRefused(username, path) => {
                if !matches!(
                    change_membership(&realm, username, path, false).await?,
                    Some(Refusal::Model(_))
                ) {
                    return Err(Thrown::Assertion(
                        "It wasn't expected to successfully delete LDAP group mappings in READ_ONLY mode".to_owned(),
                    )
                    .into());
                }
            }
            AssertGroupName(path, name) => {
                let group = boxed(|| async { group_by_path(&realm, path).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                assert_equals_str(Some(name), Some(&group.name))?;
            }
            AssertGroupPath(path, present) => {
                let group = boxed(|| async { group_by_path(&realm, path).await }).await?;
                if present {
                    junit4::assert_not_null(group.is_some())?;
                } else {
                    junit4::assert_null(group.as_ref().map(|g| g.id.as_str()))?;
                }
            }
            AssertGroups {
                user,
                local,
                size,
                has,
                lacks,
            } => {
                let groups = boxed(|| async { groups_of(&realm, user, local).await }).await?;
                // A set of groups (`Collectors.toSet()`): compared by id, in no order.
                let ids: std::collections::HashSet<&str> =
                    groups.iter().map(|g| g.id.as_str()).collect();
                if let Some(n) = size
                    && n != ids.len() as i64
                {
                    return Err(Thrown::Assertion(format!(
                        "expected:<{n}> but was:<{}>",
                        ids.len()
                    ))
                    .into());
                }
                for (paths, expected) in [(has, true), (lacks, false)] {
                    for path in paths {
                        // `contains(null)` is false: a missing group is in no set.
                        let group = boxed(|| async { group_by_path(&realm, path).await }).await?;
                        let contained = group.is_some_and(|g| ids.contains(g.id.as_str()));
                        if contained != expected {
                            // `assertTrue(set.contains(..))` / `assertFalse`: JUnit 4's message-less AssertionError.
                            return Err(Thrown::AssertionNoMessage.into());
                        }
                    }
                }
            }
            AssertGroupsCount { user, local, count } => {
                let groups = boxed(|| async { groups_of(&realm, user, local).await }).await?;
                junit4::assert_equals(count, groups.len() as i64)?;
            }
            AssertGroupsPage {
                user,
                local,
                search,
                first,
                max,
                count,
            } => {
                let groups = boxed(|| async { groups_of(&realm, user, local).await }).await?;
                let search = search.to_lowercase();
                let matching = groups
                    .iter()
                    .filter(|g| g.name.to_lowercase().contains(&search))
                    .count() as i64;
                let after = (matching - first.max(0)).max(0);
                let n = if max >= 0 { after.min(max) } else { after };
                junit4::assert_equals(count, n)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 6 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_6<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            AssertMembers {
                path,
                first,
                max,
                count,
                usernames,
            } => {
                let group = boxed(|| async { group_by_path(&realm, path).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let members =
                    boxed(|| async { group_members(&realm, &group, first, max).await }).await?;
                let names: Vec<&str> = members.iter().map(|u| u.username.as_str()).collect();
                if count != members.len() as i64 {
                    // JUnit's `assertEquals(count, size)`.
                    return Err(Thrown::Assertion(format!(
                        "expected:<{count}> but was:<{}>",
                        members.len()
                    ))
                    .into());
                }
                if usernames.iter().any(|u| !names.contains(u)) {
                    // `assertTrue(members.contains(..))`: JUnit 4's message-less AssertionError.
                    return Err(Thrown::AssertionNoMessage.into());
                }
            }
            AddLdapGroupMapping(username, name) | DeleteLdapGroupMapping(username, name) => {
                let m =
                    subcomponent(&realm, &model.id, GROUPS_MAPPER).ok_or(Thrown::NullPointer)?;
                let g = crate::ldap::mappers::TestGroupMapper::of(&p, m)?;
                let user = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let group = boxed(|| async { g.group(name).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let value = g.member_value(&user).ok_or(Thrown::NullPointer)?;
                if matches!(step, AddLdapGroupMapping(..)) {
                    boxed(|| async { p.add_member(&group.dn, g.member_attribute(), &value).await })
                        .await?;
                } else {
                    boxed(|| async {
                        p.remove_test_member(&group.dn, g.member_attribute(), &value)
                            .await
                    })
                    .await?;
                }
            }
            CreateLdapGroup {
                mapper,
                name,
                description,
            } => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                let g = crate::ldap::mappers::TestGroupMapper::of(&p, m)?;
                let attributes: Vec<(String, String)> = description
                    .map(|d| vec![(description_attribute(&p).to_owned(), d.to_owned())])
                    .unwrap_or_default();
                boxed(|| async { g.create(name, &attributes).await }).await?;
            }
            AddLdapMember(parent, attribute, child)
            | DeleteLdapMember(parent, attribute, child) => {
                let parent =
                    boxed(|| async { ldap_dn(&realm, &p, &model.id, parent).await }).await?;
                let child = boxed(|| async { ldap_dn(&realm, &p, &model.id, child).await }).await?;
                if matches!(step, AddLdapMember(..)) {
                    boxed(|| async { p.add_member(&parent, attribute, &child).await }).await?;
                } else {
                    boxed(|| async { p.remove_test_member(&parent, attribute, &child).await })
                        .await?;
                }
            }
            AssertLdapMembers(parent, attribute, expected) => {
                let dn = boxed(|| async { ldap_dn(&realm, &p, &model.id, parent).await }).await?;
                let entry =
                    boxed(|| async { p.test_entry_at(&dn, &[attribute.to_owned()]).await }).await?;
                junit4::assert_not_null(entry.is_some())?;
                let values: Vec<String> = entry
                    .and_then(|e| e.values(attribute).map(<[String]>::to_vec))
                    .unwrap_or_default();
                junit4::assert_equals(expected.len() as i64, values.len() as i64)?;
                for e in expected {
                    let dn = boxed(|| async { ldap_dn(&realm, &p, &model.id, *e).await }).await?;
                    // `LDAPDn` equality: RDN attribute names case-insensitively.
                    if !values.iter().any(|v| same_dn(v, &dn)) {
                        return Err(Thrown::Assertion(format!(
                            "expected:<{dn}> but was:<{}>",
                            values.join(",")
                        ))
                        .into());
                    }
                }
            }
            SyncGroups {
                mapper,
                to_ldap,
                expect,
            } => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                let synced = if to_ldap {
                    boxed(|| async { crate::ldap::mappers::sync_to_federation(&p, m).await }).await
                } else {
                    boxed(|| async { crate::ldap::mappers::sync_from_federation(&p, m).await })
                        .await
                };
                // The sync wrote the realm's groups: the next step reads them reloaded.
                boxed(|| async { commit(Vec::new()).await }).await?;
                let result = synced
                    .map_err(|e| {
                        Stop::Server(format!("org.keycloak.models.ModelException: {}", e.message))
                    })?
                    .result;
                if let Some(c) = expect {
                    for (want, got) in [
                        (c.added, result.added),
                        (c.updated, result.updated),
                        (c.removed, result.removed),
                        (c.failed, result.failed),
                    ] {
                        if let Some(want) = want {
                            junit4::assert_equals(i64::from(want), i64::from(got))?;
                        }
                    }
                }
            }
            AssertSyncFails(mapper, text) => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                let synced =
                    boxed(|| async { crate::ldap::mappers::sync_from_federation(&p, m).await })
                        .await;
                boxed(|| async { commit(Vec::new()).await }).await?;
                match synced {
                    Ok(_) => {
                        return Err(Thrown::Assertion(
                            "Not expected group sync to pass".to_owned(),
                        )
                        .into());
                    }
                    Err(e) if !e.message.contains(text) => {
                        return Err(Thrown::AssertionNoMessage.into());
                    }
                    Err(_) => {}
                }
            }
            RemoveTopLevelGroups => {
                let all = boxed(|| async { crate::admin::groups::load_all(&realm).await }).await?;
                let mut writes = Vec::new();
                for g in all.iter().filter(|g| g.parent.is_none()) {
                    crate::admin::groups::removal_writes(&all, g, &mut writes);
                }
                boxed(|| async { commit(writes).await }).await?;
            }
            RemoveSubgroups(path) => {
                let group = boxed(|| async { group_by_path(&realm, path).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let all = boxed(|| async { crate::admin::groups::load_all(&realm).await }).await?;
                let mut writes = Vec::new();
                for g in all
                    .iter()
                    .filter(|g| g.parent.as_deref() == Some(group.id.as_str()))
                {
                    crate::admin::groups::removal_writes(&all, g, &mut writes);
                }
                boxed(|| async { commit(writes).await }).await?;
            }
            CreateGroup {
                parent,
                name,
                description,
            } => {
                let parent = match parent {
                    Some(path) => {
                        boxed(|| async { group_by_path(&realm, path).await })
                            .await?
                            .ok_or(Thrown::NullPointer)?
                            .id
                    }
                    None => crate::admin::groups::TOP_PARENT.to_owned(),
                };
                let id = crate::crypto::uuid_v4();
                let mut writes = vec![Write::Insert {
                    table: "keycloak_group",
                    values: vec![
                        ("id", json!(id)),
                        ("name", json!(name)),
                        ("parent_group", json!(parent)),
                        ("realm_id", json!(realm.id)),
                        ("type", json!(0)),
                        ("description", serde_json::Value::Null),
                    ],
                }];
                if let Some(d) = description {
                    writes.push(Write::Insert {
                        table: "group_attribute",
                        values: vec![
                            ("id", json!(crate::crypto::uuid_v4())),
                            ("name", json!(description_attribute(&p))),
                            ("value", json!(d)),
                            ("group_id", json!(id)),
                        ],
                    });
                }
                boxed(|| async { commit(writes).await }).await?;
            }
            AssertSubgroups(path, count) => {
                let group = boxed(|| async { group_by_path(&realm, path).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let all = boxed(|| async { crate::admin::groups::load_all(&realm).await }).await?;
                let n = all
                    .iter()
                    .filter(|g| g.parent.as_deref() == Some(group.id.as_str()))
                    .count();
                junit4::assert_equals(count, n as i64)?;
            }
            AssertGroupDescription(path, expected) => {
                let group = boxed(|| async { group_by_path(&realm, path).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let rows = boxed(|| async {
                    crate::store::backend()
                        .select("group_attribute", &[("group_id", json!(group.id))])
                        .await
                })
                .await?;
                let name = description_attribute(&p);
                let value = rows
                    .iter()
                    .find(|r| r.str("name") == name)
                    .map(|r| r.str("value").to_owned());
                match expected {
                    Some(e) => assert_equals_str(Some(e), value.as_deref())?,
                    None => junit4::assert_null(value.as_deref())?,
                }
            }
            SetLdapGroupDescription(name, value) => {
                let m =
                    subcomponent(&realm, &model.id, GROUPS_MAPPER).ok_or(Thrown::NullPointer)?;
                let g = crate::ldap::mappers::TestGroupMapper::of(&p, m)?;
                let group = boxed(|| async { g.group(name).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async {
                    g.set_attribute(&group.dn, description_attribute(&p), value)
                        .await
                })
                .await?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 7 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_7<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            AssertLdapGroup(mapper, name, present) => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                let g = crate::ldap::mappers::TestGroupMapper::of(&p, m)?;
                let group = boxed(|| async { g.group(name).await }).await?;
                if present {
                    junit4::assert_not_null(group.is_some())?;
                } else {
                    junit4::assert_null(group.as_ref().map(|e| e.dn.as_str()))?;
                }
            }
            AssertMapperConfig(mapper, key, value) => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                assert_equals_str(keys::get(&m.config, key), Some(value))?;
            }
            GroupMapperWith {
                name,
                mode,
                options,
            } => {
                let base_dn = keys::get(&model.config, "baseDn")
                    .unwrap_or("null")
                    .to_owned();
                let options: Vec<(&str, String)> = options
                    .iter()
                    .map(|(k, v)| (*k, v.replace("{baseDn}", &base_dn)))
                    .collect();
                match subcomponent(&realm, &model.id, name) {
                    Some(m) => {
                        let mut config = m.config.clone();
                        keys::put(&mut config, "mode", mode.to_owned());
                        for (k, v) in &options {
                            keys::put(&mut config, k, v.clone());
                        }
                        boxed(|| async { commit(config_rows(&m.id, &config)).await }).await?;
                    }
                    None => {
                        let groups_dn = format!("ou=Groups,{base_dn}");
                        let mut pairs: Vec<(&str, String)> = vec![
                            ("groups.dn", groups_dn),
                            (
                                "mapped.group.attributes",
                                description_attribute(&p).to_owned(),
                            ),
                            ("preserve.group.inheritance", "true".to_owned()),
                            ("mode", mode.to_owned()),
                            ("groups.path", "/".to_owned()),
                        ];
                        // `updateConfigOptions`: `putSingle` of each option.
                        for (k, v) in options {
                            match pairs.iter_mut().find(|(n, _)| *n == k) {
                                Some(pair) => pair.1 = v,
                                None => pairs.push((k, v)),
                            }
                        }
                        let pairs: Vec<(&str, &str)> =
                            pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
                        boxed(|| async {
                            add_mapper(&realm, &model.id, name, "group-ldap-mapper", &pairs).await
                        })
                        .await?;
                    }
                }
            }
            AddOu(name) => {
                boxed(|| async { p.add_test_ou(name).await }).await?;
            }
            AddUser(username) => {
                boxed(|| async { super::super::ldap::add_bare_user_now(&realm, username).await })
                    .await?;
            }
            AddLdapUserStreet(user, street) => {
                let m =
                    subcomponent(&realm, &model.id, GROUPS_MAPPER).ok_or(Thrown::NullPointer)?;
                let g = crate::ldap::mappers::TestGroupMapper::of(&p, m)?;
                let value = match street {
                    Street::GroupDn(name) => {
                        boxed(|| async { g.group(name).await })
                            .await?
                            .ok_or(Thrown::NullPointer)?
                            .dn
                    }
                    Street::OtherBase(prefix) => {
                        format!(
                            "{prefix}{}",
                            g.groups_dn().replace("ou=Groups", "ou=OtherGroupBaseDN")
                        )
                    }
                };
                boxed(|| async { add_ldap_user_street(&p, user, Some(&value)).await }).await?;
            }
            ProviderConfigCaptured(key) => {
                let value = r.captured.first().cloned().unwrap_or_default();
                let mut config = model.config.clone();
                keys::put(&mut config, key, value);
                boxed(|| async { commit(config_rows(&model.id, &config)).await }).await?;
            }
            HardcodedCompositeGroups => {
                let john =
                    boxed(|| async { user_by_username(&realm, "johnkeycloak").await }).await?;
                junit4::assert_not_null(john.is_some())?;
                let john = john.ok_or(Thrown::NullPointer)?;
                let client = realm
                    .client_by_client_id("admin-cli")
                    .ok_or(Thrown::NullPointer)?;
                let role = realm
                    .roles
                    .values()
                    .find(|r| {
                        r.client.as_deref() == Some(client.id.as_str()) && r.name == "client_role"
                    })
                    .map(|r| r.id.clone());
                junit4::assert_not_null(role.is_some())?;
                let all = boxed(|| async { crate::admin::groups::load_all(&realm).await }).await?;
                let hardcoded = all.iter().find(|g| g.name == "hardcoded_group");
                junit4::assert_not_null(hardcoded.is_some())?;
                let parent = all.iter().find(|g| g.name == "parent_group");
                junit4::assert_not_null(parent.is_some())?;
                let (Some(hardcoded), Some(parent)) = (hardcoded, parent) else {
                    return Err(Thrown::NullPointer.into());
                };
                if hardcoded.parent.as_deref() != Some(parent.id.as_str()) {
                    return Err(Thrown::AssertionNoMessage.into());
                }
                // `RoleUtils.isMember`: one of the user's groups is the group or below it.
                for g in [hardcoded, parent] {
                    let member = john.groups.iter().any(|ug| {
                        let mut at = Some(ug.id.as_str());
                        while let Some(id) = at {
                            if id == g.id {
                                return true;
                            }
                            at = all
                                .iter()
                                .find(|x| x.id == id)
                                .and_then(|x| x.parent.as_deref());
                        }
                        false
                    });
                    if !member {
                        return Err(Thrown::AssertionNoMessage.into());
                    }
                }
                let role = role.ok_or(Thrown::NullPointer)?;
                if !boxed(|| async { has_role(&realm, &john, &role).await }).await? {
                    return Err(Thrown::AssertionNoMessage.into());
                }
            }
            UuidIsUsername => {
                const UUID_ATTRIBUTE: &str = "uuidLDAPAttribute";
                let previous = keys::get(&model.config, UUID_ATTRIBUTE).map(str::to_owned);
                let mut config = model.config.clone();
                keys::put(&mut config, UUID_ATTRIBUTE, p.username_attribute());
                boxed(|| async { commit(config_rows(&model.id, &config)).await }).await?;
                *answer = string_answer(previous.as_deref());
            }
            AddNumberedMembers(name, count) => {
                let m =
                    subcomponent(&realm, &model.id, GROUPS_MAPPER).ok_or(Thrown::NullPointer)?;
                let g = crate::ldap::mappers::TestGroupMapper::of(&p, m)?;
                let group = boxed(|| async { g.group(name).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                for i in 0..count {
                    let username = format!("user{i:02}");
                    let email = format!("{username}@email.org");
                    let attributes = [("postal_code".to_owned(), "1234".to_owned())];
                    let dn = boxed(|| async {
                        p.add_test_entry(
                            &username,
                            Some(&username),
                            Some(&username),
                            Some(&email),
                            &attributes,
                        )
                        .await
                    })
                    .await?;
                    boxed(|| async { p.add_member(&group.dn, "member", &dn).await }).await?;
                }
            }
            AssertRangedMembers(name, count) => {
                let m =
                    subcomponent(&realm, &model.id, GROUPS_MAPPER).ok_or(Thrown::NullPointer)?;
                let g = crate::ldap::mappers::TestGroupMapper::of(&p, m)?;
                let attribute = g.member_attribute().to_lowercase();
                let group = boxed(|| async { g.group(name).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let entry =
                    boxed(|| async { p.test_entry_at(&group.dn, &[attribute.clone()]).await })
                        .await?
                        .ok_or(Thrown::NullPointer)?;
                // `member;range=<low>-<high>` (`*` for the last range): the directory's ranged answer.
                let ranged = entry.attributes.iter().find_map(|(k, v)| {
                    k.strip_prefix(&format!("{attribute};range="))
                        .map(|range| (range.to_owned(), v.len()))
                });
                let plain = entry.values(&attribute).map(<[String]>::len);
                junit4::assert_not_null(ranged.is_some() || plain.is_some())?;
                let Some((range, size)) = ranged else {
                    // The whole attribute in one answer: `isRangeComplete` is true.
                    return Err(Thrown::AssertionNoMessage.into());
                };
                let complete = range.ends_with('*');
                junit4::assert_false(complete)?;
                if size >= count {
                    return Err(Thrown::AssertionNoMessage.into());
                }
                let high: i64 = range
                    .rsplit('-')
                    .next()
                    .and_then(|h| h.parse().ok())
                    .unwrap_or(-1);
                junit4::assert_equals(high, size as i64 - 1)?;
            }
            AssertNumberedMembers(path, count) => {
                let group = boxed(|| async { group_by_path(&realm, path).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                for i in 0..count {
                    let username = format!("user{i:02}");
                    let groups =
                        boxed(|| async { groups_of(&realm, &username, false).await }).await?;
                    if !groups.iter().any(|g| g.id == group.id) {
                        return Err(Thrown::Assertion(format!("User contains biggroup {i}")).into());
                    }
                }
                let members =
                    boxed(|| async { group_members(&realm, &group, 0, count as i64).await })
                        .await?;
                junit4::assert_equals(count as i64, members.len() as i64)?;
                let usernames: std::collections::HashSet<String> =
                    members.iter().map(|u| u.username.clone()).collect();
                for i in 0..count {
                    if !usernames.contains(&format!("user{i:02}")) {
                        return Err(Thrown::Assertion(format!("Group contains user {i}")).into());
                    }
                }
                let mut paged = std::collections::HashSet::new();
                for i in (0..count).step_by(10) {
                    for u in boxed(|| async { group_members(&realm, &group, i as i64, 10).await })
                        .await?
                    {
                        paged.insert(u.username);
                    }
                    let expected = if count < i + 10 { count } else { i + 10 };
                    if paged.len() != expected {
                        return Err(Thrown::Assertion(format!(
                            "Incorrect number of users after pagination {i} expected:<{expected}> but was:<{}>",
                            paged.len()
                        ))
                        .into());
                    }
                }
            }
            AddClient(client_id) => boxed(|| async { add_client(&realm, client_id).await }).await?,
            RemoveClient(client_id) => {
                let client = realm
                    .client_by_client_id(client_id)
                    .ok_or(Thrown::NullPointer)?;
                let mut authz = crate::authz::stored::ObjectRemovals::new(&realm);
                let writes = boxed(|| async {
                    crate::admin::clients::removal_writes(&realm, client, &mut authz).await
                })
                .await
                .map_err(|_| Stop::Server(format!("removal of client {client_id} failed")))?;
                if let Some(mut writes) = writes {
                    writes.extend(authz.finish());
                    boxed(|| async { commit(writes).await }).await?;
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 8 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_8<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            RenameClient(from, to) => {
                let client = realm.client_by_client_id(from).ok_or(Thrown::NullPointer)?;
                boxed(|| async {
                    commit(vec![Write::Update {
                        table: "client",
                        key: vec![("id", json!(client.id))],
                        set: vec![("client_id", json!(to))],
                    }])
                    .await
                })
                .await?;
            }
            RoleMappers(mode) => {
                boxed(|| async { role_mappers(&realm, model, mode).await }).await?
            }
            RemoveAllLdapRoles(mapper) => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                let dns = boxed(|| async {
                    crate::ldap::mappers::TestRoleMapper::of(&p, m)?.all().await
                })
                .await?;
                boxed(|| async { p.remove_entries(&dns).await }).await?;
            }
            CreateLdapRole(mapper, name) => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                boxed(|| async {
                    crate::ldap::mappers::TestRoleMapper::of(&p, m)?
                        .create(name)
                        .await
                })
                .await?;
            }
            EnsureRealmRole(name) => {
                if !realm
                    .roles
                    .values()
                    .any(|r| r.client.is_none() && r.name == name)
                {
                    boxed(|| async { add_realm_role(&realm, name).await }).await?;
                }
            }
            GrantRole(username, role) | DeleteRole(username, role) => {
                let grant = matches!(step, GrantRole(..));
                if let Some(m) =
                    boxed(|| async { change_role(&realm, username, role, grant).await }).await?
                {
                    return Err(Stop::Server(format!(
                        "org.keycloak.models.ModelException: {m}"
                    )));
                }
            }
            AssertDeleteRefused(username, role, message) => {
                if boxed(|| async { change_role(&realm, username, role, false).await })
                    .await?
                    .is_none()
                {
                    return Err(Thrown::Assertion(message.to_owned()).into());
                }
            }
            AssertRoles {
                user,
                local,
                view,
                size,
                has,
                lacks,
            } => {
                let (realm, ids) =
                    boxed(|| async { role_mappings(user, local, view).await }).await?;
                // A set of roles (`Collectors.toSet()`): compared by id, in no order.
                let ids: std::collections::HashSet<String> = ids.into_iter().collect();
                // Beyond JUnit's message (which names no role), the user's roles: a red run says which.
                let held = || {
                    let mut names = role_names(&realm, ids.iter());
                    names.sort_unstable();
                    format!("{user} holds {names:?}")
                };
                if let Some(n) = size
                    && n != ids.len() as i64
                {
                    return Err(Thrown::Assertion(format!(
                        "expected:<{n}> but was:<{}>",
                        ids.len()
                    ))
                    .into());
                }
                for (roles, expected) in [(has, true), (lacks, false)] {
                    for r in roles {
                        let contained =
                            find_role(&realm, *r).is_some_and(|role| ids.contains(&role.id));
                        if contained != expected {
                            return Err(Thrown::Assertion(format!(
                                "contains {r:?}: {contained} ({})",
                                held()
                            ))
                            .into());
                        }
                    }
                }
            }
            AssertRoleNames(user, view, names) => {
                let (realm, ids) =
                    boxed(|| async { role_mappings(user, false, view).await }).await?;
                // `Collectors.toSet()` against `containsInAnyOrder`: collection order is not contract.
                let mut got = role_names(&realm, ids.iter());
                got.sort_unstable();
                got.dedup();
                let mut want: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
                want.sort_unstable();
                if got != want {
                    return Err(Thrown::Assertion(format!(
                        "Expected: iterable with items {want:?} in any order but: {got:?}"
                    ))
                    .into());
                }
            }
            AssertRoleMembers(role, usernames) => {
                let found = find_role(&realm, role).cloned();
                junit4::assert_not_null(found.is_some())?;
                let role = found.ok_or(Thrown::NullPointer)?;
                let mut got: Vec<String> = boxed(|| async { role_members(&realm, &role).await })
                    .await?
                    .into_iter()
                    .map(|u| u.username)
                    .collect();
                // A set of usernames against `containsInAnyOrder`: collection order is not contract.
                got.sort_unstable();
                got.dedup();
                let mut want: Vec<String> = usernames.iter().map(|n| (*n).to_owned()).collect();
                want.sort_unstable();
                if got != want {
                    return Err(Thrown::Assertion(format!(
                        "Expected: iterable with items {want:?} in any order but: {got:?}"
                    ))
                    .into());
                }
            }
            AssertNoRole(role) => {
                junit4::assert_null(find_role(&realm, role).map(|r| r.id.as_str()))?;
            }
            AddLdapRoleMapping(mapper, username, role)
            | DeleteLdapRoleMapping(mapper, username, role) => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                let roles = crate::ldap::mappers::TestRoleMapper::of(&p, m)?;
                let user = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                if matches!(step, AddLdapRoleMapping(..)) {
                    boxed(|| async { roles.add_mapping(role, &user).await }).await?;
                } else {
                    let ldap_role = boxed(|| async { roles.role(role).await })
                        .await?
                        .ok_or(Thrown::NullPointer)?;
                    boxed(|| async { roles.delete_mapping(&ldap_role.dn, &user).await }).await?;
                }
            }
            PeriodicSync => {
                let provider =
                    boxed(|| async { crate::user_storage_sync::load(&realm.id, &model.id).await })
                        .await?
                        .ok_or(Thrown::NullPointer)?;
                boxed(|| async { crate::user_storage_sync::run_periodic_sync(&provider).await })
                    .await;
                // The sync wrote users and roles: the next step reads them reloaded.
                boxed(|| async { commit(Vec::new()).await }).await?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 9 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_9<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            AddLdapUserRoleStreet(user, mapper, role) => {
                let m = subcomponent(&realm, &model.id, mapper).ok_or(Thrown::NullPointer)?;
                let dn = boxed(|| async {
                    crate::ldap::mappers::TestRoleMapper::of(&p, m)?
                        .role(role)
                        .await
                })
                .await?
                .ok_or(Thrown::NullPointer)?
                .dn;
                boxed(|| async { add_ldap_user_street(&p, user, Some(&dn)).await }).await?;
            }
            RegisterUser(username) => {
                boxed(|| async { register_user(&realm, username).await }).await?
            }
            AddDefaultRole(name) => {
                let default = realm
                    .column_str("default_role")
                    .ok_or(Thrown::NullPointer)?
                    .to_owned();
                let role = find_role(&realm, RoleRef::Realm(name)).ok_or(Thrown::NullPointer)?;
                let key = [
                    ("composite", json!(default)),
                    ("child_role", json!(role.id)),
                ];
                if boxed(|| async { crate::store::backend().select("composite_role", &key).await })
                    .await?
                    .is_empty()
                {
                    boxed(|| async {
                        commit(vec![Write::Insert {
                            table: "composite_role",
                            values: key.to_vec(),
                        }])
                        .await
                    })
                    .await?;
                }
            }
            AssertUserHasRole(username, role, expected) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let realm = test_realm()?;
                let role = find_role(&realm, role).ok_or(Thrown::NullPointer)?;
                if boxed(|| async { has_role(&realm, &user, &role.id).await }).await? != expected {
                    return Err(Thrown::Assertion(format!(
                        "hasRole {}: {} ({username} holds {:?})",
                        role.name,
                        !expected,
                        role_names(&realm, user.role_ids.iter())
                    ))
                    .into());
                }
            }
            AssertHardcodedComposite => {
                let hardcoded = find_role(&realm, RoleRef::Realm("hardcoded_role"));
                junit4::assert_not_null(hardcoded.is_some())?;
                let client_role = find_role(&realm, RoleRef::Client("admin-cli", "client_role"));
                junit4::assert_not_null(client_role.is_some())?;
                let (Some(hardcoded), Some(_)) = (hardcoded, client_role) else {
                    return Err(Thrown::NullPointer.into());
                };
                if hardcoded.composites.is_empty() {
                    return Err(Thrown::Assertion("isComposite: false".to_owned()).into());
                }
                let names = role_names(&realm, hardcoded.composites.iter());
                if names != ["client_role"] {
                    return Err(Thrown::Assertion(format!(
                        "Expected: iterable with items [\"client_role\"] in any order but: {names:?}"
                    ))
                    .into());
                }
            }
            UserSync {
                full,
                expect,
                some_failed,
            } => {
                let provider =
                    boxed(|| async { crate::user_storage_sync::load(&realm.id, &model.id).await })
                        .await?
                        .ok_or(Thrown::NullPointer)?;
                let result = if full {
                    boxed(|| async { crate::user_storage_sync::run_full_sync(&provider).await })
                        .await
                } else {
                    boxed(|| async { crate::user_storage_sync::run_periodic_sync(&provider).await })
                        .await
                };
                // The sync wrote users and the provider's `lastSync`: the next step reads them reloaded.
                boxed(|| async { commit(Vec::new()).await }).await?;
                for (want, got) in [
                    (expect.added, result.added),
                    (expect.updated, result.updated),
                    (expect.removed, result.removed),
                    (expect.failed, result.failed),
                ] {
                    if let Some(want) = want {
                        junit4::assert_equals(i64::from(want), i64::from(got))?;
                    }
                }
                if some_failed && result.failed <= 0 {
                    return Err(Thrown::AssertionNoMessage.into());
                }
            }
            AssertLastSync => {
                let provider =
                    boxed(|| async { crate::user_storage_sync::load(&realm.id, &model.id).await })
                        .await?
                        .ok_or(Thrown::NullPointer)?;
                if provider.last_sync() <= 0 {
                    return Err(Thrown::AssertionNoMessage.into());
                }
                for m in boxed(|| async {
                    crate::user_storage_sync::user_storage_providers(&realm.id).await
                })
                .await?
                {
                    if m.provider_id == "ldap" {
                        if m.last_sync() <= 0 {
                            return Err(Thrown::AssertionNoMessage.into());
                        }
                    } else {
                        junit4::assert_equals(0, m.last_sync())?;
                    }
                }
            }
            SetLdapAttributeCaptured(username, attribute, n) => {
                let value = r.captured.get(n).cloned().unwrap_or_default();
                let entry = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async {
                    p.update_test_entry(&entry.dn, &[(attribute.to_owned(), value)])
                        .await
                })
                .await?;
                crate::ldap::session::clear_managed();
            }
            RenameLdapUsername { from, to, email } => {
                let entry = boxed(|| async { p.test_entry_by_username(from).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async {
                    p.update_test_entry(
                        &entry.dn,
                        &[
                            (p.username_attribute(), to.to_owned()),
                            (MAIL.to_owned(), email.to_owned()),
                        ],
                    )
                    .await
                })
                .await?;
                crate::ldap::session::clear_managed();
            }
            AssertLdapIdIsUuid(username) => {
                let local = boxed(|| async { local_user(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let entry = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let ldap_id = local
                    .first_attribute(crate::ldap::LDAP_ID)
                    .ok_or(Thrown::NoValuePresent)?;
                let uuid = p.test_uuid(&entry);
                assert_equals_str(Some(&ldap_id), uuid.as_deref())?;
            }
            AnswerString(value) => *answer = Answer::Json(json_string(value)),
            RenameLdapGroup {
                name,
                to,
                description,
            } => {
                let m =
                    subcomponent(&realm, &model.id, GROUPS_MAPPER).ok_or(Thrown::NullPointer)?;
                let g = crate::ldap::mappers::TestGroupMapper::of(&p, m)?;
                let group = boxed(|| async { g.group(name).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                // `getRdnAttributeNames().get(0)`.
                let rdn = group.dn.split_once('=').map_or("", |(a, _)| a).trim();
                boxed(|| async {
                    p.update_test_entry(
                        &group.dn,
                        &[
                            (rdn.to_owned(), to.to_owned()),
                            (description_attribute(&p).to_owned(), description.to_owned()),
                        ],
                    )
                    .await
                })
                .await?;
                crate::ldap::session::clear_managed();
            }
            FetchProviderConfig(names) => {
                // `HashMap` order is not contract: the test reads the map back by key.
                let mut map = serde_json::Map::new();
                for name in names {
                    let value = keys::get(&model.config, name)
                        .map_or(serde_json::Value::Null, |v| json!(v));
                    map.insert((*name).to_owned(), value);
                }
                *answer = Answer::Json(serde_json::Value::Object(map).to_string());
            }
            AddOuBelowUsers(name) => {
                boxed(|| async { p.add_test_ou_below_users(name).await }).await?
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 10 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_10<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            PrefixUsersDn(prefix) => {
                let users_dn = keys::get(&model.config, USERS_DN).unwrap_or_default();
                boxed(|| async {
                    put_config(model, USERS_DN, &format!("{prefix}{users_dn}")).await
                })
                .await?;
            }
            AddLdapUserBelow(u, ou) => {
                let users_dn = keys::get(&model.config, USERS_DN)
                    .unwrap_or_default()
                    .to_owned();
                boxed(|| async {
                    put_config(model, USERS_DN, &format!("ou={ou},{users_dn}")).await
                })
                .await?;
                let below = test_realm()?;
                let p =
                    crate::ldap::first_provider(&below).ok_or(Stop::Thrown(Thrown::NullPointer))?;
                boxed(|| async { add_ldap_user(&p, u).await }).await?;
                boxed(|| async { put_config(ldap_model(&below)?, USERS_DN, &users_dn).await })
                    .await?;
            }
            RemoveImportedUsers => {
                let rows = boxed(|| async {
                    crate::store::backend()
                        .select(
                            "user_entity",
                            &[
                                ("realm_id", json!(realm.id)),
                                ("federation_link", json!(model.id)),
                            ],
                        )
                        .await
                })
                .await?;
                let mut writes = Vec::new();
                for r in rows.iter() {
                    writes.extend(
                        boxed(|| async { crate::admin::users::removal_writes(r.str("id")).await })
                            .await?,
                    );
                }
                boxed(|| async { commit(writes).await }).await?;
            }
            RemoveEntryBelowCapturedUsersDn(prefix) => {
                let users_dn = r
                    .captured_map
                    .iter()
                    .find(|(k, _)| k == USERS_DN)
                    .and_then(|(_, v)| v.as_deref())
                    .unwrap_or("null");
                boxed(|| async { p.remove_test_tree(&format!("{prefix}{users_dn}")).await })
                    .await?;
                crate::ldap::session::clear_managed();
            }
            RestoreCapturedProviderConfig => {
                let mut config = model.config.clone();
                for (k, v) in &r.captured_map {
                    match v {
                        Some(v) => keys::put(&mut config, k, v.clone()),
                        None => config.retain(|(n, _)| n != k),
                    }
                }
                boxed(|| async { commit(config_rows(&model.id, &config)).await }).await?;
            }
            UsernameMapperToUsernameAttribute => {
                let m = subcomponent(&realm, &model.id, "username").ok_or(Thrown::NullPointer)?;
                let mut config = m.config.clone();
                keys::put(&mut config, LDAP_ATTRIBUTE, p.username_attribute());
                boxed(|| async { commit(config_rows(&m.id, &config)).await }).await?;
            }
            Captures(_) => {}
            DiscardAnswer => *answer = Answer::Nothing,
            AddUserPropsProvider => {
                let file = r.captured.get(1).cloned().unwrap_or_default();
                let id = crate::crypto::uuid_v4();
                let mut writes = vec![Write::Insert {
                    table: "component",
                    values: vec![
                        ("id", json!(id)),
                        ("name", json!("user-props")),
                        ("parent_id", json!(realm.id)),
                        ("provider_id", json!("user-password-props-arq")),
                        (
                            "provider_type",
                            json!("org.keycloak.storage.UserStorageProvider"),
                        ),
                        ("realm_id", json!(realm.id)),
                        ("sub_type", serde_json::Value::Null),
                    ],
                }];
                let config: Config = vec![
                    ("priority".to_owned(), vec!["1".to_owned()]),
                    ("propertyFile".to_owned(), vec![file]),
                    ("federatedStorage".to_owned(), vec!["false".to_owned()]),
                ];
                writes.extend(config_rows(&id, &config));
                boxed(|| async { commit(writes).await }).await?;
            }
            CopyBrowserFlow(alias) => {
                boxed(|| async {
                    crate::admin::authentication::flow_util_copy_browser_flow(&realm, alias).await
                })
                .await?
                .ok_or_else(|| {
                    super::flow_util::flow_util_exception("Can't copy flow: browser does not exist")
                })?;
                boxed(|| async { crate::realm::reload().await }).await?;
            }
            AlternativeCredentialsFlow(alias) => {
                use super::flow_util::{ALTERNATIVE, BROWSER_BINDING, Cursor, FlowUtil, REQUIRED};
                let mut f = boxed(|| async { FlowUtil::load(&realm).await }).await?;
                let flow = f.select_flow(alias)?;
                let forms = f.in_forms(alias)?;
                f.clear(&forms);
                let mut at = Cursor::at(&forms);
                f.build(
                    &mut at,
                    &[
                        super::flow_util::exec(REQUIRED, "auth-username-form"),
                        super::flow_util::sub(
                            REQUIRED,
                            vec![
                                super::flow_util::exec(ALTERNATIVE, "auth-password-form"),
                                super::flow_util::exec(ALTERNATIVE, "auth-otp-form"),
                            ],
                        ),
                    ],
                );
                f.define_as(BROWSER_BINDING, &flow);
                boxed(|| async { f.commit(&realm).await }).await?;
            }
            AddHotp(username, secret) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let priority = user
                    .credentials
                    .iter()
                    .map(|c| c.priority)
                    .max()
                    .map_or(10, |p| p + 10);
                // `OTPCredentialModel.createHOTP(secret, 6, 0, "HmacSHA1")`: period 0.
                boxed(|| async { commit(vec![Write::Insert {
                    table: "credential",
                    values: vec![
                        ("id", json!(crate::crypto::uuid_v4())),
                        ("type", json!("otp")),
                        ("user_id", json!(user.id)),
                        ("created_date", json!(crate::clock::current_time_millis())),
                        ("user_label", serde_json::Value::Null),
                        (
                            "secret_data",
                            json!(format!(r#"{{"value":{}}}"#, json_string(secret))),
                        ),
                        (
                            "credential_data",
                            json!(
                                r#"{"subType":"hotp","digits":6,"counter":0,"period":0,"algorithm":"HmacSHA1"}"#
                            ),
                        ),
                        ("priority", json!(priority)),
                        ("version", json!(0)),
                    ],
                }]).await }).await?;
                crate::ldap::session::evict(&user.id);
            }
            AddLdapUserFlags {
                username,
                enabled,
                email_verified,
            } => {
                // `ldapProvider.addUser`: the provider instance was made by `LDAPTestContext.init`, before this
                // lambda switched import off, so it still imports: the entry is added and a local user linked to the
                // component (`LDAP_ID`, `LDAP_ENTRY_DN`), as `register_user` does.
                let lower = username.to_lowercase();
                let registration = crate::ldap::Registration {
                    username: &lower,
                    email: None,
                    first_name: None,
                    last_name: None,
                    enabled: false,
                    email_verified: false,
                    attributes: &[],
                };
                let (uuid, dn) = boxed(|| async { p.register_model(&registration).await })
                    .await
                    .map_err(|e| Stop::Server(format!("{}: {}", e.message, e.cause)))?;
                boxed(|| async {
                    super::super::ldap::add_linked_user_now(
                        realm,
                        &lower,
                        &p.component.id,
                        &[
                            (crate::ldap::LDAP_ID, uuid.as_str()),
                            (crate::ldap::LDAP_ENTRY_DN, dn.as_str()),
                        ],
                    )
                    .await
                })
                .await?;
                // The customizer's `setEnabled` / `setEmailVerified` through the `enabled` / `emailVerified`
                // attribute mappers: `Boolean.toString` of each in its LDAP attribute.
                let mut set = Vec::new();
                for (attribute, value) in [("enabled", enabled), ("emailVerified", email_verified)]
                {
                    if let Some(m) = realm.components.iter().find(|c| {
                        c.parent_id.as_deref() == Some(model.id.as_str())
                            && c.provider_id.as_deref() == Some("user-attribute-ldap-mapper")
                            && keys::get(&c.config, "user.model.attribute") == Some(attribute)
                    }) && let Some(l) = keys::get(&m.config, LDAP_ATTRIBUTE)
                    {
                        set.push((l.to_owned(), value.to_string()));
                    }
                }
                boxed(|| async { p.update_test_entry(&dn, &set).await }).await?;
                crate::ldap::session::clear_managed();
                // The same setters on the local user the proxy wraps.
                if let Some(local) =
                    boxed(|| async { crate::users::by_username(&realm.id, &lower).await }).await?
                {
                    boxed(|| async {
                        commit(vec![Write::Update {
                            table: "user_entity",
                            key: vec![("id", json!(local.id))],
                            set: vec![
                                ("enabled", json!(enabled)),
                                ("email_verified", json!(email_verified)),
                            ],
                        }])
                        .await
                    })
                    .await?;
                }
            }
            AssertUserFlags {
                username,
                enabled,
                email_verified,
            } => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_not_null(user.is_some())?;
                let user = user.ok_or(Thrown::NullPointer)?;
                if let Some(e) = enabled {
                    junit4::assert_false(user.enabled != e)?;
                }
                if let Some(v) = email_verified {
                    junit4::assert_false(user.email_verified != v)?;
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 11 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_11<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            AssertLdapBool(username, attribute, expected) => {
                let entry = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                // `Boolean.parseBoolean`: true only for "true", ignoring case.
                let actual = entry
                    .first(attribute)
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                junit4::assert_false(actual != expected)?;
            }
            SetUserAttribute {
                username,
                attribute,
                values,
            } => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async {
                    set_user_attribute(&realm, &user, attribute, values.unwrap_or(&[])).await
                })
                .await?;
            }
            AssertUserValues {
                username,
                attribute,
                values,
                ordered,
            } => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let actual: Vec<String> = user
                    .attribute_values(attribute)
                    .into_iter()
                    .flatten()
                    .collect();
                let same = if ordered {
                    actual.iter().map(String::as_str).eq(values.iter().copied())
                } else {
                    // `containsInAnyOrder`: collection order is not contract.
                    let mut a: Vec<&str> = actual.iter().map(String::as_str).collect();
                    let mut e: Vec<&str> = values.to_vec();
                    a.sort_unstable();
                    e.sort_unstable();
                    a == e
                };
                if !same {
                    return Err(Thrown::Assertion(format!(
                        "{attribute} of {username}: expected {values:?} but was {actual:?}"
                    ))
                    .into());
                }
            }
            AssertNames {
                username,
                email,
                first,
                last,
            } => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                assert_equals_str(Some(email), user.email.as_deref())?;
                assert_equals_str(Some(first), user.first_name.as_deref())?;
                junit4::assert_false(!last.iter().any(|l| user.last_name.as_deref() == Some(*l)))?;
            }
            SetLdapValues(username, attribute, values) => {
                let entry = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async { p.replace_test_values(&entry.dn, attribute, values).await })
                    .await?;
                crate::ldap::session::clear_managed();
            }
            SetLdapPassword(username, password) => {
                let entry = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async { p.update_test_password(&entry.dn, password).await }).await?;
            }
            LdapPortalClient => boxed(|| async { ldap_portal_client(&realm).await }).await?,
            AssertNotStoredLocally(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let stored =
                    boxed(|| async { crate::users::stored_in(&realm.id, &user.id).await }).await?;
                junit4::assert_null(stored.is_some().then_some("UserAdapter"))?;
            }
            AssertStoredLocally(username) => {
                junit4::assert_not_null(
                    boxed(|| async { local_user(&realm, username).await })
                        .await?
                        .is_some(),
                )?;
            }
            AlwaysReadAttributeMappers => {
                let mappers: Vec<Component> = realm
                    .components
                    .iter()
                    .filter(|c| {
                        c.parent_id.as_deref() == Some(model.id.as_str())
                            && c.provider_id.as_deref() == Some("user-attribute-ldap-mapper")
                    })
                    .cloned()
                    .collect();
                for m in &mappers {
                    boxed(|| async { put_config(m, ALWAYS_READ, "true").await }).await?;
                }
            }
            AssertEmailCaptured => {
                let username = r.captured.first().map(String::as_str).unwrap_or_default();
                let email = r.captured.get(1).map(String::as_str).unwrap_or_default();
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                if user.is_none() {
                    return Err(Thrown::Assertion("User not found".into()).into());
                }
                let user = user.ok_or(Thrown::NullPointer)?;
                assert_equals_str(Some(email), user.email.as_deref())?;
                let values: Vec<String> = user
                    .attribute_values("email")
                    .into_iter()
                    .flatten()
                    .collect();
                if values != [email] {
                    return Err(Thrown::Assertion(format!(
                        "expected:<[{email}]> but was:<{values:?}>"
                    ))
                    .into());
                }
            }
            AnswerVendorIsAd => {
                let ad = keys::get(&model.config, "vendor") == Some("ad");
                *answer = Answer::Json(ad.to_string());
            }
            SetRdn {
                username,
                attribute,
                add,
                rdn,
            } => {
                let entry = boxed(|| async { p.test_entry_by_username(username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let value = entry
                    .first(attribute)
                    .ok_or(Thrown::NullPointer)?
                    .to_owned();
                let (old_rdn, _) = entry.dn.split_once(',').unwrap_or((&entry.dn, ""));
                let new_rdn = if add {
                    format!("{attribute}={value}+{old_rdn}")
                } else {
                    format!("{attribute}={value}")
                };
                let dn = boxed(|| async { p.rename_test_entry(&entry.dn, &new_rdn).await }).await?;
                if !add && let Some((old_attribute, old_value)) = old_rdn.split_once('=') {
                    // `update` writes the attributes no longer in the RDN back after the rename.
                    boxed(|| async {
                        p.replace_test_values(&dn, old_attribute, &[old_value])
                            .await
                    })
                    .await?;
                }
                crate::ldap::session::clear_managed();
                assert_equals_str(Some(rdn), Some(&new_rdn))?;
            }
            SetProfile {
                username,
                email,
                first,
                last,
            } => {
                let user = boxed(|| async { user_by_username(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async { set_profile(&realm, &user, email, first, last).await }).await?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

/// Group 12 of 12 of [`body`]'s step match, a function of its own so that the debug poll frame of
/// `body` does not hold every arm's futures. `false`: the step is not one of this group's.
#[allow(unused_variables)]
fn steps_12<'a>(
    step: Step,
    r: &'a Recognised,
    realm: &'a Realm,
    model: &'a Component,
    p: &'a crate::ldap::Provider<'a>,
    answer: &'a mut Answer,
    searched: &'a mut Vec<crate::users::User>,
) -> StepFuture<'a> {
    Box::pin(async move {
        match step {
            SetUsername(from, to) => {
                let user = boxed(|| async { user_by_username(&realm, from).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                boxed(|| async { set_username(&realm, &p, &user, to).await }).await?;
            }
            AddBareLocalUser(username) => {
                boxed(|| async { super::super::ldap::add_bare_user_now(&realm, username).await })
                    .await?;
            }
            RemoveLocalUser(username) => {
                let user = boxed(|| async { local_user(&realm, username).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let writes =
                    boxed(|| async { crate::admin::users::removal_writes(&user.id).await }).await?;
                boxed(|| async { commit(writes).await }).await?;
            }
            AssertSearchContains(query, expected) => {
                let found = boxed(|| async { search_users(&realm, query).await }).await?;
                for name in expected {
                    if !found.iter().any(|u| u.username == *name) {
                        return Err(Thrown::Assertion(format!("{query}: no user {name}")).into());
                    }
                }
            }
            AddCopiedLdapProvider {
                name,
                from,
                to,
                user,
            } => {
                // A stored null (`createLDAPProvider` writes `usernameLDAPAttribute`, `rdnLDAPAttribute`, `userObjectClasses`
                // as null) reads back as an empty string: it is copied as the null `getFirst` reads as absent, so the
                // copy gets the vendor's defaults (`uid`), not an empty attribute name.
                let config: crate::admin::components::NullableConfig = model
                    .config
                    .iter()
                    .map(|(k, values)| {
                        let values = values
                            .iter()
                            .map(|v| {
                                if v.is_empty() {
                                    None
                                } else if k == USERS_DN {
                                    Some(v.replace(from, to))
                                } else {
                                    Some(v.clone())
                                }
                            })
                            .collect();
                        (k.clone(), values)
                    })
                    .collect();
                let id = boxed(|| async {
                    crate::admin::components::add_ldap_provider(&realm, name, config).await
                })
                .await
                .map_err(|e| Thrown::Assertion(format!("add provider: {e}")))?;
                // `addComponentModel` reloads the realm: the new provider's own view of it.
                let realm = test_realm()?;
                let added = crate::ldap::provider_any(&realm, &id).ok_or(Thrown::NullPointer)?;
                boxed(|| async { add_ldap_user(&added, user).await })
                    .await
                    .map_err(|e| match e {
                        Stop::Server(m) => {
                            let mappers: Vec<String> = realm
                                .components
                                .iter()
                                .filter(|c| c.parent_id.as_deref() == Some(id.as_str()))
                                .map(|c| format!("{:?}={:?}", c.name, c.config))
                                .collect();
                            let own = crate::ldap::provider_any(&realm, &id)
                                .map(|p| format!("{:?}", p.component.config));
                            Stop::Thrown(Thrown::Assertion(format!(
                                "add user: {m}; config {own:?}; mappers {mappers:?}"
                            )))
                        }
                        other => other,
                    })?;
            }
            AssertLinkedProfile {
                username,
                email,
                first,
                last,
            } => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_not_null(user.is_some())?;
                let user = user.ok_or(Thrown::NullPointer)?;
                junit4::assert_not_null(user.federation_link.is_some())?;
                assert_equals_str(Some(username), Some(&user.username))?;
                assert_equals_str(Some(email), user.email.as_deref())?;
                assert_equals_str(Some(first), user.first_name.as_deref())?;
                assert_equals_str(Some(last), user.last_name.as_deref())?;
                let entry = boxed(|| async { p.test_entry_by_username(username).await }).await?;
                junit4::assert_not_null(entry.is_some())?;
                let entry = entry.ok_or(Thrown::NullPointer)?;
                let first_rdn = entry.dn.split(',').next().unwrap_or_default();
                let value = first_rdn
                    .split('+')
                    .next()
                    .and_then(|kv| kv.split_once('='))
                    .map(|(_, v)| v);
                assert_equals_str(Some(username), value)?;
            }
            AssertFederated(username) => {
                let user = boxed(|| async { user_by_username(&realm, username).await }).await?;
                junit4::assert_not_null(user.is_some())?;
                let user = user.ok_or(Thrown::NullPointer)?;
                junit4::assert_not_null(user.federation_link.is_some())?;
            }
            AssertMapperUpdateRefused(name, changes) => {
                let m = subcomponent(&realm, &model.id, name).ok_or(Thrown::NullPointer)?;
                let mut config = m.config.clone();
                for (k, v) in changes {
                    match v {
                        Some(v) => keys::put(&mut config, k, (*v).to_owned()),
                        None => config.retain(|(n, _)| n != k),
                    }
                }
                let provider_id = m.provider_id.as_deref().unwrap_or_default();
                let refused = matches!(
                    crate::admin::components::ldap::validate_mapper(
                        provider_id,
                        &config,
                        &crate::admin::components::ldap::MapperRealm::unknown(),
                    ),
                    Some(Err(_))
                );
                match refused {
                    true => {}
                    false => {
                        boxed(|| async { update_component(m, changes).await }).await?;
                        return Err(Thrown::Assertion(
                            "Not expected to successfully update mapper".into(),
                        )
                        .into());
                    }
                }
            }
            FetchMapperId(name) => {
                let m = subcomponent(&realm, &model.id, name).ok_or(Thrown::NullPointer)?;
                *answer = Answer::Json(json_string(&m.id));
            }
            AddLdapPhotoUser => {
                let attributes = [(JPEG_PHOTO.to_owned(), JPEG_PHOTO_BASE64.to_owned())];
                boxed(|| async {
                    p.add_test_entry(
                        "johnphoto",
                        Some("John"),
                        Some("Photo"),
                        Some("john@photo.org"),
                        &attributes,
                    )
                    .await
                })
                .await?;
            }
            AssertNoLocalAttributeOfCaptured(name) => {
                let id = r.captured.first().map(String::as_str).unwrap_or_default();
                let user = boxed(|| async { crate::users::stored_in(&realm.id, id).await })
                    .await?
                    .ok_or(Thrown::NullPointer)?;
                let held = user.attributes.iter().any(|(n, _)| n == name);
                if held {
                    return Err(Thrown::Assertion(format!(
                        "\nExpected: is null\n     but: the local user holds {name}"
                    ))
                    .into());
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    })
}

async fn body(r: Recognised) -> Result<Answer, Stop> {
    let mut answer = Answer::Nothing;
    // The last `searchForUserStream`'s users.
    let mut searched: Vec<crate::users::User> = Vec::new();
    for step in r.steps {
        // Every step sees the realm as the previous one left it (`updateComponent` reloads it).
        let realm = if r.by_id {
            test_realm_by_id()?
        } else {
            test_realm()?
        };
        let model = ldap_model(&realm)?;
        let p = crate::ldap::first_provider(&realm).ok_or(Stop::Thrown(Thrown::NullPointer))?;
        let mut done = false;
        if !done {
            done = steps_1(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_2(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_3(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_4(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_5(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_6(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_7(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_8(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_9(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_10(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_11(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        if !done {
            done = steps_12(*step, &r, &realm, model, &p, &mut answer, &mut searched).await?;
        }
        debug_assert!(done, "a step of no group");
    }
    Ok(answer)
}

/// LDAPBinaryAttributesTest's `JPEG_PHOTO_BASE64`.
const JPEG_PHOTO_BASE64: &str = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wCEAAMDAwMDAwQEBAQFBQUFBQcHBgYHBwsICQgJCAsRCwwLCwwLEQ8SDw4PEg8bFRMTFRsfGhkaHyYiIiYwLTA+PlQBAwMDAwMDBAQEBAUFBQUFBwcGBgcHCwgJCAkICxELDAsLDAsRDxIPDg8SDxsVExMVGx8aGRofJiIiJjAtMD4+VP/CABEIAFIAWAMBIgACEQEDEQH/xAAdAAACAgMBAQEAAAAAAAAAAAAGCAUHAwQJAgAB/9oACAEBAAAAAElmzK1aOaraUmpiktrD10DayAIMkKunPQdk+hrZwkUNkMrM88VDtt7r7C1KCJtprbSBP2J6K+VDqUlwErkDnOm/HF9IPDaWQ+cP85sXS7OCj1Iybjj2zVvJA0b91BqJ1JuQDYfkuSWrGdFzsMsWkaIUGHh4IuY1glqtWrK8G89YeJk+ldfT1pHz9//EABoBAAIDAQEAAAAAAAAAAAAAAAUHAwYIBAD/2gAIAQIQAAAApKICefJOj5haleI6vyhC1+FEa9UydaFaD7hDLtU9jttBsCJni6f/xAAaAQADAQEBAQAAAAAAAAAAAAAFBgcDBAII/9oACAEDEAAAAF5+Mdc4X6LUuz2kyGquiYYI/PzvUctR8d5289ghjS48fuOK/wD/xAA5EAABAwIEBAMGAwcFAAAAAAABAgMEABEFBhIhEzFBURQiMgdCYXGBwSOhsRUkM3KCkdFSU2J04f/aAAgBAQABPwGHLbkIVbmjmPhSF60BSL2VUPDhLYLjL4KuotyP0NQPZq5iWBmUiWPGFarIV/DIHS/MGpeC4lhrnh5MdxLgJBuna/wPWsFyW2/kVaH2/wB7dK5LSyPMDbb6KtWD+zqBKypKTIZQJ89q4dPNG10f+1GydizuAPSSgstwlHiawQVnVby/LrTrfBOkqF6gyWmEJQSoKvfVYUiawVbrubc6bQEr4qSkKpDj/iEMKSdLoDYSm/XkRWSco+Bg4dORxo8lCyJcd1NgqxI68tjSG2Wm/wAFKUi97DYVi2GRcZh8F+9goLSR0IpC02TakqA2rE4acSgPw9WgPJ0qPYE71mL2fQJLanYiOGmJh5DKEep125IualtvxJDrDo0OtLKFjsQd6U8tJ2686deDa/Ii1/STvWU8KwDOOVoaZ8VPioV2VLQdC0WNwQRSU2QEk3sNyetPExzq9zr8KEwpulXTrTWJx0OLQp5IOskC/Sm5iFpSpCr3A/S9IeF9zQJPI2r2g5Tw3AWFS0uPOPzpay3q9KE8zc9Tvzpxv6HrWUcCh5hnmC/iQiv6bskp18XvbcVlXJE3K0xbrOJJfadFnGi2U/UG5peocqxPEmYrCtak3I2FTcckBwp1q9PIck87Hbn3oLllYWTvzvUbFpkE7XIv1+FYFizOIM60W18inqmmeIrnXtTaxmW82p2I61CYFkL2Ui6upI5XrhKS0nWL6VadQ95J7VkzKcZzEor4lsHgkL4KwSrWO1ulJdWbeUHbcjaluqAPkX+VZjxMLkur07Nk7cjYdjyvTSzJcceWLFe4+9Mt6x5eQNOBCiR8enSsqylxcSLSdR1g7X273pmVYedJT9Kx7L+G5mjBp911sp9KkqOx+KTsazDl+Rl3EBHcktvNKuptSFbEfEdCKyEGHNi+OKhZUGFNg/1JJ3BoSU99/lTuzZUs2FutZhaSZT5SggJVcG29r9bU1p8OhQuRalyHgBa4TyriWTfqayjEck4kp1CiA0j63VyplTqPKtQV89qnfsl5jhzyzw1/7igP7XrPOF4fgmMNrg4ozIjSFH8BCwtbI7E9u1ZCwvCpjrcyRKQHW3PLG1WJ+N/8U65o3sBSWCs8R3c9B2rN2BGWy7ISQDpsRb86SuRC1IlNLQb9ep+B60ZUbYnaokOXijwaYQdJ5q90bd6wDBF4JESlJC7+Zdhvc00W3htWbZmHYVhi3J8PxUVR0rb06t+l+3zrFXMLU6VQUvJJcWVBQ0pSOiUi6jt3Jpryea52r2c+KxKap9995TEVvyjWbFajtfvWsL+VKW1iBJQoKZbV03uof4qThEWWyriNJWee++9R8uYTH06YrYIH+kU9BaCNKU2t6aw93iJ0KO6axfFIOFSW1OSEsFwn1GwJHOsdbYzhlybEgy21ugC4QoG+nfSfnU6MAtY9JR7vfferqPQmsOzTOw9bDMdTLZTfhtcklZFrnufnWLe0HM+JLMbi+FSfIpDW3zuedZXQzGyxh/IDw4Wf6/Mo1h8pqbCaktnyOi6T8L1PxlqFj0OE5sJLK7fzDkKOlbYVWM4yzl7FY63dmJKTqI90o62r2pQXnDExpg8aK4gNmytkHoR8DTMx6MVLYdW2u1uo/NNL1JSt3UFq08qCVN+pR2pS9SiR32oyPElp824iLIc/5dlUjOstvLyMKCAAEFBdJ9y/Kms2QMNyvBjofC3ww2opQb8/MAfvWPY/IxzFvFqUW9B/BsfSByFSfaGpzAm+E4WZrTyF2725/Q9qx7NT+ZHY7i20t8JrTpBvc33NSJkzgmKH3THJ1cLUdN/lQTtvUSO2664FXA0LWr6C9KJJNConrP8AIaRzXTPo/t+tO/f71J9X0H6U1T1L+1QNncQ/6n3Ff//EACQQAQEAAgICAQQDAQAAAAAAAAERACExQVGBYXGRobEQwfDR/9oACAEBAAE/EFxCJHa+QcvGUwhESkN9fiYHv0VpOm0o9OFKc/OP0nyMqyNS7O0x2FTnAH6HHF+oMkQP6cPbVCpqdHusdzBsTjjKJKrAZwN411hOmhN3Q+OdYFicQWN6QTJzrwEHC7aJwbcdwysS/AW7GNhVpxF5hwesFHQhHh77IyY3UAIHQHgwuHXP36x4apQUBQcWcXJmcwJakbelduaVYQKsBS3eAVJyB+cQnvn1w6o9ZDI6pnUIiPfdxG9iCBQRXreNy18f2PjFCeB0fH3MMVGwtGz1hMB2JKPunWGBO9cLh1omlDTJZj6GlAPSm3RMCgLAgSfWedY3okyFyEYQWneraZLkQPZNfjHeyDpVdBP7dYuNwjIibANNDHmgaDAeXRptkBMDpGVE6Hqjvltx4aCVkJq9o4gOA4y6pRz7bXiMrUKoBArI5ZdacH0tDvKBFDsjg3oRL8G/tceEiW1Y6UAXW0jxK47AXAL0gOg3HkF1MeStC2JfnHWoCStw/wDe804AlIhCOmmMAu7jZ+Fw0B2U6H2hTGAuDJHQLuYV1xK4W0jhBExMKEcCV+5m01yqkMRn8VrZVUN24oNBOeYF1eI6cEGRpvfJrB+GQLVd9ZIRJROhHod4eCYNA8PTGhag8kNPJivYOADUtVxNVsC44dbHxjhJe2AYOXuc16+cQODu1ej3TF3gwCyreivI5JUksX4fesSG1rUxOwRWcCuJY2pBRrL0AQyrY62UfZjjgyEKuhQpIYLK9dtHzfVC4V2Gib2vOsI+EqqQI4gFwY1Py185FplUDmj8LU84jKWQGhYb+GYoKQdBVa8fLgkXPHI8s+uWSNh+pzh6/EJ6CF0MduPBMS2w88OjhgEW0VUC+Ht6xbrYBeevOWtwmrpdV6RSGDx83G9WqMDRe3oFCj2uUoN4FoGLoFWobz7guMGnj2W4jCzVWD1RwXq8VTsWxxafUEV2R2WOBoHSEnGyczAFEcmv43hrndLdMA4GT4cJ8xi4mEFtpKDrTMB0WxjaWEKwJpfaeX95xkQjKxHJ5FgWWx4WjvAwAztJmx6tsUyaoEOUrgVl3jsSC8V1lgV0fwbzc/pzg9R17zkOp+jGh6Z5/wDGuf2M4nvOf+9ZxOos/wD/xAAvEQABAwMCBQMDAwUAAAAAAAACAQMEAAUREiEGBxMxQSJRcSMzYRQygRUXQpGy/9oACAECAQE/AHIDLhl0i0+VQvHvXF3MCTaZ7kW0voatv+o1FP8ABcKBfhavPM+dcbZESOCsSQki49pzj0dk+Fqy81r3FkSBkfUbkzAdQjVS6I9lQUqw8SWzi6GRRjVSHTrBdiHPaisAEuUNa5mXmBDgLFC4lBubGHmCRDFT8YQsYwtQmHpkpBFOorpepPfPmoPAIq0RPvCCGKYRKv3B71pZV8fqte6ePmuVEmaxxMLDUkWmDTL45RNenslA5lNiT/aVzPmzJt7EHzJ1GQwKKONOd65cxYz9wdUw3ANqfaOQaiC6UHbHxVxYaGzTlfX6aNL37ZqG49CurT0UnWzE8obKay/hPNWtXpdqhSFdV7qsoqmrStqq+cj4WuYPB5SVfu7twJWmAXDKhnT7COKslxnW6cMtvIg0qIW22Pav7i2hwOq7EdF3VujZJiuI+MnrzDVuO30owEmtvuq/lVrh+2G1dbZLfbkDBceDW4iEmlM99SVFVhY7e6l6e5KhLTtmjXAFafQTbwuyjsua454JC4223QLXHajNhJQnhBNO2MZ/NWLl0/Luk39Q2rcQeu2Cki6s9gJK4e5ZXNqUSzxT9KXWbcHOC2T0qlcPWz+k2dmC+YPi1kQXTjLefShJ7pTUiO2pAaIqpjG2MJQft/irl+9Ka+4XwtJ9qmu4/NF99z4D/mv/xAAsEQACAQMCBAUDBQAAAAAAAAABAgMABBEFEgYhMUETFCIycVFSYRUzNGJy/9oACAEDAQE/AE09bmQ+F8kNWhcIsrs9wAYmHp+vMVYcIx291cO+JInQqoPXJ61c8MWzW6Rx5HhoQP7HHKtZ0W5tMJMMhjkN8V5B/uFcM2EodZDAjxMNpY9qtoRyIxtHUVLNawYyBQEM6+nGcVxVFB5F96bmHsI7ZokZ61wdEP0pJcDdJzPqzSnZESprWricTAktWgtNtBfJJ7GtRtYZonWRAQQeXatdsXtr90VNoxyAbIrhDXbaJYrKO1IZurA5yfqajYk7GwAwqWxikOSVNJFHbx5BBP4q9uikEojdC/hnCEg1LNHM5Zwuc9xWnRywSq8UrJjmDitP4ha2neS6kYnwiFB+7NXvFFtawxEOrTPtJUdgetapxVBDZFrdwZPSy5/PUGtS1iO7n8xEGQuPUuT1qEhgx25yerVb9Kv/AHU/8l/8VcftrSe5fmovYK//2Q==";

/// `user.setAttribute(name, values)` of a loaded user: a `WRITABLE` `ldap` user's mapper of that attribute writes
/// the entry (`update_profile`); the stored user, when there is one, keeps the values as attribute rows.
async fn set_user_attribute(
    realm: &Realm,
    user: &crate::users::User,
    name: &str,
    values: &[&str],
) -> Result<(), Stop> {
    let mut attributes: Vec<(String, String)> = user
        .attributes
        .iter()
        .filter(|(n, _)| n != name)
        .cloned()
        .collect();
    attributes.extend(values.iter().map(|v| (name.to_owned(), (*v).to_owned())));
    let before = crate::ldap::Registration {
        username: &user.username,
        email: user.email.as_deref(),
        first_name: user.first_name.as_deref(),
        last_name: user.last_name.as_deref(),
        enabled: user.enabled,
        email_verified: user.email_verified,
        attributes: &user.attributes,
    };
    let after = crate::ldap::Registration {
        attributes: &attributes,
        ..before
    };
    crate::ldap::update_profile(realm, user, &before, &after)
        .await
        .map_err(|e| Stop::Server(format!("{}: {}", e.message, e.cause)))?;
    crate::ldap::session::evict(&user.id);
    if crate::providers::custom_storage::storage_id(&user.id).is_none()
        && crate::users::stored_in(&realm.id, &user.id)
            .await?
            .is_some()
    {
        let mut writes = vec![Write::Delete {
            table: "user_attribute",
            key: vec![("user_id", json!(user.id)), ("name", json!(name))],
        }];
        for v in values {
            writes.push(Write::Insert {
                table: "user_attribute",
                values: crate::users::attribute_row(&user.id, name, v),
            });
        }
        commit(writes).await?;
    }
    Ok(())
}

/// `setEmail(email)`, `setFirstName(first)`, `setLastName(last)` of a loaded user, as [`set_names`] does for the
/// names; the stored email is lower-cased (`UserAdapter.setEmail`).
async fn set_profile(
    realm: &Realm,
    user: &crate::users::User,
    email: &str,
    first: &str,
    last: &str,
) -> Result<(), Stop> {
    let email = email.to_lowercase();
    let before = crate::ldap::Registration {
        username: &user.username,
        email: user.email.as_deref(),
        first_name: user.first_name.as_deref(),
        last_name: user.last_name.as_deref(),
        enabled: user.enabled,
        email_verified: user.email_verified,
        attributes: &user.attributes,
    };
    let after = crate::ldap::Registration {
        email: Some(&email),
        first_name: Some(first),
        last_name: Some(last),
        ..before
    };
    crate::ldap::update_profile(realm, user, &before, &after)
        .await
        .map_err(|e| Stop::Server(format!("{}: {}", e.message, e.cause)))?;
    crate::ldap::session::evict(&user.id);
    if crate::providers::custom_storage::storage_id(&user.id).is_none() {
        commit(vec![Write::Update {
            table: "user_entity",
            key: vec![("id", json!(user.id))],
            set: vec![
                ("email", json!(email)),
                ("email_constraint", json!(email)),
                ("first_name", json!(first)),
                ("last_name", json!(last)),
            ],
        }])
        .await?;
    }
    Ok(())
}

/// `setUsername(to)` of a loaded `ldap` user (`UserAttributeLDAPStorageMapper.proxy` of the `username` mapper):
/// `checkDuplicateUsername`, then the entry's username attribute written (a rename when it is the RDN) and the
/// stored user renamed, its `LDAP_ENTRY_DN` following the entry.
async fn set_username(
    realm: &Realm,
    p: &crate::ldap::Provider<'_>,
    user: &crate::users::User,
    to: &str,
) -> Result<(), Stop> {
    let to = to.to_lowercase();
    if user_by_username(realm, &to).await?.is_some() {
        // `checkDuplicateUsername`: `ModelDuplicateException("Cannot change the username to '…' because the
        // username already exists in keycloak", USERNAME)`.
        return Err(Thrown::ModelDuplicateUsername(format!(
            "Cannot change the username to '{to}' because the username already exists in keycloak"
        ))
        .into());
    }
    let entry = p
        .test_entry_by_username(&user.username)
        .await?
        .ok_or(Thrown::NullPointer)?;
    let dn = p
        .update_test_entry(&entry.dn, &[(p.username_attribute(), to.clone())])
        .await?;
    crate::ldap::session::evict(&user.id);
    if crate::providers::custom_storage::storage_id(&user.id).is_none()
        && crate::users::stored_in(&realm.id, &user.id)
            .await?
            .is_some()
    {
        commit(vec![
            Write::Update {
                table: "user_entity",
                key: vec![("id", json!(user.id))],
                set: vec![("username", json!(to))],
            },
            Write::Update {
                table: "user_attribute",
                key: vec![
                    ("user_id", json!(user.id)),
                    ("name", json!(crate::ldap::LDAP_ENTRY_DN)),
                ],
                set: vec![("value", json!(dn))],
            },
        ])
        .await?;
    }
    Ok(())
}

/// LDAPMultipleAttributesTest's `ldap-portal`: `realm.addClient`, then its protocol, redirect URIs, management URL,
/// two `UserAttributeMapper.createClaimMapper` mappers, the `user` scope mapping and the secret.
async fn ldap_portal_client(realm: &Realm) -> Result<(), Stop> {
    add_client(realm, "ldap-portal").await?;
    let realm = test_realm()?;
    let client = realm
        .client_by_client_id("ldap-portal")
        .ok_or(Thrown::NullPointer)?;
    let role = realm
        .roles
        .values()
        .find(|r| r.client.is_none() && r.name == "user")
        .ok_or(Thrown::NullPointer)?;
    let mut writes = vec![Write::Update {
        table: "client",
        key: vec![("id", json!(client.id))],
        set: vec![
            ("protocol", json!("openid-connect")),
            ("management_url", json!("/ldap-portal")),
            ("secret", json!("password")),
        ],
    }];
    // `setProtocol` fires `ClientProtocolUpdatedEvent`: the realm's default and optional `openid-connect` client
    // scopes are bound to the client (`AbstractLoginProtocolFactory.addDefaultClientScopes`).
    let defaults = crate::store::backend()
        .select("default_client_scope", &[("realm_id", json!(realm.id))])
        .await?;
    let scopes = crate::store::backend()
        .select("client_scope", &[("realm_id", json!(realm.id))])
        .await?;
    for default in [true, false] {
        for d in defaults
            .iter()
            .filter(|d| d.value("default_scope").as_bool() == Some(default))
        {
            let scope = d.str("scope_id");
            if scopes
                .iter()
                .any(|s| s.str("id") == scope && s.opt("protocol") == Some("openid-connect"))
            {
                writes.push(Write::Insert {
                    table: "client_scope_client",
                    values: vec![
                        ("client_id", json!(client.id)),
                        ("scope_id", json!(scope)),
                        ("default_scope", json!(default)),
                    ],
                });
            }
        }
    }
    for uri in ["/ldap-portal", "/ldap-portal/*"] {
        writes.push(Write::Insert {
            table: "redirect_uris",
            values: vec![("client_id", json!(client.id)), ("value", json!(uri))],
        });
    }
    for (name, attribute, claim, multivalued) in [
        ("postalCode", "postal_code", "postal_code", true),
        ("street", "street", "street", false),
    ] {
        let id = crate::crypto::uuid_v4();
        writes.push(Write::Insert {
            table: "protocol_mapper",
            values: vec![
                ("id", json!(id)),
                ("name", json!(name)),
                ("protocol", json!("openid-connect")),
                (
                    "protocol_mapper_name",
                    json!("oidc-usermodel-attribute-mapper"),
                ),
                ("client_id", json!(client.id)),
                ("client_scope_id", serde_json::Value::Null),
            ],
        });
        let mut config = vec![
            ("user.attribute", attribute),
            ("claim.name", claim),
            ("jsonType.label", "String"),
            ("access.token.claim", "true"),
            ("id.token.claim", "true"),
            ("userinfo.token.claim", "true"),
            ("introspection.token.claim", "true"),
        ];
        if multivalued {
            config.push(("multivalued", "true"));
        }
        for (k, v) in config {
            writes.push(Write::Insert {
                table: "protocol_mapper_config",
                values: vec![
                    ("protocol_mapper_id", json!(id)),
                    ("value", json!(v)),
                    ("name", json!(k)),
                ],
            });
        }
    }
    writes.push(Write::Insert {
        table: "scope_mapping",
        values: vec![("client_id", json!(client.id)), ("role_id", json!(role.id))],
    });
    commit(writes).await
}

/// `component.getConfig().putSingle(key, value)` and `realm.updateComponent(component)`.
async fn put_config(component: &Component, key: &str, value: &str) -> Result<(), Stop> {
    let mut config = component.config.clone();
    keys::put(&mut config, key, value.to_owned());
    commit(config_rows(&component.id, &config)).await
}

/// A serialized `java.util.Map<String, String>` (`HashMap` / `LinkedHashMap.writeObject`: capacity and size as block
/// data, then each key and value), in stream order; a null value is `None`.
fn string_map(v: &Value) -> Option<Vec<(String, Option<String>)>> {
    let Value::Object {
        class, annotations, ..
    } = v
    else {
        return None;
    };
    if class != "java.util.HashMap" && class != "java.util.LinkedHashMap" {
        return None;
    }
    let items: Vec<&Value> = annotations
        .iter()
        .filter(|a| !matches!(a, Value::Block(_)))
        .collect();
    if items.len() % 2 != 0 {
        return None;
    }
    items
        .chunks(2)
        .map(|kv| {
            let Value::Str(k) = kv[0] else {
                return None;
            };
            let v = match kv[1] {
                Value::Str(s) => Some(s.clone()),
                Value::Null => None,
                _ => return None,
            };
            Some((k.clone(), v))
        })
        .collect()
}

/// The `groupsMapper` of the group mapper classes (`LDAPTestUtils.getSubcomponentByName(realm, ldapModel, "groupsMapper")`).
const GROUPS_MAPPER: &str = "groupsMapper";

/// `LDAPTestUtils.getGroupDescriptionLDAPAttrName(provider)`.
fn description_attribute(p: &crate::ldap::Provider<'_>) -> &'static str {
    if p.get("vendor") == Some("ad") {
        "displayName"
    } else {
        "description"
    }
}

/// `KeycloakModelUtils.findGroupByPath(session, realm, path)` over the realm's stored groups.
async fn group_by_path(
    realm: &Realm,
    path: &str,
) -> Result<Option<crate::admin::groups::GroupData>, Stop> {
    let all = crate::admin::groups::load_all(realm).await?;
    let id = crate::admin::groups::find_id_by_path(path, |parent, name| {
        all.iter()
            .find(|g| g.parent.as_deref() == parent && g.name == name)
            .map(|g| g.id.clone())
    });
    Ok(id.and_then(|id| all.into_iter().find(|g| g.id == id)))
}

/// `getGroupsStream()` of `session.users().getUserByUsername(realm, username)` (`local`: of
/// `userLocalStorage(session)`'s user, the stored memberships only); a null user is dereferenced.
async fn groups_of(
    realm: &Realm,
    username: &str,
    local: bool,
) -> Result<Vec<crate::users::Group>, Stop> {
    let user = if local {
        local_user(realm, username).await?
    } else {
        user_by_username(realm, username).await?
    };
    let user = user.ok_or(Thrown::NullPointer)?;
    // The group mappers' lazy proxy raises the directory's error when the groups are read.
    if let Some(e) = user.proxy_groups_error {
        return Err(Stop::Server(e));
    }
    Ok(user.groups)
}

/// `session.users().getGroupMembersStream(realm, group, first, max)` (`UserStorageManager`): the stored members by
/// username, then the user storage providers' and the `ldap` components' group mappers', the page of them.
async fn group_members(
    realm: &Realm,
    group: &crate::admin::groups::GroupData,
    first: i64,
    max: i64,
) -> Result<Vec<crate::users::User>, Stop> {
    let rows = crate::store::backend()
        .select("user_group_membership", &[("group_id", json!(group.id))])
        .await?;
    let mut users = Vec::new();
    for m in rows.iter() {
        if let Some(u) = crate::users::stored_in(&realm.id, m.str("user_id")).await? {
            users.push(u);
        }
    }
    users.sort_by(|a, b| a.username.cmp(&b.username));
    users.extend(crate::providers::custom_storage::group_members(&realm.id, &group.id).await?);
    users.extend(crate::ldap::mapper_members(realm, &group.name, Some(&group.id), false).await?);
    Ok(crate::admin::roles::paginate(users, Some(first), Some(max)))
}

/// Why `joinGroup` / `leaveGroup` threw.
enum Refusal {
    /// `ReadOnlyException`: a federated user of a provider without import, which no mapper took.
    ReadOnly,
    /// `ModelException` of a group mapper.
    Model(String),
}

/// `joinGroup` (`join`) or `leaveGroup` of `findGroupByPath(path)` by `getUserByUsername(realm, username)`: the
/// group mappers' proxy first, then the stored membership (`None` when it went through).
async fn change_membership(
    realm: &Realm,
    username: &str,
    path: &str,
    join: bool,
) -> Result<Option<Refusal>, Stop> {
    let user = user_by_username(realm, username)
        .await?
        .ok_or(Thrown::NullPointer)?;
    let group = group_by_path(realm, path)
        .await?
        .ok_or(Thrown::NullPointer)?;
    let done = match crate::ldap::route_group(realm, &user, &group, join).await {
        Some(Ok(crate::ldap::Routed::Done)) => true,
        Some(Ok(crate::ldap::Routed::Refused(m))) => return Ok(Some(Refusal::Model(m))),
        Some(Err(e)) => return Err(Stop::Server(e)),
        Some(Ok(crate::ldap::Routed::Database)) | None => false,
    };
    if !done {
        if crate::ldap::in_memory(realm, &user) {
            return Ok(Some(Refusal::ReadOnly));
        }
        let key = [("group_id", json!(group.id)), ("user_id", json!(user.id))];
        let member = !crate::store::backend()
            .select("user_group_membership", &key)
            .await?
            .is_empty();
        if join && !member {
            commit(vec![Write::Insert {
                table: "user_group_membership",
                values: vec![
                    ("group_id", json!(group.id)),
                    ("user_id", json!(user.id)),
                    ("membership_type", json!("UNMANAGED")),
                ],
            }])
            .await?;
        } else if !join && member {
            commit(vec![Write::Delete {
                table: "user_group_membership",
                key: key.to_vec(),
            }])
            .await?;
        }
    }
    crate::ldap::session::evict(&user.id);
    Ok(None)
}

/// The DN of a directory entry a lambda names.
async fn ldap_dn(
    realm: &Realm,
    p: &crate::ldap::Provider<'_>,
    model: &str,
    which: Ldap,
) -> Result<String, Stop> {
    Ok(match which {
        Ldap::Group(mapper, name) => {
            let m = subcomponent(realm, model, mapper).ok_or(Thrown::NullPointer)?;
            // The `LDAPObject` `createLDAPGroup` answered (or `loadLDAPGroupByName` found): its DN, which the
            // mapper's groups filter does not hide.
            crate::ldap::mappers::TestGroupMapper::of(p, m)?.dn_of(name)
        }
        Ldap::User(username) => {
            p.test_entry_by_username(username)
                .await?
                .ok_or(Thrown::NullPointer)?
                .dn
        }
        Ldap::UnderUsersDn(value) => {
            let (rdn, users) = p.test_rdn_and_users_dn();
            format!("{rdn}={value},{users}")
        }
        Ldap::BesideGroup(name, rdn) => {
            let group =
                Box::pin(ldap_dn(realm, p, model, Ldap::Group(GROUPS_MAPPER, name))).await?;
            let parent = group.split_once(',').map_or("", |(_, rest)| rest);
            format!("{rdn},{parent}")
        }
        Ldap::Dn(dn) => dn.to_owned(),
    })
}

/// `LDAPDn.equals`: the RDNs compared with attribute names case-insensitively (values as written).
fn same_dn(a: &str, b: &str) -> bool {
    let norm = |dn: &str| -> Vec<String> {
        dn.split(',')
            .map(|rdn| match rdn.split_once('=') {
                Some((k, v)) => format!("{}={}", k.trim().to_lowercase(), v.trim()),
                None => rdn.trim().to_owned(),
            })
            .collect()
    };
    norm(a) == norm(b)
}

/// `LDAPTestUtils.addLDAPUser`, then `updateLDAPPassword` when the user has a password.
async fn add_ldap_user(p: &crate::ldap::Provider<'_>, u: LdapUser) -> Result<(), Stop> {
    add_ldap_user_street(p, u, u.street).await
}

/// [`add_ldap_user`] with this street.
async fn add_ldap_user_street(
    p: &crate::ldap::Provider<'_>,
    u: LdapUser,
    street: Option<&str>,
) -> Result<(), Stop> {
    let mut attributes: Vec<(String, String)> = Vec::new();
    if let Some(v) = u.postal_code {
        attributes.push(("postal_code".to_owned(), v.to_owned()));
    }
    if let Some(v) = street {
        attributes.push(("street".to_owned(), v.to_owned()));
    }
    // The password change time is an LDAP attribute of the `LDAPObject` (no mapper); the rest go through the mappers.
    let mut raw: Vec<(String, String)> = Vec::new();
    for (k, v) in u.other {
        let target = if k.eq_ignore_ascii_case("pwdChangedTime") {
            &mut raw
        } else {
            &mut attributes
        };
        target.push(((*k).to_owned(), (*v).to_owned()));
    }
    let dn = p
        .add_test_entry_raw(
            u.username,
            Some(u.first),
            Some(u.last),
            u.email,
            &attributes,
            &raw,
        )
        .await?;
    if let Some(password) = u.password {
        p.update_test_password(&dn, password).await?;
    }
    Ok(())
}

/// A fetched `String`: JSON, or nothing (204) for null.
fn string_answer(value: Option<&str>) -> Answer {
    match value {
        Some(v) => Answer::Json(json_string(v)),
        None => Answer::Nothing,
    }
}

/// `LDAPTestUtils.addUserAttributeMapper`: a writable, optional `user-attribute-ldap-mapper`.
async fn user_attribute_mapper(
    realm: &Realm,
    parent: &str,
    name: &str,
    model_attribute: &str,
    ldap_attribute: &str,
) -> Result<(), Stop> {
    add_mapper(
        realm,
        parent,
        name,
        "user-attribute-ldap-mapper",
        &[
            ("user.model.attribute", model_attribute),
            (LDAP_ATTRIBUTE, ldap_attribute),
            ("read.only", "false"),
            ("always.read.value.from.ldap", "false"),
            (IS_MANDATORY_IN_LDAP, "false"),
        ],
    )
    .await
}

/// `KeycloakModelUtils.createComponentModel` + `realm.addComponentModel` of an LDAP mapper under `parent`.
async fn add_mapper(
    realm: &Realm,
    parent: &str,
    name: &str,
    provider_id: &str,
    config: &[(&str, &str)],
) -> Result<(), Stop> {
    // `RealmAdapter.addComponentModel`: a model without an id gets `KeycloakModelUtils.generateId()`, a UUID.
    let id = crate::crypto::uuid_v4();
    commit(super::super::ldap::component_rows(
        realm,
        &id,
        name,
        parent,
        provider_id,
        config,
    ))
    .await
}

/// `realm.addRole(name)`.
async fn add_realm_role(realm: &Realm, name: &str) -> Result<(), Stop> {
    commit(vec![Write::Insert {
        table: "keycloak_role",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("client_realm_constraint", json!(realm.id)),
            ("client_role", json!(false)),
            ("description", serde_json::Value::Null),
            ("name", json!(name)),
            ("realm_id", json!(realm.id)),
            ("client", serde_json::Value::Null),
            ("realm", serde_json::Value::Null),
        ],
    }])
    .await
}

/// `realm.addClient(clientId)` (`JpaClientProvider.addClient`): an enabled client with the entity's defaults and the
/// standard flow, nothing else.
async fn add_client(realm: &Realm, client_id: &str) -> Result<(), Stop> {
    if realm.client_by_client_id(client_id).is_some() {
        return Err(Stop::Server(format!(
            "org.keycloak.models.ModelDuplicateException: duplicate client {client_id}"
        )));
    }
    let null = serde_json::Value::Null;
    commit(vec![Write::Insert {
        table: "client",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("enabled", json!(true)),
            ("full_scope_allowed", json!(false)),
            ("client_id", json!(client_id)),
            ("not_before", json!(0)),
            ("public_client", json!(false)),
            ("secret", null.clone()),
            ("base_url", null.clone()),
            ("bearer_only", json!(false)),
            ("management_url", null.clone()),
            ("surrogate_auth_required", json!(false)),
            ("realm_id", json!(realm.id)),
            ("protocol", null.clone()),
            ("node_rereg_timeout", json!(0)),
            ("frontchannel_logout", json!(false)),
            ("consent_required", json!(false)),
            ("name", null.clone()),
            ("service_accounts_enabled", json!(false)),
            ("client_authenticator_type", null.clone()),
            ("root_url", null.clone()),
            ("description", null.clone()),
            ("registration_token", null),
            ("standard_flow_enabled", json!(true)),
            ("implicit_flow_enabled", json!(false)),
            ("direct_access_grants_enabled", json!(false)),
            ("always_display_in_console", json!(false)),
        ],
    }])
    .await
}

/// `LDAPTestUtils.addOrUpdateRoleLDAPMappers(realm, ldapModel, mode)`: the realm roles' `realmRolesMapper` under
/// `ou=RealmRoles` and the `finance` client's `financeRolesMapper` under `ou=FinanceRoles`, or their mode updated.
async fn role_mappers(realm: &Realm, model: &Component, mode: &'static str) -> Result<(), Stop> {
    let base_dn = keys::get(&model.config, "baseDn")
        .unwrap_or("null")
        .to_owned();
    for (name, ou, client) in [
        ("realmRolesMapper", "RealmRoles", None),
        ("financeRolesMapper", "FinanceRoles", Some("finance")),
    ] {
        // Each mapper sees the realm the previous one left.
        let realm = test_realm()?;
        if let Some(m) = subcomponent(&realm, &model.id, name) {
            update_component(m, &[(MODE, Some(mode))]).await?;
            continue;
        }
        let roles_dn = format!("ou={ou},{base_dn}");
        let mut config = vec![("roles.dn", roles_dn.as_str())];
        match client {
            None => config.push(("use.realm.roles.mapping", "true")),
            Some(c) => {
                config.push(("use.realm.roles.mapping", "false"));
                config.push(("client.id", c));
            }
        }
        config.push((MODE, mode));
        add_mapper(
            &realm,
            &model.id,
            name,
            crate::ldap::mappers::ROLE_MAPPER,
            &config,
        )
        .await?;
    }
    let _ = realm;
    Ok(())
}

/// The role a [`RoleRef`] names in the realm, if any.
fn find_role(realm: &Realm, r: RoleRef) -> Option<&crate::realm::model::Role> {
    let (name, client_id) = r.parts();
    find_role_named(realm, name, client_id)
}

/// `realm.getRole(name)` (`client_id` `None`) or `getClientByClientId(client_id).getRole(name)`.
fn find_role_named<'a>(
    realm: &'a Realm,
    name: &str,
    client_id: Option<&str>,
) -> Option<&'a crate::realm::model::Role> {
    let client = match client_id {
        None => None,
        Some(c) => Some(realm.client_by_client_id(c)?.id.as_str()),
    };
    realm
        .roles
        .values()
        .find(|role| role.client.as_deref() == client && role.name == name)
}

impl RoleRef {
    /// The role's name and its client's `clientId` (`None` for a realm role).
    fn parts(self) -> (&'static str, Option<&'static str>) {
        match self {
            RoleRef::Realm(name) => (name, None),
            RoleRef::Client(client_id, name) => (name, Some(client_id)),
        }
    }
}

/// The names of these role ids in the realm (an id the realm lacks is left out).
fn role_names<'a>(realm: &Realm, ids: impl Iterator<Item = &'a String>) -> Vec<String> {
    ids.filter_map(|id| realm.roles.values().find(|r| &r.id == id))
        .map(|r| r.name.clone())
        .collect()
}

/// `grantRole` (`grant`) or `deleteRoleMapping` of `getUserByUsername(realm, username)`: the role mappers' proxy
/// first, then the stored mapping. `Some` is a `ModelException`'s message.
async fn change_role(
    realm: &Realm,
    username: &str,
    role: RoleRef,
    grant: bool,
) -> Result<Option<String>, Stop> {
    let (name, client_id) = role.parts();
    change_role_named(realm, username, name, client_id, grant).await
}

/// [`change_role`] of the role `name` (of the client `client_id`).
async fn change_role_named(
    realm: &Realm,
    username: &str,
    name: &str,
    client_id: Option<&str>,
    grant: bool,
) -> Result<Option<String>, Stop> {
    let user = user_by_username(realm, username)
        .await?
        .ok_or(Thrown::NullPointer)?;
    // The proxy may have created a role: read the realm again.
    let realm = test_realm()?;
    let role = find_role_named(&realm, name, client_id).ok_or(Thrown::NullPointer)?;
    let done =
        match crate::ldap::route_role(&realm, &user, &role.name, role.client.as_deref(), grant)
            .await
        {
            Some(Ok(crate::ldap::Routed::Done)) => true,
            Some(Ok(crate::ldap::Routed::Refused(m))) => return Ok(Some(m)),
            Some(Err(e)) => return Err(Stop::Server(e)),
            Some(Ok(crate::ldap::Routed::Database)) | None => false,
        };
    if !done {
        if crate::ldap::in_memory(&realm, &user) {
            return Err(Stop::Server(format!(
                "org.keycloak.storage.ReadOnlyException: user {username} is read-only"
            )));
        }
        let key = [("role_id", json!(role.id)), ("user_id", json!(user.id))];
        let mapped = !crate::store::backend()
            .select("user_role_mapping", &key)
            .await?
            .is_empty();
        if grant && !mapped {
            commit(vec![Write::Insert {
                table: "user_role_mapping",
                values: key.to_vec(),
            }])
            .await?;
        } else if !grant && mapped {
            commit(vec![Write::Delete {
                table: "user_role_mapping",
                key: key.to_vec(),
            }])
            .await?;
        }
    }
    crate::ldap::session::evict(&user.id);
    Ok(None)
}

/// The role ids of the user's mappings in `view` (`local`: of `userLocalStorage(session)`'s user, the stored
/// mappings only), with the realm as it stands after the load (the proxy may create roles).
async fn role_mappings(
    username: &str,
    local: bool,
    view: View,
) -> Result<(Arc<Realm>, Vec<String>), Stop> {
    let realm = test_realm()?;
    let user = if local {
        local_user(&realm, username).await?
    } else {
        user_by_username(&realm, username).await?
    };
    let user = user.ok_or(Thrown::NullPointer)?;
    // The role mappers' lazy proxy raises the directory's error when the mappings are read.
    if let Some(e) = user.proxy_roles_error {
        return Err(Stop::Server(e));
    }
    let realm = test_realm()?;
    let container = match view {
        View::All => None,
        View::Realm => Some(None),
        View::Client(client_id) => Some(Some(
            realm
                .client_by_client_id(client_id)
                .ok_or(Thrown::NullPointer)?
                .id
                .clone(),
        )),
    };
    let ids = user
        .role_ids
        .into_iter()
        .filter(|id| match &container {
            None => true,
            Some(c) => realm
                .roles
                .values()
                .find(|r| &r.id == id)
                .is_some_and(|r| r.client == *c),
        })
        .collect();
    Ok((realm, ids))
}

/// `session.users().getRoleMembersStream(realm, role)` (`UserStorageManager`): the stored members, then the `ldap`
/// components' role mappers'.
async fn role_members(
    realm: &Realm,
    role: &crate::realm::model::Role,
) -> Result<Vec<crate::users::User>, Stop> {
    let rows = crate::store::backend()
        .select("user_role_mapping", &[("role_id", json!(role.id))])
        .await?;
    let mut users = Vec::new();
    for m in rows.iter() {
        if let Some(u) = crate::users::stored_in(&realm.id, m.str("user_id")).await? {
            users.push(u);
        }
    }
    users.extend(crate::ldap::mapper_members(realm, &role.name, None, true).await?);
    Ok(users)
}

/// `session.users().addUser(realm, username)`: `LDAPStorageProvider.addUser` when the `ldap` provider synchronises
/// registrations (the entry added, the local user linked with import, `proxy.grantRole(realm.getDefaultRole())`),
/// else a local user with the realm's defaults.
async fn register_user(realm: &Realm, username: &str) -> Result<(), Stop> {
    let Some(crate::ldap::Registrar::Ldap(p)) = crate::ldap::registrar(realm, username).await?
    else {
        super::super::ldap::add_bare_user_now(realm, username).await?;
        return Ok(());
    };
    let lower = username.to_lowercase();
    let registration = crate::ldap::Registration {
        username: &lower,
        email: None,
        first_name: None,
        last_name: None,
        enabled: false,
        email_verified: false,
        attributes: &[],
    };
    let (uuid, dn) = p
        .register_model(&registration)
        .await
        .map_err(|e| Stop::Server(format!("{}: {}", e.message, e.cause)))?;
    if p.import_enabled() {
        super::super::ldap::add_linked_user_now(
            realm,
            &lower,
            &p.component.id,
            &[
                (crate::ldap::LDAP_ID, uuid.as_str()),
                (crate::ldap::LDAP_ENTRY_DN, dn.as_str()),
            ],
        )
        .await?;
    }
    commit(Vec::new()).await?;
    let realm = test_realm()?;
    let user = user_by_username(&realm, &lower)
        .await?
        .ok_or(Thrown::NullPointer)?;
    // `proxy.grantRole(realm.getDefaultRole())`, then `realm.getDefaultGroupsStream().forEach(proxy::joinGroup)`
    // . With import `add_linked_user_now` stored the database's share (`JpaUserProvider.addUser`); without,
    // `InMemoryUserAdapter` keeps it for the session only, which outlives nothing here.
    crate::ldap::grant_default_role(&realm, &user)
        .await
        .map_err(|m| Stop::Server(format!("org.keycloak.models.ModelException: {m}")))?;
    let defaults = crate::admin::users::default_groups(&realm)
        .await
        .map_err(|m| Stop::Server(format!("org.keycloak.models.ModelException: {m}")))?;
    crate::ldap::join_default_groups(&realm, &user, &defaults)
        .await
        .map_err(|m| Stop::Server(format!("org.keycloak.models.ModelException: {m}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The class's serializable lambdas ported here are each listed once.
    #[test]
    fn every_listed_lambda_is_listed_once() {
        for table in [
            PROVIDERS_INTEGRATION_LAMBDAS,
            PROVIDERS_INTEGRATION_NO_IMPORT_LAMBDAS,
            READ_ONLY_LAMBDAS,
            ADMIN_REST_LAMBDAS,
            ACCOUNT_REST_LAMBDAS,
            USER_PROFILE_LAMBDAS,
            SAML_LETTER_CASE_LAMBDAS,
            PAGINATION_LAMBDAS,
            PAGINATION_NO_IMPORT_LAMBDAS,
            SYNC_LAMBDAS,
            GROUP_MAPPER_LAMBDAS,
            GROUP_MAPPER_SYNC_LAMBDAS,
            GROUP_MAPPER_PATH_LAMBDAS,
            GROUP_MAPPER_2WAY_LAMBDAS,
            GROUP_MAPPER_MEMBER_OF_LAMBDAS,
            HARDCODED_GROUP_LAMBDAS,
            SPECIAL_CHARS_LAMBDAS,
            ROLE_MAPPINGS_LAMBDAS,
            ROLE_MAPPINGS_NO_IMPORT_LAMBDAS,
            ROLE_MAPPER_LAMBDAS,
            HARDCODED_ROLE_LAMBDAS,
            MULTIPLE_ATTRIBUTES_LAMBDAS,
            MULTIPLE_ATTRIBUTES_NO_IMPORT_LAMBDAS,
            BINARY_ATTRIBUTES_LAMBDAS,
            FULL_NAME_MAPPER_LAMBDAS,
            HARDCODED_ATTRIBUTE_LAMBDAS,
            USER_PROPERTIES_MAPPING_LAMBDAS,
            USERNAME_ATTRIBUTE_LAMBDAS,
            NO_MSAD_LAMBDAS,
            NO_CACHE_LAMBDAS,
            COUNT_QUERY_LAMBDAS,
            EXTERNAL_CHANGES_LAMBDAS,
            LEGACY_IMPORT_LAMBDAS,
            PASSWORD_MODIFY_LAMBDAS,
            MULTIPLE_CREDENTIAL_LAMBDAS,
            USER_LOGIN_LAMBDAS,
            GRACEFUL_DEGRADATION_LAMBDAS,
        ] {
            for (m, _) in table {
                let n = table.iter().filter(|(o, _)| o == m).count();
                assert_eq!(n, 1, "{m}");
                assert!(m.starts_with("lambda$"), "{m}");
            }
        }
    }

    #[test]
    fn captured_strings_are_taken_by_index() {
        let m = "lambda$testSearchWithCustomLDAPFilter$ae0de9a8$1";
        let two = [Value::Str("id5".into()), Value::Str("id7".into())];
        let r = recognise(PROVIDERS_INTEGRATION, m, &two).unwrap();
        assert_eq!(r.captured, ["id5", "id7"]);
        assert!(recognise(PROVIDERS_INTEGRATION, m, &two[..1]).is_none());
        let g = "lambda$testHardcodedGroupMapper$59a09bc5$2";
        assert!(recognise(PROVIDERS_INTEGRATION, g, &two[..1]).is_some());
        // The no-import subclass's own lambdas are its own; the inherited ones stay the superclass's.
        let own = "lambda$testFullNameMapperWriteOnly$78cdb781$1";
        assert!(recognise(PROVIDERS_INTEGRATION_NO_IMPORT, own, &[]).is_some());
        assert!(recognise(PROVIDERS_INTEGRATION, own, &[]).is_none());
    }

    /// The group mapper classes' serializable lambdas, as `javap -p` lists them over the 26.5.3 tests JAR, are all recognised, except test07 of `LDAPGroupMapperSyncTest` (`@Ignore`d upstream).
    /// `javap -p` over the 26.5.3 tests JAR: every lambda of the four role mapper classes (none captures anything).
    #[test]
    fn every_role_mapper_lambda_is_recognised() {
        let javap: &[(&str, &[&str])] = &[
            (
                ROLE_MAPPINGS_TEST,
                &[
                    "afterImportTestRealm$26a8868a$1",
                    "afterImportTestRealm$26a8868a$2",
                    "test01_ldapOnlyRoleMappings$26a8868a$1",
                    "test02_readOnlyRoleMappings$26a8868a$1",
                    "test02_readOnlyRoleMappings$26a8868a$2",
                    "test03_importRoleMappings$26a8868a$1",
                    "test04_syncRoleMappings$26a8868a$1",
                    "test04_syncRoleMappings$26a8868a$2",
                    "test04_syncRoleMappings$26a8868a$3",
                    "test04_syncRoleMappings$26a8868a$4",
                    "test04_syncRoleMappings$26a8868a$5",
                    "test05_getRolesFromUserMemberOfStrategyTest$26a8868a$1",
                    "test05_getRolesFromUserMemberOfStrategyTest$26a8868a$2",
                    "test06_newUserDefaultRolesImportModeTest$26a8868a$1",
                ],
            ),
            (
                ROLE_MAPPINGS_NO_IMPORT_TEST,
                &[
                    "afterImportTestRealm$26a8868a$1",
                    "afterImportTestRealm$26a8868a$2",
                    "test01ReadMappings$26a8868a$1",
                    "test01ReadMappings$26a8868a$2",
                    "test01ReadMappings$26a8868a$3",
                    "test02WriteMappings$26a8868a$1",
                    "test02WriteMappings$26a8868a$2",
                    "test03_newUserDefaultRolesNoImportModeTest$26a8868a$1",
                ],
            ),
            (
                ROLE_MAPPER_TEST,
                &[
                    "test01RoleMapperRealmRoles$26a8868a$1",
                    "test02RoleMapperClientRoles$26a8868a$1",
                    "test03RoleMapperClientRoles$26a8868a$1",
                ],
            ),
            (HARDCODED_ROLE_TEST, &["testCompositeRoles$26a8868a$1"]),
        ];
        let mut n = 0;
        for (class, methods) in javap {
            for m in *methods {
                let name = format!("lambda${m}");
                assert!(recognise(class, &name, &[]).is_some(), "{class} {name}");
                n += 1;
            }
        }
        assert_eq!(n, 26);
    }

    /// the attribute and mapper classes' lambdas (`javap -p` of each class), with the number of strings
    /// each captures. Not ported: `LDAPHardcodedAttributeTest.testConfigInvalid` (its expected
    /// `ComponentValidationException` has no serialized form here), `LDAPUserProfileTest`'s AD-only body and its
    /// `testMultipleLDAPProviders` (patch-queue.md).
    #[test]
    fn every_attribute_class_lambda_is_recognised() {
        let mapper = |c: &str| format!("org.keycloak.testsuite.federation.ldap.{c}");
        let lambdas: &[(&str, &str, usize)] = &[
            (
                "LDAPMultipleAttributesTest",
                "afterImportTestRealm$26a8868a$1",
                0,
            ),
            ("LDAPMultipleAttributesTest", "testUserImport$26a8868a$1", 0),
            ("LDAPMultipleAttributesTest", "testModel$26a8868a$1", 0),
            ("LDAPMultipleAttributesTest", "testModel$26a8868a$2", 0),
            ("LDAPMultipleAttributesTest", "testModel$26a8868a$3", 0),
            (
                "noimport.LDAPMultipleAttributesNoImportTest",
                "testUserImport$26a8868a$1",
                0,
            ),
            (
                "LDAPBinaryAttributesTest",
                "afterImportTestRealm$26a8868a$1",
                0,
            ),
            (
                "LDAPBinaryAttributesTest",
                "test01InvalidMapperConfiguration$26a8868a$1",
                0,
            ),
            ("LDAPBinaryAttributesTest", "addPhotoMapper$1728edc$1", 0),
            ("LDAPBinaryAttributesTest", "test02ReadOnly$e7162a64$1", 1),
            (
                "LDAPBinaryAttributesTest",
                "test03WritableMapper$c756d11d$1",
                1,
            ),
            (
                "LDAPProvidersFullNameMapperTest",
                "afterImportTestRealm$26a8868a$1",
                0,
            ),
            (
                "LDAPHardcodedAttributeTest",
                "afterImportTestRealm$26a8868a$1",
                0,
            ),
            (
                "LDAPHardcodedAttributeTest",
                "testHarcodedMapper$26a8868a$1",
                0,
            ),
            (
                "LDAPUserPropertiesMappingTest",
                "afterImportTestRealm$26a8868a$1",
                0,
            ),
            (
                "LDAPUserPropertiesMappingTest",
                "createAndReadUser$26a8868a$1",
                0,
            ),
            (
                "LdapUsernameAttributeTest",
                "afterImportTestRealm$26a8868a$1",
                0,
            ),
            ("LDAPNoMSADTest", "afterImportTestRealm$26a8868a$1", 0),
            (
                "LDAPNoMSADTest",
                "testUpdateWithUnmappedRdnAttribute$26a8868a$1",
                0,
            ),
            (
                "LDAPNoMSADTest",
                "testUpdateWithUnmappedRdnAttribute$26a8868a$2",
                0,
            ),
            ("LDAPNoMSADTest", "testMultivaluedRDN$26a8868a$1", 0),
            ("LDAPNoCacheTest", "afterImportTestRealm$26a8868a$1", 0),
            ("LDAPNoCacheTest", "changeEmailAddressInLDAP$f83efe3$1", 1),
            (
                "LDAPNoCacheTest",
                "checkEmailAddressMultipleVariants$48224fad$1",
                2,
            ),
            (
                "LDAPNoCacheTest",
                "lookupByAttributeAfterImportWithAttributeValueAlwaysReadFromLdapMustSucceed$26a8868a$1",
                0,
            ),
            ("LDAPCountQueryTest", "afterImportTestRealm$f324cbcc$1", 2),
            (
                "LDAPExternalChangesTest",
                "failAuthenticationIfEmailDifferentThanExternalStorage$26a8868a$1",
                0,
            ),
            (
                "LDAPExternalChangesTest",
                "failAuthenticationIfEmailDifferentThanExternalStorage$2aa4209f$1",
                1,
            ),
            (
                "LDAPExternalChangesTest",
                "failAuthenticationIfUsernameDifferentThanExternalStorage$ff76d39$1",
                1,
            ),
            (
                "LDAPExternalChangesTest",
                "failAuthenticationIfUsernameDifferentThanExternalStorage$b0377e18$1",
                2,
            ),
            ("LDAPLegacyImportTest", "afterImportTestRealm$26a8868a$1", 0),
            (
                "LDAPPasswordModifyExtensionTest",
                "afterImportTestRealm$26a8868a$1",
                0,
            ),
            (
                "LDAPPasswordModifyExtensionTest",
                "afterImportTestRealm$26a8868a$2",
                0,
            ),
            (
                "LDAPUserMultipleCredentialTest",
                "afterImportTestRealm$26a8868a$1",
                0,
            ),
            (
                "LDAPUserMultipleCredentialTest",
                "configureBrowserFlowWithAlternativeCredentials$a47537df$1",
                0,
            ),
            (
                "LDAPUserMultipleCredentialTest",
                "configureBrowserFlowWithAlternativeCredentials$a47537df$2",
                0,
            ),
            ("LDAPUserLoginTest", "afterImportTestRealm$26a8868a$1", 0),
            (
                "LDAPUserLoginTest",
                "loginLDAPUserAuthenticationSimpleDeleteLDAPUser$26a8868a$1",
                0,
            ),
            (
                "LDAPUserLoginTest",
                "loginLDAPUserAuthenticationSimpleDeleteLDAPUser$26a8868a$2",
                0,
            ),
            (
                "UserStorageGracefulDegradationLdapTest",
                "testLoginWithEmbeddedLDAPFailure$26a8868a$1",
                0,
            ),
            (
                "UserStorageGracefulDegradationLdapTest",
                "testLoginWithEmbeddedLDAPFailure$26a8868a$2",
                0,
            ),
            (
                "UserStorageGracefulDegradationLdapTest",
                "testLoginWithEmbeddedLDAPFailure$cffd639a$1",
                1,
            ),
            (
                "LDAPUserProfileTest",
                "testUsernameRespectFormatFromExternalStore$8809bd7b$1",
                0,
            ),
            (
                "LDAPUserProfileTest",
                "testUsernameRespectFormatFromExternalStoreAD$8809bd7b$1",
                0,
            ),
            (
                "LDAPUserProfileTest",
                "testUsernameRespectFormatFromExternalStore$3e15afd0$1",
                1,
            ),
        ];
        let mut methods: Vec<String> = Vec::new();
        for m in [
            "testUpdatingFirstNameAndLastNamePropagatesToFullnameMapper",
            "testUpdatingAttributesWorksEvenWithEmptyAttributes",
            "testMultiValuedAttributes",
        ] {
            for n in 1..=3 {
                methods.push(format!("{m}$26a8868a${n}"));
            }
        }
        let mut all: Vec<(&str, String, usize)> = lambdas
            .iter()
            .map(|(c, m, n)| (*c, (*m).to_owned(), *n))
            .collect();
        all.extend(
            methods
                .into_iter()
                .map(|m| ("LDAPProvidersFullNameMapperTest", m, 0)),
        );
        for m in ["testUsernameChange", "testUsernameChangeAlreadyExists"] {
            for n in 1..=4 {
                all.push(("LdapUsernameAttributeTest", format!("{m}$26a8868a${n}"), 0));
            }
        }
        for (class, method, n) in all {
            let args: Vec<Value> = (0..n).map(|i| Value::Str(format!("s{i}"))).collect();
            let name = format!("lambda${method}");
            assert!(
                recognise(&mapper(class), &name, &args).is_some(),
                "{class} {name}"
            );
            // A different number of captured strings is another lambda.
            let more: Vec<Value> = (0..=n).map(|i| Value::Str(format!("s{i}"))).collect();
            assert!(
                recognise(&mapper(class), &name, &more).is_none(),
                "{class} {name} +1"
            );
        }
    }

    #[test]
    fn every_sync_test_lambda_is_recognised() {
        // `javap -p LDAPSyncTest.class`: its serializable lambdas (`LDAPVaultCredentialsTest` has none of its own).
        let plain = [
            "afterImportTestRealm$26a8868a$1",
            "afterImportTestRealm$26a8868a$2",
            "test01LDAPSync$26a8868a$1",
            "test01LDAPSync$26a8868a$2",
            "test01LDAPSync$26a8868a$3",
            "test01LDAPSync$26a8868a$4",
            "test01LDAPSync$26a8868a$5",
            "test01LDAPSync$26a8868a$6",
            "test01LDAPSync$26a8868a$7",
            "test01LDAPSync$26a8868a$8",
            "test02duplicateUsernameAndEmailSync$26a8868a$1",
            "test02duplicateUsernameAndEmailSync$26a8868a$2",
            "test02duplicateUsernameAndEmailSync$26a8868a$3",
            "test02duplicateUsernameAndEmailSync$26a8868a$4",
            "testSyncAfterDeletingUserInLDAPWithSameEmail$26a8868a$1",
            "testSyncAfterDeletingUserInLDAPWithSameEmail$26a8868a$2",
            "testSyncAfterDeletingUserInLDAPWithSameEmail$26a8868a$3",
            "test03LDAPSyncWhenUsernameChanged$26a8868a$1",
            "test03LDAPSyncWhenUsernameChanged$26a8868a$2",
            "test03LDAPSyncWhenUsernameChanged$26a8868a$3",
            "test04SameUUIDAndUsernameSync$63e2454a$1",
            "test04SameUUIDAndUsernameSync$26a8868a$1",
            "test04SameUUIDAndUsernameSync$26a8868a$2",
            "test04SameUUIDAndUsernameSync$26a8868a$3",
            "test05MissingLDAPUsernameSync$3b8c0c8f$1",
            "test05MissingLDAPUsernameSync$26a8868a$1",
            "test05MissingLDAPUsernameSync$26a8868a$2",
            "test08LDAPGroupSyncAfterGroupRename$26a8868a$1",
            "test08LDAPGroupSyncAfterGroupRename$26a8868a$2",
            "test08LDAPGroupSyncAfterGroupRename$26a8868a$3",
            "test08LDAPGroupSyncAfterGroupRename$26a8868a$4",
            "test09MembershipUsingDifferentAttributes$c0930f47$1",
            "test09MembershipUsingDifferentAttributes$26a8868a$1",
            "test09MembershipUsingDifferentAttributes$26a8868a$2",
            "test09MembershipUsingDifferentAttributes$26a8868a$3",
        ];
        for m in plain {
            let name = format!("lambda${m}");
            assert!(recognise(SYNC_TEST, &name, &[]).is_some(), "{name}");
        }
        let email = recognise(
            SYNC_TEST,
            "lambda$testSyncAfterDeletingUserInLDAPWithSameEmail$beb10e9c$1",
            &[Value::Str("luser11@email.org".into())],
        )
        .expect("captured email");
        assert_eq!(email.captured, ["luser11@email.org"]);
        // `previousConf`, as Jackson reads the fetch's JSON back: a `LinkedHashMap` with a null value.
        let map = Value::Object {
            class: "java.util.LinkedHashMap".into(),
            fields: Vec::new(),
            annotations: vec![
                Value::Block(vec![0, 0, 0, 16, 0, 0, 0, 2]),
                Value::Str("usersDn".into()),
                Value::Str("ou=People,dc=keycloak,dc=org".into()),
                Value::Str("rdnLDAPAttribute".into()),
                Value::Null,
            ],
        };
        let revert = recognise(
            SYNC_TEST,
            "lambda$test09MembershipUsingDifferentAttributes$cf1b5484$1",
            &[map],
        )
        .expect("captured map");
        assert_eq!(
            revert.captured_map,
            [
                (
                    "usersDn".to_owned(),
                    Some("ou=People,dc=keycloak,dc=org".to_owned())
                ),
                ("rdnLDAPAttribute".to_owned(), None),
            ]
        );
        assert_eq!(plain.len() + 2, 37);
    }

    #[test]
    fn every_group_mapper_lambda_is_recognised() {
        let javap: &[(&str, &[&str])] = &[
            (
                GROUP_MAPPER_TEST,
                &[
                    "test01_ldapOnlyGroupMappings$81ac7514$1",
                    "test01_ldapOnlyGroupMappings$81ac7514$2",
                    "test01_ldapOnlyGroupMappings$81ac7514$3",
                    "test02_readOnlyGroupMappings$81ac7514$1",
                    "test02_readOnlyGroupMappings$81ac7514$2",
                    "test02_readOnlyGroupMappings$81ac7514$3",
                    "test02_readOnlyGroupMappings$81ac7514$4",
                    "test02_readOnlyGroupMappings$81ac7514$5",
                    "test02_readOnlyGroupMappings$81ac7514$6",
                    "test02_readOnlyGroupMappings$81ac7514$7",
                    "test03_importGroupMappings$26a8868a$1",
                    "test04_groupReferencingNonExistentMember$26a8868a$1",
                    "test05_getGroupsFromUserMemberOfStrategyTest$26a8868a$1",
                    "test05_getGroupsFromUserMemberOfStrategyTest$26a8868a$2",
                    "test05_DoNotResolveGroupsIfMemberOfNotChildOfGroupBaseDN$26a8868a$1",
                    "test05_DoNotResolveGroupsIfMemberOfNotChildOfGroupBaseDN$26a8868a$2",
                    "test05_DoNotResolveGroupsIfMemberOfNotChildOfGroupBaseDN$26a8868a$3",
                    "test05_DoNotResolveGroupsIfMemberOfHasEmptyValue$26a8868a$1",
                    "test05_DoNotResolveGroupsIfMemberOfHasEmptyValue$26a8868a$2",
                    "test05_DoNotResolveGroupsIfMemberOfHasEmptyValue$26a8868a$3",
                    "test06_addingUserToNewKeycloakGroup$26a8868a$1",
                    "test06_addingUserToNewKeycloakGroup$26a8868a$2",
                    "test06_addingUserToNewKeycloakGroup$26a8868a$3",
                    "test07_newUserDefaultGroupsImportModeTest$26a8868a$1",
                    "test08_ldapOnlyGroupMappingsRanged$26a8868a$1",
                    "test09_emptyMemberOnDeletionWorks$26a8868a$1",
                    "test10_multipleGroupMappersInDifferentPaths$26a8868a$1",
                    "test10_multipleGroupMappersInDifferentPaths$26a8868a$2",
                    "test10_multipleGroupMappersInDifferentPaths$26a8868a$3",
                    "test10_multipleGroupMappersInDifferentPaths$26a8868a$4",
                    "test11_fetchUsersGroupsWithPaginationAndInvalidBatchSize$26a8868a$1",
                    "test11_fetchUsersGroupsWithPaginationAndInvalidBatchSize$26a8868a$2",
                ],
            ),
            (
                GROUP_MAPPER_SYNC_TEST,
                &[
                    "afterImportTestRealm$26a8868a$1",
                    "before$26a8868a$1",
                    "testSyncNoPreserveGroupInheritance$26a8868a$1",
                    "testSyncNoPreserveGroupInheritance$26a8868a$2",
                    "testSyncNoPreserveGroupInheritance$26a8868a$3",
                    "testSyncNoPreserveGroupInheritance$26a8868a$4",
                    "testSyncNoPreserveGroupInheritance$26a8868a$5",
                    "test02_syncNoPreserveGroupInheritanceWithOneGroupMissing$26a8868a$1",
                    "test03_syncWithGroupInheritance$26a8868a$1",
                    "test04_syncWithDropNonExistingGroups$26a8868a$1",
                    "test05_syncNoPreserveGroupInheritanceWithLazySync$26a8868a$1",
                    "test05_syncNoPreserveGroupInheritanceWithLazySync$26a8868a$2",
                    "test05_syncNoPreserveGroupInheritanceWithLazySync$26a8868a$3",
                    "test08_flatSynchWithBatchSizeLessThanNumberOfGroups$26a8868a$1",
                    "test08_flatSynchWithBatchSizeLessThanNumberOfGroups$26a8868a$2",
                    "test08_flatSynchWithBatchSizeLessThanNumberOfGroups$26a8868a$3",
                ],
            ),
            (
                GROUP_MAPPER_PATH_TEST,
                &[
                    "afterImportTestRealm$26a8868a$1",
                    "before$26a8868a$1",
                    "test01_syncWithGroupInheritance$26a8868a$1",
                    "test02_syncWithDropNonExistingGroups$26a8868a$1",
                ],
            ),
            (
                GROUP_MAPPER_2WAY_TEST,
                &[
                    "afterImportTestRealm$26a8868a$1",
                    "before$26a8868a$1",
                    "test01_syncNoPreserveGroupInheritance$26a8868a$1",
                    "test01_syncNoPreserveGroupInheritance$26a8868a$2",
                    "test01_syncNoPreserveGroupInheritance$26a8868a$3",
                    "test01_syncNoPreserveGroupInheritance$26a8868a$4",
                    "test02_syncWithGroupInheritance$26a8868a$1",
                    "test02_syncWithGroupInheritance$26a8868a$2",
                    "test02_syncWithGroupInheritance$26a8868a$3",
                ],
            ),
            (
                GROUP_MAPPER_MEMBER_OF_TEST,
                &[
                    "getGroupsFromUserMemberOfStrategyWithFilterTest$26a8868a$1",
                    "getGroupsFromUserMemberOfStrategyWithFilterTest$26a8868a$2",
                ],
            ),
            (HARDCODED_GROUP_TEST, &["testCompositeGroups$26a8868a$1"]),
            (
                SPECIAL_CHARS_TEST,
                &[
                    "afterImportTestRealm$26a8868a$1",
                    "test03_specialCharUserJoiningSpecialCharGroup$26a8868a$1",
                    "test04_loginWithSpecialCharacterUsingSameUUIDThanUsernameAttribute$63e2454a$1",
                ],
            ),
        ];
        for (class, methods) in javap {
            for m in *methods {
                let name = format!("lambda${m}");
                assert!(recognise(class, &name, &[]).is_some(), "{class} {name}");
            }
        }
        // test11's revert captures the configured batch size.
        let revert = "lambda$test11_fetchUsersGroupsWithPaginationAndInvalidBatchSize$6618ef9b$1";
        assert!(recognise(GROUP_MAPPER_TEST, revert, &[]).is_none());
        let r = recognise(GROUP_MAPPER_TEST, revert, &[Value::Str("3".into())]).unwrap();
        assert_eq!(r.captured, ["3"]);
    }

    #[test]
    fn dns_compare_with_attribute_names_ignoring_case() {
        assert!(same_dn(
            "uid=mary,ou=People,dc=keycloak,dc=org",
            "UID=mary, ou=People,DC=keycloak,dc=org"
        ));
        assert!(!same_dn(
            "uid=mary,ou=People,dc=keycloak,dc=org",
            "uid=john,ou=People,dc=keycloak,dc=org"
        ));
        assert!(same_dn(
            "cn=empty-membership-placeholder",
            "CN=empty-membership-placeholder"
        ));
    }

    #[test]
    fn a_captured_boolean_picks_the_user() {
        let m = "lambda$afterImportTestRealm$e36983c5$1";
        let boxed = Value::Object {
            class: "java.lang.Boolean".into(),
            fields: vec![("value".into(), Value::Bool(true))],
            annotations: vec![],
        };
        let r = recognise(ACCOUNT_REST_TEST, m, &[boxed]).unwrap();
        assert_eq!(r.captured, ["true"]);
        assert!(recognise(ACCOUNT_REST_TEST, m, &[Value::Str("x".into())]).is_none());
    }

    #[test]
    fn a_capturing_lambda_needs_its_string() {
        let m = "lambda$testSyncRegistrationEmailRDNNoDefault$f4fd07dd$1";
        assert!(recognise(PROVIDERS_INTEGRATION, m, &[]).is_none());
        let r = recognise(PROVIDERS_INTEGRATION, m, &[Value::Str("uid=x".into())]).unwrap();
        assert_eq!(r.captured, ["uid=x"]);
        assert!(
            recognise(
                PROVIDERS_INTEGRATION,
                "lambda$afterImportTestRealm$26a8868a$1",
                &[]
            )
            .is_some()
        );
        assert!(
            recognise(
                "org.keycloak.testsuite.Other",
                "lambda$afterImportTestRealm$26a8868a$1",
                &[]
            )
            .is_none()
        );
    }
}
