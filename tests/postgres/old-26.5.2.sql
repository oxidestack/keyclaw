--
-- PostgreSQL database dump
--


-- Dumped from database version 18.1
-- Dumped by pg_dump version 18.1

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: admin_event_entity; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_event_entity (
    id character varying(36) NOT NULL,
    admin_event_time bigint,
    realm_id character varying(255),
    operation_type character varying(255),
    auth_realm_id character varying(255),
    auth_client_id character varying(255),
    auth_user_id character varying(255),
    ip_address character varying(255),
    resource_path character varying(2550),
    representation text,
    error character varying(255),
    resource_type character varying(64),
    details_json text
);


--
-- Name: associated_policy; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.associated_policy (
    policy_id character varying(36) NOT NULL,
    associated_policy_id character varying(36) NOT NULL
);


--
-- Name: authentication_execution; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.authentication_execution (
    id character varying(36) NOT NULL,
    alias character varying(255),
    authenticator character varying(36),
    realm_id character varying(36),
    flow_id character varying(36),
    requirement integer,
    priority integer,
    authenticator_flow boolean DEFAULT false NOT NULL,
    auth_flow_id character varying(36),
    auth_config character varying(36)
);


--
-- Name: authentication_flow; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.authentication_flow (
    id character varying(36) NOT NULL,
    alias character varying(255),
    description character varying(255),
    realm_id character varying(36),
    provider_id character varying(36) DEFAULT 'basic-flow'::character varying NOT NULL,
    top_level boolean DEFAULT false NOT NULL,
    built_in boolean DEFAULT false NOT NULL
);


--
-- Name: authenticator_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.authenticator_config (
    id character varying(36) CONSTRAINT authenticator_id_not_null NOT NULL,
    alias character varying(255),
    realm_id character varying(36)
);


--
-- Name: authenticator_config_entry; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.authenticator_config_entry (
    authenticator_id character varying(36) CONSTRAINT authenticator_config_authenticator_id_not_null NOT NULL,
    value text,
    name character varying(255) CONSTRAINT authenticator_config_name_not_null NOT NULL
);


--
-- Name: broker_link; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.broker_link (
    identity_provider character varying(255) NOT NULL,
    storage_provider_id character varying(255),
    realm_id character varying(36) NOT NULL,
    broker_user_id character varying(255),
    broker_username character varying(255),
    token text,
    user_id character varying(255) NOT NULL
);


--
-- Name: client; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client (
    id character varying(36) NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    full_scope_allowed boolean DEFAULT false NOT NULL,
    client_id character varying(255),
    not_before integer,
    public_client boolean DEFAULT false NOT NULL,
    secret character varying(255),
    base_url character varying(255),
    bearer_only boolean DEFAULT false NOT NULL,
    management_url character varying(255),
    surrogate_auth_required boolean DEFAULT false NOT NULL,
    realm_id character varying(36),
    protocol character varying(255),
    node_rereg_timeout integer DEFAULT 0,
    frontchannel_logout boolean DEFAULT false NOT NULL,
    consent_required boolean DEFAULT false NOT NULL,
    name character varying(255),
    service_accounts_enabled boolean DEFAULT false NOT NULL,
    client_authenticator_type character varying(255),
    root_url character varying(255),
    description character varying(255),
    registration_token character varying(255),
    standard_flow_enabled boolean DEFAULT true NOT NULL,
    implicit_flow_enabled boolean DEFAULT false NOT NULL,
    direct_access_grants_enabled boolean DEFAULT false NOT NULL,
    always_display_in_console boolean DEFAULT false NOT NULL
);


--
-- Name: client_attributes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_attributes (
    client_id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    value text
);


--
-- Name: client_auth_flow_bindings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_auth_flow_bindings (
    client_id character varying(36) NOT NULL,
    flow_id character varying(36),
    binding_name character varying(255) NOT NULL
);


--
-- Name: client_initial_access; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_initial_access (
    id character varying(36) NOT NULL,
    realm_id character varying(36) NOT NULL,
    "timestamp" integer,
    expiration integer,
    count integer,
    remaining_count integer
);


--
-- Name: client_node_registrations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_node_registrations (
    client_id character varying(36) CONSTRAINT app_node_registrations_application_id_not_null NOT NULL,
    value integer,
    name character varying(255) CONSTRAINT app_node_registrations_name_not_null NOT NULL
);


--
-- Name: client_scope; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_scope (
    id character varying(36) CONSTRAINT client_template_id_not_null NOT NULL,
    name character varying(255),
    realm_id character varying(36),
    description character varying(255),
    protocol character varying(255)
);


--
-- Name: client_scope_attributes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_scope_attributes (
    scope_id character varying(36) CONSTRAINT client_template_attributes_template_id_not_null NOT NULL,
    value character varying(2048),
    name character varying(255) CONSTRAINT client_template_attributes_name_not_null NOT NULL
);


--
-- Name: client_scope_client; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_scope_client (
    client_id character varying(255) NOT NULL,
    scope_id character varying(255) NOT NULL,
    default_scope boolean DEFAULT false NOT NULL
);


--
-- Name: client_scope_role_mapping; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_scope_role_mapping (
    scope_id character varying(36) CONSTRAINT template_scope_mapping_template_id_not_null NOT NULL,
    role_id character varying(36) CONSTRAINT template_scope_mapping_role_id_not_null NOT NULL
);


--
-- Name: component; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.component (
    id character varying(36) NOT NULL,
    name character varying(255),
    parent_id character varying(36),
    provider_id character varying(36),
    provider_type character varying(255),
    realm_id character varying(36),
    sub_type character varying(255)
);


--
-- Name: component_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.component_config (
    id character varying(36) NOT NULL,
    component_id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    value text
);


--
-- Name: composite_role; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.composite_role (
    composite character varying(36) NOT NULL,
    child_role character varying(36) NOT NULL
);


--
-- Name: credential; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.credential (
    id character varying(36) NOT NULL,
    salt bytea,
    type character varying(255),
    user_id character varying(36),
    created_date bigint,
    user_label character varying(255),
    secret_data text,
    credential_data text,
    priority integer,
    version integer DEFAULT 0
);


--
-- Name: databasechangelog; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.databasechangelog (
    id character varying(255) NOT NULL,
    author character varying(255) NOT NULL,
    filename character varying(255) NOT NULL,
    dateexecuted timestamp without time zone NOT NULL,
    orderexecuted integer NOT NULL,
    exectype character varying(10) NOT NULL,
    md5sum character varying(35),
    description character varying(255),
    comments character varying(255),
    tag character varying(255),
    liquibase character varying(20),
    contexts character varying(255),
    labels character varying(255),
    deployment_id character varying(10)
);


--
-- Name: databasechangeloglock; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.databasechangeloglock (
    id integer NOT NULL,
    locked boolean NOT NULL,
    lockgranted timestamp without time zone,
    lockedby character varying(255)
);


--
-- Name: default_client_scope; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.default_client_scope (
    realm_id character varying(36) NOT NULL,
    scope_id character varying(36) NOT NULL,
    default_scope boolean DEFAULT false NOT NULL
);


--
-- Name: event_entity; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.event_entity (
    id character varying(36) NOT NULL,
    client_id character varying(255),
    details_json character varying(2550),
    error character varying(255),
    ip_address character varying(255),
    realm_id character varying(255),
    session_id character varying(255),
    event_time bigint,
    type character varying(255),
    user_id character varying(255),
    details_json_long_value text
);


--
-- Name: fed_user_attribute; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fed_user_attribute (
    id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    user_id character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL,
    storage_provider_id character varying(36),
    value character varying(2024),
    long_value_hash bytea,
    long_value_hash_lower_case bytea,
    long_value text
);


--
-- Name: fed_user_consent; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fed_user_consent (
    id character varying(36) NOT NULL,
    client_id character varying(255),
    user_id character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL,
    storage_provider_id character varying(36),
    created_date bigint,
    last_updated_date bigint,
    client_storage_provider character varying(36),
    external_client_id character varying(255)
);


--
-- Name: fed_user_consent_cl_scope; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fed_user_consent_cl_scope (
    user_consent_id character varying(36) NOT NULL,
    scope_id character varying(36) NOT NULL
);


--
-- Name: fed_user_credential; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fed_user_credential (
    id character varying(36) NOT NULL,
    salt bytea,
    type character varying(255),
    created_date bigint,
    user_id character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL,
    storage_provider_id character varying(36),
    user_label character varying(255),
    secret_data text,
    credential_data text,
    priority integer
);


--
-- Name: fed_user_group_membership; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fed_user_group_membership (
    group_id character varying(36) NOT NULL,
    user_id character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL,
    storage_provider_id character varying(36)
);


--
-- Name: fed_user_required_action; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fed_user_required_action (
    required_action character varying(255) DEFAULT ' '::character varying NOT NULL,
    user_id character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL,
    storage_provider_id character varying(36)
);


--
-- Name: fed_user_role_mapping; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fed_user_role_mapping (
    role_id character varying(36) NOT NULL,
    user_id character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL,
    storage_provider_id character varying(36)
);


--
-- Name: federated_identity; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.federated_identity (
    identity_provider character varying(255) NOT NULL,
    realm_id character varying(36),
    federated_user_id character varying(255),
    federated_username character varying(255),
    token text,
    user_id character varying(36) NOT NULL
);


--
-- Name: federated_user; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.federated_user (
    id character varying(255) NOT NULL,
    storage_provider_id character varying(255),
    realm_id character varying(36) NOT NULL
);


--
-- Name: group_attribute; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.group_attribute (
    id character varying(36) DEFAULT 'sybase-needs-something-here'::character varying NOT NULL,
    name character varying(255) NOT NULL,
    value character varying(255),
    group_id character varying(36) NOT NULL
);


--
-- Name: group_role_mapping; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.group_role_mapping (
    role_id character varying(36) NOT NULL,
    group_id character varying(36) NOT NULL
);


--
-- Name: identity_provider; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.identity_provider (
    internal_id character varying(36) NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    provider_alias character varying(255),
    provider_id character varying(255),
    store_token boolean,
    authenticate_by_default boolean,
    realm_id character varying(36),
    add_token_role boolean,
    trust_email boolean,
    first_broker_login_flow_id character varying(36),
    post_broker_login_flow_id character varying(36),
    provider_display_name character varying(255),
    link_only boolean,
    organization_id character varying(255),
    hide_on_login boolean
);


--
-- Name: identity_provider_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.identity_provider_config (
    identity_provider_id character varying(36) NOT NULL,
    value text,
    name character varying(255) NOT NULL
);


--
-- Name: identity_provider_mapper; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.identity_provider_mapper (
    id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    idp_alias character varying(255) NOT NULL,
    idp_mapper_name character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL
);


--
-- Name: idp_mapper_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.idp_mapper_config (
    idp_mapper_id character varying(36) NOT NULL,
    value text,
    name character varying(255) NOT NULL
);


--
-- Name: jgroups_ping; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.jgroups_ping (
    address character varying(200) NOT NULL,
    name character varying(200),
    cluster_name character varying(200) NOT NULL,
    ip character varying(200) NOT NULL,
    coord boolean
);


--
-- Name: keycloak_group; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.keycloak_group (
    id character varying(36) NOT NULL,
    name character varying(255),
    parent_group character varying(36) NOT NULL,
    realm_id character varying(36),
    type integer DEFAULT 0 NOT NULL,
    description character varying(255)
);


--
-- Name: keycloak_role; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.keycloak_role (
    id character varying(36) NOT NULL,
    client_realm_constraint character varying(255),
    client_role boolean DEFAULT false CONSTRAINT keycloak_role_application_role_not_null NOT NULL,
    description character varying(255),
    name character varying(255),
    realm_id character varying(255),
    client character varying(36),
    realm character varying(36)
);


--
-- Name: migration_model; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.migration_model (
    id character varying(36) NOT NULL,
    version character varying(36),
    update_time bigint DEFAULT 0 NOT NULL
);


--
-- Name: offline_client_session; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.offline_client_session (
    user_session_id character varying(36) NOT NULL,
    client_id character varying(255) NOT NULL,
    offline_flag character varying(4) NOT NULL,
    "timestamp" integer,
    data text,
    client_storage_provider character varying(36) DEFAULT 'local'::character varying NOT NULL,
    external_client_id character varying(255) DEFAULT 'local'::character varying NOT NULL,
    version integer DEFAULT 0
);


--
-- Name: offline_user_session; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.offline_user_session (
    user_session_id character varying(36) NOT NULL,
    user_id character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL,
    created_on integer NOT NULL,
    offline_flag character varying(4) NOT NULL,
    data text,
    last_session_refresh integer DEFAULT 0 NOT NULL,
    broker_session_id character varying(1024),
    version integer DEFAULT 0,
    remember_me boolean
);


--
-- Name: org; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.org (
    id character varying(255) NOT NULL,
    enabled boolean NOT NULL,
    realm_id character varying(255) NOT NULL,
    group_id character varying(255) NOT NULL,
    name character varying(255) NOT NULL,
    description character varying(4000),
    alias character varying(255) NOT NULL,
    redirect_url character varying(2048)
);


--
-- Name: org_domain; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.org_domain (
    id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    verified boolean NOT NULL,
    org_id character varying(255) NOT NULL
);


--
-- Name: org_invitation; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.org_invitation (
    id character varying(36) NOT NULL,
    organization_id character varying(255) NOT NULL,
    email character varying(255) NOT NULL,
    first_name character varying(255),
    last_name character varying(255),
    created_at integer NOT NULL,
    expires_at integer,
    invite_link character varying(2048)
);


--
-- Name: policy_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.policy_config (
    policy_id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    value text
);


--
-- Name: protocol_mapper; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.protocol_mapper (
    id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    protocol character varying(255) NOT NULL,
    protocol_mapper_name character varying(255) NOT NULL,
    client_id character varying(36),
    client_scope_id character varying(36)
);


--
-- Name: protocol_mapper_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.protocol_mapper_config (
    protocol_mapper_id character varying(36) NOT NULL,
    value text,
    name character varying(255) NOT NULL
);


--
-- Name: realm; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.realm (
    id character varying(36) NOT NULL,
    access_code_lifespan integer,
    user_action_lifespan integer,
    access_token_lifespan integer,
    account_theme character varying(255),
    admin_theme character varying(255),
    email_theme character varying(255),
    enabled boolean DEFAULT false NOT NULL,
    events_enabled boolean DEFAULT false NOT NULL,
    events_expiration bigint,
    login_theme character varying(255),
    name character varying(255),
    not_before integer,
    password_policy character varying(2550),
    registration_allowed boolean DEFAULT false NOT NULL,
    remember_me boolean DEFAULT false NOT NULL,
    reset_password_allowed boolean DEFAULT false NOT NULL,
    social boolean DEFAULT false NOT NULL,
    ssl_required character varying(255),
    sso_idle_timeout integer,
    sso_max_lifespan integer,
    update_profile_on_soc_login boolean DEFAULT false NOT NULL,
    verify_email boolean DEFAULT false NOT NULL,
    master_admin_client character varying(36),
    login_lifespan integer,
    internationalization_enabled boolean DEFAULT false NOT NULL,
    default_locale character varying(255),
    reg_email_as_username boolean DEFAULT false NOT NULL,
    admin_events_enabled boolean DEFAULT false NOT NULL,
    admin_events_details_enabled boolean DEFAULT false NOT NULL,
    edit_username_allowed boolean DEFAULT false NOT NULL,
    otp_policy_counter integer DEFAULT 0,
    otp_policy_window integer DEFAULT 1,
    otp_policy_period integer DEFAULT 30,
    otp_policy_digits integer DEFAULT 6,
    otp_policy_alg character varying(36) DEFAULT 'HmacSHA1'::character varying,
    otp_policy_type character varying(36) DEFAULT 'totp'::character varying,
    browser_flow character varying(36),
    registration_flow character varying(36),
    direct_grant_flow character varying(36),
    reset_credentials_flow character varying(36),
    client_auth_flow character varying(36),
    offline_session_idle_timeout integer DEFAULT 0,
    revoke_refresh_token boolean DEFAULT false NOT NULL,
    access_token_life_implicit integer DEFAULT 0,
    login_with_email_allowed boolean DEFAULT true NOT NULL,
    duplicate_emails_allowed boolean DEFAULT false NOT NULL,
    docker_auth_flow character varying(36),
    refresh_token_max_reuse integer DEFAULT 0,
    allow_user_managed_access boolean DEFAULT false NOT NULL,
    sso_max_lifespan_remember_me integer DEFAULT 0 NOT NULL,
    sso_idle_timeout_remember_me integer DEFAULT 0 NOT NULL,
    default_role character varying(255)
);


--
-- Name: realm_attribute; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.realm_attribute (
    name character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL,
    value text
);


--
-- Name: realm_default_groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.realm_default_groups (
    realm_id character varying(36) NOT NULL,
    group_id character varying(36) NOT NULL
);


--
-- Name: realm_enabled_event_types; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.realm_enabled_event_types (
    realm_id character varying(36) NOT NULL,
    value character varying(255) NOT NULL
);


--
-- Name: realm_events_listeners; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.realm_events_listeners (
    realm_id character varying(36) NOT NULL,
    value character varying(255) NOT NULL
);


--
-- Name: realm_localizations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.realm_localizations (
    realm_id character varying(255) NOT NULL,
    locale character varying(255) NOT NULL,
    texts text NOT NULL
);


--
-- Name: realm_required_credential; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.realm_required_credential (
    type character varying(255) NOT NULL,
    form_label character varying(255),
    input boolean DEFAULT false NOT NULL,
    secret boolean DEFAULT false NOT NULL,
    realm_id character varying(36) NOT NULL
);


--
-- Name: realm_smtp_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.realm_smtp_config (
    realm_id character varying(36) NOT NULL,
    value character varying(255),
    name character varying(255) NOT NULL
);


--
-- Name: realm_supported_locales; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.realm_supported_locales (
    realm_id character varying(36) NOT NULL,
    value character varying(255) NOT NULL
);


--
-- Name: redirect_uris; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.redirect_uris (
    client_id character varying(36) NOT NULL,
    value character varying(255) NOT NULL
);


--
-- Name: required_action_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.required_action_config (
    required_action_id character varying(36) NOT NULL,
    value text,
    name character varying(255) NOT NULL
);


--
-- Name: required_action_provider; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.required_action_provider (
    id character varying(36) NOT NULL,
    alias character varying(255),
    name character varying(255),
    realm_id character varying(36),
    enabled boolean DEFAULT false NOT NULL,
    default_action boolean DEFAULT false NOT NULL,
    provider_id character varying(255),
    priority integer
);


--
-- Name: resource_attribute; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_attribute (
    id character varying(36) DEFAULT 'sybase-needs-something-here'::character varying NOT NULL,
    name character varying(255) NOT NULL,
    value character varying(255),
    resource_id character varying(36) NOT NULL
);


--
-- Name: resource_policy; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_policy (
    resource_id character varying(36) NOT NULL,
    policy_id character varying(36) NOT NULL
);


--
-- Name: resource_scope; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_scope (
    resource_id character varying(36) NOT NULL,
    scope_id character varying(36) NOT NULL
);


--
-- Name: resource_server; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_server (
    id character varying(36) CONSTRAINT resource_server_client_id_not_null NOT NULL,
    allow_rs_remote_mgmt boolean DEFAULT false NOT NULL,
    policy_enforce_mode smallint NOT NULL,
    decision_strategy smallint DEFAULT 1 NOT NULL
);


--
-- Name: resource_server_perm_ticket; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_server_perm_ticket (
    id character varying(36) NOT NULL,
    owner character varying(255) NOT NULL,
    requester character varying(255) NOT NULL,
    created_timestamp bigint NOT NULL,
    granted_timestamp bigint,
    resource_id character varying(36) NOT NULL,
    scope_id character varying(36),
    resource_server_id character varying(36) NOT NULL,
    policy_id character varying(36)
);


--
-- Name: resource_server_policy; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_server_policy (
    id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    description character varying(255),
    type character varying(255) NOT NULL,
    decision_strategy smallint,
    logic smallint,
    resource_server_id character varying(36) CONSTRAINT resource_server_policy_resource_server_client_id_not_null NOT NULL,
    owner character varying(255)
);


--
-- Name: resource_server_resource; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_server_resource (
    id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    type character varying(255),
    icon_uri character varying(255),
    owner character varying(255) NOT NULL,
    resource_server_id character varying(36) CONSTRAINT resource_server_resource_resource_server_client_id_not_null NOT NULL,
    owner_managed_access boolean DEFAULT false NOT NULL,
    display_name character varying(255)
);


--
-- Name: resource_server_scope; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_server_scope (
    id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    icon_uri character varying(255),
    resource_server_id character varying(36) CONSTRAINT resource_server_scope_resource_server_client_id_not_null NOT NULL,
    display_name character varying(255)
);


--
-- Name: resource_uris; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.resource_uris (
    resource_id character varying(36) NOT NULL,
    value character varying(255) NOT NULL
);


--
-- Name: revoked_token; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.revoked_token (
    id character varying(255) NOT NULL,
    expire bigint NOT NULL
);


--
-- Name: role_attribute; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.role_attribute (
    id character varying(36) NOT NULL,
    role_id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    value character varying(255)
);


--
-- Name: scope_mapping; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.scope_mapping (
    client_id character varying(36) NOT NULL,
    role_id character varying(36) NOT NULL
);


--
-- Name: scope_policy; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.scope_policy (
    scope_id character varying(36) NOT NULL,
    policy_id character varying(36) NOT NULL
);


--
-- Name: server_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.server_config (
    server_config_key character varying(255) NOT NULL,
    value text NOT NULL,
    version integer DEFAULT 0
);


--
-- Name: user_attribute; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_attribute (
    name character varying(255) NOT NULL,
    value character varying(255),
    user_id character varying(36) NOT NULL,
    id character varying(36) DEFAULT 'sybase-needs-something-here'::character varying NOT NULL,
    long_value_hash bytea,
    long_value_hash_lower_case bytea,
    long_value text
);


--
-- Name: user_consent; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_consent (
    id character varying(36) NOT NULL,
    client_id character varying(255),
    user_id character varying(36) NOT NULL,
    created_date bigint,
    last_updated_date bigint,
    client_storage_provider character varying(36),
    external_client_id character varying(255)
);


--
-- Name: user_consent_client_scope; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_consent_client_scope (
    user_consent_id character varying(36) NOT NULL,
    scope_id character varying(36) NOT NULL
);


--
-- Name: user_entity; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_entity (
    id character varying(36) NOT NULL,
    email character varying(255),
    email_constraint character varying(255),
    email_verified boolean DEFAULT false NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    federation_link character varying(255),
    first_name character varying(255),
    last_name character varying(255),
    realm_id character varying(255),
    username character varying(255),
    created_timestamp bigint,
    service_account_client_link character varying(255),
    not_before integer DEFAULT 0 NOT NULL
);


--
-- Name: user_federation_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_federation_config (
    user_federation_provider_id character varying(36) NOT NULL,
    value character varying(255),
    name character varying(255) NOT NULL
);


--
-- Name: user_federation_mapper; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_federation_mapper (
    id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    federation_provider_id character varying(36) NOT NULL,
    federation_mapper_type character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL
);


--
-- Name: user_federation_mapper_config; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_federation_mapper_config (
    user_federation_mapper_id character varying(36) CONSTRAINT user_federation_mapper_confi_user_federation_mapper_id_not_null NOT NULL,
    value character varying(255),
    name character varying(255) NOT NULL
);


--
-- Name: user_federation_provider; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_federation_provider (
    id character varying(36) NOT NULL,
    changed_sync_period integer,
    display_name character varying(255),
    full_sync_period integer,
    last_sync integer,
    priority integer,
    provider_name character varying(255),
    realm_id character varying(36)
);


--
-- Name: user_group_membership; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_group_membership (
    group_id character varying(36) NOT NULL,
    user_id character varying(36) NOT NULL,
    membership_type character varying(255) NOT NULL
);


--
-- Name: user_required_action; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_required_action (
    user_id character varying(36) NOT NULL,
    required_action character varying(255) DEFAULT ' '::character varying NOT NULL
);


--
-- Name: user_role_mapping; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_role_mapping (
    role_id character varying(255) NOT NULL,
    user_id character varying(36) NOT NULL
);


--
-- Name: web_origins; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.web_origins (
    client_id character varying(36) NOT NULL,
    value character varying(255) NOT NULL
);


--
-- Name: workflow_state; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workflow_state (
    execution_id character varying(255) NOT NULL,
    resource_id character varying(255) NOT NULL,
    workflow_id character varying(255) NOT NULL,
    resource_type character varying(255),
    scheduled_step_id character varying(255),
    scheduled_step_timestamp bigint
);


--
-- Data for Name: admin_event_entity; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.admin_event_entity (id, admin_event_time, realm_id, operation_type, auth_realm_id, auth_client_id, auth_user_id, ip_address, resource_path, representation, error, resource_type, details_json) FROM stdin;
\.


--
-- Data for Name: associated_policy; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.associated_policy (policy_id, associated_policy_id) FROM stdin;
\.


--
-- Data for Name: authentication_execution; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_execution (id, alias, authenticator, realm_id, flow_id, requirement, priority, authenticator_flow, auth_flow_id, auth_config) FROM stdin;
cd12e7fb-894c-4e6a-9354-ec06adeeac0a	\N	auth-cookie	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	d654f2c1-080f-43bd-b0d6-7c2358422081	2	10	f	\N	\N
875e4141-47eb-4071-b6d0-f8408defbbdc	\N	auth-spnego	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	d654f2c1-080f-43bd-b0d6-7c2358422081	3	20	f	\N	\N
7902cbc2-1e29-4bec-9996-ef6f1f2e8fef	\N	identity-provider-redirector	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	d654f2c1-080f-43bd-b0d6-7c2358422081	2	25	f	\N	\N
14365689-f68a-46ea-afe7-83a849961249	\N	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	d654f2c1-080f-43bd-b0d6-7c2358422081	2	30	t	217126a8-67fd-4b81-ad09-15a2efdeafa7	\N
e5b73763-d375-4dd4-9555-8ea90fb9944d	\N	auth-username-password-form	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	217126a8-67fd-4b81-ad09-15a2efdeafa7	0	10	f	\N	\N
3dba111e-bd28-49b6-83c8-52e4fc5b3526	\N	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	217126a8-67fd-4b81-ad09-15a2efdeafa7	1	20	t	024c7e19-f73b-4ce1-ab19-453725279f51	\N
f912ed15-1769-470d-8343-673d27006d55	\N	conditional-user-configured	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	024c7e19-f73b-4ce1-ab19-453725279f51	0	10	f	\N	\N
1ac5f845-7937-46e9-be87-6dd8b28fef5b	\N	conditional-credential	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	024c7e19-f73b-4ce1-ab19-453725279f51	0	20	f	\N	9612a439-9a3a-4123-b7df-ebb2ad1db3b2
eae7bdde-0371-4704-985e-67bc64ed66ff	\N	auth-otp-form	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	024c7e19-f73b-4ce1-ab19-453725279f51	2	30	f	\N	\N
a1c546ca-542a-432a-b249-6a6b41e9dd24	\N	webauthn-authenticator	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	024c7e19-f73b-4ce1-ab19-453725279f51	3	40	f	\N	\N
c397965f-7590-4afc-ad58-b168b811060d	\N	auth-recovery-authn-code-form	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	024c7e19-f73b-4ce1-ab19-453725279f51	3	50	f	\N	\N
1058c3ea-e654-4784-8e08-1122ed6fdf09	\N	direct-grant-validate-username	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	45078f13-dcf5-4d6c-bb74-20ae3fd2cac9	0	10	f	\N	\N
849187d4-5959-42f9-a310-7c90060c890d	\N	direct-grant-validate-password	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	45078f13-dcf5-4d6c-bb74-20ae3fd2cac9	0	20	f	\N	\N
461b3129-be8b-4265-bc33-f4cbc58c94dd	\N	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	45078f13-dcf5-4d6c-bb74-20ae3fd2cac9	1	30	t	d6d0bb88-0405-461f-8b50-005d28e7e1ed	\N
e0db273a-bf4d-41ed-80d7-944126e06d50	\N	conditional-user-configured	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	d6d0bb88-0405-461f-8b50-005d28e7e1ed	0	10	f	\N	\N
2a30113a-e53d-4c9e-80a0-2adac85ff4f2	\N	direct-grant-validate-otp	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	d6d0bb88-0405-461f-8b50-005d28e7e1ed	0	20	f	\N	\N
10cfb622-ac02-4689-9519-ef5be4b08452	\N	registration-page-form	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	aa914a41-a3a0-4383-9b38-41db360303f7	0	10	t	608cd550-b939-4ec2-83b7-c79923e34c55	\N
8d325377-3fef-499a-9f28-9ed6334c31bf	\N	registration-user-creation	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	608cd550-b939-4ec2-83b7-c79923e34c55	0	20	f	\N	\N
dda1c7b7-21d0-4db3-84f7-799dd24ffff4	\N	registration-password-action	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	608cd550-b939-4ec2-83b7-c79923e34c55	0	50	f	\N	\N
1ebfa867-95a1-455b-a7de-f7a235712de1	\N	registration-recaptcha-action	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	608cd550-b939-4ec2-83b7-c79923e34c55	3	60	f	\N	\N
381736f4-81fb-4831-a14b-56de129f1cca	\N	registration-terms-and-conditions	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	608cd550-b939-4ec2-83b7-c79923e34c55	3	70	f	\N	\N
b722737e-703f-4945-a9f6-6dd3f0491bd8	\N	reset-credentials-choose-user	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	3e8b343b-fb98-462f-9315-803f8eab50ee	0	10	f	\N	\N
e246c389-c1e8-4c2c-96e8-b8e6feffd29b	\N	reset-credential-email	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	3e8b343b-fb98-462f-9315-803f8eab50ee	0	20	f	\N	\N
ec3a1e42-95cb-492e-9621-b44850ff1eb4	\N	reset-password	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	3e8b343b-fb98-462f-9315-803f8eab50ee	0	30	f	\N	\N
50656512-602b-4a9c-9c5c-5ea6015afa1d	\N	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	3e8b343b-fb98-462f-9315-803f8eab50ee	1	40	t	2faccf68-c239-469c-b688-d1e72a85cae3	\N
96994081-412b-42f2-99ec-4863821eb051	\N	conditional-user-configured	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	2faccf68-c239-469c-b688-d1e72a85cae3	0	10	f	\N	\N
0c6c0305-4ced-4ec2-889e-b95518054703	\N	reset-otp	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	2faccf68-c239-469c-b688-d1e72a85cae3	0	20	f	\N	\N
c5d30ba2-2047-4086-888e-87d5f46dd1bd	\N	client-secret	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	7e2d9480-ff72-4aa8-8591-2acde341fc09	2	10	f	\N	\N
10ff800c-6c9c-486d-9366-06ca4d74066d	\N	client-jwt	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	7e2d9480-ff72-4aa8-8591-2acde341fc09	2	20	f	\N	\N
12a0d8bd-6d5a-4358-ac39-1a17eed6f0d3	\N	client-secret-jwt	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	7e2d9480-ff72-4aa8-8591-2acde341fc09	2	30	f	\N	\N
e9a199ea-36d8-4770-9e19-0968aefd7535	\N	client-x509	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	7e2d9480-ff72-4aa8-8591-2acde341fc09	2	40	f	\N	\N
9f412728-656a-4a7a-9024-01c81fb6e04c	\N	idp-review-profile	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	6110ba09-ae0b-4399-b60a-afd38d947279	0	10	f	\N	c768a8ae-bfa5-4df2-9429-1d6c4f37bcd2
ce8e3494-6c76-4f4a-88f4-8c8bd23f7ceb	\N	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	6110ba09-ae0b-4399-b60a-afd38d947279	0	20	t	a586524e-1d72-43e5-9282-f59d4a3483df	\N
b02b9b5c-71c6-4b7a-a4c5-7d9ff69438be	\N	idp-create-user-if-unique	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	a586524e-1d72-43e5-9282-f59d4a3483df	2	10	f	\N	ae3fb7aa-3e70-4628-a8fd-47795d85e945
f53b58a7-a131-42b7-abca-38cd35281c46	\N	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	a586524e-1d72-43e5-9282-f59d4a3483df	2	20	t	de21c106-9944-4b2e-83a0-ecd980419b33	\N
3e813669-19d8-45db-85db-c697f7329a3f	\N	idp-confirm-link	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	de21c106-9944-4b2e-83a0-ecd980419b33	0	10	f	\N	\N
0ecdc1a1-7972-4ba9-9cd1-4f9a96a102b1	\N	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	de21c106-9944-4b2e-83a0-ecd980419b33	0	20	t	84cb503d-a0e9-40ea-a7ce-7c15fbb6f520	\N
d26ff5cb-2fd4-4b8c-98bb-4dbc41bec2ba	\N	idp-email-verification	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	84cb503d-a0e9-40ea-a7ce-7c15fbb6f520	2	10	f	\N	\N
a03ecb7e-127c-4f44-94a0-18ad2c06417d	\N	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	84cb503d-a0e9-40ea-a7ce-7c15fbb6f520	2	20	t	55e9cfd9-e343-4b0f-bef8-d225abc86f07	\N
c42f18ba-b427-4859-9d6c-588362a8f3d7	\N	idp-username-password-form	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	55e9cfd9-e343-4b0f-bef8-d225abc86f07	0	10	f	\N	\N
9814b4ad-c5d7-4fa3-91ed-c52e08183fb0	\N	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	55e9cfd9-e343-4b0f-bef8-d225abc86f07	1	20	t	62f78760-516b-451f-ac61-def73244af80	\N
1ca35fec-69e8-4ca1-8e7a-fdaf5c205044	\N	conditional-user-configured	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	62f78760-516b-451f-ac61-def73244af80	0	10	f	\N	\N
8af0e3f6-ffd0-4833-aa0a-9c684763600f	\N	conditional-credential	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	62f78760-516b-451f-ac61-def73244af80	0	20	f	\N	6a597986-52fb-4313-abb9-aa2632e822a2
03b3b42f-59fc-4893-82cf-83fce6729ea0	\N	auth-otp-form	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	62f78760-516b-451f-ac61-def73244af80	2	30	f	\N	\N
8da6011d-18ee-452e-9539-823f692b20ff	\N	webauthn-authenticator	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	62f78760-516b-451f-ac61-def73244af80	3	40	f	\N	\N
7152fe10-93f3-4e50-baed-030cbdf4953e	\N	auth-recovery-authn-code-form	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	62f78760-516b-451f-ac61-def73244af80	3	50	f	\N	\N
a3e2a050-27c6-4035-af13-86185ac1d080	\N	http-basic-authenticator	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	5b249649-4f52-4651-a1a7-230792323f58	0	10	f	\N	\N
21a1f6ad-c996-4c14-9ae1-7dcfaa9481aa	\N	docker-http-basic-authenticator	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	6c7ed9b0-8a4a-4a6c-911c-8dae06636d23	0	10	f	\N	\N
\.


--
-- Data for Name: authentication_flow; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_flow (id, alias, description, realm_id, provider_id, top_level, built_in) FROM stdin;
d654f2c1-080f-43bd-b0d6-7c2358422081	browser	Browser based authentication	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	t	t
217126a8-67fd-4b81-ad09-15a2efdeafa7	forms	Username, password, otp and other auth forms.	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	f	t
024c7e19-f73b-4ce1-ab19-453725279f51	Browser - Conditional 2FA	Flow to determine if any 2FA is required for the authentication	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	f	t
45078f13-dcf5-4d6c-bb74-20ae3fd2cac9	direct grant	OpenID Connect Resource Owner Grant	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	t	t
d6d0bb88-0405-461f-8b50-005d28e7e1ed	Direct Grant - Conditional OTP	Flow to determine if the OTP is required for the authentication	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	f	t
aa914a41-a3a0-4383-9b38-41db360303f7	registration	Registration flow	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	t	t
608cd550-b939-4ec2-83b7-c79923e34c55	registration form	Registration form	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	form-flow	f	t
3e8b343b-fb98-462f-9315-803f8eab50ee	reset credentials	Reset credentials for a user if they forgot their password or something	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	t	t
2faccf68-c239-469c-b688-d1e72a85cae3	Reset - Conditional OTP	Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	f	t
7e2d9480-ff72-4aa8-8591-2acde341fc09	clients	Base authentication for clients	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	client-flow	t	t
6110ba09-ae0b-4399-b60a-afd38d947279	first broker login	Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	t	t
a586524e-1d72-43e5-9282-f59d4a3483df	User creation or linking	Flow for the existing/non-existing user alternatives	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	f	t
de21c106-9944-4b2e-83a0-ecd980419b33	Handle Existing Account	Handle what to do if there is existing account with same email/username like authenticated identity provider	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	f	t
84cb503d-a0e9-40ea-a7ce-7c15fbb6f520	Account verification options	Method with which to verify the existing account	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	f	t
55e9cfd9-e343-4b0f-bef8-d225abc86f07	Verify Existing Account by Re-authentication	Reauthentication of existing account	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	f	t
62f78760-516b-451f-ac61-def73244af80	First broker login - Conditional 2FA	Flow to determine if any 2FA is required for the authentication	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	f	t
5b249649-4f52-4651-a1a7-230792323f58	saml ecp	SAML ECP Profile Authentication Flow	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	t	t
6c7ed9b0-8a4a-4a6c-911c-8dae06636d23	docker auth	Used by Docker clients to authenticate against the IDP	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	basic-flow	t	t
\.


--
-- Data for Name: authenticator_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config (id, alias, realm_id) FROM stdin;
9612a439-9a3a-4123-b7df-ebb2ad1db3b2	browser-conditional-credential	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d
c768a8ae-bfa5-4df2-9429-1d6c4f37bcd2	review profile config	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d
ae3fb7aa-3e70-4628-a8fd-47795d85e945	create unique user config	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d
6a597986-52fb-4313-abb9-aa2632e822a2	first-broker-login-conditional-credential	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d
\.


--
-- Data for Name: authenticator_config_entry; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config_entry (authenticator_id, value, name) FROM stdin;
6a597986-52fb-4313-abb9-aa2632e822a2	webauthn-passwordless	credentials
9612a439-9a3a-4123-b7df-ebb2ad1db3b2	webauthn-passwordless	credentials
ae3fb7aa-3e70-4628-a8fd-47795d85e945	false	require.password.update.after.registration
c768a8ae-bfa5-4df2-9429-1d6c4f37bcd2	missing	update.profile.on.first.login
\.


--
-- Data for Name: broker_link; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.broker_link (identity_provider, storage_provider_id, realm_id, broker_user_id, broker_username, token, user_id) FROM stdin;
\.


--
-- Data for Name: client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client (id, enabled, full_scope_allowed, client_id, not_before, public_client, secret, base_url, bearer_only, management_url, surrogate_auth_required, realm_id, protocol, node_rereg_timeout, frontchannel_logout, consent_required, name, service_accounts_enabled, client_authenticator_type, root_url, description, registration_token, standard_flow_enabled, implicit_flow_enabled, direct_access_grants_enabled, always_display_in_console) FROM stdin;
c818ff82-7223-455a-bb6c-d3145a9f5023	t	f	master-realm	0	f	\N	\N	t	\N	f	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N	0	f	f	master Realm	f	client-secret	\N	\N	\N	t	f	f	f
4f456dcc-1798-4dbc-97a7-92b847063c00	t	f	account	0	t	\N	/realms/master/account/	f	\N	f	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	openid-connect	0	f	f	${client_account}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
8085c4fb-5b28-4b80-b256-d3319e945fbd	t	f	account-console	0	t	\N	/realms/master/account/	f	\N	f	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	openid-connect	0	f	f	${client_account-console}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	t	f	broker	0	f	\N	\N	t	\N	f	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	openid-connect	0	f	f	${client_broker}	f	client-secret	\N	\N	\N	t	f	f	f
3c731801-2749-4252-b27e-0582401f12b8	t	t	security-admin-console	0	t	\N	/admin/master/console/	f	\N	f	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	openid-connect	0	f	f	${client_security-admin-console}	f	client-secret	${authAdminUrl}	\N	\N	t	f	f	f
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	t	t	admin-cli	0	t	\N	\N	f	\N	f	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	openid-connect	0	f	f	${client_admin-cli}	f	client-secret	\N	\N	\N	f	f	t	f
\.


--
-- Data for Name: client_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_attributes (client_id, name, value) FROM stdin;
4f456dcc-1798-4dbc-97a7-92b847063c00	post.logout.redirect.uris	+
8085c4fb-5b28-4b80-b256-d3319e945fbd	post.logout.redirect.uris	+
8085c4fb-5b28-4b80-b256-d3319e945fbd	pkce.code.challenge.method	S256
3c731801-2749-4252-b27e-0582401f12b8	post.logout.redirect.uris	+
3c731801-2749-4252-b27e-0582401f12b8	pkce.code.challenge.method	S256
3c731801-2749-4252-b27e-0582401f12b8	client.use.lightweight.access.token.enabled	true
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	client.use.lightweight.access.token.enabled	true
\.


--
-- Data for Name: client_auth_flow_bindings; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_auth_flow_bindings (client_id, flow_id, binding_name) FROM stdin;
\.


--
-- Data for Name: client_initial_access; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_initial_access (id, realm_id, "timestamp", expiration, count, remaining_count) FROM stdin;
\.


--
-- Data for Name: client_node_registrations; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_node_registrations (client_id, value, name) FROM stdin;
\.


--
-- Data for Name: client_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope (id, name, realm_id, description, protocol) FROM stdin;
0093f143-85dd-4f1d-9e34-a52b7449f1a7	offline_access	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	OpenID Connect built-in scope: offline_access	openid-connect
56d6ed3b-5304-4b76-acf5-c0786f305019	role_list	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	SAML role list	saml
d4e0455d-a89c-4839-808b-7ff5ec963f61	saml_organization	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	Organization Membership	saml
5c83f771-c35c-45e3-89e0-4dc6f84b82e6	profile	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	OpenID Connect built-in scope: profile	openid-connect
6d34a472-ca84-469b-90f7-14c5353cad52	email	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	OpenID Connect built-in scope: email	openid-connect
ae92b2cf-0787-44f5-a00b-9fb998bac7ea	address	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	OpenID Connect built-in scope: address	openid-connect
296545ab-cacc-4af3-849c-154755033111	phone	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	OpenID Connect built-in scope: phone	openid-connect
1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	roles	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	OpenID Connect scope for add user roles to the access token	openid-connect
901828bb-2732-44b4-b027-e2ecb5f76801	web-origins	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	OpenID Connect scope for add allowed web origins to the access token	openid-connect
ea47c901-a175-4022-822e-245b1ed3ebae	microprofile-jwt	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	Microprofile - JWT built-in scope	openid-connect
1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	acr	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	OpenID Connect scope for add acr (authentication context class reference) to the token	openid-connect
21cf6228-fc0c-4d3b-84b8-91888431a1a4	basic	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	OpenID Connect scope for add all basic claims to the token	openid-connect
4a026687-41b3-4077-8735-c15e32007cf7	service_account	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	Specific scope for a client enabled for service accounts	openid-connect
69662312-c3d5-4667-a734-e63c7889bd83	organization	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	Additional claims about the organization a subject belongs to	openid-connect
\.


--
-- Data for Name: client_scope_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_attributes (scope_id, value, name) FROM stdin;
0093f143-85dd-4f1d-9e34-a52b7449f1a7	true	display.on.consent.screen
0093f143-85dd-4f1d-9e34-a52b7449f1a7	${offlineAccessScopeConsentText}	consent.screen.text
56d6ed3b-5304-4b76-acf5-c0786f305019	true	display.on.consent.screen
56d6ed3b-5304-4b76-acf5-c0786f305019	${samlRoleListScopeConsentText}	consent.screen.text
d4e0455d-a89c-4839-808b-7ff5ec963f61	false	display.on.consent.screen
5c83f771-c35c-45e3-89e0-4dc6f84b82e6	true	display.on.consent.screen
5c83f771-c35c-45e3-89e0-4dc6f84b82e6	${profileScopeConsentText}	consent.screen.text
5c83f771-c35c-45e3-89e0-4dc6f84b82e6	true	include.in.token.scope
6d34a472-ca84-469b-90f7-14c5353cad52	true	display.on.consent.screen
6d34a472-ca84-469b-90f7-14c5353cad52	${emailScopeConsentText}	consent.screen.text
6d34a472-ca84-469b-90f7-14c5353cad52	true	include.in.token.scope
ae92b2cf-0787-44f5-a00b-9fb998bac7ea	true	display.on.consent.screen
ae92b2cf-0787-44f5-a00b-9fb998bac7ea	${addressScopeConsentText}	consent.screen.text
ae92b2cf-0787-44f5-a00b-9fb998bac7ea	true	include.in.token.scope
296545ab-cacc-4af3-849c-154755033111	true	display.on.consent.screen
296545ab-cacc-4af3-849c-154755033111	${phoneScopeConsentText}	consent.screen.text
296545ab-cacc-4af3-849c-154755033111	true	include.in.token.scope
1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	true	display.on.consent.screen
1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	${rolesScopeConsentText}	consent.screen.text
1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	false	include.in.token.scope
901828bb-2732-44b4-b027-e2ecb5f76801	false	display.on.consent.screen
901828bb-2732-44b4-b027-e2ecb5f76801		consent.screen.text
901828bb-2732-44b4-b027-e2ecb5f76801	false	include.in.token.scope
ea47c901-a175-4022-822e-245b1ed3ebae	false	display.on.consent.screen
ea47c901-a175-4022-822e-245b1ed3ebae	true	include.in.token.scope
1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	false	display.on.consent.screen
1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	false	include.in.token.scope
21cf6228-fc0c-4d3b-84b8-91888431a1a4	false	display.on.consent.screen
21cf6228-fc0c-4d3b-84b8-91888431a1a4	false	include.in.token.scope
4a026687-41b3-4077-8735-c15e32007cf7	false	display.on.consent.screen
4a026687-41b3-4077-8735-c15e32007cf7	false	include.in.token.scope
69662312-c3d5-4667-a734-e63c7889bd83	true	display.on.consent.screen
69662312-c3d5-4667-a734-e63c7889bd83	${organizationScopeConsentText}	consent.screen.text
69662312-c3d5-4667-a734-e63c7889bd83	true	include.in.token.scope
\.


--
-- Data for Name: client_scope_client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_client (client_id, scope_id, default_scope) FROM stdin;
4f456dcc-1798-4dbc-97a7-92b847063c00	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	t
4f456dcc-1798-4dbc-97a7-92b847063c00	1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	t
4f456dcc-1798-4dbc-97a7-92b847063c00	21cf6228-fc0c-4d3b-84b8-91888431a1a4	t
4f456dcc-1798-4dbc-97a7-92b847063c00	5c83f771-c35c-45e3-89e0-4dc6f84b82e6	t
4f456dcc-1798-4dbc-97a7-92b847063c00	901828bb-2732-44b4-b027-e2ecb5f76801	t
4f456dcc-1798-4dbc-97a7-92b847063c00	6d34a472-ca84-469b-90f7-14c5353cad52	t
4f456dcc-1798-4dbc-97a7-92b847063c00	ae92b2cf-0787-44f5-a00b-9fb998bac7ea	f
4f456dcc-1798-4dbc-97a7-92b847063c00	0093f143-85dd-4f1d-9e34-a52b7449f1a7	f
4f456dcc-1798-4dbc-97a7-92b847063c00	ea47c901-a175-4022-822e-245b1ed3ebae	f
4f456dcc-1798-4dbc-97a7-92b847063c00	69662312-c3d5-4667-a734-e63c7889bd83	f
4f456dcc-1798-4dbc-97a7-92b847063c00	296545ab-cacc-4af3-849c-154755033111	f
8085c4fb-5b28-4b80-b256-d3319e945fbd	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	t
8085c4fb-5b28-4b80-b256-d3319e945fbd	1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	t
8085c4fb-5b28-4b80-b256-d3319e945fbd	21cf6228-fc0c-4d3b-84b8-91888431a1a4	t
8085c4fb-5b28-4b80-b256-d3319e945fbd	5c83f771-c35c-45e3-89e0-4dc6f84b82e6	t
8085c4fb-5b28-4b80-b256-d3319e945fbd	901828bb-2732-44b4-b027-e2ecb5f76801	t
8085c4fb-5b28-4b80-b256-d3319e945fbd	6d34a472-ca84-469b-90f7-14c5353cad52	t
8085c4fb-5b28-4b80-b256-d3319e945fbd	ae92b2cf-0787-44f5-a00b-9fb998bac7ea	f
8085c4fb-5b28-4b80-b256-d3319e945fbd	0093f143-85dd-4f1d-9e34-a52b7449f1a7	f
8085c4fb-5b28-4b80-b256-d3319e945fbd	ea47c901-a175-4022-822e-245b1ed3ebae	f
8085c4fb-5b28-4b80-b256-d3319e945fbd	69662312-c3d5-4667-a734-e63c7889bd83	f
8085c4fb-5b28-4b80-b256-d3319e945fbd	296545ab-cacc-4af3-849c-154755033111	f
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	t
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	t
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	21cf6228-fc0c-4d3b-84b8-91888431a1a4	t
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	5c83f771-c35c-45e3-89e0-4dc6f84b82e6	t
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	901828bb-2732-44b4-b027-e2ecb5f76801	t
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	6d34a472-ca84-469b-90f7-14c5353cad52	t
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	ae92b2cf-0787-44f5-a00b-9fb998bac7ea	f
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	0093f143-85dd-4f1d-9e34-a52b7449f1a7	f
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	ea47c901-a175-4022-822e-245b1ed3ebae	f
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	69662312-c3d5-4667-a734-e63c7889bd83	f
aaee210a-c6a2-482a-b4f8-614a5fb6ece6	296545ab-cacc-4af3-849c-154755033111	f
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	t
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	t
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	21cf6228-fc0c-4d3b-84b8-91888431a1a4	t
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	5c83f771-c35c-45e3-89e0-4dc6f84b82e6	t
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	901828bb-2732-44b4-b027-e2ecb5f76801	t
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	6d34a472-ca84-469b-90f7-14c5353cad52	t
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	ae92b2cf-0787-44f5-a00b-9fb998bac7ea	f
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	0093f143-85dd-4f1d-9e34-a52b7449f1a7	f
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	ea47c901-a175-4022-822e-245b1ed3ebae	f
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	69662312-c3d5-4667-a734-e63c7889bd83	f
ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	296545ab-cacc-4af3-849c-154755033111	f
c818ff82-7223-455a-bb6c-d3145a9f5023	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	t
c818ff82-7223-455a-bb6c-d3145a9f5023	1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	t
c818ff82-7223-455a-bb6c-d3145a9f5023	21cf6228-fc0c-4d3b-84b8-91888431a1a4	t
c818ff82-7223-455a-bb6c-d3145a9f5023	5c83f771-c35c-45e3-89e0-4dc6f84b82e6	t
c818ff82-7223-455a-bb6c-d3145a9f5023	901828bb-2732-44b4-b027-e2ecb5f76801	t
c818ff82-7223-455a-bb6c-d3145a9f5023	6d34a472-ca84-469b-90f7-14c5353cad52	t
c818ff82-7223-455a-bb6c-d3145a9f5023	ae92b2cf-0787-44f5-a00b-9fb998bac7ea	f
c818ff82-7223-455a-bb6c-d3145a9f5023	0093f143-85dd-4f1d-9e34-a52b7449f1a7	f
c818ff82-7223-455a-bb6c-d3145a9f5023	ea47c901-a175-4022-822e-245b1ed3ebae	f
c818ff82-7223-455a-bb6c-d3145a9f5023	69662312-c3d5-4667-a734-e63c7889bd83	f
c818ff82-7223-455a-bb6c-d3145a9f5023	296545ab-cacc-4af3-849c-154755033111	f
3c731801-2749-4252-b27e-0582401f12b8	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	t
3c731801-2749-4252-b27e-0582401f12b8	1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	t
3c731801-2749-4252-b27e-0582401f12b8	21cf6228-fc0c-4d3b-84b8-91888431a1a4	t
3c731801-2749-4252-b27e-0582401f12b8	5c83f771-c35c-45e3-89e0-4dc6f84b82e6	t
3c731801-2749-4252-b27e-0582401f12b8	901828bb-2732-44b4-b027-e2ecb5f76801	t
3c731801-2749-4252-b27e-0582401f12b8	6d34a472-ca84-469b-90f7-14c5353cad52	t
3c731801-2749-4252-b27e-0582401f12b8	ae92b2cf-0787-44f5-a00b-9fb998bac7ea	f
3c731801-2749-4252-b27e-0582401f12b8	0093f143-85dd-4f1d-9e34-a52b7449f1a7	f
3c731801-2749-4252-b27e-0582401f12b8	ea47c901-a175-4022-822e-245b1ed3ebae	f
3c731801-2749-4252-b27e-0582401f12b8	69662312-c3d5-4667-a734-e63c7889bd83	f
3c731801-2749-4252-b27e-0582401f12b8	296545ab-cacc-4af3-849c-154755033111	f
\.


--
-- Data for Name: client_scope_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_role_mapping (scope_id, role_id) FROM stdin;
0093f143-85dd-4f1d-9e34-a52b7449f1a7	de44b731-5c00-4215-9a75-50ed138a8e09
\.


--
-- Data for Name: component; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component (id, name, parent_id, provider_id, provider_type, realm_id, sub_type) FROM stdin;
63dedc5b-dbac-4fa4-a07a-e109ca77e5d1	Trusted Hosts	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	trusted-hosts	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	anonymous
a8030049-fd40-4365-9871-58b8b6a7e972	Consent Required	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	consent-required	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	anonymous
81436051-adbf-46b7-9e52-b122c70c77fb	Full Scope Disabled	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	scope	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	anonymous
b5f333df-3fdd-43f9-95d4-f5504e4558ac	Max Clients Limit	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	max-clients	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	anonymous
9becbeb0-a720-4ce5-a6c4-981d8adbbb28	Allowed Protocol Mapper Types	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	anonymous
eeb28a99-965c-4da8-8d97-d161a66df8ec	Allowed Client Scopes	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	anonymous
46270737-9bf2-4ef5-bbdf-810f85b4e173	Allowed Registration Web Origins	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	registration-web-origins	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	anonymous
f785f2c2-6952-4576-965d-3d8f2e602b2d	Allowed Protocol Mapper Types	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	authenticated
a3464753-c81b-4c7e-bc7b-f6b168f859e8	Allowed Client Scopes	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	authenticated
4e99a733-a325-4585-b222-0c9cbfb74de8	Allowed Registration Web Origins	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	registration-web-origins	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	authenticated
9a909065-765a-4011-9f6f-f4d792bc60ea	rsa-generated	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	rsa-generated	org.keycloak.keys.KeyProvider	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N
51d3a31c-807a-4597-8b26-51caf7957360	rsa-enc-generated	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	rsa-enc-generated	org.keycloak.keys.KeyProvider	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N
1e57c057-a9fd-440e-a6b8-421e0fe6ba3a	hmac-generated-hs512	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	hmac-generated	org.keycloak.keys.KeyProvider	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N
2851ab0f-d9d5-49fd-a0d5-96fb37f35430	aes-generated	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	aes-generated	org.keycloak.keys.KeyProvider	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N
d0ddb602-307d-41b6-ace3-c8e64acdc0f5	\N	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	declarative-user-profile	org.keycloak.userprofile.UserProfileProvider	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N
\.


--
-- Data for Name: component_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component_config (id, component_id, name, value) FROM stdin;
0c086639-cf12-4b76-b632-1bfab3929f30	b5f333df-3fdd-43f9-95d4-f5504e4558ac	max-clients	200
d3fd8563-0813-4ae9-8e6a-add52d62fb5d	a3464753-c81b-4c7e-bc7b-f6b168f859e8	allow-default-scopes	true
e597310b-80f5-40b8-b820-a8faac13b0a2	9becbeb0-a720-4ce5-a6c4-981d8adbbb28	allowed-protocol-mapper-types	saml-user-attribute-mapper
fc7ad3f9-65f5-420d-8a78-cdd2e0d9abc6	9becbeb0-a720-4ce5-a6c4-981d8adbbb28	allowed-protocol-mapper-types	oidc-address-mapper
aa67dd6a-4fa0-42c0-9430-b536e0f446a2	9becbeb0-a720-4ce5-a6c4-981d8adbbb28	allowed-protocol-mapper-types	saml-user-property-mapper
d41c3ce5-7a00-4861-9fbc-4fd281b0543c	9becbeb0-a720-4ce5-a6c4-981d8adbbb28	allowed-protocol-mapper-types	saml-role-list-mapper
d0cccb80-c990-4bb8-9bc3-2dee3bae3169	9becbeb0-a720-4ce5-a6c4-981d8adbbb28	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
b54226ec-a3c1-4e53-9c63-3f6b8874e338	9becbeb0-a720-4ce5-a6c4-981d8adbbb28	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
bba082a9-60cb-45e5-8da2-da525ff92189	9becbeb0-a720-4ce5-a6c4-981d8adbbb28	allowed-protocol-mapper-types	oidc-full-name-mapper
ffc3128b-3c4c-4337-b5a4-d0cfc85e880d	9becbeb0-a720-4ce5-a6c4-981d8adbbb28	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
2b301df6-7c98-4904-a012-b7370580b666	eeb28a99-965c-4da8-8d97-d161a66df8ec	allow-default-scopes	true
8d4e2995-cbb2-4dc3-88b2-301aa153c66e	63dedc5b-dbac-4fa4-a07a-e109ca77e5d1	client-uris-must-match	true
a2619318-7992-4079-ab99-8c0fdcf9d129	63dedc5b-dbac-4fa4-a07a-e109ca77e5d1	host-sending-registration-request-must-match	true
f693857d-579e-4fb5-b875-e91b3935bffd	f785f2c2-6952-4576-965d-3d8f2e602b2d	allowed-protocol-mapper-types	saml-role-list-mapper
73b14e15-7d7d-47fd-b4a1-a849c31f514c	f785f2c2-6952-4576-965d-3d8f2e602b2d	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
46c5d22b-b3d1-4c1e-9c58-204b20c59fc7	f785f2c2-6952-4576-965d-3d8f2e602b2d	allowed-protocol-mapper-types	saml-user-property-mapper
b3060026-d561-4fe4-80e7-6ba873b6340f	f785f2c2-6952-4576-965d-3d8f2e602b2d	allowed-protocol-mapper-types	saml-user-attribute-mapper
ca0e9f34-cd66-4d19-860a-a6b0c1864915	f785f2c2-6952-4576-965d-3d8f2e602b2d	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
9a22641a-71fc-4d30-bc10-003faf55bc31	f785f2c2-6952-4576-965d-3d8f2e602b2d	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
c73f3365-0234-47dd-bf55-2e937a1b8667	f785f2c2-6952-4576-965d-3d8f2e602b2d	allowed-protocol-mapper-types	oidc-address-mapper
8c8910ff-f806-4e5a-9e74-0779c8ca4d0a	f785f2c2-6952-4576-965d-3d8f2e602b2d	allowed-protocol-mapper-types	oidc-full-name-mapper
9536116f-3132-41d5-a219-a340d25abcb7	51d3a31c-807a-4597-8b26-51caf7957360	keyUse	ENC
ad3c7f3a-ac5e-43b3-a605-70790f771bbb	51d3a31c-807a-4597-8b26-51caf7957360	priority	100
49b9b185-9096-41ba-a7f8-92a3c6e9b1a2	51d3a31c-807a-4597-8b26-51caf7957360	privateKey	MIIEowIBAAKCAQEA8fsm2k6lG/RXrPltH+AaTewKTCWPlDE5PacdX/j60Vu1KVLt2b7HVimYrxxuVSzCl/GZcm7vb7Y24vzQtRugteWA8jUzxHHPIzwkcLomZ4HwwktR+8v+SFeAuKnEkzLjL6GiMM4fPfGvSaDJ+c4JLBinH1qax0ae9hxotX6lIeT/VCLqgfRV05uBrgu5iucijXEQrToE2h2K7dsozd97AYf1yE7VzgTlQ/n1+wcJXmG0BvKIujiEN4qAKIPsHFVA5lxO/JcBIS1ONGn04ux3QtvntgB/a+XYhUhHz0UggXUQjvxrUqd/ODhfZLNxbhrCZ/uohNmIYKOAzcc2AnB4rQIDAQABAoIBADofAkPEyI0omQeDyIVzuTW2qHmGOxCT6yUHFvvmjG4NWjvg/p7Cn1PvfUwwJsMgE2RWBC6TfUDGkjPemA2sI2OVSq3CgBri4CcdKr6Fw7QwZoDwgPJbGspK9DDGnB/kBOP7rX6N/7yL6LelXmX5KkRUbo3OICeVq5g/Fhpj3yt+ww1+NZR50lv9ffWS72HD7uBP6we8OPX6+KLXbd3X0TuNrFzn7UeEvB2Wvc6QsaoTJc73TP9Y8XLKaXgYbShja3tfREuC6uQ1LOTER+9pnAoydtNe7RLiCsK6TUe05sSiQeLWrpHZ35+EOsV4Q+ixjy+VcnJOChPS+Y43iJmgnJkCgYEA/SF5B1sPhDbEqlsen8z51UvTULZRDVxYVoxSYA/uugJwZ0uUTeuyapcV9wOERhoQfEc7xOajH8J+pV4kxXqoTyVZmKDbkUCvzsuFQRr/DWtEg7PciFRGp3aHqg5f7hNPCiW9C849tkVwqQjPHQtKX0ScSHaA6DPsGr9a6DQPixkCgYEA9LlTPaxAhkTrdqKe5HowxDyMsD90hkf+ZlLbG6/dqwPZuNGLKnVELYKhI/TEMoFogRS7JwlapUgkcbPzZXE5BhYJpEgTK1vdRd9G7XJJIzcPJ7U0SkOuNUs3nMxDphvCfsF7OwfZAQVa2ODEp8RfScUGT3WpRZJWyDiEtaSQILUCgYAjZyEUREohRb+vy9q2ouZ2TIqbiURAyB+ayzliMhhDb7/k0o9FbqeffM4XpChF3bNcjmHvogpCkONBoa8m54bOuvyS+jx7Tj7If3J9rpbpe40zll5Luu2+0jcbM7N7CrxNQQX1tryu13twSMke2MtoE6KACALzdv+YphbCzzU1UQKBgQDDaTRhu6iuTlwimAn+cN994seIeLLoApbOR/zzp8N+Kg3xOUlBtu+g030ug+UiWxkCcXZb3mlGL0wCiumgp/8br/808eR0q98NSxOMyMRD3VQ5pcTCRDbYEV6v0p92BRaSNpba9RI/cXIwWZJOUEyyUCQQ0OhASHEJYa/+hxAbPQKBgG7VlitKOEDtigwMPQctMxBMB3FzEIR8EPfE2uGAwfPEIirq3q3eE/sL+kQme03VRvnkdHNisFzkcJ0fsxec9QfX3rgTCY14g7+Zkz4vo/x6iNrBW4q+4GnhhSB4Ko0o+3YbvHPakBWIo9gkhWj49A+kfZByYI7yeXqm2YFarGaW
acb3763a-cf81-4fb1-96cd-af47cc618047	51d3a31c-807a-4597-8b26-51caf7957360	certificate	MIICmzCCAYMCBgGh+JQ2fjANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0ODQ1WhcNMzYxMTIwMTA1MDI1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDx+ybaTqUb9Fes+W0f4BpN7ApMJY+UMTk9px1f+PrRW7UpUu3ZvsdWKZivHG5VLMKX8Zlybu9vtjbi/NC1G6C15YDyNTPEcc8jPCRwuiZngfDCS1H7y/5IV4C4qcSTMuMvoaIwzh898a9JoMn5zgksGKcfWprHRp72HGi1fqUh5P9UIuqB9FXTm4GuC7mK5yKNcRCtOgTaHYrt2yjN33sBh/XITtXOBOVD+fX7BwleYbQG8oi6OIQ3ioAog+wcVUDmXE78lwEhLU40afTi7HdC2+e2AH9r5diFSEfPRSCBdRCO/GtSp384OF9ks3FuGsJn+6iE2Yhgo4DNxzYCcHitAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAM5P0mgWkGXWowVOV6mmnz5DWOluVH2SBSfiiHYUILrFduf+55yy38shoEaHpaBjUHaODLb+lvNqumqkpP0igVSxdsOcpp6iR33ABapBaUC8nFuEoG8BLFJmX5Klbjo1m5YR4oC4thAREOz76JAsYwXeov/BDEuahyMGUSiF+1b14FjKh5HnSDhLwTZY67zaBOph4nQZfWflQAoEfz9lH7pBEpn4UoD4LWnLBZv3iiVpvi6frddQvBSl6qQNx9ovSH8JuT+WZzMg8V7Ir0vSBsRn4cShQYN7BdP50YHb5l2UqacyevKg7a0meMjDAOIRZC7YEGTCSrpVRQf+qP9/RPY=
c152d2d3-a832-4aac-926d-415fbd321460	51d3a31c-807a-4597-8b26-51caf7957360	algorithm	RSA-OAEP
fe577c3a-606c-44fc-a4e6-b97bad031e84	9a909065-765a-4011-9f6f-f4d792bc60ea	priority	100
70bce21b-7a94-4238-8bcf-c6b09d0dc0b7	9a909065-765a-4011-9f6f-f4d792bc60ea	privateKey	MIIEowIBAAKCAQEAwpVPsTQQKGps0L0QlI3xxE4iHhEcbNpZm0rIBul2j8dSp1ySThk7cMHIVeGBVVXG7XXtRHKxFxgrgCaMavmxhF3nJvkCf+ZuP+Wj+Vq55+1ISKULxatpbyRVfZpFl7eVxCnfFfIBKRzfMDZjr/+U64ACfVOqRZlm6AkXg/WYEvuT8uZJzzbL7Q4538zhSJiysox0blDx5LZURGRs28RS7ExXGUqx+U71v5vheL7sAhaEBTEIr17cDrRIXhxAFKIPO/sGEMjxMFzSjRcVmN3tIMIkFpP4OGAiS44wZ5iIi19JzWWwvwML7b6Nryn1kx2gX070ZH8gTONKM3NZ8TxCtwIDAQABAoIBAFOTFvX48yGwyEkFk5wCtX9Hwd6hIdDdHdSV04EogExz45vPpmVV8BJXoQjGAStaWsU+O+kEy+wr7O8vX2tJEMZWIMS7+ideHSdjpkChB61GXKAbB4ngvDnI5NE8VDy8VN66zz8ZQQdcB76o9bsvrtJRmoAi0cTwBOOPmCKM90LbOxFHoBKQ2bevQCBNX9M70bvgmH/bY3F1PIz4Ik/ADZxrcX7owjyfA0vxKK0kSg0y8RW/9pCyed3gyHZgsWF+bSRO0Hxngqt2PL6QYsjtcyz20t7VLcQDXogjKakZdNMKWWMLDfbJWTSXsbI8CYP3kfw4fmTlXLP+wflBxqHv3EECgYEA/is5YrP4yJPilLWhe+TA0uizV7LC/HDKVGO2+y2C0/6Fda+ggPLButka24B745cxRlo0Y328ZxEdPpJBfkRB4z3uNI7Lpfa3At2cbK18k32f78xwztEBSyDfieA3em3/Yv6TyChFydjhkdel1tXAeLEp28s9UbJkTTHCLFZ+csECgYEAw/wwx9sFcSNnQxxOBKPzL4TtESRYAuVk03iloRU59SeU8VWQOZuCnzgUILW0AlMDV2075UFEk8ElUOWIInci7WtTsKtt2k+nKhxN4RlAXO4mjrrKwIOFitE69ID1DqNBRq8z+c5vvFKnKxIloj5NWCy4Mi7OhKW28Xl4dw9Oq3cCgYEAoro70GTXaFu+WmV7UR4hEidoA0LxMbxo3eTFl0UJGP9ApRtfkI9b12v+lQBK0WjQZHGGTxiGUhqT9aagBd5frMTOyJmP6t7tRwlph+7+7lMk3duvccpAoMAYPmbuPhVEyDWjmiemntebe8tsYwKRavRKj20tAixLqVytK8Poy0ECgYAdjr9cpO+hLJG6UV6C3Kckl4uZdj2/0hDuw9dW//iJvLp920WxKn78vFxswnqvjw2F9fd+j+Vj01FpbfSmHgmqfPFWR8R9lF3FwBcOx9wpJ9Gw3QMPHcbaNMwLbBeJaZ3Cp1HTbwrzABQuLsJ2QacwkS4Gg4CqCMQajxNYAXr/6QKBgBrB8r1ZCigUAgf0kK2M3k5lYyLqsXwkwulMrHnErCxlP19ntqoZpgK2ZtoG08Pd06RcoKVXKRYDLH+D3cdK0bcT2GGZXbAqamzayLtPMKcvuvInytyrbYnK7tLvOIoLOBA4oaIs84+gKgKWoxWN6vlU3kb4imw7fI+5bGlSmDPE
c7ea0622-9383-443c-b23a-e6719d0c0b8f	9a909065-765a-4011-9f6f-f4d792bc60ea	keyUse	SIG
8663f076-ebfb-4aa6-a81d-5a403d17d955	9a909065-765a-4011-9f6f-f4d792bc60ea	certificate	MIICmzCCAYMCBgGh+JQ1+DANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0ODQ1WhcNMzYxMTIwMTA1MDI1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDClU+xNBAoamzQvRCUjfHETiIeERxs2lmbSsgG6XaPx1KnXJJOGTtwwchV4YFVVcbtde1EcrEXGCuAJoxq+bGEXecm+QJ/5m4/5aP5Wrnn7UhIpQvFq2lvJFV9mkWXt5XEKd8V8gEpHN8wNmOv/5TrgAJ9U6pFmWboCReD9ZgS+5Py5knPNsvtDjnfzOFImLKyjHRuUPHktlREZGzbxFLsTFcZSrH5TvW/m+F4vuwCFoQFMQivXtwOtEheHEAUog87+wYQyPEwXNKNFxWY3e0gwiQWk/g4YCJLjjBnmIiLX0nNZbC/Awvtvo2vKfWTHaBfTvRkfyBM40ozc1nxPEK3AgMBAAEwDQYJKoZIhvcNAQELBQADggEBAAS6kYHQmGRAmrrAeJZejCNvxc4qooILk62no8dIH3xNfsZUmzhMg0sA1byoCIWkHPBWO+qz8RJz5cjB7UrauX19v4gPlgRA5oz63dc3JzSpYuaJqlm20XfdT2EBrn5CAXWIXsPJxZPNAuTtmkTqO3Q/Er4o2qAMVmI2KUQnCtq0YsdC8MIz1GrwLfJeDQ+/Yuh5DgBSzAD0FQmeScMFD+2c3IHIv6ubWs9i7au5ZldrGERhnT3x/56YfEsh+YADxCULFA08JxodONBDx4d6AUif34gPW/x3rMo4X1WMLnKKypYxFI2qHmacoCDO1sSPl/1S2uPaT3/W/bZxCRh8rX0=
a1c1a918-1a0b-4582-be1f-30d10e352b68	d0ddb602-307d-41b6-ace3-c8e64acdc0f5	kc.user.profile.config	{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}]}
5015c3d8-1d03-4306-a59e-b19de84f2ef5	1e57c057-a9fd-440e-a6b8-421e0fe6ba3a	priority	100
53a29b59-4686-4492-b7c3-b37867504d7c	1e57c057-a9fd-440e-a6b8-421e0fe6ba3a	kid	f7ad81ed-1955-4f40-9d94-6d5c702d8099
d67602fd-a43f-4ed8-9e28-6e8e30e9e657	1e57c057-a9fd-440e-a6b8-421e0fe6ba3a	algorithm	HS512
762e14f1-f277-41d6-99af-b2aebc4eccf1	1e57c057-a9fd-440e-a6b8-421e0fe6ba3a	secret	eMmw6y0x0_KCrRLZckBAWLLKjQ0OHIVjZTgNKG9ua4grWCJf9MJUBKrMZgcTkNacXUj-_PESDTojwX7p_gnLHpEUaHRVH7ugrQzx4nV1dw2cj5LF0kzkI2bp5S-w0084jJe-TY-4QULO5DnGNsl7rvPhoLscTgyrR7Zn721JuJw
9f1f6b03-0cb3-4d44-a4b2-340b85bd8d72	2851ab0f-d9d5-49fd-a0d5-96fb37f35430	secret	XRNQ26bMdU_zVypTUrTT0g
0c0ef76e-502e-43e5-9540-dac957c9d047	2851ab0f-d9d5-49fd-a0d5-96fb37f35430	priority	100
de0e5a93-3b27-45b8-b792-0eb22aafeebf	2851ab0f-d9d5-49fd-a0d5-96fb37f35430	kid	11fc82c1-da6c-46f9-afc8-2d3c9e86c498
\.


--
-- Data for Name: composite_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.composite_role (composite, child_role) FROM stdin;
5cb175c2-1675-4091-8cc3-6ada14a59f80	4c3b42f8-1bc6-4815-b174-398372d79199
5cb175c2-1675-4091-8cc3-6ada14a59f80	44b7d78a-1470-4ee8-985f-e4f3913be9e0
5cb175c2-1675-4091-8cc3-6ada14a59f80	c9e1b543-71cf-4655-8b37-baeda0661603
5cb175c2-1675-4091-8cc3-6ada14a59f80	8e530ac0-2275-4ca4-89be-8d076964417a
5cb175c2-1675-4091-8cc3-6ada14a59f80	479f0402-0991-4ea6-9935-3a102f8491a0
5cb175c2-1675-4091-8cc3-6ada14a59f80	51b5eb5c-d7b4-43e0-bca0-8d613d5d5dcd
5cb175c2-1675-4091-8cc3-6ada14a59f80	762d44bb-3b67-4067-bb50-05d3b9bbc82b
5cb175c2-1675-4091-8cc3-6ada14a59f80	f99277b1-3cfd-4bb9-abe6-0dc5d0dbabd6
5cb175c2-1675-4091-8cc3-6ada14a59f80	c286367e-f0ff-4d79-bf3e-4433604ee81e
5cb175c2-1675-4091-8cc3-6ada14a59f80	d524d686-51e3-4a1a-a3ae-c924281070b2
5cb175c2-1675-4091-8cc3-6ada14a59f80	d7e5ab4a-cc5a-4bb6-9610-8848be9062ed
5cb175c2-1675-4091-8cc3-6ada14a59f80	961ac05d-1e1a-43b1-8e90-d6c1d28e54d7
5cb175c2-1675-4091-8cc3-6ada14a59f80	95dcff98-77c2-4019-90c9-40494de21e06
5cb175c2-1675-4091-8cc3-6ada14a59f80	6077628c-59a8-4ff1-9ea8-9f2f92f19742
5cb175c2-1675-4091-8cc3-6ada14a59f80	6cddf449-9390-47f8-9d68-d81b6d95d781
5cb175c2-1675-4091-8cc3-6ada14a59f80	e2d9b72d-ba5b-40d6-a43e-942aebdb3164
5cb175c2-1675-4091-8cc3-6ada14a59f80	90fda98c-34fe-480e-af23-cbeb70d9fad6
5cb175c2-1675-4091-8cc3-6ada14a59f80	0daac623-f4b3-49ef-bd0c-48f76f7b30c4
479f0402-0991-4ea6-9935-3a102f8491a0	e2d9b72d-ba5b-40d6-a43e-942aebdb3164
8e530ac0-2275-4ca4-89be-8d076964417a	0daac623-f4b3-49ef-bd0c-48f76f7b30c4
8e530ac0-2275-4ca4-89be-8d076964417a	6cddf449-9390-47f8-9d68-d81b6d95d781
ca15cd16-b1ee-4cee-b500-cc6b566bfc76	e542aa08-34c2-4e26-81e3-335f1a534d5e
ca15cd16-b1ee-4cee-b500-cc6b566bfc76	aef61506-4e53-45ef-90e8-54ad8bb6134d
aef61506-4e53-45ef-90e8-54ad8bb6134d	65471a4c-31bd-4ca0-9fa1-4858eafa98e7
79f3f0a5-cde1-4957-9303-cdd23a7f8cf4	f0ac332c-5725-4f9f-af2c-89d36b744aa3
5cb175c2-1675-4091-8cc3-6ada14a59f80	ce043715-720e-45ed-9c03-2ef12c2e7d86
ca15cd16-b1ee-4cee-b500-cc6b566bfc76	de44b731-5c00-4215-9a75-50ed138a8e09
ca15cd16-b1ee-4cee-b500-cc6b566bfc76	a280b92c-8560-4b88-ad86-b948a0a13ec6
\.


--
-- Data for Name: credential; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.credential (id, salt, type, user_id, created_date, user_label, secret_data, credential_data, priority, version) FROM stdin;
\.


--
-- Data for Name: databasechangelog; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.databasechangelog (id, author, filename, dateexecuted, orderexecuted, exectype, md5sum, description, comments, tag, liquibase, contexts, labels, deployment_id) FROM stdin;
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/jpa-changelog-1.0.0.Final.xml	2026-11-20 10:50:18.792632	1	EXECUTED	9:6f1016664e21e16d26517a4418f5e3df	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.33.0	\N	\N	5171815580
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/db2-jpa-changelog-1.0.0.Final.xml	2026-11-20 10:50:18.803931	2	MARK_RAN	9:828775b1596a07d1200ba1d49e5e3941	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.33.0	\N	\N	5171815580
1.1.0.Beta1	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Beta1.xml	2026-11-20 10:50:18.829209	3	EXECUTED	9:5f090e44a7d595883c1fb61f4b41fd38	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...		\N	4.33.0	\N	\N	5171815580
1.1.0.Final	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Final.xml	2026-11-20 10:50:18.832156	4	EXECUTED	9:c07e577387a3d2c04d1adc9aaad8730e	renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY		\N	4.33.0	\N	\N	5171815580
1.2.0.Beta1	psilva@redhat.com	META-INF/jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:50:18.89341	5	EXECUTED	9:b68ce996c655922dbcd2fe6b6ae72686	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.33.0	\N	\N	5171815580
1.2.0.Beta1	psilva@redhat.com	META-INF/db2-jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:50:18.897175	6	MARK_RAN	9:543b5c9989f024fe35c6f6c5a97de88e	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.33.0	\N	\N	5171815580
1.2.0.RC1	bburke@redhat.com	META-INF/jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:50:18.951566	7	EXECUTED	9:765afebbe21cf5bbca048e632df38336	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.33.0	\N	\N	5171815580
1.2.0.RC1	bburke@redhat.com	META-INF/db2-jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:50:18.954486	8	MARK_RAN	9:db4a145ba11a6fdaefb397f6dbf829a1	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.33.0	\N	\N	5171815580
1.2.0.Final	keycloak	META-INF/jpa-changelog-1.2.0.Final.xml	2026-11-20 10:50:18.959247	9	EXECUTED	9:9d05c7be10cdb873f8bcb41bc3a8ab23	update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT		\N	4.33.0	\N	\N	5171815580
1.3.0	bburke@redhat.com	META-INF/jpa-changelog-1.3.0.xml	2026-11-20 10:50:19.022853	10	EXECUTED	9:18593702353128d53111f9b1ff0b82b8	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...		\N	4.33.0	\N	\N	5171815580
1.4.0	bburke@redhat.com	META-INF/jpa-changelog-1.4.0.xml	2026-11-20 10:50:19.059727	11	EXECUTED	9:6122efe5f090e41a85c0f1c9e52cbb62	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.33.0	\N	\N	5171815580
1.4.0	bburke@redhat.com	META-INF/db2-jpa-changelog-1.4.0.xml	2026-11-20 10:50:19.062292	12	MARK_RAN	9:e1ff28bf7568451453f844c5d54bb0b5	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.33.0	\N	\N	5171815580
1.5.0	bburke@redhat.com	META-INF/jpa-changelog-1.5.0.xml	2026-11-20 10:50:19.076892	13	EXECUTED	9:7af32cd8957fbc069f796b61217483fd	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.33.0	\N	\N	5171815580
1.6.1_from15	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:50:19.087916	14	EXECUTED	9:6005e15e84714cd83226bf7879f54190	addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...		\N	4.33.0	\N	\N	5171815580
1.6.1_from16-pre	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:50:19.089135	15	MARK_RAN	9:bf656f5a2b055d07f314431cae76f06c	delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
1.6.1_from16	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:50:19.090896	16	MARK_RAN	9:f8dadc9284440469dcf71e25ca6ab99b	dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...		\N	4.33.0	\N	\N	5171815580
1.6.1	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:50:19.092636	17	EXECUTED	9:d41d8cd98f00b204e9800998ecf8427e	empty		\N	4.33.0	\N	\N	5171815580
1.7.0	bburke@redhat.com	META-INF/jpa-changelog-1.7.0.xml	2026-11-20 10:50:19.123725	18	EXECUTED	9:3368ff0be4c2855ee2dd9ca813b38d8e	createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...		\N	4.33.0	\N	\N	5171815580
1.8.0	mposolda@redhat.com	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:50:19.152146	19	EXECUTED	9:8ac2fb5dd030b24c0570a763ed75ed20	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.33.0	\N	\N	5171815580
1.8.0-2	keycloak	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:50:19.156017	20	EXECUTED	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.33.0	\N	\N	5171815580
22.0.5-24031	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:50:21.54871	119	MARK_RAN	9:a60d2d7b315ec2d3eba9e2f145f9df28	customChange		\N	4.33.0	\N	\N	5171815580
1.8.0	mposolda@redhat.com	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:50:19.15824	21	MARK_RAN	9:831e82914316dc8a57dc09d755f23c51	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.33.0	\N	\N	5171815580
1.8.0-2	keycloak	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:50:19.160288	22	MARK_RAN	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.33.0	\N	\N	5171815580
1.9.0	mposolda@redhat.com	META-INF/jpa-changelog-1.9.0.xml	2026-11-20 10:50:19.214568	23	EXECUTED	9:bc3d0f9e823a69dc21e23e94c7a94bb1	update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...		\N	4.33.0	\N	\N	5171815580
1.9.1	keycloak	META-INF/jpa-changelog-1.9.1.xml	2026-11-20 10:50:19.219216	24	EXECUTED	9:c9999da42f543575ab790e76439a2679	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.33.0	\N	\N	5171815580
1.9.1	keycloak	META-INF/db2-jpa-changelog-1.9.1.xml	2026-11-20 10:50:19.22039	25	MARK_RAN	9:0d6c65c6f58732d81569e77b10ba301d	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.33.0	\N	\N	5171815580
1.9.2	keycloak	META-INF/jpa-changelog-1.9.2.xml	2026-11-20 10:50:19.459888	26	EXECUTED	9:fc576660fc016ae53d2d4778d84d86d0	createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...		\N	4.33.0	\N	\N	5171815580
authz-2.0.0	psilva@redhat.com	META-INF/jpa-changelog-authz-2.0.0.xml	2026-11-20 10:50:19.498811	27	EXECUTED	9:43ed6b0da89ff77206289e87eaa9c024	createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...		\N	4.33.0	\N	\N	5171815580
authz-2.5.1	psilva@redhat.com	META-INF/jpa-changelog-authz-2.5.1.xml	2026-11-20 10:50:19.501328	28	EXECUTED	9:44bae577f551b3738740281eceb4ea70	update tableName=RESOURCE_SERVER_POLICY		\N	4.33.0	\N	\N	5171815580
2.1.0-KEYCLOAK-5461	bburke@redhat.com	META-INF/jpa-changelog-2.1.0.xml	2026-11-20 10:50:19.524098	29	EXECUTED	9:bd88e1f833df0420b01e114533aee5e8	createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...		\N	4.33.0	\N	\N	5171815580
2.2.0	bburke@redhat.com	META-INF/jpa-changelog-2.2.0.xml	2026-11-20 10:50:19.530814	30	EXECUTED	9:a7022af5267f019d020edfe316ef4371	addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...		\N	4.33.0	\N	\N	5171815580
2.3.0	bburke@redhat.com	META-INF/jpa-changelog-2.3.0.xml	2026-11-20 10:50:19.539887	31	EXECUTED	9:fc155c394040654d6a79227e56f5e25a	createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...		\N	4.33.0	\N	\N	5171815580
2.4.0	bburke@redhat.com	META-INF/jpa-changelog-2.4.0.xml	2026-11-20 10:50:19.542514	32	EXECUTED	9:eac4ffb2a14795e5dc7b426063e54d88	customChange		\N	4.33.0	\N	\N	5171815580
2.5.0	bburke@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:50:19.546456	33	EXECUTED	9:54937c05672568c4c64fc9524c1e9462	customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
2.5.0-unicode-oracle	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:50:19.547658	34	MARK_RAN	9:f9753208029f582525ed12011a19d054	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.33.0	\N	\N	5171815580
2.5.0-unicode-other-dbs	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:50:19.562532	35	EXECUTED	9:33d72168746f81f98ae3a1e8e0ca3554	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.33.0	\N	\N	5171815580
2.5.0-duplicate-email-support	slawomir@dabek.name	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:50:19.566539	36	EXECUTED	9:61b6d3d7a4c0e0024b0c839da283da0c	addColumn tableName=REALM		\N	4.33.0	\N	\N	5171815580
2.5.0-unique-group-names	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:50:19.568981	37	EXECUTED	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171815580
2.5.1	bburke@redhat.com	META-INF/jpa-changelog-2.5.1.xml	2026-11-20 10:50:19.57138	38	EXECUTED	9:a2b870802540cb3faa72098db5388af3	addColumn tableName=FED_USER_CONSENT		\N	4.33.0	\N	\N	5171815580
3.0.0	bburke@redhat.com	META-INF/jpa-changelog-3.0.0.xml	2026-11-20 10:50:19.57368	39	EXECUTED	9:132a67499ba24bcc54fb5cbdcfe7e4c0	addColumn tableName=IDENTITY_PROVIDER		\N	4.33.0	\N	\N	5171815580
3.2.0-fix	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:50:19.574379	40	MARK_RAN	9:938f894c032f5430f2b0fafb1a243462	addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS		\N	4.33.0	\N	\N	5171815580
3.2.0-fix-with-keycloak-5416	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:50:19.57548	41	MARK_RAN	9:845c332ff1874dc5d35974b0babf3006	dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS		\N	4.33.0	\N	\N	5171815580
3.2.0-fix-offline-sessions	hmlnarik	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:50:19.578479	42	EXECUTED	9:fc86359c079781adc577c5a217e4d04c	customChange		\N	4.33.0	\N	\N	5171815580
3.2.0-fixed	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:50:20.417328	43	EXECUTED	9:59a64800e3c0d09b825f8a3b444fa8f4	addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...		\N	4.33.0	\N	\N	5171815580
3.3.0	keycloak	META-INF/jpa-changelog-3.3.0.xml	2026-11-20 10:50:20.41996	44	EXECUTED	9:d48d6da5c6ccf667807f633fe489ce88	addColumn tableName=USER_ENTITY		\N	4.33.0	\N	\N	5171815580
authz-3.4.0.CR1-resource-server-pk-change-part1	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:50:20.423532	45	EXECUTED	9:dde36f7973e80d71fceee683bc5d2951	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE		\N	4.33.0	\N	\N	5171815580
authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:50:20.42686	46	EXECUTED	9:b855e9b0a406b34fa323235a0cf4f640	customChange		\N	4.33.0	\N	\N	5171815580
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:50:20.428128	47	MARK_RAN	9:51abbacd7b416c50c4421a8cabf7927e	dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE		\N	4.33.0	\N	\N	5171815580
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:50:20.497853	48	EXECUTED	9:bdc99e567b3398bac83263d375aad143	addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...		\N	4.33.0	\N	\N	5171815580
authn-3.4.0.CR1-refresh-token-max-reuse	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:50:20.50089	49	EXECUTED	9:d198654156881c46bfba39abd7769e69	addColumn tableName=REALM		\N	4.33.0	\N	\N	5171815580
3.4.0	keycloak	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:50:20.51687	50	EXECUTED	9:cfdd8736332ccdd72c5256ccb42335db	addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...		\N	4.33.0	\N	\N	5171815580
3.4.0-KEYCLOAK-5230	hmlnarik@redhat.com	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:50:20.707877	51	EXECUTED	9:7c84de3d9bd84d7f077607c1a4dcb714	createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...		\N	4.33.0	\N	\N	5171815580
3.4.1	psilva@redhat.com	META-INF/jpa-changelog-3.4.1.xml	2026-11-20 10:50:20.710068	52	EXECUTED	9:5a6bb36cbefb6a9d6928452c0852af2d	modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
3.4.2	keycloak	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:50:20.712127	53	EXECUTED	9:8f23e334dbc59f82e0a328373ca6ced0	update tableName=REALM		\N	4.33.0	\N	\N	5171815580
3.4.2-KEYCLOAK-5172	mkanis@redhat.com	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:50:20.714106	54	EXECUTED	9:9156214268f09d970cdf0e1564d866af	update tableName=CLIENT		\N	4.33.0	\N	\N	5171815580
4.0.0-KEYCLOAK-6335	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:50:20.717519	55	EXECUTED	9:db806613b1ed154826c02610b7dbdf74	createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS		\N	4.33.0	\N	\N	5171815580
4.0.0-CLEANUP-UNUSED-TABLE	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:50:20.721377	56	EXECUTED	9:229a041fb72d5beac76bb94a5fa709de	dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING		\N	4.33.0	\N	\N	5171815580
4.0.0-KEYCLOAK-6228	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:50:20.745145	57	EXECUTED	9:079899dade9c1e683f26b2aa9ca6ff04	dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...		\N	4.33.0	\N	\N	5171815580
4.0.0-KEYCLOAK-5579-fixed	mposolda@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:50:20.970366	58	EXECUTED	9:139b79bcbbfe903bb1c2d2a4dbf001d9	dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...		\N	4.33.0	\N	\N	5171815580
authz-4.0.0.CR1	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.CR1.xml	2026-11-20 10:50:20.983705	59	EXECUTED	9:b55738ad889860c625ba2bf483495a04	createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...		\N	4.33.0	\N	\N	5171815580
authz-4.0.0.Beta3	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.Beta3.xml	2026-11-20 10:50:20.987747	60	EXECUTED	9:e0057eac39aa8fc8e09ac6cfa4ae15fe	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY		\N	4.33.0	\N	\N	5171815580
authz-4.2.0.Final	mhajas@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:50:20.993057	61	EXECUTED	9:42a33806f3a0443fe0e7feeec821326c	createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...		\N	4.33.0	\N	\N	5171815580
authz-4.2.0.Final-KEYCLOAK-9944	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:50:20.995729	62	EXECUTED	9:9968206fca46eecc1f51db9c024bfe56	addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS		\N	4.33.0	\N	\N	5171815580
4.2.0-KEYCLOAK-6313	wadahiro@gmail.com	META-INF/jpa-changelog-4.2.0.xml	2026-11-20 10:50:20.998003	63	EXECUTED	9:92143a6daea0a3f3b8f598c97ce55c3d	addColumn tableName=REQUIRED_ACTION_PROVIDER		\N	4.33.0	\N	\N	5171815580
4.3.0-KEYCLOAK-7984	wadahiro@gmail.com	META-INF/jpa-changelog-4.3.0.xml	2026-11-20 10:50:21.000085	64	EXECUTED	9:82bab26a27195d889fb0429003b18f40	update tableName=REQUIRED_ACTION_PROVIDER		\N	4.33.0	\N	\N	5171815580
4.6.0-KEYCLOAK-7950	psilva@redhat.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:50:21.002003	65	EXECUTED	9:e590c88ddc0b38b0ae4249bbfcb5abc3	update tableName=RESOURCE_SERVER_RESOURCE		\N	4.33.0	\N	\N	5171815580
4.6.0-KEYCLOAK-8377	keycloak	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:50:21.026423	66	EXECUTED	9:5c1f475536118dbdc38d5d7977950cc0	createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...		\N	4.33.0	\N	\N	5171815580
4.6.0-KEYCLOAK-8555	gideonray@gmail.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:50:21.050067	67	EXECUTED	9:e7c9f5f9c4d67ccbbcc215440c718a17	createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT		\N	4.33.0	\N	\N	5171815580
4.7.0-KEYCLOAK-1267	sguilhen@redhat.com	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:50:21.053857	68	EXECUTED	9:88e0bfdda924690d6f4e430c53447dd5	addColumn tableName=REALM		\N	4.33.0	\N	\N	5171815580
4.7.0-KEYCLOAK-7275	keycloak	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:50:21.083258	69	EXECUTED	9:f53177f137e1c46b6a88c59ec1cb5218	renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...		\N	4.33.0	\N	\N	5171815580
4.8.0-KEYCLOAK-8835	sguilhen@redhat.com	META-INF/jpa-changelog-4.8.0.xml	2026-11-20 10:50:21.087916	70	EXECUTED	9:a74d33da4dc42a37ec27121580d1459f	addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM		\N	4.33.0	\N	\N	5171815580
authz-7.0.0-KEYCLOAK-10443	psilva@redhat.com	META-INF/jpa-changelog-authz-7.0.0.xml	2026-11-20 10:50:21.091033	71	EXECUTED	9:fd4ade7b90c3b67fae0bfcfcb42dfb5f	addColumn tableName=RESOURCE_SERVER		\N	4.33.0	\N	\N	5171815580
8.0.0-adding-credential-columns	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:50:21.096129	72	EXECUTED	9:aa072ad090bbba210d8f18781b8cebf4	addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL		\N	4.33.0	\N	\N	5171815580
8.0.0-updating-credential-data-not-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:50:21.101809	73	EXECUTED	9:1ae6be29bab7c2aa376f6983b932be37	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.33.0	\N	\N	5171815580
8.0.0-updating-credential-data-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:50:21.103482	74	MARK_RAN	9:14706f286953fc9a25286dbd8fb30d97	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.33.0	\N	\N	5171815580
8.0.0-credential-cleanup-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:50:21.117446	75	EXECUTED	9:2b9cc12779be32c5b40e2e67711a218b	dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...		\N	4.33.0	\N	\N	5171815580
8.0.0-resource-tag-support	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:50:21.141735	76	EXECUTED	9:91fa186ce7a5af127a2d7a91ee083cc5	addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.33.0	\N	\N	5171815580
9.0.0-always-display-client	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:50:21.144811	77	EXECUTED	9:6335e5c94e83a2639ccd68dd24e2e5ad	addColumn tableName=CLIENT		\N	4.33.0	\N	\N	5171815580
9.0.0-drop-constraints-for-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:50:21.145822	78	MARK_RAN	9:6bdb5658951e028bfe16fa0a8228b530	dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...		\N	4.33.0	\N	\N	5171815580
9.0.0-increase-column-size-federated-fk	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:50:21.15981	79	EXECUTED	9:d5bc15a64117ccad481ce8792d4c608f	modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...		\N	4.33.0	\N	\N	5171815580
9.0.0-recreate-constraints-after-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:50:21.160953	80	MARK_RAN	9:077cba51999515f4d3e7ad5619ab592c	addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...		\N	4.33.0	\N	\N	5171815580
9.0.1-add-index-to-client.client_id	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:50:21.185754	81	EXECUTED	9:be969f08a163bf47c6b9e9ead8ac2afb	createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT		\N	4.33.0	\N	\N	5171815580
9.0.1-KEYCLOAK-12579-drop-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:50:21.186919	82	MARK_RAN	9:6d3bb4408ba5a72f39bd8a0b301ec6e3	dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171815580
9.0.1-KEYCLOAK-12579-add-not-null-constraint	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:50:21.190424	83	EXECUTED	9:966bda61e46bebf3cc39518fbed52fa7	addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171815580
9.0.1-KEYCLOAK-12579-recreate-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:50:21.191223	84	MARK_RAN	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171815580
9.0.1-add-index-to-events	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:50:21.214154	85	EXECUTED	9:7d93d602352a30c0c317e6a609b56599	createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY		\N	4.33.0	\N	\N	5171815580
map-remove-ri	keycloak	META-INF/jpa-changelog-11.0.0.xml	2026-11-20 10:50:21.21847	86	EXECUTED	9:71c5969e6cdd8d7b6f47cebc86d37627	dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9		\N	4.33.0	\N	\N	5171815580
map-remove-ri	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:50:21.225531	87	EXECUTED	9:a9ba7d47f065f041b7da856a81762021	dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...		\N	4.33.0	\N	\N	5171815580
12.1.0-add-realm-localization-table	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:50:21.230463	88	EXECUTED	9:fffabce2bc01e1a8f5110d5278500065	createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS		\N	4.33.0	\N	\N	5171815580
default-roles	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:50:21.233937	89	EXECUTED	9:fa8a5b5445e3857f4b010bafb5009957	addColumn tableName=REALM; customChange		\N	4.33.0	\N	\N	5171815580
default-roles-cleanup	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:50:21.239573	90	EXECUTED	9:67ac3241df9a8582d591c5ed87125f39	dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES		\N	4.33.0	\N	\N	5171815580
13.0.0-KEYCLOAK-16844	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:50:21.262349	91	EXECUTED	9:ad1194d66c937e3ffc82386c050ba089	createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
map-remove-ri-13.0.0	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:50:21.269224	92	EXECUTED	9:d9be619d94af5a2f5d07b9f003543b91	dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...		\N	4.33.0	\N	\N	5171815580
13.0.0-KEYCLOAK-17992-drop-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:50:21.270236	93	MARK_RAN	9:544d201116a0fcc5a5da0925fbbc3bde	dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT		\N	4.33.0	\N	\N	5171815580
13.0.0-increase-column-size-federated	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:50:21.276324	94	EXECUTED	9:43c0c1055b6761b4b3e89de76d612ccf	modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT		\N	4.33.0	\N	\N	5171815580
13.0.0-KEYCLOAK-17992-recreate-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:50:21.277401	95	MARK_RAN	9:8bd711fd0330f4fe980494ca43ab1139	addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...		\N	4.33.0	\N	\N	5171815580
json-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:50:21.281958	96	EXECUTED	9:e07d2bc0970c348bb06fb63b1f82ddbf	addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE		\N	4.33.0	\N	\N	5171815580
14.0.0-KEYCLOAK-11019	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:50:21.340119	97	EXECUTED	9:24fb8611e97f29989bea412aa38d12b7	createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
14.0.0-KEYCLOAK-18286	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:50:21.341122	98	MARK_RAN	9:259f89014ce2506ee84740cbf7163aa7	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
14.0.0-KEYCLOAK-18286-revert	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:50:21.348619	99	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
14.0.0-KEYCLOAK-18286-supported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:50:21.370576	100	EXECUTED	9:60ca84a0f8c94ec8c3504a5a3bc88ee8	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
14.0.0-KEYCLOAK-18286-unsupported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:50:21.37165	101	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
KEYCLOAK-17267-add-index-to-user-attributes	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:50:21.395005	102	EXECUTED	9:0b305d8d1277f3a89a0a53a659ad274c	createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE		\N	4.33.0	\N	\N	5171815580
KEYCLOAK-18146-add-saml-art-binding-identifier	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:50:21.397452	103	EXECUTED	9:2c374ad2cdfe20e2905a84c8fac48460	customChange		\N	4.33.0	\N	\N	5171815580
15.0.0-KEYCLOAK-18467	keycloak	META-INF/jpa-changelog-15.0.0.xml	2026-11-20 10:50:21.40106	104	EXECUTED	9:47a760639ac597360a8219f5b768b4de	addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...		\N	4.33.0	\N	\N	5171815580
17.0.0-9562	keycloak	META-INF/jpa-changelog-17.0.0.xml	2026-11-20 10:50:21.424603	105	EXECUTED	9:a6272f0576727dd8cad2522335f5d99e	createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY		\N	4.33.0	\N	\N	5171815580
18.0.0-10625-IDX_ADMIN_EVENT_TIME	keycloak	META-INF/jpa-changelog-18.0.0.xml	2026-11-20 10:50:21.447215	106	EXECUTED	9:015479dbd691d9cc8669282f4828c41d	createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY		\N	4.33.0	\N	\N	5171815580
18.0.15-30992-index-consent	keycloak	META-INF/jpa-changelog-18.0.15.xml	2026-11-20 10:50:21.473283	107	EXECUTED	9:80071ede7a05604b1f4906f3bf3b00f0	createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE		\N	4.33.0	\N	\N	5171815580
19.0.0-10135	keycloak	META-INF/jpa-changelog-19.0.0.xml	2026-11-20 10:50:21.475632	108	EXECUTED	9:9518e495fdd22f78ad6425cc30630221	customChange		\N	4.33.0	\N	\N	5171815580
20.0.0-12964-supported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:50:21.496462	109	EXECUTED	9:e5f243877199fd96bcc842f27a1656ac	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.33.0	\N	\N	5171815580
20.0.0-12964-supported-dbs-edb-migration	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:50:21.52468	110	EXECUTED	9:a6b18a8e38062df5793edbe064f4aecd	dropIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE; createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.33.0	\N	\N	5171815580
20.0.0-12964-unsupported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:50:21.525735	111	MARK_RAN	9:1a6fcaa85e20bdeae0a9ce49b41946a5	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.33.0	\N	\N	5171815580
client-attributes-string-accomodation-fixed-pre-drop-index	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:50:21.527985	112	EXECUTED	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
client-attributes-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:50:21.530931	113	EXECUTED	9:3f332e13e90739ed0c35b0b25b7822ca	addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
client-attributes-string-accomodation-fixed-post-create-index	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:50:21.531957	114	MARK_RAN	9:bd2bd0fc7768cf0845ac96a8786fa735	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
21.0.2-17277	keycloak	META-INF/jpa-changelog-21.0.2.xml	2026-11-20 10:50:21.534761	115	EXECUTED	9:7ee1f7a3fb8f5588f171fb9a6ab623c0	customChange		\N	4.33.0	\N	\N	5171815580
21.1.0-19404	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:50:21.543061	116	EXECUTED	9:3d7e830b52f33676b9d64f7f2b2ea634	modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER		\N	4.33.0	\N	\N	5171815580
21.1.0-19404-2	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:50:21.545065	117	MARK_RAN	9:627d032e3ef2c06c0e1f73d2ae25c26c	addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...		\N	4.33.0	\N	\N	5171815580
22.0.0-17484-updated	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:50:21.547958	118	EXECUTED	9:90af0bfd30cafc17b9f4d6eccd92b8b3	customChange		\N	4.33.0	\N	\N	5171815580
23.0.0-12062	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:50:21.553136	120	EXECUTED	9:2168fbe728fec46ae9baf15bf80927b8	addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG		\N	4.33.0	\N	\N	5171815580
23.0.0-17258	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:50:21.554982	121	EXECUTED	9:36506d679a83bbfda85a27ea1864dca8	addColumn tableName=EVENT_ENTITY		\N	4.33.0	\N	\N	5171815580
24.0.0-9758	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:50:21.646112	122	EXECUTED	9:502c557a5189f600f0f445a9b49ebbce	addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...		\N	4.33.0	\N	\N	5171815580
24.0.0-9758-2	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:50:21.649078	123	EXECUTED	9:bf0fdee10afdf597a987adbf291db7b2	customChange		\N	4.33.0	\N	\N	5171815580
24.0.0-26618-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:50:21.652881	124	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
24.0.0-26618-reindex	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:50:21.682764	125	EXECUTED	9:08707c0f0db1cef6b352db03a60edc7f	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
24.0.0-26618-edb-migration	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:50:21.711843	126	EXECUTED	9:2f684b29d414cd47efe3a3599f390741	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES; createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
24.0.2-27228	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:50:21.714753	127	EXECUTED	9:eaee11f6b8aa25d2cc6a84fb86fc6238	customChange		\N	4.33.0	\N	\N	5171815580
24.0.2-27967-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:50:21.716062	128	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
24.0.2-27967-reindex	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:50:21.717698	129	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171815580
25.0.0-28265-tables	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.72108	130	EXECUTED	9:deda2df035df23388af95bbd36c17cef	addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171815580
25.0.0-28265-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.745714	131	EXECUTED	9:3e96709818458ae49f3c679ae58d263a	createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
25.0.0-28265-index-cleanup-uss-createdon	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.75187	132	EXECUTED	9:78ab4fc129ed5e8265dbcc3485fba92f	dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
25.0.0-28265-index-cleanup-uss-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.757655	133	EXECUTED	9:de5f7c1f7e10994ed8b62e621d20eaab	dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
25.0.0-28265-index-cleanup-uss-by-usersess	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.762737	134	EXECUTED	9:6eee220d024e38e89c799417ec33667f	dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
25.0.0-28265-index-cleanup-css-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.7686	135	EXECUTED	9:5411d2fb2891d3e8d63ddb55dfa3c0c9	dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171815580
25.0.0-28265-index-2-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.770266	136	MARK_RAN	9:b7ef76036d3126bb83c2423bf4d449d6	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
25.0.0-28265-index-2-not-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.795354	137	EXECUTED	9:23396cf51ab8bc1ae6f0cac7f9f6fcf7	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
25.0.0-org	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.802779	138	EXECUTED	9:5c859965c2c9b9c72136c360649af157	createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN		\N	4.33.0	\N	\N	5171815580
unique-consentuser	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.808846	139	EXECUTED	9:5857626a2ea8767e9a6c66bf3a2cb32f	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.33.0	\N	\N	5171815580
unique-consentuser-edb-migration	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.814176	140	MARK_RAN	9:5857626a2ea8767e9a6c66bf3a2cb32f	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.33.0	\N	\N	5171815580
unique-consentuser-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.815886	141	MARK_RAN	9:b79478aad5adaa1bc428e31563f55e8e	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.33.0	\N	\N	5171815580
25.0.0-28861-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:50:21.86058	142	EXECUTED	9:b9acb58ac958d9ada0fe12a5d4794ab1	createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET		\N	4.33.0	\N	\N	5171815580
26.0.0-org-alias	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.86499	143	EXECUTED	9:6ef7d63e4412b3c2d66ed179159886a4	addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG		\N	4.33.0	\N	\N	5171815580
26.0.0-org-group	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.86973	144	EXECUTED	9:da8e8087d80ef2ace4f89d8c5b9ca223	addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange		\N	4.33.0	\N	\N	5171815580
26.0.0-org-indexes	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.895059	145	EXECUTED	9:79b05dcd610a8c7f25ec05135eec0857	createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN		\N	4.33.0	\N	\N	5171815580
26.0.0-org-group-membership	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.898059	146	EXECUTED	9:a6ace2ce583a421d89b01ba2a28dc2d4	addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP		\N	4.33.0	\N	\N	5171815580
31296-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.901529	147	EXECUTED	9:64ef94489d42a358e8304b0e245f0ed4	createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN		\N	4.33.0	\N	\N	5171815580
31725-index-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.923412	148	EXECUTED	9:b994246ec2bf7c94da881e1d28782c7b	createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN		\N	4.33.0	\N	\N	5171815580
26.0.0-idps-for-login	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.96964	149	EXECUTED	9:51f5fffadf986983d4bd59582c6c1604	addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange		\N	4.33.0	\N	\N	5171815580
26.0.0-32583-drop-redundant-index-on-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.974559	150	EXECUTED	9:24972d83bf27317a055d234187bb4af9	dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171815580
26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.990432	151	EXECUTED	9:febdc0f47f2ed241c59e60f58c3ceea5	dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...		\N	4.33.0	\N	\N	5171815580
26.0.0-33201-org-redirect-url	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:50:21.993564	152	EXECUTED	9:4d0e22b0ac68ebe9794fa9cb752ea660	addColumn tableName=ORG		\N	4.33.0	\N	\N	5171815580
29399-jdbc-ping-default	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:50:21.998444	153	EXECUTED	9:007dbe99d7203fca403b89d4edfdf21e	createTable tableName=JGROUPS_PING; addPrimaryKey constraintName=CONSTRAINT_JGROUPS_PING, tableName=JGROUPS_PING		\N	4.33.0	\N	\N	5171815580
26.1.0-34013	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:50:22.003015	154	EXECUTED	9:e6b686a15759aef99a6d758a5c4c6a26	addColumn tableName=ADMIN_EVENT_ENTITY		\N	4.33.0	\N	\N	5171815580
26.1.0-34380	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:50:22.006981	155	EXECUTED	9:ac8b9edb7c2b6c17a1c7a11fcf5ccf01	dropTable tableName=USERNAME_LOGIN_FAILURE		\N	4.33.0	\N	\N	5171815580
26.2.0-36750	keycloak	META-INF/jpa-changelog-26.2.0.xml	2026-11-20 10:50:22.011262	156	EXECUTED	9:b49ce951c22f7eb16480ff085640a33a	createTable tableName=SERVER_CONFIG		\N	4.33.0	\N	\N	5171815580
26.2.0-26106	keycloak	META-INF/jpa-changelog-26.2.0.xml	2026-11-20 10:50:22.014326	157	EXECUTED	9:b5877d5dab7d10ff3a9d209d7beb6680	addColumn tableName=CREDENTIAL		\N	4.33.0	\N	\N	5171815580
26.2.6-39866-duplicate	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:50:22.017444	158	EXECUTED	9:1dc67ccee24f30331db2cba4f372e40e	customChange		\N	4.33.0	\N	\N	5171815580
26.2.6-39866-uk	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:50:22.020533	159	EXECUTED	9:b70b76f47210cf0a5f4ef0e219eac7cd	addUniqueConstraint constraintName=UK_MIGRATION_VERSION, tableName=MIGRATION_MODEL		\N	4.33.0	\N	\N	5171815580
26.2.6-40088-duplicate	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:50:22.023801	160	EXECUTED	9:cc7e02ed69ab31979afb1982f9670e8f	customChange		\N	4.33.0	\N	\N	5171815580
26.2.6-40088-uk	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:50:22.026526	161	EXECUTED	9:5bb848128da7bc4595cc507383325241	addUniqueConstraint constraintName=UK_MIGRATION_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.33.0	\N	\N	5171815580
26.3.0-groups-description	keycloak	META-INF/jpa-changelog-26.3.0.xml	2026-11-20 10:50:22.029513	162	EXECUTED	9:e1a3c05574326fb5b246b73b9a4c4d49	addColumn tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171815580
26.4.0-40933-saml-encryption-attributes	keycloak	META-INF/jpa-changelog-26.4.0.xml	2026-11-20 10:50:22.032922	163	EXECUTED	9:7e9eaba362ca105efdda202303a4fe49	customChange		\N	4.33.0	\N	\N	5171815580
26.4.0-51321	keycloak	META-INF/jpa-changelog-26.4.0.xml	2026-11-20 10:50:22.055879	164	EXECUTED	9:34bab2bc56f75ffd7e347c580874e306	createIndex indexName=IDX_EVENT_ENTITY_USER_ID_TYPE, tableName=EVENT_ENTITY		\N	4.33.0	\N	\N	5171815580
40343-workflow-state-table	keycloak	META-INF/jpa-changelog-26.4.0.xml	2026-11-20 10:50:22.098592	165	EXECUTED	9:ed3ab4723ceed210e5b5e60ac4562106	createTable tableName=WORKFLOW_STATE; addPrimaryKey constraintName=PK_WORKFLOW_STATE, tableName=WORKFLOW_STATE; addUniqueConstraint constraintName=UQ_WORKFLOW_RESOURCE, tableName=WORKFLOW_STATE; createIndex indexName=IDX_WORKFLOW_STATE_STEP, table...		\N	4.33.0	\N	\N	5171815580
26.5.0-index-offline-css-by-client	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.121756	166	EXECUTED	9:383e981ce95d16e32af757b7998820f7	createIndex indexName=IDX_OFFLINE_CSS_BY_CLIENT, tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171815580
26.5.0-index-offline-css-by-client-storage-provider	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.147513	167	EXECUTED	9:f5bc200e6fa7d7e483854dee535ca425	createIndex indexName=IDX_OFFLINE_CSS_BY_CLIENT_STORAGE_PROVIDER, tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171815580
26.5.0-idp-config-allow-null-fixed-drop-mssql-index	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.148886	168	MARK_RAN	9:50c51d2c98cd1d624eb1c485c3cf1f75	dropIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER		\N	4.33.0	\N	\N	5171815580
26.5.0-idp-config-allow-null	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.157857	169	EXECUTED	9:b667fb087874303b324c1af7fae4f606	dropDefaultValue columnName=TRUST_EMAIL, tableName=IDENTITY_PROVIDER; dropNotNullConstraint columnName=TRUST_EMAIL, tableName=IDENTITY_PROVIDER; dropNotNullConstraint columnName=STORE_TOKEN, tableName=IDENTITY_PROVIDER; dropDefaultValue columnName...		\N	4.33.0	\N	\N	5171815580
26.5.0-idp-config-allow-null-fixed-create-mssql-index	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.159445	170	MARK_RAN	9:dcbbb24c151c3b0b59f12fede23cc94d	createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER		\N	4.33.0	\N	\N	5171815580
26.5.0-remove-workflow-provider-id-column	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.187876	171	EXECUTED	9:d8eeb324484d45e946d03b953e168b21	dropIndex indexName=IDX_WORKFLOW_STATE_PROVIDER, tableName=WORKFLOW_STATE; createIndex indexName=IDX_WORKFLOW_STATE_PROVIDER, tableName=WORKFLOW_STATE; dropColumn columnName=WORKFLOW_PROVIDER_ID, tableName=WORKFLOW_STATE		\N	4.33.0	\N	\N	5171815580
26.5.0-add-remember-me	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.191207	172	EXECUTED	9:a7273ea8b21bd2f674c9c49141999f05	addColumn tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
26.5.0-add-sess-refresh-idx	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.214938	173	EXECUTED	9:ce49383d317ccbcd3434d1f21172b0b7	createIndex indexName=IDX_USER_SESSION_EXPIRATION_CREATED, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
26.5.0-add-sess-create-idx	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.244445	174	EXECUTED	9:aaee09e23a4d8468fbc5c51b7b314c58	createIndex indexName=IDX_USER_SESSION_EXPIRATION_LAST_REFRESH, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
26.5.0-drop-sess-refresh-idx	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.252793	175	EXECUTED	9:f0082210b6ccbbaf81287c27aa23753c	dropIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171815580
26.5.0-mysql-mariadb-default-charset-collation	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.255176	176	MARK_RAN	9:1b383fa60d2db0a8952b365e725f9d16	customChange		\N	4.33.0	\N	\N	5171815580
26.5.0-invitations-table-fixed2	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:50:22.355501	177	EXECUTED	9:322cb11fc03181903dcd67a54f8b3cf0	createTable tableName=ORG_INVITATION; addForeignKeyConstraint baseTableName=ORG_INVITATION, constraintName=FK_ORG_INVITATION_ORG, referencedTableName=ORG; createIndex indexName=IDX_ORG_INVITATION_ORG_ID, tableName=ORG_INVITATION; createIndex index...		\N	4.33.0	\N	\N	5171815580
26.6.0-45009-broker-link-user-id	keycloak	META-INF/jpa-changelog-26.6.0.xml	2026-11-20 10:50:22.388897	178	EXECUTED	9:05026bbbc8d2ead5afcbda2f5fdf3a2b	createIndex indexName=IDX_BROKER_LINK_USER_ID, tableName=BROKER_LINK		\N	4.33.0	\N	\N	5171815580
26.6.0-45009-broker-link-identity-provider	keycloak	META-INF/jpa-changelog-26.6.0.xml	2026-11-20 10:50:22.417632	179	EXECUTED	9:7d9a0253c9de7be754efef8bba4265bd	createIndex indexName=IDX_BROKER_LINK_IDENTITY_PROVIDER, tableName=BROKER_LINK		\N	4.33.0	\N	\N	5171815580
\.


--
-- Data for Name: databasechangeloglock; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.databasechangeloglock (id, locked, lockgranted, lockedby) FROM stdin;
1	f	\N	\N
1000	f	\N	\N
\.


--
-- Data for Name: default_client_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.default_client_scope (realm_id, scope_id, default_scope) FROM stdin;
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	0093f143-85dd-4f1d-9e34-a52b7449f1a7	f
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	56d6ed3b-5304-4b76-acf5-c0786f305019	t
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	d4e0455d-a89c-4839-808b-7ff5ec963f61	t
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	5c83f771-c35c-45e3-89e0-4dc6f84b82e6	t
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	6d34a472-ca84-469b-90f7-14c5353cad52	t
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	ae92b2cf-0787-44f5-a00b-9fb998bac7ea	f
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	296545ab-cacc-4af3-849c-154755033111	f
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7	t
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	901828bb-2732-44b4-b027-e2ecb5f76801	t
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	ea47c901-a175-4022-822e-245b1ed3ebae	f
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	1d9d4889-38c6-42d2-8cc5-43ae3fdf3287	t
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	21cf6228-fc0c-4d3b-84b8-91888431a1a4	t
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	69662312-c3d5-4667-a734-e63c7889bd83	f
\.


--
-- Data for Name: event_entity; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.event_entity (id, client_id, details_json, error, ip_address, realm_id, session_id, event_time, type, user_id, details_json_long_value) FROM stdin;
\.


--
-- Data for Name: fed_user_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.fed_user_attribute (id, name, user_id, realm_id, storage_provider_id, value, long_value_hash, long_value_hash_lower_case, long_value) FROM stdin;
\.


--
-- Data for Name: fed_user_consent; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.fed_user_consent (id, client_id, user_id, realm_id, storage_provider_id, created_date, last_updated_date, client_storage_provider, external_client_id) FROM stdin;
\.


--
-- Data for Name: fed_user_consent_cl_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.fed_user_consent_cl_scope (user_consent_id, scope_id) FROM stdin;
\.


--
-- Data for Name: fed_user_credential; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.fed_user_credential (id, salt, type, created_date, user_id, realm_id, storage_provider_id, user_label, secret_data, credential_data, priority) FROM stdin;
\.


--
-- Data for Name: fed_user_group_membership; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.fed_user_group_membership (group_id, user_id, realm_id, storage_provider_id) FROM stdin;
\.


--
-- Data for Name: fed_user_required_action; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.fed_user_required_action (required_action, user_id, realm_id, storage_provider_id) FROM stdin;
\.


--
-- Data for Name: fed_user_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.fed_user_role_mapping (role_id, user_id, realm_id, storage_provider_id) FROM stdin;
\.


--
-- Data for Name: federated_identity; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.federated_identity (identity_provider, realm_id, federated_user_id, federated_username, token, user_id) FROM stdin;
\.


--
-- Data for Name: federated_user; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.federated_user (id, storage_provider_id, realm_id) FROM stdin;
\.


--
-- Data for Name: group_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.group_attribute (id, name, value, group_id) FROM stdin;
\.


--
-- Data for Name: group_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.group_role_mapping (role_id, group_id) FROM stdin;
\.


--
-- Data for Name: identity_provider; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.identity_provider (internal_id, enabled, provider_alias, provider_id, store_token, authenticate_by_default, realm_id, add_token_role, trust_email, first_broker_login_flow_id, post_broker_login_flow_id, provider_display_name, link_only, organization_id, hide_on_login) FROM stdin;
\.


--
-- Data for Name: identity_provider_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.identity_provider_config (identity_provider_id, value, name) FROM stdin;
\.


--
-- Data for Name: identity_provider_mapper; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.identity_provider_mapper (id, name, idp_alias, idp_mapper_name, realm_id) FROM stdin;
\.


--
-- Data for Name: idp_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.idp_mapper_config (idp_mapper_id, value, name) FROM stdin;
\.


--
-- Data for Name: jgroups_ping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.jgroups_ping (address, name, cluster_name, ip, coord) FROM stdin;
\.


--
-- Data for Name: keycloak_group; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.keycloak_group (id, name, parent_group, realm_id, type, description) FROM stdin;
\.


--
-- Data for Name: keycloak_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.keycloak_role (id, client_realm_constraint, client_role, description, name, realm_id, client, realm) FROM stdin;
ca15cd16-b1ee-4cee-b500-cc6b566bfc76	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	f	${role_default-roles}	default-roles-master	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N	\N
4c3b42f8-1bc6-4815-b174-398372d79199	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	f	${role_create-realm}	create-realm	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N	\N
5cb175c2-1675-4091-8cc3-6ada14a59f80	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	f	${role_admin}	admin	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N	\N
44b7d78a-1470-4ee8-985f-e4f3913be9e0	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_create-client}	create-client	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
c9e1b543-71cf-4655-8b37-baeda0661603	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_view-realm}	view-realm	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
8e530ac0-2275-4ca4-89be-8d076964417a	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_view-users}	view-users	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
479f0402-0991-4ea6-9935-3a102f8491a0	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_view-clients}	view-clients	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
51b5eb5c-d7b4-43e0-bca0-8d613d5d5dcd	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_view-events}	view-events	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
762d44bb-3b67-4067-bb50-05d3b9bbc82b	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_view-identity-providers}	view-identity-providers	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
f99277b1-3cfd-4bb9-abe6-0dc5d0dbabd6	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_view-authorization}	view-authorization	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
c286367e-f0ff-4d79-bf3e-4433604ee81e	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_manage-realm}	manage-realm	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
d524d686-51e3-4a1a-a3ae-c924281070b2	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_manage-users}	manage-users	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
d7e5ab4a-cc5a-4bb6-9610-8848be9062ed	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_manage-clients}	manage-clients	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
961ac05d-1e1a-43b1-8e90-d6c1d28e54d7	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_manage-events}	manage-events	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
95dcff98-77c2-4019-90c9-40494de21e06	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_manage-identity-providers}	manage-identity-providers	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
6077628c-59a8-4ff1-9ea8-9f2f92f19742	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_manage-authorization}	manage-authorization	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
6cddf449-9390-47f8-9d68-d81b6d95d781	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_query-users}	query-users	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
e2d9b72d-ba5b-40d6-a43e-942aebdb3164	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_query-clients}	query-clients	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
90fda98c-34fe-480e-af23-cbeb70d9fad6	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_query-realms}	query-realms	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
0daac623-f4b3-49ef-bd0c-48f76f7b30c4	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_query-groups}	query-groups	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
e542aa08-34c2-4e26-81e3-335f1a534d5e	4f456dcc-1798-4dbc-97a7-92b847063c00	t	${role_view-profile}	view-profile	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	4f456dcc-1798-4dbc-97a7-92b847063c00	\N
aef61506-4e53-45ef-90e8-54ad8bb6134d	4f456dcc-1798-4dbc-97a7-92b847063c00	t	${role_manage-account}	manage-account	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	4f456dcc-1798-4dbc-97a7-92b847063c00	\N
65471a4c-31bd-4ca0-9fa1-4858eafa98e7	4f456dcc-1798-4dbc-97a7-92b847063c00	t	${role_manage-account-links}	manage-account-links	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	4f456dcc-1798-4dbc-97a7-92b847063c00	\N
dc8a8d5d-230b-4b97-b402-65efccaad934	4f456dcc-1798-4dbc-97a7-92b847063c00	t	${role_view-applications}	view-applications	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	4f456dcc-1798-4dbc-97a7-92b847063c00	\N
f0ac332c-5725-4f9f-af2c-89d36b744aa3	4f456dcc-1798-4dbc-97a7-92b847063c00	t	${role_view-consent}	view-consent	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	4f456dcc-1798-4dbc-97a7-92b847063c00	\N
79f3f0a5-cde1-4957-9303-cdd23a7f8cf4	4f456dcc-1798-4dbc-97a7-92b847063c00	t	${role_manage-consent}	manage-consent	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	4f456dcc-1798-4dbc-97a7-92b847063c00	\N
9a2733f6-5af1-44d1-b599-7c4024281042	4f456dcc-1798-4dbc-97a7-92b847063c00	t	${role_view-groups}	view-groups	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	4f456dcc-1798-4dbc-97a7-92b847063c00	\N
498c4b12-dbaf-4fbb-b44d-496015511c0f	4f456dcc-1798-4dbc-97a7-92b847063c00	t	${role_delete-account}	delete-account	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	4f456dcc-1798-4dbc-97a7-92b847063c00	\N
8bdde099-b810-4e7d-a694-e820d02e4a8f	ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	t	${role_read-token}	read-token	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	ba297b6e-42bc-4f9f-8e90-d97a9d7cbf12	\N
ce043715-720e-45ed-9c03-2ef12c2e7d86	c818ff82-7223-455a-bb6c-d3145a9f5023	t	${role_impersonation}	impersonation	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	c818ff82-7223-455a-bb6c-d3145a9f5023	\N
de44b731-5c00-4215-9a75-50ed138a8e09	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	f	${role_offline-access}	offline_access	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N	\N
a280b92c-8560-4b88-ad86-b948a0a13ec6	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	f	${role_uma_authorization}	uma_authorization	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	\N	\N
\.


--
-- Data for Name: migration_model; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migration_model (id, version, update_time) FROM stdin;
o7x4h	26.5.2	1795171824
\.


--
-- Data for Name: offline_client_session; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.offline_client_session (user_session_id, client_id, offline_flag, "timestamp", data, client_storage_provider, external_client_id, version) FROM stdin;
\.


--
-- Data for Name: offline_user_session; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.offline_user_session (user_session_id, user_id, realm_id, created_on, offline_flag, data, last_session_refresh, broker_session_id, version, remember_me) FROM stdin;
\.


--
-- Data for Name: org; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.org (id, enabled, realm_id, group_id, name, description, alias, redirect_url) FROM stdin;
\.


--
-- Data for Name: org_domain; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.org_domain (id, name, verified, org_id) FROM stdin;
\.


--
-- Data for Name: org_invitation; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.org_invitation (id, organization_id, email, first_name, last_name, created_at, expires_at, invite_link) FROM stdin;
\.


--
-- Data for Name: policy_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.policy_config (policy_id, name, value) FROM stdin;
\.


--
-- Data for Name: protocol_mapper; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper (id, name, protocol, protocol_mapper_name, client_id, client_scope_id) FROM stdin;
bdf2178c-d1a5-492b-a5d0-c872e61c18d0	audience resolve	openid-connect	oidc-audience-resolve-mapper	8085c4fb-5b28-4b80-b256-d3319e945fbd	\N
eb3723d8-f785-4b73-a0ae-aa1f0f01b853	locale	openid-connect	oidc-usermodel-attribute-mapper	3c731801-2749-4252-b27e-0582401f12b8	\N
c807dd9c-7a4c-4f11-b86e-f0ae948b9ced	role list	saml	saml-role-list-mapper	\N	56d6ed3b-5304-4b76-acf5-c0786f305019
2c03125f-fd97-4d1f-8a59-44920a75d13a	organization	saml	saml-organization-membership-mapper	\N	d4e0455d-a89c-4839-808b-7ff5ec963f61
e4b1a39b-f930-4c78-b8e8-2b7288254736	full name	openid-connect	oidc-full-name-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
663a3d61-c04f-44e5-b229-3c40cae8052e	family name	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
c43484b1-30e1-4c4d-90ae-139e6245ec21	given name	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
a1c8425f-f5b6-4b53-a86a-ed16acb04c19	middle name	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
7dbeb1ff-c254-4b86-a5d4-86646126247d	nickname	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
bbc42877-95c1-4adf-9ac5-41191d466808	username	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
d1f00cf8-ed40-4069-a787-9f96db6beda8	profile	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
d20e31a9-83d7-40be-9618-91a74fb4e161	picture	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
af994b45-e1d1-4b66-9d99-bf3c1c41534f	website	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
508e89b8-fd73-4830-a29d-733dc12b4d70	gender	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
b1ab52f8-6e04-451a-bf95-91e9498314fb	birthdate	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
32eae3e0-08ea-4d46-8f7c-8e1739f60b72	zoneinfo	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
a7208ce4-8677-4407-94a3-ba6b05064651	locale	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
0653d336-0006-4e1e-be06-5c605854e8bd	updated at	openid-connect	oidc-usermodel-attribute-mapper	\N	5c83f771-c35c-45e3-89e0-4dc6f84b82e6
c6851331-05c5-4ebe-942b-67a06afac141	email	openid-connect	oidc-usermodel-attribute-mapper	\N	6d34a472-ca84-469b-90f7-14c5353cad52
f1737214-980a-4112-88ed-dcff7a0f6ab9	email verified	openid-connect	oidc-usermodel-property-mapper	\N	6d34a472-ca84-469b-90f7-14c5353cad52
617f302e-e44f-4e8c-867e-5a47b93412c7	address	openid-connect	oidc-address-mapper	\N	ae92b2cf-0787-44f5-a00b-9fb998bac7ea
11610057-b00c-4dc5-8939-979338a99e53	phone number	openid-connect	oidc-usermodel-attribute-mapper	\N	296545ab-cacc-4af3-849c-154755033111
ae14e819-0272-4201-a596-cadaec099300	phone number verified	openid-connect	oidc-usermodel-attribute-mapper	\N	296545ab-cacc-4af3-849c-154755033111
e82170f4-eb94-46de-8bc1-34622f31c3e6	realm roles	openid-connect	oidc-usermodel-realm-role-mapper	\N	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7
0872ba3d-a82b-4287-b5a8-f406ce0428f2	client roles	openid-connect	oidc-usermodel-client-role-mapper	\N	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7
0314e8b8-d230-4bbd-b1b0-3ae3578e662f	audience resolve	openid-connect	oidc-audience-resolve-mapper	\N	1bf6ece0-c81a-408a-9d6d-84b68b84f0d7
1df100a5-7d29-41c1-99f0-9a356bb0249d	allowed web origins	openid-connect	oidc-allowed-origins-mapper	\N	901828bb-2732-44b4-b027-e2ecb5f76801
9eb4b4df-8b65-4722-8312-04db82849d99	upn	openid-connect	oidc-usermodel-attribute-mapper	\N	ea47c901-a175-4022-822e-245b1ed3ebae
4599155e-acdc-4591-aabd-e6dff44294bb	groups	openid-connect	oidc-usermodel-realm-role-mapper	\N	ea47c901-a175-4022-822e-245b1ed3ebae
37b80a71-a71c-489d-8e9d-6414b0d05a59	acr loa level	openid-connect	oidc-acr-mapper	\N	1d9d4889-38c6-42d2-8cc5-43ae3fdf3287
f99ea829-0e72-4ba9-9f28-a1f23288e759	auth_time	openid-connect	oidc-usersessionmodel-note-mapper	\N	21cf6228-fc0c-4d3b-84b8-91888431a1a4
01f66a3b-b815-4ac4-ab49-f5bad4cc1168	sub	openid-connect	oidc-sub-mapper	\N	21cf6228-fc0c-4d3b-84b8-91888431a1a4
0dd81298-f293-414b-b765-c6702a545ff0	Client ID	openid-connect	oidc-usersessionmodel-note-mapper	\N	4a026687-41b3-4077-8735-c15e32007cf7
7d389e2c-4331-4ef6-8325-b36bc04cbc67	Client Host	openid-connect	oidc-usersessionmodel-note-mapper	\N	4a026687-41b3-4077-8735-c15e32007cf7
9768c54a-3d61-48a4-9a01-05f4786ff161	Client IP Address	openid-connect	oidc-usersessionmodel-note-mapper	\N	4a026687-41b3-4077-8735-c15e32007cf7
64105890-2ff2-4f54-b99a-5215d4aac067	organization	openid-connect	oidc-organization-membership-mapper	\N	69662312-c3d5-4667-a734-e63c7889bd83
\.


--
-- Data for Name: protocol_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper_config (protocol_mapper_id, value, name) FROM stdin;
eb3723d8-f785-4b73-a0ae-aa1f0f01b853	true	introspection.token.claim
eb3723d8-f785-4b73-a0ae-aa1f0f01b853	true	userinfo.token.claim
eb3723d8-f785-4b73-a0ae-aa1f0f01b853	locale	user.attribute
eb3723d8-f785-4b73-a0ae-aa1f0f01b853	true	id.token.claim
eb3723d8-f785-4b73-a0ae-aa1f0f01b853	true	access.token.claim
eb3723d8-f785-4b73-a0ae-aa1f0f01b853	locale	claim.name
eb3723d8-f785-4b73-a0ae-aa1f0f01b853	String	jsonType.label
c807dd9c-7a4c-4f11-b86e-f0ae948b9ced	false	single
c807dd9c-7a4c-4f11-b86e-f0ae948b9ced	Basic	attribute.nameformat
c807dd9c-7a4c-4f11-b86e-f0ae948b9ced	Role	attribute.name
0653d336-0006-4e1e-be06-5c605854e8bd	true	introspection.token.claim
0653d336-0006-4e1e-be06-5c605854e8bd	true	userinfo.token.claim
0653d336-0006-4e1e-be06-5c605854e8bd	updatedAt	user.attribute
0653d336-0006-4e1e-be06-5c605854e8bd	true	id.token.claim
0653d336-0006-4e1e-be06-5c605854e8bd	true	access.token.claim
0653d336-0006-4e1e-be06-5c605854e8bd	updated_at	claim.name
0653d336-0006-4e1e-be06-5c605854e8bd	long	jsonType.label
32eae3e0-08ea-4d46-8f7c-8e1739f60b72	true	introspection.token.claim
32eae3e0-08ea-4d46-8f7c-8e1739f60b72	true	userinfo.token.claim
32eae3e0-08ea-4d46-8f7c-8e1739f60b72	zoneinfo	user.attribute
32eae3e0-08ea-4d46-8f7c-8e1739f60b72	true	id.token.claim
32eae3e0-08ea-4d46-8f7c-8e1739f60b72	true	access.token.claim
32eae3e0-08ea-4d46-8f7c-8e1739f60b72	zoneinfo	claim.name
32eae3e0-08ea-4d46-8f7c-8e1739f60b72	String	jsonType.label
508e89b8-fd73-4830-a29d-733dc12b4d70	true	introspection.token.claim
508e89b8-fd73-4830-a29d-733dc12b4d70	true	userinfo.token.claim
508e89b8-fd73-4830-a29d-733dc12b4d70	gender	user.attribute
508e89b8-fd73-4830-a29d-733dc12b4d70	true	id.token.claim
508e89b8-fd73-4830-a29d-733dc12b4d70	true	access.token.claim
508e89b8-fd73-4830-a29d-733dc12b4d70	gender	claim.name
508e89b8-fd73-4830-a29d-733dc12b4d70	String	jsonType.label
663a3d61-c04f-44e5-b229-3c40cae8052e	true	introspection.token.claim
663a3d61-c04f-44e5-b229-3c40cae8052e	true	userinfo.token.claim
663a3d61-c04f-44e5-b229-3c40cae8052e	lastName	user.attribute
663a3d61-c04f-44e5-b229-3c40cae8052e	true	id.token.claim
663a3d61-c04f-44e5-b229-3c40cae8052e	true	access.token.claim
663a3d61-c04f-44e5-b229-3c40cae8052e	family_name	claim.name
663a3d61-c04f-44e5-b229-3c40cae8052e	String	jsonType.label
7dbeb1ff-c254-4b86-a5d4-86646126247d	true	introspection.token.claim
7dbeb1ff-c254-4b86-a5d4-86646126247d	true	userinfo.token.claim
7dbeb1ff-c254-4b86-a5d4-86646126247d	nickname	user.attribute
7dbeb1ff-c254-4b86-a5d4-86646126247d	true	id.token.claim
7dbeb1ff-c254-4b86-a5d4-86646126247d	true	access.token.claim
7dbeb1ff-c254-4b86-a5d4-86646126247d	nickname	claim.name
7dbeb1ff-c254-4b86-a5d4-86646126247d	String	jsonType.label
a1c8425f-f5b6-4b53-a86a-ed16acb04c19	true	introspection.token.claim
a1c8425f-f5b6-4b53-a86a-ed16acb04c19	true	userinfo.token.claim
a1c8425f-f5b6-4b53-a86a-ed16acb04c19	middleName	user.attribute
a1c8425f-f5b6-4b53-a86a-ed16acb04c19	true	id.token.claim
a1c8425f-f5b6-4b53-a86a-ed16acb04c19	true	access.token.claim
a1c8425f-f5b6-4b53-a86a-ed16acb04c19	middle_name	claim.name
a1c8425f-f5b6-4b53-a86a-ed16acb04c19	String	jsonType.label
a7208ce4-8677-4407-94a3-ba6b05064651	true	introspection.token.claim
a7208ce4-8677-4407-94a3-ba6b05064651	true	userinfo.token.claim
a7208ce4-8677-4407-94a3-ba6b05064651	locale	user.attribute
a7208ce4-8677-4407-94a3-ba6b05064651	true	id.token.claim
a7208ce4-8677-4407-94a3-ba6b05064651	true	access.token.claim
a7208ce4-8677-4407-94a3-ba6b05064651	locale	claim.name
a7208ce4-8677-4407-94a3-ba6b05064651	String	jsonType.label
af994b45-e1d1-4b66-9d99-bf3c1c41534f	true	introspection.token.claim
af994b45-e1d1-4b66-9d99-bf3c1c41534f	true	userinfo.token.claim
af994b45-e1d1-4b66-9d99-bf3c1c41534f	website	user.attribute
af994b45-e1d1-4b66-9d99-bf3c1c41534f	true	id.token.claim
af994b45-e1d1-4b66-9d99-bf3c1c41534f	true	access.token.claim
af994b45-e1d1-4b66-9d99-bf3c1c41534f	website	claim.name
af994b45-e1d1-4b66-9d99-bf3c1c41534f	String	jsonType.label
b1ab52f8-6e04-451a-bf95-91e9498314fb	true	introspection.token.claim
b1ab52f8-6e04-451a-bf95-91e9498314fb	true	userinfo.token.claim
b1ab52f8-6e04-451a-bf95-91e9498314fb	birthdate	user.attribute
b1ab52f8-6e04-451a-bf95-91e9498314fb	true	id.token.claim
b1ab52f8-6e04-451a-bf95-91e9498314fb	true	access.token.claim
b1ab52f8-6e04-451a-bf95-91e9498314fb	birthdate	claim.name
b1ab52f8-6e04-451a-bf95-91e9498314fb	String	jsonType.label
bbc42877-95c1-4adf-9ac5-41191d466808	true	introspection.token.claim
bbc42877-95c1-4adf-9ac5-41191d466808	true	userinfo.token.claim
bbc42877-95c1-4adf-9ac5-41191d466808	username	user.attribute
bbc42877-95c1-4adf-9ac5-41191d466808	true	id.token.claim
bbc42877-95c1-4adf-9ac5-41191d466808	true	access.token.claim
bbc42877-95c1-4adf-9ac5-41191d466808	preferred_username	claim.name
bbc42877-95c1-4adf-9ac5-41191d466808	String	jsonType.label
c43484b1-30e1-4c4d-90ae-139e6245ec21	true	introspection.token.claim
c43484b1-30e1-4c4d-90ae-139e6245ec21	true	userinfo.token.claim
c43484b1-30e1-4c4d-90ae-139e6245ec21	firstName	user.attribute
c43484b1-30e1-4c4d-90ae-139e6245ec21	true	id.token.claim
c43484b1-30e1-4c4d-90ae-139e6245ec21	true	access.token.claim
c43484b1-30e1-4c4d-90ae-139e6245ec21	given_name	claim.name
c43484b1-30e1-4c4d-90ae-139e6245ec21	String	jsonType.label
d1f00cf8-ed40-4069-a787-9f96db6beda8	true	introspection.token.claim
d1f00cf8-ed40-4069-a787-9f96db6beda8	true	userinfo.token.claim
d1f00cf8-ed40-4069-a787-9f96db6beda8	profile	user.attribute
d1f00cf8-ed40-4069-a787-9f96db6beda8	true	id.token.claim
d1f00cf8-ed40-4069-a787-9f96db6beda8	true	access.token.claim
d1f00cf8-ed40-4069-a787-9f96db6beda8	profile	claim.name
d1f00cf8-ed40-4069-a787-9f96db6beda8	String	jsonType.label
d20e31a9-83d7-40be-9618-91a74fb4e161	true	introspection.token.claim
d20e31a9-83d7-40be-9618-91a74fb4e161	true	userinfo.token.claim
d20e31a9-83d7-40be-9618-91a74fb4e161	picture	user.attribute
d20e31a9-83d7-40be-9618-91a74fb4e161	true	id.token.claim
d20e31a9-83d7-40be-9618-91a74fb4e161	true	access.token.claim
d20e31a9-83d7-40be-9618-91a74fb4e161	picture	claim.name
d20e31a9-83d7-40be-9618-91a74fb4e161	String	jsonType.label
e4b1a39b-f930-4c78-b8e8-2b7288254736	true	introspection.token.claim
e4b1a39b-f930-4c78-b8e8-2b7288254736	true	userinfo.token.claim
e4b1a39b-f930-4c78-b8e8-2b7288254736	true	id.token.claim
e4b1a39b-f930-4c78-b8e8-2b7288254736	true	access.token.claim
c6851331-05c5-4ebe-942b-67a06afac141	true	introspection.token.claim
c6851331-05c5-4ebe-942b-67a06afac141	true	userinfo.token.claim
c6851331-05c5-4ebe-942b-67a06afac141	email	user.attribute
c6851331-05c5-4ebe-942b-67a06afac141	true	id.token.claim
c6851331-05c5-4ebe-942b-67a06afac141	true	access.token.claim
c6851331-05c5-4ebe-942b-67a06afac141	email	claim.name
c6851331-05c5-4ebe-942b-67a06afac141	String	jsonType.label
f1737214-980a-4112-88ed-dcff7a0f6ab9	true	introspection.token.claim
f1737214-980a-4112-88ed-dcff7a0f6ab9	true	userinfo.token.claim
f1737214-980a-4112-88ed-dcff7a0f6ab9	emailVerified	user.attribute
f1737214-980a-4112-88ed-dcff7a0f6ab9	true	id.token.claim
f1737214-980a-4112-88ed-dcff7a0f6ab9	true	access.token.claim
f1737214-980a-4112-88ed-dcff7a0f6ab9	email_verified	claim.name
f1737214-980a-4112-88ed-dcff7a0f6ab9	boolean	jsonType.label
617f302e-e44f-4e8c-867e-5a47b93412c7	formatted	user.attribute.formatted
617f302e-e44f-4e8c-867e-5a47b93412c7	country	user.attribute.country
617f302e-e44f-4e8c-867e-5a47b93412c7	true	introspection.token.claim
617f302e-e44f-4e8c-867e-5a47b93412c7	postal_code	user.attribute.postal_code
617f302e-e44f-4e8c-867e-5a47b93412c7	true	userinfo.token.claim
617f302e-e44f-4e8c-867e-5a47b93412c7	street	user.attribute.street
617f302e-e44f-4e8c-867e-5a47b93412c7	true	id.token.claim
617f302e-e44f-4e8c-867e-5a47b93412c7	region	user.attribute.region
617f302e-e44f-4e8c-867e-5a47b93412c7	true	access.token.claim
617f302e-e44f-4e8c-867e-5a47b93412c7	locality	user.attribute.locality
11610057-b00c-4dc5-8939-979338a99e53	true	introspection.token.claim
11610057-b00c-4dc5-8939-979338a99e53	true	userinfo.token.claim
11610057-b00c-4dc5-8939-979338a99e53	phoneNumber	user.attribute
11610057-b00c-4dc5-8939-979338a99e53	true	id.token.claim
11610057-b00c-4dc5-8939-979338a99e53	true	access.token.claim
11610057-b00c-4dc5-8939-979338a99e53	phone_number	claim.name
11610057-b00c-4dc5-8939-979338a99e53	String	jsonType.label
ae14e819-0272-4201-a596-cadaec099300	true	introspection.token.claim
ae14e819-0272-4201-a596-cadaec099300	true	userinfo.token.claim
ae14e819-0272-4201-a596-cadaec099300	phoneNumberVerified	user.attribute
ae14e819-0272-4201-a596-cadaec099300	true	id.token.claim
ae14e819-0272-4201-a596-cadaec099300	true	access.token.claim
ae14e819-0272-4201-a596-cadaec099300	phone_number_verified	claim.name
ae14e819-0272-4201-a596-cadaec099300	boolean	jsonType.label
0314e8b8-d230-4bbd-b1b0-3ae3578e662f	true	introspection.token.claim
0314e8b8-d230-4bbd-b1b0-3ae3578e662f	true	access.token.claim
0872ba3d-a82b-4287-b5a8-f406ce0428f2	true	introspection.token.claim
0872ba3d-a82b-4287-b5a8-f406ce0428f2	true	multivalued
0872ba3d-a82b-4287-b5a8-f406ce0428f2	foo	user.attribute
0872ba3d-a82b-4287-b5a8-f406ce0428f2	true	access.token.claim
0872ba3d-a82b-4287-b5a8-f406ce0428f2	resource_access.${client_id}.roles	claim.name
0872ba3d-a82b-4287-b5a8-f406ce0428f2	String	jsonType.label
e82170f4-eb94-46de-8bc1-34622f31c3e6	true	introspection.token.claim
e82170f4-eb94-46de-8bc1-34622f31c3e6	true	multivalued
e82170f4-eb94-46de-8bc1-34622f31c3e6	foo	user.attribute
e82170f4-eb94-46de-8bc1-34622f31c3e6	true	access.token.claim
e82170f4-eb94-46de-8bc1-34622f31c3e6	realm_access.roles	claim.name
e82170f4-eb94-46de-8bc1-34622f31c3e6	String	jsonType.label
1df100a5-7d29-41c1-99f0-9a356bb0249d	true	introspection.token.claim
1df100a5-7d29-41c1-99f0-9a356bb0249d	true	access.token.claim
4599155e-acdc-4591-aabd-e6dff44294bb	true	introspection.token.claim
4599155e-acdc-4591-aabd-e6dff44294bb	true	multivalued
4599155e-acdc-4591-aabd-e6dff44294bb	foo	user.attribute
4599155e-acdc-4591-aabd-e6dff44294bb	true	id.token.claim
4599155e-acdc-4591-aabd-e6dff44294bb	true	access.token.claim
4599155e-acdc-4591-aabd-e6dff44294bb	groups	claim.name
4599155e-acdc-4591-aabd-e6dff44294bb	String	jsonType.label
9eb4b4df-8b65-4722-8312-04db82849d99	true	introspection.token.claim
9eb4b4df-8b65-4722-8312-04db82849d99	true	userinfo.token.claim
9eb4b4df-8b65-4722-8312-04db82849d99	username	user.attribute
9eb4b4df-8b65-4722-8312-04db82849d99	true	id.token.claim
9eb4b4df-8b65-4722-8312-04db82849d99	true	access.token.claim
9eb4b4df-8b65-4722-8312-04db82849d99	upn	claim.name
9eb4b4df-8b65-4722-8312-04db82849d99	String	jsonType.label
37b80a71-a71c-489d-8e9d-6414b0d05a59	true	introspection.token.claim
37b80a71-a71c-489d-8e9d-6414b0d05a59	true	id.token.claim
37b80a71-a71c-489d-8e9d-6414b0d05a59	true	access.token.claim
01f66a3b-b815-4ac4-ab49-f5bad4cc1168	true	introspection.token.claim
01f66a3b-b815-4ac4-ab49-f5bad4cc1168	true	access.token.claim
f99ea829-0e72-4ba9-9f28-a1f23288e759	AUTH_TIME	user.session.note
f99ea829-0e72-4ba9-9f28-a1f23288e759	true	introspection.token.claim
f99ea829-0e72-4ba9-9f28-a1f23288e759	true	id.token.claim
f99ea829-0e72-4ba9-9f28-a1f23288e759	true	access.token.claim
f99ea829-0e72-4ba9-9f28-a1f23288e759	auth_time	claim.name
f99ea829-0e72-4ba9-9f28-a1f23288e759	long	jsonType.label
0dd81298-f293-414b-b765-c6702a545ff0	client_id	user.session.note
0dd81298-f293-414b-b765-c6702a545ff0	true	introspection.token.claim
0dd81298-f293-414b-b765-c6702a545ff0	true	id.token.claim
0dd81298-f293-414b-b765-c6702a545ff0	true	access.token.claim
0dd81298-f293-414b-b765-c6702a545ff0	client_id	claim.name
0dd81298-f293-414b-b765-c6702a545ff0	String	jsonType.label
7d389e2c-4331-4ef6-8325-b36bc04cbc67	clientHost	user.session.note
7d389e2c-4331-4ef6-8325-b36bc04cbc67	true	introspection.token.claim
7d389e2c-4331-4ef6-8325-b36bc04cbc67	true	id.token.claim
7d389e2c-4331-4ef6-8325-b36bc04cbc67	true	access.token.claim
7d389e2c-4331-4ef6-8325-b36bc04cbc67	clientHost	claim.name
7d389e2c-4331-4ef6-8325-b36bc04cbc67	String	jsonType.label
9768c54a-3d61-48a4-9a01-05f4786ff161	clientAddress	user.session.note
9768c54a-3d61-48a4-9a01-05f4786ff161	true	introspection.token.claim
9768c54a-3d61-48a4-9a01-05f4786ff161	true	id.token.claim
9768c54a-3d61-48a4-9a01-05f4786ff161	true	access.token.claim
9768c54a-3d61-48a4-9a01-05f4786ff161	clientAddress	claim.name
9768c54a-3d61-48a4-9a01-05f4786ff161	String	jsonType.label
64105890-2ff2-4f54-b99a-5215d4aac067	true	introspection.token.claim
64105890-2ff2-4f54-b99a-5215d4aac067	true	multivalued
64105890-2ff2-4f54-b99a-5215d4aac067	true	id.token.claim
64105890-2ff2-4f54-b99a-5215d4aac067	true	access.token.claim
64105890-2ff2-4f54-b99a-5215d4aac067	organization	claim.name
64105890-2ff2-4f54-b99a-5215d4aac067	String	jsonType.label
\.


--
-- Data for Name: realm; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm (id, access_code_lifespan, user_action_lifespan, access_token_lifespan, account_theme, admin_theme, email_theme, enabled, events_enabled, events_expiration, login_theme, name, not_before, password_policy, registration_allowed, remember_me, reset_password_allowed, social, ssl_required, sso_idle_timeout, sso_max_lifespan, update_profile_on_soc_login, verify_email, master_admin_client, login_lifespan, internationalization_enabled, default_locale, reg_email_as_username, admin_events_enabled, admin_events_details_enabled, edit_username_allowed, otp_policy_counter, otp_policy_window, otp_policy_period, otp_policy_digits, otp_policy_alg, otp_policy_type, browser_flow, registration_flow, direct_grant_flow, reset_credentials_flow, client_auth_flow, offline_session_idle_timeout, revoke_refresh_token, access_token_life_implicit, login_with_email_allowed, duplicate_emails_allowed, docker_auth_flow, refresh_token_max_reuse, allow_user_managed_access, sso_max_lifespan_remember_me, sso_idle_timeout_remember_me, default_role) FROM stdin;
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	60	300	60	\N	\N	\N	t	f	0	\N	master	0	\N	f	f	f	f	EXTERNAL	1800	36000	f	f	c818ff82-7223-455a-bb6c-d3145a9f5023	1800	f	\N	f	f	f	f	0	1	30	6	HmacSHA1	totp	d654f2c1-080f-43bd-b0d6-7c2358422081	aa914a41-a3a0-4383-9b38-41db360303f7	45078f13-dcf5-4d6c-bb74-20ae3fd2cac9	3e8b343b-fb98-462f-9315-803f8eab50ee	7e2d9480-ff72-4aa8-8591-2acde341fc09	2592000	f	900	t	f	6c7ed9b0-8a4a-4a6c-911c-8dae06636d23	0	f	0	0	ca15cd16-b1ee-4cee-b500-cc6b566bfc76
\.


--
-- Data for Name: realm_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_attribute (name, realm_id, value) FROM stdin;
_browser_header.contentSecurityPolicyReportOnly	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	
_browser_header.xContentTypeOptions	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	nosniff
_browser_header.referrerPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	no-referrer
_browser_header.xRobotsTag	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	none
_browser_header.xFrameOptions	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	SAMEORIGIN
_browser_header.contentSecurityPolicy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	frame-src 'self'; frame-ancestors 'self'; object-src 'none';
_browser_header.strictTransportSecurity	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	max-age=31536000; includeSubDomains
bruteForceProtected	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	false
permanentLockout	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	false
maxTemporaryLockouts	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	0
bruteForceStrategy	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	MULTIPLE
maxFailureWaitSeconds	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	900
minimumQuickLoginWaitSeconds	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	60
waitIncrementSeconds	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	60
quickLoginCheckMilliSeconds	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	1000
maxDeltaTimeSeconds	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	43200
failureFactor	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	30
realmReusableOtpCode	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	false
firstBrokerLoginFlowId	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	6110ba09-ae0b-4399-b60a-afd38d947279
displayName	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	Keycloak
displayNameHtml	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	<div class="kc-logo-text"><span>Keycloak</span></div>
defaultSignatureAlgorithm	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	RS256
offlineSessionMaxLifespanEnabled	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	false
offlineSessionMaxLifespan	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	5184000
\.


--
-- Data for Name: realm_default_groups; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_default_groups (realm_id, group_id) FROM stdin;
\.


--
-- Data for Name: realm_enabled_event_types; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_enabled_event_types (realm_id, value) FROM stdin;
\.


--
-- Data for Name: realm_events_listeners; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_events_listeners (realm_id, value) FROM stdin;
c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	jboss-logging
\.


--
-- Data for Name: realm_localizations; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_localizations (realm_id, locale, texts) FROM stdin;
\.


--
-- Data for Name: realm_required_credential; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_required_credential (type, form_label, input, secret, realm_id) FROM stdin;
password	password	t	t	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d
\.


--
-- Data for Name: realm_smtp_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_smtp_config (realm_id, value, name) FROM stdin;
\.


--
-- Data for Name: realm_supported_locales; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_supported_locales (realm_id, value) FROM stdin;
\.


--
-- Data for Name: redirect_uris; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.redirect_uris (client_id, value) FROM stdin;
4f456dcc-1798-4dbc-97a7-92b847063c00	/realms/master/account/*
8085c4fb-5b28-4b80-b256-d3319e945fbd	/realms/master/account/*
3c731801-2749-4252-b27e-0582401f12b8	/admin/master/console/*
\.


--
-- Data for Name: required_action_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.required_action_config (required_action_id, value, name) FROM stdin;
\.


--
-- Data for Name: required_action_provider; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.required_action_provider (id, alias, name, realm_id, enabled, default_action, provider_id, priority) FROM stdin;
dced31c5-aee9-48ad-85b0-2a7ad72d2ade	VERIFY_EMAIL	Verify Email	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	VERIFY_EMAIL	50
be6e828d-cc12-4373-beac-c55d1c14c76e	UPDATE_PROFILE	Update Profile	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	UPDATE_PROFILE	40
0e7c43e8-21d2-4d3a-a449-5657e342c309	CONFIGURE_TOTP	Configure OTP	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	CONFIGURE_TOTP	10
cec6b974-f906-41ec-b07b-553b6346a79e	UPDATE_PASSWORD	Update Password	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	UPDATE_PASSWORD	30
6758c5da-f989-403a-830e-39ea26d4bfa3	TERMS_AND_CONDITIONS	Terms and Conditions	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	f	f	TERMS_AND_CONDITIONS	20
48ba6f91-ecdd-4540-89af-de8951427b68	delete_account	Delete Account	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	f	f	delete_account	60
7b22c0e7-f70d-4fdc-b784-f45d61ab0e4f	delete_credential	Delete Credential	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	delete_credential	110
abdef7b9-8435-4954-a513-7a9371eed832	update_user_locale	Update User Locale	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	update_user_locale	1000
5acccc50-034a-4b36-bae1-61338c2ea210	UPDATE_EMAIL	Update Email	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	f	f	UPDATE_EMAIL	70
bdc1349b-7aec-4d9a-937e-32198417cf2b	CONFIGURE_RECOVERY_AUTHN_CODES	Recovery Authentication Codes	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	CONFIGURE_RECOVERY_AUTHN_CODES	130
e25b0049-2221-465e-93df-422e63986161	webauthn-register	Webauthn Register	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	webauthn-register	80
37b4cade-6d85-4d43-882d-211b19346206	webauthn-register-passwordless	Webauthn Register Passwordless	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	webauthn-register-passwordless	90
a58c95f5-7156-4baf-85e8-aae414e11ddd	VERIFY_PROFILE	Verify Profile	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	VERIFY_PROFILE	100
7df1e964-dff8-4dd0-a65c-6587899e6369	idp_link	Linking Identity Provider	c62d1fed-28a9-47d5-8a48-28e61a0a6c6d	t	f	idp_link	120
\.


--
-- Data for Name: resource_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.resource_attribute (id, name, value, resource_id) FROM stdin;
\.


--
-- Data for Name: resource_policy; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.resource_policy (resource_id, policy_id) FROM stdin;
\.


--
-- Data for Name: resource_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.resource_scope (resource_id, scope_id) FROM stdin;
\.


--
-- Data for Name: resource_server; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.resource_server (id, allow_rs_remote_mgmt, policy_enforce_mode, decision_strategy) FROM stdin;
\.


--
-- Data for Name: resource_server_perm_ticket; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.resource_server_perm_ticket (id, owner, requester, created_timestamp, granted_timestamp, resource_id, scope_id, resource_server_id, policy_id) FROM stdin;
\.


--
-- Data for Name: resource_server_policy; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.resource_server_policy (id, name, description, type, decision_strategy, logic, resource_server_id, owner) FROM stdin;
\.


--
-- Data for Name: resource_server_resource; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.resource_server_resource (id, name, type, icon_uri, owner, resource_server_id, owner_managed_access, display_name) FROM stdin;
\.


--
-- Data for Name: resource_server_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.resource_server_scope (id, name, icon_uri, resource_server_id, display_name) FROM stdin;
\.


--
-- Data for Name: resource_uris; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.resource_uris (resource_id, value) FROM stdin;
\.


--
-- Data for Name: revoked_token; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.revoked_token (id, expire) FROM stdin;
\.


--
-- Data for Name: role_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.role_attribute (id, role_id, name, value) FROM stdin;
\.


--
-- Data for Name: scope_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.scope_mapping (client_id, role_id) FROM stdin;
8085c4fb-5b28-4b80-b256-d3319e945fbd	aef61506-4e53-45ef-90e8-54ad8bb6134d
8085c4fb-5b28-4b80-b256-d3319e945fbd	9a2733f6-5af1-44d1-b599-7c4024281042
\.


--
-- Data for Name: scope_policy; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.scope_policy (scope_id, policy_id) FROM stdin;
\.


--
-- Data for Name: server_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.server_config (server_config_key, value, version) FROM stdin;
JGROUPS_ADDRESS_SEQUENCE	1	1
crt_jgroups	{"prvKey":"MIIEpAIBAAKCAQEAkWtmwlZKsJdDsLC/DXfOmVW4gTDBvjZMLJrXUJkJV2HKQyVJWozE9DiLoI9o6ixPsJMpzG6Y1tRRWsY/e+h+5hvNHdkp4AmcarqTYgbmrjA84vhI2uqcnNOiEVG6cv0KjD7We4iRG4dvU7PhPO4MuCqTafNoKeR2tqxtD/IC9ZRF6jwX5ZMaUgv4cVY4iJFnx6CoCBFZaluAkSCRFsiPl9Rh9y7rilSf/x0uTCr192oPtHiUke9MH9auq01jP5xcdTni0ADH7zbiZGCU+EeoTJbYY3+VdvktNZBPJ6UbrvHDuGXnATGmwbLQKVN5jGTwd9SibHM+f7QWIgQfUGm+wwIDAQABAoIBAAq0NSQo5eaJu9nNqMJ9ByASRzp7NEekB4dg/mhYW2+rKxA2NmgL5JN1dhGjfL1/9X2x12nM2kM17acY4KNmQbD+auK/kW2ER5czlJWqnGBF/LVYQUSb8Fs62LsdoPPF3HjmRzNgog28sl0e6H1rqFQGDkPGPuyWfIaFuqFp1v3sh7D0FNMTM1a9+cNBBly7cVaoWPXrygHYvLh6KF1YamzRGG8xeBSL68b2lTfa+GGXsRNfv+5z+AStHaaH7VprPa8AD1oqP1MoVJliXDfmOXDJVLRpxGlHVFFi9LMDobwf2gwehrXiIEzBCFtYqemPOwIrv/Et1J/8iYtoi0BLgoECgYEAwvmCr2T4J5vQ2q9VEUejL2BXJ2902/Eh2Tn4ntHJTeMxzgWuAc5C6LVSvr7bIn0nXdUEbBv0U1xcEZoJ5d9GdWqB3QnGY0wydqtiEK5GTq4VhjloRZqVV0kwVyCPllLz4qe60aL5LoXBZavQumxBork2NREeEtiK8iQyW7sZXFkCgYEAvu9AG0e3DVriXBm8t0sGGOAxUtZXt8LzQWKtog6dMv5Rosl+1DAukVnMVimIs9G2dCa7uwYeSj3mUwDVwFRqsyDqNMfXZTL0ub9q5xaBfcIFEA4m+fD+f0dEDPAkIMFfnwzRJGrpmdUh96GK9VlkBDlgwZRW/DhLBdoL/2ZBYHsCgYEAu91EYZHNVgTZwczND6BSCTUv5OyM0dvOvIsSFp2W9Lhj5dotJspCSA1mlCo75UhoJQ46e5yX17aXc9JTlS2Eq2Abjwp7IHRr71IFZIM3dVphnPo1kVN4cCkyLdFO6Q42tn7dEF+S75OrnDZoIShsOclyBMHgk1IY12WvLBnkPskCgYEAnG2tiuwld+aW/7gCWfU4aJb9Mg3zzdUFsPMkqFnqxsV/oqwModFbxa/ZbloW6qQNJHo7Yg2wMUknc6eCeFFxHZMA7v8vZHTr9WZzMiLJMnwL48yEeE/OYf7ELQltv/xN2CQLERgajPMGIjiSfVKgU6misNZUsc15AbFUFQn01BMCgYBcTpflqlcR1cuedEsAGrVmjGvbqNaSisOkNbPzkz12MJ/X+M4yA8QySZyYqOF/y0dGi1/NTvL0xvTpBTrU5Q4F2U44kA8+LSECQ4IlxLMMnI0uqNNL9kWL8DrL1JG3+iSSI1fduTuraFF4hskUqKw+mqTMtUi503TpGSlFlQTJDA==","pubKey":"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAkWtmwlZKsJdDsLC/DXfOmVW4gTDBvjZMLJrXUJkJV2HKQyVJWozE9DiLoI9o6ixPsJMpzG6Y1tRRWsY/e+h+5hvNHdkp4AmcarqTYgbmrjA84vhI2uqcnNOiEVG6cv0KjD7We4iRG4dvU7PhPO4MuCqTafNoKeR2tqxtD/IC9ZRF6jwX5ZMaUgv4cVY4iJFnx6CoCBFZaluAkSCRFsiPl9Rh9y7rilSf/x0uTCr192oPtHiUke9MH9auq01jP5xcdTni0ADH7zbiZGCU+EeoTJbYY3+VdvktNZBPJ6UbrvHDuGXnATGmwbLQKVN5jGTwd9SibHM+f7QWIgQfUGm+wwIDAQAB","crt":"MIICnTCCAYUCBgGh+JQwbDANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdqZ3JvdXBzMB4XDTI2MTEyMDEwNDg0M1oXDTI3MDExOTEwNTAyM1owEjEQMA4GA1UEAwwHamdyb3VwczCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJFrZsJWSrCXQ7Cwvw13zplVuIEwwb42TCya11CZCVdhykMlSVqMxPQ4i6CPaOosT7CTKcxumNbUUVrGP3vofuYbzR3ZKeAJnGq6k2IG5q4wPOL4SNrqnJzTohFRunL9Cow+1nuIkRuHb1Oz4TzuDLgqk2nzaCnkdrasbQ/yAvWUReo8F+WTGlIL+HFWOIiRZ8egqAgRWWpbgJEgkRbIj5fUYfcu64pUn/8dLkwq9fdqD7R4lJHvTB/WrqtNYz+cXHU54tAAx+824mRglPhHqEyW2GN/lXb5LTWQTyelG67xw7hl5wExpsGy0ClTeYxk8HfUomxzPn+0FiIEH1BpvsMCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAW7sVMZ2gH26p+D8JcbN9OmOxv1QC37t7AVexMB+u/ob2nMaSu6NqidMIHpQwxBx3magYu9wxiYwSb+sL+H6zzBCeNE0HSEyemwHKllu0JHhpoZuMI6pHNxj4AT0AgIraU6INe+T++x8nx4/xZdEVTbdsM9QfuoNmAZB6pV22kaWpw4jgj+p6122ekLzHCtDMsVToXLDWXMdRvzoaciXOSz4UW4bM/DMs6oLOGNhM7Gxt12uOLY4/lRw+ICXkE1pMRwBZKc8Koe5GSONuXtQ8iASPdH09i9OQfCiifcevj2SyLWHLmUYFzLJKZcLdfsre4sYcm1km+zimOaFBGXZkDw==","alias":"23d78af7-547a-4da1-b4fe-a1db30df26c8","generatedMillis":1795171823764}	0
\.


--
-- Data for Name: user_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_attribute (name, value, user_id, id, long_value_hash, long_value_hash_lower_case, long_value) FROM stdin;
\.


--
-- Data for Name: user_consent; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_consent (id, client_id, user_id, created_date, last_updated_date, client_storage_provider, external_client_id) FROM stdin;
\.


--
-- Data for Name: user_consent_client_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_consent_client_scope (user_consent_id, scope_id) FROM stdin;
\.


--
-- Data for Name: user_entity; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_entity (id, email, email_constraint, email_verified, enabled, federation_link, first_name, last_name, realm_id, username, created_timestamp, service_account_client_link, not_before) FROM stdin;
\.


--
-- Data for Name: user_federation_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_federation_config (user_federation_provider_id, value, name) FROM stdin;
\.


--
-- Data for Name: user_federation_mapper; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_federation_mapper (id, name, federation_provider_id, federation_mapper_type, realm_id) FROM stdin;
\.


--
-- Data for Name: user_federation_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_federation_mapper_config (user_federation_mapper_id, value, name) FROM stdin;
\.


--
-- Data for Name: user_federation_provider; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_federation_provider (id, changed_sync_period, display_name, full_sync_period, last_sync, priority, provider_name, realm_id) FROM stdin;
\.


--
-- Data for Name: user_group_membership; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_group_membership (group_id, user_id, membership_type) FROM stdin;
\.


--
-- Data for Name: user_required_action; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_required_action (user_id, required_action) FROM stdin;
\.


--
-- Data for Name: user_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_role_mapping (role_id, user_id) FROM stdin;
\.


--
-- Data for Name: web_origins; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.web_origins (client_id, value) FROM stdin;
3c731801-2749-4252-b27e-0582401f12b8	+
\.


--
-- Data for Name: workflow_state; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.workflow_state (execution_id, resource_id, workflow_id, resource_type, scheduled_step_id, scheduled_step_timestamp) FROM stdin;
\.


--
-- Name: org_domain ORG_DOMAIN_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.org_domain
    ADD CONSTRAINT "ORG_DOMAIN_pkey" PRIMARY KEY (id, name);


--
-- Name: org ORG_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.org
    ADD CONSTRAINT "ORG_pkey" PRIMARY KEY (id);


--
-- Name: server_config SERVER_CONFIG_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.server_config
    ADD CONSTRAINT "SERVER_CONFIG_pkey" PRIMARY KEY (server_config_key);


--
-- Name: keycloak_role UK_J3RWUVD56ONTGSUHOGM184WW2-2; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.keycloak_role
    ADD CONSTRAINT "UK_J3RWUVD56ONTGSUHOGM184WW2-2" UNIQUE (name, client_realm_constraint);


--
-- Name: client_auth_flow_bindings c_cli_flow_bind; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_auth_flow_bindings
    ADD CONSTRAINT c_cli_flow_bind PRIMARY KEY (client_id, binding_name);


--
-- Name: client_scope_client c_cli_scope_bind; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_scope_client
    ADD CONSTRAINT c_cli_scope_bind PRIMARY KEY (client_id, scope_id);


--
-- Name: client_initial_access cnstr_client_init_acc_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_initial_access
    ADD CONSTRAINT cnstr_client_init_acc_pk PRIMARY KEY (id);


--
-- Name: realm_default_groups con_group_id_def_groups; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_default_groups
    ADD CONSTRAINT con_group_id_def_groups UNIQUE (group_id);


--
-- Name: broker_link constr_broker_link_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.broker_link
    ADD CONSTRAINT constr_broker_link_pk PRIMARY KEY (identity_provider, user_id);


--
-- Name: component_config constr_component_config_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.component_config
    ADD CONSTRAINT constr_component_config_pk PRIMARY KEY (id);


--
-- Name: component constr_component_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.component
    ADD CONSTRAINT constr_component_pk PRIMARY KEY (id);


--
-- Name: fed_user_required_action constr_fed_required_action; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fed_user_required_action
    ADD CONSTRAINT constr_fed_required_action PRIMARY KEY (required_action, user_id);


--
-- Name: fed_user_attribute constr_fed_user_attr_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fed_user_attribute
    ADD CONSTRAINT constr_fed_user_attr_pk PRIMARY KEY (id);


--
-- Name: fed_user_consent constr_fed_user_consent_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fed_user_consent
    ADD CONSTRAINT constr_fed_user_consent_pk PRIMARY KEY (id);


--
-- Name: fed_user_credential constr_fed_user_cred_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fed_user_credential
    ADD CONSTRAINT constr_fed_user_cred_pk PRIMARY KEY (id);


--
-- Name: fed_user_group_membership constr_fed_user_group; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fed_user_group_membership
    ADD CONSTRAINT constr_fed_user_group PRIMARY KEY (group_id, user_id);


--
-- Name: fed_user_role_mapping constr_fed_user_role; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fed_user_role_mapping
    ADD CONSTRAINT constr_fed_user_role PRIMARY KEY (role_id, user_id);


--
-- Name: federated_user constr_federated_user; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.federated_user
    ADD CONSTRAINT constr_federated_user PRIMARY KEY (id);


--
-- Name: realm_default_groups constr_realm_default_groups; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_default_groups
    ADD CONSTRAINT constr_realm_default_groups PRIMARY KEY (realm_id, group_id);


--
-- Name: realm_enabled_event_types constr_realm_enabl_event_types; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_enabled_event_types
    ADD CONSTRAINT constr_realm_enabl_event_types PRIMARY KEY (realm_id, value);


--
-- Name: realm_events_listeners constr_realm_events_listeners; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_events_listeners
    ADD CONSTRAINT constr_realm_events_listeners PRIMARY KEY (realm_id, value);


--
-- Name: realm_supported_locales constr_realm_supported_locales; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_supported_locales
    ADD CONSTRAINT constr_realm_supported_locales PRIMARY KEY (realm_id, value);


--
-- Name: identity_provider constraint_2b; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_provider
    ADD CONSTRAINT constraint_2b PRIMARY KEY (internal_id);


--
-- Name: client_attributes constraint_3c; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_attributes
    ADD CONSTRAINT constraint_3c PRIMARY KEY (client_id, name);


--
-- Name: event_entity constraint_4; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_entity
    ADD CONSTRAINT constraint_4 PRIMARY KEY (id);


--
-- Name: federated_identity constraint_40; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.federated_identity
    ADD CONSTRAINT constraint_40 PRIMARY KEY (identity_provider, user_id);


--
-- Name: realm constraint_4a; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm
    ADD CONSTRAINT constraint_4a PRIMARY KEY (id);


--
-- Name: user_federation_provider constraint_5c; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_provider
    ADD CONSTRAINT constraint_5c PRIMARY KEY (id);


--
-- Name: client constraint_7; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client
    ADD CONSTRAINT constraint_7 PRIMARY KEY (id);


--
-- Name: scope_mapping constraint_81; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scope_mapping
    ADD CONSTRAINT constraint_81 PRIMARY KEY (client_id, role_id);


--
-- Name: client_node_registrations constraint_84; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_node_registrations
    ADD CONSTRAINT constraint_84 PRIMARY KEY (client_id, name);


--
-- Name: realm_attribute constraint_9; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_attribute
    ADD CONSTRAINT constraint_9 PRIMARY KEY (name, realm_id);


--
-- Name: realm_required_credential constraint_92; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_required_credential
    ADD CONSTRAINT constraint_92 PRIMARY KEY (realm_id, type);


--
-- Name: keycloak_role constraint_a; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.keycloak_role
    ADD CONSTRAINT constraint_a PRIMARY KEY (id);


--
-- Name: admin_event_entity constraint_admin_event_entity; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_event_entity
    ADD CONSTRAINT constraint_admin_event_entity PRIMARY KEY (id);


--
-- Name: authenticator_config_entry constraint_auth_cfg_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authenticator_config_entry
    ADD CONSTRAINT constraint_auth_cfg_pk PRIMARY KEY (authenticator_id, name);


--
-- Name: authentication_execution constraint_auth_exec_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authentication_execution
    ADD CONSTRAINT constraint_auth_exec_pk PRIMARY KEY (id);


--
-- Name: authentication_flow constraint_auth_flow_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authentication_flow
    ADD CONSTRAINT constraint_auth_flow_pk PRIMARY KEY (id);


--
-- Name: authenticator_config constraint_auth_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authenticator_config
    ADD CONSTRAINT constraint_auth_pk PRIMARY KEY (id);


--
-- Name: user_role_mapping constraint_c; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_role_mapping
    ADD CONSTRAINT constraint_c PRIMARY KEY (role_id, user_id);


--
-- Name: composite_role constraint_composite_role; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.composite_role
    ADD CONSTRAINT constraint_composite_role PRIMARY KEY (composite, child_role);


--
-- Name: identity_provider_config constraint_d; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_provider_config
    ADD CONSTRAINT constraint_d PRIMARY KEY (identity_provider_id, name);


--
-- Name: policy_config constraint_dpc; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_config
    ADD CONSTRAINT constraint_dpc PRIMARY KEY (policy_id, name);


--
-- Name: realm_smtp_config constraint_e; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_smtp_config
    ADD CONSTRAINT constraint_e PRIMARY KEY (realm_id, name);


--
-- Name: credential constraint_f; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential
    ADD CONSTRAINT constraint_f PRIMARY KEY (id);


--
-- Name: user_federation_config constraint_f9; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_config
    ADD CONSTRAINT constraint_f9 PRIMARY KEY (user_federation_provider_id, name);


--
-- Name: resource_server_perm_ticket constraint_fapmt; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_perm_ticket
    ADD CONSTRAINT constraint_fapmt PRIMARY KEY (id);


--
-- Name: resource_server_resource constraint_farsr; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_resource
    ADD CONSTRAINT constraint_farsr PRIMARY KEY (id);


--
-- Name: resource_server_policy constraint_farsrp; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_policy
    ADD CONSTRAINT constraint_farsrp PRIMARY KEY (id);


--
-- Name: associated_policy constraint_farsrpap; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.associated_policy
    ADD CONSTRAINT constraint_farsrpap PRIMARY KEY (policy_id, associated_policy_id);


--
-- Name: resource_policy constraint_farsrpp; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_policy
    ADD CONSTRAINT constraint_farsrpp PRIMARY KEY (resource_id, policy_id);


--
-- Name: resource_server_scope constraint_farsrs; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_scope
    ADD CONSTRAINT constraint_farsrs PRIMARY KEY (id);


--
-- Name: resource_scope constraint_farsrsp; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_scope
    ADD CONSTRAINT constraint_farsrsp PRIMARY KEY (resource_id, scope_id);


--
-- Name: scope_policy constraint_farsrsps; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scope_policy
    ADD CONSTRAINT constraint_farsrsps PRIMARY KEY (scope_id, policy_id);


--
-- Name: user_entity constraint_fb; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_entity
    ADD CONSTRAINT constraint_fb PRIMARY KEY (id);


--
-- Name: user_federation_mapper_config constraint_fedmapper_cfg_pm; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_mapper_config
    ADD CONSTRAINT constraint_fedmapper_cfg_pm PRIMARY KEY (user_federation_mapper_id, name);


--
-- Name: user_federation_mapper constraint_fedmapperpm; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_mapper
    ADD CONSTRAINT constraint_fedmapperpm PRIMARY KEY (id);


--
-- Name: fed_user_consent_cl_scope constraint_fgrntcsnt_clsc_pm; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fed_user_consent_cl_scope
    ADD CONSTRAINT constraint_fgrntcsnt_clsc_pm PRIMARY KEY (user_consent_id, scope_id);


--
-- Name: user_consent_client_scope constraint_grntcsnt_clsc_pm; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_consent_client_scope
    ADD CONSTRAINT constraint_grntcsnt_clsc_pm PRIMARY KEY (user_consent_id, scope_id);


--
-- Name: user_consent constraint_grntcsnt_pm; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_consent
    ADD CONSTRAINT constraint_grntcsnt_pm PRIMARY KEY (id);


--
-- Name: keycloak_group constraint_group; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.keycloak_group
    ADD CONSTRAINT constraint_group PRIMARY KEY (id);


--
-- Name: group_attribute constraint_group_attribute_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_attribute
    ADD CONSTRAINT constraint_group_attribute_pk PRIMARY KEY (id);


--
-- Name: group_role_mapping constraint_group_role; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_role_mapping
    ADD CONSTRAINT constraint_group_role PRIMARY KEY (role_id, group_id);


--
-- Name: identity_provider_mapper constraint_idpm; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_provider_mapper
    ADD CONSTRAINT constraint_idpm PRIMARY KEY (id);


--
-- Name: idp_mapper_config constraint_idpmconfig; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_mapper_config
    ADD CONSTRAINT constraint_idpmconfig PRIMARY KEY (idp_mapper_id, name);


--
-- Name: jgroups_ping constraint_jgroups_ping; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.jgroups_ping
    ADD CONSTRAINT constraint_jgroups_ping PRIMARY KEY (address);


--
-- Name: migration_model constraint_migmod; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.migration_model
    ADD CONSTRAINT constraint_migmod PRIMARY KEY (id);


--
-- Name: offline_client_session constraint_offl_cl_ses_pk3; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.offline_client_session
    ADD CONSTRAINT constraint_offl_cl_ses_pk3 PRIMARY KEY (user_session_id, client_id, client_storage_provider, external_client_id, offline_flag);


--
-- Name: offline_user_session constraint_offl_us_ses_pk2; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.offline_user_session
    ADD CONSTRAINT constraint_offl_us_ses_pk2 PRIMARY KEY (user_session_id, offline_flag);


--
-- Name: org_invitation constraint_org_invitation; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.org_invitation
    ADD CONSTRAINT constraint_org_invitation PRIMARY KEY (id);


--
-- Name: protocol_mapper constraint_pcm; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.protocol_mapper
    ADD CONSTRAINT constraint_pcm PRIMARY KEY (id);


--
-- Name: protocol_mapper_config constraint_pmconfig; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.protocol_mapper_config
    ADD CONSTRAINT constraint_pmconfig PRIMARY KEY (protocol_mapper_id, name);


--
-- Name: redirect_uris constraint_redirect_uris; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.redirect_uris
    ADD CONSTRAINT constraint_redirect_uris PRIMARY KEY (client_id, value);


--
-- Name: required_action_config constraint_req_act_cfg_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.required_action_config
    ADD CONSTRAINT constraint_req_act_cfg_pk PRIMARY KEY (required_action_id, name);


--
-- Name: required_action_provider constraint_req_act_prv_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.required_action_provider
    ADD CONSTRAINT constraint_req_act_prv_pk PRIMARY KEY (id);


--
-- Name: user_required_action constraint_required_action; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_required_action
    ADD CONSTRAINT constraint_required_action PRIMARY KEY (required_action, user_id);


--
-- Name: resource_uris constraint_resour_uris_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_uris
    ADD CONSTRAINT constraint_resour_uris_pk PRIMARY KEY (resource_id, value);


--
-- Name: role_attribute constraint_role_attribute_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.role_attribute
    ADD CONSTRAINT constraint_role_attribute_pk PRIMARY KEY (id);


--
-- Name: revoked_token constraint_rt; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.revoked_token
    ADD CONSTRAINT constraint_rt PRIMARY KEY (id);


--
-- Name: user_attribute constraint_user_attribute_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_attribute
    ADD CONSTRAINT constraint_user_attribute_pk PRIMARY KEY (id);


--
-- Name: user_group_membership constraint_user_group; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_group_membership
    ADD CONSTRAINT constraint_user_group PRIMARY KEY (group_id, user_id);


--
-- Name: web_origins constraint_web_origins; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.web_origins
    ADD CONSTRAINT constraint_web_origins PRIMARY KEY (client_id, value);


--
-- Name: databasechangeloglock databasechangeloglock_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.databasechangeloglock
    ADD CONSTRAINT databasechangeloglock_pkey PRIMARY KEY (id);


--
-- Name: client_scope_attributes pk_cl_tmpl_attr; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_scope_attributes
    ADD CONSTRAINT pk_cl_tmpl_attr PRIMARY KEY (scope_id, name);


--
-- Name: client_scope pk_cli_template; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_scope
    ADD CONSTRAINT pk_cli_template PRIMARY KEY (id);


--
-- Name: resource_server pk_resource_server; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server
    ADD CONSTRAINT pk_resource_server PRIMARY KEY (id);


--
-- Name: client_scope_role_mapping pk_template_scope; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_scope_role_mapping
    ADD CONSTRAINT pk_template_scope PRIMARY KEY (scope_id, role_id);


--
-- Name: workflow_state pk_workflow_state; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workflow_state
    ADD CONSTRAINT pk_workflow_state PRIMARY KEY (execution_id);


--
-- Name: default_client_scope r_def_cli_scope_bind; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.default_client_scope
    ADD CONSTRAINT r_def_cli_scope_bind PRIMARY KEY (realm_id, scope_id);


--
-- Name: realm_localizations realm_localizations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_localizations
    ADD CONSTRAINT realm_localizations_pkey PRIMARY KEY (realm_id, locale);


--
-- Name: resource_attribute res_attr_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_attribute
    ADD CONSTRAINT res_attr_pk PRIMARY KEY (id);


--
-- Name: keycloak_group sibling_names; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.keycloak_group
    ADD CONSTRAINT sibling_names UNIQUE (realm_id, parent_group, name);


--
-- Name: identity_provider uk_2daelwnibji49avxsrtuf6xj33; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_provider
    ADD CONSTRAINT uk_2daelwnibji49avxsrtuf6xj33 UNIQUE (provider_alias, realm_id);


--
-- Name: client uk_b71cjlbenv945rb6gcon438at; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client
    ADD CONSTRAINT uk_b71cjlbenv945rb6gcon438at UNIQUE (realm_id, client_id);


--
-- Name: client_scope uk_cli_scope; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_scope
    ADD CONSTRAINT uk_cli_scope UNIQUE (realm_id, name);


--
-- Name: user_entity uk_dykn684sl8up1crfei6eckhd7; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_entity
    ADD CONSTRAINT uk_dykn684sl8up1crfei6eckhd7 UNIQUE (realm_id, email_constraint);


--
-- Name: user_consent uk_external_consent; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_consent
    ADD CONSTRAINT uk_external_consent UNIQUE (client_storage_provider, external_client_id, user_id);


--
-- Name: resource_server_resource uk_frsr6t700s9v50bu18ws5ha6; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_resource
    ADD CONSTRAINT uk_frsr6t700s9v50bu18ws5ha6 UNIQUE (name, owner, resource_server_id);


--
-- Name: resource_server_perm_ticket uk_frsr6t700s9v50bu18ws5pmt; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_perm_ticket
    ADD CONSTRAINT uk_frsr6t700s9v50bu18ws5pmt UNIQUE (owner, requester, resource_server_id, resource_id, scope_id);


--
-- Name: resource_server_policy uk_frsrpt700s9v50bu18ws5ha6; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_policy
    ADD CONSTRAINT uk_frsrpt700s9v50bu18ws5ha6 UNIQUE (name, resource_server_id);


--
-- Name: resource_server_scope uk_frsrst700s9v50bu18ws5ha6; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_scope
    ADD CONSTRAINT uk_frsrst700s9v50bu18ws5ha6 UNIQUE (name, resource_server_id);


--
-- Name: user_consent uk_local_consent; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_consent
    ADD CONSTRAINT uk_local_consent UNIQUE (client_id, user_id);


--
-- Name: migration_model uk_migration_update_time; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.migration_model
    ADD CONSTRAINT uk_migration_update_time UNIQUE (update_time);


--
-- Name: migration_model uk_migration_version; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.migration_model
    ADD CONSTRAINT uk_migration_version UNIQUE (version);


--
-- Name: org uk_org_alias; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.org
    ADD CONSTRAINT uk_org_alias UNIQUE (realm_id, alias);


--
-- Name: org uk_org_group; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.org
    ADD CONSTRAINT uk_org_group UNIQUE (group_id);


--
-- Name: org_invitation uk_org_invitation_email; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.org_invitation
    ADD CONSTRAINT uk_org_invitation_email UNIQUE (organization_id, email);


--
-- Name: org uk_org_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.org
    ADD CONSTRAINT uk_org_name UNIQUE (realm_id, name);


--
-- Name: realm uk_orvsdmla56612eaefiq6wl5oi; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm
    ADD CONSTRAINT uk_orvsdmla56612eaefiq6wl5oi UNIQUE (name);


--
-- Name: user_entity uk_ru8tt6t700s9v50bu18ws5ha6; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_entity
    ADD CONSTRAINT uk_ru8tt6t700s9v50bu18ws5ha6 UNIQUE (realm_id, username);


--
-- Name: workflow_state uq_workflow_resource; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workflow_state
    ADD CONSTRAINT uq_workflow_resource UNIQUE (workflow_id, resource_id);


--
-- Name: fed_user_attr_long_values; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX fed_user_attr_long_values ON public.fed_user_attribute USING btree (long_value_hash, name);


--
-- Name: fed_user_attr_long_values_lower_case; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX fed_user_attr_long_values_lower_case ON public.fed_user_attribute USING btree (long_value_hash_lower_case, name);


--
-- Name: idx_admin_event_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_admin_event_time ON public.admin_event_entity USING btree (realm_id, admin_event_time);


--
-- Name: idx_assoc_pol_assoc_pol_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_assoc_pol_assoc_pol_id ON public.associated_policy USING btree (associated_policy_id);


--
-- Name: idx_auth_config_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_auth_config_realm ON public.authenticator_config USING btree (realm_id);


--
-- Name: idx_auth_exec_flow; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_auth_exec_flow ON public.authentication_execution USING btree (flow_id);


--
-- Name: idx_auth_exec_realm_flow; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_auth_exec_realm_flow ON public.authentication_execution USING btree (realm_id, flow_id);


--
-- Name: idx_auth_flow_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_auth_flow_realm ON public.authentication_flow USING btree (realm_id);


--
-- Name: idx_broker_link_identity_provider; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_broker_link_identity_provider ON public.broker_link USING btree (realm_id, identity_provider, broker_user_id);


--
-- Name: idx_broker_link_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_broker_link_user_id ON public.broker_link USING btree (user_id);


--
-- Name: idx_cl_clscope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_cl_clscope ON public.client_scope_client USING btree (scope_id);


--
-- Name: idx_client_att_by_name_value; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_client_att_by_name_value ON public.client_attributes USING btree (name, substr(value, 1, 255));


--
-- Name: idx_client_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_client_id ON public.client USING btree (client_id);


--
-- Name: idx_client_init_acc_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_client_init_acc_realm ON public.client_initial_access USING btree (realm_id);


--
-- Name: idx_clscope_attrs; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_clscope_attrs ON public.client_scope_attributes USING btree (scope_id);


--
-- Name: idx_clscope_cl; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_clscope_cl ON public.client_scope_client USING btree (client_id);


--
-- Name: idx_clscope_protmap; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_clscope_protmap ON public.protocol_mapper USING btree (client_scope_id);


--
-- Name: idx_clscope_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_clscope_role ON public.client_scope_role_mapping USING btree (scope_id);


--
-- Name: idx_compo_config_compo; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_compo_config_compo ON public.component_config USING btree (component_id);


--
-- Name: idx_component_provider_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_component_provider_type ON public.component USING btree (provider_type);


--
-- Name: idx_component_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_component_realm ON public.component USING btree (realm_id);


--
-- Name: idx_composite; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_composite ON public.composite_role USING btree (composite);


--
-- Name: idx_composite_child; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_composite_child ON public.composite_role USING btree (child_role);


--
-- Name: idx_defcls_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_defcls_realm ON public.default_client_scope USING btree (realm_id);


--
-- Name: idx_defcls_scope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_defcls_scope ON public.default_client_scope USING btree (scope_id);


--
-- Name: idx_event_entity_user_id_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_event_entity_user_id_type ON public.event_entity USING btree (user_id, type, event_time);


--
-- Name: idx_event_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_event_time ON public.event_entity USING btree (realm_id, event_time);


--
-- Name: idx_fedidentity_feduser; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fedidentity_feduser ON public.federated_identity USING btree (federated_user_id);


--
-- Name: idx_fedidentity_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fedidentity_user ON public.federated_identity USING btree (user_id);


--
-- Name: idx_fu_attribute; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_attribute ON public.fed_user_attribute USING btree (user_id, realm_id, name);


--
-- Name: idx_fu_cnsnt_ext; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_cnsnt_ext ON public.fed_user_consent USING btree (user_id, client_storage_provider, external_client_id);


--
-- Name: idx_fu_consent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_consent ON public.fed_user_consent USING btree (user_id, client_id);


--
-- Name: idx_fu_consent_ru; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_consent_ru ON public.fed_user_consent USING btree (realm_id, user_id);


--
-- Name: idx_fu_credential; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_credential ON public.fed_user_credential USING btree (user_id, type);


--
-- Name: idx_fu_credential_ru; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_credential_ru ON public.fed_user_credential USING btree (realm_id, user_id);


--
-- Name: idx_fu_group_membership; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_group_membership ON public.fed_user_group_membership USING btree (user_id, group_id);


--
-- Name: idx_fu_group_membership_ru; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_group_membership_ru ON public.fed_user_group_membership USING btree (realm_id, user_id);


--
-- Name: idx_fu_required_action; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_required_action ON public.fed_user_required_action USING btree (user_id, required_action);


--
-- Name: idx_fu_required_action_ru; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_required_action_ru ON public.fed_user_required_action USING btree (realm_id, user_id);


--
-- Name: idx_fu_role_mapping; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_role_mapping ON public.fed_user_role_mapping USING btree (user_id, role_id);


--
-- Name: idx_fu_role_mapping_ru; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_fu_role_mapping_ru ON public.fed_user_role_mapping USING btree (realm_id, user_id);


--
-- Name: idx_group_att_by_name_value; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_group_att_by_name_value ON public.group_attribute USING btree (name, ((value)::character varying(250)));


--
-- Name: idx_group_attr_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_group_attr_group ON public.group_attribute USING btree (group_id);


--
-- Name: idx_group_role_mapp_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_group_role_mapp_group ON public.group_role_mapping USING btree (group_id);


--
-- Name: idx_id_prov_mapp_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_id_prov_mapp_realm ON public.identity_provider_mapper USING btree (realm_id);


--
-- Name: idx_ident_prov_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_ident_prov_realm ON public.identity_provider USING btree (realm_id);


--
-- Name: idx_idp_for_login; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_idp_for_login ON public.identity_provider USING btree (realm_id, enabled, link_only, hide_on_login, organization_id);


--
-- Name: idx_idp_realm_org; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_idp_realm_org ON public.identity_provider USING btree (realm_id, organization_id);


--
-- Name: idx_keycloak_role_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_keycloak_role_client ON public.keycloak_role USING btree (client);


--
-- Name: idx_keycloak_role_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_keycloak_role_realm ON public.keycloak_role USING btree (realm);


--
-- Name: idx_offline_css_by_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_css_by_client ON public.offline_client_session USING btree (client_id, offline_flag) WHERE ((client_id)::text <> 'external'::text);


--
-- Name: idx_offline_css_by_client_storage_provider; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_css_by_client_storage_provider ON public.offline_client_session USING btree (client_storage_provider, external_client_id, offline_flag) WHERE ((client_storage_provider)::text <> 'internal'::text);


--
-- Name: idx_offline_uss_by_broker_session_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_uss_by_broker_session_id ON public.offline_user_session USING btree (broker_session_id, realm_id);


--
-- Name: idx_offline_uss_by_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_uss_by_user ON public.offline_user_session USING btree (user_id, realm_id, offline_flag);


--
-- Name: idx_org_domain_org_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_org_domain_org_id ON public.org_domain USING btree (org_id);


--
-- Name: idx_org_invitation_email; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_org_invitation_email ON public.org_invitation USING btree (email);


--
-- Name: idx_org_invitation_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_org_invitation_expires ON public.org_invitation USING btree (expires_at);


--
-- Name: idx_org_invitation_org_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_org_invitation_org_id ON public.org_invitation USING btree (organization_id);


--
-- Name: idx_perm_ticket_owner; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_perm_ticket_owner ON public.resource_server_perm_ticket USING btree (owner);


--
-- Name: idx_perm_ticket_requester; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_perm_ticket_requester ON public.resource_server_perm_ticket USING btree (requester);


--
-- Name: idx_protocol_mapper_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_protocol_mapper_client ON public.protocol_mapper USING btree (client_id);


--
-- Name: idx_realm_attr_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_realm_attr_realm ON public.realm_attribute USING btree (realm_id);


--
-- Name: idx_realm_clscope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_realm_clscope ON public.client_scope USING btree (realm_id);


--
-- Name: idx_realm_def_grp_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_realm_def_grp_realm ON public.realm_default_groups USING btree (realm_id);


--
-- Name: idx_realm_evt_list_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_realm_evt_list_realm ON public.realm_events_listeners USING btree (realm_id);


--
-- Name: idx_realm_evt_types_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_realm_evt_types_realm ON public.realm_enabled_event_types USING btree (realm_id);


--
-- Name: idx_realm_master_adm_cli; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_realm_master_adm_cli ON public.realm USING btree (master_admin_client);


--
-- Name: idx_realm_supp_local_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_realm_supp_local_realm ON public.realm_supported_locales USING btree (realm_id);


--
-- Name: idx_redir_uri_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_redir_uri_client ON public.redirect_uris USING btree (client_id);


--
-- Name: idx_req_act_prov_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_req_act_prov_realm ON public.required_action_provider USING btree (realm_id);


--
-- Name: idx_res_policy_policy; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_res_policy_policy ON public.resource_policy USING btree (policy_id);


--
-- Name: idx_res_scope_scope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_res_scope_scope ON public.resource_scope USING btree (scope_id);


--
-- Name: idx_res_serv_pol_res_serv; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_res_serv_pol_res_serv ON public.resource_server_policy USING btree (resource_server_id);


--
-- Name: idx_res_srv_res_res_srv; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_res_srv_res_res_srv ON public.resource_server_resource USING btree (resource_server_id);


--
-- Name: idx_res_srv_scope_res_srv; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_res_srv_scope_res_srv ON public.resource_server_scope USING btree (resource_server_id);


--
-- Name: idx_rev_token_on_expire; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_rev_token_on_expire ON public.revoked_token USING btree (expire);


--
-- Name: idx_role_attribute; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_role_attribute ON public.role_attribute USING btree (role_id);


--
-- Name: idx_role_clscope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_role_clscope ON public.client_scope_role_mapping USING btree (role_id);


--
-- Name: idx_scope_mapping_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_scope_mapping_role ON public.scope_mapping USING btree (role_id);


--
-- Name: idx_scope_policy_policy; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_scope_policy_policy ON public.scope_policy USING btree (policy_id);


--
-- Name: idx_update_time; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_update_time ON public.migration_model USING btree (update_time);


--
-- Name: idx_usconsent_clscope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_usconsent_clscope ON public.user_consent_client_scope USING btree (user_consent_id);


--
-- Name: idx_usconsent_scope_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_usconsent_scope_id ON public.user_consent_client_scope USING btree (scope_id);


--
-- Name: idx_user_attribute; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_attribute ON public.user_attribute USING btree (user_id);


--
-- Name: idx_user_attribute_name; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_attribute_name ON public.user_attribute USING btree (name, value);


--
-- Name: idx_user_consent; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_consent ON public.user_consent USING btree (user_id);


--
-- Name: idx_user_credential; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_credential ON public.credential USING btree (user_id);


--
-- Name: idx_user_email; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_email ON public.user_entity USING btree (email);


--
-- Name: idx_user_group_mapping; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_group_mapping ON public.user_group_membership USING btree (user_id);


--
-- Name: idx_user_reqactions; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_reqactions ON public.user_required_action USING btree (user_id);


--
-- Name: idx_user_role_mapping; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_role_mapping ON public.user_role_mapping USING btree (user_id);


--
-- Name: idx_user_service_account; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_service_account ON public.user_entity USING btree (realm_id, service_account_client_link);


--
-- Name: idx_user_session_expiration_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_session_expiration_created ON public.offline_user_session USING btree (realm_id, offline_flag, remember_me, created_on, user_session_id, user_id);


--
-- Name: idx_user_session_expiration_last_refresh; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_user_session_expiration_last_refresh ON public.offline_user_session USING btree (realm_id, offline_flag, remember_me, last_session_refresh, user_session_id, user_id);


--
-- Name: idx_usr_fed_map_fed_prv; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_usr_fed_map_fed_prv ON public.user_federation_mapper USING btree (federation_provider_id);


--
-- Name: idx_usr_fed_map_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_usr_fed_map_realm ON public.user_federation_mapper USING btree (realm_id);


--
-- Name: idx_usr_fed_prv_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_usr_fed_prv_realm ON public.user_federation_provider USING btree (realm_id);


--
-- Name: idx_web_orig_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_web_orig_client ON public.web_origins USING btree (client_id);


--
-- Name: idx_workflow_state_provider; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_workflow_state_provider ON public.workflow_state USING btree (resource_id);


--
-- Name: idx_workflow_state_step; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_workflow_state_step ON public.workflow_state USING btree (workflow_id, scheduled_step_id);


--
-- Name: user_attr_long_values; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX user_attr_long_values ON public.user_attribute USING btree (long_value_hash, name);


--
-- Name: user_attr_long_values_lower_case; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX user_attr_long_values_lower_case ON public.user_attribute USING btree (long_value_hash_lower_case, name);


--
-- Name: identity_provider fk2b4ebc52ae5c3b34; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_provider
    ADD CONSTRAINT fk2b4ebc52ae5c3b34 FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: client_attributes fk3c47c64beacca966; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_attributes
    ADD CONSTRAINT fk3c47c64beacca966 FOREIGN KEY (client_id) REFERENCES public.client(id);


--
-- Name: federated_identity fk404288b92ef007a6; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.federated_identity
    ADD CONSTRAINT fk404288b92ef007a6 FOREIGN KEY (user_id) REFERENCES public.user_entity(id);


--
-- Name: client_node_registrations fk4129723ba992f594; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_node_registrations
    ADD CONSTRAINT fk4129723ba992f594 FOREIGN KEY (client_id) REFERENCES public.client(id);


--
-- Name: redirect_uris fk_1burs8pb4ouj97h5wuppahv9f; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.redirect_uris
    ADD CONSTRAINT fk_1burs8pb4ouj97h5wuppahv9f FOREIGN KEY (client_id) REFERENCES public.client(id);


--
-- Name: user_federation_provider fk_1fj32f6ptolw2qy60cd8n01e8; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_provider
    ADD CONSTRAINT fk_1fj32f6ptolw2qy60cd8n01e8 FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: realm_required_credential fk_5hg65lybevavkqfki3kponh9v; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_required_credential
    ADD CONSTRAINT fk_5hg65lybevavkqfki3kponh9v FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: resource_attribute fk_5hrm2vlf9ql5fu022kqepovbr; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_attribute
    ADD CONSTRAINT fk_5hrm2vlf9ql5fu022kqepovbr FOREIGN KEY (resource_id) REFERENCES public.resource_server_resource(id);


--
-- Name: user_attribute fk_5hrm2vlf9ql5fu043kqepovbr; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_attribute
    ADD CONSTRAINT fk_5hrm2vlf9ql5fu043kqepovbr FOREIGN KEY (user_id) REFERENCES public.user_entity(id);


--
-- Name: user_required_action fk_6qj3w1jw9cvafhe19bwsiuvmd; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_required_action
    ADD CONSTRAINT fk_6qj3w1jw9cvafhe19bwsiuvmd FOREIGN KEY (user_id) REFERENCES public.user_entity(id);


--
-- Name: keycloak_role fk_6vyqfe4cn4wlq8r6kt5vdsj5c; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.keycloak_role
    ADD CONSTRAINT fk_6vyqfe4cn4wlq8r6kt5vdsj5c FOREIGN KEY (realm) REFERENCES public.realm(id);


--
-- Name: realm_smtp_config fk_70ej8xdxgxd0b9hh6180irr0o; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_smtp_config
    ADD CONSTRAINT fk_70ej8xdxgxd0b9hh6180irr0o FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: realm_attribute fk_8shxd6l3e9atqukacxgpffptw; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_attribute
    ADD CONSTRAINT fk_8shxd6l3e9atqukacxgpffptw FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: composite_role fk_a63wvekftu8jo1pnj81e7mce2; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.composite_role
    ADD CONSTRAINT fk_a63wvekftu8jo1pnj81e7mce2 FOREIGN KEY (composite) REFERENCES public.keycloak_role(id);


--
-- Name: authentication_execution fk_auth_exec_flow; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authentication_execution
    ADD CONSTRAINT fk_auth_exec_flow FOREIGN KEY (flow_id) REFERENCES public.authentication_flow(id);


--
-- Name: authentication_execution fk_auth_exec_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authentication_execution
    ADD CONSTRAINT fk_auth_exec_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: authentication_flow fk_auth_flow_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authentication_flow
    ADD CONSTRAINT fk_auth_flow_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: authenticator_config fk_auth_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authenticator_config
    ADD CONSTRAINT fk_auth_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: user_role_mapping fk_c4fqv34p1mbylloxang7b1q3l; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_role_mapping
    ADD CONSTRAINT fk_c4fqv34p1mbylloxang7b1q3l FOREIGN KEY (user_id) REFERENCES public.user_entity(id);


--
-- Name: client_scope_attributes fk_cl_scope_attr_scope; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_scope_attributes
    ADD CONSTRAINT fk_cl_scope_attr_scope FOREIGN KEY (scope_id) REFERENCES public.client_scope(id);


--
-- Name: client_scope_role_mapping fk_cl_scope_rm_scope; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_scope_role_mapping
    ADD CONSTRAINT fk_cl_scope_rm_scope FOREIGN KEY (scope_id) REFERENCES public.client_scope(id);


--
-- Name: protocol_mapper fk_cli_scope_mapper; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.protocol_mapper
    ADD CONSTRAINT fk_cli_scope_mapper FOREIGN KEY (client_scope_id) REFERENCES public.client_scope(id);


--
-- Name: client_initial_access fk_client_init_acc_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_initial_access
    ADD CONSTRAINT fk_client_init_acc_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: component_config fk_component_config; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.component_config
    ADD CONSTRAINT fk_component_config FOREIGN KEY (component_id) REFERENCES public.component(id);


--
-- Name: component fk_component_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.component
    ADD CONSTRAINT fk_component_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: realm_default_groups fk_def_groups_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_default_groups
    ADD CONSTRAINT fk_def_groups_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: user_federation_mapper_config fk_fedmapper_cfg; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_mapper_config
    ADD CONSTRAINT fk_fedmapper_cfg FOREIGN KEY (user_federation_mapper_id) REFERENCES public.user_federation_mapper(id);


--
-- Name: user_federation_mapper fk_fedmapperpm_fedprv; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_mapper
    ADD CONSTRAINT fk_fedmapperpm_fedprv FOREIGN KEY (federation_provider_id) REFERENCES public.user_federation_provider(id);


--
-- Name: user_federation_mapper fk_fedmapperpm_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_mapper
    ADD CONSTRAINT fk_fedmapperpm_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: associated_policy fk_frsr5s213xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.associated_policy
    ADD CONSTRAINT fk_frsr5s213xcx4wnkog82ssrfy FOREIGN KEY (associated_policy_id) REFERENCES public.resource_server_policy(id);


--
-- Name: scope_policy fk_frsrasp13xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scope_policy
    ADD CONSTRAINT fk_frsrasp13xcx4wnkog82ssrfy FOREIGN KEY (policy_id) REFERENCES public.resource_server_policy(id);


--
-- Name: resource_server_perm_ticket fk_frsrho213xcx4wnkog82sspmt; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_perm_ticket
    ADD CONSTRAINT fk_frsrho213xcx4wnkog82sspmt FOREIGN KEY (resource_server_id) REFERENCES public.resource_server(id);


--
-- Name: resource_server_resource fk_frsrho213xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_resource
    ADD CONSTRAINT fk_frsrho213xcx4wnkog82ssrfy FOREIGN KEY (resource_server_id) REFERENCES public.resource_server(id);


--
-- Name: resource_server_perm_ticket fk_frsrho213xcx4wnkog83sspmt; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_perm_ticket
    ADD CONSTRAINT fk_frsrho213xcx4wnkog83sspmt FOREIGN KEY (resource_id) REFERENCES public.resource_server_resource(id);


--
-- Name: resource_server_perm_ticket fk_frsrho213xcx4wnkog84sspmt; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_perm_ticket
    ADD CONSTRAINT fk_frsrho213xcx4wnkog84sspmt FOREIGN KEY (scope_id) REFERENCES public.resource_server_scope(id);


--
-- Name: associated_policy fk_frsrpas14xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.associated_policy
    ADD CONSTRAINT fk_frsrpas14xcx4wnkog82ssrfy FOREIGN KEY (policy_id) REFERENCES public.resource_server_policy(id);


--
-- Name: scope_policy fk_frsrpass3xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scope_policy
    ADD CONSTRAINT fk_frsrpass3xcx4wnkog82ssrfy FOREIGN KEY (scope_id) REFERENCES public.resource_server_scope(id);


--
-- Name: resource_server_perm_ticket fk_frsrpo2128cx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_perm_ticket
    ADD CONSTRAINT fk_frsrpo2128cx4wnkog82ssrfy FOREIGN KEY (policy_id) REFERENCES public.resource_server_policy(id);


--
-- Name: resource_server_policy fk_frsrpo213xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_policy
    ADD CONSTRAINT fk_frsrpo213xcx4wnkog82ssrfy FOREIGN KEY (resource_server_id) REFERENCES public.resource_server(id);


--
-- Name: resource_scope fk_frsrpos13xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_scope
    ADD CONSTRAINT fk_frsrpos13xcx4wnkog82ssrfy FOREIGN KEY (resource_id) REFERENCES public.resource_server_resource(id);


--
-- Name: resource_policy fk_frsrpos53xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_policy
    ADD CONSTRAINT fk_frsrpos53xcx4wnkog82ssrfy FOREIGN KEY (resource_id) REFERENCES public.resource_server_resource(id);


--
-- Name: resource_policy fk_frsrpp213xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_policy
    ADD CONSTRAINT fk_frsrpp213xcx4wnkog82ssrfy FOREIGN KEY (policy_id) REFERENCES public.resource_server_policy(id);


--
-- Name: resource_scope fk_frsrps213xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_scope
    ADD CONSTRAINT fk_frsrps213xcx4wnkog82ssrfy FOREIGN KEY (scope_id) REFERENCES public.resource_server_scope(id);


--
-- Name: resource_server_scope fk_frsrso213xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_server_scope
    ADD CONSTRAINT fk_frsrso213xcx4wnkog82ssrfy FOREIGN KEY (resource_server_id) REFERENCES public.resource_server(id);


--
-- Name: composite_role fk_gr7thllb9lu8q4vqa4524jjy8; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.composite_role
    ADD CONSTRAINT fk_gr7thllb9lu8q4vqa4524jjy8 FOREIGN KEY (child_role) REFERENCES public.keycloak_role(id);


--
-- Name: user_consent_client_scope fk_grntcsnt_clsc_usc; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_consent_client_scope
    ADD CONSTRAINT fk_grntcsnt_clsc_usc FOREIGN KEY (user_consent_id) REFERENCES public.user_consent(id);


--
-- Name: user_consent fk_grntcsnt_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_consent
    ADD CONSTRAINT fk_grntcsnt_user FOREIGN KEY (user_id) REFERENCES public.user_entity(id);


--
-- Name: group_attribute fk_group_attribute_group; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_attribute
    ADD CONSTRAINT fk_group_attribute_group FOREIGN KEY (group_id) REFERENCES public.keycloak_group(id);


--
-- Name: group_role_mapping fk_group_role_group; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_role_mapping
    ADD CONSTRAINT fk_group_role_group FOREIGN KEY (group_id) REFERENCES public.keycloak_group(id);


--
-- Name: realm_enabled_event_types fk_h846o4h0w8epx5nwedrf5y69j; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_enabled_event_types
    ADD CONSTRAINT fk_h846o4h0w8epx5nwedrf5y69j FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: realm_events_listeners fk_h846o4h0w8epx5nxev9f5y69j; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_events_listeners
    ADD CONSTRAINT fk_h846o4h0w8epx5nxev9f5y69j FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: identity_provider_mapper fk_idpm_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_provider_mapper
    ADD CONSTRAINT fk_idpm_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: idp_mapper_config fk_idpmconfig; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_mapper_config
    ADD CONSTRAINT fk_idpmconfig FOREIGN KEY (idp_mapper_id) REFERENCES public.identity_provider_mapper(id);


--
-- Name: web_origins fk_lojpho213xcx4wnkog82ssrfy; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.web_origins
    ADD CONSTRAINT fk_lojpho213xcx4wnkog82ssrfy FOREIGN KEY (client_id) REFERENCES public.client(id);


--
-- Name: org_invitation fk_org_invitation_org; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.org_invitation
    ADD CONSTRAINT fk_org_invitation_org FOREIGN KEY (organization_id) REFERENCES public.org(id) ON DELETE CASCADE;


--
-- Name: scope_mapping fk_ouse064plmlr732lxjcn1q5f1; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scope_mapping
    ADD CONSTRAINT fk_ouse064plmlr732lxjcn1q5f1 FOREIGN KEY (client_id) REFERENCES public.client(id);


--
-- Name: protocol_mapper fk_pcm_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.protocol_mapper
    ADD CONSTRAINT fk_pcm_realm FOREIGN KEY (client_id) REFERENCES public.client(id);


--
-- Name: credential fk_pfyr0glasqyl0dei3kl69r6v0; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.credential
    ADD CONSTRAINT fk_pfyr0glasqyl0dei3kl69r6v0 FOREIGN KEY (user_id) REFERENCES public.user_entity(id);


--
-- Name: protocol_mapper_config fk_pmconfig; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.protocol_mapper_config
    ADD CONSTRAINT fk_pmconfig FOREIGN KEY (protocol_mapper_id) REFERENCES public.protocol_mapper(id);


--
-- Name: default_client_scope fk_r_def_cli_scope_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.default_client_scope
    ADD CONSTRAINT fk_r_def_cli_scope_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: required_action_provider fk_req_act_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.required_action_provider
    ADD CONSTRAINT fk_req_act_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: resource_uris fk_resource_server_uris; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.resource_uris
    ADD CONSTRAINT fk_resource_server_uris FOREIGN KEY (resource_id) REFERENCES public.resource_server_resource(id);


--
-- Name: role_attribute fk_role_attribute_id; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.role_attribute
    ADD CONSTRAINT fk_role_attribute_id FOREIGN KEY (role_id) REFERENCES public.keycloak_role(id);


--
-- Name: realm_supported_locales fk_supported_locales_realm; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.realm_supported_locales
    ADD CONSTRAINT fk_supported_locales_realm FOREIGN KEY (realm_id) REFERENCES public.realm(id);


--
-- Name: user_federation_config fk_t13hpu1j94r2ebpekr39x5eu5; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_config
    ADD CONSTRAINT fk_t13hpu1j94r2ebpekr39x5eu5 FOREIGN KEY (user_federation_provider_id) REFERENCES public.user_federation_provider(id);


--
-- Name: user_group_membership fk_user_group_user; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_group_membership
    ADD CONSTRAINT fk_user_group_user FOREIGN KEY (user_id) REFERENCES public.user_entity(id);


--
-- Name: policy_config fkdc34197cf864c4e43; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.policy_config
    ADD CONSTRAINT fkdc34197cf864c4e43 FOREIGN KEY (policy_id) REFERENCES public.resource_server_policy(id);


--
-- Name: identity_provider_config fkdc4897cf864c4e43; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_provider_config
    ADD CONSTRAINT fkdc4897cf864c4e43 FOREIGN KEY (identity_provider_id) REFERENCES public.identity_provider(internal_id);


--
-- PostgreSQL database dump complete
--


