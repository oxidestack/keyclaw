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
    store_token boolean DEFAULT false NOT NULL,
    authenticate_by_default boolean DEFAULT false NOT NULL,
    realm_id character varying(36),
    add_token_role boolean DEFAULT true NOT NULL,
    trust_email boolean DEFAULT false NOT NULL,
    first_broker_login_flow_id character varying(36),
    post_broker_login_flow_id character varying(36),
    provider_display_name character varying(255),
    link_only boolean DEFAULT false NOT NULL,
    organization_id character varying(255),
    hide_on_login boolean DEFAULT false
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
    type integer DEFAULT 0 NOT NULL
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
    version integer DEFAULT 0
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
4dc3fd33-eefb-4204-9ff7-67ba0d7be932	\N	auth-cookie	900c320a-bfa0-4145-97d4-dd356d429c92	f323ae7f-0615-4c2d-866c-a2c829d9b0b3	2	10	f	\N	\N
4d9deb11-2c31-4161-81bb-5f81f9dbbc53	\N	auth-spnego	900c320a-bfa0-4145-97d4-dd356d429c92	f323ae7f-0615-4c2d-866c-a2c829d9b0b3	3	20	f	\N	\N
8ab37d67-e9c3-41ef-8571-dff35e557298	\N	identity-provider-redirector	900c320a-bfa0-4145-97d4-dd356d429c92	f323ae7f-0615-4c2d-866c-a2c829d9b0b3	2	25	f	\N	\N
978a7637-71eb-4faf-98a6-8ace54fd462a	\N	\N	900c320a-bfa0-4145-97d4-dd356d429c92	f323ae7f-0615-4c2d-866c-a2c829d9b0b3	2	30	t	97324133-74d8-4395-b6a0-d25c8afe6671	\N
233ebafe-4e4b-4577-8de6-f68a93a75495	\N	auth-username-password-form	900c320a-bfa0-4145-97d4-dd356d429c92	97324133-74d8-4395-b6a0-d25c8afe6671	0	10	f	\N	\N
a8363ae7-1479-466a-bb3a-366fdb1b4aab	\N	\N	900c320a-bfa0-4145-97d4-dd356d429c92	97324133-74d8-4395-b6a0-d25c8afe6671	1	20	t	0eded733-2deb-4302-be4a-b7dcecccab9d	\N
3fdc6aa8-f301-4483-9a2c-a92daca6d991	\N	conditional-user-configured	900c320a-bfa0-4145-97d4-dd356d429c92	0eded733-2deb-4302-be4a-b7dcecccab9d	0	10	f	\N	\N
2de846fb-af0d-4c1e-9a85-e67e3ca25284	\N	auth-otp-form	900c320a-bfa0-4145-97d4-dd356d429c92	0eded733-2deb-4302-be4a-b7dcecccab9d	0	20	f	\N	\N
153f322f-d17f-4672-9aaa-c7c76f08a49a	\N	direct-grant-validate-username	900c320a-bfa0-4145-97d4-dd356d429c92	ca28c2aa-ec9e-4189-9a05-92ff9efa4c6e	0	10	f	\N	\N
258604f7-6202-4eb5-a238-54b862abfdf3	\N	direct-grant-validate-password	900c320a-bfa0-4145-97d4-dd356d429c92	ca28c2aa-ec9e-4189-9a05-92ff9efa4c6e	0	20	f	\N	\N
a0c2b04f-3e71-484c-857a-5d21fe22d0b8	\N	\N	900c320a-bfa0-4145-97d4-dd356d429c92	ca28c2aa-ec9e-4189-9a05-92ff9efa4c6e	1	30	t	f782132c-2cd4-4506-ab72-5ccb5a13d30d	\N
9162a404-f71a-4caa-bfd3-a5a5ae7b3dfa	\N	conditional-user-configured	900c320a-bfa0-4145-97d4-dd356d429c92	f782132c-2cd4-4506-ab72-5ccb5a13d30d	0	10	f	\N	\N
91c3ce28-f114-4ff5-89f7-a7f166ccca70	\N	direct-grant-validate-otp	900c320a-bfa0-4145-97d4-dd356d429c92	f782132c-2cd4-4506-ab72-5ccb5a13d30d	0	20	f	\N	\N
39ee88dc-db3f-48b3-bb39-22f8a2478dda	\N	registration-page-form	900c320a-bfa0-4145-97d4-dd356d429c92	131b5735-a18a-47b3-8ed3-5514e795fb8f	0	10	t	8d012805-66b0-4fd4-a58c-017db34ebe1b	\N
91d62c72-07c3-4e08-856e-ab6a0cedc207	\N	registration-user-creation	900c320a-bfa0-4145-97d4-dd356d429c92	8d012805-66b0-4fd4-a58c-017db34ebe1b	0	20	f	\N	\N
dd34578a-23d2-4169-bb02-e0597c7df848	\N	registration-password-action	900c320a-bfa0-4145-97d4-dd356d429c92	8d012805-66b0-4fd4-a58c-017db34ebe1b	0	50	f	\N	\N
ca7e7b8e-65e3-4e65-853c-5a3029566799	\N	registration-recaptcha-action	900c320a-bfa0-4145-97d4-dd356d429c92	8d012805-66b0-4fd4-a58c-017db34ebe1b	3	60	f	\N	\N
91d23eb2-483d-4be3-978f-99566a5d4407	\N	registration-terms-and-conditions	900c320a-bfa0-4145-97d4-dd356d429c92	8d012805-66b0-4fd4-a58c-017db34ebe1b	3	70	f	\N	\N
5943b117-a4f3-4926-932c-e2d77a7c3555	\N	reset-credentials-choose-user	900c320a-bfa0-4145-97d4-dd356d429c92	37ab3f8e-f287-49d7-b354-e31ff6461878	0	10	f	\N	\N
bdc8bc6f-5ac2-4121-8bda-306f05755758	\N	reset-credential-email	900c320a-bfa0-4145-97d4-dd356d429c92	37ab3f8e-f287-49d7-b354-e31ff6461878	0	20	f	\N	\N
2d28c11e-3331-4526-b8fd-ddecaf93a1de	\N	reset-password	900c320a-bfa0-4145-97d4-dd356d429c92	37ab3f8e-f287-49d7-b354-e31ff6461878	0	30	f	\N	\N
1f61dbef-1b03-4efe-81b6-ee59933e6a5b	\N	\N	900c320a-bfa0-4145-97d4-dd356d429c92	37ab3f8e-f287-49d7-b354-e31ff6461878	1	40	t	beccaf0c-aa91-40ed-ae02-48c065150283	\N
dede37a5-5a50-403d-a068-587f78759153	\N	conditional-user-configured	900c320a-bfa0-4145-97d4-dd356d429c92	beccaf0c-aa91-40ed-ae02-48c065150283	0	10	f	\N	\N
c98eded0-a84a-41c8-80a7-9a7e223a120b	\N	reset-otp	900c320a-bfa0-4145-97d4-dd356d429c92	beccaf0c-aa91-40ed-ae02-48c065150283	0	20	f	\N	\N
ef69557e-bfdd-4ed4-bd13-7b9ecedd75d1	\N	client-secret	900c320a-bfa0-4145-97d4-dd356d429c92	e7fe3a0a-5f78-4dae-a218-69c620cdb7d8	2	10	f	\N	\N
ec89fa89-4efc-4be2-bc4e-61c10ff471ce	\N	client-jwt	900c320a-bfa0-4145-97d4-dd356d429c92	e7fe3a0a-5f78-4dae-a218-69c620cdb7d8	2	20	f	\N	\N
54db80f2-5bc5-4fe8-8a4f-378383ecf9d5	\N	client-secret-jwt	900c320a-bfa0-4145-97d4-dd356d429c92	e7fe3a0a-5f78-4dae-a218-69c620cdb7d8	2	30	f	\N	\N
a79d77e4-f69b-42ed-817a-a8dc823f46ea	\N	client-x509	900c320a-bfa0-4145-97d4-dd356d429c92	e7fe3a0a-5f78-4dae-a218-69c620cdb7d8	2	40	f	\N	\N
e2dc620b-2054-4e8e-bb1a-9946b4affef8	\N	idp-review-profile	900c320a-bfa0-4145-97d4-dd356d429c92	01165d4f-dc1a-466c-b77a-406a7fc8a94f	0	10	f	\N	0acb55ba-26a6-4626-97c4-9f539ac26f46
bd1689fd-fa84-462d-9124-cb92a5964b37	\N	\N	900c320a-bfa0-4145-97d4-dd356d429c92	01165d4f-dc1a-466c-b77a-406a7fc8a94f	0	20	t	5a42dbd3-2442-4c56-97df-8b9aca96812d	\N
8b38640d-423b-4167-b526-57d1e3181800	\N	idp-create-user-if-unique	900c320a-bfa0-4145-97d4-dd356d429c92	5a42dbd3-2442-4c56-97df-8b9aca96812d	2	10	f	\N	c46e5234-fef6-491a-a2c8-95ee13d99304
9cd7a5ce-2924-4852-bfe9-d5a65c44262f	\N	\N	900c320a-bfa0-4145-97d4-dd356d429c92	5a42dbd3-2442-4c56-97df-8b9aca96812d	2	20	t	8fd88139-f8ac-4e88-9376-03c2a987c35f	\N
90bff00d-e715-4047-bd4d-19f0a9b8443e	\N	idp-confirm-link	900c320a-bfa0-4145-97d4-dd356d429c92	8fd88139-f8ac-4e88-9376-03c2a987c35f	0	10	f	\N	\N
e5c3fb51-8e16-45ac-9955-a9c4bd7053b4	\N	\N	900c320a-bfa0-4145-97d4-dd356d429c92	8fd88139-f8ac-4e88-9376-03c2a987c35f	0	20	t	2eba9777-c904-43e7-a1d1-3800fdb081db	\N
8046cd84-367c-457e-ac6c-3d712b22a3c3	\N	idp-email-verification	900c320a-bfa0-4145-97d4-dd356d429c92	2eba9777-c904-43e7-a1d1-3800fdb081db	2	10	f	\N	\N
2834ddda-8a68-42c8-a736-b9025c2c5cc0	\N	\N	900c320a-bfa0-4145-97d4-dd356d429c92	2eba9777-c904-43e7-a1d1-3800fdb081db	2	20	t	4a61ca32-60a5-4351-97ff-2f58c60f48a1	\N
31294dfe-94b3-4d7f-9cc0-42bf29f2b1fb	\N	idp-username-password-form	900c320a-bfa0-4145-97d4-dd356d429c92	4a61ca32-60a5-4351-97ff-2f58c60f48a1	0	10	f	\N	\N
f60ffa52-5f30-42e6-b27c-c6d789b310a1	\N	\N	900c320a-bfa0-4145-97d4-dd356d429c92	4a61ca32-60a5-4351-97ff-2f58c60f48a1	1	20	t	b309143d-ce33-4ca1-bafb-32d68496be2b	\N
51f9db69-a042-4ab9-b094-1e199243cd81	\N	conditional-user-configured	900c320a-bfa0-4145-97d4-dd356d429c92	b309143d-ce33-4ca1-bafb-32d68496be2b	0	10	f	\N	\N
da757b78-5abd-43bd-a140-c921fc0fb4de	\N	auth-otp-form	900c320a-bfa0-4145-97d4-dd356d429c92	b309143d-ce33-4ca1-bafb-32d68496be2b	0	20	f	\N	\N
73882d75-dbde-458e-9836-b632599066be	\N	http-basic-authenticator	900c320a-bfa0-4145-97d4-dd356d429c92	d4b4039f-d929-4af1-a549-0bda16842e7c	0	10	f	\N	\N
7fd829bc-722f-47e0-aec0-4f092353e835	\N	docker-http-basic-authenticator	900c320a-bfa0-4145-97d4-dd356d429c92	bfa379e0-c486-4272-a0a1-b6de48d6e469	0	10	f	\N	\N
\.


--
-- Data for Name: authentication_flow; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_flow (id, alias, description, realm_id, provider_id, top_level, built_in) FROM stdin;
f323ae7f-0615-4c2d-866c-a2c829d9b0b3	browser	Browser based authentication	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	t	t
97324133-74d8-4395-b6a0-d25c8afe6671	forms	Username, password, otp and other auth forms.	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	f	t
0eded733-2deb-4302-be4a-b7dcecccab9d	Browser - Conditional OTP	Flow to determine if the OTP is required for the authentication	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	f	t
ca28c2aa-ec9e-4189-9a05-92ff9efa4c6e	direct grant	OpenID Connect Resource Owner Grant	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	t	t
f782132c-2cd4-4506-ab72-5ccb5a13d30d	Direct Grant - Conditional OTP	Flow to determine if the OTP is required for the authentication	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	f	t
131b5735-a18a-47b3-8ed3-5514e795fb8f	registration	Registration flow	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	t	t
8d012805-66b0-4fd4-a58c-017db34ebe1b	registration form	Registration form	900c320a-bfa0-4145-97d4-dd356d429c92	form-flow	f	t
37ab3f8e-f287-49d7-b354-e31ff6461878	reset credentials	Reset credentials for a user if they forgot their password or something	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	t	t
beccaf0c-aa91-40ed-ae02-48c065150283	Reset - Conditional OTP	Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	f	t
e7fe3a0a-5f78-4dae-a218-69c620cdb7d8	clients	Base authentication for clients	900c320a-bfa0-4145-97d4-dd356d429c92	client-flow	t	t
01165d4f-dc1a-466c-b77a-406a7fc8a94f	first broker login	Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	t	t
5a42dbd3-2442-4c56-97df-8b9aca96812d	User creation or linking	Flow for the existing/non-existing user alternatives	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	f	t
8fd88139-f8ac-4e88-9376-03c2a987c35f	Handle Existing Account	Handle what to do if there is existing account with same email/username like authenticated identity provider	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	f	t
2eba9777-c904-43e7-a1d1-3800fdb081db	Account verification options	Method with which to verity the existing account	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	f	t
4a61ca32-60a5-4351-97ff-2f58c60f48a1	Verify Existing Account by Re-authentication	Reauthentication of existing account	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	f	t
b309143d-ce33-4ca1-bafb-32d68496be2b	First broker login - Conditional OTP	Flow to determine if the OTP is required for the authentication	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	f	t
d4b4039f-d929-4af1-a549-0bda16842e7c	saml ecp	SAML ECP Profile Authentication Flow	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	t	t
bfa379e0-c486-4272-a0a1-b6de48d6e469	docker auth	Used by Docker clients to authenticate against the IDP	900c320a-bfa0-4145-97d4-dd356d429c92	basic-flow	t	t
\.


--
-- Data for Name: authenticator_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config (id, alias, realm_id) FROM stdin;
0acb55ba-26a6-4626-97c4-9f539ac26f46	review profile config	900c320a-bfa0-4145-97d4-dd356d429c92
c46e5234-fef6-491a-a2c8-95ee13d99304	create unique user config	900c320a-bfa0-4145-97d4-dd356d429c92
\.


--
-- Data for Name: authenticator_config_entry; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config_entry (authenticator_id, value, name) FROM stdin;
0acb55ba-26a6-4626-97c4-9f539ac26f46	missing	update.profile.on.first.login
c46e5234-fef6-491a-a2c8-95ee13d99304	false	require.password.update.after.registration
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
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	f	master-realm	0	f	\N	\N	t	\N	f	900c320a-bfa0-4145-97d4-dd356d429c92	\N	0	f	f	master Realm	f	client-secret	\N	\N	\N	t	f	f	f
2395ecd3-08ff-4e26-b808-7b487bd6853d	t	f	account	0	t	\N	/realms/master/account/	f	\N	f	900c320a-bfa0-4145-97d4-dd356d429c92	openid-connect	0	f	f	${client_account}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	t	f	account-console	0	t	\N	/realms/master/account/	f	\N	f	900c320a-bfa0-4145-97d4-dd356d429c92	openid-connect	0	f	f	${client_account-console}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
dd08cd13-3b14-49e0-a858-7224d8e87f35	t	f	broker	0	f	\N	\N	t	\N	f	900c320a-bfa0-4145-97d4-dd356d429c92	openid-connect	0	f	f	${client_broker}	f	client-secret	\N	\N	\N	t	f	f	f
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	t	t	security-admin-console	0	t	\N	/admin/master/console/	f	\N	f	900c320a-bfa0-4145-97d4-dd356d429c92	openid-connect	0	f	f	${client_security-admin-console}	f	client-secret	${authAdminUrl}	\N	\N	t	f	f	f
44af2d10-51ee-44b2-a8d2-680326bf3807	t	t	admin-cli	0	t	\N	\N	f	\N	f	900c320a-bfa0-4145-97d4-dd356d429c92	openid-connect	0	f	f	${client_admin-cli}	f	client-secret	\N	\N	\N	f	f	t	f
\.


--
-- Data for Name: client_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_attributes (client_id, name, value) FROM stdin;
2395ecd3-08ff-4e26-b808-7b487bd6853d	post.logout.redirect.uris	+
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	post.logout.redirect.uris	+
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	pkce.code.challenge.method	S256
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	post.logout.redirect.uris	+
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	pkce.code.challenge.method	S256
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	client.use.lightweight.access.token.enabled	true
44af2d10-51ee-44b2-a8d2-680326bf3807	client.use.lightweight.access.token.enabled	true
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
e5c7af8b-18a6-45b9-a419-c3260f5c1843	offline_access	900c320a-bfa0-4145-97d4-dd356d429c92	OpenID Connect built-in scope: offline_access	openid-connect
6f5f9d2b-b53c-4e42-920f-e730438179af	role_list	900c320a-bfa0-4145-97d4-dd356d429c92	SAML role list	saml
b28a7fd8-afdc-4ee1-970a-321f7c1299ba	saml_organization	900c320a-bfa0-4145-97d4-dd356d429c92	Organization Membership	saml
9a3bd898-856c-4ee6-9b92-9433e80a244b	profile	900c320a-bfa0-4145-97d4-dd356d429c92	OpenID Connect built-in scope: profile	openid-connect
8a0529c9-b508-401d-a3fc-66e24318cd99	email	900c320a-bfa0-4145-97d4-dd356d429c92	OpenID Connect built-in scope: email	openid-connect
c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	address	900c320a-bfa0-4145-97d4-dd356d429c92	OpenID Connect built-in scope: address	openid-connect
e242916d-18b4-442a-9616-a961fc11a1b1	phone	900c320a-bfa0-4145-97d4-dd356d429c92	OpenID Connect built-in scope: phone	openid-connect
62062b06-27b5-4a16-9b07-7e369174379c	roles	900c320a-bfa0-4145-97d4-dd356d429c92	OpenID Connect scope for add user roles to the access token	openid-connect
4788f21e-2579-4dd5-8a94-352afa1346d8	web-origins	900c320a-bfa0-4145-97d4-dd356d429c92	OpenID Connect scope for add allowed web origins to the access token	openid-connect
22c4af6e-c89e-4ad2-a4fe-a908febb5da5	microprofile-jwt	900c320a-bfa0-4145-97d4-dd356d429c92	Microprofile - JWT built-in scope	openid-connect
6de2c337-99ab-4046-8355-b9dfb746569a	acr	900c320a-bfa0-4145-97d4-dd356d429c92	OpenID Connect scope for add acr (authentication context class reference) to the token	openid-connect
2384bad4-4543-4568-a584-9e3dcf09fa6f	basic	900c320a-bfa0-4145-97d4-dd356d429c92	OpenID Connect scope for add all basic claims to the token	openid-connect
d28c7ce3-8cfc-4a6c-814a-fffbf15729a9	service_account	900c320a-bfa0-4145-97d4-dd356d429c92	Specific scope for a client enabled for service accounts	openid-connect
ac2d2aad-143d-411a-9a72-57aa596ecdb8	organization	900c320a-bfa0-4145-97d4-dd356d429c92	Additional claims about the organization a subject belongs to	openid-connect
\.


--
-- Data for Name: client_scope_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_attributes (scope_id, value, name) FROM stdin;
e5c7af8b-18a6-45b9-a419-c3260f5c1843	true	display.on.consent.screen
e5c7af8b-18a6-45b9-a419-c3260f5c1843	${offlineAccessScopeConsentText}	consent.screen.text
6f5f9d2b-b53c-4e42-920f-e730438179af	true	display.on.consent.screen
6f5f9d2b-b53c-4e42-920f-e730438179af	${samlRoleListScopeConsentText}	consent.screen.text
b28a7fd8-afdc-4ee1-970a-321f7c1299ba	false	display.on.consent.screen
9a3bd898-856c-4ee6-9b92-9433e80a244b	true	display.on.consent.screen
9a3bd898-856c-4ee6-9b92-9433e80a244b	${profileScopeConsentText}	consent.screen.text
9a3bd898-856c-4ee6-9b92-9433e80a244b	true	include.in.token.scope
8a0529c9-b508-401d-a3fc-66e24318cd99	true	display.on.consent.screen
8a0529c9-b508-401d-a3fc-66e24318cd99	${emailScopeConsentText}	consent.screen.text
8a0529c9-b508-401d-a3fc-66e24318cd99	true	include.in.token.scope
c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	true	display.on.consent.screen
c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	${addressScopeConsentText}	consent.screen.text
c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	true	include.in.token.scope
e242916d-18b4-442a-9616-a961fc11a1b1	true	display.on.consent.screen
e242916d-18b4-442a-9616-a961fc11a1b1	${phoneScopeConsentText}	consent.screen.text
e242916d-18b4-442a-9616-a961fc11a1b1	true	include.in.token.scope
62062b06-27b5-4a16-9b07-7e369174379c	true	display.on.consent.screen
62062b06-27b5-4a16-9b07-7e369174379c	${rolesScopeConsentText}	consent.screen.text
62062b06-27b5-4a16-9b07-7e369174379c	false	include.in.token.scope
4788f21e-2579-4dd5-8a94-352afa1346d8	false	display.on.consent.screen
4788f21e-2579-4dd5-8a94-352afa1346d8		consent.screen.text
4788f21e-2579-4dd5-8a94-352afa1346d8	false	include.in.token.scope
22c4af6e-c89e-4ad2-a4fe-a908febb5da5	false	display.on.consent.screen
22c4af6e-c89e-4ad2-a4fe-a908febb5da5	true	include.in.token.scope
6de2c337-99ab-4046-8355-b9dfb746569a	false	display.on.consent.screen
6de2c337-99ab-4046-8355-b9dfb746569a	false	include.in.token.scope
2384bad4-4543-4568-a584-9e3dcf09fa6f	false	display.on.consent.screen
2384bad4-4543-4568-a584-9e3dcf09fa6f	false	include.in.token.scope
d28c7ce3-8cfc-4a6c-814a-fffbf15729a9	false	display.on.consent.screen
d28c7ce3-8cfc-4a6c-814a-fffbf15729a9	false	include.in.token.scope
ac2d2aad-143d-411a-9a72-57aa596ecdb8	true	display.on.consent.screen
ac2d2aad-143d-411a-9a72-57aa596ecdb8	${organizationScopeConsentText}	consent.screen.text
ac2d2aad-143d-411a-9a72-57aa596ecdb8	true	include.in.token.scope
\.


--
-- Data for Name: client_scope_client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_client (client_id, scope_id, default_scope) FROM stdin;
2395ecd3-08ff-4e26-b808-7b487bd6853d	62062b06-27b5-4a16-9b07-7e369174379c	t
2395ecd3-08ff-4e26-b808-7b487bd6853d	6de2c337-99ab-4046-8355-b9dfb746569a	t
2395ecd3-08ff-4e26-b808-7b487bd6853d	9a3bd898-856c-4ee6-9b92-9433e80a244b	t
2395ecd3-08ff-4e26-b808-7b487bd6853d	4788f21e-2579-4dd5-8a94-352afa1346d8	t
2395ecd3-08ff-4e26-b808-7b487bd6853d	8a0529c9-b508-401d-a3fc-66e24318cd99	t
2395ecd3-08ff-4e26-b808-7b487bd6853d	2384bad4-4543-4568-a584-9e3dcf09fa6f	t
2395ecd3-08ff-4e26-b808-7b487bd6853d	e242916d-18b4-442a-9616-a961fc11a1b1	f
2395ecd3-08ff-4e26-b808-7b487bd6853d	e5c7af8b-18a6-45b9-a419-c3260f5c1843	f
2395ecd3-08ff-4e26-b808-7b487bd6853d	c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	f
2395ecd3-08ff-4e26-b808-7b487bd6853d	ac2d2aad-143d-411a-9a72-57aa596ecdb8	f
2395ecd3-08ff-4e26-b808-7b487bd6853d	22c4af6e-c89e-4ad2-a4fe-a908febb5da5	f
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	62062b06-27b5-4a16-9b07-7e369174379c	t
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	6de2c337-99ab-4046-8355-b9dfb746569a	t
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	9a3bd898-856c-4ee6-9b92-9433e80a244b	t
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	4788f21e-2579-4dd5-8a94-352afa1346d8	t
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	8a0529c9-b508-401d-a3fc-66e24318cd99	t
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	2384bad4-4543-4568-a584-9e3dcf09fa6f	t
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	e242916d-18b4-442a-9616-a961fc11a1b1	f
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	e5c7af8b-18a6-45b9-a419-c3260f5c1843	f
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	f
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	ac2d2aad-143d-411a-9a72-57aa596ecdb8	f
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	22c4af6e-c89e-4ad2-a4fe-a908febb5da5	f
44af2d10-51ee-44b2-a8d2-680326bf3807	62062b06-27b5-4a16-9b07-7e369174379c	t
44af2d10-51ee-44b2-a8d2-680326bf3807	6de2c337-99ab-4046-8355-b9dfb746569a	t
44af2d10-51ee-44b2-a8d2-680326bf3807	9a3bd898-856c-4ee6-9b92-9433e80a244b	t
44af2d10-51ee-44b2-a8d2-680326bf3807	4788f21e-2579-4dd5-8a94-352afa1346d8	t
44af2d10-51ee-44b2-a8d2-680326bf3807	8a0529c9-b508-401d-a3fc-66e24318cd99	t
44af2d10-51ee-44b2-a8d2-680326bf3807	2384bad4-4543-4568-a584-9e3dcf09fa6f	t
44af2d10-51ee-44b2-a8d2-680326bf3807	e242916d-18b4-442a-9616-a961fc11a1b1	f
44af2d10-51ee-44b2-a8d2-680326bf3807	e5c7af8b-18a6-45b9-a419-c3260f5c1843	f
44af2d10-51ee-44b2-a8d2-680326bf3807	c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	f
44af2d10-51ee-44b2-a8d2-680326bf3807	ac2d2aad-143d-411a-9a72-57aa596ecdb8	f
44af2d10-51ee-44b2-a8d2-680326bf3807	22c4af6e-c89e-4ad2-a4fe-a908febb5da5	f
dd08cd13-3b14-49e0-a858-7224d8e87f35	62062b06-27b5-4a16-9b07-7e369174379c	t
dd08cd13-3b14-49e0-a858-7224d8e87f35	6de2c337-99ab-4046-8355-b9dfb746569a	t
dd08cd13-3b14-49e0-a858-7224d8e87f35	9a3bd898-856c-4ee6-9b92-9433e80a244b	t
dd08cd13-3b14-49e0-a858-7224d8e87f35	4788f21e-2579-4dd5-8a94-352afa1346d8	t
dd08cd13-3b14-49e0-a858-7224d8e87f35	8a0529c9-b508-401d-a3fc-66e24318cd99	t
dd08cd13-3b14-49e0-a858-7224d8e87f35	2384bad4-4543-4568-a584-9e3dcf09fa6f	t
dd08cd13-3b14-49e0-a858-7224d8e87f35	e242916d-18b4-442a-9616-a961fc11a1b1	f
dd08cd13-3b14-49e0-a858-7224d8e87f35	e5c7af8b-18a6-45b9-a419-c3260f5c1843	f
dd08cd13-3b14-49e0-a858-7224d8e87f35	c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	f
dd08cd13-3b14-49e0-a858-7224d8e87f35	ac2d2aad-143d-411a-9a72-57aa596ecdb8	f
dd08cd13-3b14-49e0-a858-7224d8e87f35	22c4af6e-c89e-4ad2-a4fe-a908febb5da5	f
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	62062b06-27b5-4a16-9b07-7e369174379c	t
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	6de2c337-99ab-4046-8355-b9dfb746569a	t
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	9a3bd898-856c-4ee6-9b92-9433e80a244b	t
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	4788f21e-2579-4dd5-8a94-352afa1346d8	t
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	8a0529c9-b508-401d-a3fc-66e24318cd99	t
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	2384bad4-4543-4568-a584-9e3dcf09fa6f	t
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	e242916d-18b4-442a-9616-a961fc11a1b1	f
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	e5c7af8b-18a6-45b9-a419-c3260f5c1843	f
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	f
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	ac2d2aad-143d-411a-9a72-57aa596ecdb8	f
478e9b98-ea67-43cd-a98b-e44fb43a1f5d	22c4af6e-c89e-4ad2-a4fe-a908febb5da5	f
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	62062b06-27b5-4a16-9b07-7e369174379c	t
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	6de2c337-99ab-4046-8355-b9dfb746569a	t
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	9a3bd898-856c-4ee6-9b92-9433e80a244b	t
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	4788f21e-2579-4dd5-8a94-352afa1346d8	t
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	8a0529c9-b508-401d-a3fc-66e24318cd99	t
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	2384bad4-4543-4568-a584-9e3dcf09fa6f	t
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	e242916d-18b4-442a-9616-a961fc11a1b1	f
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	e5c7af8b-18a6-45b9-a419-c3260f5c1843	f
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	f
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	ac2d2aad-143d-411a-9a72-57aa596ecdb8	f
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	22c4af6e-c89e-4ad2-a4fe-a908febb5da5	f
\.


--
-- Data for Name: client_scope_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_role_mapping (scope_id, role_id) FROM stdin;
e5c7af8b-18a6-45b9-a419-c3260f5c1843	7964258b-9ab9-4b17-80ef-73a92e16577b
\.


--
-- Data for Name: component; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component (id, name, parent_id, provider_id, provider_type, realm_id, sub_type) FROM stdin;
ebbcfbde-6e03-454f-b826-5b5fe00487cf	Trusted Hosts	900c320a-bfa0-4145-97d4-dd356d429c92	trusted-hosts	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	anonymous
615e201d-a223-4cf7-ab4a-82021382ec8e	Consent Required	900c320a-bfa0-4145-97d4-dd356d429c92	consent-required	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	anonymous
b4be3a83-00da-4371-a72a-177b7d062a8d	Full Scope Disabled	900c320a-bfa0-4145-97d4-dd356d429c92	scope	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	anonymous
da6ad05d-d7a5-4625-bafb-47901e9285a9	Max Clients Limit	900c320a-bfa0-4145-97d4-dd356d429c92	max-clients	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	anonymous
1ad86539-9e13-47c4-98ab-dc2c0405b81e	Allowed Protocol Mapper Types	900c320a-bfa0-4145-97d4-dd356d429c92	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	anonymous
80127412-7905-4201-afc6-b4cc58e359a4	Allowed Client Scopes	900c320a-bfa0-4145-97d4-dd356d429c92	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	anonymous
df3bf682-11f2-4b9d-9e8d-a369e8fbc905	Allowed Protocol Mapper Types	900c320a-bfa0-4145-97d4-dd356d429c92	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	authenticated
51d2cc53-3f7b-474a-8c71-f422772c9b4d	Allowed Client Scopes	900c320a-bfa0-4145-97d4-dd356d429c92	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	authenticated
0b17d07a-b7e6-4470-8e7b-fefbc46a798c	rsa-generated	900c320a-bfa0-4145-97d4-dd356d429c92	rsa-generated	org.keycloak.keys.KeyProvider	900c320a-bfa0-4145-97d4-dd356d429c92	\N
b49c9211-d8ca-409e-a512-3e5e2ea32576	rsa-enc-generated	900c320a-bfa0-4145-97d4-dd356d429c92	rsa-enc-generated	org.keycloak.keys.KeyProvider	900c320a-bfa0-4145-97d4-dd356d429c92	\N
143d72d6-4587-4986-b441-f38ca36ce7ec	hmac-generated-hs512	900c320a-bfa0-4145-97d4-dd356d429c92	hmac-generated	org.keycloak.keys.KeyProvider	900c320a-bfa0-4145-97d4-dd356d429c92	\N
f01ddc96-700e-45c4-a385-b1ee9a41e93f	aes-generated	900c320a-bfa0-4145-97d4-dd356d429c92	aes-generated	org.keycloak.keys.KeyProvider	900c320a-bfa0-4145-97d4-dd356d429c92	\N
bc1dd226-8991-476f-9c4e-6d3b9c88cd7a	\N	900c320a-bfa0-4145-97d4-dd356d429c92	declarative-user-profile	org.keycloak.userprofile.UserProfileProvider	900c320a-bfa0-4145-97d4-dd356d429c92	\N
\.


--
-- Data for Name: component_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component_config (id, component_id, name, value) FROM stdin;
2b2d9afb-1dbd-4556-81bb-31e602b3bffc	51d2cc53-3f7b-474a-8c71-f422772c9b4d	allow-default-scopes	true
9a0f1d94-b418-494b-82fa-17a740d1dacb	da6ad05d-d7a5-4625-bafb-47901e9285a9	max-clients	200
1a343178-f32e-4d24-b3b0-8431adeaf70b	df3bf682-11f2-4b9d-9e8d-a369e8fbc905	allowed-protocol-mapper-types	oidc-full-name-mapper
dc02b51f-73c4-4e9a-9266-95ff9e58ed78	df3bf682-11f2-4b9d-9e8d-a369e8fbc905	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
800ff3f6-ac48-417d-b2c0-7dd5fc524ee9	df3bf682-11f2-4b9d-9e8d-a369e8fbc905	allowed-protocol-mapper-types	saml-user-attribute-mapper
e28fd6df-8aef-4dde-a073-b71890b2728a	df3bf682-11f2-4b9d-9e8d-a369e8fbc905	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
fa45126a-2b6d-473a-995f-f3c19099e838	df3bf682-11f2-4b9d-9e8d-a369e8fbc905	allowed-protocol-mapper-types	oidc-address-mapper
2ea1f763-6f71-4fcd-9fbe-36718a482223	df3bf682-11f2-4b9d-9e8d-a369e8fbc905	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
86514b50-7f82-47f1-bef0-d91724330d58	df3bf682-11f2-4b9d-9e8d-a369e8fbc905	allowed-protocol-mapper-types	saml-user-property-mapper
e9b87772-e02f-4a64-8924-00e9672d8286	df3bf682-11f2-4b9d-9e8d-a369e8fbc905	allowed-protocol-mapper-types	saml-role-list-mapper
20012cd9-377b-4ba7-98a8-6f04bfcdbb73	1ad86539-9e13-47c4-98ab-dc2c0405b81e	allowed-protocol-mapper-types	saml-user-property-mapper
7813959c-6cd8-454c-8b2d-77e7dfe3aac1	1ad86539-9e13-47c4-98ab-dc2c0405b81e	allowed-protocol-mapper-types	saml-user-attribute-mapper
5c088cb7-34ad-4220-bfeb-1d15eabba8a1	1ad86539-9e13-47c4-98ab-dc2c0405b81e	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
e7d48482-8227-4983-8af1-fb30c5f12820	1ad86539-9e13-47c4-98ab-dc2c0405b81e	allowed-protocol-mapper-types	saml-role-list-mapper
47b4a242-f195-469c-959c-b8221f7484ab	1ad86539-9e13-47c4-98ab-dc2c0405b81e	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
0963af81-0411-4dfc-b005-2f96d2dee573	1ad86539-9e13-47c4-98ab-dc2c0405b81e	allowed-protocol-mapper-types	oidc-address-mapper
97361262-4ff4-49cc-92cf-c545b9ee76a8	1ad86539-9e13-47c4-98ab-dc2c0405b81e	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
44e8b9bb-4dff-4c3a-9b9a-f206609de2e9	1ad86539-9e13-47c4-98ab-dc2c0405b81e	allowed-protocol-mapper-types	oidc-full-name-mapper
0a0e7e09-3b3e-4547-88c0-2ae65a1705fb	80127412-7905-4201-afc6-b4cc58e359a4	allow-default-scopes	true
3197e8f0-b2c8-48cc-b888-167059133f68	ebbcfbde-6e03-454f-b826-5b5fe00487cf	host-sending-registration-request-must-match	true
9e6b81b9-db7e-41c4-b791-02fff284e086	ebbcfbde-6e03-454f-b826-5b5fe00487cf	client-uris-must-match	true
f9f46b29-9625-46b1-bc07-edd139c37d4a	f01ddc96-700e-45c4-a385-b1ee9a41e93f	priority	100
514f67fa-5fc8-4f3d-88e0-e4e1d90a52ed	f01ddc96-700e-45c4-a385-b1ee9a41e93f	kid	6cc1d07d-e785-4c1b-84f9-059445e7ba52
5c2079d2-ccbc-4b15-bbf8-7ccf976b23ab	f01ddc96-700e-45c4-a385-b1ee9a41e93f	secret	9WdYVusK_4Kqxa4dYASQTQ
7458ecbf-58fd-42e7-9f4d-b80dfde666b2	b49c9211-d8ca-409e-a512-3e5e2ea32576	privateKey	MIIEpAIBAAKCAQEAwBCC2slCV+5C7GdrYKqIItfuQRUg2QEQ5FOkA4voUxbGTudUS5tUwc/tA0Yxo7l21m9VrCtjeC0Upop0exf9iIr+Ud3ge/6jdI3hB5xI7EJCHNXRkh+cU3ETlvTLUp65fgsUPTKSBA1l9VWae2YaX1zpOA6NDP9KBAPkXpO3fMtOIUDyfurLO2w7yAEjXQmMipbqdQpJP5Dj2NBC7ZAjfcgfB9Jk91ZeVvQSMDu/vCvludcD3WHugvfWXGGTd8e9Y5gRmre5xI8iHSj7VhiZZgsq5+xXucslC/eVPyChMRCGHyKjxpXzeb6oG1VQX7RBWBZQe/N/AX7JjNsJiC7y3wIDAQABAoIBAADF8D5A539NdRUuOLybuHmUxJ+cHf+RpVzt80U/t8Xh28GEj+PQB8V8o00gkrbrL7h0Rp7Z+91c0m5LNLssIQ1UK0BEHuZmON08FvxTW5MhPyfjj85BSf1SAWIEW+8vYWV0VkwFcJi16cOqPmQhyJhlWjEAv1OekXs2UsyIrAlDZyTPnz20UsIAuw4x9iky8UHeNk27kjMobBlJmAMnk7Ez8jvH9jzi8lfOvQp5HpFnf+u8cwxhgjXi7IKP9xSHt6ew1zW6y09x1rnQWWHZ1BCJiE6FjJtOXaqd3TzhJtzEdBVDFfMryfH4vLIdNslOGgfO12jOxsso9nfONGxOonkCgYEA4jJgeRpfYXm3qhqwRrwD/s8CAE7CF1VvYke2/eQ/nMS72pgwiCXFD6dhQXepAMNNprWCBsWkd86J9NfJDphKYWgtsrrOmNOtvHr3zfji8wADHZeIjB87vh4GJUviAd9jQK74pChsF0oiJKqVX7/MJwzHg6i/8pufuD+Mc1Ey2ycCgYEA2V7Z9HeQn/Bz/KUNPdPc19Jp5Ir+CCF7VYmicHWURez8pHAW7Z9q605NQwMhqj/L+t3Ope32I1wpkxkTxZCbGPVGPfpETIjppBIHQ3yzteRmpZmgUK0vNNBRo6ARG0YM1ILr2tIBUVc3mb195Mz5FLjA7InsnhY4DNZGw6Vh3YkCgYEAq6WW189PeeSnnwnJoqOiVIY5+onJd3N5ppbNIjVGoGwaMXMzwN0IgSx+/PMU6GNMVal/Fix89f1has8k31JpfylTJEHl7MsVF+YojcDEV6o2swn+sHYzG74k48CFrO4bn0YnoEqcW8AB0NkxqQsenLNx41L29d9qgKKYrhl8AhkCgYEAtHfehuw5w8Az2/8AlmNuiDTmu9t1+zQpHKRPnATSnJecTb3OG2zurPvug4N3EM00wkwjRHnjkAn1bm40jyN20WrZ7Zz51X0aVaCuLSa8YXiGjFiW1ERk2/lUvn+nlDg9cLZdsOgINgsuW1MK0conxj951SjRrZKO6IGCcO6+6NkCgYADK+ne4dO7TNiOjVzshqu1WaGZqODtAvRVgLEnyhmgUVkkih4j1Zl/pYeQ6kDDfKGflofAuNXX3hI+aUc0Ay6zGLfrrx6y8RkWlxan9/UQiq6sAmBNy5NUDBox1HP0T6L6E2WOaqGmSQ6JUB7dXHAP+1JSKXJdV+zw3riV17lMSg==
058389ef-f287-4889-ad52-690765a24a60	b49c9211-d8ca-409e-a512-3e5e2ea32576	priority	100
046d8d22-6cae-467e-a70a-c40c9d4dc0f2	b49c9211-d8ca-409e-a512-3e5e2ea32576	keyUse	ENC
7eac25b8-81ff-45ae-bfd3-462bb89e16e1	b49c9211-d8ca-409e-a512-3e5e2ea32576	certificate	MIICmzCCAYMCBgGh+JLK6TANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0NzEyWhcNMzYxMTIwMTA0ODUyWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDAEILayUJX7kLsZ2tgqogi1+5BFSDZARDkU6QDi+hTFsZO51RLm1TBz+0DRjGjuXbWb1WsK2N4LRSminR7F/2Iiv5R3eB7/qN0jeEHnEjsQkIc1dGSH5xTcROW9MtSnrl+CxQ9MpIEDWX1VZp7ZhpfXOk4Do0M/0oEA+Rek7d8y04hQPJ+6ss7bDvIASNdCYyKlup1Ckk/kOPY0ELtkCN9yB8H0mT3Vl5W9BIwO7+8K+W51wPdYe6C99ZcYZN3x71jmBGat7nEjyIdKPtWGJlmCyrn7Fe5yyUL95U/IKExEIYfIqPGlfN5vqgbVVBftEFYFlB7838BfsmM2wmILvLfAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAGQy3Xt+ORqu7f4TJeqMjApxEh7HUn2S0zbxSif28TMwAnU3Zp+mflx4hUM+jFORKMLVjst57PIc1BT9Z5X7IiV89zx8LDEWH2UwTTxRTlCHWny79nLztJ9L072+Kd2BoEqp9YKGutjgSXLGnKSv2H7FtD9r23QSoYb3rQiz5UAF/IysRgS32noulq4ss/cnOWiC3w1Q8RPqIiU8LDihdlDeMqpTbfL5SyLdULqmGkBNy/XmdY7xN3IXASS0MbHhR1+EQ+3SzBsOMljFfsCTmohq+Fy2X2X7lHtaToxQpqOEepqHNEZHSONR/O3ouYFneBSXV8gHHpbDeujGsx8/tj4=
d845145f-33a8-4877-960f-268b3807f9e4	b49c9211-d8ca-409e-a512-3e5e2ea32576	algorithm	RSA-OAEP
683690bd-d34f-4f95-a1d8-d057eeda480c	143d72d6-4587-4986-b441-f38ca36ce7ec	secret	u6YlS0RktMLbDqkjKDA4Lmd9ZmNp3TSrUOxJRfie7Pyg_PdVE9UEUmkP3vjOvELabx5ChhKdSw2hMJZO6mwjWn-AKlCNjfGA67_XnRTrJmomWqxZMsIG8Gv1z0RUxAImrY4jiblrDjdHBCPDVM_Y60jhgCsP3vkKk_UVUdCq7qQ
cc6b6bf4-a038-4be4-bd9b-863145325b96	143d72d6-4587-4986-b441-f38ca36ce7ec	kid	395ffada-eb33-43a2-b815-b0d3e0e65c76
859758c9-6933-4a63-b1d9-c34cda63a537	143d72d6-4587-4986-b441-f38ca36ce7ec	priority	100
118259e5-be4e-4a10-90ed-782e3987e5ee	143d72d6-4587-4986-b441-f38ca36ce7ec	algorithm	HS512
f086604c-0571-4f7b-859a-dcd31a341fd2	bc1dd226-8991-476f-9c4e-6d3b9c88cd7a	kc.user.profile.config	{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}]}
ac91c4dd-eaf3-4024-9153-f8622a0265fb	0b17d07a-b7e6-4470-8e7b-fefbc46a798c	certificate	MIICmzCCAYMCBgGh+JLJbjANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0NzExWhcNMzYxMTIwMTA0ODUxWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCaQM/puz8RoV6Z8I3B/Ns9319qtznjgVvSjsWGX1LcVstYG2tf59TsLbxHG7eS9wN2r+cl3GJjAiHYTJZ0wY4+slQjbDpX058p9l9PqYex/MMjZPA4DQqmn1yEnWWcdJJrIjTQOrG1tEf6qemD7CJFvjwGFH4o4+xsgv2W1qIsn2JYYiELcDI0FNGsU03MGjuA/jinvKO6bLFMIl/BjsC7JY8CYy1EG6oti40fgPXeAd+SztM+83F4CycEVHGcuJjWC+ROXaBowfz1vCZfZM5OIabf0vgazNAOkDTHC9Kfn0+Zp7DuVY/G2Fmlh6zaCFEnNgUif8fGw7PAjLjNE2LlAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAA91Owb9D8YVv+ssrp3AWdAF1YsuIDzRFkyiYe3zycQKL7I+uDrutcvepxDyp2fp26Ga3Dziue0GZoYIVR1I5CHY7wthQnMqcViB01AbQ8ZKLUAIVVNgM6EEisq8zqkmvCvv0TTCX8bs2wCwK5rjmIcdn5NbiYb8baNOnrUwzZJwECzoyGyLJRHcroTkbt/oKHoYaOblKZHhD7SRooUicmUlL8t9lM9WjIzKw5lvQ7wKeOkcVPrbfcG5gkzHVpRnDHYnCmHML5hnSBgAtn6TsjSgDQRADx11g/JBG/Ac8ffcAD+3xDSTCHakaEiqA33eDaiB2RNgAQEktuQhfH/QEVs=
870463d4-845a-4ddf-b0dc-62a2f33015ac	0b17d07a-b7e6-4470-8e7b-fefbc46a798c	priority	100
1398857c-5fb1-48bc-9d8d-580e8a304e4e	0b17d07a-b7e6-4470-8e7b-fefbc46a798c	keyUse	SIG
21596338-c053-4b78-a5a8-93bd541688df	0b17d07a-b7e6-4470-8e7b-fefbc46a798c	privateKey	MIIEogIBAAKCAQEAmkDP6bs/EaFemfCNwfzbPd9farc544Fb0o7Fhl9S3FbLWBtrX+fU7C28Rxu3kvcDdq/nJdxiYwIh2EyWdMGOPrJUI2w6V9OfKfZfT6mHsfzDI2TwOA0Kpp9chJ1lnHSSayI00DqxtbRH+qnpg+wiRb48BhR+KOPsbIL9ltaiLJ9iWGIhC3AyNBTRrFNNzBo7gP44p7yjumyxTCJfwY7AuyWPAmMtRBuqLYuNH4D13gHfks7TPvNxeAsnBFRxnLiY1gvkTl2gaMH89bwmX2TOTiGm39L4GszQDpA0xwvSn59Pmaew7lWPxthZpYes2ghRJzYFIn/HxsOzwIy4zRNi5QIDAQABAoIBACrySZDLO8OGWKbmdSlh446l7tRw4BKp9O06J9+CEblcBvBobew9SShakXWAz4sA7/tu/R2q7s+fC9pDdI5cR2TIVKmqG9JRDprpx96PlkKlW5UyqLkKVIFQlDst8Vjukcd3NhoVhV3QLEwrW2MJ7v7Y+LA+q2NqFeyeSclhx7RBWubxmauLfz4YjwSoUv7dscYfumQTL/UHUdwIkYXNFN6vrwUlPi7lMvay86a5qpkynwoXIgHL3wTJxhj0sOSuvgRdAEGahG37TeTJKmCXBwlsaK+WbPpIidwJjcAu8/yvvMVJF9MKgJyjT5+Z7JSUKAQ4DxyWZ37XnUqphSUbKm8CgYEA11XfioCXvd1MH1RRAFI1aDnTaMEVGASiveMpsZagj8DU0BQ2Fkh2tYedTofB+iDlBc9qDIaKdkRtj4Tsmh/80Am3+VX+QeXm43MzlMWKTLLWnayLnU29T3fmdC7Ngezt1H553JWkXFYq9UiVB7GnSbCsfNbfYVl1oa3+WhwlUF8CgYEAt2H96TLW5mxhCm+IW6TUjGaJ2gpd8YX/nhL3zXwUOXghJVagXtJ175BN8FZjsSnn6za2KAqCRB0fCsBqwU60t6ivIf6neCayKV6hMHP819feaAz+/lxgr3ZE0qXpsociO/o7NKPcXo9FYFZxuFnRVrMgB0z8vOtD+yhP+xUvQzsCgYAv99InIUQsKErXw8mTf7yj7hW5BSH0yruR/zN/euVjgHonrAjsZ9IB2CbjonxEguVhqPWfuqzHcbDSQrMOFkgT88ZGxbAw78zCKBx6bJLFSSVj1Fb5gKLGPBhbEz32TlggeNgemjsV0qAZKcUBBMMWOEQEPz1dizcYABFj81cgkwKBgCWZTNMMXm1eGUNnfMC1efLTbz4qU/qaK7/ASdhysT7bN4iNS1JFunKE1sYJIGWJnwhl7lElXnISunOc4gaCWaEyT74blUCYRn0e7tOdZGDo3KvexkVmsVgoWpIJ/HFjLYy4kH0Jf7xPibzn3Gcc20P4c/+rNEKTxhtvt35WaJtTAoGAQcJ+qUWyy16MYyW1ukKfNrw8YkbfK270w4UdhnXhbeagg/YgphGrBisS9SpwTJ3Hgz+IIh7tebf2vT6iEmeRK1jlCFHSg+Kak1QqHrg2C36ajuSu99MqWkULtN6fGwhhIPiNWKYJqcJmCbgPkFWHOhGLNinTOO5HOON3yMekTMo=
\.


--
-- Data for Name: composite_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.composite_role (composite, child_role) FROM stdin;
738f5be9-4888-447c-b794-7bc1e1498601	b65ee7fa-bd59-4fe4-99cc-afb073297cdb
738f5be9-4888-447c-b794-7bc1e1498601	cb2f781c-9060-49e8-bc6c-1436ca8676d0
738f5be9-4888-447c-b794-7bc1e1498601	276a0770-4b0f-4248-a9ae-daee6aa413bb
738f5be9-4888-447c-b794-7bc1e1498601	f27218fc-c6cd-420d-a0b7-4959e9b5f211
738f5be9-4888-447c-b794-7bc1e1498601	8dd7e560-a39b-493a-b7bf-4795fb953fd5
738f5be9-4888-447c-b794-7bc1e1498601	bb97819e-3c45-4b22-bc9b-105d7a50bec4
738f5be9-4888-447c-b794-7bc1e1498601	250ee152-51fb-483e-b4a5-59310ea74edf
738f5be9-4888-447c-b794-7bc1e1498601	4d72fd53-3d6a-4428-9f53-bb1da55dc939
738f5be9-4888-447c-b794-7bc1e1498601	133d3f71-e5c9-4d81-9bb8-929aec102715
738f5be9-4888-447c-b794-7bc1e1498601	4a18fb53-6fab-4fdc-9d1e-769809250491
738f5be9-4888-447c-b794-7bc1e1498601	7a75ff8a-6d8a-4de9-8005-b1ea83b92667
738f5be9-4888-447c-b794-7bc1e1498601	8df0d443-c73d-476e-accd-0456a58e8cdd
738f5be9-4888-447c-b794-7bc1e1498601	0af8faf5-2336-4032-9ab6-b0de98222721
738f5be9-4888-447c-b794-7bc1e1498601	1f94591e-3eab-491f-a0cb-28cdda784404
738f5be9-4888-447c-b794-7bc1e1498601	7489d0a1-ecc5-48a4-9c15-d919b15bbf15
738f5be9-4888-447c-b794-7bc1e1498601	eaa46982-8db1-4615-962b-661713b3922b
738f5be9-4888-447c-b794-7bc1e1498601	e274c5ed-62ea-461e-9ecc-448614eb0337
738f5be9-4888-447c-b794-7bc1e1498601	502b840b-a70a-4ae2-9e3d-2e33140e2c97
60e5fcfd-3ec2-4693-9b21-4a360704bd11	dbc254f8-f7a0-465a-88ce-e3395fd9b71d
8dd7e560-a39b-493a-b7bf-4795fb953fd5	eaa46982-8db1-4615-962b-661713b3922b
f27218fc-c6cd-420d-a0b7-4959e9b5f211	7489d0a1-ecc5-48a4-9c15-d919b15bbf15
f27218fc-c6cd-420d-a0b7-4959e9b5f211	502b840b-a70a-4ae2-9e3d-2e33140e2c97
60e5fcfd-3ec2-4693-9b21-4a360704bd11	899364b3-7ba1-48aa-8988-7879cb3321bb
899364b3-7ba1-48aa-8988-7879cb3321bb	014b1b03-71fb-4f43-9876-048f7b9a880d
822e07f4-3687-446b-b82e-7ea715afec5f	f391aeee-02a1-4d59-961a-d32b6b1d3eb6
738f5be9-4888-447c-b794-7bc1e1498601	1dd05403-604c-46ec-abbb-2ac861af72d5
60e5fcfd-3ec2-4693-9b21-4a360704bd11	7964258b-9ab9-4b17-80ef-73a92e16577b
60e5fcfd-3ec2-4693-9b21-4a360704bd11	30e37511-54d6-4396-81ee-3fe313c5be57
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
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/jpa-changelog-1.0.0.Final.xml	2026-11-20 10:48:42.955858	1	EXECUTED	9:6f1016664e21e16d26517a4418f5e3df	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.29.1	\N	\N	5171722606
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/db2-jpa-changelog-1.0.0.Final.xml	2026-11-20 10:48:42.969981	2	MARK_RAN	9:828775b1596a07d1200ba1d49e5e3941	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.29.1	\N	\N	5171722606
1.1.0.Beta1	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Beta1.xml	2026-11-20 10:48:43.013991	3	EXECUTED	9:5f090e44a7d595883c1fb61f4b41fd38	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...		\N	4.29.1	\N	\N	5171722606
1.1.0.Final	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Final.xml	2026-11-20 10:48:43.017969	4	EXECUTED	9:c07e577387a3d2c04d1adc9aaad8730e	renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171722606
1.2.0.Beta1	psilva@redhat.com	META-INF/jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:48:43.116175	5	EXECUTED	9:b68ce996c655922dbcd2fe6b6ae72686	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.29.1	\N	\N	5171722606
1.2.0.Beta1	psilva@redhat.com	META-INF/db2-jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:48:43.121963	6	MARK_RAN	9:543b5c9989f024fe35c6f6c5a97de88e	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.29.1	\N	\N	5171722606
1.2.0.RC1	bburke@redhat.com	META-INF/jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:48:43.220626	7	EXECUTED	9:765afebbe21cf5bbca048e632df38336	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.29.1	\N	\N	5171722606
1.2.0.RC1	bburke@redhat.com	META-INF/db2-jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:48:43.225016	8	MARK_RAN	9:db4a145ba11a6fdaefb397f6dbf829a1	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.29.1	\N	\N	5171722606
1.2.0.Final	keycloak	META-INF/jpa-changelog-1.2.0.Final.xml	2026-11-20 10:48:43.230652	9	EXECUTED	9:9d05c7be10cdb873f8bcb41bc3a8ab23	update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT		\N	4.29.1	\N	\N	5171722606
1.3.0	bburke@redhat.com	META-INF/jpa-changelog-1.3.0.xml	2026-11-20 10:48:43.325371	10	EXECUTED	9:18593702353128d53111f9b1ff0b82b8	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...		\N	4.29.1	\N	\N	5171722606
1.4.0	bburke@redhat.com	META-INF/jpa-changelog-1.4.0.xml	2026-11-20 10:48:43.389489	11	EXECUTED	9:6122efe5f090e41a85c0f1c9e52cbb62	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171722606
1.4.0	bburke@redhat.com	META-INF/db2-jpa-changelog-1.4.0.xml	2026-11-20 10:48:43.392171	12	MARK_RAN	9:e1ff28bf7568451453f844c5d54bb0b5	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171722606
1.5.0	bburke@redhat.com	META-INF/jpa-changelog-1.5.0.xml	2026-11-20 10:48:43.418162	13	EXECUTED	9:7af32cd8957fbc069f796b61217483fd	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171722606
1.6.1_from15	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:48:43.435829	14	EXECUTED	9:6005e15e84714cd83226bf7879f54190	addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...		\N	4.29.1	\N	\N	5171722606
1.6.1_from16-pre	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:48:43.437633	15	MARK_RAN	9:bf656f5a2b055d07f314431cae76f06c	delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
1.6.1_from16	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:48:43.440789	16	MARK_RAN	9:f8dadc9284440469dcf71e25ca6ab99b	dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...		\N	4.29.1	\N	\N	5171722606
1.6.1	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:48:43.44425	17	EXECUTED	9:d41d8cd98f00b204e9800998ecf8427e	empty		\N	4.29.1	\N	\N	5171722606
1.7.0	bburke@redhat.com	META-INF/jpa-changelog-1.7.0.xml	2026-11-20 10:48:43.487919	18	EXECUTED	9:3368ff0be4c2855ee2dd9ca813b38d8e	createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...		\N	4.29.1	\N	\N	5171722606
1.8.0	mposolda@redhat.com	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:48:43.53355	19	EXECUTED	9:8ac2fb5dd030b24c0570a763ed75ed20	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.29.1	\N	\N	5171722606
1.8.0-2	keycloak	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:48:43.538857	20	EXECUTED	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171722606
1.8.0	mposolda@redhat.com	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:48:43.541272	21	MARK_RAN	9:831e82914316dc8a57dc09d755f23c51	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.29.1	\N	\N	5171722606
1.8.0-2	keycloak	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:48:43.543043	22	MARK_RAN	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171722606
1.9.0	mposolda@redhat.com	META-INF/jpa-changelog-1.9.0.xml	2026-11-20 10:48:43.608719	23	EXECUTED	9:bc3d0f9e823a69dc21e23e94c7a94bb1	update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...		\N	4.29.1	\N	\N	5171722606
1.9.1	keycloak	META-INF/jpa-changelog-1.9.1.xml	2026-11-20 10:48:43.613494	24	EXECUTED	9:c9999da42f543575ab790e76439a2679	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.29.1	\N	\N	5171722606
1.9.1	keycloak	META-INF/db2-jpa-changelog-1.9.1.xml	2026-11-20 10:48:43.614979	25	MARK_RAN	9:0d6c65c6f58732d81569e77b10ba301d	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.29.1	\N	\N	5171722606
1.9.2	keycloak	META-INF/jpa-changelog-1.9.2.xml	2026-11-20 10:48:43.937075	26	EXECUTED	9:fc576660fc016ae53d2d4778d84d86d0	createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...		\N	4.29.1	\N	\N	5171722606
authz-2.0.0	psilva@redhat.com	META-INF/jpa-changelog-authz-2.0.0.xml	2026-11-20 10:48:44.000366	27	EXECUTED	9:43ed6b0da89ff77206289e87eaa9c024	createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...		\N	4.29.1	\N	\N	5171722606
authz-2.5.1	psilva@redhat.com	META-INF/jpa-changelog-authz-2.5.1.xml	2026-11-20 10:48:44.004981	28	EXECUTED	9:44bae577f551b3738740281eceb4ea70	update tableName=RESOURCE_SERVER_POLICY		\N	4.29.1	\N	\N	5171722606
2.1.0-KEYCLOAK-5461	bburke@redhat.com	META-INF/jpa-changelog-2.1.0.xml	2026-11-20 10:48:44.044128	29	EXECUTED	9:bd88e1f833df0420b01e114533aee5e8	createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...		\N	4.29.1	\N	\N	5171722606
2.2.0	bburke@redhat.com	META-INF/jpa-changelog-2.2.0.xml	2026-11-20 10:48:44.055732	30	EXECUTED	9:a7022af5267f019d020edfe316ef4371	addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...		\N	4.29.1	\N	\N	5171722606
2.3.0	bburke@redhat.com	META-INF/jpa-changelog-2.3.0.xml	2026-11-20 10:48:44.071312	31	EXECUTED	9:fc155c394040654d6a79227e56f5e25a	createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...		\N	4.29.1	\N	\N	5171722606
2.4.0	bburke@redhat.com	META-INF/jpa-changelog-2.4.0.xml	2026-11-20 10:48:44.076025	32	EXECUTED	9:eac4ffb2a14795e5dc7b426063e54d88	customChange		\N	4.29.1	\N	\N	5171722606
2.5.0	bburke@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:44.081653	33	EXECUTED	9:54937c05672568c4c64fc9524c1e9462	customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
2.5.0-unicode-oracle	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:44.083968	34	MARK_RAN	9:f9753208029f582525ed12011a19d054	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.29.1	\N	\N	5171722606
2.5.0-unicode-other-dbs	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:44.114416	35	EXECUTED	9:33d72168746f81f98ae3a1e8e0ca3554	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.29.1	\N	\N	5171722606
2.5.0-duplicate-email-support	slawomir@dabek.name	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:44.122634	36	EXECUTED	9:61b6d3d7a4c0e0024b0c839da283da0c	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171722606
2.5.0-unique-group-names	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:44.126925	37	EXECUTED	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171722606
2.5.1	bburke@redhat.com	META-INF/jpa-changelog-2.5.1.xml	2026-11-20 10:48:44.130783	38	EXECUTED	9:a2b870802540cb3faa72098db5388af3	addColumn tableName=FED_USER_CONSENT		\N	4.29.1	\N	\N	5171722606
3.0.0	bburke@redhat.com	META-INF/jpa-changelog-3.0.0.xml	2026-11-20 10:48:44.134019	39	EXECUTED	9:132a67499ba24bcc54fb5cbdcfe7e4c0	addColumn tableName=IDENTITY_PROVIDER		\N	4.29.1	\N	\N	5171722606
3.2.0-fix	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:48:44.135528	40	MARK_RAN	9:938f894c032f5430f2b0fafb1a243462	addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS		\N	4.29.1	\N	\N	5171722606
3.2.0-fix-with-keycloak-5416	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:48:44.137194	41	MARK_RAN	9:845c332ff1874dc5d35974b0babf3006	dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS		\N	4.29.1	\N	\N	5171722606
3.2.0-fix-offline-sessions	hmlnarik	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:48:44.142939	42	EXECUTED	9:fc86359c079781adc577c5a217e4d04c	customChange		\N	4.29.1	\N	\N	5171722606
3.2.0-fixed	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:48:45.394219	43	EXECUTED	9:59a64800e3c0d09b825f8a3b444fa8f4	addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...		\N	4.29.1	\N	\N	5171722606
3.3.0	keycloak	META-INF/jpa-changelog-3.3.0.xml	2026-11-20 10:48:45.398879	44	EXECUTED	9:d48d6da5c6ccf667807f633fe489ce88	addColumn tableName=USER_ENTITY		\N	4.29.1	\N	\N	5171722606
authz-3.4.0.CR1-resource-server-pk-change-part1	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:45.402137	45	EXECUTED	9:dde36f7973e80d71fceee683bc5d2951	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE		\N	4.29.1	\N	\N	5171722606
authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:45.409284	46	EXECUTED	9:b855e9b0a406b34fa323235a0cf4f640	customChange		\N	4.29.1	\N	\N	5171722606
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:45.410594	47	MARK_RAN	9:51abbacd7b416c50c4421a8cabf7927e	dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE		\N	4.29.1	\N	\N	5171722606
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:45.501492	48	EXECUTED	9:bdc99e567b3398bac83263d375aad143	addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...		\N	4.29.1	\N	\N	5171722606
authn-3.4.0.CR1-refresh-token-max-reuse	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:45.505562	49	EXECUTED	9:d198654156881c46bfba39abd7769e69	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171722606
3.4.0	keycloak	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:48:45.52809	50	EXECUTED	9:cfdd8736332ccdd72c5256ccb42335db	addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...		\N	4.29.1	\N	\N	5171722606
3.4.0-KEYCLOAK-5230	hmlnarik@redhat.com	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:48:45.823043	51	EXECUTED	9:7c84de3d9bd84d7f077607c1a4dcb714	createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...		\N	4.29.1	\N	\N	5171722606
3.4.1	psilva@redhat.com	META-INF/jpa-changelog-3.4.1.xml	2026-11-20 10:48:45.825957	52	EXECUTED	9:5a6bb36cbefb6a9d6928452c0852af2d	modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
3.4.2	keycloak	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:48:45.828025	53	EXECUTED	9:8f23e334dbc59f82e0a328373ca6ced0	update tableName=REALM		\N	4.29.1	\N	\N	5171722606
3.4.2-KEYCLOAK-5172	mkanis@redhat.com	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:48:45.830146	54	EXECUTED	9:9156214268f09d970cdf0e1564d866af	update tableName=CLIENT		\N	4.29.1	\N	\N	5171722606
4.0.0-KEYCLOAK-6335	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:48:45.838675	55	EXECUTED	9:db806613b1ed154826c02610b7dbdf74	createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS		\N	4.29.1	\N	\N	5171722606
4.0.0-CLEANUP-UNUSED-TABLE	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:48:45.848035	56	EXECUTED	9:229a041fb72d5beac76bb94a5fa709de	dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING		\N	4.29.1	\N	\N	5171722606
4.0.0-KEYCLOAK-6228	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:48:45.900264	57	EXECUTED	9:079899dade9c1e683f26b2aa9ca6ff04	dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...		\N	4.29.1	\N	\N	5171722606
4.0.0-KEYCLOAK-5579-fixed	mposolda@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:48:46.259189	58	EXECUTED	9:139b79bcbbfe903bb1c2d2a4dbf001d9	dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...		\N	4.29.1	\N	\N	5171722606
authz-4.0.0.CR1	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.CR1.xml	2026-11-20 10:48:46.284257	59	EXECUTED	9:b55738ad889860c625ba2bf483495a04	createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...		\N	4.29.1	\N	\N	5171722606
authz-4.0.0.Beta3	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.Beta3.xml	2026-11-20 10:48:46.288714	60	EXECUTED	9:e0057eac39aa8fc8e09ac6cfa4ae15fe	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY		\N	4.29.1	\N	\N	5171722606
authz-4.2.0.Final	mhajas@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:48:46.299361	61	EXECUTED	9:42a33806f3a0443fe0e7feeec821326c	createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...		\N	4.29.1	\N	\N	5171722606
authz-4.2.0.Final-KEYCLOAK-9944	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:48:46.303532	62	EXECUTED	9:9968206fca46eecc1f51db9c024bfe56	addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS		\N	4.29.1	\N	\N	5171722606
4.2.0-KEYCLOAK-6313	wadahiro@gmail.com	META-INF/jpa-changelog-4.2.0.xml	2026-11-20 10:48:46.306732	63	EXECUTED	9:92143a6daea0a3f3b8f598c97ce55c3d	addColumn tableName=REQUIRED_ACTION_PROVIDER		\N	4.29.1	\N	\N	5171722606
4.3.0-KEYCLOAK-7984	wadahiro@gmail.com	META-INF/jpa-changelog-4.3.0.xml	2026-11-20 10:48:46.308992	64	EXECUTED	9:82bab26a27195d889fb0429003b18f40	update tableName=REQUIRED_ACTION_PROVIDER		\N	4.29.1	\N	\N	5171722606
4.6.0-KEYCLOAK-7950	psilva@redhat.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:48:46.311441	65	EXECUTED	9:e590c88ddc0b38b0ae4249bbfcb5abc3	update tableName=RESOURCE_SERVER_RESOURCE		\N	4.29.1	\N	\N	5171722606
4.6.0-KEYCLOAK-8377	keycloak	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:48:46.359323	66	EXECUTED	9:5c1f475536118dbdc38d5d7977950cc0	createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...		\N	4.29.1	\N	\N	5171722606
4.6.0-KEYCLOAK-8555	gideonray@gmail.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:48:46.392116	67	EXECUTED	9:e7c9f5f9c4d67ccbbcc215440c718a17	createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT		\N	4.29.1	\N	\N	5171722606
4.7.0-KEYCLOAK-1267	sguilhen@redhat.com	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:48:46.398657	68	EXECUTED	9:88e0bfdda924690d6f4e430c53447dd5	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171722606
4.7.0-KEYCLOAK-7275	keycloak	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:48:46.44918	69	EXECUTED	9:f53177f137e1c46b6a88c59ec1cb5218	renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...		\N	4.29.1	\N	\N	5171722606
4.8.0-KEYCLOAK-8835	sguilhen@redhat.com	META-INF/jpa-changelog-4.8.0.xml	2026-11-20 10:48:46.456651	70	EXECUTED	9:a74d33da4dc42a37ec27121580d1459f	addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM		\N	4.29.1	\N	\N	5171722606
authz-7.0.0-KEYCLOAK-10443	psilva@redhat.com	META-INF/jpa-changelog-authz-7.0.0.xml	2026-11-20 10:48:46.459973	71	EXECUTED	9:fd4ade7b90c3b67fae0bfcfcb42dfb5f	addColumn tableName=RESOURCE_SERVER		\N	4.29.1	\N	\N	5171722606
8.0.0-adding-credential-columns	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:46.466482	72	EXECUTED	9:aa072ad090bbba210d8f18781b8cebf4	addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171722606
8.0.0-updating-credential-data-not-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:46.473364	73	EXECUTED	9:1ae6be29bab7c2aa376f6983b932be37	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171722606
8.0.0-updating-credential-data-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:46.475702	74	MARK_RAN	9:14706f286953fc9a25286dbd8fb30d97	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171722606
8.0.0-credential-cleanup-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:46.497637	75	EXECUTED	9:2b9cc12779be32c5b40e2e67711a218b	dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...		\N	4.29.1	\N	\N	5171722606
8.0.0-resource-tag-support	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:46.53079	76	EXECUTED	9:91fa186ce7a5af127a2d7a91ee083cc5	addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.29.1	\N	\N	5171722606
9.0.0-always-display-client	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:48:46.534677	77	EXECUTED	9:6335e5c94e83a2639ccd68dd24e2e5ad	addColumn tableName=CLIENT		\N	4.29.1	\N	\N	5171722606
9.0.0-drop-constraints-for-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:48:46.537971	78	MARK_RAN	9:6bdb5658951e028bfe16fa0a8228b530	dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...		\N	4.29.1	\N	\N	5171722606
9.0.0-increase-column-size-federated-fk	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:48:46.565391	79	EXECUTED	9:d5bc15a64117ccad481ce8792d4c608f	modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...		\N	4.29.1	\N	\N	5171722606
9.0.0-recreate-constraints-after-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:48:46.568342	80	MARK_RAN	9:077cba51999515f4d3e7ad5619ab592c	addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...		\N	4.29.1	\N	\N	5171722606
9.0.1-add-index-to-client.client_id	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:46.604384	81	EXECUTED	9:be969f08a163bf47c6b9e9ead8ac2afb	createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT		\N	4.29.1	\N	\N	5171722606
9.0.1-KEYCLOAK-12579-drop-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:46.605638	82	MARK_RAN	9:6d3bb4408ba5a72f39bd8a0b301ec6e3	dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171722606
9.0.1-KEYCLOAK-12579-add-not-null-constraint	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:46.614184	83	EXECUTED	9:966bda61e46bebf3cc39518fbed52fa7	addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171722606
9.0.1-KEYCLOAK-12579-recreate-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:46.615662	84	MARK_RAN	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171722606
9.0.1-add-index-to-events	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:46.650582	85	EXECUTED	9:7d93d602352a30c0c317e6a609b56599	createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171722606
map-remove-ri	keycloak	META-INF/jpa-changelog-11.0.0.xml	2026-11-20 10:48:46.658974	86	EXECUTED	9:71c5969e6cdd8d7b6f47cebc86d37627	dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9		\N	4.29.1	\N	\N	5171722606
map-remove-ri	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:48:46.675176	87	EXECUTED	9:a9ba7d47f065f041b7da856a81762021	dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...		\N	4.29.1	\N	\N	5171722606
12.1.0-add-realm-localization-table	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:48:46.683418	88	EXECUTED	9:fffabce2bc01e1a8f5110d5278500065	createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS		\N	4.29.1	\N	\N	5171722606
default-roles	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:46.692117	89	EXECUTED	9:fa8a5b5445e3857f4b010bafb5009957	addColumn tableName=REALM; customChange		\N	4.29.1	\N	\N	5171722606
default-roles-cleanup	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:46.704312	90	EXECUTED	9:67ac3241df9a8582d591c5ed87125f39	dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES		\N	4.29.1	\N	\N	5171722606
13.0.0-KEYCLOAK-16844	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:46.738751	91	EXECUTED	9:ad1194d66c937e3ffc82386c050ba089	createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
map-remove-ri-13.0.0	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:46.749628	92	EXECUTED	9:d9be619d94af5a2f5d07b9f003543b91	dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...		\N	4.29.1	\N	\N	5171722606
13.0.0-KEYCLOAK-17992-drop-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:46.751296	93	MARK_RAN	9:544d201116a0fcc5a5da0925fbbc3bde	dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT		\N	4.29.1	\N	\N	5171722606
13.0.0-increase-column-size-federated	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:46.761689	94	EXECUTED	9:43c0c1055b6761b4b3e89de76d612ccf	modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT		\N	4.29.1	\N	\N	5171722606
13.0.0-KEYCLOAK-17992-recreate-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:46.763668	95	MARK_RAN	9:8bd711fd0330f4fe980494ca43ab1139	addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...		\N	4.29.1	\N	\N	5171722606
json-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:46.772525	96	EXECUTED	9:e07d2bc0970c348bb06fb63b1f82ddbf	addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE		\N	4.29.1	\N	\N	5171722606
14.0.0-KEYCLOAK-11019	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:46.874434	97	EXECUTED	9:24fb8611e97f29989bea412aa38d12b7	createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
14.0.0-KEYCLOAK-18286	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:46.875864	98	MARK_RAN	9:259f89014ce2506ee84740cbf7163aa7	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
14.0.0-KEYCLOAK-18286-revert	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:46.887405	99	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
14.0.0-KEYCLOAK-18286-supported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:46.92824	100	EXECUTED	9:60ca84a0f8c94ec8c3504a5a3bc88ee8	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
14.0.0-KEYCLOAK-18286-unsupported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:46.929853	101	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
KEYCLOAK-17267-add-index-to-user-attributes	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:46.960627	102	EXECUTED	9:0b305d8d1277f3a89a0a53a659ad274c	createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE		\N	4.29.1	\N	\N	5171722606
KEYCLOAK-18146-add-saml-art-binding-identifier	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:46.964138	103	EXECUTED	9:2c374ad2cdfe20e2905a84c8fac48460	customChange		\N	4.29.1	\N	\N	5171722606
15.0.0-KEYCLOAK-18467	keycloak	META-INF/jpa-changelog-15.0.0.xml	2026-11-20 10:48:46.96891	104	EXECUTED	9:47a760639ac597360a8219f5b768b4de	addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...		\N	4.29.1	\N	\N	5171722606
17.0.0-9562	keycloak	META-INF/jpa-changelog-17.0.0.xml	2026-11-20 10:48:46.998187	105	EXECUTED	9:a6272f0576727dd8cad2522335f5d99e	createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY		\N	4.29.1	\N	\N	5171722606
18.0.0-10625-IDX_ADMIN_EVENT_TIME	keycloak	META-INF/jpa-changelog-18.0.0.xml	2026-11-20 10:48:47.043056	106	EXECUTED	9:015479dbd691d9cc8669282f4828c41d	createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY		\N	4.29.1	\N	\N	5171722606
18.0.15-30992-index-consent	keycloak	META-INF/jpa-changelog-18.0.15.xml	2026-11-20 10:48:47.081884	107	EXECUTED	9:80071ede7a05604b1f4906f3bf3b00f0	createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE		\N	4.29.1	\N	\N	5171722606
19.0.0-10135	keycloak	META-INF/jpa-changelog-19.0.0.xml	2026-11-20 10:48:47.086289	108	EXECUTED	9:9518e495fdd22f78ad6425cc30630221	customChange		\N	4.29.1	\N	\N	5171722606
20.0.0-12964-supported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:48:47.123464	109	EXECUTED	9:e5f243877199fd96bcc842f27a1656ac	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.29.1	\N	\N	5171722606
20.0.0-12964-unsupported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:48:47.126275	110	MARK_RAN	9:1a6fcaa85e20bdeae0a9ce49b41946a5	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.29.1	\N	\N	5171722606
client-attributes-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:48:47.133543	111	EXECUTED	9:3f332e13e90739ed0c35b0b25b7822ca	addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
21.0.2-17277	keycloak	META-INF/jpa-changelog-21.0.2.xml	2026-11-20 10:48:47.138883	112	EXECUTED	9:7ee1f7a3fb8f5588f171fb9a6ab623c0	customChange		\N	4.29.1	\N	\N	5171722606
21.1.0-19404	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:48:47.153121	113	EXECUTED	9:3d7e830b52f33676b9d64f7f2b2ea634	modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER		\N	4.29.1	\N	\N	5171722606
21.1.0-19404-2	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:48:47.155371	114	MARK_RAN	9:627d032e3ef2c06c0e1f73d2ae25c26c	addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...		\N	4.29.1	\N	\N	5171722606
22.0.0-17484-updated	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:48:47.159327	115	EXECUTED	9:90af0bfd30cafc17b9f4d6eccd92b8b3	customChange		\N	4.29.1	\N	\N	5171722606
22.0.5-24031	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:48:47.160896	116	MARK_RAN	9:a60d2d7b315ec2d3eba9e2f145f9df28	customChange		\N	4.29.1	\N	\N	5171722606
23.0.0-12062	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:48:47.167243	117	EXECUTED	9:2168fbe728fec46ae9baf15bf80927b8	addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG		\N	4.29.1	\N	\N	5171722606
23.0.0-17258	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:48:47.169655	118	EXECUTED	9:36506d679a83bbfda85a27ea1864dca8	addColumn tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171722606
24.0.0-9758	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:48:47.298913	119	EXECUTED	9:502c557a5189f600f0f445a9b49ebbce	addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...		\N	4.29.1	\N	\N	5171722606
24.0.0-9758-2	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:48:47.302503	120	EXECUTED	9:bf0fdee10afdf597a987adbf291db7b2	customChange		\N	4.29.1	\N	\N	5171722606
24.0.0-26618-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:48:47.310693	121	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
24.0.0-26618-reindex	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:48:47.350005	122	EXECUTED	9:08707c0f0db1cef6b352db03a60edc7f	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
24.0.2-27228	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:48:47.356258	123	EXECUTED	9:eaee11f6b8aa25d2cc6a84fb86fc6238	customChange		\N	4.29.1	\N	\N	5171722606
24.0.2-27967-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:48:47.357375	124	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
24.0.2-27967-reindex	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:48:47.360814	125	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171722606
25.0.0-28265-tables	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:47.370267	126	EXECUTED	9:deda2df035df23388af95bbd36c17cef	addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171722606
25.0.0-28265-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:47.415576	127	EXECUTED	9:3e96709818458ae49f3c679ae58d263a	createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
25.0.0-28265-index-cleanup-uss-createdon	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:47.579908	128	EXECUTED	9:78ab4fc129ed5e8265dbcc3485fba92f	dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
25.0.0-28265-index-cleanup-uss-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:47.716119	129	EXECUTED	9:de5f7c1f7e10994ed8b62e621d20eaab	dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
25.0.0-28265-index-cleanup-uss-by-usersess	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:47.842409	130	EXECUTED	9:6eee220d024e38e89c799417ec33667f	dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
25.0.0-28265-index-cleanup-css-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:47.977489	131	EXECUTED	9:5411d2fb2891d3e8d63ddb55dfa3c0c9	dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171722606
25.0.0-28265-index-2-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:47.980853	132	MARK_RAN	9:b7ef76036d3126bb83c2423bf4d449d6	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
25.0.0-28265-index-2-not-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:48.027599	133	EXECUTED	9:23396cf51ab8bc1ae6f0cac7f9f6fcf7	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171722606
25.0.0-org	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:48.039671	134	EXECUTED	9:5c859965c2c9b9c72136c360649af157	createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN		\N	4.29.1	\N	\N	5171722606
unique-consentuser	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:48.050287	135	EXECUTED	9:5857626a2ea8767e9a6c66bf3a2cb32f	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.29.1	\N	\N	5171722606
unique-consentuser-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:48.051495	136	MARK_RAN	9:b79478aad5adaa1bc428e31563f55e8e	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.29.1	\N	\N	5171722606
25.0.0-28861-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:48.144668	137	EXECUTED	9:b9acb58ac958d9ada0fe12a5d4794ab1	createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET		\N	4.29.1	\N	\N	5171722606
26.0.0-org-alias	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.156291	138	EXECUTED	9:6ef7d63e4412b3c2d66ed179159886a4	addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG		\N	4.29.1	\N	\N	5171722606
26.0.0-org-group	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.165541	139	EXECUTED	9:da8e8087d80ef2ace4f89d8c5b9ca223	addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange		\N	4.29.1	\N	\N	5171722606
26.0.0-org-indexes	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.210221	140	EXECUTED	9:79b05dcd610a8c7f25ec05135eec0857	createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN		\N	4.29.1	\N	\N	5171722606
26.0.0-org-group-membership	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.216587	141	EXECUTED	9:a6ace2ce583a421d89b01ba2a28dc2d4	addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP		\N	4.29.1	\N	\N	5171722606
31296-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.221993	142	EXECUTED	9:64ef94489d42a358e8304b0e245f0ed4	createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN		\N	4.29.1	\N	\N	5171722606
31725-index-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.253304	143	EXECUTED	9:b994246ec2bf7c94da881e1d28782c7b	createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN		\N	4.29.1	\N	\N	5171722606
26.0.0-idps-for-login	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.352402	144	EXECUTED	9:51f5fffadf986983d4bd59582c6c1604	addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange		\N	4.29.1	\N	\N	5171722606
26.0.0-32583-drop-redundant-index-on-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.500639	145	EXECUTED	9:24972d83bf27317a055d234187bb4af9	dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171722606
26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.519581	146	EXECUTED	9:febdc0f47f2ed241c59e60f58c3ceea5	dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...		\N	4.29.1	\N	\N	5171722606
26.0.0-33201-org-redirect-url	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:48.529717	147	EXECUTED	9:4d0e22b0ac68ebe9794fa9cb752ea660	addColumn tableName=ORG		\N	4.29.1	\N	\N	5171722606
29399-jdbc-ping-default	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:48:48.537741	148	EXECUTED	9:007dbe99d7203fca403b89d4edfdf21e	createTable tableName=JGROUPS_PING; addPrimaryKey constraintName=CONSTRAINT_JGROUPS_PING, tableName=JGROUPS_PING		\N	4.29.1	\N	\N	5171722606
26.1.0-34013	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:48:48.548023	149	EXECUTED	9:e6b686a15759aef99a6d758a5c4c6a26	addColumn tableName=ADMIN_EVENT_ENTITY		\N	4.29.1	\N	\N	5171722606
26.1.0-34380	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:48:48.556576	150	EXECUTED	9:ac8b9edb7c2b6c17a1c7a11fcf5ccf01	dropTable tableName=USERNAME_LOGIN_FAILURE		\N	4.29.1	\N	\N	5171722606
26.2.0-36750	keycloak	META-INF/jpa-changelog-26.2.0.xml	2026-11-20 10:48:48.562943	151	EXECUTED	9:b49ce951c22f7eb16480ff085640a33a	createTable tableName=SERVER_CONFIG		\N	4.29.1	\N	\N	5171722606
26.2.0-26106	keycloak	META-INF/jpa-changelog-26.2.0.xml	2026-11-20 10:48:48.566132	152	EXECUTED	9:b5877d5dab7d10ff3a9d209d7beb6680	addColumn tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171722606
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
900c320a-bfa0-4145-97d4-dd356d429c92	e5c7af8b-18a6-45b9-a419-c3260f5c1843	f
900c320a-bfa0-4145-97d4-dd356d429c92	6f5f9d2b-b53c-4e42-920f-e730438179af	t
900c320a-bfa0-4145-97d4-dd356d429c92	b28a7fd8-afdc-4ee1-970a-321f7c1299ba	t
900c320a-bfa0-4145-97d4-dd356d429c92	9a3bd898-856c-4ee6-9b92-9433e80a244b	t
900c320a-bfa0-4145-97d4-dd356d429c92	8a0529c9-b508-401d-a3fc-66e24318cd99	t
900c320a-bfa0-4145-97d4-dd356d429c92	c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1	f
900c320a-bfa0-4145-97d4-dd356d429c92	e242916d-18b4-442a-9616-a961fc11a1b1	f
900c320a-bfa0-4145-97d4-dd356d429c92	62062b06-27b5-4a16-9b07-7e369174379c	t
900c320a-bfa0-4145-97d4-dd356d429c92	4788f21e-2579-4dd5-8a94-352afa1346d8	t
900c320a-bfa0-4145-97d4-dd356d429c92	22c4af6e-c89e-4ad2-a4fe-a908febb5da5	f
900c320a-bfa0-4145-97d4-dd356d429c92	6de2c337-99ab-4046-8355-b9dfb746569a	t
900c320a-bfa0-4145-97d4-dd356d429c92	2384bad4-4543-4568-a584-9e3dcf09fa6f	t
900c320a-bfa0-4145-97d4-dd356d429c92	ac2d2aad-143d-411a-9a72-57aa596ecdb8	f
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

COPY public.keycloak_group (id, name, parent_group, realm_id, type) FROM stdin;
\.


--
-- Data for Name: keycloak_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.keycloak_role (id, client_realm_constraint, client_role, description, name, realm_id, client, realm) FROM stdin;
60e5fcfd-3ec2-4693-9b21-4a360704bd11	900c320a-bfa0-4145-97d4-dd356d429c92	f	${role_default-roles}	default-roles-master	900c320a-bfa0-4145-97d4-dd356d429c92	\N	\N
738f5be9-4888-447c-b794-7bc1e1498601	900c320a-bfa0-4145-97d4-dd356d429c92	f	${role_admin}	admin	900c320a-bfa0-4145-97d4-dd356d429c92	\N	\N
b65ee7fa-bd59-4fe4-99cc-afb073297cdb	900c320a-bfa0-4145-97d4-dd356d429c92	f	${role_create-realm}	create-realm	900c320a-bfa0-4145-97d4-dd356d429c92	\N	\N
cb2f781c-9060-49e8-bc6c-1436ca8676d0	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_create-client}	create-client	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
276a0770-4b0f-4248-a9ae-daee6aa413bb	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_view-realm}	view-realm	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
f27218fc-c6cd-420d-a0b7-4959e9b5f211	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_view-users}	view-users	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
8dd7e560-a39b-493a-b7bf-4795fb953fd5	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_view-clients}	view-clients	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
bb97819e-3c45-4b22-bc9b-105d7a50bec4	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_view-events}	view-events	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
250ee152-51fb-483e-b4a5-59310ea74edf	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_view-identity-providers}	view-identity-providers	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
4d72fd53-3d6a-4428-9f53-bb1da55dc939	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_view-authorization}	view-authorization	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
133d3f71-e5c9-4d81-9bb8-929aec102715	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_manage-realm}	manage-realm	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
4a18fb53-6fab-4fdc-9d1e-769809250491	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_manage-users}	manage-users	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
7a75ff8a-6d8a-4de9-8005-b1ea83b92667	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_manage-clients}	manage-clients	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
8df0d443-c73d-476e-accd-0456a58e8cdd	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_manage-events}	manage-events	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
0af8faf5-2336-4032-9ab6-b0de98222721	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_manage-identity-providers}	manage-identity-providers	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
1f94591e-3eab-491f-a0cb-28cdda784404	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_manage-authorization}	manage-authorization	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
7489d0a1-ecc5-48a4-9c15-d919b15bbf15	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_query-users}	query-users	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
eaa46982-8db1-4615-962b-661713b3922b	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_query-clients}	query-clients	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
e274c5ed-62ea-461e-9ecc-448614eb0337	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_query-realms}	query-realms	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
502b840b-a70a-4ae2-9e3d-2e33140e2c97	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_query-groups}	query-groups	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
dbc254f8-f7a0-465a-88ce-e3395fd9b71d	2395ecd3-08ff-4e26-b808-7b487bd6853d	t	${role_view-profile}	view-profile	900c320a-bfa0-4145-97d4-dd356d429c92	2395ecd3-08ff-4e26-b808-7b487bd6853d	\N
899364b3-7ba1-48aa-8988-7879cb3321bb	2395ecd3-08ff-4e26-b808-7b487bd6853d	t	${role_manage-account}	manage-account	900c320a-bfa0-4145-97d4-dd356d429c92	2395ecd3-08ff-4e26-b808-7b487bd6853d	\N
014b1b03-71fb-4f43-9876-048f7b9a880d	2395ecd3-08ff-4e26-b808-7b487bd6853d	t	${role_manage-account-links}	manage-account-links	900c320a-bfa0-4145-97d4-dd356d429c92	2395ecd3-08ff-4e26-b808-7b487bd6853d	\N
9d8e63c2-6d8e-470c-b11b-a70850678e8e	2395ecd3-08ff-4e26-b808-7b487bd6853d	t	${role_view-applications}	view-applications	900c320a-bfa0-4145-97d4-dd356d429c92	2395ecd3-08ff-4e26-b808-7b487bd6853d	\N
f391aeee-02a1-4d59-961a-d32b6b1d3eb6	2395ecd3-08ff-4e26-b808-7b487bd6853d	t	${role_view-consent}	view-consent	900c320a-bfa0-4145-97d4-dd356d429c92	2395ecd3-08ff-4e26-b808-7b487bd6853d	\N
822e07f4-3687-446b-b82e-7ea715afec5f	2395ecd3-08ff-4e26-b808-7b487bd6853d	t	${role_manage-consent}	manage-consent	900c320a-bfa0-4145-97d4-dd356d429c92	2395ecd3-08ff-4e26-b808-7b487bd6853d	\N
d63c0a0b-13bd-4800-acd9-7da97e9dd7ac	2395ecd3-08ff-4e26-b808-7b487bd6853d	t	${role_view-groups}	view-groups	900c320a-bfa0-4145-97d4-dd356d429c92	2395ecd3-08ff-4e26-b808-7b487bd6853d	\N
47dad849-a90b-4bcc-95d6-4c92ccb9dae5	2395ecd3-08ff-4e26-b808-7b487bd6853d	t	${role_delete-account}	delete-account	900c320a-bfa0-4145-97d4-dd356d429c92	2395ecd3-08ff-4e26-b808-7b487bd6853d	\N
752fb471-8cf6-4f04-a9cd-139c78ea327f	dd08cd13-3b14-49e0-a858-7224d8e87f35	t	${role_read-token}	read-token	900c320a-bfa0-4145-97d4-dd356d429c92	dd08cd13-3b14-49e0-a858-7224d8e87f35	\N
1dd05403-604c-46ec-abbb-2ac861af72d5	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	t	${role_impersonation}	impersonation	900c320a-bfa0-4145-97d4-dd356d429c92	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	\N
7964258b-9ab9-4b17-80ef-73a92e16577b	900c320a-bfa0-4145-97d4-dd356d429c92	f	${role_offline-access}	offline_access	900c320a-bfa0-4145-97d4-dd356d429c92	\N	\N
30e37511-54d6-4396-81ee-3fe313c5be57	900c320a-bfa0-4145-97d4-dd356d429c92	f	${role_uma_authorization}	uma_authorization	900c320a-bfa0-4145-97d4-dd356d429c92	\N	\N
\.


--
-- Data for Name: migration_model; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migration_model (id, version, update_time) FROM stdin;
sntqc	26.2.5	1795171730
\.


--
-- Data for Name: offline_client_session; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.offline_client_session (user_session_id, client_id, offline_flag, "timestamp", data, client_storage_provider, external_client_id, version) FROM stdin;
\.


--
-- Data for Name: offline_user_session; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.offline_user_session (user_session_id, user_id, realm_id, created_on, offline_flag, data, last_session_refresh, broker_session_id, version) FROM stdin;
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
-- Data for Name: policy_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.policy_config (policy_id, name, value) FROM stdin;
\.


--
-- Data for Name: protocol_mapper; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper (id, name, protocol, protocol_mapper_name, client_id, client_scope_id) FROM stdin;
45d0f7e4-6480-4343-b640-36fe7ef66641	audience resolve	openid-connect	oidc-audience-resolve-mapper	4bcf56f1-2bdf-4146-a0c1-7fb979916faa	\N
c26828f4-4e68-468d-9a10-8856c63570fe	locale	openid-connect	oidc-usermodel-attribute-mapper	e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	\N
4384efff-3fc7-46ab-a4c8-064958d5bfc0	role list	saml	saml-role-list-mapper	\N	6f5f9d2b-b53c-4e42-920f-e730438179af
266bd609-0340-41e5-94b0-af44edd5de94	organization	saml	saml-organization-membership-mapper	\N	b28a7fd8-afdc-4ee1-970a-321f7c1299ba
fe0b67f0-1f87-4b34-b9a0-e2789f82e4c8	full name	openid-connect	oidc-full-name-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
93e4edc8-44d1-4582-9181-a568b13592a1	family name	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
2748ff4c-16b7-42e7-93b9-f5cec6a4def7	given name	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
44b2c373-6672-40da-93ab-3bd1ca11b034	middle name	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
adcecb22-2102-4cbb-a0d1-440a869f1882	nickname	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
d870875c-808a-4d22-90f1-c81ded8485fc	username	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
27612ae0-6b3c-47b1-8a00-8c4cc6524054	profile	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
16775c8f-5d47-4d1c-bf8d-dcb38cde4ed6	picture	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
89550094-b4b9-4200-8671-665a3c5937b8	website	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
f4f04cce-938f-4448-928d-1913f4ca79f3	gender	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
f5cbb7b3-0834-4d13-b442-87e6b92b3787	birthdate	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
2646551b-80c0-443f-9c50-f5f053cdb02e	zoneinfo	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
469d053b-4e43-4677-992a-f771a992510e	locale	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
f2f6df43-5cf0-4e27-acf7-262227d073e0	updated at	openid-connect	oidc-usermodel-attribute-mapper	\N	9a3bd898-856c-4ee6-9b92-9433e80a244b
97da3e2f-c58d-4674-bac0-4c23b40af47a	email	openid-connect	oidc-usermodel-attribute-mapper	\N	8a0529c9-b508-401d-a3fc-66e24318cd99
f7d30360-dbb1-44ad-aa40-c447786b4948	email verified	openid-connect	oidc-usermodel-property-mapper	\N	8a0529c9-b508-401d-a3fc-66e24318cd99
85950a33-0a10-4b52-b0ca-2929bc7a96b4	address	openid-connect	oidc-address-mapper	\N	c51b14af-6676-4f3c-bd65-bf1cc3ef7ec1
c6665e4a-ac76-493d-ad72-d9d80e620370	phone number	openid-connect	oidc-usermodel-attribute-mapper	\N	e242916d-18b4-442a-9616-a961fc11a1b1
e147ea10-ea95-4e73-8de8-fa8fdabe5279	phone number verified	openid-connect	oidc-usermodel-attribute-mapper	\N	e242916d-18b4-442a-9616-a961fc11a1b1
7c2454ac-6ce3-4b12-943a-30af58f55936	realm roles	openid-connect	oidc-usermodel-realm-role-mapper	\N	62062b06-27b5-4a16-9b07-7e369174379c
417db66b-cca2-493a-bb53-f78b72c933ae	client roles	openid-connect	oidc-usermodel-client-role-mapper	\N	62062b06-27b5-4a16-9b07-7e369174379c
4af0fdc3-3d7d-4ee0-8b54-1048aa178cc4	audience resolve	openid-connect	oidc-audience-resolve-mapper	\N	62062b06-27b5-4a16-9b07-7e369174379c
b392aa54-7d1e-4b74-a68d-b3e3b71a5d85	allowed web origins	openid-connect	oidc-allowed-origins-mapper	\N	4788f21e-2579-4dd5-8a94-352afa1346d8
9386e9a5-6459-493d-9d54-3697f3ba97df	upn	openid-connect	oidc-usermodel-attribute-mapper	\N	22c4af6e-c89e-4ad2-a4fe-a908febb5da5
bb1e052f-e6b1-4bd4-a3e1-790438299fc5	groups	openid-connect	oidc-usermodel-realm-role-mapper	\N	22c4af6e-c89e-4ad2-a4fe-a908febb5da5
4ad8e8c1-d1f4-41fa-b202-4ea0e3ae4125	acr loa level	openid-connect	oidc-acr-mapper	\N	6de2c337-99ab-4046-8355-b9dfb746569a
104ba188-44e1-4068-91bb-7849b8815630	auth_time	openid-connect	oidc-usersessionmodel-note-mapper	\N	2384bad4-4543-4568-a584-9e3dcf09fa6f
c276b5b9-a897-4b1a-8792-deaf856ff2c5	sub	openid-connect	oidc-sub-mapper	\N	2384bad4-4543-4568-a584-9e3dcf09fa6f
893928a0-bb76-4f90-8f21-9b89f4db7d70	Client ID	openid-connect	oidc-usersessionmodel-note-mapper	\N	d28c7ce3-8cfc-4a6c-814a-fffbf15729a9
0e6c710c-b8d0-4ed2-a7e2-0f720452f6f4	Client Host	openid-connect	oidc-usersessionmodel-note-mapper	\N	d28c7ce3-8cfc-4a6c-814a-fffbf15729a9
269f0511-20d6-4c69-9378-58f01e4c86e4	Client IP Address	openid-connect	oidc-usersessionmodel-note-mapper	\N	d28c7ce3-8cfc-4a6c-814a-fffbf15729a9
2391f174-4466-428d-bf6c-6ba6e5404638	organization	openid-connect	oidc-organization-membership-mapper	\N	ac2d2aad-143d-411a-9a72-57aa596ecdb8
\.


--
-- Data for Name: protocol_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper_config (protocol_mapper_id, value, name) FROM stdin;
c26828f4-4e68-468d-9a10-8856c63570fe	true	introspection.token.claim
c26828f4-4e68-468d-9a10-8856c63570fe	true	userinfo.token.claim
c26828f4-4e68-468d-9a10-8856c63570fe	locale	user.attribute
c26828f4-4e68-468d-9a10-8856c63570fe	true	id.token.claim
c26828f4-4e68-468d-9a10-8856c63570fe	true	access.token.claim
c26828f4-4e68-468d-9a10-8856c63570fe	locale	claim.name
c26828f4-4e68-468d-9a10-8856c63570fe	String	jsonType.label
4384efff-3fc7-46ab-a4c8-064958d5bfc0	false	single
4384efff-3fc7-46ab-a4c8-064958d5bfc0	Basic	attribute.nameformat
4384efff-3fc7-46ab-a4c8-064958d5bfc0	Role	attribute.name
16775c8f-5d47-4d1c-bf8d-dcb38cde4ed6	true	introspection.token.claim
16775c8f-5d47-4d1c-bf8d-dcb38cde4ed6	true	userinfo.token.claim
16775c8f-5d47-4d1c-bf8d-dcb38cde4ed6	picture	user.attribute
16775c8f-5d47-4d1c-bf8d-dcb38cde4ed6	true	id.token.claim
16775c8f-5d47-4d1c-bf8d-dcb38cde4ed6	true	access.token.claim
16775c8f-5d47-4d1c-bf8d-dcb38cde4ed6	picture	claim.name
16775c8f-5d47-4d1c-bf8d-dcb38cde4ed6	String	jsonType.label
2646551b-80c0-443f-9c50-f5f053cdb02e	true	introspection.token.claim
2646551b-80c0-443f-9c50-f5f053cdb02e	true	userinfo.token.claim
2646551b-80c0-443f-9c50-f5f053cdb02e	zoneinfo	user.attribute
2646551b-80c0-443f-9c50-f5f053cdb02e	true	id.token.claim
2646551b-80c0-443f-9c50-f5f053cdb02e	true	access.token.claim
2646551b-80c0-443f-9c50-f5f053cdb02e	zoneinfo	claim.name
2646551b-80c0-443f-9c50-f5f053cdb02e	String	jsonType.label
2748ff4c-16b7-42e7-93b9-f5cec6a4def7	true	introspection.token.claim
2748ff4c-16b7-42e7-93b9-f5cec6a4def7	true	userinfo.token.claim
2748ff4c-16b7-42e7-93b9-f5cec6a4def7	firstName	user.attribute
2748ff4c-16b7-42e7-93b9-f5cec6a4def7	true	id.token.claim
2748ff4c-16b7-42e7-93b9-f5cec6a4def7	true	access.token.claim
2748ff4c-16b7-42e7-93b9-f5cec6a4def7	given_name	claim.name
2748ff4c-16b7-42e7-93b9-f5cec6a4def7	String	jsonType.label
27612ae0-6b3c-47b1-8a00-8c4cc6524054	true	introspection.token.claim
27612ae0-6b3c-47b1-8a00-8c4cc6524054	true	userinfo.token.claim
27612ae0-6b3c-47b1-8a00-8c4cc6524054	profile	user.attribute
27612ae0-6b3c-47b1-8a00-8c4cc6524054	true	id.token.claim
27612ae0-6b3c-47b1-8a00-8c4cc6524054	true	access.token.claim
27612ae0-6b3c-47b1-8a00-8c4cc6524054	profile	claim.name
27612ae0-6b3c-47b1-8a00-8c4cc6524054	String	jsonType.label
44b2c373-6672-40da-93ab-3bd1ca11b034	true	introspection.token.claim
44b2c373-6672-40da-93ab-3bd1ca11b034	true	userinfo.token.claim
44b2c373-6672-40da-93ab-3bd1ca11b034	middleName	user.attribute
44b2c373-6672-40da-93ab-3bd1ca11b034	true	id.token.claim
44b2c373-6672-40da-93ab-3bd1ca11b034	true	access.token.claim
44b2c373-6672-40da-93ab-3bd1ca11b034	middle_name	claim.name
44b2c373-6672-40da-93ab-3bd1ca11b034	String	jsonType.label
469d053b-4e43-4677-992a-f771a992510e	true	introspection.token.claim
469d053b-4e43-4677-992a-f771a992510e	true	userinfo.token.claim
469d053b-4e43-4677-992a-f771a992510e	locale	user.attribute
469d053b-4e43-4677-992a-f771a992510e	true	id.token.claim
469d053b-4e43-4677-992a-f771a992510e	true	access.token.claim
469d053b-4e43-4677-992a-f771a992510e	locale	claim.name
469d053b-4e43-4677-992a-f771a992510e	String	jsonType.label
89550094-b4b9-4200-8671-665a3c5937b8	true	introspection.token.claim
89550094-b4b9-4200-8671-665a3c5937b8	true	userinfo.token.claim
89550094-b4b9-4200-8671-665a3c5937b8	website	user.attribute
89550094-b4b9-4200-8671-665a3c5937b8	true	id.token.claim
89550094-b4b9-4200-8671-665a3c5937b8	true	access.token.claim
89550094-b4b9-4200-8671-665a3c5937b8	website	claim.name
89550094-b4b9-4200-8671-665a3c5937b8	String	jsonType.label
93e4edc8-44d1-4582-9181-a568b13592a1	true	introspection.token.claim
93e4edc8-44d1-4582-9181-a568b13592a1	true	userinfo.token.claim
93e4edc8-44d1-4582-9181-a568b13592a1	lastName	user.attribute
93e4edc8-44d1-4582-9181-a568b13592a1	true	id.token.claim
93e4edc8-44d1-4582-9181-a568b13592a1	true	access.token.claim
93e4edc8-44d1-4582-9181-a568b13592a1	family_name	claim.name
93e4edc8-44d1-4582-9181-a568b13592a1	String	jsonType.label
adcecb22-2102-4cbb-a0d1-440a869f1882	true	introspection.token.claim
adcecb22-2102-4cbb-a0d1-440a869f1882	true	userinfo.token.claim
adcecb22-2102-4cbb-a0d1-440a869f1882	nickname	user.attribute
adcecb22-2102-4cbb-a0d1-440a869f1882	true	id.token.claim
adcecb22-2102-4cbb-a0d1-440a869f1882	true	access.token.claim
adcecb22-2102-4cbb-a0d1-440a869f1882	nickname	claim.name
adcecb22-2102-4cbb-a0d1-440a869f1882	String	jsonType.label
d870875c-808a-4d22-90f1-c81ded8485fc	true	introspection.token.claim
d870875c-808a-4d22-90f1-c81ded8485fc	true	userinfo.token.claim
d870875c-808a-4d22-90f1-c81ded8485fc	username	user.attribute
d870875c-808a-4d22-90f1-c81ded8485fc	true	id.token.claim
d870875c-808a-4d22-90f1-c81ded8485fc	true	access.token.claim
d870875c-808a-4d22-90f1-c81ded8485fc	preferred_username	claim.name
d870875c-808a-4d22-90f1-c81ded8485fc	String	jsonType.label
f2f6df43-5cf0-4e27-acf7-262227d073e0	true	introspection.token.claim
f2f6df43-5cf0-4e27-acf7-262227d073e0	true	userinfo.token.claim
f2f6df43-5cf0-4e27-acf7-262227d073e0	updatedAt	user.attribute
f2f6df43-5cf0-4e27-acf7-262227d073e0	true	id.token.claim
f2f6df43-5cf0-4e27-acf7-262227d073e0	true	access.token.claim
f2f6df43-5cf0-4e27-acf7-262227d073e0	updated_at	claim.name
f2f6df43-5cf0-4e27-acf7-262227d073e0	long	jsonType.label
f4f04cce-938f-4448-928d-1913f4ca79f3	true	introspection.token.claim
f4f04cce-938f-4448-928d-1913f4ca79f3	true	userinfo.token.claim
f4f04cce-938f-4448-928d-1913f4ca79f3	gender	user.attribute
f4f04cce-938f-4448-928d-1913f4ca79f3	true	id.token.claim
f4f04cce-938f-4448-928d-1913f4ca79f3	true	access.token.claim
f4f04cce-938f-4448-928d-1913f4ca79f3	gender	claim.name
f4f04cce-938f-4448-928d-1913f4ca79f3	String	jsonType.label
f5cbb7b3-0834-4d13-b442-87e6b92b3787	true	introspection.token.claim
f5cbb7b3-0834-4d13-b442-87e6b92b3787	true	userinfo.token.claim
f5cbb7b3-0834-4d13-b442-87e6b92b3787	birthdate	user.attribute
f5cbb7b3-0834-4d13-b442-87e6b92b3787	true	id.token.claim
f5cbb7b3-0834-4d13-b442-87e6b92b3787	true	access.token.claim
f5cbb7b3-0834-4d13-b442-87e6b92b3787	birthdate	claim.name
f5cbb7b3-0834-4d13-b442-87e6b92b3787	String	jsonType.label
fe0b67f0-1f87-4b34-b9a0-e2789f82e4c8	true	introspection.token.claim
fe0b67f0-1f87-4b34-b9a0-e2789f82e4c8	true	userinfo.token.claim
fe0b67f0-1f87-4b34-b9a0-e2789f82e4c8	true	id.token.claim
fe0b67f0-1f87-4b34-b9a0-e2789f82e4c8	true	access.token.claim
97da3e2f-c58d-4674-bac0-4c23b40af47a	true	introspection.token.claim
97da3e2f-c58d-4674-bac0-4c23b40af47a	true	userinfo.token.claim
97da3e2f-c58d-4674-bac0-4c23b40af47a	email	user.attribute
97da3e2f-c58d-4674-bac0-4c23b40af47a	true	id.token.claim
97da3e2f-c58d-4674-bac0-4c23b40af47a	true	access.token.claim
97da3e2f-c58d-4674-bac0-4c23b40af47a	email	claim.name
97da3e2f-c58d-4674-bac0-4c23b40af47a	String	jsonType.label
f7d30360-dbb1-44ad-aa40-c447786b4948	true	introspection.token.claim
f7d30360-dbb1-44ad-aa40-c447786b4948	true	userinfo.token.claim
f7d30360-dbb1-44ad-aa40-c447786b4948	emailVerified	user.attribute
f7d30360-dbb1-44ad-aa40-c447786b4948	true	id.token.claim
f7d30360-dbb1-44ad-aa40-c447786b4948	true	access.token.claim
f7d30360-dbb1-44ad-aa40-c447786b4948	email_verified	claim.name
f7d30360-dbb1-44ad-aa40-c447786b4948	boolean	jsonType.label
85950a33-0a10-4b52-b0ca-2929bc7a96b4	formatted	user.attribute.formatted
85950a33-0a10-4b52-b0ca-2929bc7a96b4	country	user.attribute.country
85950a33-0a10-4b52-b0ca-2929bc7a96b4	true	introspection.token.claim
85950a33-0a10-4b52-b0ca-2929bc7a96b4	postal_code	user.attribute.postal_code
85950a33-0a10-4b52-b0ca-2929bc7a96b4	true	userinfo.token.claim
85950a33-0a10-4b52-b0ca-2929bc7a96b4	street	user.attribute.street
85950a33-0a10-4b52-b0ca-2929bc7a96b4	true	id.token.claim
85950a33-0a10-4b52-b0ca-2929bc7a96b4	region	user.attribute.region
85950a33-0a10-4b52-b0ca-2929bc7a96b4	true	access.token.claim
85950a33-0a10-4b52-b0ca-2929bc7a96b4	locality	user.attribute.locality
c6665e4a-ac76-493d-ad72-d9d80e620370	true	introspection.token.claim
c6665e4a-ac76-493d-ad72-d9d80e620370	true	userinfo.token.claim
c6665e4a-ac76-493d-ad72-d9d80e620370	phoneNumber	user.attribute
c6665e4a-ac76-493d-ad72-d9d80e620370	true	id.token.claim
c6665e4a-ac76-493d-ad72-d9d80e620370	true	access.token.claim
c6665e4a-ac76-493d-ad72-d9d80e620370	phone_number	claim.name
c6665e4a-ac76-493d-ad72-d9d80e620370	String	jsonType.label
e147ea10-ea95-4e73-8de8-fa8fdabe5279	true	introspection.token.claim
e147ea10-ea95-4e73-8de8-fa8fdabe5279	true	userinfo.token.claim
e147ea10-ea95-4e73-8de8-fa8fdabe5279	phoneNumberVerified	user.attribute
e147ea10-ea95-4e73-8de8-fa8fdabe5279	true	id.token.claim
e147ea10-ea95-4e73-8de8-fa8fdabe5279	true	access.token.claim
e147ea10-ea95-4e73-8de8-fa8fdabe5279	phone_number_verified	claim.name
e147ea10-ea95-4e73-8de8-fa8fdabe5279	boolean	jsonType.label
417db66b-cca2-493a-bb53-f78b72c933ae	true	introspection.token.claim
417db66b-cca2-493a-bb53-f78b72c933ae	true	multivalued
417db66b-cca2-493a-bb53-f78b72c933ae	foo	user.attribute
417db66b-cca2-493a-bb53-f78b72c933ae	true	access.token.claim
417db66b-cca2-493a-bb53-f78b72c933ae	resource_access.${client_id}.roles	claim.name
417db66b-cca2-493a-bb53-f78b72c933ae	String	jsonType.label
4af0fdc3-3d7d-4ee0-8b54-1048aa178cc4	true	introspection.token.claim
4af0fdc3-3d7d-4ee0-8b54-1048aa178cc4	true	access.token.claim
7c2454ac-6ce3-4b12-943a-30af58f55936	true	introspection.token.claim
7c2454ac-6ce3-4b12-943a-30af58f55936	true	multivalued
7c2454ac-6ce3-4b12-943a-30af58f55936	foo	user.attribute
7c2454ac-6ce3-4b12-943a-30af58f55936	true	access.token.claim
7c2454ac-6ce3-4b12-943a-30af58f55936	realm_access.roles	claim.name
7c2454ac-6ce3-4b12-943a-30af58f55936	String	jsonType.label
b392aa54-7d1e-4b74-a68d-b3e3b71a5d85	true	introspection.token.claim
b392aa54-7d1e-4b74-a68d-b3e3b71a5d85	true	access.token.claim
9386e9a5-6459-493d-9d54-3697f3ba97df	true	introspection.token.claim
9386e9a5-6459-493d-9d54-3697f3ba97df	true	userinfo.token.claim
9386e9a5-6459-493d-9d54-3697f3ba97df	username	user.attribute
9386e9a5-6459-493d-9d54-3697f3ba97df	true	id.token.claim
9386e9a5-6459-493d-9d54-3697f3ba97df	true	access.token.claim
9386e9a5-6459-493d-9d54-3697f3ba97df	upn	claim.name
9386e9a5-6459-493d-9d54-3697f3ba97df	String	jsonType.label
bb1e052f-e6b1-4bd4-a3e1-790438299fc5	true	introspection.token.claim
bb1e052f-e6b1-4bd4-a3e1-790438299fc5	true	multivalued
bb1e052f-e6b1-4bd4-a3e1-790438299fc5	foo	user.attribute
bb1e052f-e6b1-4bd4-a3e1-790438299fc5	true	id.token.claim
bb1e052f-e6b1-4bd4-a3e1-790438299fc5	true	access.token.claim
bb1e052f-e6b1-4bd4-a3e1-790438299fc5	groups	claim.name
bb1e052f-e6b1-4bd4-a3e1-790438299fc5	String	jsonType.label
4ad8e8c1-d1f4-41fa-b202-4ea0e3ae4125	true	introspection.token.claim
4ad8e8c1-d1f4-41fa-b202-4ea0e3ae4125	true	id.token.claim
4ad8e8c1-d1f4-41fa-b202-4ea0e3ae4125	true	access.token.claim
104ba188-44e1-4068-91bb-7849b8815630	AUTH_TIME	user.session.note
104ba188-44e1-4068-91bb-7849b8815630	true	introspection.token.claim
104ba188-44e1-4068-91bb-7849b8815630	true	id.token.claim
104ba188-44e1-4068-91bb-7849b8815630	true	access.token.claim
104ba188-44e1-4068-91bb-7849b8815630	auth_time	claim.name
104ba188-44e1-4068-91bb-7849b8815630	long	jsonType.label
c276b5b9-a897-4b1a-8792-deaf856ff2c5	true	introspection.token.claim
c276b5b9-a897-4b1a-8792-deaf856ff2c5	true	access.token.claim
0e6c710c-b8d0-4ed2-a7e2-0f720452f6f4	clientHost	user.session.note
0e6c710c-b8d0-4ed2-a7e2-0f720452f6f4	true	introspection.token.claim
0e6c710c-b8d0-4ed2-a7e2-0f720452f6f4	true	id.token.claim
0e6c710c-b8d0-4ed2-a7e2-0f720452f6f4	true	access.token.claim
0e6c710c-b8d0-4ed2-a7e2-0f720452f6f4	clientHost	claim.name
0e6c710c-b8d0-4ed2-a7e2-0f720452f6f4	String	jsonType.label
269f0511-20d6-4c69-9378-58f01e4c86e4	clientAddress	user.session.note
269f0511-20d6-4c69-9378-58f01e4c86e4	true	introspection.token.claim
269f0511-20d6-4c69-9378-58f01e4c86e4	true	id.token.claim
269f0511-20d6-4c69-9378-58f01e4c86e4	true	access.token.claim
269f0511-20d6-4c69-9378-58f01e4c86e4	clientAddress	claim.name
269f0511-20d6-4c69-9378-58f01e4c86e4	String	jsonType.label
893928a0-bb76-4f90-8f21-9b89f4db7d70	client_id	user.session.note
893928a0-bb76-4f90-8f21-9b89f4db7d70	true	introspection.token.claim
893928a0-bb76-4f90-8f21-9b89f4db7d70	true	id.token.claim
893928a0-bb76-4f90-8f21-9b89f4db7d70	true	access.token.claim
893928a0-bb76-4f90-8f21-9b89f4db7d70	client_id	claim.name
893928a0-bb76-4f90-8f21-9b89f4db7d70	String	jsonType.label
2391f174-4466-428d-bf6c-6ba6e5404638	true	introspection.token.claim
2391f174-4466-428d-bf6c-6ba6e5404638	true	multivalued
2391f174-4466-428d-bf6c-6ba6e5404638	true	id.token.claim
2391f174-4466-428d-bf6c-6ba6e5404638	true	access.token.claim
2391f174-4466-428d-bf6c-6ba6e5404638	organization	claim.name
2391f174-4466-428d-bf6c-6ba6e5404638	String	jsonType.label
\.


--
-- Data for Name: realm; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm (id, access_code_lifespan, user_action_lifespan, access_token_lifespan, account_theme, admin_theme, email_theme, enabled, events_enabled, events_expiration, login_theme, name, not_before, password_policy, registration_allowed, remember_me, reset_password_allowed, social, ssl_required, sso_idle_timeout, sso_max_lifespan, update_profile_on_soc_login, verify_email, master_admin_client, login_lifespan, internationalization_enabled, default_locale, reg_email_as_username, admin_events_enabled, admin_events_details_enabled, edit_username_allowed, otp_policy_counter, otp_policy_window, otp_policy_period, otp_policy_digits, otp_policy_alg, otp_policy_type, browser_flow, registration_flow, direct_grant_flow, reset_credentials_flow, client_auth_flow, offline_session_idle_timeout, revoke_refresh_token, access_token_life_implicit, login_with_email_allowed, duplicate_emails_allowed, docker_auth_flow, refresh_token_max_reuse, allow_user_managed_access, sso_max_lifespan_remember_me, sso_idle_timeout_remember_me, default_role) FROM stdin;
900c320a-bfa0-4145-97d4-dd356d429c92	60	300	60	\N	\N	\N	t	f	0	\N	master	0	\N	f	f	f	f	EXTERNAL	1800	36000	f	f	478e9b98-ea67-43cd-a98b-e44fb43a1f5d	1800	f	\N	f	f	f	f	0	1	30	6	HmacSHA1	totp	f323ae7f-0615-4c2d-866c-a2c829d9b0b3	131b5735-a18a-47b3-8ed3-5514e795fb8f	ca28c2aa-ec9e-4189-9a05-92ff9efa4c6e	37ab3f8e-f287-49d7-b354-e31ff6461878	e7fe3a0a-5f78-4dae-a218-69c620cdb7d8	2592000	f	900	t	f	bfa379e0-c486-4272-a0a1-b6de48d6e469	0	f	0	0	60e5fcfd-3ec2-4693-9b21-4a360704bd11
\.


--
-- Data for Name: realm_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_attribute (name, realm_id, value) FROM stdin;
_browser_header.contentSecurityPolicyReportOnly	900c320a-bfa0-4145-97d4-dd356d429c92	
_browser_header.xContentTypeOptions	900c320a-bfa0-4145-97d4-dd356d429c92	nosniff
_browser_header.referrerPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	no-referrer
_browser_header.xRobotsTag	900c320a-bfa0-4145-97d4-dd356d429c92	none
_browser_header.xFrameOptions	900c320a-bfa0-4145-97d4-dd356d429c92	SAMEORIGIN
_browser_header.contentSecurityPolicy	900c320a-bfa0-4145-97d4-dd356d429c92	frame-src 'self'; frame-ancestors 'self'; object-src 'none';
_browser_header.strictTransportSecurity	900c320a-bfa0-4145-97d4-dd356d429c92	max-age=31536000; includeSubDomains
bruteForceProtected	900c320a-bfa0-4145-97d4-dd356d429c92	false
permanentLockout	900c320a-bfa0-4145-97d4-dd356d429c92	false
maxTemporaryLockouts	900c320a-bfa0-4145-97d4-dd356d429c92	0
bruteForceStrategy	900c320a-bfa0-4145-97d4-dd356d429c92	MULTIPLE
maxFailureWaitSeconds	900c320a-bfa0-4145-97d4-dd356d429c92	900
minimumQuickLoginWaitSeconds	900c320a-bfa0-4145-97d4-dd356d429c92	60
waitIncrementSeconds	900c320a-bfa0-4145-97d4-dd356d429c92	60
quickLoginCheckMilliSeconds	900c320a-bfa0-4145-97d4-dd356d429c92	1000
maxDeltaTimeSeconds	900c320a-bfa0-4145-97d4-dd356d429c92	43200
failureFactor	900c320a-bfa0-4145-97d4-dd356d429c92	30
realmReusableOtpCode	900c320a-bfa0-4145-97d4-dd356d429c92	false
firstBrokerLoginFlowId	900c320a-bfa0-4145-97d4-dd356d429c92	01165d4f-dc1a-466c-b77a-406a7fc8a94f
displayName	900c320a-bfa0-4145-97d4-dd356d429c92	Keycloak
displayNameHtml	900c320a-bfa0-4145-97d4-dd356d429c92	<div class="kc-logo-text"><span>Keycloak</span></div>
defaultSignatureAlgorithm	900c320a-bfa0-4145-97d4-dd356d429c92	RS256
offlineSessionMaxLifespanEnabled	900c320a-bfa0-4145-97d4-dd356d429c92	false
offlineSessionMaxLifespan	900c320a-bfa0-4145-97d4-dd356d429c92	5184000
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
900c320a-bfa0-4145-97d4-dd356d429c92	jboss-logging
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
password	password	t	t	900c320a-bfa0-4145-97d4-dd356d429c92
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
2395ecd3-08ff-4e26-b808-7b487bd6853d	/realms/master/account/*
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	/realms/master/account/*
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	/admin/master/console/*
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
10e8479b-89f7-4d74-b8df-8cf166c527b2	VERIFY_EMAIL	Verify Email	900c320a-bfa0-4145-97d4-dd356d429c92	t	f	VERIFY_EMAIL	50
64e1836f-e147-4196-9894-b1c9cf480923	UPDATE_PROFILE	Update Profile	900c320a-bfa0-4145-97d4-dd356d429c92	t	f	UPDATE_PROFILE	40
4e7272f9-a2a1-4557-b81f-425f32f124f1	CONFIGURE_TOTP	Configure OTP	900c320a-bfa0-4145-97d4-dd356d429c92	t	f	CONFIGURE_TOTP	10
c43af21e-4cc7-4cd8-a201-ab3e1b96bc50	UPDATE_PASSWORD	Update Password	900c320a-bfa0-4145-97d4-dd356d429c92	t	f	UPDATE_PASSWORD	30
4f11b549-c027-451a-a337-0ae27455b919	TERMS_AND_CONDITIONS	Terms and Conditions	900c320a-bfa0-4145-97d4-dd356d429c92	f	f	TERMS_AND_CONDITIONS	20
78638041-1ae7-42d4-a34d-e98d82da5fdf	delete_account	Delete Account	900c320a-bfa0-4145-97d4-dd356d429c92	f	f	delete_account	60
62e083bf-7c38-4ed5-8565-9e38db23321f	delete_credential	Delete Credential	900c320a-bfa0-4145-97d4-dd356d429c92	t	f	delete_credential	100
2e54fc43-f880-40b4-8eec-7ee706b8ddb9	update_user_locale	Update User Locale	900c320a-bfa0-4145-97d4-dd356d429c92	t	f	update_user_locale	1000
4e5e1585-ab64-49ab-8a25-353d9755e64f	webauthn-register	Webauthn Register	900c320a-bfa0-4145-97d4-dd356d429c92	t	f	webauthn-register	70
90ccb4c3-0091-4d5a-ae5c-cb930089d717	webauthn-register-passwordless	Webauthn Register Passwordless	900c320a-bfa0-4145-97d4-dd356d429c92	t	f	webauthn-register-passwordless	80
1e334f1d-87fb-46a8-87b9-7c78053e1372	VERIFY_PROFILE	Verify Profile	900c320a-bfa0-4145-97d4-dd356d429c92	t	f	VERIFY_PROFILE	90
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
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	d63c0a0b-13bd-4800-acd9-7da97e9dd7ac
4bcf56f1-2bdf-4146-a0c1-7fb979916faa	899364b3-7ba1-48aa-8988-7879cb3321bb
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
crt_jgroups	{"prvKey":"MIIEpAIBAAKCAQEAxIB5Zbh9kPSNuhxICxTHb/aWwM5s4rS80YYo5trsEB96DIkfcnpkqzxMHDfOSEXd6IVz5tCxhKhmOsZIMt8zdC1t0cvTTnzeHpkVNpNvjpF2Em3TCubdBJM+azUpN6iPT+NQ5Eq8qlxxrmFg6mdn/gKvedmFhu6FOVpXepMK8Rwxbe7zo+F27T6IRYcMQXSV0TrO484ZN/pQGrpIwQj/x8jVkH1BQBB3F6ll/ha6ZS2BEgE4RA99TPHrbMcWpw+SZRYpOR7bJ8/qgt2g07nvSrLY4950wLi02EOPU1wLo9uRUBpxj27NUYOIJAtDX5hnFojRYmmYtz96f8eCuq2nNwIDAQABAoIBADAjAtoq2EPGzONPI0znobWpVCPWTbE5slmngmSPM639cAIbI0OBfSC/jCuLdjKZPvPDoXFlJV+Ie0ahpTUlHW8z48e1pUWAbE9Vk+9DLdxggOqh0cXFaVZCFdPgeYDjf3wEBSBvuIkJTWX4/+tcOorssHzqjv3Pd35lxbFGzTLkFUWORVfdBCydBMiYSg518+CmNdy6ZOW0CeBnutQNIiv5eCippGCKus0vX8+VXsRN/V4J7GMPjObirW69g/ueBxHYa3Ae6AvSm71yAefa2AATQiFeP9yHxPYq4PgFGllIpZC8GAGlyr2DxCGY/52TJgKsoVW8rtS+MR8z0pHZZEECgYEA9yxy5P3bvFQDOFdsx887ATHY7+ZAgG8HKyEqpl16jhKPu/WrATjvksmTvCrJY4dq3OeGyYJ3ltWmJQQou8Hj4/1zE/vXVBSMl8KXMQILLodynyWja+NYpIqWMBzjOGNGoOGFF77Zt58UmYyRlTUYkBLWYj8YNB2UuksOhYX7SPcCgYEAy4TOfXP0hd02icNmHlselkuWGdjRcZbDAtgQwj5ve2i8wOGA801gIH5NM8e4/76ExO8RZkwbRwCQK0IqmANMwfLDaIfwiIXMYiVRqjjrQt1lzmcW38a230NzW/5NWfSLfF1+vGtGUJp7mTh+JlLUbCQtFpPm9FX6KZe45681Q8ECgYEA9Q/DxlgPEXS2UJkVSDGlTbTvYkMGdpAeKlvS3mlWBiBPE8spxad+mCl1aR1+2Eg94lFG6OmKyih/drnd7PH6kWQLQafywPEyx5BtuHBPR82RDksR8PjSPSkOaRtrCNAdCYsvGvDlCVIW6XpeKPIgrU+P8I6f36Pofp/GAQpqrtcCgYEAvZ2q1W+nruD/4zLOfhHfWaBq5QIBgZc5cfjlBFUvgQeAdSSlBApfOWbzfv7h+kUDZohm6ayW7Xw01lj7Xk4Uwc7xCP8+t7QRTJAAmlwVtWKZa8jYov19fF5XqKoyX1FcdC6X2e0IwihsZ8Eep44co/TAnXyHfbZtMTtO521ybwECgYARb/f0fpb6eS+9VDPRblvMfz+Pf6nsBE48H823PzLwNiBQYDTc2wpUJ4RzRk6S5FXfyG4FikeNZI208CMuAkOLvGLP44kyyzRPY/3+nGQIkMbVWvsUg0mhSPVXqOxIw2ky2hOuvmT1ydq+ychwyDSLTtX8Q4quqM6e8qB5+Zrw+g==","pubKey":"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxIB5Zbh9kPSNuhxICxTHb/aWwM5s4rS80YYo5trsEB96DIkfcnpkqzxMHDfOSEXd6IVz5tCxhKhmOsZIMt8zdC1t0cvTTnzeHpkVNpNvjpF2Em3TCubdBJM+azUpN6iPT+NQ5Eq8qlxxrmFg6mdn/gKvedmFhu6FOVpXepMK8Rwxbe7zo+F27T6IRYcMQXSV0TrO484ZN/pQGrpIwQj/x8jVkH1BQBB3F6ll/ha6ZS2BEgE4RA99TPHrbMcWpw+SZRYpOR7bJ8/qgt2g07nvSrLY4950wLi02EOPU1wLo9uRUBpxj27NUYOIJAtDX5hnFojRYmmYtz96f8eCuq2nNwIDAQAB","crt":"MIICnTCCAYUCBgGh+JK/MDANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdqZ3JvdXBzMB4XDTI2MTEyMDEwNDcwOVoXDTI3MDExOTEwNDg0OFowEjEQMA4GA1UEAwwHamdyb3VwczCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMSAeWW4fZD0jbocSAsUx2/2lsDObOK0vNGGKOba7BAfegyJH3J6ZKs8TBw3zkhF3eiFc+bQsYSoZjrGSDLfM3QtbdHL00583h6ZFTaTb46RdhJt0wrm3QSTPms1KTeoj0/jUORKvKpcca5hYOpnZ/4Cr3nZhYbuhTlaV3qTCvEcMW3u86Phdu0+iEWHDEF0ldE6zuPOGTf6UBq6SMEI/8fI1ZB9QUAQdxepZf4WumUtgRIBOEQPfUzx62zHFqcPkmUWKTke2yfP6oLdoNO570qy2OPedMC4tNhDj1NcC6PbkVAacY9uzVGDiCQLQ1+YZxaI0WJpmLc/en/HgrqtpzcCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAZ4oVq8oWetCWH6wKtsv4AfSVhSrT0AVnsj+znPypSPJf8Ch1WN4h6IZGcIF7R1XvdFndEj75cZ3nExTifwS9IXKkLFdmFlxmlXGnfUiM5u2SIoXfzfYij5V+TT31QDrSv0i2wZOeIruZf7xzmKZm2ZQ5yxXT43+al5QFyAWjJOkwj01Zg09MzZKV4lw3TGpNpDoTN6W5zjSpvHp8hK516KJ4lP8wkr079AsMxm3OJZH79J7t4mrfgbG8giH945xx8wBJYSAWFPxEbMN9w/n6+pHahyWQtInMq3STgCDLdKHe4FBtd8qIs3l/VZYngjR6kfCzHq/yauisd0SfbO4ceA==","alias":"5a4b3a5c-e9c0-4c94-9ee2-7bd6a3c0f96c","generatedMillis":1795171729276}	0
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
e9e2ece3-9b24-48ef-9537-e0f9c46b2f08	+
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
-- Name: idx_offline_uss_by_broker_session_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_uss_by_broker_session_id ON public.offline_user_session USING btree (broker_session_id, realm_id);


--
-- Name: idx_offline_uss_by_last_session_refresh; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_uss_by_last_session_refresh ON public.offline_user_session USING btree (realm_id, offline_flag, last_session_refresh);


--
-- Name: idx_offline_uss_by_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_uss_by_user ON public.offline_user_session USING btree (user_id, realm_id, offline_flag);


--
-- Name: idx_org_domain_org_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_org_domain_org_id ON public.org_domain USING btree (org_id);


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


