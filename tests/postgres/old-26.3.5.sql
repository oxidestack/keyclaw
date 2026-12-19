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
fc2831c3-56a0-4a69-8092-ece8e0a511eb	\N	auth-cookie	17cb7d2b-a522-4b50-93ae-489251f79a4d	4ef1950f-dea2-46fb-839b-a849713b52a0	2	10	f	\N	\N
09e265b2-9e38-4371-804e-28103b1e512a	\N	auth-spnego	17cb7d2b-a522-4b50-93ae-489251f79a4d	4ef1950f-dea2-46fb-839b-a849713b52a0	3	20	f	\N	\N
5bde11a9-3cb6-47d4-94e5-39169a28e4b8	\N	identity-provider-redirector	17cb7d2b-a522-4b50-93ae-489251f79a4d	4ef1950f-dea2-46fb-839b-a849713b52a0	2	25	f	\N	\N
a9ad8cbd-26b3-404f-bb55-91349e74ae8f	\N	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	4ef1950f-dea2-46fb-839b-a849713b52a0	2	30	t	13025f26-7e08-4c6b-b050-110b029f30bb	\N
7f4a0754-4502-436a-be32-787de0f08a44	\N	auth-username-password-form	17cb7d2b-a522-4b50-93ae-489251f79a4d	13025f26-7e08-4c6b-b050-110b029f30bb	0	10	f	\N	\N
56169775-0ca7-4438-8717-1d75c7cbbe4b	\N	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	13025f26-7e08-4c6b-b050-110b029f30bb	1	20	t	0438311b-e2a3-4494-8631-40cf182365d3	\N
0cc6fecd-1ed3-41f7-ad98-53e580fb7b20	\N	conditional-user-configured	17cb7d2b-a522-4b50-93ae-489251f79a4d	0438311b-e2a3-4494-8631-40cf182365d3	0	10	f	\N	\N
a8dd3038-8901-406b-995b-c0eadcd6f76e	\N	auth-otp-form	17cb7d2b-a522-4b50-93ae-489251f79a4d	0438311b-e2a3-4494-8631-40cf182365d3	2	20	f	\N	\N
bc81011a-99a7-4fae-b0c6-d7840bae543f	\N	webauthn-authenticator	17cb7d2b-a522-4b50-93ae-489251f79a4d	0438311b-e2a3-4494-8631-40cf182365d3	3	30	f	\N	\N
ff091830-358e-4bc2-816d-6c72c678c6d6	\N	auth-recovery-authn-code-form	17cb7d2b-a522-4b50-93ae-489251f79a4d	0438311b-e2a3-4494-8631-40cf182365d3	3	40	f	\N	\N
2b0cef4d-af21-46af-8c36-0d77df3a25f8	\N	direct-grant-validate-username	17cb7d2b-a522-4b50-93ae-489251f79a4d	cf1efd29-dadb-415f-81b7-71c1e3f64bdf	0	10	f	\N	\N
ffcbc1cc-1669-497c-93c5-95e586866854	\N	direct-grant-validate-password	17cb7d2b-a522-4b50-93ae-489251f79a4d	cf1efd29-dadb-415f-81b7-71c1e3f64bdf	0	20	f	\N	\N
3dd258ff-f0e6-4135-8d84-4b706efbd588	\N	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	cf1efd29-dadb-415f-81b7-71c1e3f64bdf	1	30	t	de272e77-5719-45a9-8f39-91ca9de24938	\N
bda0000d-e2a8-4046-a078-dbf84c1b7d6c	\N	conditional-user-configured	17cb7d2b-a522-4b50-93ae-489251f79a4d	de272e77-5719-45a9-8f39-91ca9de24938	0	10	f	\N	\N
c2bb1b2c-f1a4-4e39-bb58-b22e1a388ac6	\N	direct-grant-validate-otp	17cb7d2b-a522-4b50-93ae-489251f79a4d	de272e77-5719-45a9-8f39-91ca9de24938	0	20	f	\N	\N
a73946e1-e591-40bd-a529-cd600c86cadf	\N	registration-page-form	17cb7d2b-a522-4b50-93ae-489251f79a4d	d572c432-2e26-4292-b447-426e16918fb4	0	10	t	fb71b960-699b-4c2c-bdc7-d5b7f5d079ae	\N
07d893ad-dcdc-4841-b264-6e5e1974d6fa	\N	registration-user-creation	17cb7d2b-a522-4b50-93ae-489251f79a4d	fb71b960-699b-4c2c-bdc7-d5b7f5d079ae	0	20	f	\N	\N
4a761f54-614b-4aea-bb99-5f2986a96b7d	\N	registration-password-action	17cb7d2b-a522-4b50-93ae-489251f79a4d	fb71b960-699b-4c2c-bdc7-d5b7f5d079ae	0	50	f	\N	\N
cc2b94dd-ca1c-470e-9962-b467cdb37180	\N	registration-recaptcha-action	17cb7d2b-a522-4b50-93ae-489251f79a4d	fb71b960-699b-4c2c-bdc7-d5b7f5d079ae	3	60	f	\N	\N
a17c16c4-ad74-42a3-a25a-3fb477b54bb7	\N	registration-terms-and-conditions	17cb7d2b-a522-4b50-93ae-489251f79a4d	fb71b960-699b-4c2c-bdc7-d5b7f5d079ae	3	70	f	\N	\N
a5489c74-e5f9-46ff-acc8-8e7467f848ed	\N	reset-credentials-choose-user	17cb7d2b-a522-4b50-93ae-489251f79a4d	6b998911-6144-4037-8a77-18e1e62bbe71	0	10	f	\N	\N
0f8de550-7cb3-4995-bddc-e9e1c6320349	\N	reset-credential-email	17cb7d2b-a522-4b50-93ae-489251f79a4d	6b998911-6144-4037-8a77-18e1e62bbe71	0	20	f	\N	\N
03ddc1a3-6ef2-4aa3-973a-5c5828ad80be	\N	reset-password	17cb7d2b-a522-4b50-93ae-489251f79a4d	6b998911-6144-4037-8a77-18e1e62bbe71	0	30	f	\N	\N
a3a9dd6f-d0da-45a6-b6ee-95bb68dd71a6	\N	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	6b998911-6144-4037-8a77-18e1e62bbe71	1	40	t	71a036b9-524c-462c-b017-fe9d297c24c5	\N
5af4c4be-e058-4d18-bad9-e4a158d97bcb	\N	conditional-user-configured	17cb7d2b-a522-4b50-93ae-489251f79a4d	71a036b9-524c-462c-b017-fe9d297c24c5	0	10	f	\N	\N
88698935-f54c-4773-ba02-7f0a64917e2d	\N	reset-otp	17cb7d2b-a522-4b50-93ae-489251f79a4d	71a036b9-524c-462c-b017-fe9d297c24c5	0	20	f	\N	\N
164ea369-1c01-46a1-8e9a-07619cf62291	\N	client-secret	17cb7d2b-a522-4b50-93ae-489251f79a4d	0c68ce79-1e46-4700-952c-599d6dbd72d1	2	10	f	\N	\N
d5608699-43dd-4ce6-b825-0a24b98b5dca	\N	client-jwt	17cb7d2b-a522-4b50-93ae-489251f79a4d	0c68ce79-1e46-4700-952c-599d6dbd72d1	2	20	f	\N	\N
d42034c8-e42c-48e6-9718-b6b389f7cf4a	\N	client-secret-jwt	17cb7d2b-a522-4b50-93ae-489251f79a4d	0c68ce79-1e46-4700-952c-599d6dbd72d1	2	30	f	\N	\N
0fbb99bc-d7b8-4102-8102-f099cbbe2c12	\N	client-x509	17cb7d2b-a522-4b50-93ae-489251f79a4d	0c68ce79-1e46-4700-952c-599d6dbd72d1	2	40	f	\N	\N
b0bf34c4-d184-466f-b53d-a1f04ec09a48	\N	idp-review-profile	17cb7d2b-a522-4b50-93ae-489251f79a4d	8ffc347b-df20-4add-b20c-bc4d6668c83d	0	10	f	\N	4d4f85f2-ba53-4e07-b5c5-1d892171318b
c96dc83e-5907-4f4b-8c21-ee621f83be99	\N	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	8ffc347b-df20-4add-b20c-bc4d6668c83d	0	20	t	b8345246-662d-498e-92ef-27c9014c15e0	\N
326f7a9d-bedb-449d-905a-10f7abbb02a4	\N	idp-create-user-if-unique	17cb7d2b-a522-4b50-93ae-489251f79a4d	b8345246-662d-498e-92ef-27c9014c15e0	2	10	f	\N	699ec082-1600-4bf1-8eb4-98c1b9b88468
9910daf4-0c62-4724-998a-8bb5b87a71f8	\N	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	b8345246-662d-498e-92ef-27c9014c15e0	2	20	t	61af8229-dde8-4b67-97f6-a84427a3a5ab	\N
3067515b-be06-42b0-aba4-9b7423fc4832	\N	idp-confirm-link	17cb7d2b-a522-4b50-93ae-489251f79a4d	61af8229-dde8-4b67-97f6-a84427a3a5ab	0	10	f	\N	\N
d4413c17-4ad1-42c4-9222-e0878742c910	\N	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	61af8229-dde8-4b67-97f6-a84427a3a5ab	0	20	t	820c2b73-12d4-4697-bb5d-5ab20d8f6005	\N
8cbdd209-e118-4b87-9022-2a4a68e43525	\N	idp-email-verification	17cb7d2b-a522-4b50-93ae-489251f79a4d	820c2b73-12d4-4697-bb5d-5ab20d8f6005	2	10	f	\N	\N
64df95c6-787b-491e-993d-473635f750f0	\N	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	820c2b73-12d4-4697-bb5d-5ab20d8f6005	2	20	t	d45a6b1b-57b0-4bf4-8e4a-973aeb3b4a96	\N
9f2d3932-a505-4538-807e-10f5e092a47e	\N	idp-username-password-form	17cb7d2b-a522-4b50-93ae-489251f79a4d	d45a6b1b-57b0-4bf4-8e4a-973aeb3b4a96	0	10	f	\N	\N
0b48a6a9-01ff-45f9-b65c-1be1e8dfcf09	\N	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	d45a6b1b-57b0-4bf4-8e4a-973aeb3b4a96	1	20	t	fdac2a43-54e5-4f4a-898e-829414f74d2c	\N
4d2e8232-1213-4e26-a286-a3f96e291a82	\N	conditional-user-configured	17cb7d2b-a522-4b50-93ae-489251f79a4d	fdac2a43-54e5-4f4a-898e-829414f74d2c	0	10	f	\N	\N
38daaf09-5b6a-4184-82ca-1bfa38aa9092	\N	auth-otp-form	17cb7d2b-a522-4b50-93ae-489251f79a4d	fdac2a43-54e5-4f4a-898e-829414f74d2c	2	20	f	\N	\N
010a02ff-1548-44f6-b561-995b5ac7e330	\N	webauthn-authenticator	17cb7d2b-a522-4b50-93ae-489251f79a4d	fdac2a43-54e5-4f4a-898e-829414f74d2c	3	30	f	\N	\N
fd83e913-6279-4691-a957-78622bae04cf	\N	auth-recovery-authn-code-form	17cb7d2b-a522-4b50-93ae-489251f79a4d	fdac2a43-54e5-4f4a-898e-829414f74d2c	3	40	f	\N	\N
ae732448-766c-404b-b48c-639c3715b60a	\N	http-basic-authenticator	17cb7d2b-a522-4b50-93ae-489251f79a4d	c2127e00-a7e7-4be3-ae49-b444efc6b2d2	0	10	f	\N	\N
cc6b0a88-3121-4172-b0ca-848e627af997	\N	docker-http-basic-authenticator	17cb7d2b-a522-4b50-93ae-489251f79a4d	b41864d6-0cdc-4ca0-8b56-94a24e950c8e	0	10	f	\N	\N
\.


--
-- Data for Name: authentication_flow; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_flow (id, alias, description, realm_id, provider_id, top_level, built_in) FROM stdin;
4ef1950f-dea2-46fb-839b-a849713b52a0	browser	Browser based authentication	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	t	t
13025f26-7e08-4c6b-b050-110b029f30bb	forms	Username, password, otp and other auth forms.	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	f	t
0438311b-e2a3-4494-8631-40cf182365d3	Browser - Conditional 2FA	Flow to determine if any 2FA is required for the authentication	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	f	t
cf1efd29-dadb-415f-81b7-71c1e3f64bdf	direct grant	OpenID Connect Resource Owner Grant	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	t	t
de272e77-5719-45a9-8f39-91ca9de24938	Direct Grant - Conditional OTP	Flow to determine if the OTP is required for the authentication	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	f	t
d572c432-2e26-4292-b447-426e16918fb4	registration	Registration flow	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	t	t
fb71b960-699b-4c2c-bdc7-d5b7f5d079ae	registration form	Registration form	17cb7d2b-a522-4b50-93ae-489251f79a4d	form-flow	f	t
6b998911-6144-4037-8a77-18e1e62bbe71	reset credentials	Reset credentials for a user if they forgot their password or something	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	t	t
71a036b9-524c-462c-b017-fe9d297c24c5	Reset - Conditional OTP	Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	f	t
0c68ce79-1e46-4700-952c-599d6dbd72d1	clients	Base authentication for clients	17cb7d2b-a522-4b50-93ae-489251f79a4d	client-flow	t	t
8ffc347b-df20-4add-b20c-bc4d6668c83d	first broker login	Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	t	t
b8345246-662d-498e-92ef-27c9014c15e0	User creation or linking	Flow for the existing/non-existing user alternatives	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	f	t
61af8229-dde8-4b67-97f6-a84427a3a5ab	Handle Existing Account	Handle what to do if there is existing account with same email/username like authenticated identity provider	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	f	t
820c2b73-12d4-4697-bb5d-5ab20d8f6005	Account verification options	Method with which to verity the existing account	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	f	t
d45a6b1b-57b0-4bf4-8e4a-973aeb3b4a96	Verify Existing Account by Re-authentication	Reauthentication of existing account	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	f	t
fdac2a43-54e5-4f4a-898e-829414f74d2c	First broker login - Conditional 2FA	Flow to determine if any 2FA is required for the authentication	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	f	t
c2127e00-a7e7-4be3-ae49-b444efc6b2d2	saml ecp	SAML ECP Profile Authentication Flow	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	t	t
b41864d6-0cdc-4ca0-8b56-94a24e950c8e	docker auth	Used by Docker clients to authenticate against the IDP	17cb7d2b-a522-4b50-93ae-489251f79a4d	basic-flow	t	t
\.


--
-- Data for Name: authenticator_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config (id, alias, realm_id) FROM stdin;
4d4f85f2-ba53-4e07-b5c5-1d892171318b	review profile config	17cb7d2b-a522-4b50-93ae-489251f79a4d
699ec082-1600-4bf1-8eb4-98c1b9b88468	create unique user config	17cb7d2b-a522-4b50-93ae-489251f79a4d
\.


--
-- Data for Name: authenticator_config_entry; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config_entry (authenticator_id, value, name) FROM stdin;
4d4f85f2-ba53-4e07-b5c5-1d892171318b	missing	update.profile.on.first.login
699ec082-1600-4bf1-8eb4-98c1b9b88468	false	require.password.update.after.registration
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
89ebbf1b-144e-436d-b46e-b04abf7c596b	t	f	master-realm	0	f	\N	\N	t	\N	f	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N	0	f	f	master Realm	f	client-secret	\N	\N	\N	t	f	f	f
8d582044-afec-4722-b97d-1df73c1d199a	t	f	account	0	t	\N	/realms/master/account/	f	\N	f	17cb7d2b-a522-4b50-93ae-489251f79a4d	openid-connect	0	f	f	${client_account}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
fc7e5a54-0957-4881-8c1f-1f42601696f1	t	f	account-console	0	t	\N	/realms/master/account/	f	\N	f	17cb7d2b-a522-4b50-93ae-489251f79a4d	openid-connect	0	f	f	${client_account-console}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
d5e265b6-5638-4d69-ab44-29061a3e5027	t	f	broker	0	f	\N	\N	t	\N	f	17cb7d2b-a522-4b50-93ae-489251f79a4d	openid-connect	0	f	f	${client_broker}	f	client-secret	\N	\N	\N	t	f	f	f
68c1c74c-0b82-4e00-807a-24229e49f2e3	t	t	security-admin-console	0	t	\N	/admin/master/console/	f	\N	f	17cb7d2b-a522-4b50-93ae-489251f79a4d	openid-connect	0	f	f	${client_security-admin-console}	f	client-secret	${authAdminUrl}	\N	\N	t	f	f	f
71b9bf4f-2661-4299-b486-e4ac27bdf33c	t	t	admin-cli	0	t	\N	\N	f	\N	f	17cb7d2b-a522-4b50-93ae-489251f79a4d	openid-connect	0	f	f	${client_admin-cli}	f	client-secret	\N	\N	\N	f	f	t	f
\.


--
-- Data for Name: client_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_attributes (client_id, name, value) FROM stdin;
8d582044-afec-4722-b97d-1df73c1d199a	post.logout.redirect.uris	+
fc7e5a54-0957-4881-8c1f-1f42601696f1	post.logout.redirect.uris	+
fc7e5a54-0957-4881-8c1f-1f42601696f1	pkce.code.challenge.method	S256
68c1c74c-0b82-4e00-807a-24229e49f2e3	post.logout.redirect.uris	+
68c1c74c-0b82-4e00-807a-24229e49f2e3	pkce.code.challenge.method	S256
68c1c74c-0b82-4e00-807a-24229e49f2e3	client.use.lightweight.access.token.enabled	true
71b9bf4f-2661-4299-b486-e4ac27bdf33c	client.use.lightweight.access.token.enabled	true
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
584fe709-dd91-414f-93d5-b0c2fdcfb4b5	offline_access	17cb7d2b-a522-4b50-93ae-489251f79a4d	OpenID Connect built-in scope: offline_access	openid-connect
934109a1-d123-49c9-b6db-f3902a269968	role_list	17cb7d2b-a522-4b50-93ae-489251f79a4d	SAML role list	saml
04de901b-8233-4b2f-a4f8-53250b002f05	saml_organization	17cb7d2b-a522-4b50-93ae-489251f79a4d	Organization Membership	saml
a452b8f6-9ff5-4277-8c9d-e205cdb96020	profile	17cb7d2b-a522-4b50-93ae-489251f79a4d	OpenID Connect built-in scope: profile	openid-connect
ac80576d-547a-4c99-89ba-c88539f91127	email	17cb7d2b-a522-4b50-93ae-489251f79a4d	OpenID Connect built-in scope: email	openid-connect
2694dd86-bc06-4379-81ba-31c6ecba3640	address	17cb7d2b-a522-4b50-93ae-489251f79a4d	OpenID Connect built-in scope: address	openid-connect
7f16b6a9-f5af-44c4-8394-ddde13a0b49e	phone	17cb7d2b-a522-4b50-93ae-489251f79a4d	OpenID Connect built-in scope: phone	openid-connect
27b286bd-4c50-4358-9fe9-7af3972ee3b2	roles	17cb7d2b-a522-4b50-93ae-489251f79a4d	OpenID Connect scope for add user roles to the access token	openid-connect
424a617f-894a-492c-8790-da58f91b4355	web-origins	17cb7d2b-a522-4b50-93ae-489251f79a4d	OpenID Connect scope for add allowed web origins to the access token	openid-connect
21371803-e1d5-495c-b475-972463d313aa	microprofile-jwt	17cb7d2b-a522-4b50-93ae-489251f79a4d	Microprofile - JWT built-in scope	openid-connect
e6a35200-ad98-4179-890e-48ccd4cd73d8	acr	17cb7d2b-a522-4b50-93ae-489251f79a4d	OpenID Connect scope for add acr (authentication context class reference) to the token	openid-connect
8b41eec0-44cf-444f-a0a3-88c3cf711abe	basic	17cb7d2b-a522-4b50-93ae-489251f79a4d	OpenID Connect scope for add all basic claims to the token	openid-connect
24e6c8ac-63f6-4f02-9fe0-befc78f833c1	service_account	17cb7d2b-a522-4b50-93ae-489251f79a4d	Specific scope for a client enabled for service accounts	openid-connect
c1341eba-a523-4035-962e-d37c52eed183	organization	17cb7d2b-a522-4b50-93ae-489251f79a4d	Additional claims about the organization a subject belongs to	openid-connect
\.


--
-- Data for Name: client_scope_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_attributes (scope_id, value, name) FROM stdin;
584fe709-dd91-414f-93d5-b0c2fdcfb4b5	true	display.on.consent.screen
584fe709-dd91-414f-93d5-b0c2fdcfb4b5	${offlineAccessScopeConsentText}	consent.screen.text
934109a1-d123-49c9-b6db-f3902a269968	true	display.on.consent.screen
934109a1-d123-49c9-b6db-f3902a269968	${samlRoleListScopeConsentText}	consent.screen.text
04de901b-8233-4b2f-a4f8-53250b002f05	false	display.on.consent.screen
a452b8f6-9ff5-4277-8c9d-e205cdb96020	true	display.on.consent.screen
a452b8f6-9ff5-4277-8c9d-e205cdb96020	${profileScopeConsentText}	consent.screen.text
a452b8f6-9ff5-4277-8c9d-e205cdb96020	true	include.in.token.scope
ac80576d-547a-4c99-89ba-c88539f91127	true	display.on.consent.screen
ac80576d-547a-4c99-89ba-c88539f91127	${emailScopeConsentText}	consent.screen.text
ac80576d-547a-4c99-89ba-c88539f91127	true	include.in.token.scope
2694dd86-bc06-4379-81ba-31c6ecba3640	true	display.on.consent.screen
2694dd86-bc06-4379-81ba-31c6ecba3640	${addressScopeConsentText}	consent.screen.text
2694dd86-bc06-4379-81ba-31c6ecba3640	true	include.in.token.scope
7f16b6a9-f5af-44c4-8394-ddde13a0b49e	true	display.on.consent.screen
7f16b6a9-f5af-44c4-8394-ddde13a0b49e	${phoneScopeConsentText}	consent.screen.text
7f16b6a9-f5af-44c4-8394-ddde13a0b49e	true	include.in.token.scope
27b286bd-4c50-4358-9fe9-7af3972ee3b2	true	display.on.consent.screen
27b286bd-4c50-4358-9fe9-7af3972ee3b2	${rolesScopeConsentText}	consent.screen.text
27b286bd-4c50-4358-9fe9-7af3972ee3b2	false	include.in.token.scope
424a617f-894a-492c-8790-da58f91b4355	false	display.on.consent.screen
424a617f-894a-492c-8790-da58f91b4355		consent.screen.text
424a617f-894a-492c-8790-da58f91b4355	false	include.in.token.scope
21371803-e1d5-495c-b475-972463d313aa	false	display.on.consent.screen
21371803-e1d5-495c-b475-972463d313aa	true	include.in.token.scope
e6a35200-ad98-4179-890e-48ccd4cd73d8	false	display.on.consent.screen
e6a35200-ad98-4179-890e-48ccd4cd73d8	false	include.in.token.scope
8b41eec0-44cf-444f-a0a3-88c3cf711abe	false	display.on.consent.screen
8b41eec0-44cf-444f-a0a3-88c3cf711abe	false	include.in.token.scope
24e6c8ac-63f6-4f02-9fe0-befc78f833c1	false	display.on.consent.screen
24e6c8ac-63f6-4f02-9fe0-befc78f833c1	false	include.in.token.scope
c1341eba-a523-4035-962e-d37c52eed183	true	display.on.consent.screen
c1341eba-a523-4035-962e-d37c52eed183	${organizationScopeConsentText}	consent.screen.text
c1341eba-a523-4035-962e-d37c52eed183	true	include.in.token.scope
\.


--
-- Data for Name: client_scope_client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_client (client_id, scope_id, default_scope) FROM stdin;
8d582044-afec-4722-b97d-1df73c1d199a	8b41eec0-44cf-444f-a0a3-88c3cf711abe	t
8d582044-afec-4722-b97d-1df73c1d199a	424a617f-894a-492c-8790-da58f91b4355	t
8d582044-afec-4722-b97d-1df73c1d199a	e6a35200-ad98-4179-890e-48ccd4cd73d8	t
8d582044-afec-4722-b97d-1df73c1d199a	ac80576d-547a-4c99-89ba-c88539f91127	t
8d582044-afec-4722-b97d-1df73c1d199a	a452b8f6-9ff5-4277-8c9d-e205cdb96020	t
8d582044-afec-4722-b97d-1df73c1d199a	27b286bd-4c50-4358-9fe9-7af3972ee3b2	t
8d582044-afec-4722-b97d-1df73c1d199a	584fe709-dd91-414f-93d5-b0c2fdcfb4b5	f
8d582044-afec-4722-b97d-1df73c1d199a	7f16b6a9-f5af-44c4-8394-ddde13a0b49e	f
8d582044-afec-4722-b97d-1df73c1d199a	c1341eba-a523-4035-962e-d37c52eed183	f
8d582044-afec-4722-b97d-1df73c1d199a	21371803-e1d5-495c-b475-972463d313aa	f
8d582044-afec-4722-b97d-1df73c1d199a	2694dd86-bc06-4379-81ba-31c6ecba3640	f
fc7e5a54-0957-4881-8c1f-1f42601696f1	8b41eec0-44cf-444f-a0a3-88c3cf711abe	t
fc7e5a54-0957-4881-8c1f-1f42601696f1	424a617f-894a-492c-8790-da58f91b4355	t
fc7e5a54-0957-4881-8c1f-1f42601696f1	e6a35200-ad98-4179-890e-48ccd4cd73d8	t
fc7e5a54-0957-4881-8c1f-1f42601696f1	ac80576d-547a-4c99-89ba-c88539f91127	t
fc7e5a54-0957-4881-8c1f-1f42601696f1	a452b8f6-9ff5-4277-8c9d-e205cdb96020	t
fc7e5a54-0957-4881-8c1f-1f42601696f1	27b286bd-4c50-4358-9fe9-7af3972ee3b2	t
fc7e5a54-0957-4881-8c1f-1f42601696f1	584fe709-dd91-414f-93d5-b0c2fdcfb4b5	f
fc7e5a54-0957-4881-8c1f-1f42601696f1	7f16b6a9-f5af-44c4-8394-ddde13a0b49e	f
fc7e5a54-0957-4881-8c1f-1f42601696f1	c1341eba-a523-4035-962e-d37c52eed183	f
fc7e5a54-0957-4881-8c1f-1f42601696f1	21371803-e1d5-495c-b475-972463d313aa	f
fc7e5a54-0957-4881-8c1f-1f42601696f1	2694dd86-bc06-4379-81ba-31c6ecba3640	f
71b9bf4f-2661-4299-b486-e4ac27bdf33c	8b41eec0-44cf-444f-a0a3-88c3cf711abe	t
71b9bf4f-2661-4299-b486-e4ac27bdf33c	424a617f-894a-492c-8790-da58f91b4355	t
71b9bf4f-2661-4299-b486-e4ac27bdf33c	e6a35200-ad98-4179-890e-48ccd4cd73d8	t
71b9bf4f-2661-4299-b486-e4ac27bdf33c	ac80576d-547a-4c99-89ba-c88539f91127	t
71b9bf4f-2661-4299-b486-e4ac27bdf33c	a452b8f6-9ff5-4277-8c9d-e205cdb96020	t
71b9bf4f-2661-4299-b486-e4ac27bdf33c	27b286bd-4c50-4358-9fe9-7af3972ee3b2	t
71b9bf4f-2661-4299-b486-e4ac27bdf33c	584fe709-dd91-414f-93d5-b0c2fdcfb4b5	f
71b9bf4f-2661-4299-b486-e4ac27bdf33c	7f16b6a9-f5af-44c4-8394-ddde13a0b49e	f
71b9bf4f-2661-4299-b486-e4ac27bdf33c	c1341eba-a523-4035-962e-d37c52eed183	f
71b9bf4f-2661-4299-b486-e4ac27bdf33c	21371803-e1d5-495c-b475-972463d313aa	f
71b9bf4f-2661-4299-b486-e4ac27bdf33c	2694dd86-bc06-4379-81ba-31c6ecba3640	f
d5e265b6-5638-4d69-ab44-29061a3e5027	8b41eec0-44cf-444f-a0a3-88c3cf711abe	t
d5e265b6-5638-4d69-ab44-29061a3e5027	424a617f-894a-492c-8790-da58f91b4355	t
d5e265b6-5638-4d69-ab44-29061a3e5027	e6a35200-ad98-4179-890e-48ccd4cd73d8	t
d5e265b6-5638-4d69-ab44-29061a3e5027	ac80576d-547a-4c99-89ba-c88539f91127	t
d5e265b6-5638-4d69-ab44-29061a3e5027	a452b8f6-9ff5-4277-8c9d-e205cdb96020	t
d5e265b6-5638-4d69-ab44-29061a3e5027	27b286bd-4c50-4358-9fe9-7af3972ee3b2	t
d5e265b6-5638-4d69-ab44-29061a3e5027	584fe709-dd91-414f-93d5-b0c2fdcfb4b5	f
d5e265b6-5638-4d69-ab44-29061a3e5027	7f16b6a9-f5af-44c4-8394-ddde13a0b49e	f
d5e265b6-5638-4d69-ab44-29061a3e5027	c1341eba-a523-4035-962e-d37c52eed183	f
d5e265b6-5638-4d69-ab44-29061a3e5027	21371803-e1d5-495c-b475-972463d313aa	f
d5e265b6-5638-4d69-ab44-29061a3e5027	2694dd86-bc06-4379-81ba-31c6ecba3640	f
89ebbf1b-144e-436d-b46e-b04abf7c596b	8b41eec0-44cf-444f-a0a3-88c3cf711abe	t
89ebbf1b-144e-436d-b46e-b04abf7c596b	424a617f-894a-492c-8790-da58f91b4355	t
89ebbf1b-144e-436d-b46e-b04abf7c596b	e6a35200-ad98-4179-890e-48ccd4cd73d8	t
89ebbf1b-144e-436d-b46e-b04abf7c596b	ac80576d-547a-4c99-89ba-c88539f91127	t
89ebbf1b-144e-436d-b46e-b04abf7c596b	a452b8f6-9ff5-4277-8c9d-e205cdb96020	t
89ebbf1b-144e-436d-b46e-b04abf7c596b	27b286bd-4c50-4358-9fe9-7af3972ee3b2	t
89ebbf1b-144e-436d-b46e-b04abf7c596b	584fe709-dd91-414f-93d5-b0c2fdcfb4b5	f
89ebbf1b-144e-436d-b46e-b04abf7c596b	7f16b6a9-f5af-44c4-8394-ddde13a0b49e	f
89ebbf1b-144e-436d-b46e-b04abf7c596b	c1341eba-a523-4035-962e-d37c52eed183	f
89ebbf1b-144e-436d-b46e-b04abf7c596b	21371803-e1d5-495c-b475-972463d313aa	f
89ebbf1b-144e-436d-b46e-b04abf7c596b	2694dd86-bc06-4379-81ba-31c6ecba3640	f
68c1c74c-0b82-4e00-807a-24229e49f2e3	8b41eec0-44cf-444f-a0a3-88c3cf711abe	t
68c1c74c-0b82-4e00-807a-24229e49f2e3	424a617f-894a-492c-8790-da58f91b4355	t
68c1c74c-0b82-4e00-807a-24229e49f2e3	e6a35200-ad98-4179-890e-48ccd4cd73d8	t
68c1c74c-0b82-4e00-807a-24229e49f2e3	ac80576d-547a-4c99-89ba-c88539f91127	t
68c1c74c-0b82-4e00-807a-24229e49f2e3	a452b8f6-9ff5-4277-8c9d-e205cdb96020	t
68c1c74c-0b82-4e00-807a-24229e49f2e3	27b286bd-4c50-4358-9fe9-7af3972ee3b2	t
68c1c74c-0b82-4e00-807a-24229e49f2e3	584fe709-dd91-414f-93d5-b0c2fdcfb4b5	f
68c1c74c-0b82-4e00-807a-24229e49f2e3	7f16b6a9-f5af-44c4-8394-ddde13a0b49e	f
68c1c74c-0b82-4e00-807a-24229e49f2e3	c1341eba-a523-4035-962e-d37c52eed183	f
68c1c74c-0b82-4e00-807a-24229e49f2e3	21371803-e1d5-495c-b475-972463d313aa	f
68c1c74c-0b82-4e00-807a-24229e49f2e3	2694dd86-bc06-4379-81ba-31c6ecba3640	f
\.


--
-- Data for Name: client_scope_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_role_mapping (scope_id, role_id) FROM stdin;
584fe709-dd91-414f-93d5-b0c2fdcfb4b5	6c8b1af7-403b-48f7-816d-59ac05c46b8c
\.


--
-- Data for Name: component; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component (id, name, parent_id, provider_id, provider_type, realm_id, sub_type) FROM stdin;
7cc45107-666e-4a9a-ab3d-6f52001ba3e9	Trusted Hosts	17cb7d2b-a522-4b50-93ae-489251f79a4d	trusted-hosts	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	anonymous
d883e760-cac5-4d52-8968-3ca7fba50ee8	Consent Required	17cb7d2b-a522-4b50-93ae-489251f79a4d	consent-required	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	anonymous
7a9c3ad9-69f6-4bdd-adb9-25e6dd5d705c	Full Scope Disabled	17cb7d2b-a522-4b50-93ae-489251f79a4d	scope	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	anonymous
6777885d-27d9-4eb8-824c-e68f70780dc2	Max Clients Limit	17cb7d2b-a522-4b50-93ae-489251f79a4d	max-clients	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	anonymous
aa611488-c47a-4b56-b75e-38ebb16930e5	Allowed Protocol Mapper Types	17cb7d2b-a522-4b50-93ae-489251f79a4d	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	anonymous
23c4efe9-6f74-48b1-84b2-9871f30d9696	Allowed Client Scopes	17cb7d2b-a522-4b50-93ae-489251f79a4d	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	anonymous
6b90538e-bd6f-4239-badf-daa6e993ae6d	Allowed Protocol Mapper Types	17cb7d2b-a522-4b50-93ae-489251f79a4d	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	authenticated
44575374-dd25-4715-992c-431f790c4c00	Allowed Client Scopes	17cb7d2b-a522-4b50-93ae-489251f79a4d	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	authenticated
d9a65206-9f66-4cb8-b81d-97fa7b09f7b4	rsa-generated	17cb7d2b-a522-4b50-93ae-489251f79a4d	rsa-generated	org.keycloak.keys.KeyProvider	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N
b7beb628-8f42-4d86-b510-fb8548b331ed	rsa-enc-generated	17cb7d2b-a522-4b50-93ae-489251f79a4d	rsa-enc-generated	org.keycloak.keys.KeyProvider	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N
bba674e9-c858-4ba1-ae93-ca230a6cb9b4	hmac-generated-hs512	17cb7d2b-a522-4b50-93ae-489251f79a4d	hmac-generated	org.keycloak.keys.KeyProvider	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N
af2b3b47-9b7d-417a-ab32-0afc51749e77	aes-generated	17cb7d2b-a522-4b50-93ae-489251f79a4d	aes-generated	org.keycloak.keys.KeyProvider	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N
bc5dd252-c75e-41d0-bbe3-f35ddc976bf4	\N	17cb7d2b-a522-4b50-93ae-489251f79a4d	declarative-user-profile	org.keycloak.userprofile.UserProfileProvider	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N
\.


--
-- Data for Name: component_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component_config (id, component_id, name, value) FROM stdin;
36bbc62f-cd9d-4955-b7d2-c913f17728b7	7cc45107-666e-4a9a-ab3d-6f52001ba3e9	host-sending-registration-request-must-match	true
4c9f6a81-9fca-4186-859a-e5b80f616c76	7cc45107-666e-4a9a-ab3d-6f52001ba3e9	client-uris-must-match	true
ad6dd497-167c-40c7-ac92-bfbf2259abbd	6777885d-27d9-4eb8-824c-e68f70780dc2	max-clients	200
8db3d2a3-7652-44bc-bfe5-749ef2456585	23c4efe9-6f74-48b1-84b2-9871f30d9696	allow-default-scopes	true
966d418c-ee31-46f5-9ce8-ff6542237511	44575374-dd25-4715-992c-431f790c4c00	allow-default-scopes	true
cd626a72-9090-406a-9719-bbd9db7c50bb	aa611488-c47a-4b56-b75e-38ebb16930e5	allowed-protocol-mapper-types	saml-user-attribute-mapper
2440b6d2-7af1-49a8-97ab-1e24c7ab8669	aa611488-c47a-4b56-b75e-38ebb16930e5	allowed-protocol-mapper-types	saml-role-list-mapper
3f1a4efa-5a9c-445e-9e12-5ca4eed0764b	aa611488-c47a-4b56-b75e-38ebb16930e5	allowed-protocol-mapper-types	saml-user-property-mapper
fc7c00ac-2bae-46f8-85ff-c654c994c5bc	aa611488-c47a-4b56-b75e-38ebb16930e5	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
ea634caa-1c94-4932-be46-353244f32291	aa611488-c47a-4b56-b75e-38ebb16930e5	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
030ca651-0cca-417a-a6e4-431eb16eade3	aa611488-c47a-4b56-b75e-38ebb16930e5	allowed-protocol-mapper-types	oidc-full-name-mapper
371ec1fc-f543-43c3-8eed-c0f078bd9ddb	aa611488-c47a-4b56-b75e-38ebb16930e5	allowed-protocol-mapper-types	oidc-address-mapper
4cef5898-6b95-475e-b807-19589d7cda54	aa611488-c47a-4b56-b75e-38ebb16930e5	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
1f50fc32-3b81-4b09-bf65-b48f72e8b3b9	6b90538e-bd6f-4239-badf-daa6e993ae6d	allowed-protocol-mapper-types	saml-user-property-mapper
98bb7483-f175-4ed6-91f6-f6595d4ffab2	6b90538e-bd6f-4239-badf-daa6e993ae6d	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
6b6b91e6-0b9b-4244-a918-70f557d47a98	6b90538e-bd6f-4239-badf-daa6e993ae6d	allowed-protocol-mapper-types	oidc-address-mapper
96042654-928b-43d2-9283-49e6553a347e	6b90538e-bd6f-4239-badf-daa6e993ae6d	allowed-protocol-mapper-types	saml-user-attribute-mapper
0afdb7dd-2d2c-4ff3-8bb4-0823b1db5567	6b90538e-bd6f-4239-badf-daa6e993ae6d	allowed-protocol-mapper-types	oidc-full-name-mapper
0812e25c-c34b-4384-9bcb-be7691f34f0d	6b90538e-bd6f-4239-badf-daa6e993ae6d	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
52b6d12f-7ce1-4a6b-a8e5-f51af9cff146	6b90538e-bd6f-4239-badf-daa6e993ae6d	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
3ea8b3e6-4863-4197-86f0-728f65ce55f0	6b90538e-bd6f-4239-badf-daa6e993ae6d	allowed-protocol-mapper-types	saml-role-list-mapper
430044cf-daf6-47c4-ae58-9ad195bb87d9	bba674e9-c858-4ba1-ae93-ca230a6cb9b4	kid	84ed4324-8174-45e1-9abb-372b8acb25b3
b084c14c-617b-400f-ab15-5e35abe96389	bba674e9-c858-4ba1-ae93-ca230a6cb9b4	priority	100
4edbc669-717b-4fee-9af0-173cf27bc7a5	bba674e9-c858-4ba1-ae93-ca230a6cb9b4	algorithm	HS512
cf751a6c-4925-4192-9623-8dfe913c4f5c	bba674e9-c858-4ba1-ae93-ca230a6cb9b4	secret	I0wuOYOn25j78t-G2S7JXCt_XsX-OJ-aRJ_w7PDtcDMICz6VQitVzwd0ycVx9qDXBmud4MPyE9p0jcmWuNLRmVOJlsC7xT6rE-XL7gHJhursAm_IQM2Vzpu83YeIE8XMhMWLjqfAnLsshGxV4ZnNxzATW_tMGgutDFwsABEQOEc
f86946e6-d3d6-4a93-8120-c19bc17e2b49	af2b3b47-9b7d-417a-ab32-0afc51749e77	kid	ad16580d-5fe8-409c-961c-f314c7322ab7
1b2e8dea-0e8e-410b-9e4a-3e0e7a694049	af2b3b47-9b7d-417a-ab32-0afc51749e77	secret	LL__ZkBwc2rKu_z6nkXp9A
e6adbff6-ab0a-4de7-bec5-ff1b8de707fc	af2b3b47-9b7d-417a-ab32-0afc51749e77	priority	100
9e6cc123-d970-405b-a816-edf08212d443	b7beb628-8f42-4d86-b510-fb8548b331ed	keyUse	ENC
6686de40-7a75-4507-9ab2-15ccb45f5326	b7beb628-8f42-4d86-b510-fb8548b331ed	algorithm	RSA-OAEP
61b5571c-61a7-4148-a068-e8c381aa36e6	b7beb628-8f42-4d86-b510-fb8548b331ed	certificate	MIICmzCCAYMCBgGh+JNMxTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0NzQ1WhcNMzYxMTIwMTA0OTI1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDB5R1ihUJKmrkvgvvbsojFDq5+UmICqfDnXXa6RpKKlVdPTlnBXGunB53y1ymicvA4+xFFdwMMr9ypzOz46YF86qvygETep7SFsWJ4DeLhUwBntfixyW3qXSB/NZfrDTP895nXrtadzKhfnLfTkSok5T7f04M4wbPenvzfgnHc2D6q+ZpqTCqBMSKWxBr9lTaImCDDPzhYI47y5du4S1C54GQ+C5+Hd4XYfb8s9uIn36emKkYXg7zITnPJUh4086ehfVVlXJ5UKyPIFV7tOH0vggDxrifkIqMvxbcu3E/C52vTlX8kSzlKEyuVrxxnTikiO/koUScrtD5pMIk86lFxAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAA4qtZrMrWSfAU67KmqKIlJ0Dj/iFdg8muKUG6Q492m3R3lfoQsDWsSlwkIBAmjH5x7Q522tN6i32Bn2Pw6zTBK9BQMWl32blkKEO93QWv0s/7cyAzSas8iApoENFpf2dmYf5YrY6JNL6WsPrHfHL/AtyBlE8qdSZxzfrTKNIwas+gtLRdD7bwHF5mFQ8EwZFXzBgaccGEPC6qvxmwh/cdBK+CL6zEiNRSESKJGw7Wp6W6ovu0i9r69CBsN8wZbRORIPjtQ2xIrvimuFQoMMIvH5kgZUMmavbaOUqK5kI+CA9vrFtb4e9AqJQl371PcztmV7c99b/4Rhi1z0Z6uZgNc=
89d15e18-3134-4015-95e3-e6604f9d3664	b7beb628-8f42-4d86-b510-fb8548b331ed	privateKey	MIIEpAIBAAKCAQEAweUdYoVCSpq5L4L727KIxQ6uflJiAqnw5112ukaSipVXT05ZwVxrpwed8tcponLwOPsRRXcDDK/cqczs+OmBfOqr8oBE3qe0hbFieA3i4VMAZ7X4sclt6l0gfzWX6w0z/PeZ167WncyoX5y305EqJOU+39ODOMGz3p7834Jx3Ng+qvmaakwqgTEilsQa/ZU2iJggwz84WCOO8uXbuEtQueBkPgufh3eF2H2/LPbiJ9+npipGF4O8yE5zyVIeNPOnoX1VZVyeVCsjyBVe7Th9L4IA8a4n5CKjL8W3LtxPwudr05V/JEs5ShMrla8cZ04pIjv5KFEnK7Q+aTCJPOpRcQIDAQABAoIBADQ+wzM3ywwFMt79gVXKfpXyhcwd8LDdD7+X7JT2zSewY+1HpGG4wH0qTUIQ/fP62oXQCPBZyCWUAXZzdGsBqFV7ekeGjogcUkUv7eOBgl/KmLJZUyC8sPRUkZwVWdEJJrgEE50NTGEKs1fIB7RnSh7U8qMnABW8A/Z5ipPDN2EVHz0DBxXDt7P+NazzMWvc0fgiC3kkXmloLGSkfT54mgfKPMqJvo4slkiXAEyVvpUTzW/iHvUC/Dt9ZgwRjv276GlRWm7oGSlZQ4ku3ETV54QMICjSe6PqZpgaDBfh/OkBuVw5bDI+PStt7xP4FSpFyLTUMguOERH84HafdAb+680CgYEA7o9G7Se6IWLv7oAzof8tCOP44KsSxVuetHxUK4th5T5nmTp6AiIR4Vs3IJMV24qCJzggLgAQhU6wGrCfLPhJJFHv+QXtVuwVfkWlslNJzXw1a5NEOmhpnOa/PEppRNXh9plSX6qeW6Z3rds1lMRdOCLb80Ao/1Ry80MP/PWh8PcCgYEA0BHsWAk5R3HCA0oWjHZWAG2TygAVB1m5qxcQxO99qE4xvEnTyqgNMMmRlZrDPzLSf5Q+vAjd98//BRDgXDDHtR5h2//VrwnDB9XQ/+Pg2ep6uVYVUTr6rGW/sGa7QSifiilrhQQg4M3g8+TJ6beSKUesHnBs+kbEAVLdm0a0HtcCgYEA1uRTlK+zl/2Cegob+LJfQ+Hvv5n617L3XEeennb44UL8mWe2nhNIngLHvt0f1FqJcYC6ZBWEzECcm/479ItXf5Mbout251TU66EbaG5kTei0SkonLKH/eOnWnB2/g9VSrgtgy3JrIc3rgr2zH2ZfPoEQNqe2BoJw5bakQU6W6PMCgYBzoMI62kVekrVCprWJMWnxqvNqWklVYGNx1MuY5Y5rLakt/ckY4fMSnbGt9edzA4c/Jt8GF9dik9AgvJQyJ1mUKWIwpCfXshEUFZqj2btm3ot8233VOnV7wL+aBD0jpLOkUAhUT0sGIuNUJlye6Ujsb8wSzl+BZjoekjJczBnk2QKBgQCASUs6If1L/9lkawIb41iJSTlmcBBbSrFZTZZLebsmrpSUykOG/foyMlRP1Joa7A4yX2O0NsxOJMoAiYxsjgZifqdTIryfdOXKEhLX15BMAI8zAiuN054fdZ7JNgBt9W4EK0KjnCir033TX6qP49wfxaAHaMvkLe+PxbXv08PWOQ==
b09d0968-1b50-43dd-a91f-b5a729e9a451	b7beb628-8f42-4d86-b510-fb8548b331ed	priority	100
e582cfe2-00bc-475e-88a0-2a86b6ec76ea	bc5dd252-c75e-41d0-bbe3-f35ddc976bf4	kc.user.profile.config	{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}]}
a8847843-06ba-4a89-9788-47ae4f5e672f	d9a65206-9f66-4cb8-b81d-97fa7b09f7b4	priority	100
baeb2b37-71a9-4894-bce1-57544c8f5d28	d9a65206-9f66-4cb8-b81d-97fa7b09f7b4	certificate	MIICmzCCAYMCBgGh+JNLSzANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0NzQ1WhcNMzYxMTIwMTA0OTI1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCzo4dfs6Pgy7ftcaTJ2ay6OUpPZ6qh2qIu3oduurCGNkiCbP2C/b86rNA8p3I9ujZXKMD04AsQSZnFPkPhSnwo4bi1zTFHzpRk2rahdKHFbN9IrKp3wXB+bzIILo9sbKjJ0GsNRxRplU3kFkHMTXzmFFkHWHIxw3ziALXCmMm9gZ4UAWT477YQJVL//vUYA7cRqQEWemGhAvRUBwCczdBRAnnQaVx05imh6tY6quTaARBM0GHYaQrmvVG7gZuP+9iDmtQYejM+49YJDVvUQVVi8YuF9RnWKQLnOyuyFT3ztBh9AzSFUEQoJoRZbvY/oeJiLE+ZqS3qG9U2EWgDDBpvAgMBAAEwDQYJKoZIhvcNAQELBQADggEBACXjXBdhZa4Y1LvNhYJopELca3oBP6KkZ+50xBDOyvKSPbD+1dhBtGAsDmYbS8fagPIvGF/JIxfyzl4fO1GGxuO0Io1NDVRxgEVrgyiUBuP0gztPr9jDlGTUdLhrNEr/U8gWS69kJ6PxrDLUwvm+vDbZuT/sn38U+RW8oqpU25ktSsSgxcrWc7UDg2tD77S8Bx7VSJPZXwhuwFlt34nT0Jt1iQRbooHpJoiXbzA6kegyzgSgDGdKGiS/7Giox82C/kNT943DZyhAlAyS/dG2iQoUkMhafNe5/H0vBJr7BZqbEOknYZWjo/0H17ZodsDLgMpj8cvm6Ll2e2JKtPjgQJw=
e04ad661-5608-414e-a4e9-27e667a87007	d9a65206-9f66-4cb8-b81d-97fa7b09f7b4	privateKey	MIIEpAIBAAKCAQEAs6OHX7Oj4Mu37XGkydmsujlKT2eqodqiLt6HbrqwhjZIgmz9gv2/OqzQPKdyPbo2VyjA9OALEEmZxT5D4Up8KOG4tc0xR86UZNq2oXShxWzfSKyqd8Fwfm8yCC6PbGyoydBrDUcUaZVN5BZBzE185hRZB1hyMcN84gC1wpjJvYGeFAFk+O+2ECVS//71GAO3EakBFnphoQL0VAcAnM3QUQJ50GlcdOYpoerWOqrk2gEQTNBh2GkK5r1Ru4Gbj/vYg5rUGHozPuPWCQ1b1EFVYvGLhfUZ1ikC5zsrshU987QYfQM0hVBEKCaEWW72P6HiYixPmakt6hvVNhFoAwwabwIDAQABAoIBAFGFAb9jyZgPSrHFkycIkZJWwkqjfDMEAPptAJ+2t7nIM4KAjFDf7uJlHwCPak/py5QlCd92Nn8XL2FrnqlDwHFa8ZQLAHSaIgxclmlRgMITZIZZ2OgMkAzIUDeXTX3CF5yx6Iq3eWNqnlTF5ukcNvRAQqCLOhMsJ+V1tgYPiOlmgF5U0WoZMn0U3aFBZ97+Pb3OEioOKk7FJ4L3myMi18L2YMKqfFvNtAAh3Vc8r4iH+RlJTf332DwAsGSq5rItHxOsu3VDkXu23nIjVjuGn0ABAYnasKH/eQaikOgCog2lGGvmsbVbGGxwqf5SnUiKRNkKA8r23JppxELnW8S9oUkCgYEA4cSEl05jycQROVYICHc5WQktowh1hNfU/lqLLNAmMTQ3UBowGX3eX29Wwghb546BTL2SHKLuw9iCs0pNG87RLmJW7mLQEow2rR/CWPyPxiHZVOdGpF1UakUEkFU4MklpNQZN2qhDK4tNW+n2dIJ0UYgqj1YXKtv1AehhXRdzttkCgYEAy7Gt5VNPWWlUPC4cbWj9UbGHEei+kokdywDfWqE5bgYfsISegZak57yTTNSiUJhObEUfVOCFKQ3v3Y5GfZFIeJ6jq7XajHlCaK6bYhbEt9j33oUzUODvvIOovu8MmmJgoZjPvL2hTpZorRyaRACoh3HmrlRtaTkcJnY86XcbXocCgYEAgeV60D+HBJCtxEpuhshqE4NHYbU9QHiaENpxlxAP2WGMrabTo+caqdg6l5sNndYNKOUtixJnxADvek62vNgq3MAx+iiaRQGtd8B9JovyAPJ6w/HpYCpepmIddRnDIpPAV4TQCI2lUAlvMgIUDgb8++gXbK8A12UEu9tDIbebmUkCgYA6gnIqAlEzpK6+jpw5zUOemLjsqwc6vkohisGdndwKP5YQtTd2j9gUfLVvB1EMh4NXVE+YqNl3Hnq9EGYtIXNIuoDXDOiXGym5OhaGCXY+PQOOFoLUA5i5dLQfDDl5izKomGVrmKjiExBEUYf6apn+NfiGMNgwtmfgoGwEv+LLtwKBgQC/zN5HSXbl6FrOdj+QJu4gTo1ItuJlHBJdBdbkRQGYj7Riz5vLlrOZnI9MlBLrU9+UxX6+tiCjKH3/YFJoxFRazDbXqs/lh2NJWWcIZqbd/CtO6VLW2BvjCA0RSrwaH1RT/gA/JcomkiQ+RRUzy5jd/IgZYxPZPpSEJQh8TcDSDg==
213ad0ed-10ac-411c-b07e-362466ffbad1	d9a65206-9f66-4cb8-b81d-97fa7b09f7b4	keyUse	SIG
\.


--
-- Data for Name: composite_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.composite_role (composite, child_role) FROM stdin;
3e1d1922-f1ee-44d5-8b5f-154451a813cf	33c4586e-5829-4f1d-9b19-f1a2e2878a8e
3e1d1922-f1ee-44d5-8b5f-154451a813cf	dbd0a651-e819-482f-9e0f-81e975a4f14a
3e1d1922-f1ee-44d5-8b5f-154451a813cf	24f342e6-a778-49b2-9678-a2569f9c3d51
3e1d1922-f1ee-44d5-8b5f-154451a813cf	b0656946-629a-4ca2-aa3d-8afb1b211d53
3e1d1922-f1ee-44d5-8b5f-154451a813cf	0e5585e8-e45f-4db9-9d69-16f319b1c7f4
3e1d1922-f1ee-44d5-8b5f-154451a813cf	338d8311-f2eb-4a94-8a19-61e03f02c341
3e1d1922-f1ee-44d5-8b5f-154451a813cf	32ff91bb-eb5c-4239-9f0e-3cc32fdde1bb
3e1d1922-f1ee-44d5-8b5f-154451a813cf	7498bef8-87c5-456d-8c1b-2b0219602f96
3e1d1922-f1ee-44d5-8b5f-154451a813cf	f38634c8-16c0-49af-877d-e1ac0f72b6d5
3e1d1922-f1ee-44d5-8b5f-154451a813cf	2297eb3a-14e5-4290-b1ce-70be68ae5f19
3e1d1922-f1ee-44d5-8b5f-154451a813cf	9f66ccba-3cf8-4346-a59c-fbf449641ae1
3e1d1922-f1ee-44d5-8b5f-154451a813cf	85de8905-289b-4fb9-b1ee-f0dfc91825df
3e1d1922-f1ee-44d5-8b5f-154451a813cf	1bf9eaa1-2447-49b5-b99e-20f2623ad59f
3e1d1922-f1ee-44d5-8b5f-154451a813cf	db43773c-cc24-4f62-8c4e-34feecdcc86c
3e1d1922-f1ee-44d5-8b5f-154451a813cf	a347f603-145f-4b36-b787-b43b2380bf2e
3e1d1922-f1ee-44d5-8b5f-154451a813cf	5523afa2-8e71-4d6b-951c-6c1b53a0e5d4
3e1d1922-f1ee-44d5-8b5f-154451a813cf	324a779b-f4a4-404d-8699-b5bee3c236da
3e1d1922-f1ee-44d5-8b5f-154451a813cf	a10234fa-fd60-4544-bfad-5d932f5c8c52
0e5585e8-e45f-4db9-9d69-16f319b1c7f4	5523afa2-8e71-4d6b-951c-6c1b53a0e5d4
73df3de6-2e65-49f4-9390-039647d93f89	0868743d-ffca-4694-aa5e-390177c6a486
b0656946-629a-4ca2-aa3d-8afb1b211d53	a347f603-145f-4b36-b787-b43b2380bf2e
b0656946-629a-4ca2-aa3d-8afb1b211d53	a10234fa-fd60-4544-bfad-5d932f5c8c52
73df3de6-2e65-49f4-9390-039647d93f89	247b951b-60a0-4180-b005-3a532de241c2
247b951b-60a0-4180-b005-3a532de241c2	73836b50-a57f-4bd6-ab8c-3a496ef459f3
b315d94e-3d8a-4b89-9585-5614355dc0c5	3f2c708b-b677-44fb-81e2-a31dbe7da6c6
3e1d1922-f1ee-44d5-8b5f-154451a813cf	0a0110a3-8f5a-40e8-8331-6c34f624cfeb
73df3de6-2e65-49f4-9390-039647d93f89	6c8b1af7-403b-48f7-816d-59ac05c46b8c
73df3de6-2e65-49f4-9390-039647d93f89	21527ac9-ba1d-4129-af1f-a25cc918c896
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
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/jpa-changelog-1.0.0.Final.xml	2026-11-20 10:49:16.569459	1	EXECUTED	9:6f1016664e21e16d26517a4418f5e3df	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.29.1	\N	\N	5171756209
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/db2-jpa-changelog-1.0.0.Final.xml	2026-11-20 10:49:16.579972	2	MARK_RAN	9:828775b1596a07d1200ba1d49e5e3941	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.29.1	\N	\N	5171756209
1.1.0.Beta1	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Beta1.xml	2026-11-20 10:49:16.6236	3	EXECUTED	9:5f090e44a7d595883c1fb61f4b41fd38	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...		\N	4.29.1	\N	\N	5171756209
1.1.0.Final	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Final.xml	2026-11-20 10:49:16.627634	4	EXECUTED	9:c07e577387a3d2c04d1adc9aaad8730e	renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171756209
1.2.0.Beta1	psilva@redhat.com	META-INF/jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:49:16.710036	5	EXECUTED	9:b68ce996c655922dbcd2fe6b6ae72686	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.29.1	\N	\N	5171756209
1.2.0.Beta1	psilva@redhat.com	META-INF/db2-jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:49:16.714104	6	MARK_RAN	9:543b5c9989f024fe35c6f6c5a97de88e	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.29.1	\N	\N	5171756209
1.2.0.RC1	bburke@redhat.com	META-INF/jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:49:16.793156	7	EXECUTED	9:765afebbe21cf5bbca048e632df38336	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.29.1	\N	\N	5171756209
1.2.0.RC1	bburke@redhat.com	META-INF/db2-jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:49:16.79742	8	MARK_RAN	9:db4a145ba11a6fdaefb397f6dbf829a1	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.29.1	\N	\N	5171756209
1.2.0.Final	keycloak	META-INF/jpa-changelog-1.2.0.Final.xml	2026-11-20 10:49:16.80351	9	EXECUTED	9:9d05c7be10cdb873f8bcb41bc3a8ab23	update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT		\N	4.29.1	\N	\N	5171756209
1.3.0	bburke@redhat.com	META-INF/jpa-changelog-1.3.0.xml	2026-11-20 10:49:16.904349	10	EXECUTED	9:18593702353128d53111f9b1ff0b82b8	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...		\N	4.29.1	\N	\N	5171756209
1.4.0	bburke@redhat.com	META-INF/jpa-changelog-1.4.0.xml	2026-11-20 10:49:16.972481	11	EXECUTED	9:6122efe5f090e41a85c0f1c9e52cbb62	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171756209
1.4.0	bburke@redhat.com	META-INF/db2-jpa-changelog-1.4.0.xml	2026-11-20 10:49:16.975902	12	MARK_RAN	9:e1ff28bf7568451453f844c5d54bb0b5	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171756209
1.5.0	bburke@redhat.com	META-INF/jpa-changelog-1.5.0.xml	2026-11-20 10:49:17.006258	13	EXECUTED	9:7af32cd8957fbc069f796b61217483fd	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171756209
1.6.1_from15	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:49:17.02382	14	EXECUTED	9:6005e15e84714cd83226bf7879f54190	addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...		\N	4.29.1	\N	\N	5171756209
1.6.1_from16-pre	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:49:17.025404	15	MARK_RAN	9:bf656f5a2b055d07f314431cae76f06c	delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
1.6.1_from16	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:49:17.029548	16	MARK_RAN	9:f8dadc9284440469dcf71e25ca6ab99b	dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...		\N	4.29.1	\N	\N	5171756209
1.6.1	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:49:17.032415	17	EXECUTED	9:d41d8cd98f00b204e9800998ecf8427e	empty		\N	4.29.1	\N	\N	5171756209
1.7.0	bburke@redhat.com	META-INF/jpa-changelog-1.7.0.xml	2026-11-20 10:49:17.073106	18	EXECUTED	9:3368ff0be4c2855ee2dd9ca813b38d8e	createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...		\N	4.29.1	\N	\N	5171756209
1.8.0	mposolda@redhat.com	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:49:17.112535	19	EXECUTED	9:8ac2fb5dd030b24c0570a763ed75ed20	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.29.1	\N	\N	5171756209
1.8.0-2	keycloak	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:49:17.11747	20	EXECUTED	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171756209
1.8.0	mposolda@redhat.com	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:49:17.120398	21	MARK_RAN	9:831e82914316dc8a57dc09d755f23c51	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.29.1	\N	\N	5171756209
1.8.0-2	keycloak	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:49:17.122873	22	MARK_RAN	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171756209
1.9.0	mposolda@redhat.com	META-INF/jpa-changelog-1.9.0.xml	2026-11-20 10:49:17.202561	23	EXECUTED	9:bc3d0f9e823a69dc21e23e94c7a94bb1	update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...		\N	4.29.1	\N	\N	5171756209
1.9.1	keycloak	META-INF/jpa-changelog-1.9.1.xml	2026-11-20 10:49:17.207977	24	EXECUTED	9:c9999da42f543575ab790e76439a2679	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.29.1	\N	\N	5171756209
1.9.1	keycloak	META-INF/db2-jpa-changelog-1.9.1.xml	2026-11-20 10:49:17.209893	25	MARK_RAN	9:0d6c65c6f58732d81569e77b10ba301d	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.29.1	\N	\N	5171756209
1.9.2	keycloak	META-INF/jpa-changelog-1.9.2.xml	2026-11-20 10:49:17.497987	26	EXECUTED	9:fc576660fc016ae53d2d4778d84d86d0	createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...		\N	4.29.1	\N	\N	5171756209
authz-2.0.0	psilva@redhat.com	META-INF/jpa-changelog-authz-2.0.0.xml	2026-11-20 10:49:17.538273	27	EXECUTED	9:43ed6b0da89ff77206289e87eaa9c024	createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...		\N	4.29.1	\N	\N	5171756209
authz-2.5.1	psilva@redhat.com	META-INF/jpa-changelog-authz-2.5.1.xml	2026-11-20 10:49:17.540999	28	EXECUTED	9:44bae577f551b3738740281eceb4ea70	update tableName=RESOURCE_SERVER_POLICY		\N	4.29.1	\N	\N	5171756209
2.1.0-KEYCLOAK-5461	bburke@redhat.com	META-INF/jpa-changelog-2.1.0.xml	2026-11-20 10:49:17.566214	29	EXECUTED	9:bd88e1f833df0420b01e114533aee5e8	createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...		\N	4.29.1	\N	\N	5171756209
2.2.0	bburke@redhat.com	META-INF/jpa-changelog-2.2.0.xml	2026-11-20 10:49:17.574818	30	EXECUTED	9:a7022af5267f019d020edfe316ef4371	addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...		\N	4.29.1	\N	\N	5171756209
2.3.0	bburke@redhat.com	META-INF/jpa-changelog-2.3.0.xml	2026-11-20 10:49:17.586307	31	EXECUTED	9:fc155c394040654d6a79227e56f5e25a	createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...		\N	4.29.1	\N	\N	5171756209
2.4.0	bburke@redhat.com	META-INF/jpa-changelog-2.4.0.xml	2026-11-20 10:49:17.590352	32	EXECUTED	9:eac4ffb2a14795e5dc7b426063e54d88	customChange		\N	4.29.1	\N	\N	5171756209
2.5.0	bburke@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:17.595461	33	EXECUTED	9:54937c05672568c4c64fc9524c1e9462	customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
2.5.0-unicode-oracle	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:17.597397	34	MARK_RAN	9:f9753208029f582525ed12011a19d054	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.29.1	\N	\N	5171756209
2.5.0-unicode-other-dbs	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:17.626459	35	EXECUTED	9:33d72168746f81f98ae3a1e8e0ca3554	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.29.1	\N	\N	5171756209
2.5.0-duplicate-email-support	slawomir@dabek.name	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:17.634171	36	EXECUTED	9:61b6d3d7a4c0e0024b0c839da283da0c	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171756209
2.5.0-unique-group-names	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:17.640796	37	EXECUTED	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171756209
2.5.1	bburke@redhat.com	META-INF/jpa-changelog-2.5.1.xml	2026-11-20 10:49:17.64661	38	EXECUTED	9:a2b870802540cb3faa72098db5388af3	addColumn tableName=FED_USER_CONSENT		\N	4.29.1	\N	\N	5171756209
3.0.0	bburke@redhat.com	META-INF/jpa-changelog-3.0.0.xml	2026-11-20 10:49:17.651745	39	EXECUTED	9:132a67499ba24bcc54fb5cbdcfe7e4c0	addColumn tableName=IDENTITY_PROVIDER		\N	4.29.1	\N	\N	5171756209
3.2.0-fix	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:49:17.653125	40	MARK_RAN	9:938f894c032f5430f2b0fafb1a243462	addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS		\N	4.29.1	\N	\N	5171756209
3.2.0-fix-with-keycloak-5416	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:49:17.655025	41	MARK_RAN	9:845c332ff1874dc5d35974b0babf3006	dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS		\N	4.29.1	\N	\N	5171756209
3.2.0-fix-offline-sessions	hmlnarik	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:49:17.662875	42	EXECUTED	9:fc86359c079781adc577c5a217e4d04c	customChange		\N	4.29.1	\N	\N	5171756209
3.2.0-fixed	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:49:18.850125	43	EXECUTED	9:59a64800e3c0d09b825f8a3b444fa8f4	addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...		\N	4.29.1	\N	\N	5171756209
3.3.0	keycloak	META-INF/jpa-changelog-3.3.0.xml	2026-11-20 10:49:18.855716	44	EXECUTED	9:d48d6da5c6ccf667807f633fe489ce88	addColumn tableName=USER_ENTITY		\N	4.29.1	\N	\N	5171756209
authz-3.4.0.CR1-resource-server-pk-change-part1	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:18.864865	45	EXECUTED	9:dde36f7973e80d71fceee683bc5d2951	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE		\N	4.29.1	\N	\N	5171756209
authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:18.875757	46	EXECUTED	9:b855e9b0a406b34fa323235a0cf4f640	customChange		\N	4.29.1	\N	\N	5171756209
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:18.878152	47	MARK_RAN	9:51abbacd7b416c50c4421a8cabf7927e	dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE		\N	4.29.1	\N	\N	5171756209
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:18.990616	48	EXECUTED	9:bdc99e567b3398bac83263d375aad143	addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...		\N	4.29.1	\N	\N	5171756209
authn-3.4.0.CR1-refresh-token-max-reuse	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:18.994357	49	EXECUTED	9:d198654156881c46bfba39abd7769e69	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171756209
3.4.0	keycloak	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:49:19.025018	50	EXECUTED	9:cfdd8736332ccdd72c5256ccb42335db	addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...		\N	4.29.1	\N	\N	5171756209
3.4.0-KEYCLOAK-5230	hmlnarik@redhat.com	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:49:19.297354	51	EXECUTED	9:7c84de3d9bd84d7f077607c1a4dcb714	createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...		\N	4.29.1	\N	\N	5171756209
3.4.1	psilva@redhat.com	META-INF/jpa-changelog-3.4.1.xml	2026-11-20 10:49:19.299896	52	EXECUTED	9:5a6bb36cbefb6a9d6928452c0852af2d	modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
3.4.2	keycloak	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:49:19.301643	53	EXECUTED	9:8f23e334dbc59f82e0a328373ca6ced0	update tableName=REALM		\N	4.29.1	\N	\N	5171756209
3.4.2-KEYCLOAK-5172	mkanis@redhat.com	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:49:19.303217	54	EXECUTED	9:9156214268f09d970cdf0e1564d866af	update tableName=CLIENT		\N	4.29.1	\N	\N	5171756209
4.0.0-KEYCLOAK-6335	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:49:19.306603	55	EXECUTED	9:db806613b1ed154826c02610b7dbdf74	createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS		\N	4.29.1	\N	\N	5171756209
4.0.0-CLEANUP-UNUSED-TABLE	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:49:19.310734	56	EXECUTED	9:229a041fb72d5beac76bb94a5fa709de	dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING		\N	4.29.1	\N	\N	5171756209
4.0.0-KEYCLOAK-6228	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:49:19.36467	57	EXECUTED	9:079899dade9c1e683f26b2aa9ca6ff04	dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...		\N	4.29.1	\N	\N	5171756209
4.0.0-KEYCLOAK-5579-fixed	mposolda@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:49:19.730605	58	EXECUTED	9:139b79bcbbfe903bb1c2d2a4dbf001d9	dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...		\N	4.29.1	\N	\N	5171756209
authz-4.0.0.CR1	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.CR1.xml	2026-11-20 10:49:19.756276	59	EXECUTED	9:b55738ad889860c625ba2bf483495a04	createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...		\N	4.29.1	\N	\N	5171756209
authz-4.0.0.Beta3	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.Beta3.xml	2026-11-20 10:49:19.766786	60	EXECUTED	9:e0057eac39aa8fc8e09ac6cfa4ae15fe	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY		\N	4.29.1	\N	\N	5171756209
authz-4.2.0.Final	mhajas@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:49:19.77988	61	EXECUTED	9:42a33806f3a0443fe0e7feeec821326c	createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...		\N	4.29.1	\N	\N	5171756209
authz-4.2.0.Final-KEYCLOAK-9944	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:49:19.783562	62	EXECUTED	9:9968206fca46eecc1f51db9c024bfe56	addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS		\N	4.29.1	\N	\N	5171756209
4.2.0-KEYCLOAK-6313	wadahiro@gmail.com	META-INF/jpa-changelog-4.2.0.xml	2026-11-20 10:49:19.788034	63	EXECUTED	9:92143a6daea0a3f3b8f598c97ce55c3d	addColumn tableName=REQUIRED_ACTION_PROVIDER		\N	4.29.1	\N	\N	5171756209
4.3.0-KEYCLOAK-7984	wadahiro@gmail.com	META-INF/jpa-changelog-4.3.0.xml	2026-11-20 10:49:19.796519	64	EXECUTED	9:82bab26a27195d889fb0429003b18f40	update tableName=REQUIRED_ACTION_PROVIDER		\N	4.29.1	\N	\N	5171756209
4.6.0-KEYCLOAK-7950	psilva@redhat.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:49:19.807159	65	EXECUTED	9:e590c88ddc0b38b0ae4249bbfcb5abc3	update tableName=RESOURCE_SERVER_RESOURCE		\N	4.29.1	\N	\N	5171756209
4.6.0-KEYCLOAK-8377	keycloak	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:49:19.849963	66	EXECUTED	9:5c1f475536118dbdc38d5d7977950cc0	createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...		\N	4.29.1	\N	\N	5171756209
4.6.0-KEYCLOAK-8555	gideonray@gmail.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:49:19.882991	67	EXECUTED	9:e7c9f5f9c4d67ccbbcc215440c718a17	createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT		\N	4.29.1	\N	\N	5171756209
4.7.0-KEYCLOAK-1267	sguilhen@redhat.com	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:49:19.88774	68	EXECUTED	9:88e0bfdda924690d6f4e430c53447dd5	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171756209
4.7.0-KEYCLOAK-7275	keycloak	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:49:19.930379	69	EXECUTED	9:f53177f137e1c46b6a88c59ec1cb5218	renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...		\N	4.29.1	\N	\N	5171756209
4.8.0-KEYCLOAK-8835	sguilhen@redhat.com	META-INF/jpa-changelog-4.8.0.xml	2026-11-20 10:49:19.935279	70	EXECUTED	9:a74d33da4dc42a37ec27121580d1459f	addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM		\N	4.29.1	\N	\N	5171756209
authz-7.0.0-KEYCLOAK-10443	psilva@redhat.com	META-INF/jpa-changelog-authz-7.0.0.xml	2026-11-20 10:49:19.940114	71	EXECUTED	9:fd4ade7b90c3b67fae0bfcfcb42dfb5f	addColumn tableName=RESOURCE_SERVER		\N	4.29.1	\N	\N	5171756209
8.0.0-adding-credential-columns	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:19.947654	72	EXECUTED	9:aa072ad090bbba210d8f18781b8cebf4	addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171756209
8.0.0-updating-credential-data-not-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:19.957448	73	EXECUTED	9:1ae6be29bab7c2aa376f6983b932be37	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171756209
8.0.0-updating-credential-data-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:19.959375	74	MARK_RAN	9:14706f286953fc9a25286dbd8fb30d97	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171756209
8.0.0-credential-cleanup-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:19.986205	75	EXECUTED	9:2b9cc12779be32c5b40e2e67711a218b	dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...		\N	4.29.1	\N	\N	5171756209
8.0.0-resource-tag-support	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:20.041787	76	EXECUTED	9:91fa186ce7a5af127a2d7a91ee083cc5	addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.29.1	\N	\N	5171756209
9.0.0-always-display-client	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:49:20.046258	77	EXECUTED	9:6335e5c94e83a2639ccd68dd24e2e5ad	addColumn tableName=CLIENT		\N	4.29.1	\N	\N	5171756209
9.0.0-drop-constraints-for-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:49:20.047518	78	MARK_RAN	9:6bdb5658951e028bfe16fa0a8228b530	dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...		\N	4.29.1	\N	\N	5171756209
9.0.0-increase-column-size-federated-fk	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:49:20.064272	79	EXECUTED	9:d5bc15a64117ccad481ce8792d4c608f	modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...		\N	4.29.1	\N	\N	5171756209
9.0.0-recreate-constraints-after-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:49:20.065619	80	MARK_RAN	9:077cba51999515f4d3e7ad5619ab592c	addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...		\N	4.29.1	\N	\N	5171756209
9.0.1-add-index-to-client.client_id	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:20.114116	81	EXECUTED	9:be969f08a163bf47c6b9e9ead8ac2afb	createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT		\N	4.29.1	\N	\N	5171756209
9.0.1-KEYCLOAK-12579-drop-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:20.116787	82	MARK_RAN	9:6d3bb4408ba5a72f39bd8a0b301ec6e3	dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171756209
9.0.1-KEYCLOAK-12579-add-not-null-constraint	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:20.123909	83	EXECUTED	9:966bda61e46bebf3cc39518fbed52fa7	addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171756209
9.0.1-KEYCLOAK-12579-recreate-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:20.125288	84	MARK_RAN	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171756209
9.0.1-add-index-to-events	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:20.184915	85	EXECUTED	9:7d93d602352a30c0c317e6a609b56599	createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171756209
map-remove-ri	keycloak	META-INF/jpa-changelog-11.0.0.xml	2026-11-20 10:49:20.193313	86	EXECUTED	9:71c5969e6cdd8d7b6f47cebc86d37627	dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9		\N	4.29.1	\N	\N	5171756209
map-remove-ri	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:49:20.205156	87	EXECUTED	9:a9ba7d47f065f041b7da856a81762021	dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...		\N	4.29.1	\N	\N	5171756209
12.1.0-add-realm-localization-table	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:49:20.215605	88	EXECUTED	9:fffabce2bc01e1a8f5110d5278500065	createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS		\N	4.29.1	\N	\N	5171756209
default-roles	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:20.22195	89	EXECUTED	9:fa8a5b5445e3857f4b010bafb5009957	addColumn tableName=REALM; customChange		\N	4.29.1	\N	\N	5171756209
default-roles-cleanup	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:20.231675	90	EXECUTED	9:67ac3241df9a8582d591c5ed87125f39	dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES		\N	4.29.1	\N	\N	5171756209
13.0.0-KEYCLOAK-16844	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:20.275336	91	EXECUTED	9:ad1194d66c937e3ffc82386c050ba089	createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
map-remove-ri-13.0.0	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:20.293646	92	EXECUTED	9:d9be619d94af5a2f5d07b9f003543b91	dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...		\N	4.29.1	\N	\N	5171756209
13.0.0-KEYCLOAK-17992-drop-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:20.295588	93	MARK_RAN	9:544d201116a0fcc5a5da0925fbbc3bde	dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT		\N	4.29.1	\N	\N	5171756209
13.0.0-increase-column-size-federated	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:20.311176	94	EXECUTED	9:43c0c1055b6761b4b3e89de76d612ccf	modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT		\N	4.29.1	\N	\N	5171756209
13.0.0-KEYCLOAK-17992-recreate-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:20.317394	95	MARK_RAN	9:8bd711fd0330f4fe980494ca43ab1139	addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...		\N	4.29.1	\N	\N	5171756209
json-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:20.326862	96	EXECUTED	9:e07d2bc0970c348bb06fb63b1f82ddbf	addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE		\N	4.29.1	\N	\N	5171756209
14.0.0-KEYCLOAK-11019	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:20.457045	97	EXECUTED	9:24fb8611e97f29989bea412aa38d12b7	createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
14.0.0-KEYCLOAK-18286	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:20.458436	98	MARK_RAN	9:259f89014ce2506ee84740cbf7163aa7	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
14.0.0-KEYCLOAK-18286-revert	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:20.471153	99	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
14.0.0-KEYCLOAK-18286-supported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:20.517349	100	EXECUTED	9:60ca84a0f8c94ec8c3504a5a3bc88ee8	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
14.0.0-KEYCLOAK-18286-unsupported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:20.520762	101	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
KEYCLOAK-17267-add-index-to-user-attributes	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:20.56798	102	EXECUTED	9:0b305d8d1277f3a89a0a53a659ad274c	createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE		\N	4.29.1	\N	\N	5171756209
KEYCLOAK-18146-add-saml-art-binding-identifier	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:20.572358	103	EXECUTED	9:2c374ad2cdfe20e2905a84c8fac48460	customChange		\N	4.29.1	\N	\N	5171756209
15.0.0-KEYCLOAK-18467	keycloak	META-INF/jpa-changelog-15.0.0.xml	2026-11-20 10:49:20.578268	104	EXECUTED	9:47a760639ac597360a8219f5b768b4de	addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...		\N	4.29.1	\N	\N	5171756209
17.0.0-9562	keycloak	META-INF/jpa-changelog-17.0.0.xml	2026-11-20 10:49:20.634454	105	EXECUTED	9:a6272f0576727dd8cad2522335f5d99e	createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY		\N	4.29.1	\N	\N	5171756209
18.0.0-10625-IDX_ADMIN_EVENT_TIME	keycloak	META-INF/jpa-changelog-18.0.0.xml	2026-11-20 10:49:20.677208	106	EXECUTED	9:015479dbd691d9cc8669282f4828c41d	createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY		\N	4.29.1	\N	\N	5171756209
18.0.15-30992-index-consent	keycloak	META-INF/jpa-changelog-18.0.15.xml	2026-11-20 10:49:20.733231	107	EXECUTED	9:80071ede7a05604b1f4906f3bf3b00f0	createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE		\N	4.29.1	\N	\N	5171756209
19.0.0-10135	keycloak	META-INF/jpa-changelog-19.0.0.xml	2026-11-20 10:49:20.740484	108	EXECUTED	9:9518e495fdd22f78ad6425cc30630221	customChange		\N	4.29.1	\N	\N	5171756209
20.0.0-12964-supported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:49:20.78994	109	EXECUTED	9:e5f243877199fd96bcc842f27a1656ac	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.29.1	\N	\N	5171756209
20.0.0-12964-unsupported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:49:20.791089	110	MARK_RAN	9:1a6fcaa85e20bdeae0a9ce49b41946a5	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.29.1	\N	\N	5171756209
client-attributes-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:49:20.800937	111	EXECUTED	9:3f332e13e90739ed0c35b0b25b7822ca	addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
21.0.2-17277	keycloak	META-INF/jpa-changelog-21.0.2.xml	2026-11-20 10:49:20.811094	112	EXECUTED	9:7ee1f7a3fb8f5588f171fb9a6ab623c0	customChange		\N	4.29.1	\N	\N	5171756209
21.1.0-19404	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:49:20.827091	113	EXECUTED	9:3d7e830b52f33676b9d64f7f2b2ea634	modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER		\N	4.29.1	\N	\N	5171756209
21.1.0-19404-2	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:49:20.83034	114	MARK_RAN	9:627d032e3ef2c06c0e1f73d2ae25c26c	addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...		\N	4.29.1	\N	\N	5171756209
22.0.0-17484-updated	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:49:20.834045	115	EXECUTED	9:90af0bfd30cafc17b9f4d6eccd92b8b3	customChange		\N	4.29.1	\N	\N	5171756209
22.0.5-24031	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:49:20.835821	116	MARK_RAN	9:a60d2d7b315ec2d3eba9e2f145f9df28	customChange		\N	4.29.1	\N	\N	5171756209
23.0.0-12062	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:49:20.842552	117	EXECUTED	9:2168fbe728fec46ae9baf15bf80927b8	addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG		\N	4.29.1	\N	\N	5171756209
23.0.0-17258	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:49:20.847702	118	EXECUTED	9:36506d679a83bbfda85a27ea1864dca8	addColumn tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171756209
24.0.0-9758	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:49:20.982322	119	EXECUTED	9:502c557a5189f600f0f445a9b49ebbce	addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...		\N	4.29.1	\N	\N	5171756209
24.0.0-9758-2	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:49:20.987803	120	EXECUTED	9:bf0fdee10afdf597a987adbf291db7b2	customChange		\N	4.29.1	\N	\N	5171756209
24.0.0-26618-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:49:20.993197	121	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
24.0.0-26618-reindex	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:49:21.032083	122	EXECUTED	9:08707c0f0db1cef6b352db03a60edc7f	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
24.0.2-27228	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:49:21.037432	123	EXECUTED	9:eaee11f6b8aa25d2cc6a84fb86fc6238	customChange		\N	4.29.1	\N	\N	5171756209
24.0.2-27967-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:49:21.040214	124	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
24.0.2-27967-reindex	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:49:21.04241	125	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171756209
25.0.0-28265-tables	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.050316	126	EXECUTED	9:deda2df035df23388af95bbd36c17cef	addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171756209
25.0.0-28265-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.093408	127	EXECUTED	9:3e96709818458ae49f3c679ae58d263a	createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
25.0.0-28265-index-cleanup-uss-createdon	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.23746	128	EXECUTED	9:78ab4fc129ed5e8265dbcc3485fba92f	dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
25.0.0-28265-index-cleanup-uss-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.361995	129	EXECUTED	9:de5f7c1f7e10994ed8b62e621d20eaab	dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
25.0.0-28265-index-cleanup-uss-by-usersess	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.469008	130	EXECUTED	9:6eee220d024e38e89c799417ec33667f	dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
25.0.0-28265-index-cleanup-css-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.583581	131	EXECUTED	9:5411d2fb2891d3e8d63ddb55dfa3c0c9	dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171756209
25.0.0-28265-index-2-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.585691	132	MARK_RAN	9:b7ef76036d3126bb83c2423bf4d449d6	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
25.0.0-28265-index-2-not-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.629716	133	EXECUTED	9:23396cf51ab8bc1ae6f0cac7f9f6fcf7	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171756209
25.0.0-org	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.641948	134	EXECUTED	9:5c859965c2c9b9c72136c360649af157	createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN		\N	4.29.1	\N	\N	5171756209
unique-consentuser	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.650255	135	EXECUTED	9:5857626a2ea8767e9a6c66bf3a2cb32f	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.29.1	\N	\N	5171756209
unique-consentuser-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.651917	136	MARK_RAN	9:b79478aad5adaa1bc428e31563f55e8e	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.29.1	\N	\N	5171756209
25.0.0-28861-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:21.732137	137	EXECUTED	9:b9acb58ac958d9ada0fe12a5d4794ab1	createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET		\N	4.29.1	\N	\N	5171756209
26.0.0-org-alias	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:21.738553	138	EXECUTED	9:6ef7d63e4412b3c2d66ed179159886a4	addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG		\N	4.29.1	\N	\N	5171756209
26.0.0-org-group	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:21.746414	139	EXECUTED	9:da8e8087d80ef2ace4f89d8c5b9ca223	addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange		\N	4.29.1	\N	\N	5171756209
26.0.0-org-indexes	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:21.779455	140	EXECUTED	9:79b05dcd610a8c7f25ec05135eec0857	createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN		\N	4.29.1	\N	\N	5171756209
26.0.0-org-group-membership	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:21.785485	141	EXECUTED	9:a6ace2ce583a421d89b01ba2a28dc2d4	addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP		\N	4.29.1	\N	\N	5171756209
31296-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:21.789764	142	EXECUTED	9:64ef94489d42a358e8304b0e245f0ed4	createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN		\N	4.29.1	\N	\N	5171756209
31725-index-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:21.815038	143	EXECUTED	9:b994246ec2bf7c94da881e1d28782c7b	createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN		\N	4.29.1	\N	\N	5171756209
26.0.0-idps-for-login	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:21.896988	144	EXECUTED	9:51f5fffadf986983d4bd59582c6c1604	addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange		\N	4.29.1	\N	\N	5171756209
26.0.0-32583-drop-redundant-index-on-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:21.999749	145	EXECUTED	9:24972d83bf27317a055d234187bb4af9	dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171756209
26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:22.017857	146	EXECUTED	9:febdc0f47f2ed241c59e60f58c3ceea5	dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...		\N	4.29.1	\N	\N	5171756209
26.0.0-33201-org-redirect-url	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:22.021536	147	EXECUTED	9:4d0e22b0ac68ebe9794fa9cb752ea660	addColumn tableName=ORG		\N	4.29.1	\N	\N	5171756209
29399-jdbc-ping-default	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:49:22.027593	148	EXECUTED	9:007dbe99d7203fca403b89d4edfdf21e	createTable tableName=JGROUPS_PING; addPrimaryKey constraintName=CONSTRAINT_JGROUPS_PING, tableName=JGROUPS_PING		\N	4.29.1	\N	\N	5171756209
26.1.0-34013	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:49:22.033739	149	EXECUTED	9:e6b686a15759aef99a6d758a5c4c6a26	addColumn tableName=ADMIN_EVENT_ENTITY		\N	4.29.1	\N	\N	5171756209
26.1.0-34380	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:49:22.037312	150	EXECUTED	9:ac8b9edb7c2b6c17a1c7a11fcf5ccf01	dropTable tableName=USERNAME_LOGIN_FAILURE		\N	4.29.1	\N	\N	5171756209
26.2.0-36750	keycloak	META-INF/jpa-changelog-26.2.0.xml	2026-11-20 10:49:22.04257	151	EXECUTED	9:b49ce951c22f7eb16480ff085640a33a	createTable tableName=SERVER_CONFIG		\N	4.29.1	\N	\N	5171756209
26.2.0-26106	keycloak	META-INF/jpa-changelog-26.2.0.xml	2026-11-20 10:49:22.047146	152	EXECUTED	9:b5877d5dab7d10ff3a9d209d7beb6680	addColumn tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171756209
26.2.6-39866-duplicate	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:49:22.051973	153	EXECUTED	9:1dc67ccee24f30331db2cba4f372e40e	customChange		\N	4.29.1	\N	\N	5171756209
26.2.6-39866-uk	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:49:22.055466	154	EXECUTED	9:b70b76f47210cf0a5f4ef0e219eac7cd	addUniqueConstraint constraintName=UK_MIGRATION_VERSION, tableName=MIGRATION_MODEL		\N	4.29.1	\N	\N	5171756209
26.2.6-40088-duplicate	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:49:22.058958	155	EXECUTED	9:cc7e02ed69ab31979afb1982f9670e8f	customChange		\N	4.29.1	\N	\N	5171756209
26.2.6-40088-uk	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:49:22.062288	156	EXECUTED	9:5bb848128da7bc4595cc507383325241	addUniqueConstraint constraintName=UK_MIGRATION_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.29.1	\N	\N	5171756209
26.3.0-groups-description	keycloak	META-INF/jpa-changelog-26.3.0.xml	2026-11-20 10:49:22.067243	157	EXECUTED	9:e1a3c05574326fb5b246b73b9a4c4d49	addColumn tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171756209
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
17cb7d2b-a522-4b50-93ae-489251f79a4d	584fe709-dd91-414f-93d5-b0c2fdcfb4b5	f
17cb7d2b-a522-4b50-93ae-489251f79a4d	934109a1-d123-49c9-b6db-f3902a269968	t
17cb7d2b-a522-4b50-93ae-489251f79a4d	04de901b-8233-4b2f-a4f8-53250b002f05	t
17cb7d2b-a522-4b50-93ae-489251f79a4d	a452b8f6-9ff5-4277-8c9d-e205cdb96020	t
17cb7d2b-a522-4b50-93ae-489251f79a4d	ac80576d-547a-4c99-89ba-c88539f91127	t
17cb7d2b-a522-4b50-93ae-489251f79a4d	2694dd86-bc06-4379-81ba-31c6ecba3640	f
17cb7d2b-a522-4b50-93ae-489251f79a4d	7f16b6a9-f5af-44c4-8394-ddde13a0b49e	f
17cb7d2b-a522-4b50-93ae-489251f79a4d	27b286bd-4c50-4358-9fe9-7af3972ee3b2	t
17cb7d2b-a522-4b50-93ae-489251f79a4d	424a617f-894a-492c-8790-da58f91b4355	t
17cb7d2b-a522-4b50-93ae-489251f79a4d	21371803-e1d5-495c-b475-972463d313aa	f
17cb7d2b-a522-4b50-93ae-489251f79a4d	e6a35200-ad98-4179-890e-48ccd4cd73d8	t
17cb7d2b-a522-4b50-93ae-489251f79a4d	8b41eec0-44cf-444f-a0a3-88c3cf711abe	t
17cb7d2b-a522-4b50-93ae-489251f79a4d	c1341eba-a523-4035-962e-d37c52eed183	f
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
73df3de6-2e65-49f4-9390-039647d93f89	17cb7d2b-a522-4b50-93ae-489251f79a4d	f	${role_default-roles}	default-roles-master	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N	\N
33c4586e-5829-4f1d-9b19-f1a2e2878a8e	17cb7d2b-a522-4b50-93ae-489251f79a4d	f	${role_create-realm}	create-realm	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N	\N
3e1d1922-f1ee-44d5-8b5f-154451a813cf	17cb7d2b-a522-4b50-93ae-489251f79a4d	f	${role_admin}	admin	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N	\N
dbd0a651-e819-482f-9e0f-81e975a4f14a	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_create-client}	create-client	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
24f342e6-a778-49b2-9678-a2569f9c3d51	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_view-realm}	view-realm	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
b0656946-629a-4ca2-aa3d-8afb1b211d53	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_view-users}	view-users	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
0e5585e8-e45f-4db9-9d69-16f319b1c7f4	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_view-clients}	view-clients	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
338d8311-f2eb-4a94-8a19-61e03f02c341	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_view-events}	view-events	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
32ff91bb-eb5c-4239-9f0e-3cc32fdde1bb	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_view-identity-providers}	view-identity-providers	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
7498bef8-87c5-456d-8c1b-2b0219602f96	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_view-authorization}	view-authorization	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
f38634c8-16c0-49af-877d-e1ac0f72b6d5	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_manage-realm}	manage-realm	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
2297eb3a-14e5-4290-b1ce-70be68ae5f19	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_manage-users}	manage-users	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
9f66ccba-3cf8-4346-a59c-fbf449641ae1	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_manage-clients}	manage-clients	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
85de8905-289b-4fb9-b1ee-f0dfc91825df	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_manage-events}	manage-events	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
1bf9eaa1-2447-49b5-b99e-20f2623ad59f	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_manage-identity-providers}	manage-identity-providers	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
db43773c-cc24-4f62-8c4e-34feecdcc86c	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_manage-authorization}	manage-authorization	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
a347f603-145f-4b36-b787-b43b2380bf2e	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_query-users}	query-users	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
5523afa2-8e71-4d6b-951c-6c1b53a0e5d4	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_query-clients}	query-clients	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
324a779b-f4a4-404d-8699-b5bee3c236da	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_query-realms}	query-realms	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
a10234fa-fd60-4544-bfad-5d932f5c8c52	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_query-groups}	query-groups	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
0868743d-ffca-4694-aa5e-390177c6a486	8d582044-afec-4722-b97d-1df73c1d199a	t	${role_view-profile}	view-profile	17cb7d2b-a522-4b50-93ae-489251f79a4d	8d582044-afec-4722-b97d-1df73c1d199a	\N
247b951b-60a0-4180-b005-3a532de241c2	8d582044-afec-4722-b97d-1df73c1d199a	t	${role_manage-account}	manage-account	17cb7d2b-a522-4b50-93ae-489251f79a4d	8d582044-afec-4722-b97d-1df73c1d199a	\N
73836b50-a57f-4bd6-ab8c-3a496ef459f3	8d582044-afec-4722-b97d-1df73c1d199a	t	${role_manage-account-links}	manage-account-links	17cb7d2b-a522-4b50-93ae-489251f79a4d	8d582044-afec-4722-b97d-1df73c1d199a	\N
373c7aa5-2b0b-4dd6-baa7-d357aa291ea2	8d582044-afec-4722-b97d-1df73c1d199a	t	${role_view-applications}	view-applications	17cb7d2b-a522-4b50-93ae-489251f79a4d	8d582044-afec-4722-b97d-1df73c1d199a	\N
3f2c708b-b677-44fb-81e2-a31dbe7da6c6	8d582044-afec-4722-b97d-1df73c1d199a	t	${role_view-consent}	view-consent	17cb7d2b-a522-4b50-93ae-489251f79a4d	8d582044-afec-4722-b97d-1df73c1d199a	\N
b315d94e-3d8a-4b89-9585-5614355dc0c5	8d582044-afec-4722-b97d-1df73c1d199a	t	${role_manage-consent}	manage-consent	17cb7d2b-a522-4b50-93ae-489251f79a4d	8d582044-afec-4722-b97d-1df73c1d199a	\N
b4f1cd2a-7948-44b4-8449-9f27e7b54a47	8d582044-afec-4722-b97d-1df73c1d199a	t	${role_view-groups}	view-groups	17cb7d2b-a522-4b50-93ae-489251f79a4d	8d582044-afec-4722-b97d-1df73c1d199a	\N
6fa7175e-62b0-4d0e-9d77-5063b3aeb354	8d582044-afec-4722-b97d-1df73c1d199a	t	${role_delete-account}	delete-account	17cb7d2b-a522-4b50-93ae-489251f79a4d	8d582044-afec-4722-b97d-1df73c1d199a	\N
9b0eabca-38ab-4799-a793-f5c510e60d40	d5e265b6-5638-4d69-ab44-29061a3e5027	t	${role_read-token}	read-token	17cb7d2b-a522-4b50-93ae-489251f79a4d	d5e265b6-5638-4d69-ab44-29061a3e5027	\N
0a0110a3-8f5a-40e8-8331-6c34f624cfeb	89ebbf1b-144e-436d-b46e-b04abf7c596b	t	${role_impersonation}	impersonation	17cb7d2b-a522-4b50-93ae-489251f79a4d	89ebbf1b-144e-436d-b46e-b04abf7c596b	\N
6c8b1af7-403b-48f7-816d-59ac05c46b8c	17cb7d2b-a522-4b50-93ae-489251f79a4d	f	${role_offline-access}	offline_access	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N	\N
21527ac9-ba1d-4129-af1f-a25cc918c896	17cb7d2b-a522-4b50-93ae-489251f79a4d	f	${role_uma_authorization}	uma_authorization	17cb7d2b-a522-4b50-93ae-489251f79a4d	\N	\N
\.


--
-- Data for Name: migration_model; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migration_model (id, version, update_time) FROM stdin;
p00e0	26.3.5	1795171764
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
87118ebc-d7ff-4281-8d68-b8dbac4dccb8	audience resolve	openid-connect	oidc-audience-resolve-mapper	fc7e5a54-0957-4881-8c1f-1f42601696f1	\N
79af192f-cf1a-4bc6-be60-a789f4a1d440	locale	openid-connect	oidc-usermodel-attribute-mapper	68c1c74c-0b82-4e00-807a-24229e49f2e3	\N
3d8c787d-620d-4461-8d6a-e17592a0964f	role list	saml	saml-role-list-mapper	\N	934109a1-d123-49c9-b6db-f3902a269968
acb0a1a6-9f50-4e1a-bbe4-2d3b67093baa	organization	saml	saml-organization-membership-mapper	\N	04de901b-8233-4b2f-a4f8-53250b002f05
135682d9-7f93-4417-b457-3dee7037ee92	full name	openid-connect	oidc-full-name-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
519fc51b-60fc-4f40-8ad3-06bb8b748a92	family name	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
7abfbfc3-4879-43de-a803-d53121e34ac8	given name	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
f134ea4b-46fa-4f7f-b29a-164bfe06fab4	middle name	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
299e690e-2bc5-4354-bb72-22ba6b6e061f	nickname	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
e84a12a5-4e5a-43b7-b0e5-e1fdf7eadd90	username	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
8e98c45b-626c-4e53-9fee-2e271463ca8c	profile	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
73e0d653-7d12-414d-bddc-608cceb7db6e	picture	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
24701361-811c-483c-b69a-3658f471ac63	website	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
22029584-5ea4-4e78-a64b-4af6385e3572	gender	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
49fa8128-2be0-40cd-b25b-725e2f46ab81	birthdate	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
27328b22-8f18-4989-a22f-9b47e1a8829c	zoneinfo	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
1b410f06-2f81-4025-8650-4318b282f0ec	locale	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
c0ff7154-3b48-43c4-b88b-924d0047c881	updated at	openid-connect	oidc-usermodel-attribute-mapper	\N	a452b8f6-9ff5-4277-8c9d-e205cdb96020
feebab32-f4a6-4e67-9cc6-afc2741673ce	email	openid-connect	oidc-usermodel-attribute-mapper	\N	ac80576d-547a-4c99-89ba-c88539f91127
8dd565a0-e081-4ab8-81c1-1a5808fce449	email verified	openid-connect	oidc-usermodel-property-mapper	\N	ac80576d-547a-4c99-89ba-c88539f91127
dca3462f-64da-46ba-af62-b9816e68ea06	address	openid-connect	oidc-address-mapper	\N	2694dd86-bc06-4379-81ba-31c6ecba3640
15153530-d49a-4638-a772-44a39a7e12f3	phone number	openid-connect	oidc-usermodel-attribute-mapper	\N	7f16b6a9-f5af-44c4-8394-ddde13a0b49e
aa4beff6-49c9-4294-9fed-ab87b33a8bf2	phone number verified	openid-connect	oidc-usermodel-attribute-mapper	\N	7f16b6a9-f5af-44c4-8394-ddde13a0b49e
c98ea586-a6a2-4956-84a3-1bdc822cc6f8	realm roles	openid-connect	oidc-usermodel-realm-role-mapper	\N	27b286bd-4c50-4358-9fe9-7af3972ee3b2
b38c9e57-828d-4bbc-9073-18d612077e43	client roles	openid-connect	oidc-usermodel-client-role-mapper	\N	27b286bd-4c50-4358-9fe9-7af3972ee3b2
7955b9e9-c23f-4d8b-8840-afe06a0acba6	audience resolve	openid-connect	oidc-audience-resolve-mapper	\N	27b286bd-4c50-4358-9fe9-7af3972ee3b2
92901f44-ec29-4484-b09d-dbbc50ee8153	allowed web origins	openid-connect	oidc-allowed-origins-mapper	\N	424a617f-894a-492c-8790-da58f91b4355
89eed852-14b5-49ad-97f5-7824b247b377	upn	openid-connect	oidc-usermodel-attribute-mapper	\N	21371803-e1d5-495c-b475-972463d313aa
48ac82f5-8be0-4ebf-9a1e-5181cde67fc8	groups	openid-connect	oidc-usermodel-realm-role-mapper	\N	21371803-e1d5-495c-b475-972463d313aa
dd851b4e-233e-45b0-8eee-d88538f2d5be	acr loa level	openid-connect	oidc-acr-mapper	\N	e6a35200-ad98-4179-890e-48ccd4cd73d8
674d103b-0ea8-4a12-9e4f-c0a16a1fe404	auth_time	openid-connect	oidc-usersessionmodel-note-mapper	\N	8b41eec0-44cf-444f-a0a3-88c3cf711abe
166875d8-0699-4c2e-8b07-b421c8d2b84a	sub	openid-connect	oidc-sub-mapper	\N	8b41eec0-44cf-444f-a0a3-88c3cf711abe
1335e506-de58-477f-bbde-6bd00ae25993	Client ID	openid-connect	oidc-usersessionmodel-note-mapper	\N	24e6c8ac-63f6-4f02-9fe0-befc78f833c1
2e07c173-e2c3-4777-94d8-591cdf23a717	Client Host	openid-connect	oidc-usersessionmodel-note-mapper	\N	24e6c8ac-63f6-4f02-9fe0-befc78f833c1
33cb64fc-94f9-40b4-b046-fd58dbcb97f5	Client IP Address	openid-connect	oidc-usersessionmodel-note-mapper	\N	24e6c8ac-63f6-4f02-9fe0-befc78f833c1
06a14114-5b48-484e-b346-99ddcb5b4193	organization	openid-connect	oidc-organization-membership-mapper	\N	c1341eba-a523-4035-962e-d37c52eed183
\.


--
-- Data for Name: protocol_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper_config (protocol_mapper_id, value, name) FROM stdin;
79af192f-cf1a-4bc6-be60-a789f4a1d440	true	introspection.token.claim
79af192f-cf1a-4bc6-be60-a789f4a1d440	true	userinfo.token.claim
79af192f-cf1a-4bc6-be60-a789f4a1d440	locale	user.attribute
79af192f-cf1a-4bc6-be60-a789f4a1d440	true	id.token.claim
79af192f-cf1a-4bc6-be60-a789f4a1d440	true	access.token.claim
79af192f-cf1a-4bc6-be60-a789f4a1d440	locale	claim.name
79af192f-cf1a-4bc6-be60-a789f4a1d440	String	jsonType.label
3d8c787d-620d-4461-8d6a-e17592a0964f	false	single
3d8c787d-620d-4461-8d6a-e17592a0964f	Basic	attribute.nameformat
3d8c787d-620d-4461-8d6a-e17592a0964f	Role	attribute.name
135682d9-7f93-4417-b457-3dee7037ee92	true	introspection.token.claim
135682d9-7f93-4417-b457-3dee7037ee92	true	userinfo.token.claim
135682d9-7f93-4417-b457-3dee7037ee92	true	id.token.claim
135682d9-7f93-4417-b457-3dee7037ee92	true	access.token.claim
1b410f06-2f81-4025-8650-4318b282f0ec	true	introspection.token.claim
1b410f06-2f81-4025-8650-4318b282f0ec	true	userinfo.token.claim
1b410f06-2f81-4025-8650-4318b282f0ec	locale	user.attribute
1b410f06-2f81-4025-8650-4318b282f0ec	true	id.token.claim
1b410f06-2f81-4025-8650-4318b282f0ec	true	access.token.claim
1b410f06-2f81-4025-8650-4318b282f0ec	locale	claim.name
1b410f06-2f81-4025-8650-4318b282f0ec	String	jsonType.label
22029584-5ea4-4e78-a64b-4af6385e3572	true	introspection.token.claim
22029584-5ea4-4e78-a64b-4af6385e3572	true	userinfo.token.claim
22029584-5ea4-4e78-a64b-4af6385e3572	gender	user.attribute
22029584-5ea4-4e78-a64b-4af6385e3572	true	id.token.claim
22029584-5ea4-4e78-a64b-4af6385e3572	true	access.token.claim
22029584-5ea4-4e78-a64b-4af6385e3572	gender	claim.name
22029584-5ea4-4e78-a64b-4af6385e3572	String	jsonType.label
24701361-811c-483c-b69a-3658f471ac63	true	introspection.token.claim
24701361-811c-483c-b69a-3658f471ac63	true	userinfo.token.claim
24701361-811c-483c-b69a-3658f471ac63	website	user.attribute
24701361-811c-483c-b69a-3658f471ac63	true	id.token.claim
24701361-811c-483c-b69a-3658f471ac63	true	access.token.claim
24701361-811c-483c-b69a-3658f471ac63	website	claim.name
24701361-811c-483c-b69a-3658f471ac63	String	jsonType.label
27328b22-8f18-4989-a22f-9b47e1a8829c	true	introspection.token.claim
27328b22-8f18-4989-a22f-9b47e1a8829c	true	userinfo.token.claim
27328b22-8f18-4989-a22f-9b47e1a8829c	zoneinfo	user.attribute
27328b22-8f18-4989-a22f-9b47e1a8829c	true	id.token.claim
27328b22-8f18-4989-a22f-9b47e1a8829c	true	access.token.claim
27328b22-8f18-4989-a22f-9b47e1a8829c	zoneinfo	claim.name
27328b22-8f18-4989-a22f-9b47e1a8829c	String	jsonType.label
299e690e-2bc5-4354-bb72-22ba6b6e061f	true	introspection.token.claim
299e690e-2bc5-4354-bb72-22ba6b6e061f	true	userinfo.token.claim
299e690e-2bc5-4354-bb72-22ba6b6e061f	nickname	user.attribute
299e690e-2bc5-4354-bb72-22ba6b6e061f	true	id.token.claim
299e690e-2bc5-4354-bb72-22ba6b6e061f	true	access.token.claim
299e690e-2bc5-4354-bb72-22ba6b6e061f	nickname	claim.name
299e690e-2bc5-4354-bb72-22ba6b6e061f	String	jsonType.label
49fa8128-2be0-40cd-b25b-725e2f46ab81	true	introspection.token.claim
49fa8128-2be0-40cd-b25b-725e2f46ab81	true	userinfo.token.claim
49fa8128-2be0-40cd-b25b-725e2f46ab81	birthdate	user.attribute
49fa8128-2be0-40cd-b25b-725e2f46ab81	true	id.token.claim
49fa8128-2be0-40cd-b25b-725e2f46ab81	true	access.token.claim
49fa8128-2be0-40cd-b25b-725e2f46ab81	birthdate	claim.name
49fa8128-2be0-40cd-b25b-725e2f46ab81	String	jsonType.label
519fc51b-60fc-4f40-8ad3-06bb8b748a92	true	introspection.token.claim
519fc51b-60fc-4f40-8ad3-06bb8b748a92	true	userinfo.token.claim
519fc51b-60fc-4f40-8ad3-06bb8b748a92	lastName	user.attribute
519fc51b-60fc-4f40-8ad3-06bb8b748a92	true	id.token.claim
519fc51b-60fc-4f40-8ad3-06bb8b748a92	true	access.token.claim
519fc51b-60fc-4f40-8ad3-06bb8b748a92	family_name	claim.name
519fc51b-60fc-4f40-8ad3-06bb8b748a92	String	jsonType.label
73e0d653-7d12-414d-bddc-608cceb7db6e	true	introspection.token.claim
73e0d653-7d12-414d-bddc-608cceb7db6e	true	userinfo.token.claim
73e0d653-7d12-414d-bddc-608cceb7db6e	picture	user.attribute
73e0d653-7d12-414d-bddc-608cceb7db6e	true	id.token.claim
73e0d653-7d12-414d-bddc-608cceb7db6e	true	access.token.claim
73e0d653-7d12-414d-bddc-608cceb7db6e	picture	claim.name
73e0d653-7d12-414d-bddc-608cceb7db6e	String	jsonType.label
7abfbfc3-4879-43de-a803-d53121e34ac8	true	introspection.token.claim
7abfbfc3-4879-43de-a803-d53121e34ac8	true	userinfo.token.claim
7abfbfc3-4879-43de-a803-d53121e34ac8	firstName	user.attribute
7abfbfc3-4879-43de-a803-d53121e34ac8	true	id.token.claim
7abfbfc3-4879-43de-a803-d53121e34ac8	true	access.token.claim
7abfbfc3-4879-43de-a803-d53121e34ac8	given_name	claim.name
7abfbfc3-4879-43de-a803-d53121e34ac8	String	jsonType.label
8e98c45b-626c-4e53-9fee-2e271463ca8c	true	introspection.token.claim
8e98c45b-626c-4e53-9fee-2e271463ca8c	true	userinfo.token.claim
8e98c45b-626c-4e53-9fee-2e271463ca8c	profile	user.attribute
8e98c45b-626c-4e53-9fee-2e271463ca8c	true	id.token.claim
8e98c45b-626c-4e53-9fee-2e271463ca8c	true	access.token.claim
8e98c45b-626c-4e53-9fee-2e271463ca8c	profile	claim.name
8e98c45b-626c-4e53-9fee-2e271463ca8c	String	jsonType.label
c0ff7154-3b48-43c4-b88b-924d0047c881	true	introspection.token.claim
c0ff7154-3b48-43c4-b88b-924d0047c881	true	userinfo.token.claim
c0ff7154-3b48-43c4-b88b-924d0047c881	updatedAt	user.attribute
c0ff7154-3b48-43c4-b88b-924d0047c881	true	id.token.claim
c0ff7154-3b48-43c4-b88b-924d0047c881	true	access.token.claim
c0ff7154-3b48-43c4-b88b-924d0047c881	updated_at	claim.name
c0ff7154-3b48-43c4-b88b-924d0047c881	long	jsonType.label
e84a12a5-4e5a-43b7-b0e5-e1fdf7eadd90	true	introspection.token.claim
e84a12a5-4e5a-43b7-b0e5-e1fdf7eadd90	true	userinfo.token.claim
e84a12a5-4e5a-43b7-b0e5-e1fdf7eadd90	username	user.attribute
e84a12a5-4e5a-43b7-b0e5-e1fdf7eadd90	true	id.token.claim
e84a12a5-4e5a-43b7-b0e5-e1fdf7eadd90	true	access.token.claim
e84a12a5-4e5a-43b7-b0e5-e1fdf7eadd90	preferred_username	claim.name
e84a12a5-4e5a-43b7-b0e5-e1fdf7eadd90	String	jsonType.label
f134ea4b-46fa-4f7f-b29a-164bfe06fab4	true	introspection.token.claim
f134ea4b-46fa-4f7f-b29a-164bfe06fab4	true	userinfo.token.claim
f134ea4b-46fa-4f7f-b29a-164bfe06fab4	middleName	user.attribute
f134ea4b-46fa-4f7f-b29a-164bfe06fab4	true	id.token.claim
f134ea4b-46fa-4f7f-b29a-164bfe06fab4	true	access.token.claim
f134ea4b-46fa-4f7f-b29a-164bfe06fab4	middle_name	claim.name
f134ea4b-46fa-4f7f-b29a-164bfe06fab4	String	jsonType.label
8dd565a0-e081-4ab8-81c1-1a5808fce449	true	introspection.token.claim
8dd565a0-e081-4ab8-81c1-1a5808fce449	true	userinfo.token.claim
8dd565a0-e081-4ab8-81c1-1a5808fce449	emailVerified	user.attribute
8dd565a0-e081-4ab8-81c1-1a5808fce449	true	id.token.claim
8dd565a0-e081-4ab8-81c1-1a5808fce449	true	access.token.claim
8dd565a0-e081-4ab8-81c1-1a5808fce449	email_verified	claim.name
8dd565a0-e081-4ab8-81c1-1a5808fce449	boolean	jsonType.label
feebab32-f4a6-4e67-9cc6-afc2741673ce	true	introspection.token.claim
feebab32-f4a6-4e67-9cc6-afc2741673ce	true	userinfo.token.claim
feebab32-f4a6-4e67-9cc6-afc2741673ce	email	user.attribute
feebab32-f4a6-4e67-9cc6-afc2741673ce	true	id.token.claim
feebab32-f4a6-4e67-9cc6-afc2741673ce	true	access.token.claim
feebab32-f4a6-4e67-9cc6-afc2741673ce	email	claim.name
feebab32-f4a6-4e67-9cc6-afc2741673ce	String	jsonType.label
dca3462f-64da-46ba-af62-b9816e68ea06	formatted	user.attribute.formatted
dca3462f-64da-46ba-af62-b9816e68ea06	country	user.attribute.country
dca3462f-64da-46ba-af62-b9816e68ea06	true	introspection.token.claim
dca3462f-64da-46ba-af62-b9816e68ea06	postal_code	user.attribute.postal_code
dca3462f-64da-46ba-af62-b9816e68ea06	true	userinfo.token.claim
dca3462f-64da-46ba-af62-b9816e68ea06	street	user.attribute.street
dca3462f-64da-46ba-af62-b9816e68ea06	true	id.token.claim
dca3462f-64da-46ba-af62-b9816e68ea06	region	user.attribute.region
dca3462f-64da-46ba-af62-b9816e68ea06	true	access.token.claim
dca3462f-64da-46ba-af62-b9816e68ea06	locality	user.attribute.locality
15153530-d49a-4638-a772-44a39a7e12f3	true	introspection.token.claim
15153530-d49a-4638-a772-44a39a7e12f3	true	userinfo.token.claim
15153530-d49a-4638-a772-44a39a7e12f3	phoneNumber	user.attribute
15153530-d49a-4638-a772-44a39a7e12f3	true	id.token.claim
15153530-d49a-4638-a772-44a39a7e12f3	true	access.token.claim
15153530-d49a-4638-a772-44a39a7e12f3	phone_number	claim.name
15153530-d49a-4638-a772-44a39a7e12f3	String	jsonType.label
aa4beff6-49c9-4294-9fed-ab87b33a8bf2	true	introspection.token.claim
aa4beff6-49c9-4294-9fed-ab87b33a8bf2	true	userinfo.token.claim
aa4beff6-49c9-4294-9fed-ab87b33a8bf2	phoneNumberVerified	user.attribute
aa4beff6-49c9-4294-9fed-ab87b33a8bf2	true	id.token.claim
aa4beff6-49c9-4294-9fed-ab87b33a8bf2	true	access.token.claim
aa4beff6-49c9-4294-9fed-ab87b33a8bf2	phone_number_verified	claim.name
aa4beff6-49c9-4294-9fed-ab87b33a8bf2	boolean	jsonType.label
7955b9e9-c23f-4d8b-8840-afe06a0acba6	true	introspection.token.claim
7955b9e9-c23f-4d8b-8840-afe06a0acba6	true	access.token.claim
b38c9e57-828d-4bbc-9073-18d612077e43	true	introspection.token.claim
b38c9e57-828d-4bbc-9073-18d612077e43	true	multivalued
b38c9e57-828d-4bbc-9073-18d612077e43	foo	user.attribute
b38c9e57-828d-4bbc-9073-18d612077e43	true	access.token.claim
b38c9e57-828d-4bbc-9073-18d612077e43	resource_access.${client_id}.roles	claim.name
b38c9e57-828d-4bbc-9073-18d612077e43	String	jsonType.label
c98ea586-a6a2-4956-84a3-1bdc822cc6f8	true	introspection.token.claim
c98ea586-a6a2-4956-84a3-1bdc822cc6f8	true	multivalued
c98ea586-a6a2-4956-84a3-1bdc822cc6f8	foo	user.attribute
c98ea586-a6a2-4956-84a3-1bdc822cc6f8	true	access.token.claim
c98ea586-a6a2-4956-84a3-1bdc822cc6f8	realm_access.roles	claim.name
c98ea586-a6a2-4956-84a3-1bdc822cc6f8	String	jsonType.label
92901f44-ec29-4484-b09d-dbbc50ee8153	true	introspection.token.claim
92901f44-ec29-4484-b09d-dbbc50ee8153	true	access.token.claim
48ac82f5-8be0-4ebf-9a1e-5181cde67fc8	true	introspection.token.claim
48ac82f5-8be0-4ebf-9a1e-5181cde67fc8	true	multivalued
48ac82f5-8be0-4ebf-9a1e-5181cde67fc8	foo	user.attribute
48ac82f5-8be0-4ebf-9a1e-5181cde67fc8	true	id.token.claim
48ac82f5-8be0-4ebf-9a1e-5181cde67fc8	true	access.token.claim
48ac82f5-8be0-4ebf-9a1e-5181cde67fc8	groups	claim.name
48ac82f5-8be0-4ebf-9a1e-5181cde67fc8	String	jsonType.label
89eed852-14b5-49ad-97f5-7824b247b377	true	introspection.token.claim
89eed852-14b5-49ad-97f5-7824b247b377	true	userinfo.token.claim
89eed852-14b5-49ad-97f5-7824b247b377	username	user.attribute
89eed852-14b5-49ad-97f5-7824b247b377	true	id.token.claim
89eed852-14b5-49ad-97f5-7824b247b377	true	access.token.claim
89eed852-14b5-49ad-97f5-7824b247b377	upn	claim.name
89eed852-14b5-49ad-97f5-7824b247b377	String	jsonType.label
dd851b4e-233e-45b0-8eee-d88538f2d5be	true	introspection.token.claim
dd851b4e-233e-45b0-8eee-d88538f2d5be	true	id.token.claim
dd851b4e-233e-45b0-8eee-d88538f2d5be	true	access.token.claim
166875d8-0699-4c2e-8b07-b421c8d2b84a	true	introspection.token.claim
166875d8-0699-4c2e-8b07-b421c8d2b84a	true	access.token.claim
674d103b-0ea8-4a12-9e4f-c0a16a1fe404	AUTH_TIME	user.session.note
674d103b-0ea8-4a12-9e4f-c0a16a1fe404	true	introspection.token.claim
674d103b-0ea8-4a12-9e4f-c0a16a1fe404	true	id.token.claim
674d103b-0ea8-4a12-9e4f-c0a16a1fe404	true	access.token.claim
674d103b-0ea8-4a12-9e4f-c0a16a1fe404	auth_time	claim.name
674d103b-0ea8-4a12-9e4f-c0a16a1fe404	long	jsonType.label
1335e506-de58-477f-bbde-6bd00ae25993	client_id	user.session.note
1335e506-de58-477f-bbde-6bd00ae25993	true	introspection.token.claim
1335e506-de58-477f-bbde-6bd00ae25993	true	id.token.claim
1335e506-de58-477f-bbde-6bd00ae25993	true	access.token.claim
1335e506-de58-477f-bbde-6bd00ae25993	client_id	claim.name
1335e506-de58-477f-bbde-6bd00ae25993	String	jsonType.label
2e07c173-e2c3-4777-94d8-591cdf23a717	clientHost	user.session.note
2e07c173-e2c3-4777-94d8-591cdf23a717	true	introspection.token.claim
2e07c173-e2c3-4777-94d8-591cdf23a717	true	id.token.claim
2e07c173-e2c3-4777-94d8-591cdf23a717	true	access.token.claim
2e07c173-e2c3-4777-94d8-591cdf23a717	clientHost	claim.name
2e07c173-e2c3-4777-94d8-591cdf23a717	String	jsonType.label
33cb64fc-94f9-40b4-b046-fd58dbcb97f5	clientAddress	user.session.note
33cb64fc-94f9-40b4-b046-fd58dbcb97f5	true	introspection.token.claim
33cb64fc-94f9-40b4-b046-fd58dbcb97f5	true	id.token.claim
33cb64fc-94f9-40b4-b046-fd58dbcb97f5	true	access.token.claim
33cb64fc-94f9-40b4-b046-fd58dbcb97f5	clientAddress	claim.name
33cb64fc-94f9-40b4-b046-fd58dbcb97f5	String	jsonType.label
06a14114-5b48-484e-b346-99ddcb5b4193	true	introspection.token.claim
06a14114-5b48-484e-b346-99ddcb5b4193	true	multivalued
06a14114-5b48-484e-b346-99ddcb5b4193	true	id.token.claim
06a14114-5b48-484e-b346-99ddcb5b4193	true	access.token.claim
06a14114-5b48-484e-b346-99ddcb5b4193	organization	claim.name
06a14114-5b48-484e-b346-99ddcb5b4193	String	jsonType.label
\.


--
-- Data for Name: realm; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm (id, access_code_lifespan, user_action_lifespan, access_token_lifespan, account_theme, admin_theme, email_theme, enabled, events_enabled, events_expiration, login_theme, name, not_before, password_policy, registration_allowed, remember_me, reset_password_allowed, social, ssl_required, sso_idle_timeout, sso_max_lifespan, update_profile_on_soc_login, verify_email, master_admin_client, login_lifespan, internationalization_enabled, default_locale, reg_email_as_username, admin_events_enabled, admin_events_details_enabled, edit_username_allowed, otp_policy_counter, otp_policy_window, otp_policy_period, otp_policy_digits, otp_policy_alg, otp_policy_type, browser_flow, registration_flow, direct_grant_flow, reset_credentials_flow, client_auth_flow, offline_session_idle_timeout, revoke_refresh_token, access_token_life_implicit, login_with_email_allowed, duplicate_emails_allowed, docker_auth_flow, refresh_token_max_reuse, allow_user_managed_access, sso_max_lifespan_remember_me, sso_idle_timeout_remember_me, default_role) FROM stdin;
17cb7d2b-a522-4b50-93ae-489251f79a4d	60	300	60	\N	\N	\N	t	f	0	\N	master	0	\N	f	f	f	f	EXTERNAL	1800	36000	f	f	89ebbf1b-144e-436d-b46e-b04abf7c596b	1800	f	\N	f	f	f	f	0	1	30	6	HmacSHA1	totp	4ef1950f-dea2-46fb-839b-a849713b52a0	d572c432-2e26-4292-b447-426e16918fb4	cf1efd29-dadb-415f-81b7-71c1e3f64bdf	6b998911-6144-4037-8a77-18e1e62bbe71	0c68ce79-1e46-4700-952c-599d6dbd72d1	2592000	f	900	t	f	b41864d6-0cdc-4ca0-8b56-94a24e950c8e	0	f	0	0	73df3de6-2e65-49f4-9390-039647d93f89
\.


--
-- Data for Name: realm_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_attribute (name, realm_id, value) FROM stdin;
_browser_header.contentSecurityPolicyReportOnly	17cb7d2b-a522-4b50-93ae-489251f79a4d	
_browser_header.xContentTypeOptions	17cb7d2b-a522-4b50-93ae-489251f79a4d	nosniff
_browser_header.referrerPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	no-referrer
_browser_header.xRobotsTag	17cb7d2b-a522-4b50-93ae-489251f79a4d	none
_browser_header.xFrameOptions	17cb7d2b-a522-4b50-93ae-489251f79a4d	SAMEORIGIN
_browser_header.contentSecurityPolicy	17cb7d2b-a522-4b50-93ae-489251f79a4d	frame-src 'self'; frame-ancestors 'self'; object-src 'none';
_browser_header.strictTransportSecurity	17cb7d2b-a522-4b50-93ae-489251f79a4d	max-age=31536000; includeSubDomains
bruteForceProtected	17cb7d2b-a522-4b50-93ae-489251f79a4d	false
permanentLockout	17cb7d2b-a522-4b50-93ae-489251f79a4d	false
maxTemporaryLockouts	17cb7d2b-a522-4b50-93ae-489251f79a4d	0
bruteForceStrategy	17cb7d2b-a522-4b50-93ae-489251f79a4d	MULTIPLE
maxFailureWaitSeconds	17cb7d2b-a522-4b50-93ae-489251f79a4d	900
minimumQuickLoginWaitSeconds	17cb7d2b-a522-4b50-93ae-489251f79a4d	60
waitIncrementSeconds	17cb7d2b-a522-4b50-93ae-489251f79a4d	60
quickLoginCheckMilliSeconds	17cb7d2b-a522-4b50-93ae-489251f79a4d	1000
maxDeltaTimeSeconds	17cb7d2b-a522-4b50-93ae-489251f79a4d	43200
failureFactor	17cb7d2b-a522-4b50-93ae-489251f79a4d	30
realmReusableOtpCode	17cb7d2b-a522-4b50-93ae-489251f79a4d	false
firstBrokerLoginFlowId	17cb7d2b-a522-4b50-93ae-489251f79a4d	8ffc347b-df20-4add-b20c-bc4d6668c83d
displayName	17cb7d2b-a522-4b50-93ae-489251f79a4d	Keycloak
displayNameHtml	17cb7d2b-a522-4b50-93ae-489251f79a4d	<div class="kc-logo-text"><span>Keycloak</span></div>
defaultSignatureAlgorithm	17cb7d2b-a522-4b50-93ae-489251f79a4d	RS256
offlineSessionMaxLifespanEnabled	17cb7d2b-a522-4b50-93ae-489251f79a4d	false
offlineSessionMaxLifespan	17cb7d2b-a522-4b50-93ae-489251f79a4d	5184000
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
17cb7d2b-a522-4b50-93ae-489251f79a4d	jboss-logging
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
password	password	t	t	17cb7d2b-a522-4b50-93ae-489251f79a4d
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
8d582044-afec-4722-b97d-1df73c1d199a	/realms/master/account/*
fc7e5a54-0957-4881-8c1f-1f42601696f1	/realms/master/account/*
68c1c74c-0b82-4e00-807a-24229e49f2e3	/admin/master/console/*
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
a0905047-c336-4836-8411-4143c132e96e	VERIFY_EMAIL	Verify Email	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	VERIFY_EMAIL	50
2eecbf93-a3cc-4a0a-9325-c04f0305d06a	UPDATE_PROFILE	Update Profile	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	UPDATE_PROFILE	40
01e624d3-5e0b-4dc2-9a33-72fcf5bd3e96	CONFIGURE_TOTP	Configure OTP	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	CONFIGURE_TOTP	10
6dd04645-be2e-42d1-88e3-28e7ed0169e6	UPDATE_PASSWORD	Update Password	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	UPDATE_PASSWORD	30
cd1c60f4-483c-4bf3-89cf-622d3090e0eb	TERMS_AND_CONDITIONS	Terms and Conditions	17cb7d2b-a522-4b50-93ae-489251f79a4d	f	f	TERMS_AND_CONDITIONS	20
3224c98c-dad3-4d60-8cab-cfe04423c8a1	delete_account	Delete Account	17cb7d2b-a522-4b50-93ae-489251f79a4d	f	f	delete_account	60
069876d1-7b63-42ef-8ab5-9875028c6e83	delete_credential	Delete Credential	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	delete_credential	100
19149fd4-dcdb-4eca-917d-ae92954ce689	update_user_locale	Update User Locale	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	update_user_locale	1000
c24d5c86-a094-4dc3-8c75-9936e1ca4e76	CONFIGURE_RECOVERY_AUTHN_CODES	Recovery Authentication Codes	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	CONFIGURE_RECOVERY_AUTHN_CODES	120
38ce0fd8-86df-49e4-b5d0-5d9ffa0aacb3	webauthn-register	Webauthn Register	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	webauthn-register	70
9f6b5bee-8309-477c-89f6-94c6d209d5e6	webauthn-register-passwordless	Webauthn Register Passwordless	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	webauthn-register-passwordless	80
d6442e8e-e12f-4ff9-86b8-4902031b23f5	VERIFY_PROFILE	Verify Profile	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	VERIFY_PROFILE	90
33e7258d-537c-4782-be10-51d73a2e0328	idp_link	Linking Identity Provider	17cb7d2b-a522-4b50-93ae-489251f79a4d	t	f	idp_link	110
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
fc7e5a54-0957-4881-8c1f-1f42601696f1	b4f1cd2a-7948-44b4-8449-9f27e7b54a47
fc7e5a54-0957-4881-8c1f-1f42601696f1	247b951b-60a0-4180-b005-3a532de241c2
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
crt_jgroups	{"prvKey":"MIIEoQIBAAKCAQEA6SuXYUNwvisEjWvuE+iA1mPP79PtYEvP1uDY0nPTnUB3qOW1eIo35fNc3FnSXC6sAwCtXMrGfzEoyQKjmbQ4Oj2OPUvEEq0kaiyvNSesZ7anqsaauNBTRA1hYqzG39MDVlTmKyWXm3DOYDwf6YShn1OWnCPMa8ppg2FYgLAOGlDyBV7zBuajsS8ybJsFNm01n8yPXeg7mOgIU8uRvqUr6ihJG+lXtQztmpTxzh+z7FQ9p/AUofGTMd0bEqAzlL7my4UaIyVmSeN3z8aJL0F+eweGMmuZYg7RDoNajP6OYCP+7vwsn4t37Hr/WapIBK8mYD9uWf9kFFKqfhaFipAN7QIDAQABAoH/ZY4W4MX+1NTnprDbgNBDTR0r88jaGpbqbyx/QyovgM4TT/y8jUOmFQFp8I8uj/fD84rX9xJaYguHOAVuPAPCeZtV2FyniXrf4V6U8RHWhVWIsVjPCq+xlHI/eDrIY7QEQBW6KhC1d34qZL/LJmod+sbtUhRFdK00R4Seh24mtk62NNzQ3oL+wWz8Z2tIdowiRFxsf2Z6rGHiMVGk+3r4MFlxcKwELVtAHKWUvrrfNaAmy/1nZNU3jW8bxrRmZSeuj6jxMfa+jrCuXZSrGxLccAI0u6O4NUrHnJSWR7vnF5gu9KBDhVSMzVjNEPTfGROAP4gtmZUsXOky9i2VL+qxAoGBAPrOY65wsYPH5vHcO16Wzwu/kTKC9VA7Tqchiz3JFpBY6CcxJC9IoFvt2FVWykg0kj+K95u+abWh3YGlHyn8/qngDOz2ZhFVexbSh4fOOOiumYdl63Ve2I+5RjQoa0mk05iyxluTV0JmSEikFxwAOzdpf4NrVwTb6VYNk5ZBb+FlAoGBAO3/tTCJ+b24GcdE0yrpelqEZ7IhYS3HiAd7QdmU1wqIe4ZGWDMaD7+qrT6Ud5d666OZxqXtUafe3MpO7/y8XC/LsGt/ni3f5PYZWC7ewXyEZ+0GQRxTizvQZN+JuLtfe2PTCIqvAGMjtVjGNAhOCz1uEHIXYt2fiVS7aZPBqjXpAoGASUBgYsFtR0TqUbd165F2VUMVIECZb15zAWNNrLT/jxc4bsHuhJTcqRzVc09O8znPgRmQaf96Fl95N3VHndbTdkAG5mqssuFZevfwN5zmiCb+lkoRNA2IiKmfNHqdozutxUppnrNw5+bBs92hFj+HDA8W/AYsuzGTe9upQFhKWfUCgYEA7TjCNgZg6oxVDXz5aj1b2ls9LJz+yu2mFabypNgpW3NchCMbiJwCdI2/rq+3YEKCGwiMqxiYGlYWBoSVynlI/c7uIsgKNzmCcxYiAl2/x8gF+ogQYBaZol3+HZ2dhw4N5BsV2X3DSg3ulPTCKkD4DRvmwoGy5qo87Tr8ae1QJfkCgYAdcK9JY3fDaHjKjEc3kKqd82sbHo31HsFDMzIL2/yWiAfVa8GIRwh+noEladfFd2ZESTBH5lU9Wq3e8pFNWrMYLwmrxulnaVzE9xcRN21aGa5T8yaEGSNKLGTob1P9KY5BqCPvwC/6tXbkiU9B9wBL5qPlHGzxYZC7NbarCGHi/Q==","pubKey":"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA6SuXYUNwvisEjWvuE+iA1mPP79PtYEvP1uDY0nPTnUB3qOW1eIo35fNc3FnSXC6sAwCtXMrGfzEoyQKjmbQ4Oj2OPUvEEq0kaiyvNSesZ7anqsaauNBTRA1hYqzG39MDVlTmKyWXm3DOYDwf6YShn1OWnCPMa8ppg2FYgLAOGlDyBV7zBuajsS8ybJsFNm01n8yPXeg7mOgIU8uRvqUr6ihJG+lXtQztmpTxzh+z7FQ9p/AUofGTMd0bEqAzlL7my4UaIyVmSeN3z8aJL0F+eweGMmuZYg7RDoNajP6OYCP+7vwsn4t37Hr/WapIBK8mYD9uWf9kFFKqfhaFipAN7QIDAQAB","crt":"MIICnTCCAYUCBgGh+JNCwjANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdqZ3JvdXBzMB4XDTI2MTEyMDEwNDc0MloXDTI3MDExOTEwNDkyMlowEjEQMA4GA1UEAwwHamdyb3VwczCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAOkrl2FDcL4rBI1r7hPogNZjz+/T7WBLz9bg2NJz051Ad6jltXiKN+XzXNxZ0lwurAMArVzKxn8xKMkCo5m0ODo9jj1LxBKtJGosrzUnrGe2p6rGmrjQU0QNYWKsxt/TA1ZU5isll5twzmA8H+mEoZ9TlpwjzGvKaYNhWICwDhpQ8gVe8wbmo7EvMmybBTZtNZ/Mj13oO5joCFPLkb6lK+ooSRvpV7UM7ZqU8c4fs+xUPafwFKHxkzHdGxKgM5S+5suFGiMlZknjd8/GiS9BfnsHhjJrmWIO0Q6DWoz+jmAj/u78LJ+Ld+x6/1mqSASvJmA/bln/ZBRSqn4WhYqQDe0CAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAFCdAU2NOp3/lLrGNYXIImLAVvjJpLt7vgJcJIgSoYNmlCMKNqaiKLJ2jACVLQew7AvCsv02P50OcthDGdIxQanmk65PjQ0qDF0dMrgUftB8SQnuTpOWLOI/KcpK0ee/VLM1K4xtoSGtthHQZPk9BaMDS28azNsYVcKzvCBlE/JdjdqVQvRn803AQGLEjTXbuzfUAGfersk8MoivW+HXVIHwwz7vIoI+UBrpkZbUW1FhB/X7C/2w8NcG17HxzMPfDXqy0yWohEwLSgO7uXWjWyhKmiNNlTx15/+/2jC6JLkSq5WQZPl1GXPHUpOo8vOeAp1aJJ11LEvG+JRdHnPL2IA==","alias":"8dd90a79-ce8f-446c-9145-d08ce5122ec1","generatedMillis":1795171762938}	0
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
68c1c74c-0b82-4e00-807a-24229e49f2e3	+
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


