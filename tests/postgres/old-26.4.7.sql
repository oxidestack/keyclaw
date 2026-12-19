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
-- Name: workflow_state; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workflow_state (
    execution_id character varying(255) NOT NULL,
    resource_id character varying(255) NOT NULL,
    workflow_id character varying(255) NOT NULL,
    workflow_provider_id character varying(255),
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
a08deca8-f1c0-4b7d-b622-fc4792e352cf	\N	auth-cookie	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ae0766fc-2e1f-4f6b-bcc0-66b3a3ac1b30	2	10	f	\N	\N
3865996f-743b-4ec4-a50c-64fb5505b7c6	\N	auth-spnego	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ae0766fc-2e1f-4f6b-bcc0-66b3a3ac1b30	3	20	f	\N	\N
3ab37d84-c383-41d2-8576-f65afb34f1df	\N	identity-provider-redirector	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ae0766fc-2e1f-4f6b-bcc0-66b3a3ac1b30	2	25	f	\N	\N
b7f94ea7-4ca1-44a7-8914-726a581b3ddd	\N	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ae0766fc-2e1f-4f6b-bcc0-66b3a3ac1b30	2	30	t	a7702400-b0a6-4e56-bf0c-a2acff57038e	\N
477e57bd-716e-43aa-bf11-d55b159c7aaf	\N	auth-username-password-form	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	a7702400-b0a6-4e56-bf0c-a2acff57038e	0	10	f	\N	\N
69c4cae2-1687-4aeb-ac73-72968ec82f8f	\N	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	a7702400-b0a6-4e56-bf0c-a2acff57038e	1	20	t	963f2202-9586-4a89-8fd4-54e27b66b1bb	\N
2c778bc8-da0d-4e56-a5e3-2f8f2d2b7ec5	\N	conditional-user-configured	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	963f2202-9586-4a89-8fd4-54e27b66b1bb	0	10	f	\N	\N
b214152c-09db-4f46-88c4-573800eb9df6	\N	conditional-credential	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	963f2202-9586-4a89-8fd4-54e27b66b1bb	0	20	f	\N	1837ac79-b125-42bf-a5b6-86166bbc87be
fe061575-c034-40f6-8130-1b249cbdd4a8	\N	auth-otp-form	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	963f2202-9586-4a89-8fd4-54e27b66b1bb	2	30	f	\N	\N
d0ac6cd8-39e2-4ada-b4cd-590db73ef200	\N	webauthn-authenticator	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	963f2202-9586-4a89-8fd4-54e27b66b1bb	3	40	f	\N	\N
917e28b6-2523-4525-ba1c-87489e6b61aa	\N	auth-recovery-authn-code-form	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	963f2202-9586-4a89-8fd4-54e27b66b1bb	3	50	f	\N	\N
42b7cea5-00c3-44b5-94ea-18883d96fb79	\N	direct-grant-validate-username	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	e5fbfee5-8a3f-4f4b-92cc-20584eddaeaf	0	10	f	\N	\N
0b152fde-5db6-4eb5-a350-e32609dfa3bd	\N	direct-grant-validate-password	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	e5fbfee5-8a3f-4f4b-92cc-20584eddaeaf	0	20	f	\N	\N
d3332394-cf63-4861-a893-a3a79cf33f24	\N	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	e5fbfee5-8a3f-4f4b-92cc-20584eddaeaf	1	30	t	284eac0b-880c-464f-87a3-ad5668aa77e9	\N
0fffa160-a2dd-4613-bda9-82e2ca424f13	\N	conditional-user-configured	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	284eac0b-880c-464f-87a3-ad5668aa77e9	0	10	f	\N	\N
45d28953-f5e8-4a21-9191-fb68fffb0282	\N	direct-grant-validate-otp	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	284eac0b-880c-464f-87a3-ad5668aa77e9	0	20	f	\N	\N
df06ba04-f5e7-4367-90b2-2359c2c7817e	\N	registration-page-form	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	9a1910d7-1a83-4df7-9d1c-71fc1eff702b	0	10	t	d4f62300-c2d4-4191-aa23-718df292c5a6	\N
ee0e3471-59f1-40ca-a3a0-2a031f6f714d	\N	registration-user-creation	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	d4f62300-c2d4-4191-aa23-718df292c5a6	0	20	f	\N	\N
303ece01-ac06-40c8-8759-9b7fec8450c4	\N	registration-password-action	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	d4f62300-c2d4-4191-aa23-718df292c5a6	0	50	f	\N	\N
c831d17a-3bfb-481c-83ed-05ff995223f8	\N	registration-recaptcha-action	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	d4f62300-c2d4-4191-aa23-718df292c5a6	3	60	f	\N	\N
0cc6ccdd-d2b9-45a9-8210-d146088a5c7a	\N	registration-terms-and-conditions	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	d4f62300-c2d4-4191-aa23-718df292c5a6	3	70	f	\N	\N
471c712e-b583-4e9b-97cc-a79d55720966	\N	reset-credentials-choose-user	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	295e274c-08e5-4b91-a2f4-2abfe390ae00	0	10	f	\N	\N
f1c1cfa9-2e43-488d-94b0-283ae11d8af3	\N	reset-credential-email	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	295e274c-08e5-4b91-a2f4-2abfe390ae00	0	20	f	\N	\N
5c29010c-195f-472f-8cba-5120eabca605	\N	reset-password	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	295e274c-08e5-4b91-a2f4-2abfe390ae00	0	30	f	\N	\N
be895440-527a-4cdf-a7c6-ce790aed91a7	\N	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	295e274c-08e5-4b91-a2f4-2abfe390ae00	1	40	t	e8bf570c-61da-4f97-a8ce-a495d7772477	\N
61b0cb8f-92aa-4781-ab50-0e0712314c75	\N	conditional-user-configured	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	e8bf570c-61da-4f97-a8ce-a495d7772477	0	10	f	\N	\N
1c0e4452-167c-4b51-918b-bf9f371daa2c	\N	reset-otp	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	e8bf570c-61da-4f97-a8ce-a495d7772477	0	20	f	\N	\N
17ea4652-3f45-4847-987b-160d7645a983	\N	client-secret	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	71b672ba-3976-46b1-a7d9-7f2840ef9ad2	2	10	f	\N	\N
d8200ef0-877a-44f3-a4d3-b0c256fc5bc8	\N	client-jwt	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	71b672ba-3976-46b1-a7d9-7f2840ef9ad2	2	20	f	\N	\N
969ec3b7-2431-4ead-b99c-9222c84b6e07	\N	client-secret-jwt	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	71b672ba-3976-46b1-a7d9-7f2840ef9ad2	2	30	f	\N	\N
571ad891-9310-4563-b0fe-b3403a682407	\N	client-x509	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	71b672ba-3976-46b1-a7d9-7f2840ef9ad2	2	40	f	\N	\N
8eb94cb5-29f4-4617-96e4-aa5350f887a6	\N	idp-review-profile	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	afbafc06-6f08-4242-87cd-69b16947b3ed	0	10	f	\N	31c433f6-b0f4-48de-9f74-0504f35957ab
76ca75d2-3172-4331-bc4a-69da4074ec56	\N	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	afbafc06-6f08-4242-87cd-69b16947b3ed	0	20	t	4c93f5dc-faca-4813-acae-080f00500f12	\N
9db98ab9-2c67-4e06-8558-26787f95152b	\N	idp-create-user-if-unique	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	4c93f5dc-faca-4813-acae-080f00500f12	2	10	f	\N	bc1505f6-9bbd-49f9-abdc-b445dd17766a
c0fed6e6-1a01-4016-b8f0-822593d7cb58	\N	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	4c93f5dc-faca-4813-acae-080f00500f12	2	20	t	d8545a7e-b7ab-41a1-b9df-812ec5750518	\N
6ff3ea8b-1fab-41bf-be9a-b7e8e7a9bc91	\N	idp-confirm-link	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	d8545a7e-b7ab-41a1-b9df-812ec5750518	0	10	f	\N	\N
7c7e6f7f-bf58-43f4-8e88-ba9c05e8c119	\N	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	d8545a7e-b7ab-41a1-b9df-812ec5750518	0	20	t	17ba5f0d-9ec5-4476-9a11-3de8480de985	\N
c2b8d5ce-7921-4aab-b7d2-6cee3848061b	\N	idp-email-verification	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	17ba5f0d-9ec5-4476-9a11-3de8480de985	2	10	f	\N	\N
3b008cf7-01ca-4855-ac09-217a5feae542	\N	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	17ba5f0d-9ec5-4476-9a11-3de8480de985	2	20	t	e875b4a8-3228-4e9a-be35-c7e937dabd13	\N
8a932676-b245-47c4-b1b4-a9e92ecea699	\N	idp-username-password-form	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	e875b4a8-3228-4e9a-be35-c7e937dabd13	0	10	f	\N	\N
3bda0bb6-3d31-4889-8f41-6fdfc7cf31bc	\N	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	e875b4a8-3228-4e9a-be35-c7e937dabd13	1	20	t	a0cf020a-db93-45a7-a1c6-de913127574c	\N
20704ae3-6e7f-45bc-b931-0343de34769a	\N	conditional-user-configured	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	a0cf020a-db93-45a7-a1c6-de913127574c	0	10	f	\N	\N
246f97b6-f305-4a32-ad2a-03af28b62d96	\N	conditional-credential	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	a0cf020a-db93-45a7-a1c6-de913127574c	0	20	f	\N	41960441-318e-4066-9891-647221a26dbc
5686b455-b079-46da-8fc7-878958cf443b	\N	auth-otp-form	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	a0cf020a-db93-45a7-a1c6-de913127574c	2	30	f	\N	\N
5ea0f674-4ba8-43e7-9640-539462797074	\N	webauthn-authenticator	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	a0cf020a-db93-45a7-a1c6-de913127574c	3	40	f	\N	\N
9284798c-31de-4e6b-be02-d0587442df6f	\N	auth-recovery-authn-code-form	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	a0cf020a-db93-45a7-a1c6-de913127574c	3	50	f	\N	\N
fca2e5d6-6ce6-4ffa-b108-739ad1748f22	\N	http-basic-authenticator	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	31ababb0-bd68-4e6f-8063-97ce41325c00	0	10	f	\N	\N
8ec76c0b-f0c3-45ee-9b0b-737cc04ffad2	\N	docker-http-basic-authenticator	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	3697a9e6-004b-4026-8137-27539990a248	0	10	f	\N	\N
\.


--
-- Data for Name: authentication_flow; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_flow (id, alias, description, realm_id, provider_id, top_level, built_in) FROM stdin;
ae0766fc-2e1f-4f6b-bcc0-66b3a3ac1b30	browser	Browser based authentication	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	t	t
a7702400-b0a6-4e56-bf0c-a2acff57038e	forms	Username, password, otp and other auth forms.	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	f	t
963f2202-9586-4a89-8fd4-54e27b66b1bb	Browser - Conditional 2FA	Flow to determine if any 2FA is required for the authentication	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	f	t
e5fbfee5-8a3f-4f4b-92cc-20584eddaeaf	direct grant	OpenID Connect Resource Owner Grant	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	t	t
284eac0b-880c-464f-87a3-ad5668aa77e9	Direct Grant - Conditional OTP	Flow to determine if the OTP is required for the authentication	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	f	t
9a1910d7-1a83-4df7-9d1c-71fc1eff702b	registration	Registration flow	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	t	t
d4f62300-c2d4-4191-aa23-718df292c5a6	registration form	Registration form	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	form-flow	f	t
295e274c-08e5-4b91-a2f4-2abfe390ae00	reset credentials	Reset credentials for a user if they forgot their password or something	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	t	t
e8bf570c-61da-4f97-a8ce-a495d7772477	Reset - Conditional OTP	Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	f	t
71b672ba-3976-46b1-a7d9-7f2840ef9ad2	clients	Base authentication for clients	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	client-flow	t	t
afbafc06-6f08-4242-87cd-69b16947b3ed	first broker login	Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	t	t
4c93f5dc-faca-4813-acae-080f00500f12	User creation or linking	Flow for the existing/non-existing user alternatives	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	f	t
d8545a7e-b7ab-41a1-b9df-812ec5750518	Handle Existing Account	Handle what to do if there is existing account with same email/username like authenticated identity provider	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	f	t
17ba5f0d-9ec5-4476-9a11-3de8480de985	Account verification options	Method with which to verity the existing account	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	f	t
e875b4a8-3228-4e9a-be35-c7e937dabd13	Verify Existing Account by Re-authentication	Reauthentication of existing account	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	f	t
a0cf020a-db93-45a7-a1c6-de913127574c	First broker login - Conditional 2FA	Flow to determine if any 2FA is required for the authentication	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	f	t
31ababb0-bd68-4e6f-8063-97ce41325c00	saml ecp	SAML ECP Profile Authentication Flow	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	t	t
3697a9e6-004b-4026-8137-27539990a248	docker auth	Used by Docker clients to authenticate against the IDP	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	basic-flow	t	t
\.


--
-- Data for Name: authenticator_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config (id, alias, realm_id) FROM stdin;
1837ac79-b125-42bf-a5b6-86166bbc87be	browser-conditional-credential	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3
31c433f6-b0f4-48de-9f74-0504f35957ab	review profile config	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3
bc1505f6-9bbd-49f9-abdc-b445dd17766a	create unique user config	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3
41960441-318e-4066-9891-647221a26dbc	first-broker-login-conditional-credential	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3
\.


--
-- Data for Name: authenticator_config_entry; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config_entry (authenticator_id, value, name) FROM stdin;
1837ac79-b125-42bf-a5b6-86166bbc87be	webauthn-passwordless	credentials
31c433f6-b0f4-48de-9f74-0504f35957ab	missing	update.profile.on.first.login
41960441-318e-4066-9891-647221a26dbc	webauthn-passwordless	credentials
bc1505f6-9bbd-49f9-abdc-b445dd17766a	false	require.password.update.after.registration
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
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	f	master-realm	0	f	\N	\N	t	\N	f	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N	0	f	f	master Realm	f	client-secret	\N	\N	\N	t	f	f	f
ad86b724-88e7-47a7-bae5-27609067e3aa	t	f	account	0	t	\N	/realms/master/account/	f	\N	f	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	openid-connect	0	f	f	${client_account}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
b28dc665-4273-496f-8243-89c6ce413f0e	t	f	account-console	0	t	\N	/realms/master/account/	f	\N	f	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	openid-connect	0	f	f	${client_account-console}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
8aa61283-d62e-44ab-91e4-1140d69792fd	t	f	broker	0	f	\N	\N	t	\N	f	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	openid-connect	0	f	f	${client_broker}	f	client-secret	\N	\N	\N	t	f	f	f
fe955b40-282c-449a-a535-49df3b043722	t	t	security-admin-console	0	t	\N	/admin/master/console/	f	\N	f	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	openid-connect	0	f	f	${client_security-admin-console}	f	client-secret	${authAdminUrl}	\N	\N	t	f	f	f
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	t	t	admin-cli	0	t	\N	\N	f	\N	f	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	openid-connect	0	f	f	${client_admin-cli}	f	client-secret	\N	\N	\N	f	f	t	f
\.


--
-- Data for Name: client_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_attributes (client_id, name, value) FROM stdin;
ad86b724-88e7-47a7-bae5-27609067e3aa	post.logout.redirect.uris	+
b28dc665-4273-496f-8243-89c6ce413f0e	post.logout.redirect.uris	+
b28dc665-4273-496f-8243-89c6ce413f0e	pkce.code.challenge.method	S256
fe955b40-282c-449a-a535-49df3b043722	post.logout.redirect.uris	+
fe955b40-282c-449a-a535-49df3b043722	pkce.code.challenge.method	S256
fe955b40-282c-449a-a535-49df3b043722	client.use.lightweight.access.token.enabled	true
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	client.use.lightweight.access.token.enabled	true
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
c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	offline_access	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	OpenID Connect built-in scope: offline_access	openid-connect
652ec9f9-eba1-4010-aadc-be675c52868c	role_list	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	SAML role list	saml
0a5f26bd-f17c-42cb-9344-0af50ee93b8a	saml_organization	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	Organization Membership	saml
446b1b3e-d3a9-436c-82ae-29d615a56244	profile	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	OpenID Connect built-in scope: profile	openid-connect
690d738c-b482-45b3-97f9-ef1433a44bb4	email	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	OpenID Connect built-in scope: email	openid-connect
614af465-ff20-4cf8-b2b7-65b004038ce3	address	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	OpenID Connect built-in scope: address	openid-connect
9d3429e6-017a-4077-a2ce-13c74764f587	phone	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	OpenID Connect built-in scope: phone	openid-connect
23a9ca48-83a9-4b78-ba3d-448c1115a92d	roles	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	OpenID Connect scope for add user roles to the access token	openid-connect
128d2b37-09fd-427e-88a4-44e10c5120c2	web-origins	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	OpenID Connect scope for add allowed web origins to the access token	openid-connect
1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	microprofile-jwt	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	Microprofile - JWT built-in scope	openid-connect
10ea1f90-8e7c-4532-844f-2aa1c217b621	acr	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	OpenID Connect scope for add acr (authentication context class reference) to the token	openid-connect
5e037a3a-e5f4-418e-83a4-fe183f8d56f5	basic	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	OpenID Connect scope for add all basic claims to the token	openid-connect
d5ee2a2e-eb90-4e0c-b811-96dae54abea6	service_account	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	Specific scope for a client enabled for service accounts	openid-connect
fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	organization	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	Additional claims about the organization a subject belongs to	openid-connect
\.


--
-- Data for Name: client_scope_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_attributes (scope_id, value, name) FROM stdin;
c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	true	display.on.consent.screen
c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	${offlineAccessScopeConsentText}	consent.screen.text
652ec9f9-eba1-4010-aadc-be675c52868c	true	display.on.consent.screen
652ec9f9-eba1-4010-aadc-be675c52868c	${samlRoleListScopeConsentText}	consent.screen.text
0a5f26bd-f17c-42cb-9344-0af50ee93b8a	false	display.on.consent.screen
446b1b3e-d3a9-436c-82ae-29d615a56244	true	display.on.consent.screen
446b1b3e-d3a9-436c-82ae-29d615a56244	${profileScopeConsentText}	consent.screen.text
446b1b3e-d3a9-436c-82ae-29d615a56244	true	include.in.token.scope
690d738c-b482-45b3-97f9-ef1433a44bb4	true	display.on.consent.screen
690d738c-b482-45b3-97f9-ef1433a44bb4	${emailScopeConsentText}	consent.screen.text
690d738c-b482-45b3-97f9-ef1433a44bb4	true	include.in.token.scope
614af465-ff20-4cf8-b2b7-65b004038ce3	true	display.on.consent.screen
614af465-ff20-4cf8-b2b7-65b004038ce3	${addressScopeConsentText}	consent.screen.text
614af465-ff20-4cf8-b2b7-65b004038ce3	true	include.in.token.scope
9d3429e6-017a-4077-a2ce-13c74764f587	true	display.on.consent.screen
9d3429e6-017a-4077-a2ce-13c74764f587	${phoneScopeConsentText}	consent.screen.text
9d3429e6-017a-4077-a2ce-13c74764f587	true	include.in.token.scope
23a9ca48-83a9-4b78-ba3d-448c1115a92d	true	display.on.consent.screen
23a9ca48-83a9-4b78-ba3d-448c1115a92d	${rolesScopeConsentText}	consent.screen.text
23a9ca48-83a9-4b78-ba3d-448c1115a92d	false	include.in.token.scope
128d2b37-09fd-427e-88a4-44e10c5120c2	false	display.on.consent.screen
128d2b37-09fd-427e-88a4-44e10c5120c2		consent.screen.text
128d2b37-09fd-427e-88a4-44e10c5120c2	false	include.in.token.scope
1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	false	display.on.consent.screen
1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	true	include.in.token.scope
10ea1f90-8e7c-4532-844f-2aa1c217b621	false	display.on.consent.screen
10ea1f90-8e7c-4532-844f-2aa1c217b621	false	include.in.token.scope
5e037a3a-e5f4-418e-83a4-fe183f8d56f5	false	display.on.consent.screen
5e037a3a-e5f4-418e-83a4-fe183f8d56f5	false	include.in.token.scope
d5ee2a2e-eb90-4e0c-b811-96dae54abea6	false	display.on.consent.screen
d5ee2a2e-eb90-4e0c-b811-96dae54abea6	false	include.in.token.scope
fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	true	display.on.consent.screen
fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	${organizationScopeConsentText}	consent.screen.text
fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	true	include.in.token.scope
\.


--
-- Data for Name: client_scope_client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_client (client_id, scope_id, default_scope) FROM stdin;
ad86b724-88e7-47a7-bae5-27609067e3aa	690d738c-b482-45b3-97f9-ef1433a44bb4	t
ad86b724-88e7-47a7-bae5-27609067e3aa	5e037a3a-e5f4-418e-83a4-fe183f8d56f5	t
ad86b724-88e7-47a7-bae5-27609067e3aa	446b1b3e-d3a9-436c-82ae-29d615a56244	t
ad86b724-88e7-47a7-bae5-27609067e3aa	10ea1f90-8e7c-4532-844f-2aa1c217b621	t
ad86b724-88e7-47a7-bae5-27609067e3aa	23a9ca48-83a9-4b78-ba3d-448c1115a92d	t
ad86b724-88e7-47a7-bae5-27609067e3aa	128d2b37-09fd-427e-88a4-44e10c5120c2	t
ad86b724-88e7-47a7-bae5-27609067e3aa	c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	f
ad86b724-88e7-47a7-bae5-27609067e3aa	9d3429e6-017a-4077-a2ce-13c74764f587	f
ad86b724-88e7-47a7-bae5-27609067e3aa	fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	f
ad86b724-88e7-47a7-bae5-27609067e3aa	614af465-ff20-4cf8-b2b7-65b004038ce3	f
ad86b724-88e7-47a7-bae5-27609067e3aa	1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	f
b28dc665-4273-496f-8243-89c6ce413f0e	690d738c-b482-45b3-97f9-ef1433a44bb4	t
b28dc665-4273-496f-8243-89c6ce413f0e	5e037a3a-e5f4-418e-83a4-fe183f8d56f5	t
b28dc665-4273-496f-8243-89c6ce413f0e	446b1b3e-d3a9-436c-82ae-29d615a56244	t
b28dc665-4273-496f-8243-89c6ce413f0e	10ea1f90-8e7c-4532-844f-2aa1c217b621	t
b28dc665-4273-496f-8243-89c6ce413f0e	23a9ca48-83a9-4b78-ba3d-448c1115a92d	t
b28dc665-4273-496f-8243-89c6ce413f0e	128d2b37-09fd-427e-88a4-44e10c5120c2	t
b28dc665-4273-496f-8243-89c6ce413f0e	c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	f
b28dc665-4273-496f-8243-89c6ce413f0e	9d3429e6-017a-4077-a2ce-13c74764f587	f
b28dc665-4273-496f-8243-89c6ce413f0e	fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	f
b28dc665-4273-496f-8243-89c6ce413f0e	614af465-ff20-4cf8-b2b7-65b004038ce3	f
b28dc665-4273-496f-8243-89c6ce413f0e	1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	f
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	690d738c-b482-45b3-97f9-ef1433a44bb4	t
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	5e037a3a-e5f4-418e-83a4-fe183f8d56f5	t
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	446b1b3e-d3a9-436c-82ae-29d615a56244	t
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	10ea1f90-8e7c-4532-844f-2aa1c217b621	t
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	23a9ca48-83a9-4b78-ba3d-448c1115a92d	t
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	128d2b37-09fd-427e-88a4-44e10c5120c2	t
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	f
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	9d3429e6-017a-4077-a2ce-13c74764f587	f
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	f
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	614af465-ff20-4cf8-b2b7-65b004038ce3	f
9d9de5ee-dd25-4136-bd68-a1a03cf15a89	1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	f
8aa61283-d62e-44ab-91e4-1140d69792fd	690d738c-b482-45b3-97f9-ef1433a44bb4	t
8aa61283-d62e-44ab-91e4-1140d69792fd	5e037a3a-e5f4-418e-83a4-fe183f8d56f5	t
8aa61283-d62e-44ab-91e4-1140d69792fd	446b1b3e-d3a9-436c-82ae-29d615a56244	t
8aa61283-d62e-44ab-91e4-1140d69792fd	10ea1f90-8e7c-4532-844f-2aa1c217b621	t
8aa61283-d62e-44ab-91e4-1140d69792fd	23a9ca48-83a9-4b78-ba3d-448c1115a92d	t
8aa61283-d62e-44ab-91e4-1140d69792fd	128d2b37-09fd-427e-88a4-44e10c5120c2	t
8aa61283-d62e-44ab-91e4-1140d69792fd	c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	f
8aa61283-d62e-44ab-91e4-1140d69792fd	9d3429e6-017a-4077-a2ce-13c74764f587	f
8aa61283-d62e-44ab-91e4-1140d69792fd	fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	f
8aa61283-d62e-44ab-91e4-1140d69792fd	614af465-ff20-4cf8-b2b7-65b004038ce3	f
8aa61283-d62e-44ab-91e4-1140d69792fd	1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	f
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	690d738c-b482-45b3-97f9-ef1433a44bb4	t
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	5e037a3a-e5f4-418e-83a4-fe183f8d56f5	t
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	446b1b3e-d3a9-436c-82ae-29d615a56244	t
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	10ea1f90-8e7c-4532-844f-2aa1c217b621	t
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	23a9ca48-83a9-4b78-ba3d-448c1115a92d	t
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	128d2b37-09fd-427e-88a4-44e10c5120c2	t
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	f
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	9d3429e6-017a-4077-a2ce-13c74764f587	f
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	f
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	614af465-ff20-4cf8-b2b7-65b004038ce3	f
c6f74aa1-701d-4337-80e4-ef3ea0bf749a	1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	f
fe955b40-282c-449a-a535-49df3b043722	690d738c-b482-45b3-97f9-ef1433a44bb4	t
fe955b40-282c-449a-a535-49df3b043722	5e037a3a-e5f4-418e-83a4-fe183f8d56f5	t
fe955b40-282c-449a-a535-49df3b043722	446b1b3e-d3a9-436c-82ae-29d615a56244	t
fe955b40-282c-449a-a535-49df3b043722	10ea1f90-8e7c-4532-844f-2aa1c217b621	t
fe955b40-282c-449a-a535-49df3b043722	23a9ca48-83a9-4b78-ba3d-448c1115a92d	t
fe955b40-282c-449a-a535-49df3b043722	128d2b37-09fd-427e-88a4-44e10c5120c2	t
fe955b40-282c-449a-a535-49df3b043722	c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	f
fe955b40-282c-449a-a535-49df3b043722	9d3429e6-017a-4077-a2ce-13c74764f587	f
fe955b40-282c-449a-a535-49df3b043722	fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	f
fe955b40-282c-449a-a535-49df3b043722	614af465-ff20-4cf8-b2b7-65b004038ce3	f
fe955b40-282c-449a-a535-49df3b043722	1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	f
\.


--
-- Data for Name: client_scope_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_role_mapping (scope_id, role_id) FROM stdin;
c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	8596ec5e-1d86-4037-ba73-422a4047fba5
\.


--
-- Data for Name: component; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component (id, name, parent_id, provider_id, provider_type, realm_id, sub_type) FROM stdin;
f1aafc97-a449-49c5-9bed-e129a72462f5	Trusted Hosts	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	trusted-hosts	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	anonymous
f2658778-0415-4f42-b46b-a7888fc04333	Consent Required	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	consent-required	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	anonymous
b96f4c74-972b-49bc-85ff-e5b2d0ec7a07	Full Scope Disabled	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	scope	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	anonymous
058d451d-7629-4ced-8907-11b2364b4628	Max Clients Limit	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	max-clients	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	anonymous
510e490f-874f-4209-8a3b-a15b10d4453a	Allowed Protocol Mapper Types	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	anonymous
a0fc29f7-470d-40f4-8216-82d3706bae4f	Allowed Client Scopes	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	anonymous
e18b3cb1-5aac-4683-aa14-252f419ad0dd	Allowed Protocol Mapper Types	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	authenticated
1ba1521d-fb97-48a4-9a25-0593cc542e02	Allowed Client Scopes	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	authenticated
14915cce-ce82-4b29-aed6-7faab2408edf	rsa-generated	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	rsa-generated	org.keycloak.keys.KeyProvider	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N
0e1296fc-97d8-4d60-a529-ae3eed2429b9	rsa-enc-generated	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	rsa-enc-generated	org.keycloak.keys.KeyProvider	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N
7069f4c9-7448-4d79-9de0-4608267cc36d	hmac-generated-hs512	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	hmac-generated	org.keycloak.keys.KeyProvider	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N
2b3bbdf3-3f9b-4325-89cb-d7046b459bc2	aes-generated	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	aes-generated	org.keycloak.keys.KeyProvider	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N
3b904987-c27b-4704-8877-9931759fa766	\N	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	declarative-user-profile	org.keycloak.userprofile.UserProfileProvider	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N
\.


--
-- Data for Name: component_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component_config (id, component_id, name, value) FROM stdin;
f6a67d44-2592-4caf-902c-0fada536c2df	058d451d-7629-4ced-8907-11b2364b4628	max-clients	200
78529aa2-6a32-4f13-90ab-2394d094b3c8	e18b3cb1-5aac-4683-aa14-252f419ad0dd	allowed-protocol-mapper-types	saml-role-list-mapper
a668f54c-e207-4f03-9f1f-a464663e8eba	e18b3cb1-5aac-4683-aa14-252f419ad0dd	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
00d63d14-6ead-42a9-b05f-d2cabfd81021	e18b3cb1-5aac-4683-aa14-252f419ad0dd	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
3390b6bc-56b8-4ed7-a31e-9bb5da9b26df	e18b3cb1-5aac-4683-aa14-252f419ad0dd	allowed-protocol-mapper-types	oidc-full-name-mapper
53f736cc-5ac4-48b9-a24e-1f001dd1c902	e18b3cb1-5aac-4683-aa14-252f419ad0dd	allowed-protocol-mapper-types	saml-user-attribute-mapper
73152079-a616-465a-9b1a-62d8ff2e4b3e	e18b3cb1-5aac-4683-aa14-252f419ad0dd	allowed-protocol-mapper-types	saml-user-property-mapper
859d84db-569b-46d8-bed1-938d542d19c5	e18b3cb1-5aac-4683-aa14-252f419ad0dd	allowed-protocol-mapper-types	oidc-address-mapper
0717d1e9-80e0-471d-8677-7a15e9a1c921	e18b3cb1-5aac-4683-aa14-252f419ad0dd	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
8b71bd9d-7ca8-4107-b124-95675bd49dd9	510e490f-874f-4209-8a3b-a15b10d4453a	allowed-protocol-mapper-types	saml-user-property-mapper
47c6eae4-a178-49b4-b6e3-edee519e4ef2	510e490f-874f-4209-8a3b-a15b10d4453a	allowed-protocol-mapper-types	oidc-full-name-mapper
40173bef-f0bf-4173-b9ae-b5da66304c50	510e490f-874f-4209-8a3b-a15b10d4453a	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
8959ede5-f434-4322-b670-687424a83bdb	510e490f-874f-4209-8a3b-a15b10d4453a	allowed-protocol-mapper-types	saml-user-attribute-mapper
70179f6a-c362-4f80-bf40-02201816bc81	510e490f-874f-4209-8a3b-a15b10d4453a	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
5d1f1134-c6d7-4526-af8b-cf29c4688884	510e490f-874f-4209-8a3b-a15b10d4453a	allowed-protocol-mapper-types	oidc-address-mapper
263d50ff-04c5-4fa7-b576-130f4ebf64d4	510e490f-874f-4209-8a3b-a15b10d4453a	allowed-protocol-mapper-types	saml-role-list-mapper
539d03a0-64a7-4a2c-9250-8647c0477a93	510e490f-874f-4209-8a3b-a15b10d4453a	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
c576533b-8cb4-49ee-8e7c-1f5e26e4b33f	f1aafc97-a449-49c5-9bed-e129a72462f5	client-uris-must-match	true
7eae8b4d-48a5-4a19-8d8e-ec915348e56e	f1aafc97-a449-49c5-9bed-e129a72462f5	host-sending-registration-request-must-match	true
330fbfd7-ba07-4f3f-b6a6-f399ba31c0b5	a0fc29f7-470d-40f4-8216-82d3706bae4f	allow-default-scopes	true
a62a641d-de66-45ca-9c46-5c31012f7b89	1ba1521d-fb97-48a4-9a25-0593cc542e02	allow-default-scopes	true
bab8fcc2-0a31-4584-b17a-40e9fc3f04ab	3b904987-c27b-4704-8877-9931759fa766	kc.user.profile.config	{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}]}
a26d6b01-8f6b-4462-8f12-f9331ceb862d	2b3bbdf3-3f9b-4325-89cb-d7046b459bc2	secret	PezC56B8KzU_3wMZp_lq2g
85414788-0801-41e9-b077-d3d87c82dcd4	2b3bbdf3-3f9b-4325-89cb-d7046b459bc2	priority	100
3c950591-cbe1-427f-82e5-55f75c9c8a6c	2b3bbdf3-3f9b-4325-89cb-d7046b459bc2	kid	c6b40490-74d2-4bba-bce9-86f06f2bdcd7
b3c15888-4f65-41fe-b7cb-5c54d8a83c47	7069f4c9-7448-4d79-9de0-4608267cc36d	priority	100
acb71674-1d03-46a2-b4b3-d8b4a4b8b0b8	7069f4c9-7448-4d79-9de0-4608267cc36d	secret	A8eWDomM0zn-Z3BvdIU_ol2n0FcCLhBP0mIMAPlXH0MJczL5PJi96tVU_ZU5meUB15qRThErQI8IuE3S--Zi7Wgl-vkFgBlU9Awb6WATzR-CYkDnyZ7fhHZyQzP_HRCUqEc5JYJogTHsWo8HElRahzRFtN5-PaMt2r97zo9Lv6U
45e53990-5afc-4862-8494-7d641411fba5	7069f4c9-7448-4d79-9de0-4608267cc36d	kid	7c4f1bdb-8715-4871-9c2a-7d0fa903c949
35bcb9a9-b6cb-4489-a126-9130838f4a74	7069f4c9-7448-4d79-9de0-4608267cc36d	algorithm	HS512
c1c8fa8a-79a0-43bb-9b10-ae1c19443cf1	14915cce-ce82-4b29-aed6-7faab2408edf	keyUse	SIG
c00e849e-6560-4eff-9963-3462dd7e7146	14915cce-ce82-4b29-aed6-7faab2408edf	privateKey	MIIEowIBAAKCAQEAwLx0Mn/p/XDgki0JkjdlPHEjthZ5drGy/CPHf8/2Auo+3uaVYhybOdh7Pj7gzi+rfFE8+c7fL4X1YfYxS6J6ZJLpH33uETOO4gzmQjVocnFRKcG4v49hp58AzGwP/d4AvN89fw9vgf5gHZBDVbRILQkzhy+48YzmOXEeqdJV9zP3e6oKlJVPdxwph2fq8OtMjxqaPImKL6KC7HyYK/rHQR3S5myuJj6VNoBrZ6Av/CDR4R1FWbNXc4jmPUYtM0lVkVVNMOSw3lCimP7WEhPcW/2HP/rCn/uuGOay+xKHmUKqrzzHc6bOMrISW3jqkl5UDKg/RmM9UTCECdiDx6e+EQIDAQABAoIBACJ+6FYshkL9+7e1919T6lrnzhI2Ug2QLv6JYdjKrhel+NQ41XZOs+qlyCMjKmXE6u6wdJcqc1BEa9+ZaofEwB61m6NvDNfH0FQ9pk2l1Pictv/gBBLHFR2k7AXqdm9D14J2e0F9UAImdun7qs2RW5Sx76bLwBB9nSwdRrVy5797XkyYBnxz9gYUG1nurnE/HV8WPCTnaRDSNi6JSD3u9U1k98kjrromw5Yyg/+YBCuC33fFklMW0XvO+M6Eqe3WOvNyHIMStSKywukWB4m6odF/LFsH1va0kKisFyMcaUd9/Kc0CoFSnnL6UyULCXfdisICRpApEKQjFcRztwZoY0UCgYEA5Pe4SQUQ+B/uD1EO6FbDX2IPP+heXsrwujB8c0izaNmTiQJRBNl/BVO7WgdsG0Ys5ykoRDGKrSPSJ2OEfnjEGG59AUGzi6cC0o7SNk/JhcP8cgfLxHRXw+LPqg4Rfa0OM+r6tVmkKT/g2Axp/AkXJpM5342vZ/eYUlIqZn+sJh0CgYEA132t0xNVsOoQXLNqDXpcgsfn2urxw+7cjMJ+hpT/5e3WxRcIFPcj+RUZ4shmgF9DeW79gjbvxZLEJh7cMgbgbXrRyzJLCp0Ut2tQBAs/RD3g8vMzrguGPzmMmqEpYmcYR4iUSpDBsW+Hhy3G5KbW7gR5/RXi5cYzb7n+c7+g5YUCgYEAhh+uLefv1sktdH9xEhyw+ZDBihgeH70VYpvAau+tWMALMnjO6N5XD9HKr6QlaZyj9Q0g70FuEJopIrWjCUrI497lDvVjrWy5tInBDduTGu6BVHLIpF3ag367UsxG5q2W4kbFcbH+/cLTfPtYojDZBNm9Tvz6QRbCfYZwG/ax6ukCgYBvJnheg36TvmeqKTDuusq0+n/xP3Zs5ewE/t1cdcZ4xvEcwAB/L+ryM5wiidO1K24WWNWSMNwEQOvD7e8OLtXcIpnMAakLVHK3GTcwnsyHWpOJPUDO6UrZmcmYiMBb7WlsnFpBC+GcsDZr14Tbs+Lw6oYxsPRUKKOnYXyKH7HSMQKBgETl3B2MPN7uRpqIGqwOrf2/6umF8xhwg0esnfBlAduF8MPPmJTcvYf+fLaXJZhXybgvVCNOkDXA4icuZncUY+Z8plPaflvgoQvFfluixDQV8HbKdYZ0EjiElmfenTmfjzFpm28pxjnnl6oc/rX7WTRUv8UP48GqiQhvbLuIFMf+
3e399276-fd6e-458c-8b4c-089526568c18	14915cce-ce82-4b29-aed6-7faab2408edf	priority	100
ef5f6fa5-6288-4773-99ed-c119de9fc066	14915cce-ce82-4b29-aed6-7faab2408edf	certificate	MIICmzCCAYMCBgGh+JPIazANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0ODE3WhcNMzYxMTIwMTA0OTU3WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDAvHQyf+n9cOCSLQmSN2U8cSO2Fnl2sbL8I8d/z/YC6j7e5pViHJs52Hs+PuDOL6t8UTz5zt8vhfVh9jFLonpkkukffe4RM47iDOZCNWhycVEpwbi/j2GnnwDMbA/93gC83z1/D2+B/mAdkENVtEgtCTOHL7jxjOY5cR6p0lX3M/d7qgqUlU93HCmHZ+rw60yPGpo8iYovooLsfJgr+sdBHdLmbK4mPpU2gGtnoC/8INHhHUVZs1dziOY9Ri0zSVWRVU0w5LDeUKKY/tYSE9xb/Yc/+sKf+64Y5rL7EoeZQqqvPMdzps4yshJbeOqSXlQMqD9GYz1RMIQJ2IPHp74RAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAGdZjLXRQbR5tQ3WkzW8CQuZFXW1IjaPBgghFgZuSSIuLJ84acAiY3TG1gxm1XZv7qmVLJRhxOi7OTXYpnrz223xellXtRcAf955DMZ+Q5P8yCaUrzZn0XaiLyBd+JDTjKv7KWyJWx+AWHJwoq42RkYVfVYqigeHS15NHRKmYGb6BbY5jxmTUmAX4j8maOi/Hhbiu8TV291u/e9qq4hS5ZojuidAxJFzj84Pen9l++heyU8dV2Bjs/VP7TI/QUE6srpjS1tvzBPHZtDIWlvuKoUNXa81KhDd3MWeoDseMp9yZuAHlMLfwXSuMlyZMdY0r9RUqLmsLW6qhMCIUBoM/8I=
c50773dc-5a25-43b4-8f98-9701e802933f	0e1296fc-97d8-4d60-a529-ae3eed2429b9	keyUse	ENC
ff04ca66-10c2-4bdb-a7f4-73966d316538	0e1296fc-97d8-4d60-a529-ae3eed2429b9	certificate	MIICmzCCAYMCBgGh+JPI+TANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0ODE3WhcNMzYxMTIwMTA0OTU3WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCQu7rew2UhxFirzK1dwcH4akOyOfHpGAo6LRos4uCvCydHOOs51AaCHJvTdYJprjynKnjyhR6FFmBNX76TnyB1JJjL/ZETf3HBc5Bzke5wZ02ustr9V2PUBUHIuGDSfQ6Ura6MWFP4UQ/hJ49vJowTY2Xl6QSXaGoLz8dTvw9rNHU5o3IF2UAFY0LvRwsKK1Hx7lRKBw+HI09mPsIhV9Zsu/JvnjpO6/oirp0lJ2rm7xcod0ya1gmr+RFBgHa9mQnea3/7fvuk8MlT0hbG3qeL5cPzU1CQxl6NTrTWe+0tod88ilHmzJAlzdf3fXtswjlC61n9e3jdd+bXXNBDRYhbAgMBAAEwDQYJKoZIhvcNAQELBQADggEBACu74ZRj2FK1AFkgjhwbbABmNGlXcqU2wNnqymNGMbD7f6VK09T+qhlAWg1710cW1dbrr9Z7lpsxAfVojXoac3plpsB+lV1A8LPYNX83s1Myhjt1Dzlvb8EATJ48sP5RKD8Jc/felGxaQxp24QiPC9FQilyW3LcXoD1rujcpH7Rf/OJ7eB84ZufPOwVf5J3Ax7GLx6cb9sgNU5V5s5ZYCnnrOqbai5ZjPvr89n1hq7etR878G5DeND1wl3qIIDJXuVTnYCyXjCpKAtWt0cvJFBn6vkPtUw5v/JVdY0szQh1K3SgzJGf32gdHMz0Ibspyj9q/RKcqKIfDFPhoGxFIuQQ=
d5acd1b4-fe12-4d84-aeb8-ab0c5cbb28fb	0e1296fc-97d8-4d60-a529-ae3eed2429b9	priority	100
60149bf6-0736-4b3c-927d-25f286ae36b0	0e1296fc-97d8-4d60-a529-ae3eed2429b9	privateKey	MIIEowIBAAKCAQEAkLu63sNlIcRYq8ytXcHB+GpDsjnx6RgKOi0aLOLgrwsnRzjrOdQGghyb03WCaa48pyp48oUehRZgTV++k58gdSSYy/2RE39xwXOQc5HucGdNrrLa/Vdj1AVByLhg0n0OlK2ujFhT+FEP4SePbyaME2Nl5ekEl2hqC8/HU78PazR1OaNyBdlABWNC70cLCitR8e5USgcPhyNPZj7CIVfWbLvyb546Tuv6Iq6dJSdq5u8XKHdMmtYJq/kRQYB2vZkJ3mt/+377pPDJU9IWxt6ni+XD81NQkMZejU601nvtLaHfPIpR5syQJc3X9317bMI5QutZ/Xt43Xfm11zQQ0WIWwIDAQABAoIBAAohkfmg7NXZxCk2eRY8h2LnsVhq9POPkruyx4fH09l86uFx6wlPvari7Md3DMtv/l/nObMkPVgskk4oOxNjSqbYineRBtQ6EhDsEXr9hpbIrGfjri+Yq+y993Zg7aoeReSDadn6HtqddgKZPdGWfaynwwy+bGtazD2KbFYA5EfpN6LpVQIB0pbbIZaOz/Orxzdo7iemtFobIm4DriIOZW+DNOFJjeOPOnAVC4+gp0qoXaOWUCG0kLdLTH5yeiJsSalW7VW3MJwUqrTLNUYArKnaTz15LsEKzzXIzMRr6OMHLg4ZTtSil2k2QZTUy9slaUtvHvNMDqxVYXLOh6a4MvkCgYEAzBMMjGOWNOAVO9F5XIUCW8o9k3kDgN/ZkGUgzbM1fcDK1cguzsoYUUf0Q+UyDikBMBkmOyGXg/OLDFFFtqS2TsldZk0ISFwgjY6H79N7W38MDPfFNYEXt/BuQO4SuLMdu6jP9b/jz60afG6WT5kHnF2U75cxz8yRbBleS2kQowMCgYEAtY9VwCSEd9dyOD26kYDLYoP7VNTfSNp9I7GslMTvdCj9gaGio1gfFB6yqui5oPj9JfszuywHVjYZYHFjmB6N2TWOTMMNzIVC7BXDd0TAtBEmGuIyUto/HOI9h9hpzTeTZYytKpLPahH7/2z64yx4Uj0tbyXADMP/6QcnezZY2ckCgYAdnboZea5n2Alc2Aab1bXE6nHLQCmw/0uMuBBtqc9eg6csJVQdsJic2yto2w9LnMnOWCgDNtnNTX/ldrn+SqMmhfSnDxDfp3cV9BRoSrHBUovGKgMVw7lUeXEWvTY8Vco/3LzpdkKydfW9DzODM7s2ByLBLpkNBiwomvnjSckfTwKBgFlilNwA3nrFxgTsVxLVbsw0oCL2nmsWri9JhObFQgJVP+F3O0Ph2YMlTd8YrnMSwkbVsnU+yunlvn6dtGOq/zjlxgYCraN4JCdo24+3eIvuOW1Y2V+y9Ql6VMKxh/0xlE6VgJeKKbVV31O0SpxXQ3FxjxG+axudzzrhe82MRxgJAoGBAJ2jWdma4fFayrVmoPJYZTaS3u5LmwOlrriB7RBDHhgxoLlwl0MldvlPbNXEHiVr+LKHnWzXKYhfBDBpxBpZpyM6/dy2N5MHz5oInt2aWh5L19kYw1W52DVfpYl6ozFjuXj5Rai259ThvP7jeFk48EtDbZIoLtjoEwZ8KjsyyqQO
14004326-e881-4f32-90d9-74ea674829b4	0e1296fc-97d8-4d60-a529-ae3eed2429b9	algorithm	RSA-OAEP
\.


--
-- Data for Name: composite_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.composite_role (composite, child_role) FROM stdin;
40855667-7d9a-46f5-a944-e9901de738e4	827503a9-6b68-484c-bd0f-b20950d295fd
40855667-7d9a-46f5-a944-e9901de738e4	95dea213-1a87-46eb-80eb-8ae89e43a5d9
40855667-7d9a-46f5-a944-e9901de738e4	bf676139-db26-458e-b1f0-c640a70abf8b
40855667-7d9a-46f5-a944-e9901de738e4	acb753df-73d0-436b-84ec-a7155ca939b1
40855667-7d9a-46f5-a944-e9901de738e4	bbcbed7d-739e-4ead-bba1-bc9a04ed5a5b
40855667-7d9a-46f5-a944-e9901de738e4	f629b21d-09e1-448c-919b-e15f265d4bce
40855667-7d9a-46f5-a944-e9901de738e4	24af922d-1bb5-4835-9c6a-10784bfeb030
40855667-7d9a-46f5-a944-e9901de738e4	37fe3185-bf19-4c2a-ab98-9722552869a3
40855667-7d9a-46f5-a944-e9901de738e4	c6a1b8f1-1ce5-48d3-b5db-e3d438c0ee3e
40855667-7d9a-46f5-a944-e9901de738e4	a7bb23ad-8705-41bb-b58b-4d2a5d5ef3f8
40855667-7d9a-46f5-a944-e9901de738e4	fee67c25-aae7-42ae-8e97-319858bea115
40855667-7d9a-46f5-a944-e9901de738e4	9fab276a-bc36-4592-9701-03f31385134e
40855667-7d9a-46f5-a944-e9901de738e4	1342958b-281b-46c2-8cf1-74a276f45cf7
40855667-7d9a-46f5-a944-e9901de738e4	f7d7317d-5982-4b10-9ca8-73abbcebe0e2
40855667-7d9a-46f5-a944-e9901de738e4	7b7d8510-0228-45c9-9a95-8dde834aa418
40855667-7d9a-46f5-a944-e9901de738e4	b93866cf-a444-4632-bc90-7dbae133d36b
40855667-7d9a-46f5-a944-e9901de738e4	96672dce-7c1d-4bc5-b813-90c6435b76e5
40855667-7d9a-46f5-a944-e9901de738e4	5ee1c0a1-abc0-4705-813b-552d39cc2cfe
acb753df-73d0-436b-84ec-a7155ca939b1	7b7d8510-0228-45c9-9a95-8dde834aa418
acb753df-73d0-436b-84ec-a7155ca939b1	5ee1c0a1-abc0-4705-813b-552d39cc2cfe
bbcbed7d-739e-4ead-bba1-bc9a04ed5a5b	b93866cf-a444-4632-bc90-7dbae133d36b
dfb639ec-e6ff-4bc0-9575-2dfefa7483d3	e96f7b56-63d7-4a6c-8cfc-f366e915489d
dfb639ec-e6ff-4bc0-9575-2dfefa7483d3	1e55d633-11ad-4fb2-b908-49c01c06c43b
1e55d633-11ad-4fb2-b908-49c01c06c43b	d3168187-b9f5-435d-8060-b02ce48b54c3
a7b93f5b-c539-409f-8eaf-479a7a679073	6a292725-e062-4390-af43-2cf7d98417a3
40855667-7d9a-46f5-a944-e9901de738e4	9c9a442e-a840-4028-8ccc-9514f6bfa824
dfb639ec-e6ff-4bc0-9575-2dfefa7483d3	8596ec5e-1d86-4037-ba73-422a4047fba5
dfb639ec-e6ff-4bc0-9575-2dfefa7483d3	cb93f61c-c08f-44c6-a804-f5a456a956ce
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
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/jpa-changelog-1.0.0.Final.xml	2026-11-20 10:49:48.813382	1	EXECUTED	9:6f1016664e21e16d26517a4418f5e3df	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.33.0	\N	\N	5171785468
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/db2-jpa-changelog-1.0.0.Final.xml	2026-11-20 10:49:48.826052	2	MARK_RAN	9:828775b1596a07d1200ba1d49e5e3941	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.33.0	\N	\N	5171785468
1.1.0.Beta1	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Beta1.xml	2026-11-20 10:49:48.851894	3	EXECUTED	9:5f090e44a7d595883c1fb61f4b41fd38	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...		\N	4.33.0	\N	\N	5171785468
1.1.0.Final	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Final.xml	2026-11-20 10:49:48.855118	4	EXECUTED	9:c07e577387a3d2c04d1adc9aaad8730e	renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY		\N	4.33.0	\N	\N	5171785468
1.2.0.Beta1	psilva@redhat.com	META-INF/jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:49:48.93206	5	EXECUTED	9:b68ce996c655922dbcd2fe6b6ae72686	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.33.0	\N	\N	5171785468
1.2.0.Beta1	psilva@redhat.com	META-INF/db2-jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:49:48.935627	6	MARK_RAN	9:543b5c9989f024fe35c6f6c5a97de88e	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.33.0	\N	\N	5171785468
1.2.0.RC1	bburke@redhat.com	META-INF/jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:49:48.992249	7	EXECUTED	9:765afebbe21cf5bbca048e632df38336	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.33.0	\N	\N	5171785468
1.2.0.RC1	bburke@redhat.com	META-INF/db2-jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:49:48.996162	8	MARK_RAN	9:db4a145ba11a6fdaefb397f6dbf829a1	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.33.0	\N	\N	5171785468
1.2.0.Final	keycloak	META-INF/jpa-changelog-1.2.0.Final.xml	2026-11-20 10:49:49.005301	9	EXECUTED	9:9d05c7be10cdb873f8bcb41bc3a8ab23	update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT		\N	4.33.0	\N	\N	5171785468
1.3.0	bburke@redhat.com	META-INF/jpa-changelog-1.3.0.xml	2026-11-20 10:49:49.081791	10	EXECUTED	9:18593702353128d53111f9b1ff0b82b8	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...		\N	4.33.0	\N	\N	5171785468
1.4.0	bburke@redhat.com	META-INF/jpa-changelog-1.4.0.xml	2026-11-20 10:49:49.123292	11	EXECUTED	9:6122efe5f090e41a85c0f1c9e52cbb62	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.33.0	\N	\N	5171785468
1.4.0	bburke@redhat.com	META-INF/db2-jpa-changelog-1.4.0.xml	2026-11-20 10:49:49.127451	12	MARK_RAN	9:e1ff28bf7568451453f844c5d54bb0b5	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.33.0	\N	\N	5171785468
1.5.0	bburke@redhat.com	META-INF/jpa-changelog-1.5.0.xml	2026-11-20 10:49:49.15058	13	EXECUTED	9:7af32cd8957fbc069f796b61217483fd	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.33.0	\N	\N	5171785468
1.6.1_from15	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:49:49.163226	14	EXECUTED	9:6005e15e84714cd83226bf7879f54190	addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...		\N	4.33.0	\N	\N	5171785468
1.6.1_from16-pre	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:49:49.16446	15	MARK_RAN	9:bf656f5a2b055d07f314431cae76f06c	delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
1.6.1_from16	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:49:49.166356	16	MARK_RAN	9:f8dadc9284440469dcf71e25ca6ab99b	dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...		\N	4.33.0	\N	\N	5171785468
1.6.1	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:49:49.169235	17	EXECUTED	9:d41d8cd98f00b204e9800998ecf8427e	empty		\N	4.33.0	\N	\N	5171785468
1.7.0	bburke@redhat.com	META-INF/jpa-changelog-1.7.0.xml	2026-11-20 10:49:49.199664	18	EXECUTED	9:3368ff0be4c2855ee2dd9ca813b38d8e	createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...		\N	4.33.0	\N	\N	5171785468
1.8.0	mposolda@redhat.com	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:49:49.22933	19	EXECUTED	9:8ac2fb5dd030b24c0570a763ed75ed20	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.33.0	\N	\N	5171785468
1.8.0-2	keycloak	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:49:49.234969	20	EXECUTED	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.33.0	\N	\N	5171785468
22.0.5-24031	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:49:53.111578	119	MARK_RAN	9:a60d2d7b315ec2d3eba9e2f145f9df28	customChange		\N	4.33.0	\N	\N	5171785468
1.8.0	mposolda@redhat.com	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:49:49.238653	21	MARK_RAN	9:831e82914316dc8a57dc09d755f23c51	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.33.0	\N	\N	5171785468
1.8.0-2	keycloak	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:49:49.240919	22	MARK_RAN	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.33.0	\N	\N	5171785468
1.9.0	mposolda@redhat.com	META-INF/jpa-changelog-1.9.0.xml	2026-11-20 10:49:49.296278	23	EXECUTED	9:bc3d0f9e823a69dc21e23e94c7a94bb1	update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...		\N	4.33.0	\N	\N	5171785468
1.9.1	keycloak	META-INF/jpa-changelog-1.9.1.xml	2026-11-20 10:49:49.303337	24	EXECUTED	9:c9999da42f543575ab790e76439a2679	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.33.0	\N	\N	5171785468
1.9.1	keycloak	META-INF/db2-jpa-changelog-1.9.1.xml	2026-11-20 10:49:49.304974	25	MARK_RAN	9:0d6c65c6f58732d81569e77b10ba301d	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.33.0	\N	\N	5171785468
1.9.2	keycloak	META-INF/jpa-changelog-1.9.2.xml	2026-11-20 10:49:49.566106	26	EXECUTED	9:fc576660fc016ae53d2d4778d84d86d0	createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...		\N	4.33.0	\N	\N	5171785468
authz-2.0.0	psilva@redhat.com	META-INF/jpa-changelog-authz-2.0.0.xml	2026-11-20 10:49:49.608897	27	EXECUTED	9:43ed6b0da89ff77206289e87eaa9c024	createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...		\N	4.33.0	\N	\N	5171785468
authz-2.5.1	psilva@redhat.com	META-INF/jpa-changelog-authz-2.5.1.xml	2026-11-20 10:49:49.611884	28	EXECUTED	9:44bae577f551b3738740281eceb4ea70	update tableName=RESOURCE_SERVER_POLICY		\N	4.33.0	\N	\N	5171785468
2.1.0-KEYCLOAK-5461	bburke@redhat.com	META-INF/jpa-changelog-2.1.0.xml	2026-11-20 10:49:49.655358	29	EXECUTED	9:bd88e1f833df0420b01e114533aee5e8	createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...		\N	4.33.0	\N	\N	5171785468
2.2.0	bburke@redhat.com	META-INF/jpa-changelog-2.2.0.xml	2026-11-20 10:49:49.666267	30	EXECUTED	9:a7022af5267f019d020edfe316ef4371	addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...		\N	4.33.0	\N	\N	5171785468
2.3.0	bburke@redhat.com	META-INF/jpa-changelog-2.3.0.xml	2026-11-20 10:49:49.692663	31	EXECUTED	9:fc155c394040654d6a79227e56f5e25a	createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...		\N	4.33.0	\N	\N	5171785468
2.4.0	bburke@redhat.com	META-INF/jpa-changelog-2.4.0.xml	2026-11-20 10:49:49.698401	32	EXECUTED	9:eac4ffb2a14795e5dc7b426063e54d88	customChange		\N	4.33.0	\N	\N	5171785468
2.5.0	bburke@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:49.704422	33	EXECUTED	9:54937c05672568c4c64fc9524c1e9462	customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
2.5.0-unicode-oracle	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:49.707743	34	MARK_RAN	9:f9753208029f582525ed12011a19d054	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.33.0	\N	\N	5171785468
2.5.0-unicode-other-dbs	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:49.735019	35	EXECUTED	9:33d72168746f81f98ae3a1e8e0ca3554	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.33.0	\N	\N	5171785468
2.5.0-duplicate-email-support	slawomir@dabek.name	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:49.740749	36	EXECUTED	9:61b6d3d7a4c0e0024b0c839da283da0c	addColumn tableName=REALM		\N	4.33.0	\N	\N	5171785468
2.5.0-unique-group-names	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:49:49.745782	37	EXECUTED	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171785468
2.5.1	bburke@redhat.com	META-INF/jpa-changelog-2.5.1.xml	2026-11-20 10:49:49.749364	38	EXECUTED	9:a2b870802540cb3faa72098db5388af3	addColumn tableName=FED_USER_CONSENT		\N	4.33.0	\N	\N	5171785468
3.0.0	bburke@redhat.com	META-INF/jpa-changelog-3.0.0.xml	2026-11-20 10:49:49.752059	39	EXECUTED	9:132a67499ba24bcc54fb5cbdcfe7e4c0	addColumn tableName=IDENTITY_PROVIDER		\N	4.33.0	\N	\N	5171785468
3.2.0-fix	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:49:49.753064	40	MARK_RAN	9:938f894c032f5430f2b0fafb1a243462	addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS		\N	4.33.0	\N	\N	5171785468
3.2.0-fix-with-keycloak-5416	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:49:49.754952	41	MARK_RAN	9:845c332ff1874dc5d35974b0babf3006	dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS		\N	4.33.0	\N	\N	5171785468
3.2.0-fix-offline-sessions	hmlnarik	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:49:49.760402	42	EXECUTED	9:fc86359c079781adc577c5a217e4d04c	customChange		\N	4.33.0	\N	\N	5171785468
3.2.0-fixed	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:49:51.357362	43	EXECUTED	9:59a64800e3c0d09b825f8a3b444fa8f4	addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...		\N	4.33.0	\N	\N	5171785468
3.3.0	keycloak	META-INF/jpa-changelog-3.3.0.xml	2026-11-20 10:49:51.366703	44	EXECUTED	9:d48d6da5c6ccf667807f633fe489ce88	addColumn tableName=USER_ENTITY		\N	4.33.0	\N	\N	5171785468
authz-3.4.0.CR1-resource-server-pk-change-part1	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:51.374501	45	EXECUTED	9:dde36f7973e80d71fceee683bc5d2951	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE		\N	4.33.0	\N	\N	5171785468
authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:51.385202	46	EXECUTED	9:b855e9b0a406b34fa323235a0cf4f640	customChange		\N	4.33.0	\N	\N	5171785468
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:51.387033	47	MARK_RAN	9:51abbacd7b416c50c4421a8cabf7927e	dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE		\N	4.33.0	\N	\N	5171785468
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:51.528521	48	EXECUTED	9:bdc99e567b3398bac83263d375aad143	addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...		\N	4.33.0	\N	\N	5171785468
authn-3.4.0.CR1-refresh-token-max-reuse	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:49:51.53607	49	EXECUTED	9:d198654156881c46bfba39abd7769e69	addColumn tableName=REALM		\N	4.33.0	\N	\N	5171785468
3.4.0	keycloak	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:49:51.581361	50	EXECUTED	9:cfdd8736332ccdd72c5256ccb42335db	addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...		\N	4.33.0	\N	\N	5171785468
3.4.0-KEYCLOAK-5230	hmlnarik@redhat.com	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:49:51.891339	51	EXECUTED	9:7c84de3d9bd84d7f077607c1a4dcb714	createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...		\N	4.33.0	\N	\N	5171785468
3.4.1	psilva@redhat.com	META-INF/jpa-changelog-3.4.1.xml	2026-11-20 10:49:51.894344	52	EXECUTED	9:5a6bb36cbefb6a9d6928452c0852af2d	modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
3.4.2	keycloak	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:49:51.897124	53	EXECUTED	9:8f23e334dbc59f82e0a328373ca6ced0	update tableName=REALM		\N	4.33.0	\N	\N	5171785468
3.4.2-KEYCLOAK-5172	mkanis@redhat.com	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:49:51.899308	54	EXECUTED	9:9156214268f09d970cdf0e1564d866af	update tableName=CLIENT		\N	4.33.0	\N	\N	5171785468
4.0.0-KEYCLOAK-6335	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:49:51.905632	55	EXECUTED	9:db806613b1ed154826c02610b7dbdf74	createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS		\N	4.33.0	\N	\N	5171785468
4.0.0-CLEANUP-UNUSED-TABLE	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:49:51.911743	56	EXECUTED	9:229a041fb72d5beac76bb94a5fa709de	dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING		\N	4.33.0	\N	\N	5171785468
4.0.0-KEYCLOAK-6228	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:49:51.953185	57	EXECUTED	9:079899dade9c1e683f26b2aa9ca6ff04	dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...		\N	4.33.0	\N	\N	5171785468
4.0.0-KEYCLOAK-5579-fixed	mposolda@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:49:52.285495	58	EXECUTED	9:139b79bcbbfe903bb1c2d2a4dbf001d9	dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...		\N	4.33.0	\N	\N	5171785468
authz-4.0.0.CR1	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.CR1.xml	2026-11-20 10:49:52.306437	59	EXECUTED	9:b55738ad889860c625ba2bf483495a04	createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...		\N	4.33.0	\N	\N	5171785468
authz-4.0.0.Beta3	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.Beta3.xml	2026-11-20 10:49:52.313478	60	EXECUTED	9:e0057eac39aa8fc8e09ac6cfa4ae15fe	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY		\N	4.33.0	\N	\N	5171785468
authz-4.2.0.Final	mhajas@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:49:52.324	61	EXECUTED	9:42a33806f3a0443fe0e7feeec821326c	createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...		\N	4.33.0	\N	\N	5171785468
authz-4.2.0.Final-KEYCLOAK-9944	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:49:52.327532	62	EXECUTED	9:9968206fca46eecc1f51db9c024bfe56	addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS		\N	4.33.0	\N	\N	5171785468
4.2.0-KEYCLOAK-6313	wadahiro@gmail.com	META-INF/jpa-changelog-4.2.0.xml	2026-11-20 10:49:52.330848	63	EXECUTED	9:92143a6daea0a3f3b8f598c97ce55c3d	addColumn tableName=REQUIRED_ACTION_PROVIDER		\N	4.33.0	\N	\N	5171785468
4.3.0-KEYCLOAK-7984	wadahiro@gmail.com	META-INF/jpa-changelog-4.3.0.xml	2026-11-20 10:49:52.336674	64	EXECUTED	9:82bab26a27195d889fb0429003b18f40	update tableName=REQUIRED_ACTION_PROVIDER		\N	4.33.0	\N	\N	5171785468
4.6.0-KEYCLOAK-7950	psilva@redhat.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:49:52.340428	65	EXECUTED	9:e590c88ddc0b38b0ae4249bbfcb5abc3	update tableName=RESOURCE_SERVER_RESOURCE		\N	4.33.0	\N	\N	5171785468
4.6.0-KEYCLOAK-8377	keycloak	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:49:52.374165	66	EXECUTED	9:5c1f475536118dbdc38d5d7977950cc0	createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...		\N	4.33.0	\N	\N	5171785468
4.6.0-KEYCLOAK-8555	gideonray@gmail.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:49:52.406527	67	EXECUTED	9:e7c9f5f9c4d67ccbbcc215440c718a17	createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT		\N	4.33.0	\N	\N	5171785468
4.7.0-KEYCLOAK-1267	sguilhen@redhat.com	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:49:52.411382	68	EXECUTED	9:88e0bfdda924690d6f4e430c53447dd5	addColumn tableName=REALM		\N	4.33.0	\N	\N	5171785468
4.7.0-KEYCLOAK-7275	keycloak	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:49:52.447994	69	EXECUTED	9:f53177f137e1c46b6a88c59ec1cb5218	renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...		\N	4.33.0	\N	\N	5171785468
4.8.0-KEYCLOAK-8835	sguilhen@redhat.com	META-INF/jpa-changelog-4.8.0.xml	2026-11-20 10:49:52.45505	70	EXECUTED	9:a74d33da4dc42a37ec27121580d1459f	addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM		\N	4.33.0	\N	\N	5171785468
authz-7.0.0-KEYCLOAK-10443	psilva@redhat.com	META-INF/jpa-changelog-authz-7.0.0.xml	2026-11-20 10:49:52.458378	71	EXECUTED	9:fd4ade7b90c3b67fae0bfcfcb42dfb5f	addColumn tableName=RESOURCE_SERVER		\N	4.33.0	\N	\N	5171785468
8.0.0-adding-credential-columns	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:52.466064	72	EXECUTED	9:aa072ad090bbba210d8f18781b8cebf4	addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL		\N	4.33.0	\N	\N	5171785468
8.0.0-updating-credential-data-not-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:52.472431	73	EXECUTED	9:1ae6be29bab7c2aa376f6983b932be37	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.33.0	\N	\N	5171785468
8.0.0-updating-credential-data-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:52.477143	74	MARK_RAN	9:14706f286953fc9a25286dbd8fb30d97	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.33.0	\N	\N	5171785468
8.0.0-credential-cleanup-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:52.500577	75	EXECUTED	9:2b9cc12779be32c5b40e2e67711a218b	dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...		\N	4.33.0	\N	\N	5171785468
8.0.0-resource-tag-support	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:49:52.52888	76	EXECUTED	9:91fa186ce7a5af127a2d7a91ee083cc5	addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.33.0	\N	\N	5171785468
9.0.0-always-display-client	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:49:52.53278	77	EXECUTED	9:6335e5c94e83a2639ccd68dd24e2e5ad	addColumn tableName=CLIENT		\N	4.33.0	\N	\N	5171785468
9.0.0-drop-constraints-for-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:49:52.534095	78	MARK_RAN	9:6bdb5658951e028bfe16fa0a8228b530	dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...		\N	4.33.0	\N	\N	5171785468
9.0.0-increase-column-size-federated-fk	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:49:52.549237	79	EXECUTED	9:d5bc15a64117ccad481ce8792d4c608f	modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...		\N	4.33.0	\N	\N	5171785468
9.0.0-recreate-constraints-after-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:49:52.550852	80	MARK_RAN	9:077cba51999515f4d3e7ad5619ab592c	addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...		\N	4.33.0	\N	\N	5171785468
9.0.1-add-index-to-client.client_id	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:52.575959	81	EXECUTED	9:be969f08a163bf47c6b9e9ead8ac2afb	createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT		\N	4.33.0	\N	\N	5171785468
9.0.1-KEYCLOAK-12579-drop-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:52.577355	82	MARK_RAN	9:6d3bb4408ba5a72f39bd8a0b301ec6e3	dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171785468
9.0.1-KEYCLOAK-12579-add-not-null-constraint	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:52.581692	83	EXECUTED	9:966bda61e46bebf3cc39518fbed52fa7	addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171785468
9.0.1-KEYCLOAK-12579-recreate-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:52.583123	84	MARK_RAN	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171785468
9.0.1-add-index-to-events	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:49:52.612991	85	EXECUTED	9:7d93d602352a30c0c317e6a609b56599	createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY		\N	4.33.0	\N	\N	5171785468
map-remove-ri	keycloak	META-INF/jpa-changelog-11.0.0.xml	2026-11-20 10:49:52.618214	86	EXECUTED	9:71c5969e6cdd8d7b6f47cebc86d37627	dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9		\N	4.33.0	\N	\N	5171785468
map-remove-ri	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:49:52.627315	87	EXECUTED	9:a9ba7d47f065f041b7da856a81762021	dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...		\N	4.33.0	\N	\N	5171785468
12.1.0-add-realm-localization-table	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:49:52.633102	88	EXECUTED	9:fffabce2bc01e1a8f5110d5278500065	createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS		\N	4.33.0	\N	\N	5171785468
default-roles	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:52.63943	89	EXECUTED	9:fa8a5b5445e3857f4b010bafb5009957	addColumn tableName=REALM; customChange		\N	4.33.0	\N	\N	5171785468
default-roles-cleanup	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:52.646159	90	EXECUTED	9:67ac3241df9a8582d591c5ed87125f39	dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES		\N	4.33.0	\N	\N	5171785468
13.0.0-KEYCLOAK-16844	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:52.678353	91	EXECUTED	9:ad1194d66c937e3ffc82386c050ba089	createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
map-remove-ri-13.0.0	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:52.687947	92	EXECUTED	9:d9be619d94af5a2f5d07b9f003543b91	dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...		\N	4.33.0	\N	\N	5171785468
13.0.0-KEYCLOAK-17992-drop-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:52.689554	93	MARK_RAN	9:544d201116a0fcc5a5da0925fbbc3bde	dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT		\N	4.33.0	\N	\N	5171785468
13.0.0-increase-column-size-federated	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:52.696592	94	EXECUTED	9:43c0c1055b6761b4b3e89de76d612ccf	modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT		\N	4.33.0	\N	\N	5171785468
13.0.0-KEYCLOAK-17992-recreate-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:52.698397	95	MARK_RAN	9:8bd711fd0330f4fe980494ca43ab1139	addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...		\N	4.33.0	\N	\N	5171785468
json-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:49:52.705913	96	EXECUTED	9:e07d2bc0970c348bb06fb63b1f82ddbf	addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE		\N	4.33.0	\N	\N	5171785468
14.0.0-KEYCLOAK-11019	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:52.804246	97	EXECUTED	9:24fb8611e97f29989bea412aa38d12b7	createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
14.0.0-KEYCLOAK-18286	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:52.805679	98	MARK_RAN	9:259f89014ce2506ee84740cbf7163aa7	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
14.0.0-KEYCLOAK-18286-revert	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:52.816801	99	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
14.0.0-KEYCLOAK-18286-supported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:52.844604	100	EXECUTED	9:60ca84a0f8c94ec8c3504a5a3bc88ee8	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
14.0.0-KEYCLOAK-18286-unsupported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:52.846093	101	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
KEYCLOAK-17267-add-index-to-user-attributes	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:52.873643	102	EXECUTED	9:0b305d8d1277f3a89a0a53a659ad274c	createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE		\N	4.33.0	\N	\N	5171785468
KEYCLOAK-18146-add-saml-art-binding-identifier	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:49:52.878025	103	EXECUTED	9:2c374ad2cdfe20e2905a84c8fac48460	customChange		\N	4.33.0	\N	\N	5171785468
15.0.0-KEYCLOAK-18467	keycloak	META-INF/jpa-changelog-15.0.0.xml	2026-11-20 10:49:52.885586	104	EXECUTED	9:47a760639ac597360a8219f5b768b4de	addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...		\N	4.33.0	\N	\N	5171785468
17.0.0-9562	keycloak	META-INF/jpa-changelog-17.0.0.xml	2026-11-20 10:49:52.92101	105	EXECUTED	9:a6272f0576727dd8cad2522335f5d99e	createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY		\N	4.33.0	\N	\N	5171785468
18.0.0-10625-IDX_ADMIN_EVENT_TIME	keycloak	META-INF/jpa-changelog-18.0.0.xml	2026-11-20 10:49:52.952756	106	EXECUTED	9:015479dbd691d9cc8669282f4828c41d	createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY		\N	4.33.0	\N	\N	5171785468
18.0.15-30992-index-consent	keycloak	META-INF/jpa-changelog-18.0.15.xml	2026-11-20 10:49:52.996504	107	EXECUTED	9:80071ede7a05604b1f4906f3bf3b00f0	createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE		\N	4.33.0	\N	\N	5171785468
19.0.0-10135	keycloak	META-INF/jpa-changelog-19.0.0.xml	2026-11-20 10:49:53.00766	108	EXECUTED	9:9518e495fdd22f78ad6425cc30630221	customChange		\N	4.33.0	\N	\N	5171785468
20.0.0-12964-supported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:49:53.05108	109	EXECUTED	9:e5f243877199fd96bcc842f27a1656ac	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.33.0	\N	\N	5171785468
20.0.0-12964-supported-dbs-edb-migration	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:49:53.083991	110	EXECUTED	9:a6b18a8e38062df5793edbe064f4aecd	dropIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE; createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.33.0	\N	\N	5171785468
20.0.0-12964-unsupported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:49:53.085422	111	MARK_RAN	9:1a6fcaa85e20bdeae0a9ce49b41946a5	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.33.0	\N	\N	5171785468
client-attributes-string-accomodation-fixed-pre-drop-index	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:49:53.088105	112	EXECUTED	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
client-attributes-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:49:53.091378	113	EXECUTED	9:3f332e13e90739ed0c35b0b25b7822ca	addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
client-attributes-string-accomodation-fixed-post-create-index	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:49:53.092584	114	MARK_RAN	9:bd2bd0fc7768cf0845ac96a8786fa735	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
21.0.2-17277	keycloak	META-INF/jpa-changelog-21.0.2.xml	2026-11-20 10:49:53.095939	115	EXECUTED	9:7ee1f7a3fb8f5588f171fb9a6ab623c0	customChange		\N	4.33.0	\N	\N	5171785468
21.1.0-19404	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:49:53.104966	116	EXECUTED	9:3d7e830b52f33676b9d64f7f2b2ea634	modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER		\N	4.33.0	\N	\N	5171785468
21.1.0-19404-2	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:49:53.107032	117	MARK_RAN	9:627d032e3ef2c06c0e1f73d2ae25c26c	addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...		\N	4.33.0	\N	\N	5171785468
22.0.0-17484-updated	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:49:53.110692	118	EXECUTED	9:90af0bfd30cafc17b9f4d6eccd92b8b3	customChange		\N	4.33.0	\N	\N	5171785468
23.0.0-12062	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:49:53.1155	120	EXECUTED	9:2168fbe728fec46ae9baf15bf80927b8	addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG		\N	4.33.0	\N	\N	5171785468
23.0.0-17258	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:49:53.11774	121	EXECUTED	9:36506d679a83bbfda85a27ea1864dca8	addColumn tableName=EVENT_ENTITY		\N	4.33.0	\N	\N	5171785468
24.0.0-9758	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:49:53.210776	122	EXECUTED	9:502c557a5189f600f0f445a9b49ebbce	addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...		\N	4.33.0	\N	\N	5171785468
24.0.0-9758-2	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:49:53.214489	123	EXECUTED	9:bf0fdee10afdf597a987adbf291db7b2	customChange		\N	4.33.0	\N	\N	5171785468
24.0.0-26618-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:49:53.223511	124	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
24.0.0-26618-reindex	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:49:53.258852	125	EXECUTED	9:08707c0f0db1cef6b352db03a60edc7f	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
24.0.0-26618-edb-migration	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:49:53.306386	126	EXECUTED	9:2f684b29d414cd47efe3a3599f390741	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES; createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
24.0.2-27228	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:49:53.312458	127	EXECUTED	9:eaee11f6b8aa25d2cc6a84fb86fc6238	customChange		\N	4.33.0	\N	\N	5171785468
24.0.2-27967-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:49:53.314272	128	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
24.0.2-27967-reindex	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:49:53.316172	129	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.33.0	\N	\N	5171785468
25.0.0-28265-tables	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.321339	130	EXECUTED	9:deda2df035df23388af95bbd36c17cef	addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171785468
25.0.0-28265-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.352535	131	EXECUTED	9:3e96709818458ae49f3c679ae58d263a	createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
25.0.0-28265-index-cleanup-uss-createdon	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.359865	132	EXECUTED	9:78ab4fc129ed5e8265dbcc3485fba92f	dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
25.0.0-28265-index-cleanup-uss-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.372465	133	EXECUTED	9:de5f7c1f7e10994ed8b62e621d20eaab	dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
25.0.0-28265-index-cleanup-uss-by-usersess	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.379582	134	EXECUTED	9:6eee220d024e38e89c799417ec33667f	dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
25.0.0-28265-index-cleanup-css-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.391708	135	EXECUTED	9:5411d2fb2891d3e8d63ddb55dfa3c0c9	dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171785468
25.0.0-28265-index-2-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.393154	136	MARK_RAN	9:b7ef76036d3126bb83c2423bf4d449d6	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
25.0.0-28265-index-2-not-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.434544	137	EXECUTED	9:23396cf51ab8bc1ae6f0cac7f9f6fcf7	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.33.0	\N	\N	5171785468
25.0.0-org	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.447324	138	EXECUTED	9:5c859965c2c9b9c72136c360649af157	createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN		\N	4.33.0	\N	\N	5171785468
unique-consentuser	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.462146	139	EXECUTED	9:5857626a2ea8767e9a6c66bf3a2cb32f	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.33.0	\N	\N	5171785468
unique-consentuser-edb-migration	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.468727	140	MARK_RAN	9:5857626a2ea8767e9a6c66bf3a2cb32f	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.33.0	\N	\N	5171785468
unique-consentuser-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.470886	141	MARK_RAN	9:b79478aad5adaa1bc428e31563f55e8e	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.33.0	\N	\N	5171785468
25.0.0-28861-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:49:53.515791	142	EXECUTED	9:b9acb58ac958d9ada0fe12a5d4794ab1	createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET		\N	4.33.0	\N	\N	5171785468
26.0.0-org-alias	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.520678	143	EXECUTED	9:6ef7d63e4412b3c2d66ed179159886a4	addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG		\N	4.33.0	\N	\N	5171785468
26.0.0-org-group	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.526037	144	EXECUTED	9:da8e8087d80ef2ace4f89d8c5b9ca223	addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange		\N	4.33.0	\N	\N	5171785468
26.0.0-org-indexes	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.548688	145	EXECUTED	9:79b05dcd610a8c7f25ec05135eec0857	createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN		\N	4.33.0	\N	\N	5171785468
26.0.0-org-group-membership	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.552298	146	EXECUTED	9:a6ace2ce583a421d89b01ba2a28dc2d4	addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP		\N	4.33.0	\N	\N	5171785468
31296-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.557224	147	EXECUTED	9:64ef94489d42a358e8304b0e245f0ed4	createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN		\N	4.33.0	\N	\N	5171785468
31725-index-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.582753	148	EXECUTED	9:b994246ec2bf7c94da881e1d28782c7b	createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN		\N	4.33.0	\N	\N	5171785468
26.0.0-idps-for-login	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.641618	149	EXECUTED	9:51f5fffadf986983d4bd59582c6c1604	addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange		\N	4.33.0	\N	\N	5171785468
26.0.0-32583-drop-redundant-index-on-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.650616	150	EXECUTED	9:24972d83bf27317a055d234187bb4af9	dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171785468
26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.666851	151	EXECUTED	9:febdc0f47f2ed241c59e60f58c3ceea5	dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...		\N	4.33.0	\N	\N	5171785468
26.0.0-33201-org-redirect-url	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:49:53.669612	152	EXECUTED	9:4d0e22b0ac68ebe9794fa9cb752ea660	addColumn tableName=ORG		\N	4.33.0	\N	\N	5171785468
29399-jdbc-ping-default	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:49:53.67485	153	EXECUTED	9:007dbe99d7203fca403b89d4edfdf21e	createTable tableName=JGROUPS_PING; addPrimaryKey constraintName=CONSTRAINT_JGROUPS_PING, tableName=JGROUPS_PING		\N	4.33.0	\N	\N	5171785468
26.1.0-34013	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:49:53.678732	154	EXECUTED	9:e6b686a15759aef99a6d758a5c4c6a26	addColumn tableName=ADMIN_EVENT_ENTITY		\N	4.33.0	\N	\N	5171785468
26.1.0-34380	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:49:53.683034	155	EXECUTED	9:ac8b9edb7c2b6c17a1c7a11fcf5ccf01	dropTable tableName=USERNAME_LOGIN_FAILURE		\N	4.33.0	\N	\N	5171785468
26.2.0-36750	keycloak	META-INF/jpa-changelog-26.2.0.xml	2026-11-20 10:49:53.686931	156	EXECUTED	9:b49ce951c22f7eb16480ff085640a33a	createTable tableName=SERVER_CONFIG		\N	4.33.0	\N	\N	5171785468
26.2.0-26106	keycloak	META-INF/jpa-changelog-26.2.0.xml	2026-11-20 10:49:53.689699	157	EXECUTED	9:b5877d5dab7d10ff3a9d209d7beb6680	addColumn tableName=CREDENTIAL		\N	4.33.0	\N	\N	5171785468
26.2.6-39866-duplicate	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:49:53.692853	158	EXECUTED	9:1dc67ccee24f30331db2cba4f372e40e	customChange		\N	4.33.0	\N	\N	5171785468
26.2.6-39866-uk	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:49:53.696076	159	EXECUTED	9:b70b76f47210cf0a5f4ef0e219eac7cd	addUniqueConstraint constraintName=UK_MIGRATION_VERSION, tableName=MIGRATION_MODEL		\N	4.33.0	\N	\N	5171785468
26.2.6-40088-duplicate	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:49:53.69983	160	EXECUTED	9:cc7e02ed69ab31979afb1982f9670e8f	customChange		\N	4.33.0	\N	\N	5171785468
26.2.6-40088-uk	keycloak	META-INF/jpa-changelog-26.2.6.xml	2026-11-20 10:49:53.702716	161	EXECUTED	9:5bb848128da7bc4595cc507383325241	addUniqueConstraint constraintName=UK_MIGRATION_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.33.0	\N	\N	5171785468
26.3.0-groups-description	keycloak	META-INF/jpa-changelog-26.3.0.xml	2026-11-20 10:49:53.705843	162	EXECUTED	9:e1a3c05574326fb5b246b73b9a4c4d49	addColumn tableName=KEYCLOAK_GROUP		\N	4.33.0	\N	\N	5171785468
26.4.0-40933-saml-encryption-attributes	keycloak	META-INF/jpa-changelog-26.4.0.xml	2026-11-20 10:49:53.709958	163	EXECUTED	9:7e9eaba362ca105efdda202303a4fe49	customChange		\N	4.33.0	\N	\N	5171785468
26.4.0-51321	keycloak	META-INF/jpa-changelog-26.4.0.xml	2026-11-20 10:49:53.733388	164	EXECUTED	9:34bab2bc56f75ffd7e347c580874e306	createIndex indexName=IDX_EVENT_ENTITY_USER_ID_TYPE, tableName=EVENT_ENTITY		\N	4.33.0	\N	\N	5171785468
40343-workflow-state-table	keycloak	META-INF/jpa-changelog-26.4.0.xml	2026-11-20 10:49:53.789451	165	EXECUTED	9:ed3ab4723ceed210e5b5e60ac4562106	createTable tableName=WORKFLOW_STATE; addPrimaryKey constraintName=PK_WORKFLOW_STATE, tableName=WORKFLOW_STATE; addUniqueConstraint constraintName=UQ_WORKFLOW_RESOURCE, tableName=WORKFLOW_STATE; createIndex indexName=IDX_WORKFLOW_STATE_STEP, table...		\N	4.33.0	\N	\N	5171785468
26.5.0-index-offline-css-by-client	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:49:53.825262	166	EXECUTED	9:383e981ce95d16e32af757b7998820f7	createIndex indexName=IDX_OFFLINE_CSS_BY_CLIENT, tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171785468
26.5.0-index-offline-css-by-client-storage-provider	keycloak	META-INF/jpa-changelog-26.5.0.xml	2026-11-20 10:49:53.855381	167	EXECUTED	9:f5bc200e6fa7d7e483854dee535ca425	createIndex indexName=IDX_OFFLINE_CSS_BY_CLIENT_STORAGE_PROVIDER, tableName=OFFLINE_CLIENT_SESSION		\N	4.33.0	\N	\N	5171785468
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
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c72877f3-2fa7-44c1-aac3-c9aec8d48a8c	f
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	652ec9f9-eba1-4010-aadc-be675c52868c	t
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	0a5f26bd-f17c-42cb-9344-0af50ee93b8a	t
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	446b1b3e-d3a9-436c-82ae-29d615a56244	t
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	690d738c-b482-45b3-97f9-ef1433a44bb4	t
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	614af465-ff20-4cf8-b2b7-65b004038ce3	f
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	9d3429e6-017a-4077-a2ce-13c74764f587	f
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	23a9ca48-83a9-4b78-ba3d-448c1115a92d	t
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	128d2b37-09fd-427e-88a4-44e10c5120c2	t
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7	f
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	10ea1f90-8e7c-4532-844f-2aa1c217b621	t
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	5e037a3a-e5f4-418e-83a4-fe183f8d56f5	t
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8	f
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
dfb639ec-e6ff-4bc0-9575-2dfefa7483d3	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	f	${role_default-roles}	default-roles-master	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N	\N
40855667-7d9a-46f5-a944-e9901de738e4	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	f	${role_admin}	admin	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N	\N
827503a9-6b68-484c-bd0f-b20950d295fd	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	f	${role_create-realm}	create-realm	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N	\N
95dea213-1a87-46eb-80eb-8ae89e43a5d9	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_create-client}	create-client	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
bf676139-db26-458e-b1f0-c640a70abf8b	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_view-realm}	view-realm	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
acb753df-73d0-436b-84ec-a7155ca939b1	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_view-users}	view-users	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
bbcbed7d-739e-4ead-bba1-bc9a04ed5a5b	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_view-clients}	view-clients	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
f629b21d-09e1-448c-919b-e15f265d4bce	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_view-events}	view-events	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
24af922d-1bb5-4835-9c6a-10784bfeb030	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_view-identity-providers}	view-identity-providers	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
37fe3185-bf19-4c2a-ab98-9722552869a3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_view-authorization}	view-authorization	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
c6a1b8f1-1ce5-48d3-b5db-e3d438c0ee3e	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_manage-realm}	manage-realm	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
a7bb23ad-8705-41bb-b58b-4d2a5d5ef3f8	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_manage-users}	manage-users	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
fee67c25-aae7-42ae-8e97-319858bea115	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_manage-clients}	manage-clients	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
9fab276a-bc36-4592-9701-03f31385134e	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_manage-events}	manage-events	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
1342958b-281b-46c2-8cf1-74a276f45cf7	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_manage-identity-providers}	manage-identity-providers	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
f7d7317d-5982-4b10-9ca8-73abbcebe0e2	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_manage-authorization}	manage-authorization	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
7b7d8510-0228-45c9-9a95-8dde834aa418	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_query-users}	query-users	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
b93866cf-a444-4632-bc90-7dbae133d36b	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_query-clients}	query-clients	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
96672dce-7c1d-4bc5-b813-90c6435b76e5	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_query-realms}	query-realms	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
5ee1c0a1-abc0-4705-813b-552d39cc2cfe	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_query-groups}	query-groups	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
e96f7b56-63d7-4a6c-8cfc-f366e915489d	ad86b724-88e7-47a7-bae5-27609067e3aa	t	${role_view-profile}	view-profile	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ad86b724-88e7-47a7-bae5-27609067e3aa	\N
1e55d633-11ad-4fb2-b908-49c01c06c43b	ad86b724-88e7-47a7-bae5-27609067e3aa	t	${role_manage-account}	manage-account	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ad86b724-88e7-47a7-bae5-27609067e3aa	\N
d3168187-b9f5-435d-8060-b02ce48b54c3	ad86b724-88e7-47a7-bae5-27609067e3aa	t	${role_manage-account-links}	manage-account-links	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ad86b724-88e7-47a7-bae5-27609067e3aa	\N
3af301bb-bc9f-427f-88be-41d0c8a5a89a	ad86b724-88e7-47a7-bae5-27609067e3aa	t	${role_view-applications}	view-applications	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ad86b724-88e7-47a7-bae5-27609067e3aa	\N
6a292725-e062-4390-af43-2cf7d98417a3	ad86b724-88e7-47a7-bae5-27609067e3aa	t	${role_view-consent}	view-consent	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ad86b724-88e7-47a7-bae5-27609067e3aa	\N
a7b93f5b-c539-409f-8eaf-479a7a679073	ad86b724-88e7-47a7-bae5-27609067e3aa	t	${role_manage-consent}	manage-consent	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ad86b724-88e7-47a7-bae5-27609067e3aa	\N
850549f8-25fe-46ec-ab18-03ecc4b5679a	ad86b724-88e7-47a7-bae5-27609067e3aa	t	${role_view-groups}	view-groups	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ad86b724-88e7-47a7-bae5-27609067e3aa	\N
925c3a24-661f-49e9-b05c-65588921a33d	ad86b724-88e7-47a7-bae5-27609067e3aa	t	${role_delete-account}	delete-account	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	ad86b724-88e7-47a7-bae5-27609067e3aa	\N
80e7a691-4267-4700-a4df-9b883ebc3243	8aa61283-d62e-44ab-91e4-1140d69792fd	t	${role_read-token}	read-token	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	8aa61283-d62e-44ab-91e4-1140d69792fd	\N
9c9a442e-a840-4028-8ccc-9514f6bfa824	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	t	${role_impersonation}	impersonation	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	\N
8596ec5e-1d86-4037-ba73-422a4047fba5	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	f	${role_offline-access}	offline_access	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N	\N
cb93f61c-c08f-44c6-a804-f5a456a956ce	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	f	${role_uma_authorization}	uma_authorization	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	\N	\N
\.


--
-- Data for Name: migration_model; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migration_model (id, version, update_time) FROM stdin;
ytkrs	26.4.7	1795171796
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
3f2924b5-fff8-42ec-ba42-ddc27ed12845	audience resolve	openid-connect	oidc-audience-resolve-mapper	b28dc665-4273-496f-8243-89c6ce413f0e	\N
3eb2ab3a-f21c-42c7-8953-564d400a9b57	locale	openid-connect	oidc-usermodel-attribute-mapper	fe955b40-282c-449a-a535-49df3b043722	\N
384cb173-9e55-412c-ba40-f4a07617eff0	role list	saml	saml-role-list-mapper	\N	652ec9f9-eba1-4010-aadc-be675c52868c
0c53dfc8-cf7c-4711-8e9a-602dc086612d	organization	saml	saml-organization-membership-mapper	\N	0a5f26bd-f17c-42cb-9344-0af50ee93b8a
90c734d4-8834-4d75-a725-99fedbf1adbb	full name	openid-connect	oidc-full-name-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
6568f594-b01a-467f-bbe1-3c685a82d1c1	family name	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
be52e383-30d5-463b-83a4-63c996a0abf5	given name	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
09fbb044-0c0e-45ed-aaff-5d8475fd0b1e	middle name	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
512305b8-4a75-4f9f-9865-75fe6b3bbd3b	nickname	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
9006790c-cdc3-411a-9103-9c0f8cb4bd5b	username	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
3551044f-78b3-4e8b-b7bd-6ee48e787d48	profile	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
601b6f99-6d80-4087-a91e-afa6227cbe8b	picture	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
67201fad-26ff-4c28-ab84-f791b9d910d0	website	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
d858511c-b7c4-4912-81bb-5cf427c2d9c3	gender	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
60c6a458-daf0-43a8-b9b8-74e70333c640	birthdate	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
e27dc21c-d3f8-49c6-ba2a-111092c1d00e	zoneinfo	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
44dfbf04-a986-4b5b-a571-ae9001825952	locale	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
1be92853-008b-4ba3-90bf-7d6474b07b74	updated at	openid-connect	oidc-usermodel-attribute-mapper	\N	446b1b3e-d3a9-436c-82ae-29d615a56244
05cd1c96-6502-4faf-9fac-c7930065f30a	email	openid-connect	oidc-usermodel-attribute-mapper	\N	690d738c-b482-45b3-97f9-ef1433a44bb4
affb4948-d004-4f29-9c7b-edd259c74dbb	email verified	openid-connect	oidc-usermodel-property-mapper	\N	690d738c-b482-45b3-97f9-ef1433a44bb4
1207caea-7a65-4871-9a94-ac818da59265	address	openid-connect	oidc-address-mapper	\N	614af465-ff20-4cf8-b2b7-65b004038ce3
09c4eecc-8d4c-4584-bcdd-8e365eb8a707	phone number	openid-connect	oidc-usermodel-attribute-mapper	\N	9d3429e6-017a-4077-a2ce-13c74764f587
15ce608f-fd10-4e87-8072-786e27b90866	phone number verified	openid-connect	oidc-usermodel-attribute-mapper	\N	9d3429e6-017a-4077-a2ce-13c74764f587
3361ad60-dced-42ed-b0c2-95be30bb90db	realm roles	openid-connect	oidc-usermodel-realm-role-mapper	\N	23a9ca48-83a9-4b78-ba3d-448c1115a92d
6aaa2072-cfdd-4c3c-abf3-2d129609d3bf	client roles	openid-connect	oidc-usermodel-client-role-mapper	\N	23a9ca48-83a9-4b78-ba3d-448c1115a92d
cb154512-3932-4781-bb7e-32b633fa1366	audience resolve	openid-connect	oidc-audience-resolve-mapper	\N	23a9ca48-83a9-4b78-ba3d-448c1115a92d
23c80a01-cdc2-4630-8266-ea26cb641e96	allowed web origins	openid-connect	oidc-allowed-origins-mapper	\N	128d2b37-09fd-427e-88a4-44e10c5120c2
62d38f58-ae76-40a2-82b7-e1a4c85e7da3	upn	openid-connect	oidc-usermodel-attribute-mapper	\N	1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7
f56a1d7f-7003-4747-b3de-4fc98550725a	groups	openid-connect	oidc-usermodel-realm-role-mapper	\N	1d6cc26d-fc26-4ccf-a0eb-0f74a85e50b7
748b246d-b60d-4aa7-90ad-fab9262b0073	acr loa level	openid-connect	oidc-acr-mapper	\N	10ea1f90-8e7c-4532-844f-2aa1c217b621
ed842e8a-910e-42ca-9d6a-7165248d90ab	auth_time	openid-connect	oidc-usersessionmodel-note-mapper	\N	5e037a3a-e5f4-418e-83a4-fe183f8d56f5
1af07a3e-5190-4e6d-a586-018745198a9b	sub	openid-connect	oidc-sub-mapper	\N	5e037a3a-e5f4-418e-83a4-fe183f8d56f5
5b2c79cd-b623-49a5-92c0-e9208bd71cb1	Client ID	openid-connect	oidc-usersessionmodel-note-mapper	\N	d5ee2a2e-eb90-4e0c-b811-96dae54abea6
5e7ce2b7-ea07-4b86-9047-4b426a243dfb	Client Host	openid-connect	oidc-usersessionmodel-note-mapper	\N	d5ee2a2e-eb90-4e0c-b811-96dae54abea6
24d8191c-3824-4778-83d1-665d874b893f	Client IP Address	openid-connect	oidc-usersessionmodel-note-mapper	\N	d5ee2a2e-eb90-4e0c-b811-96dae54abea6
c8aa2e8f-b02d-467f-b7fb-2f43a4ae4f49	organization	openid-connect	oidc-organization-membership-mapper	\N	fc1adcb7-94ab-4d35-afe2-f40bb43dc1f8
\.


--
-- Data for Name: protocol_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper_config (protocol_mapper_id, value, name) FROM stdin;
3eb2ab3a-f21c-42c7-8953-564d400a9b57	true	introspection.token.claim
3eb2ab3a-f21c-42c7-8953-564d400a9b57	true	userinfo.token.claim
3eb2ab3a-f21c-42c7-8953-564d400a9b57	locale	user.attribute
3eb2ab3a-f21c-42c7-8953-564d400a9b57	true	id.token.claim
3eb2ab3a-f21c-42c7-8953-564d400a9b57	true	access.token.claim
3eb2ab3a-f21c-42c7-8953-564d400a9b57	locale	claim.name
3eb2ab3a-f21c-42c7-8953-564d400a9b57	String	jsonType.label
384cb173-9e55-412c-ba40-f4a07617eff0	false	single
384cb173-9e55-412c-ba40-f4a07617eff0	Basic	attribute.nameformat
384cb173-9e55-412c-ba40-f4a07617eff0	Role	attribute.name
09fbb044-0c0e-45ed-aaff-5d8475fd0b1e	true	introspection.token.claim
09fbb044-0c0e-45ed-aaff-5d8475fd0b1e	true	userinfo.token.claim
09fbb044-0c0e-45ed-aaff-5d8475fd0b1e	middleName	user.attribute
09fbb044-0c0e-45ed-aaff-5d8475fd0b1e	true	id.token.claim
09fbb044-0c0e-45ed-aaff-5d8475fd0b1e	true	access.token.claim
09fbb044-0c0e-45ed-aaff-5d8475fd0b1e	middle_name	claim.name
09fbb044-0c0e-45ed-aaff-5d8475fd0b1e	String	jsonType.label
1be92853-008b-4ba3-90bf-7d6474b07b74	true	introspection.token.claim
1be92853-008b-4ba3-90bf-7d6474b07b74	true	userinfo.token.claim
1be92853-008b-4ba3-90bf-7d6474b07b74	updatedAt	user.attribute
1be92853-008b-4ba3-90bf-7d6474b07b74	true	id.token.claim
1be92853-008b-4ba3-90bf-7d6474b07b74	true	access.token.claim
1be92853-008b-4ba3-90bf-7d6474b07b74	updated_at	claim.name
1be92853-008b-4ba3-90bf-7d6474b07b74	long	jsonType.label
3551044f-78b3-4e8b-b7bd-6ee48e787d48	true	introspection.token.claim
3551044f-78b3-4e8b-b7bd-6ee48e787d48	true	userinfo.token.claim
3551044f-78b3-4e8b-b7bd-6ee48e787d48	profile	user.attribute
3551044f-78b3-4e8b-b7bd-6ee48e787d48	true	id.token.claim
3551044f-78b3-4e8b-b7bd-6ee48e787d48	true	access.token.claim
3551044f-78b3-4e8b-b7bd-6ee48e787d48	profile	claim.name
3551044f-78b3-4e8b-b7bd-6ee48e787d48	String	jsonType.label
44dfbf04-a986-4b5b-a571-ae9001825952	true	introspection.token.claim
44dfbf04-a986-4b5b-a571-ae9001825952	true	userinfo.token.claim
44dfbf04-a986-4b5b-a571-ae9001825952	locale	user.attribute
44dfbf04-a986-4b5b-a571-ae9001825952	true	id.token.claim
44dfbf04-a986-4b5b-a571-ae9001825952	true	access.token.claim
44dfbf04-a986-4b5b-a571-ae9001825952	locale	claim.name
44dfbf04-a986-4b5b-a571-ae9001825952	String	jsonType.label
512305b8-4a75-4f9f-9865-75fe6b3bbd3b	true	introspection.token.claim
512305b8-4a75-4f9f-9865-75fe6b3bbd3b	true	userinfo.token.claim
512305b8-4a75-4f9f-9865-75fe6b3bbd3b	nickname	user.attribute
512305b8-4a75-4f9f-9865-75fe6b3bbd3b	true	id.token.claim
512305b8-4a75-4f9f-9865-75fe6b3bbd3b	true	access.token.claim
512305b8-4a75-4f9f-9865-75fe6b3bbd3b	nickname	claim.name
512305b8-4a75-4f9f-9865-75fe6b3bbd3b	String	jsonType.label
601b6f99-6d80-4087-a91e-afa6227cbe8b	true	introspection.token.claim
601b6f99-6d80-4087-a91e-afa6227cbe8b	true	userinfo.token.claim
601b6f99-6d80-4087-a91e-afa6227cbe8b	picture	user.attribute
601b6f99-6d80-4087-a91e-afa6227cbe8b	true	id.token.claim
601b6f99-6d80-4087-a91e-afa6227cbe8b	true	access.token.claim
601b6f99-6d80-4087-a91e-afa6227cbe8b	picture	claim.name
601b6f99-6d80-4087-a91e-afa6227cbe8b	String	jsonType.label
60c6a458-daf0-43a8-b9b8-74e70333c640	true	introspection.token.claim
60c6a458-daf0-43a8-b9b8-74e70333c640	true	userinfo.token.claim
60c6a458-daf0-43a8-b9b8-74e70333c640	birthdate	user.attribute
60c6a458-daf0-43a8-b9b8-74e70333c640	true	id.token.claim
60c6a458-daf0-43a8-b9b8-74e70333c640	true	access.token.claim
60c6a458-daf0-43a8-b9b8-74e70333c640	birthdate	claim.name
60c6a458-daf0-43a8-b9b8-74e70333c640	String	jsonType.label
6568f594-b01a-467f-bbe1-3c685a82d1c1	true	introspection.token.claim
6568f594-b01a-467f-bbe1-3c685a82d1c1	true	userinfo.token.claim
6568f594-b01a-467f-bbe1-3c685a82d1c1	lastName	user.attribute
6568f594-b01a-467f-bbe1-3c685a82d1c1	true	id.token.claim
6568f594-b01a-467f-bbe1-3c685a82d1c1	true	access.token.claim
6568f594-b01a-467f-bbe1-3c685a82d1c1	family_name	claim.name
6568f594-b01a-467f-bbe1-3c685a82d1c1	String	jsonType.label
67201fad-26ff-4c28-ab84-f791b9d910d0	true	introspection.token.claim
67201fad-26ff-4c28-ab84-f791b9d910d0	true	userinfo.token.claim
67201fad-26ff-4c28-ab84-f791b9d910d0	website	user.attribute
67201fad-26ff-4c28-ab84-f791b9d910d0	true	id.token.claim
67201fad-26ff-4c28-ab84-f791b9d910d0	true	access.token.claim
67201fad-26ff-4c28-ab84-f791b9d910d0	website	claim.name
67201fad-26ff-4c28-ab84-f791b9d910d0	String	jsonType.label
9006790c-cdc3-411a-9103-9c0f8cb4bd5b	true	introspection.token.claim
9006790c-cdc3-411a-9103-9c0f8cb4bd5b	true	userinfo.token.claim
9006790c-cdc3-411a-9103-9c0f8cb4bd5b	username	user.attribute
9006790c-cdc3-411a-9103-9c0f8cb4bd5b	true	id.token.claim
9006790c-cdc3-411a-9103-9c0f8cb4bd5b	true	access.token.claim
9006790c-cdc3-411a-9103-9c0f8cb4bd5b	preferred_username	claim.name
9006790c-cdc3-411a-9103-9c0f8cb4bd5b	String	jsonType.label
90c734d4-8834-4d75-a725-99fedbf1adbb	true	introspection.token.claim
90c734d4-8834-4d75-a725-99fedbf1adbb	true	userinfo.token.claim
90c734d4-8834-4d75-a725-99fedbf1adbb	true	id.token.claim
90c734d4-8834-4d75-a725-99fedbf1adbb	true	access.token.claim
be52e383-30d5-463b-83a4-63c996a0abf5	true	introspection.token.claim
be52e383-30d5-463b-83a4-63c996a0abf5	true	userinfo.token.claim
be52e383-30d5-463b-83a4-63c996a0abf5	firstName	user.attribute
be52e383-30d5-463b-83a4-63c996a0abf5	true	id.token.claim
be52e383-30d5-463b-83a4-63c996a0abf5	true	access.token.claim
be52e383-30d5-463b-83a4-63c996a0abf5	given_name	claim.name
be52e383-30d5-463b-83a4-63c996a0abf5	String	jsonType.label
d858511c-b7c4-4912-81bb-5cf427c2d9c3	true	introspection.token.claim
d858511c-b7c4-4912-81bb-5cf427c2d9c3	true	userinfo.token.claim
d858511c-b7c4-4912-81bb-5cf427c2d9c3	gender	user.attribute
d858511c-b7c4-4912-81bb-5cf427c2d9c3	true	id.token.claim
d858511c-b7c4-4912-81bb-5cf427c2d9c3	true	access.token.claim
d858511c-b7c4-4912-81bb-5cf427c2d9c3	gender	claim.name
d858511c-b7c4-4912-81bb-5cf427c2d9c3	String	jsonType.label
e27dc21c-d3f8-49c6-ba2a-111092c1d00e	true	introspection.token.claim
e27dc21c-d3f8-49c6-ba2a-111092c1d00e	true	userinfo.token.claim
e27dc21c-d3f8-49c6-ba2a-111092c1d00e	zoneinfo	user.attribute
e27dc21c-d3f8-49c6-ba2a-111092c1d00e	true	id.token.claim
e27dc21c-d3f8-49c6-ba2a-111092c1d00e	true	access.token.claim
e27dc21c-d3f8-49c6-ba2a-111092c1d00e	zoneinfo	claim.name
e27dc21c-d3f8-49c6-ba2a-111092c1d00e	String	jsonType.label
05cd1c96-6502-4faf-9fac-c7930065f30a	true	introspection.token.claim
05cd1c96-6502-4faf-9fac-c7930065f30a	true	userinfo.token.claim
05cd1c96-6502-4faf-9fac-c7930065f30a	email	user.attribute
05cd1c96-6502-4faf-9fac-c7930065f30a	true	id.token.claim
05cd1c96-6502-4faf-9fac-c7930065f30a	true	access.token.claim
05cd1c96-6502-4faf-9fac-c7930065f30a	email	claim.name
05cd1c96-6502-4faf-9fac-c7930065f30a	String	jsonType.label
affb4948-d004-4f29-9c7b-edd259c74dbb	true	introspection.token.claim
affb4948-d004-4f29-9c7b-edd259c74dbb	true	userinfo.token.claim
affb4948-d004-4f29-9c7b-edd259c74dbb	emailVerified	user.attribute
affb4948-d004-4f29-9c7b-edd259c74dbb	true	id.token.claim
affb4948-d004-4f29-9c7b-edd259c74dbb	true	access.token.claim
affb4948-d004-4f29-9c7b-edd259c74dbb	email_verified	claim.name
affb4948-d004-4f29-9c7b-edd259c74dbb	boolean	jsonType.label
1207caea-7a65-4871-9a94-ac818da59265	formatted	user.attribute.formatted
1207caea-7a65-4871-9a94-ac818da59265	country	user.attribute.country
1207caea-7a65-4871-9a94-ac818da59265	true	introspection.token.claim
1207caea-7a65-4871-9a94-ac818da59265	postal_code	user.attribute.postal_code
1207caea-7a65-4871-9a94-ac818da59265	true	userinfo.token.claim
1207caea-7a65-4871-9a94-ac818da59265	street	user.attribute.street
1207caea-7a65-4871-9a94-ac818da59265	true	id.token.claim
1207caea-7a65-4871-9a94-ac818da59265	region	user.attribute.region
1207caea-7a65-4871-9a94-ac818da59265	true	access.token.claim
1207caea-7a65-4871-9a94-ac818da59265	locality	user.attribute.locality
09c4eecc-8d4c-4584-bcdd-8e365eb8a707	true	introspection.token.claim
09c4eecc-8d4c-4584-bcdd-8e365eb8a707	true	userinfo.token.claim
09c4eecc-8d4c-4584-bcdd-8e365eb8a707	phoneNumber	user.attribute
09c4eecc-8d4c-4584-bcdd-8e365eb8a707	true	id.token.claim
09c4eecc-8d4c-4584-bcdd-8e365eb8a707	true	access.token.claim
09c4eecc-8d4c-4584-bcdd-8e365eb8a707	phone_number	claim.name
09c4eecc-8d4c-4584-bcdd-8e365eb8a707	String	jsonType.label
15ce608f-fd10-4e87-8072-786e27b90866	true	introspection.token.claim
15ce608f-fd10-4e87-8072-786e27b90866	true	userinfo.token.claim
15ce608f-fd10-4e87-8072-786e27b90866	phoneNumberVerified	user.attribute
15ce608f-fd10-4e87-8072-786e27b90866	true	id.token.claim
15ce608f-fd10-4e87-8072-786e27b90866	true	access.token.claim
15ce608f-fd10-4e87-8072-786e27b90866	phone_number_verified	claim.name
15ce608f-fd10-4e87-8072-786e27b90866	boolean	jsonType.label
3361ad60-dced-42ed-b0c2-95be30bb90db	true	introspection.token.claim
3361ad60-dced-42ed-b0c2-95be30bb90db	true	multivalued
3361ad60-dced-42ed-b0c2-95be30bb90db	foo	user.attribute
3361ad60-dced-42ed-b0c2-95be30bb90db	true	access.token.claim
3361ad60-dced-42ed-b0c2-95be30bb90db	realm_access.roles	claim.name
3361ad60-dced-42ed-b0c2-95be30bb90db	String	jsonType.label
6aaa2072-cfdd-4c3c-abf3-2d129609d3bf	true	introspection.token.claim
6aaa2072-cfdd-4c3c-abf3-2d129609d3bf	true	multivalued
6aaa2072-cfdd-4c3c-abf3-2d129609d3bf	foo	user.attribute
6aaa2072-cfdd-4c3c-abf3-2d129609d3bf	true	access.token.claim
6aaa2072-cfdd-4c3c-abf3-2d129609d3bf	resource_access.${client_id}.roles	claim.name
6aaa2072-cfdd-4c3c-abf3-2d129609d3bf	String	jsonType.label
cb154512-3932-4781-bb7e-32b633fa1366	true	introspection.token.claim
cb154512-3932-4781-bb7e-32b633fa1366	true	access.token.claim
23c80a01-cdc2-4630-8266-ea26cb641e96	true	introspection.token.claim
23c80a01-cdc2-4630-8266-ea26cb641e96	true	access.token.claim
62d38f58-ae76-40a2-82b7-e1a4c85e7da3	true	introspection.token.claim
62d38f58-ae76-40a2-82b7-e1a4c85e7da3	true	userinfo.token.claim
62d38f58-ae76-40a2-82b7-e1a4c85e7da3	username	user.attribute
62d38f58-ae76-40a2-82b7-e1a4c85e7da3	true	id.token.claim
62d38f58-ae76-40a2-82b7-e1a4c85e7da3	true	access.token.claim
62d38f58-ae76-40a2-82b7-e1a4c85e7da3	upn	claim.name
62d38f58-ae76-40a2-82b7-e1a4c85e7da3	String	jsonType.label
f56a1d7f-7003-4747-b3de-4fc98550725a	true	introspection.token.claim
f56a1d7f-7003-4747-b3de-4fc98550725a	true	multivalued
f56a1d7f-7003-4747-b3de-4fc98550725a	foo	user.attribute
f56a1d7f-7003-4747-b3de-4fc98550725a	true	id.token.claim
f56a1d7f-7003-4747-b3de-4fc98550725a	true	access.token.claim
f56a1d7f-7003-4747-b3de-4fc98550725a	groups	claim.name
f56a1d7f-7003-4747-b3de-4fc98550725a	String	jsonType.label
748b246d-b60d-4aa7-90ad-fab9262b0073	true	introspection.token.claim
748b246d-b60d-4aa7-90ad-fab9262b0073	true	id.token.claim
748b246d-b60d-4aa7-90ad-fab9262b0073	true	access.token.claim
1af07a3e-5190-4e6d-a586-018745198a9b	true	introspection.token.claim
1af07a3e-5190-4e6d-a586-018745198a9b	true	access.token.claim
ed842e8a-910e-42ca-9d6a-7165248d90ab	AUTH_TIME	user.session.note
ed842e8a-910e-42ca-9d6a-7165248d90ab	true	introspection.token.claim
ed842e8a-910e-42ca-9d6a-7165248d90ab	true	id.token.claim
ed842e8a-910e-42ca-9d6a-7165248d90ab	true	access.token.claim
ed842e8a-910e-42ca-9d6a-7165248d90ab	auth_time	claim.name
ed842e8a-910e-42ca-9d6a-7165248d90ab	long	jsonType.label
24d8191c-3824-4778-83d1-665d874b893f	clientAddress	user.session.note
24d8191c-3824-4778-83d1-665d874b893f	true	introspection.token.claim
24d8191c-3824-4778-83d1-665d874b893f	true	id.token.claim
24d8191c-3824-4778-83d1-665d874b893f	true	access.token.claim
24d8191c-3824-4778-83d1-665d874b893f	clientAddress	claim.name
24d8191c-3824-4778-83d1-665d874b893f	String	jsonType.label
5b2c79cd-b623-49a5-92c0-e9208bd71cb1	client_id	user.session.note
5b2c79cd-b623-49a5-92c0-e9208bd71cb1	true	introspection.token.claim
5b2c79cd-b623-49a5-92c0-e9208bd71cb1	true	id.token.claim
5b2c79cd-b623-49a5-92c0-e9208bd71cb1	true	access.token.claim
5b2c79cd-b623-49a5-92c0-e9208bd71cb1	client_id	claim.name
5b2c79cd-b623-49a5-92c0-e9208bd71cb1	String	jsonType.label
5e7ce2b7-ea07-4b86-9047-4b426a243dfb	clientHost	user.session.note
5e7ce2b7-ea07-4b86-9047-4b426a243dfb	true	introspection.token.claim
5e7ce2b7-ea07-4b86-9047-4b426a243dfb	true	id.token.claim
5e7ce2b7-ea07-4b86-9047-4b426a243dfb	true	access.token.claim
5e7ce2b7-ea07-4b86-9047-4b426a243dfb	clientHost	claim.name
5e7ce2b7-ea07-4b86-9047-4b426a243dfb	String	jsonType.label
c8aa2e8f-b02d-467f-b7fb-2f43a4ae4f49	true	introspection.token.claim
c8aa2e8f-b02d-467f-b7fb-2f43a4ae4f49	true	multivalued
c8aa2e8f-b02d-467f-b7fb-2f43a4ae4f49	true	id.token.claim
c8aa2e8f-b02d-467f-b7fb-2f43a4ae4f49	true	access.token.claim
c8aa2e8f-b02d-467f-b7fb-2f43a4ae4f49	organization	claim.name
c8aa2e8f-b02d-467f-b7fb-2f43a4ae4f49	String	jsonType.label
\.


--
-- Data for Name: realm; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm (id, access_code_lifespan, user_action_lifespan, access_token_lifespan, account_theme, admin_theme, email_theme, enabled, events_enabled, events_expiration, login_theme, name, not_before, password_policy, registration_allowed, remember_me, reset_password_allowed, social, ssl_required, sso_idle_timeout, sso_max_lifespan, update_profile_on_soc_login, verify_email, master_admin_client, login_lifespan, internationalization_enabled, default_locale, reg_email_as_username, admin_events_enabled, admin_events_details_enabled, edit_username_allowed, otp_policy_counter, otp_policy_window, otp_policy_period, otp_policy_digits, otp_policy_alg, otp_policy_type, browser_flow, registration_flow, direct_grant_flow, reset_credentials_flow, client_auth_flow, offline_session_idle_timeout, revoke_refresh_token, access_token_life_implicit, login_with_email_allowed, duplicate_emails_allowed, docker_auth_flow, refresh_token_max_reuse, allow_user_managed_access, sso_max_lifespan_remember_me, sso_idle_timeout_remember_me, default_role) FROM stdin;
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	60	300	60	\N	\N	\N	t	f	0	\N	master	0	\N	f	f	f	f	EXTERNAL	1800	36000	f	f	c6f74aa1-701d-4337-80e4-ef3ea0bf749a	1800	f	\N	f	f	f	f	0	1	30	6	HmacSHA1	totp	ae0766fc-2e1f-4f6b-bcc0-66b3a3ac1b30	9a1910d7-1a83-4df7-9d1c-71fc1eff702b	e5fbfee5-8a3f-4f4b-92cc-20584eddaeaf	295e274c-08e5-4b91-a2f4-2abfe390ae00	71b672ba-3976-46b1-a7d9-7f2840ef9ad2	2592000	f	900	t	f	3697a9e6-004b-4026-8137-27539990a248	0	f	0	0	dfb639ec-e6ff-4bc0-9575-2dfefa7483d3
\.


--
-- Data for Name: realm_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_attribute (name, realm_id, value) FROM stdin;
_browser_header.contentSecurityPolicyReportOnly	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	
_browser_header.xContentTypeOptions	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	nosniff
_browser_header.referrerPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	no-referrer
_browser_header.xRobotsTag	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	none
_browser_header.xFrameOptions	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	SAMEORIGIN
_browser_header.contentSecurityPolicy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	frame-src 'self'; frame-ancestors 'self'; object-src 'none';
_browser_header.strictTransportSecurity	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	max-age=31536000; includeSubDomains
bruteForceProtected	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	false
permanentLockout	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	false
maxTemporaryLockouts	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	0
bruteForceStrategy	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	MULTIPLE
maxFailureWaitSeconds	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	900
minimumQuickLoginWaitSeconds	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	60
waitIncrementSeconds	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	60
quickLoginCheckMilliSeconds	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	1000
maxDeltaTimeSeconds	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	43200
failureFactor	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	30
realmReusableOtpCode	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	false
firstBrokerLoginFlowId	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	afbafc06-6f08-4242-87cd-69b16947b3ed
displayName	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	Keycloak
displayNameHtml	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	<div class="kc-logo-text"><span>Keycloak</span></div>
defaultSignatureAlgorithm	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	RS256
offlineSessionMaxLifespanEnabled	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	false
offlineSessionMaxLifespan	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	5184000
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
3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	jboss-logging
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
password	password	t	t	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3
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
ad86b724-88e7-47a7-bae5-27609067e3aa	/realms/master/account/*
b28dc665-4273-496f-8243-89c6ce413f0e	/realms/master/account/*
fe955b40-282c-449a-a535-49df3b043722	/admin/master/console/*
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
164798fa-dee2-4e86-b57c-6233f5fbebc6	VERIFY_EMAIL	Verify Email	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	VERIFY_EMAIL	50
751af73d-e179-4bf5-ace7-21bebe7a138c	UPDATE_PROFILE	Update Profile	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	UPDATE_PROFILE	40
d3b55439-1005-419a-9a83-63d30850be68	CONFIGURE_TOTP	Configure OTP	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	CONFIGURE_TOTP	10
392c57a1-c89a-410d-b334-7830662baa3c	UPDATE_PASSWORD	Update Password	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	UPDATE_PASSWORD	30
5ba96675-e50b-4cad-853e-ad29617409ce	TERMS_AND_CONDITIONS	Terms and Conditions	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	f	f	TERMS_AND_CONDITIONS	20
c02810a4-e9f8-4ec7-9084-12076e52a285	delete_account	Delete Account	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	f	f	delete_account	60
5f5e8dbe-d82d-47a2-b845-bced06a62f57	delete_credential	Delete Credential	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	delete_credential	110
1c3feb4e-6632-4663-83a8-d1d1bfae01d3	update_user_locale	Update User Locale	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	update_user_locale	1000
c0ab5cdd-4c9f-45b2-8c0c-3fe123c996c9	UPDATE_EMAIL	Update Email	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	f	f	UPDATE_EMAIL	70
8ee187de-aa6c-460a-94de-5bd5820a998b	CONFIGURE_RECOVERY_AUTHN_CODES	Recovery Authentication Codes	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	CONFIGURE_RECOVERY_AUTHN_CODES	130
e1302980-dd50-4d4b-ba80-8bb759678549	webauthn-register	Webauthn Register	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	webauthn-register	80
12a31c6c-3744-4801-8016-2b4d74ecd744	webauthn-register-passwordless	Webauthn Register Passwordless	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	webauthn-register-passwordless	90
c53275f9-c59e-4fe0-9baa-87eadec8e18f	VERIFY_PROFILE	Verify Profile	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	VERIFY_PROFILE	100
2c80a56e-cc2c-4297-b703-d27a8a7fea2c	idp_link	Linking Identity Provider	3cba469b-fa1d-4fc1-8fff-d4658dca6fb3	t	f	idp_link	120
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
b28dc665-4273-496f-8243-89c6ce413f0e	1e55d633-11ad-4fb2-b908-49c01c06c43b
b28dc665-4273-496f-8243-89c6ce413f0e	850549f8-25fe-46ec-ab18-03ecc4b5679a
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
crt_jgroups	{"prvKey":"MIIEogIBAAKCAQEAuS6FNPDlGeeUwT+bb+VNiGBJSzk6p99HzvyfadbNmOIgQEYTr1MztzaHZahpBqrdO7qO1TezYfHVx4Aj2krpTdHW9wurBpcolbxsuQniHU7YgbaRD2mFvc+d4Xi7zsNd7uYhnKfr07EINsFeg/cqezOXgJai/MqaU1eGFIyMABGb3KLTi6hkdvdZqVFaxF7uOZyckAXZqfFa1stu8MpUkBPIJe+wD5FDI3yqDFML835VKk9jSvOKCql+dQWDkcr6goib3i/B3vF1BCYAEWBnQEal2OIeUcz77CSI1KI6iSwCiw/fnqdRPzzSbiaffRPmIffEZT3TMg/w+25oqyLXkQIDAQABAoIBAAHVqZHilfRXfxeRgOf5zraV/Ti0DG2Z6BSJE3twNBvg3CuA+n8MKEqXKxeq7APaC5rTxC7LoFwNPLjp0ERRf09SrZGuCW4c3kxh3yEC6TSGXGYOloewgmSk5pwcD+tViVWel8EFyIlRr4flnBrbOkV/1VWZhDAYl0qV/FBk1kUba8TLXeKC4l6vbaFfphRKcpqowrSLDT4DOydrtT7KRAXlt5tlgUFQSMxQFF5BIjQnq793dAfWThw573dajxzc6eax1sRjtv//AAmskn02hF46yOO7mI/3QVNsFEN8hZJhm+BimgZzSAketaiXqi4hB81qzmoekddWAGUzBxrAkDUCgYEA4y/AqDysa4QOjyla0p1TyILb8EDRSweDjqVXD6K/0EzaulVQMTrm/A1KwNMMKtDQ8lQuARNN5kKto8zTbo80udKjYifJmnkR2Exoh4GQrBdiQ/FPkCy6p5Y3yoMwHa01VU8X3MsQy6LhLzXeasVZUePZiNcUCM9V86B5dnGOWo0CgYEA0Kr2u4gxh6GkaPQ7RgklfL35ri5GBeK6F0vhO8Y6CRPY6CfcCw5VNqp/13EATnesrosVzKnyt1TqJbTBtJznlKi3gq7Df1njJbiEpl0DMuQYd0fk+Zn2XyJ9Jdf13yB1MRjmSLZG9Htl4KyeWpxLuk4HzHaPAT9jgUZXCQJVkhUCgYAUQGN6G7567xClLliMQb4AN7oHVp/Rgl/1zUNPf4B9vvwYdBZr7QY+Hak2OxnwjyCxGVPogKIHDpaP7WhDiLx4fBBYZZeRD43JrDX9Lk2JKaR2zgH7piEVY0yh3sPhQVlpu10zL17V6DUOkky7U9A8foUbr6B3kJPm3b02E7VO2QKBgH960v3CuK+p2u2bt9KTp+lLjowRDQpvd0zgOJvyAGanT26VW2MNwJWDGFMgYBWQG1kO86Rzdyr1n46lnWmgKgKyCFq4NgtJePIEhlW0oU2n+CJ3M7Yhj1iTk21ZQIauJ6p1Ecr+QN7/vD/EdYHZ1pHdNfp9u+QBO+Mwe9+vI2P5AoGAeARBabbvp0SkFHDTRAMb67ngouACu/O+ZIboOUJGrGqV2uMLXxLXsePF/KLhH6gbAmVNmdRwcSP8LZbeXQtmF31EwtvQXZ/MyLqMR4YY6Rz9ti2Md7AzyUegvft6IYA890EbPiMxCIm3nhIb8WpAc6opswnEo14TMwfIsjpdZfI=","pubKey":"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuS6FNPDlGeeUwT+bb+VNiGBJSzk6p99HzvyfadbNmOIgQEYTr1MztzaHZahpBqrdO7qO1TezYfHVx4Aj2krpTdHW9wurBpcolbxsuQniHU7YgbaRD2mFvc+d4Xi7zsNd7uYhnKfr07EINsFeg/cqezOXgJai/MqaU1eGFIyMABGb3KLTi6hkdvdZqVFaxF7uOZyckAXZqfFa1stu8MpUkBPIJe+wD5FDI3yqDFML835VKk9jSvOKCql+dQWDkcr6goib3i/B3vF1BCYAEWBnQEal2OIeUcz77CSI1KI6iSwCiw/fnqdRPzzSbiaffRPmIffEZT3TMg/w+25oqyLXkQIDAQAB","crt":"MIICnTCCAYUCBgGh+JPAsTANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdqZ3JvdXBzMB4XDTI2MTEyMDEwNDgxNVoXDTI3MDExOTEwNDk1NFowEjEQMA4GA1UEAwwHamdyb3VwczCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALkuhTTw5RnnlME/m2/lTYhgSUs5OqffR878n2nWzZjiIEBGE69TM7c2h2WoaQaq3Tu6jtU3s2Hx1ceAI9pK6U3R1vcLqwaXKJW8bLkJ4h1O2IG2kQ9phb3PneF4u87DXe7mIZyn69OxCDbBXoP3Knszl4CWovzKmlNXhhSMjAARm9yi04uoZHb3WalRWsRe7jmcnJAF2anxWtbLbvDKVJATyCXvsA+RQyN8qgxTC/N+VSpPY0rzigqpfnUFg5HK+oKIm94vwd7xdQQmABFgZ0BGpdjiHlHM++wkiNSiOoksAosP356nUT880m4mn30T5iH3xGU90zIP8PtuaKsi15ECAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAK58zoUd9G5VbIXspxJUP0CCDmajBe9dv8rzO4l+VmZ1dSdsp4DKOUnnn5hYCwLmtDLkH/LHLBSrrXolgBU4tJfhjhjyJe3BgmZnD5ruO/3z5G0eP3gp0JzulVsdLgJku4Pl/VT9rWVhdPQdowupIEzaCr0FLN8N22hbAYEiYBupvXZ3baJgU9WJOceBkd2Gts1xaGWB+8zkH68STzpZzcWlbrhlrULyGJnO2yv1J3oEsM+T/5skUYPW266ehWJPQozkRIuCZuk1ulSuoxgoj9qYy/isJfdh6msBndxoywVDu7mevs5hu3tWJeIQek/1aVzhZz4VsXgUNevPnl2pepQ==","alias":"c93c605f-7d73-468b-9789-90f45e1ad8cb","generatedMillis":1795171795174}	0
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
fe955b40-282c-449a-a535-49df3b043722	+
\.


--
-- Data for Name: workflow_state; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.workflow_state (execution_id, resource_id, workflow_id, workflow_provider_id, resource_type, scheduled_step_id, scheduled_step_timestamp) FROM stdin;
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
-- Name: idx_workflow_state_provider; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_workflow_state_provider ON public.workflow_state USING btree (resource_id, workflow_provider_id);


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


