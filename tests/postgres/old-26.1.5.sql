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
    priority integer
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
7d9bbd9f-9858-40d5-8ed2-b1e4181139ca	\N	auth-cookie	46d739eb-6452-427a-9a80-318cfe0eb586	1fd65591-d833-4cdb-8533-628e12f1c628	2	10	f	\N	\N
aa2b7b6a-189e-403f-90cb-3ac33b2e6df5	\N	auth-spnego	46d739eb-6452-427a-9a80-318cfe0eb586	1fd65591-d833-4cdb-8533-628e12f1c628	3	20	f	\N	\N
5927b730-60aa-48ff-b197-1144e1562e06	\N	identity-provider-redirector	46d739eb-6452-427a-9a80-318cfe0eb586	1fd65591-d833-4cdb-8533-628e12f1c628	2	25	f	\N	\N
9acdcf24-d93c-4939-850d-f5dd748bc046	\N	\N	46d739eb-6452-427a-9a80-318cfe0eb586	1fd65591-d833-4cdb-8533-628e12f1c628	2	30	t	a2ca2833-77d1-44b4-a4d3-834a96ec536b	\N
01474525-e774-4314-bb2d-4306cdcd00bd	\N	auth-username-password-form	46d739eb-6452-427a-9a80-318cfe0eb586	a2ca2833-77d1-44b4-a4d3-834a96ec536b	0	10	f	\N	\N
6c5134c9-7e31-4336-a457-3526708289ad	\N	\N	46d739eb-6452-427a-9a80-318cfe0eb586	a2ca2833-77d1-44b4-a4d3-834a96ec536b	1	20	t	80993a68-0d39-4d9c-b4ec-9b0c0b5f953d	\N
67143989-5c50-4099-a6e5-c10a1c6b43a4	\N	conditional-user-configured	46d739eb-6452-427a-9a80-318cfe0eb586	80993a68-0d39-4d9c-b4ec-9b0c0b5f953d	0	10	f	\N	\N
3e36a0ab-9e2d-4b70-9ef5-89ddc5dda4b1	\N	auth-otp-form	46d739eb-6452-427a-9a80-318cfe0eb586	80993a68-0d39-4d9c-b4ec-9b0c0b5f953d	0	20	f	\N	\N
012f12ca-f858-4bf1-adce-ce9a36ffc8ec	\N	direct-grant-validate-username	46d739eb-6452-427a-9a80-318cfe0eb586	82dc911a-ff5e-4514-8021-ef911c6a3cc3	0	10	f	\N	\N
95508540-5fc8-4514-8a96-3269402e3054	\N	direct-grant-validate-password	46d739eb-6452-427a-9a80-318cfe0eb586	82dc911a-ff5e-4514-8021-ef911c6a3cc3	0	20	f	\N	\N
e771144a-e2d1-453a-a040-034d2e212f75	\N	\N	46d739eb-6452-427a-9a80-318cfe0eb586	82dc911a-ff5e-4514-8021-ef911c6a3cc3	1	30	t	d6ed2c24-c226-4f21-a0cb-6152ddd98d59	\N
debd4ad9-e989-4e68-a424-628bbf722097	\N	conditional-user-configured	46d739eb-6452-427a-9a80-318cfe0eb586	d6ed2c24-c226-4f21-a0cb-6152ddd98d59	0	10	f	\N	\N
b2239d1f-dbc2-43b7-b1a8-eb41bc41388e	\N	direct-grant-validate-otp	46d739eb-6452-427a-9a80-318cfe0eb586	d6ed2c24-c226-4f21-a0cb-6152ddd98d59	0	20	f	\N	\N
5dd7f59c-1164-40ae-bf28-203b7b404e5b	\N	registration-page-form	46d739eb-6452-427a-9a80-318cfe0eb586	e4615ad3-c3d1-4485-92f9-a25015bb4e19	0	10	t	c896df69-2d87-4a41-a391-c1154264dda2	\N
63a9d46c-3b43-415d-8470-b329c152c882	\N	registration-user-creation	46d739eb-6452-427a-9a80-318cfe0eb586	c896df69-2d87-4a41-a391-c1154264dda2	0	20	f	\N	\N
b710a7ba-858a-499d-9075-18b97073ad20	\N	registration-password-action	46d739eb-6452-427a-9a80-318cfe0eb586	c896df69-2d87-4a41-a391-c1154264dda2	0	50	f	\N	\N
fa76d773-26f8-472f-bfae-7545ec53ce0f	\N	registration-recaptcha-action	46d739eb-6452-427a-9a80-318cfe0eb586	c896df69-2d87-4a41-a391-c1154264dda2	3	60	f	\N	\N
e407f134-fb99-43b5-b870-e8f7eb54ca42	\N	registration-terms-and-conditions	46d739eb-6452-427a-9a80-318cfe0eb586	c896df69-2d87-4a41-a391-c1154264dda2	3	70	f	\N	\N
f2ba5e78-d81a-43cc-ae98-10018a6d9453	\N	reset-credentials-choose-user	46d739eb-6452-427a-9a80-318cfe0eb586	7aa2d84f-e447-4eff-867a-2cfae84fc031	0	10	f	\N	\N
fb84025c-fbc2-4707-83e0-4363768abdd5	\N	reset-credential-email	46d739eb-6452-427a-9a80-318cfe0eb586	7aa2d84f-e447-4eff-867a-2cfae84fc031	0	20	f	\N	\N
02969a1a-ec27-42f6-ae23-7c2ee0d651d3	\N	reset-password	46d739eb-6452-427a-9a80-318cfe0eb586	7aa2d84f-e447-4eff-867a-2cfae84fc031	0	30	f	\N	\N
dded3b4a-3a58-4403-9eca-adf190b45300	\N	\N	46d739eb-6452-427a-9a80-318cfe0eb586	7aa2d84f-e447-4eff-867a-2cfae84fc031	1	40	t	aede6364-8b06-4009-99f1-b79786675cf3	\N
ed5393ec-9e3c-4f46-9c06-cd5fce29a100	\N	conditional-user-configured	46d739eb-6452-427a-9a80-318cfe0eb586	aede6364-8b06-4009-99f1-b79786675cf3	0	10	f	\N	\N
3344f6bf-a6a7-4503-b267-0b015633cc74	\N	reset-otp	46d739eb-6452-427a-9a80-318cfe0eb586	aede6364-8b06-4009-99f1-b79786675cf3	0	20	f	\N	\N
7eb530fc-cdaa-43c4-b908-2887eed4796d	\N	client-secret	46d739eb-6452-427a-9a80-318cfe0eb586	c56846f4-4f19-4ae0-8b1c-c91a302a3d87	2	10	f	\N	\N
6d77e3c3-4212-470d-8c5b-037a07d7d8f4	\N	client-jwt	46d739eb-6452-427a-9a80-318cfe0eb586	c56846f4-4f19-4ae0-8b1c-c91a302a3d87	2	20	f	\N	\N
413496cf-461f-4b42-965a-e2de001de0c7	\N	client-secret-jwt	46d739eb-6452-427a-9a80-318cfe0eb586	c56846f4-4f19-4ae0-8b1c-c91a302a3d87	2	30	f	\N	\N
8ad8367d-faee-475b-bd1d-d9e43cb2d9d5	\N	client-x509	46d739eb-6452-427a-9a80-318cfe0eb586	c56846f4-4f19-4ae0-8b1c-c91a302a3d87	2	40	f	\N	\N
f30d419b-7f45-4c95-b86f-641240e9aecd	\N	idp-review-profile	46d739eb-6452-427a-9a80-318cfe0eb586	0dd0b27e-cdf7-486e-848a-02dfa91c65d5	0	10	f	\N	61f943c2-35c7-495d-a7d1-a18fc74f72d2
3f976c12-d1e5-4fcb-8f1a-77a8845f7297	\N	\N	46d739eb-6452-427a-9a80-318cfe0eb586	0dd0b27e-cdf7-486e-848a-02dfa91c65d5	0	20	t	1132bc34-1d95-4e2f-b28c-e4eed7b09f8f	\N
9cbc34b7-a1cf-4d79-b9d5-ca346b7edfc1	\N	idp-create-user-if-unique	46d739eb-6452-427a-9a80-318cfe0eb586	1132bc34-1d95-4e2f-b28c-e4eed7b09f8f	2	10	f	\N	0e7e70ce-f481-4f64-8b91-a92ef0939223
9e1e4b52-552f-47a7-904d-9933cd5e447f	\N	\N	46d739eb-6452-427a-9a80-318cfe0eb586	1132bc34-1d95-4e2f-b28c-e4eed7b09f8f	2	20	t	a4975936-8c46-4b8e-9e83-679c07ea1453	\N
5f6dbdcf-2066-447b-8ba2-9a796d24cbc4	\N	idp-confirm-link	46d739eb-6452-427a-9a80-318cfe0eb586	a4975936-8c46-4b8e-9e83-679c07ea1453	0	10	f	\N	\N
9b8199bb-ba57-4a86-a149-6c397c39e89e	\N	\N	46d739eb-6452-427a-9a80-318cfe0eb586	a4975936-8c46-4b8e-9e83-679c07ea1453	0	20	t	2f7a65b4-1c5b-411e-a55c-7d9a97ce8c83	\N
b43d20c2-445e-4e29-a88a-10c2d98a2dad	\N	idp-email-verification	46d739eb-6452-427a-9a80-318cfe0eb586	2f7a65b4-1c5b-411e-a55c-7d9a97ce8c83	2	10	f	\N	\N
70073808-f1d5-484b-9478-ab70992783a4	\N	\N	46d739eb-6452-427a-9a80-318cfe0eb586	2f7a65b4-1c5b-411e-a55c-7d9a97ce8c83	2	20	t	8ae17ba9-e254-4beb-99c4-a9745ea9b394	\N
930ef487-8f2e-4ab6-8e39-78c8a7288d79	\N	idp-username-password-form	46d739eb-6452-427a-9a80-318cfe0eb586	8ae17ba9-e254-4beb-99c4-a9745ea9b394	0	10	f	\N	\N
a1f523f3-7b16-45dc-b541-2ae70c0c4386	\N	\N	46d739eb-6452-427a-9a80-318cfe0eb586	8ae17ba9-e254-4beb-99c4-a9745ea9b394	1	20	t	40f75ba1-e9ea-4259-814c-f23a71bd719b	\N
599845cd-cd17-49c6-b6b1-1ace0fdcad27	\N	conditional-user-configured	46d739eb-6452-427a-9a80-318cfe0eb586	40f75ba1-e9ea-4259-814c-f23a71bd719b	0	10	f	\N	\N
53c9aef4-a7d9-4665-ae07-647c7a4a32d5	\N	auth-otp-form	46d739eb-6452-427a-9a80-318cfe0eb586	40f75ba1-e9ea-4259-814c-f23a71bd719b	0	20	f	\N	\N
c273f76f-71cb-47d1-af89-370c06e2847e	\N	http-basic-authenticator	46d739eb-6452-427a-9a80-318cfe0eb586	71c9747f-08e6-475a-9193-732bcb4af83f	0	10	f	\N	\N
7c7fbfa3-35b9-4a5c-8dc3-7f50188ee2f9	\N	docker-http-basic-authenticator	46d739eb-6452-427a-9a80-318cfe0eb586	ba512456-3d2a-4ec3-bafd-baad4e94a1e4	0	10	f	\N	\N
\.


--
-- Data for Name: authentication_flow; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_flow (id, alias, description, realm_id, provider_id, top_level, built_in) FROM stdin;
1fd65591-d833-4cdb-8533-628e12f1c628	browser	Browser based authentication	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	t	t
a2ca2833-77d1-44b4-a4d3-834a96ec536b	forms	Username, password, otp and other auth forms.	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	f	t
80993a68-0d39-4d9c-b4ec-9b0c0b5f953d	Browser - Conditional OTP	Flow to determine if the OTP is required for the authentication	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	f	t
82dc911a-ff5e-4514-8021-ef911c6a3cc3	direct grant	OpenID Connect Resource Owner Grant	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	t	t
d6ed2c24-c226-4f21-a0cb-6152ddd98d59	Direct Grant - Conditional OTP	Flow to determine if the OTP is required for the authentication	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	f	t
e4615ad3-c3d1-4485-92f9-a25015bb4e19	registration	Registration flow	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	t	t
c896df69-2d87-4a41-a391-c1154264dda2	registration form	Registration form	46d739eb-6452-427a-9a80-318cfe0eb586	form-flow	f	t
7aa2d84f-e447-4eff-867a-2cfae84fc031	reset credentials	Reset credentials for a user if they forgot their password or something	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	t	t
aede6364-8b06-4009-99f1-b79786675cf3	Reset - Conditional OTP	Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	f	t
c56846f4-4f19-4ae0-8b1c-c91a302a3d87	clients	Base authentication for clients	46d739eb-6452-427a-9a80-318cfe0eb586	client-flow	t	t
0dd0b27e-cdf7-486e-848a-02dfa91c65d5	first broker login	Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	t	t
1132bc34-1d95-4e2f-b28c-e4eed7b09f8f	User creation or linking	Flow for the existing/non-existing user alternatives	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	f	t
a4975936-8c46-4b8e-9e83-679c07ea1453	Handle Existing Account	Handle what to do if there is existing account with same email/username like authenticated identity provider	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	f	t
2f7a65b4-1c5b-411e-a55c-7d9a97ce8c83	Account verification options	Method with which to verity the existing account	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	f	t
8ae17ba9-e254-4beb-99c4-a9745ea9b394	Verify Existing Account by Re-authentication	Reauthentication of existing account	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	f	t
40f75ba1-e9ea-4259-814c-f23a71bd719b	First broker login - Conditional OTP	Flow to determine if the OTP is required for the authentication	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	f	t
71c9747f-08e6-475a-9193-732bcb4af83f	saml ecp	SAML ECP Profile Authentication Flow	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	t	t
ba512456-3d2a-4ec3-bafd-baad4e94a1e4	docker auth	Used by Docker clients to authenticate against the IDP	46d739eb-6452-427a-9a80-318cfe0eb586	basic-flow	t	t
\.


--
-- Data for Name: authenticator_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config (id, alias, realm_id) FROM stdin;
61f943c2-35c7-495d-a7d1-a18fc74f72d2	review profile config	46d739eb-6452-427a-9a80-318cfe0eb586
0e7e70ce-f481-4f64-8b91-a92ef0939223	create unique user config	46d739eb-6452-427a-9a80-318cfe0eb586
\.


--
-- Data for Name: authenticator_config_entry; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config_entry (authenticator_id, value, name) FROM stdin;
0e7e70ce-f481-4f64-8b91-a92ef0939223	false	require.password.update.after.registration
61f943c2-35c7-495d-a7d1-a18fc74f72d2	missing	update.profile.on.first.login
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
d3cfbd72-eaad-442a-ac61-f5415c69c864	t	f	master-realm	0	f	\N	\N	t	\N	f	46d739eb-6452-427a-9a80-318cfe0eb586	\N	0	f	f	master Realm	f	client-secret	\N	\N	\N	t	f	f	f
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	t	f	account	0	t	\N	/realms/master/account/	f	\N	f	46d739eb-6452-427a-9a80-318cfe0eb586	openid-connect	0	f	f	${client_account}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	t	f	account-console	0	t	\N	/realms/master/account/	f	\N	f	46d739eb-6452-427a-9a80-318cfe0eb586	openid-connect	0	f	f	${client_account-console}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
97a124ee-6df2-4b99-bb49-5fc549789a55	t	f	broker	0	f	\N	\N	t	\N	f	46d739eb-6452-427a-9a80-318cfe0eb586	openid-connect	0	f	f	${client_broker}	f	client-secret	\N	\N	\N	t	f	f	f
e0617e93-1070-4068-a9c8-1890157e175b	t	t	security-admin-console	0	t	\N	/admin/master/console/	f	\N	f	46d739eb-6452-427a-9a80-318cfe0eb586	openid-connect	0	f	f	${client_security-admin-console}	f	client-secret	${authAdminUrl}	\N	\N	t	f	f	f
0db83bc1-f5d3-4267-bbe8-c21257cbf025	t	t	admin-cli	0	t	\N	\N	f	\N	f	46d739eb-6452-427a-9a80-318cfe0eb586	openid-connect	0	f	f	${client_admin-cli}	f	client-secret	\N	\N	\N	f	f	t	f
\.


--
-- Data for Name: client_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_attributes (client_id, name, value) FROM stdin;
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	post.logout.redirect.uris	+
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	post.logout.redirect.uris	+
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	pkce.code.challenge.method	S256
e0617e93-1070-4068-a9c8-1890157e175b	post.logout.redirect.uris	+
e0617e93-1070-4068-a9c8-1890157e175b	pkce.code.challenge.method	S256
e0617e93-1070-4068-a9c8-1890157e175b	client.use.lightweight.access.token.enabled	true
0db83bc1-f5d3-4267-bbe8-c21257cbf025	client.use.lightweight.access.token.enabled	true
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
493a94d5-a2bd-486f-a7b8-2459dd8e6010	offline_access	46d739eb-6452-427a-9a80-318cfe0eb586	OpenID Connect built-in scope: offline_access	openid-connect
2a8ea84a-70ba-49a7-89c8-98956da8abe2	role_list	46d739eb-6452-427a-9a80-318cfe0eb586	SAML role list	saml
a21c573e-a043-4d38-9ec9-e74aedfbdc8d	saml_organization	46d739eb-6452-427a-9a80-318cfe0eb586	Organization Membership	saml
4a20739b-5246-4483-a71d-efc69b90d8d7	profile	46d739eb-6452-427a-9a80-318cfe0eb586	OpenID Connect built-in scope: profile	openid-connect
24c892cf-546b-4800-bed4-ef2e4547132c	email	46d739eb-6452-427a-9a80-318cfe0eb586	OpenID Connect built-in scope: email	openid-connect
94e67701-3c12-4e8f-82ea-1b77ffe5ed16	address	46d739eb-6452-427a-9a80-318cfe0eb586	OpenID Connect built-in scope: address	openid-connect
dc77b012-8651-4c42-9481-e517b9811c83	phone	46d739eb-6452-427a-9a80-318cfe0eb586	OpenID Connect built-in scope: phone	openid-connect
453ed3d7-02db-416e-98ee-80990f51e9ae	roles	46d739eb-6452-427a-9a80-318cfe0eb586	OpenID Connect scope for add user roles to the access token	openid-connect
6195f31d-d5be-42d7-84d3-f0f4613a8184	web-origins	46d739eb-6452-427a-9a80-318cfe0eb586	OpenID Connect scope for add allowed web origins to the access token	openid-connect
90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	microprofile-jwt	46d739eb-6452-427a-9a80-318cfe0eb586	Microprofile - JWT built-in scope	openid-connect
af41ff08-575d-4c80-826c-d9f692c9a89e	acr	46d739eb-6452-427a-9a80-318cfe0eb586	OpenID Connect scope for add acr (authentication context class reference) to the token	openid-connect
43b0328c-4c9b-4d83-9221-3fab3172cdfc	basic	46d739eb-6452-427a-9a80-318cfe0eb586	OpenID Connect scope for add all basic claims to the token	openid-connect
c11bf46a-c460-49dd-a53c-2b5dbad0e5aa	service_account	46d739eb-6452-427a-9a80-318cfe0eb586	Specific scope for a client enabled for service accounts	openid-connect
6409ef45-7c06-47f9-9b9a-6e180315fa2c	organization	46d739eb-6452-427a-9a80-318cfe0eb586	Additional claims about the organization a subject belongs to	openid-connect
\.


--
-- Data for Name: client_scope_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_attributes (scope_id, value, name) FROM stdin;
493a94d5-a2bd-486f-a7b8-2459dd8e6010	true	display.on.consent.screen
493a94d5-a2bd-486f-a7b8-2459dd8e6010	${offlineAccessScopeConsentText}	consent.screen.text
2a8ea84a-70ba-49a7-89c8-98956da8abe2	true	display.on.consent.screen
2a8ea84a-70ba-49a7-89c8-98956da8abe2	${samlRoleListScopeConsentText}	consent.screen.text
a21c573e-a043-4d38-9ec9-e74aedfbdc8d	false	display.on.consent.screen
4a20739b-5246-4483-a71d-efc69b90d8d7	true	display.on.consent.screen
4a20739b-5246-4483-a71d-efc69b90d8d7	${profileScopeConsentText}	consent.screen.text
4a20739b-5246-4483-a71d-efc69b90d8d7	true	include.in.token.scope
24c892cf-546b-4800-bed4-ef2e4547132c	true	display.on.consent.screen
24c892cf-546b-4800-bed4-ef2e4547132c	${emailScopeConsentText}	consent.screen.text
24c892cf-546b-4800-bed4-ef2e4547132c	true	include.in.token.scope
94e67701-3c12-4e8f-82ea-1b77ffe5ed16	true	display.on.consent.screen
94e67701-3c12-4e8f-82ea-1b77ffe5ed16	${addressScopeConsentText}	consent.screen.text
94e67701-3c12-4e8f-82ea-1b77ffe5ed16	true	include.in.token.scope
dc77b012-8651-4c42-9481-e517b9811c83	true	display.on.consent.screen
dc77b012-8651-4c42-9481-e517b9811c83	${phoneScopeConsentText}	consent.screen.text
dc77b012-8651-4c42-9481-e517b9811c83	true	include.in.token.scope
453ed3d7-02db-416e-98ee-80990f51e9ae	true	display.on.consent.screen
453ed3d7-02db-416e-98ee-80990f51e9ae	${rolesScopeConsentText}	consent.screen.text
453ed3d7-02db-416e-98ee-80990f51e9ae	false	include.in.token.scope
6195f31d-d5be-42d7-84d3-f0f4613a8184	false	display.on.consent.screen
6195f31d-d5be-42d7-84d3-f0f4613a8184		consent.screen.text
6195f31d-d5be-42d7-84d3-f0f4613a8184	false	include.in.token.scope
90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	false	display.on.consent.screen
90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	true	include.in.token.scope
af41ff08-575d-4c80-826c-d9f692c9a89e	false	display.on.consent.screen
af41ff08-575d-4c80-826c-d9f692c9a89e	false	include.in.token.scope
43b0328c-4c9b-4d83-9221-3fab3172cdfc	false	display.on.consent.screen
43b0328c-4c9b-4d83-9221-3fab3172cdfc	false	include.in.token.scope
c11bf46a-c460-49dd-a53c-2b5dbad0e5aa	false	display.on.consent.screen
c11bf46a-c460-49dd-a53c-2b5dbad0e5aa	false	include.in.token.scope
6409ef45-7c06-47f9-9b9a-6e180315fa2c	true	display.on.consent.screen
6409ef45-7c06-47f9-9b9a-6e180315fa2c	${organizationScopeConsentText}	consent.screen.text
6409ef45-7c06-47f9-9b9a-6e180315fa2c	true	include.in.token.scope
\.


--
-- Data for Name: client_scope_client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_client (client_id, scope_id, default_scope) FROM stdin;
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	453ed3d7-02db-416e-98ee-80990f51e9ae	t
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	af41ff08-575d-4c80-826c-d9f692c9a89e	t
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	4a20739b-5246-4483-a71d-efc69b90d8d7	t
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	24c892cf-546b-4800-bed4-ef2e4547132c	t
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	6195f31d-d5be-42d7-84d3-f0f4613a8184	t
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	43b0328c-4c9b-4d83-9221-3fab3172cdfc	t
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	f
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	6409ef45-7c06-47f9-9b9a-6e180315fa2c	f
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	493a94d5-a2bd-486f-a7b8-2459dd8e6010	f
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	94e67701-3c12-4e8f-82ea-1b77ffe5ed16	f
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	dc77b012-8651-4c42-9481-e517b9811c83	f
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	453ed3d7-02db-416e-98ee-80990f51e9ae	t
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	af41ff08-575d-4c80-826c-d9f692c9a89e	t
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	4a20739b-5246-4483-a71d-efc69b90d8d7	t
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	24c892cf-546b-4800-bed4-ef2e4547132c	t
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	6195f31d-d5be-42d7-84d3-f0f4613a8184	t
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	43b0328c-4c9b-4d83-9221-3fab3172cdfc	t
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	f
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	6409ef45-7c06-47f9-9b9a-6e180315fa2c	f
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	493a94d5-a2bd-486f-a7b8-2459dd8e6010	f
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	94e67701-3c12-4e8f-82ea-1b77ffe5ed16	f
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	dc77b012-8651-4c42-9481-e517b9811c83	f
0db83bc1-f5d3-4267-bbe8-c21257cbf025	453ed3d7-02db-416e-98ee-80990f51e9ae	t
0db83bc1-f5d3-4267-bbe8-c21257cbf025	af41ff08-575d-4c80-826c-d9f692c9a89e	t
0db83bc1-f5d3-4267-bbe8-c21257cbf025	4a20739b-5246-4483-a71d-efc69b90d8d7	t
0db83bc1-f5d3-4267-bbe8-c21257cbf025	24c892cf-546b-4800-bed4-ef2e4547132c	t
0db83bc1-f5d3-4267-bbe8-c21257cbf025	6195f31d-d5be-42d7-84d3-f0f4613a8184	t
0db83bc1-f5d3-4267-bbe8-c21257cbf025	43b0328c-4c9b-4d83-9221-3fab3172cdfc	t
0db83bc1-f5d3-4267-bbe8-c21257cbf025	90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	f
0db83bc1-f5d3-4267-bbe8-c21257cbf025	6409ef45-7c06-47f9-9b9a-6e180315fa2c	f
0db83bc1-f5d3-4267-bbe8-c21257cbf025	493a94d5-a2bd-486f-a7b8-2459dd8e6010	f
0db83bc1-f5d3-4267-bbe8-c21257cbf025	94e67701-3c12-4e8f-82ea-1b77ffe5ed16	f
0db83bc1-f5d3-4267-bbe8-c21257cbf025	dc77b012-8651-4c42-9481-e517b9811c83	f
97a124ee-6df2-4b99-bb49-5fc549789a55	453ed3d7-02db-416e-98ee-80990f51e9ae	t
97a124ee-6df2-4b99-bb49-5fc549789a55	af41ff08-575d-4c80-826c-d9f692c9a89e	t
97a124ee-6df2-4b99-bb49-5fc549789a55	4a20739b-5246-4483-a71d-efc69b90d8d7	t
97a124ee-6df2-4b99-bb49-5fc549789a55	24c892cf-546b-4800-bed4-ef2e4547132c	t
97a124ee-6df2-4b99-bb49-5fc549789a55	6195f31d-d5be-42d7-84d3-f0f4613a8184	t
97a124ee-6df2-4b99-bb49-5fc549789a55	43b0328c-4c9b-4d83-9221-3fab3172cdfc	t
97a124ee-6df2-4b99-bb49-5fc549789a55	90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	f
97a124ee-6df2-4b99-bb49-5fc549789a55	6409ef45-7c06-47f9-9b9a-6e180315fa2c	f
97a124ee-6df2-4b99-bb49-5fc549789a55	493a94d5-a2bd-486f-a7b8-2459dd8e6010	f
97a124ee-6df2-4b99-bb49-5fc549789a55	94e67701-3c12-4e8f-82ea-1b77ffe5ed16	f
97a124ee-6df2-4b99-bb49-5fc549789a55	dc77b012-8651-4c42-9481-e517b9811c83	f
d3cfbd72-eaad-442a-ac61-f5415c69c864	453ed3d7-02db-416e-98ee-80990f51e9ae	t
d3cfbd72-eaad-442a-ac61-f5415c69c864	af41ff08-575d-4c80-826c-d9f692c9a89e	t
d3cfbd72-eaad-442a-ac61-f5415c69c864	4a20739b-5246-4483-a71d-efc69b90d8d7	t
d3cfbd72-eaad-442a-ac61-f5415c69c864	24c892cf-546b-4800-bed4-ef2e4547132c	t
d3cfbd72-eaad-442a-ac61-f5415c69c864	6195f31d-d5be-42d7-84d3-f0f4613a8184	t
d3cfbd72-eaad-442a-ac61-f5415c69c864	43b0328c-4c9b-4d83-9221-3fab3172cdfc	t
d3cfbd72-eaad-442a-ac61-f5415c69c864	90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	f
d3cfbd72-eaad-442a-ac61-f5415c69c864	6409ef45-7c06-47f9-9b9a-6e180315fa2c	f
d3cfbd72-eaad-442a-ac61-f5415c69c864	493a94d5-a2bd-486f-a7b8-2459dd8e6010	f
d3cfbd72-eaad-442a-ac61-f5415c69c864	94e67701-3c12-4e8f-82ea-1b77ffe5ed16	f
d3cfbd72-eaad-442a-ac61-f5415c69c864	dc77b012-8651-4c42-9481-e517b9811c83	f
e0617e93-1070-4068-a9c8-1890157e175b	453ed3d7-02db-416e-98ee-80990f51e9ae	t
e0617e93-1070-4068-a9c8-1890157e175b	af41ff08-575d-4c80-826c-d9f692c9a89e	t
e0617e93-1070-4068-a9c8-1890157e175b	4a20739b-5246-4483-a71d-efc69b90d8d7	t
e0617e93-1070-4068-a9c8-1890157e175b	24c892cf-546b-4800-bed4-ef2e4547132c	t
e0617e93-1070-4068-a9c8-1890157e175b	6195f31d-d5be-42d7-84d3-f0f4613a8184	t
e0617e93-1070-4068-a9c8-1890157e175b	43b0328c-4c9b-4d83-9221-3fab3172cdfc	t
e0617e93-1070-4068-a9c8-1890157e175b	90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	f
e0617e93-1070-4068-a9c8-1890157e175b	6409ef45-7c06-47f9-9b9a-6e180315fa2c	f
e0617e93-1070-4068-a9c8-1890157e175b	493a94d5-a2bd-486f-a7b8-2459dd8e6010	f
e0617e93-1070-4068-a9c8-1890157e175b	94e67701-3c12-4e8f-82ea-1b77ffe5ed16	f
e0617e93-1070-4068-a9c8-1890157e175b	dc77b012-8651-4c42-9481-e517b9811c83	f
\.


--
-- Data for Name: client_scope_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_role_mapping (scope_id, role_id) FROM stdin;
493a94d5-a2bd-486f-a7b8-2459dd8e6010	4f690efa-01c3-428b-b404-1347cfc13086
\.


--
-- Data for Name: component; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component (id, name, parent_id, provider_id, provider_type, realm_id, sub_type) FROM stdin;
ca44c8e9-de62-4cec-8bfa-9876f830e09b	Trusted Hosts	46d739eb-6452-427a-9a80-318cfe0eb586	trusted-hosts	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	anonymous
96dfa8f1-6a76-4cf1-8f3b-2d15856a4c00	Consent Required	46d739eb-6452-427a-9a80-318cfe0eb586	consent-required	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	anonymous
ba504357-5539-4d92-94ce-ebf3013f1e1d	Full Scope Disabled	46d739eb-6452-427a-9a80-318cfe0eb586	scope	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	anonymous
5b9c3b57-d483-462d-b8d9-b87f71a67e82	Max Clients Limit	46d739eb-6452-427a-9a80-318cfe0eb586	max-clients	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	anonymous
a311ba2b-2c50-4994-870e-336d233a9227	Allowed Protocol Mapper Types	46d739eb-6452-427a-9a80-318cfe0eb586	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	anonymous
4f3c3cd6-13f4-45d6-a534-512e07c5e4a3	Allowed Client Scopes	46d739eb-6452-427a-9a80-318cfe0eb586	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	anonymous
14cf97ed-0fee-4f94-a495-4c6b1ac9b842	Allowed Protocol Mapper Types	46d739eb-6452-427a-9a80-318cfe0eb586	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	authenticated
8800b2cd-db91-461a-a578-8ee3d93de73d	Allowed Client Scopes	46d739eb-6452-427a-9a80-318cfe0eb586	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	authenticated
04d98209-1125-4772-bcc5-227d59ed16a2	rsa-generated	46d739eb-6452-427a-9a80-318cfe0eb586	rsa-generated	org.keycloak.keys.KeyProvider	46d739eb-6452-427a-9a80-318cfe0eb586	\N
dd6b630b-e2cf-45d4-b1dc-3ad19bce43c4	rsa-enc-generated	46d739eb-6452-427a-9a80-318cfe0eb586	rsa-enc-generated	org.keycloak.keys.KeyProvider	46d739eb-6452-427a-9a80-318cfe0eb586	\N
640eebc9-df3e-4485-8d42-ad6e015adced	hmac-generated-hs512	46d739eb-6452-427a-9a80-318cfe0eb586	hmac-generated	org.keycloak.keys.KeyProvider	46d739eb-6452-427a-9a80-318cfe0eb586	\N
654ea5bf-15ad-4caa-b10f-4fac147e2888	aes-generated	46d739eb-6452-427a-9a80-318cfe0eb586	aes-generated	org.keycloak.keys.KeyProvider	46d739eb-6452-427a-9a80-318cfe0eb586	\N
aa85b321-8050-4a1d-95fa-4522d56cdf41	\N	46d739eb-6452-427a-9a80-318cfe0eb586	declarative-user-profile	org.keycloak.userprofile.UserProfileProvider	46d739eb-6452-427a-9a80-318cfe0eb586	\N
\.


--
-- Data for Name: component_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component_config (id, component_id, name, value) FROM stdin;
b759496a-ec55-4263-97c7-c96e27d89224	8800b2cd-db91-461a-a578-8ee3d93de73d	allow-default-scopes	true
ba3ff863-9d27-4f1f-ac11-41fe9ae753dd	5b9c3b57-d483-462d-b8d9-b87f71a67e82	max-clients	200
89ec8716-5b24-477b-81f6-b87867595a61	a311ba2b-2c50-4994-870e-336d233a9227	allowed-protocol-mapper-types	oidc-address-mapper
7e05c6a3-c882-41c3-acda-5a944a411b7b	a311ba2b-2c50-4994-870e-336d233a9227	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
9b7aec38-5457-4d32-941e-0510303ab87a	a311ba2b-2c50-4994-870e-336d233a9227	allowed-protocol-mapper-types	saml-role-list-mapper
cde4f6cb-7a3e-485c-b5f2-2dbe6a421d22	a311ba2b-2c50-4994-870e-336d233a9227	allowed-protocol-mapper-types	oidc-full-name-mapper
88522039-dc45-41ad-95d8-eff9cbc0275e	a311ba2b-2c50-4994-870e-336d233a9227	allowed-protocol-mapper-types	saml-user-property-mapper
a5cd22db-9946-497a-819e-16064eaa302e	a311ba2b-2c50-4994-870e-336d233a9227	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
abf83dbf-f007-4f5b-ba09-42604c203339	a311ba2b-2c50-4994-870e-336d233a9227	allowed-protocol-mapper-types	saml-user-attribute-mapper
d446f09c-538d-4bac-9a1c-1965fada46fb	a311ba2b-2c50-4994-870e-336d233a9227	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
b61ecf6d-49a0-4cb7-a05a-59ce4e62a06d	ca44c8e9-de62-4cec-8bfa-9876f830e09b	client-uris-must-match	true
2a86dda4-487f-40b9-8e6a-10bbbf5525c2	ca44c8e9-de62-4cec-8bfa-9876f830e09b	host-sending-registration-request-must-match	true
eb4da42a-f7e2-4759-9641-e086f79e3634	4f3c3cd6-13f4-45d6-a534-512e07c5e4a3	allow-default-scopes	true
c7f7151d-408b-45cb-98fa-eab5620f18d9	14cf97ed-0fee-4f94-a495-4c6b1ac9b842	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
72059d23-9151-47a1-aafb-2dfb746ac2bb	14cf97ed-0fee-4f94-a495-4c6b1ac9b842	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
f3aa337f-5ec4-4697-a5d5-275b1b19737b	14cf97ed-0fee-4f94-a495-4c6b1ac9b842	allowed-protocol-mapper-types	oidc-address-mapper
4fb8ad69-ea5b-473e-9698-1f12502ee053	14cf97ed-0fee-4f94-a495-4c6b1ac9b842	allowed-protocol-mapper-types	saml-user-property-mapper
eb72b1e7-5d56-46b6-b307-0ef3966dcf6e	14cf97ed-0fee-4f94-a495-4c6b1ac9b842	allowed-protocol-mapper-types	saml-role-list-mapper
8b863de7-299d-4496-9494-f8ca00b25e66	14cf97ed-0fee-4f94-a495-4c6b1ac9b842	allowed-protocol-mapper-types	saml-user-attribute-mapper
d841e717-ba8d-446b-8f7c-a832fd4a6bde	14cf97ed-0fee-4f94-a495-4c6b1ac9b842	allowed-protocol-mapper-types	oidc-full-name-mapper
2a51ec10-0c7e-4ab1-bcd8-8fb548505d6e	14cf97ed-0fee-4f94-a495-4c6b1ac9b842	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
1bcef545-71be-4abc-a86f-7a15e5280bb5	aa85b321-8050-4a1d-95fa-4522d56cdf41	kc.user.profile.config	{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}]}
4011937a-7c11-4101-9780-ff3c3af05da1	dd6b630b-e2cf-45d4-b1dc-3ad19bce43c4	certificate	MIICmzCCAYMCBgGh+JI4DjANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0NjM0WhcNMzYxMTIwMTA0ODE0WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC+vU/Zc3mUiUC5WmAYBdL05Dq9GyOv3ffrf7myol20l/lCoqkax7NAslRPi8rDpTfUavWBm4IaZrvyj557U4iwhUhFeQbY2OGLZCxPKsM77xWEFQ3JspVgzuAwZAPHGm/dBV29Owf9YtGsYv90B1zYcjnEiFW/+4o5l0sw2eqSUpis0L0uopfBwKvSqsY5I1me6bVvStVladth81L9OMTzvVdUEHkhaV7uyN0lkhBAuvPi0IlJtmXZpdi8QLpxbHBsUcbDxmIobTPlPCfDT5uLXyfyEvNkH1Eu6DgAM8XIJ0kS16o5iP2a8PXDxsJej6F+EbDsPQxpVdPrlltplXOZAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAEXKFz0Kk3mM8EofuVuKUZYNQts1wAG4F+v5EHbeLbFr1w5M437ybWpVmgjhSXIUVVpWZXKnr2H/0zeB8DES6OhGVyK0B2P61nD680SDo1lkY9ocrGrnBKGqv0g5DLRyCX77Ic13p1dW/JQ1u+UsDlmm9Bu9QC8MKIjhD9EIB5w3KOV1CbjCxvYe1NdkKGNLF9E/KPQ19MhCsNtgkBtK/QOSSy3Q5IvpD4xKM0QHbs+gAXe842BqlZUFGmS05YkiN3p+5kWlmkmqzy4GiFE5mTtw2nqagW1ccy+pBWI7B8ywpWX9RQfnZprBVMD5a4Yu3M95ahPE80usDwMpF9QXdjY=
e8c112a5-6a1e-4f04-93a1-a8e90926e6a9	dd6b630b-e2cf-45d4-b1dc-3ad19bce43c4	algorithm	RSA-OAEP
b05b80cf-cb47-448e-b2c0-128cefbb1150	dd6b630b-e2cf-45d4-b1dc-3ad19bce43c4	privateKey	MIIEogIBAAKCAQEAvr1P2XN5lIlAuVpgGAXS9OQ6vRsjr93363+5sqJdtJf5QqKpGsezQLJUT4vKw6U31Gr1gZuCGma78o+ee1OIsIVIRXkG2Njhi2QsTyrDO+8VhBUNybKVYM7gMGQDxxpv3QVdvTsH/WLRrGL/dAdc2HI5xIhVv/uKOZdLMNnqklKYrNC9LqKXwcCr0qrGOSNZnum1b0rVZWnbYfNS/TjE871XVBB5IWle7sjdJZIQQLrz4tCJSbZl2aXYvEC6cWxwbFHGw8ZiKG0z5Twnw0+bi18n8hLzZB9RLug4ADPFyCdJEteqOYj9mvD1w8bCXo+hfhGw7D0MaVXT65ZbaZVzmQIDAQABAoIBAE4va7vHCd9JI67WzO0L9h1MMIezyD0ez7FI+eWviJmucg5OfuLrWR77+nNg6gyofOolrd0i0YHg+snC9UO4Sh+Rgr53jcb1n/5zYXZSIRVAO6GYv74d5f14z40GckX7ID+JI5OdzvieuTPgoLX/Dp/qsqNM/1li0pYo3jl4Gh8/5gBF0hwTU8VTPRp+Jg3/FRIRC+zkGHPp7G44wXc5Ov4YjqKFuqhQDkQ5o/DFoGtNBzYiGnvClgeSjwkzVJSdDkL0z7iYg46q/+fKnLioLtKT4FUpivF3ijMIHNEafKV2d6e8pYj21mmsGtc9FAJw4k7hRTLWNynbvGayGK+zyMECgYEA9g7BrD1R3wj7UTy2eBcSnP9f5Tm6FHhcgAFvygV8CLBmYToYmtW4jsC4BIHXqVCk1zDbKe7Ygl+dVyB5AdRcPRoYI1Akzj/ZcGbEhloyiyUnDnfsCEykka/wodihBxcIzLYowwlnzTKi4p5pDFpLiUsxHq/4OnIEvPffgGeD4DcCgYEAxnJW2485ZRW2PGsApnNvsoyS1ApqbqrbV8rjv2Z7dNYi2N+utXOwSwgGZn3S8E5WlWwwrZfiJAcj42IfkOUqtAHX4OwoZkBDHqU/U1BdyxMYqaEXNnXV96hD0ucpGnr2Qr6ueL65qq9VMqz9i/Bl5eKknGlxtDu/uXazqNPnQq8CgYACdoNZxgNbyCs71O++o/x7tdKv6LQEIHBMl7cWvpdPPvTHZF16r0j5pNQyt1oBR91eig6njMx+AZcBmEGd0xJZSjmToOm9ZsY2adDtx1laKzUI4Apsytea3bf65sA14fUkl24xBZcUZr1ap1tF1GGNLkN/myNQ8nM5sQF7t42KYQKBgEh6ej62kL/arjRi4Fnqz2Dm9rl7FGRXAsWN1KCTTYPesduD1stu9XRx+eR1EBW0husMGLtOPcnq0bC6pczF5lLYWYBMwHSYA+utbvN+5sLEtr09mLzLTNqnGh5tTxXc0xSNkCuJfUZZw0Q+6lux8YWEwZpe6KhrKhsSv4tp2Y0BAoGAaojAMLc4HbH6KJodSe+Kk6Q49bkIecSeLEWORJrjSe4ZmhJdf0RTBQZuh5qrxv07R45m8OiEyOl+5GeKOdLLV3TwVlvCXW4w7r1k7/1GQydbldO6SL96b6hgOXDr++rMreKvPnsAJ7R+sUHRPIH3acjJUcudW/eijA2pPy633/Y=
a475bd08-c64c-49ae-9945-096b9061d9f0	dd6b630b-e2cf-45d4-b1dc-3ad19bce43c4	keyUse	ENC
a7a47f6b-0d25-4386-a901-a32b5d41ae41	dd6b630b-e2cf-45d4-b1dc-3ad19bce43c4	priority	100
cb2dcdfb-dd8f-4cae-a08c-4d9ef59af9ff	04d98209-1125-4772-bcc5-227d59ed16a2	privateKey	MIIEogIBAAKCAQEAkZA/BSPJImJjOknm3MymWNIjWRyH3+8xuW50/zmZjXNDV4K8Nv0YGAjorcHL6rxaEaZWQvFT81Ygrrw+xKz2mNbnid7eGI4bgCPjD+tpK0EGu/U3YsKpbHWxR+2s74C2b9236WqhQePsIzBU+X9gw1wZ9xn2dnGkmf3zovVaF5vPsrIE8f+k8njwjk0oZmJqrOtpJuc7/GxP0kD7fCQoGNfmUafLTEMr9/hN49QfcmaR3YWvY4UYU4r+NoyPis87jfQXIctN9HZiny8VXWvnfq8X5jrwvBWPUgKriSvMFwQBDaKILae63KMYc7ifgow2jfzVtbZYEPLClyBZQZ/MawIDAQABAoIBAAGlnajrujta3J+MtYF7CUjI++Bmu7zTYn8kGkvG9Y9Npg3n60Q+AddHxoYswqdhwS0g8inovBftOgpwE8+620FocQ80x9OETBhbj5afBb4ZCr/2qs1BwZP6Eurq7AF7tdS3L/0CmVd7AjF1uwhlog0jziFnGExHxeJ+JpMJ7p6Evuj0FiTNkMIC1lwKsdLZ+ZL8CM/QIyAJEal7ckP+W7fKol7TqtDcJnUIwGjCzH5tLv8L0FDL4YYDrWZjUu7IgytzO/0OEedawTPbcdZYCHCRJB/jbfUl8h9l92FPqpmrRpCnObsEUNRM5m5l6L/iZfgzttDth42UviOHtnHnf/ECgYEAzU6VS/qJ+43qVJC1q1YDozwIVa2RIcuzHYJ+UVbej5hn8n218z6bD9YulpprWTgKrYs8R116y7oXjW0WQIApe+AeuCFhUMpkuAuf24fzKiA3J6pAkgw6+OmWuUqRX4ZjtA1zkY9PYAskNOluC5kXEVFqOmwkPJi5EoQo2TYgzBECgYEAtYFJZfkdFcYOZSNgpA+ToJ1i4zEykDR0QHLwJszYmPfFWE7W3ZFhOZY8h6NyWm7ynlRsfx33i6SaI0Gz/0CyigGWuujqx61hZgGkZDMUAKhSwiI9Dje91q1wrv+Uaa/p7hUkpWbqys+EgWMpNedVx0uHCNqgnT53lWVb+bQq/LsCgYA96UumTNgdTq9ybu0JzPdt2yWcSKnyag4KgRZ8iti0rr3x5yzePGvgO7Ny4QAsOHUn3kwALVVhaC3ADTxfmQZpf61j01UYWuBCi+bZ+cY/VtWrFXFBWYTTGQXFvJHYH5ujaUcHhxLloJZ7ikUQJEtLgqSpF4FZ8KgmyEnVLrh3MQKBgFGPI/U/iJNFKSjHSeDO4w50SoA+ljL4bxiazVESEW5DQBlba++qKR8gZFiq2HLMkhcVZp+ETr0gHOck2gYkA1ZCOoIIsZ9CSJb2u/EOhrl46Z80lWzzHUn/K7hnPkBzfNGwDISKh4zUzPz7GwSOzBu+05Hl8/BUppWqMzc0f3CLAoGAT5W55YGyXINHoEiCjfpZTzJqnHG7k79R4+HrLrXj1bcZ2FzHh9IM+x5Red4ieRkU8h9nHB4q2K/GSv7KVwFCEZ8IFMT3V2fs5CSv1JEWJBms2diozcWGQCDoP8m2hwt+TXSoX+u5WHWWkTNQGKVZH5WZvLxZW7MrOTqZLwnOY2g=
eb20a6e4-1b56-47ca-ad0c-a9cf58467261	04d98209-1125-4772-bcc5-227d59ed16a2	certificate	MIICmzCCAYMCBgGh+JI3YTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTA0NjM0WhcNMzYxMTIwMTA0ODE0WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCRkD8FI8kiYmM6SebczKZY0iNZHIff7zG5bnT/OZmNc0NXgrw2/RgYCOitwcvqvFoRplZC8VPzViCuvD7ErPaY1ueJ3t4YjhuAI+MP62krQQa79TdiwqlsdbFH7azvgLZv3bfpaqFB4+wjMFT5f2DDXBn3GfZ2caSZ/fOi9VoXm8+ysgTx/6TyePCOTShmYmqs62km5zv8bE/SQPt8JCgY1+ZRp8tMQyv3+E3j1B9yZpHdha9jhRhTiv42jI+KzzuN9Bchy030dmKfLxVda+d+rxfmOvC8FY9SAquJK8wXBAENoogtp7rcoxhzuJ+CjDaN/NW1tlgQ8sKXIFlBn8xrAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAH6nXoGUz5KRX/+L7+DkrqK9sUARhR75je0A95Bt6a0XZYkFav3hO4nfpWUYNvedKpvBZuf+bdS/EAFGtDNVa3gdvcYBXpP7oVO+pLCNziIffMMAe6qkJRzYoWyG78L7gVKJaxaxyUSxtG3i6ydvS9LlnB+WwqF2cwTVXBSBh2LKADwYL58Z+4XSWEkyEOPey+hFaOE0ZmSyGcBSKpN5OuFSZAO49AwJXtWs0DBTzWnYKhN76rgI3tKgSZIujxN+jet91HcsT/ELNk8i9lEQnDpA5v4CMxkU4thmgUGCXn+XakiS77XA4yVBcZsbWw+U47vozkKGF07ZlzS4o6s9NY4=
7aa3fca0-6546-4d8a-b8fd-d222b1c4e34a	04d98209-1125-4772-bcc5-227d59ed16a2	keyUse	SIG
f834b007-c330-451b-b099-08690b73de39	04d98209-1125-4772-bcc5-227d59ed16a2	priority	100
7e1fcad0-9959-4d51-aea7-5188962b6ce8	654ea5bf-15ad-4caa-b10f-4fac147e2888	priority	100
4a784b7e-ffbc-46c5-be3b-7934469f89f1	654ea5bf-15ad-4caa-b10f-4fac147e2888	secret	rgTkj-ixYRmdRMVdlsmN0A
8f6991c5-f564-4cd9-939c-34bffaf0c5d6	654ea5bf-15ad-4caa-b10f-4fac147e2888	kid	46b2ef42-8c24-48fe-bcbb-facc42ac9ef7
70d023b3-d7fb-40fc-b662-b54000065498	640eebc9-df3e-4485-8d42-ad6e015adced	algorithm	HS512
e9054aae-20e9-4d2c-971a-d1964ab5bebb	640eebc9-df3e-4485-8d42-ad6e015adced	secret	9gKjNfAJjLfM1XVMbYX_CLy5HKgA4NjCIEuZqlkUKtKh63vlp8zsEUxBr2HoRj-I2bWDR-w1c46mkAFZwlVed5l8y_SIF9GJdUp_ZknTmscPCL3WGsMPUhf2VVbI2C2y7_PETIqAtX8Afh02MsltMWMd7b5apkl3w57BETBgIWI
fc647730-0f32-411d-bbab-039a61358793	640eebc9-df3e-4485-8d42-ad6e015adced	priority	100
01fb1623-05a1-4247-acd7-6f5818ff5fb5	640eebc9-df3e-4485-8d42-ad6e015adced	kid	60a9776c-df06-47a6-9164-f4abaee85579
\.


--
-- Data for Name: composite_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.composite_role (composite, child_role) FROM stdin;
7b196cfb-de78-4fda-8a38-d147bd78079a	07752358-b57f-4b58-9a05-b7a9b44f950f
7b196cfb-de78-4fda-8a38-d147bd78079a	4e76762f-6c90-4d82-926b-84fa3d57b356
7b196cfb-de78-4fda-8a38-d147bd78079a	fbb86fd6-4e0a-4d2f-a993-9b87a57ad5fb
7b196cfb-de78-4fda-8a38-d147bd78079a	5d046070-0144-4f49-bb95-18e2da62a6fe
7b196cfb-de78-4fda-8a38-d147bd78079a	97d65c7c-64e0-40f2-bce8-c837a28ea391
7b196cfb-de78-4fda-8a38-d147bd78079a	5ec20cd3-4f4c-4a07-9555-d8873d2bbebe
7b196cfb-de78-4fda-8a38-d147bd78079a	79efbbb5-57ae-45ec-8551-38bc4ffe845b
7b196cfb-de78-4fda-8a38-d147bd78079a	a2220cf0-cd68-4a03-89bf-7daae1a450ff
7b196cfb-de78-4fda-8a38-d147bd78079a	0de66381-0464-4de7-b9d4-9494316a790c
7b196cfb-de78-4fda-8a38-d147bd78079a	3b04f79f-8cc5-42d9-932c-63c4ae2af4d7
7b196cfb-de78-4fda-8a38-d147bd78079a	0cd37957-e8ec-41a8-8add-9f61d75ec301
7b196cfb-de78-4fda-8a38-d147bd78079a	4ba6e45f-a748-40fa-9c99-f3c72edcb22c
7b196cfb-de78-4fda-8a38-d147bd78079a	6281e889-7324-4064-8d3a-43d64c536e3a
7b196cfb-de78-4fda-8a38-d147bd78079a	239e9507-acea-413f-9455-42152f16019c
7b196cfb-de78-4fda-8a38-d147bd78079a	99cdf5e7-1cff-4510-878b-8e6c1976efe6
7b196cfb-de78-4fda-8a38-d147bd78079a	e004609e-bb3a-4a36-9526-5bee09bf0902
7b196cfb-de78-4fda-8a38-d147bd78079a	4573c781-c28b-4b24-be1a-b8cb45b7be07
7b196cfb-de78-4fda-8a38-d147bd78079a	e5dd1701-8f61-4b61-b3d4-b6494f5845de
060d3304-d2e0-488e-bc34-58bb8ca652f6	94b22e58-761b-4d4d-b59b-b64bd1cb2f6f
5d046070-0144-4f49-bb95-18e2da62a6fe	99cdf5e7-1cff-4510-878b-8e6c1976efe6
5d046070-0144-4f49-bb95-18e2da62a6fe	e5dd1701-8f61-4b61-b3d4-b6494f5845de
97d65c7c-64e0-40f2-bce8-c837a28ea391	e004609e-bb3a-4a36-9526-5bee09bf0902
060d3304-d2e0-488e-bc34-58bb8ca652f6	ef53f20f-cd16-410c-bf2b-6e79c077faa4
ef53f20f-cd16-410c-bf2b-6e79c077faa4	1abe55f8-bc7f-4994-86ee-6e67c34e1411
7ba56c13-e3e7-440c-bf26-ff280d85301f	93d730e7-e3d0-4caa-b9c7-8c3460cc0ba8
7b196cfb-de78-4fda-8a38-d147bd78079a	b599e860-aec4-4d24-8f95-3ccf0131e4f2
060d3304-d2e0-488e-bc34-58bb8ca652f6	4f690efa-01c3-428b-b404-1347cfc13086
060d3304-d2e0-488e-bc34-58bb8ca652f6	bd69f7e8-267a-4384-b2d3-1a0255a8ec67
\.


--
-- Data for Name: credential; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.credential (id, salt, type, user_id, created_date, user_label, secret_data, credential_data, priority) FROM stdin;
\.


--
-- Data for Name: databasechangelog; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.databasechangelog (id, author, filename, dateexecuted, orderexecuted, exectype, md5sum, description, comments, tag, liquibase, contexts, labels, deployment_id) FROM stdin;
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/jpa-changelog-1.0.0.Final.xml	2026-11-20 10:48:07.286229	1	EXECUTED	9:6f1016664e21e16d26517a4418f5e3df	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.29.1	\N	\N	5171686913
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/db2-jpa-changelog-1.0.0.Final.xml	2026-11-20 10:48:07.302255	2	MARK_RAN	9:828775b1596a07d1200ba1d49e5e3941	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.29.1	\N	\N	5171686913
1.1.0.Beta1	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Beta1.xml	2026-11-20 10:48:07.35298	3	EXECUTED	9:5f090e44a7d595883c1fb61f4b41fd38	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...		\N	4.29.1	\N	\N	5171686913
1.1.0.Final	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Final.xml	2026-11-20 10:48:07.360719	4	EXECUTED	9:c07e577387a3d2c04d1adc9aaad8730e	renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171686913
1.2.0.Beta1	psilva@redhat.com	META-INF/jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:48:07.463169	5	EXECUTED	9:b68ce996c655922dbcd2fe6b6ae72686	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.29.1	\N	\N	5171686913
1.2.0.Beta1	psilva@redhat.com	META-INF/db2-jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:48:07.469332	6	MARK_RAN	9:543b5c9989f024fe35c6f6c5a97de88e	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.29.1	\N	\N	5171686913
1.2.0.RC1	bburke@redhat.com	META-INF/jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:48:07.562005	7	EXECUTED	9:765afebbe21cf5bbca048e632df38336	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.29.1	\N	\N	5171686913
1.2.0.RC1	bburke@redhat.com	META-INF/db2-jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:48:07.568429	8	MARK_RAN	9:db4a145ba11a6fdaefb397f6dbf829a1	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.29.1	\N	\N	5171686913
1.2.0.Final	keycloak	META-INF/jpa-changelog-1.2.0.Final.xml	2026-11-20 10:48:07.57601	9	EXECUTED	9:9d05c7be10cdb873f8bcb41bc3a8ab23	update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT		\N	4.29.1	\N	\N	5171686913
1.3.0	bburke@redhat.com	META-INF/jpa-changelog-1.3.0.xml	2026-11-20 10:48:07.669668	10	EXECUTED	9:18593702353128d53111f9b1ff0b82b8	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...		\N	4.29.1	\N	\N	5171686913
1.4.0	bburke@redhat.com	META-INF/jpa-changelog-1.4.0.xml	2026-11-20 10:48:07.729822	11	EXECUTED	9:6122efe5f090e41a85c0f1c9e52cbb62	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171686913
1.4.0	bburke@redhat.com	META-INF/db2-jpa-changelog-1.4.0.xml	2026-11-20 10:48:07.733425	12	MARK_RAN	9:e1ff28bf7568451453f844c5d54bb0b5	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171686913
1.5.0	bburke@redhat.com	META-INF/jpa-changelog-1.5.0.xml	2026-11-20 10:48:07.76578	13	EXECUTED	9:7af32cd8957fbc069f796b61217483fd	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171686913
1.6.1_from15	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:48:07.781394	14	EXECUTED	9:6005e15e84714cd83226bf7879f54190	addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...		\N	4.29.1	\N	\N	5171686913
1.6.1_from16-pre	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:48:07.784473	15	MARK_RAN	9:bf656f5a2b055d07f314431cae76f06c	delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
1.6.1_from16	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:48:07.787088	16	MARK_RAN	9:f8dadc9284440469dcf71e25ca6ab99b	dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...		\N	4.29.1	\N	\N	5171686913
1.6.1	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:48:07.791	17	EXECUTED	9:d41d8cd98f00b204e9800998ecf8427e	empty		\N	4.29.1	\N	\N	5171686913
1.7.0	bburke@redhat.com	META-INF/jpa-changelog-1.7.0.xml	2026-11-20 10:48:07.833831	18	EXECUTED	9:3368ff0be4c2855ee2dd9ca813b38d8e	createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...		\N	4.29.1	\N	\N	5171686913
1.8.0	mposolda@redhat.com	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:48:07.87552	19	EXECUTED	9:8ac2fb5dd030b24c0570a763ed75ed20	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.29.1	\N	\N	5171686913
1.8.0-2	keycloak	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:48:07.880521	20	EXECUTED	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171686913
1.8.0	mposolda@redhat.com	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:48:07.883465	21	MARK_RAN	9:831e82914316dc8a57dc09d755f23c51	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.29.1	\N	\N	5171686913
1.8.0-2	keycloak	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:48:07.88642	22	MARK_RAN	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171686913
1.9.0	mposolda@redhat.com	META-INF/jpa-changelog-1.9.0.xml	2026-11-20 10:48:07.952128	23	EXECUTED	9:bc3d0f9e823a69dc21e23e94c7a94bb1	update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...		\N	4.29.1	\N	\N	5171686913
1.9.1	keycloak	META-INF/jpa-changelog-1.9.1.xml	2026-11-20 10:48:07.958033	24	EXECUTED	9:c9999da42f543575ab790e76439a2679	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.29.1	\N	\N	5171686913
1.9.1	keycloak	META-INF/db2-jpa-changelog-1.9.1.xml	2026-11-20 10:48:07.959373	25	MARK_RAN	9:0d6c65c6f58732d81569e77b10ba301d	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.29.1	\N	\N	5171686913
1.9.2	keycloak	META-INF/jpa-changelog-1.9.2.xml	2026-11-20 10:48:08.270679	26	EXECUTED	9:fc576660fc016ae53d2d4778d84d86d0	createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...		\N	4.29.1	\N	\N	5171686913
authz-2.0.0	psilva@redhat.com	META-INF/jpa-changelog-authz-2.0.0.xml	2026-11-20 10:48:08.323877	27	EXECUTED	9:43ed6b0da89ff77206289e87eaa9c024	createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...		\N	4.29.1	\N	\N	5171686913
authz-2.5.1	psilva@redhat.com	META-INF/jpa-changelog-authz-2.5.1.xml	2026-11-20 10:48:08.327002	28	EXECUTED	9:44bae577f551b3738740281eceb4ea70	update tableName=RESOURCE_SERVER_POLICY		\N	4.29.1	\N	\N	5171686913
2.1.0-KEYCLOAK-5461	bburke@redhat.com	META-INF/jpa-changelog-2.1.0.xml	2026-11-20 10:48:08.363798	29	EXECUTED	9:bd88e1f833df0420b01e114533aee5e8	createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...		\N	4.29.1	\N	\N	5171686913
2.2.0	bburke@redhat.com	META-INF/jpa-changelog-2.2.0.xml	2026-11-20 10:48:08.374685	30	EXECUTED	9:a7022af5267f019d020edfe316ef4371	addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...		\N	4.29.1	\N	\N	5171686913
2.3.0	bburke@redhat.com	META-INF/jpa-changelog-2.3.0.xml	2026-11-20 10:48:08.391219	31	EXECUTED	9:fc155c394040654d6a79227e56f5e25a	createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...		\N	4.29.1	\N	\N	5171686913
2.4.0	bburke@redhat.com	META-INF/jpa-changelog-2.4.0.xml	2026-11-20 10:48:08.395947	32	EXECUTED	9:eac4ffb2a14795e5dc7b426063e54d88	customChange		\N	4.29.1	\N	\N	5171686913
2.5.0	bburke@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:08.401441	33	EXECUTED	9:54937c05672568c4c64fc9524c1e9462	customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
2.5.0-unicode-oracle	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:08.40528	34	MARK_RAN	9:3a32bace77c84d7678d035a7f5a8084e	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.29.1	\N	\N	5171686913
2.5.0-unicode-other-dbs	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:08.434699	35	EXECUTED	9:33d72168746f81f98ae3a1e8e0ca3554	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.29.1	\N	\N	5171686913
2.5.0-duplicate-email-support	slawomir@dabek.name	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:08.443086	36	EXECUTED	9:61b6d3d7a4c0e0024b0c839da283da0c	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171686913
2.5.0-unique-group-names	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:48:08.448903	37	EXECUTED	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171686913
2.5.1	bburke@redhat.com	META-INF/jpa-changelog-2.5.1.xml	2026-11-20 10:48:08.456997	38	EXECUTED	9:a2b870802540cb3faa72098db5388af3	addColumn tableName=FED_USER_CONSENT		\N	4.29.1	\N	\N	5171686913
3.0.0	bburke@redhat.com	META-INF/jpa-changelog-3.0.0.xml	2026-11-20 10:48:08.462493	39	EXECUTED	9:132a67499ba24bcc54fb5cbdcfe7e4c0	addColumn tableName=IDENTITY_PROVIDER		\N	4.29.1	\N	\N	5171686913
3.2.0-fix	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:48:08.463923	40	MARK_RAN	9:938f894c032f5430f2b0fafb1a243462	addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS		\N	4.29.1	\N	\N	5171686913
3.2.0-fix-with-keycloak-5416	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:48:08.466318	41	MARK_RAN	9:845c332ff1874dc5d35974b0babf3006	dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS		\N	4.29.1	\N	\N	5171686913
3.2.0-fix-offline-sessions	hmlnarik	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:48:08.4733	42	EXECUTED	9:fc86359c079781adc577c5a217e4d04c	customChange		\N	4.29.1	\N	\N	5171686913
3.2.0-fixed	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:48:09.548245	43	EXECUTED	9:59a64800e3c0d09b825f8a3b444fa8f4	addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...		\N	4.29.1	\N	\N	5171686913
3.3.0	keycloak	META-INF/jpa-changelog-3.3.0.xml	2026-11-20 10:48:09.552262	44	EXECUTED	9:d48d6da5c6ccf667807f633fe489ce88	addColumn tableName=USER_ENTITY		\N	4.29.1	\N	\N	5171686913
authz-3.4.0.CR1-resource-server-pk-change-part1	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:09.55679	45	EXECUTED	9:dde36f7973e80d71fceee683bc5d2951	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE		\N	4.29.1	\N	\N	5171686913
authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:09.561496	46	EXECUTED	9:b855e9b0a406b34fa323235a0cf4f640	customChange		\N	4.29.1	\N	\N	5171686913
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:09.562857	47	MARK_RAN	9:51abbacd7b416c50c4421a8cabf7927e	dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE		\N	4.29.1	\N	\N	5171686913
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:09.67425	48	EXECUTED	9:bdc99e567b3398bac83263d375aad143	addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...		\N	4.29.1	\N	\N	5171686913
authn-3.4.0.CR1-refresh-token-max-reuse	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:48:09.677697	49	EXECUTED	9:d198654156881c46bfba39abd7769e69	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171686913
3.4.0	keycloak	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:48:09.701195	50	EXECUTED	9:cfdd8736332ccdd72c5256ccb42335db	addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...		\N	4.29.1	\N	\N	5171686913
3.4.0-KEYCLOAK-5230	hmlnarik@redhat.com	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:48:09.9462	51	EXECUTED	9:7c84de3d9bd84d7f077607c1a4dcb714	createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...		\N	4.29.1	\N	\N	5171686913
3.4.1	psilva@redhat.com	META-INF/jpa-changelog-3.4.1.xml	2026-11-20 10:48:09.949476	52	EXECUTED	9:5a6bb36cbefb6a9d6928452c0852af2d	modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
3.4.2	keycloak	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:48:09.951841	53	EXECUTED	9:8f23e334dbc59f82e0a328373ca6ced0	update tableName=REALM		\N	4.29.1	\N	\N	5171686913
3.4.2-KEYCLOAK-5172	mkanis@redhat.com	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:48:09.954173	54	EXECUTED	9:9156214268f09d970cdf0e1564d866af	update tableName=CLIENT		\N	4.29.1	\N	\N	5171686913
4.0.0-KEYCLOAK-6335	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:48:09.958441	55	EXECUTED	9:db806613b1ed154826c02610b7dbdf74	createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS		\N	4.29.1	\N	\N	5171686913
4.0.0-CLEANUP-UNUSED-TABLE	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:48:09.96428	56	EXECUTED	9:229a041fb72d5beac76bb94a5fa709de	dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING		\N	4.29.1	\N	\N	5171686913
4.0.0-KEYCLOAK-6228	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:48:10.011204	57	EXECUTED	9:079899dade9c1e683f26b2aa9ca6ff04	dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...		\N	4.29.1	\N	\N	5171686913
4.0.0-KEYCLOAK-5579-fixed	mposolda@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:48:10.350242	58	EXECUTED	9:139b79bcbbfe903bb1c2d2a4dbf001d9	dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...		\N	4.29.1	\N	\N	5171686913
authz-4.0.0.CR1	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.CR1.xml	2026-11-20 10:48:10.372243	59	EXECUTED	9:b55738ad889860c625ba2bf483495a04	createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...		\N	4.29.1	\N	\N	5171686913
authz-4.0.0.Beta3	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.Beta3.xml	2026-11-20 10:48:10.378617	60	EXECUTED	9:e0057eac39aa8fc8e09ac6cfa4ae15fe	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY		\N	4.29.1	\N	\N	5171686913
authz-4.2.0.Final	mhajas@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:48:10.386922	61	EXECUTED	9:42a33806f3a0443fe0e7feeec821326c	createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...		\N	4.29.1	\N	\N	5171686913
authz-4.2.0.Final-KEYCLOAK-9944	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:48:10.391217	62	EXECUTED	9:9968206fca46eecc1f51db9c024bfe56	addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS		\N	4.29.1	\N	\N	5171686913
4.2.0-KEYCLOAK-6313	wadahiro@gmail.com	META-INF/jpa-changelog-4.2.0.xml	2026-11-20 10:48:10.394802	63	EXECUTED	9:92143a6daea0a3f3b8f598c97ce55c3d	addColumn tableName=REQUIRED_ACTION_PROVIDER		\N	4.29.1	\N	\N	5171686913
4.3.0-KEYCLOAK-7984	wadahiro@gmail.com	META-INF/jpa-changelog-4.3.0.xml	2026-11-20 10:48:10.397528	64	EXECUTED	9:82bab26a27195d889fb0429003b18f40	update tableName=REQUIRED_ACTION_PROVIDER		\N	4.29.1	\N	\N	5171686913
4.6.0-KEYCLOAK-7950	psilva@redhat.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:48:10.400603	65	EXECUTED	9:e590c88ddc0b38b0ae4249bbfcb5abc3	update tableName=RESOURCE_SERVER_RESOURCE		\N	4.29.1	\N	\N	5171686913
4.6.0-KEYCLOAK-8377	keycloak	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:48:10.43457	66	EXECUTED	9:5c1f475536118dbdc38d5d7977950cc0	createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...		\N	4.29.1	\N	\N	5171686913
4.6.0-KEYCLOAK-8555	gideonray@gmail.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:48:10.464144	67	EXECUTED	9:e7c9f5f9c4d67ccbbcc215440c718a17	createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT		\N	4.29.1	\N	\N	5171686913
4.7.0-KEYCLOAK-1267	sguilhen@redhat.com	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:48:10.467769	68	EXECUTED	9:88e0bfdda924690d6f4e430c53447dd5	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171686913
4.7.0-KEYCLOAK-7275	keycloak	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:48:10.498165	69	EXECUTED	9:f53177f137e1c46b6a88c59ec1cb5218	renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...		\N	4.29.1	\N	\N	5171686913
4.8.0-KEYCLOAK-8835	sguilhen@redhat.com	META-INF/jpa-changelog-4.8.0.xml	2026-11-20 10:48:10.506198	70	EXECUTED	9:a74d33da4dc42a37ec27121580d1459f	addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM		\N	4.29.1	\N	\N	5171686913
authz-7.0.0-KEYCLOAK-10443	psilva@redhat.com	META-INF/jpa-changelog-authz-7.0.0.xml	2026-11-20 10:48:10.511683	71	EXECUTED	9:fd4ade7b90c3b67fae0bfcfcb42dfb5f	addColumn tableName=RESOURCE_SERVER		\N	4.29.1	\N	\N	5171686913
8.0.0-adding-credential-columns	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:10.521696	72	EXECUTED	9:aa072ad090bbba210d8f18781b8cebf4	addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171686913
8.0.0-updating-credential-data-not-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:10.529676	73	EXECUTED	9:1ae6be29bab7c2aa376f6983b932be37	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171686913
8.0.0-updating-credential-data-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:10.532417	74	MARK_RAN	9:14706f286953fc9a25286dbd8fb30d97	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171686913
8.0.0-credential-cleanup-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:10.559975	75	EXECUTED	9:2b9cc12779be32c5b40e2e67711a218b	dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...		\N	4.29.1	\N	\N	5171686913
8.0.0-resource-tag-support	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:48:10.593456	76	EXECUTED	9:91fa186ce7a5af127a2d7a91ee083cc5	addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.29.1	\N	\N	5171686913
9.0.0-always-display-client	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:48:10.601903	77	EXECUTED	9:6335e5c94e83a2639ccd68dd24e2e5ad	addColumn tableName=CLIENT		\N	4.29.1	\N	\N	5171686913
9.0.0-drop-constraints-for-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:48:10.604217	78	MARK_RAN	9:6bdb5658951e028bfe16fa0a8228b530	dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...		\N	4.29.1	\N	\N	5171686913
9.0.0-increase-column-size-federated-fk	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:48:10.628168	79	EXECUTED	9:d5bc15a64117ccad481ce8792d4c608f	modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...		\N	4.29.1	\N	\N	5171686913
9.0.0-recreate-constraints-after-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:48:10.630693	80	MARK_RAN	9:077cba51999515f4d3e7ad5619ab592c	addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...		\N	4.29.1	\N	\N	5171686913
9.0.1-add-index-to-client.client_id	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:10.663395	81	EXECUTED	9:be969f08a163bf47c6b9e9ead8ac2afb	createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT		\N	4.29.1	\N	\N	5171686913
9.0.1-KEYCLOAK-12579-drop-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:10.664454	82	MARK_RAN	9:6d3bb4408ba5a72f39bd8a0b301ec6e3	dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171686913
9.0.1-KEYCLOAK-12579-add-not-null-constraint	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:10.670326	83	EXECUTED	9:966bda61e46bebf3cc39518fbed52fa7	addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171686913
9.0.1-KEYCLOAK-12579-recreate-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:10.672117	84	MARK_RAN	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171686913
9.0.1-add-index-to-events	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:48:10.699117	85	EXECUTED	9:7d93d602352a30c0c317e6a609b56599	createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171686913
map-remove-ri	keycloak	META-INF/jpa-changelog-11.0.0.xml	2026-11-20 10:48:10.703773	86	EXECUTED	9:71c5969e6cdd8d7b6f47cebc86d37627	dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9		\N	4.29.1	\N	\N	5171686913
map-remove-ri	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:48:10.712227	87	EXECUTED	9:a9ba7d47f065f041b7da856a81762021	dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...		\N	4.29.1	\N	\N	5171686913
12.1.0-add-realm-localization-table	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:48:10.716975	88	EXECUTED	9:fffabce2bc01e1a8f5110d5278500065	createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS		\N	4.29.1	\N	\N	5171686913
default-roles	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:10.722158	89	EXECUTED	9:fa8a5b5445e3857f4b010bafb5009957	addColumn tableName=REALM; customChange		\N	4.29.1	\N	\N	5171686913
default-roles-cleanup	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:10.729945	90	EXECUTED	9:67ac3241df9a8582d591c5ed87125f39	dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES		\N	4.29.1	\N	\N	5171686913
13.0.0-KEYCLOAK-16844	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:10.759835	91	EXECUTED	9:ad1194d66c937e3ffc82386c050ba089	createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
map-remove-ri-13.0.0	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:10.774572	92	EXECUTED	9:d9be619d94af5a2f5d07b9f003543b91	dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...		\N	4.29.1	\N	\N	5171686913
13.0.0-KEYCLOAK-17992-drop-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:10.775629	93	MARK_RAN	9:544d201116a0fcc5a5da0925fbbc3bde	dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT		\N	4.29.1	\N	\N	5171686913
13.0.0-increase-column-size-federated	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:10.786212	94	EXECUTED	9:43c0c1055b6761b4b3e89de76d612ccf	modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT		\N	4.29.1	\N	\N	5171686913
13.0.0-KEYCLOAK-17992-recreate-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:10.791503	95	MARK_RAN	9:8bd711fd0330f4fe980494ca43ab1139	addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...		\N	4.29.1	\N	\N	5171686913
json-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:48:10.797214	96	EXECUTED	9:e07d2bc0970c348bb06fb63b1f82ddbf	addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE		\N	4.29.1	\N	\N	5171686913
14.0.0-KEYCLOAK-11019	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:10.891666	97	EXECUTED	9:24fb8611e97f29989bea412aa38d12b7	createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
14.0.0-KEYCLOAK-18286	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:10.893621	98	MARK_RAN	9:259f89014ce2506ee84740cbf7163aa7	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
14.0.0-KEYCLOAK-18286-revert	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:10.90395	99	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
14.0.0-KEYCLOAK-18286-supported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:10.940095	100	EXECUTED	9:60ca84a0f8c94ec8c3504a5a3bc88ee8	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
14.0.0-KEYCLOAK-18286-unsupported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:10.942169	101	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
KEYCLOAK-17267-add-index-to-user-attributes	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:10.983178	102	EXECUTED	9:0b305d8d1277f3a89a0a53a659ad274c	createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE		\N	4.29.1	\N	\N	5171686913
KEYCLOAK-18146-add-saml-art-binding-identifier	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:48:10.987019	103	EXECUTED	9:2c374ad2cdfe20e2905a84c8fac48460	customChange		\N	4.29.1	\N	\N	5171686913
15.0.0-KEYCLOAK-18467	keycloak	META-INF/jpa-changelog-15.0.0.xml	2026-11-20 10:48:10.993494	104	EXECUTED	9:47a760639ac597360a8219f5b768b4de	addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...		\N	4.29.1	\N	\N	5171686913
17.0.0-9562	keycloak	META-INF/jpa-changelog-17.0.0.xml	2026-11-20 10:48:11.035558	105	EXECUTED	9:a6272f0576727dd8cad2522335f5d99e	createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY		\N	4.29.1	\N	\N	5171686913
18.0.0-10625-IDX_ADMIN_EVENT_TIME	keycloak	META-INF/jpa-changelog-18.0.0.xml	2026-11-20 10:48:11.083334	106	EXECUTED	9:015479dbd691d9cc8669282f4828c41d	createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY		\N	4.29.1	\N	\N	5171686913
18.0.15-30992-index-consent	keycloak	META-INF/jpa-changelog-18.0.15.xml	2026-11-20 10:48:11.134742	107	EXECUTED	9:80071ede7a05604b1f4906f3bf3b00f0	createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE		\N	4.29.1	\N	\N	5171686913
19.0.0-10135	keycloak	META-INF/jpa-changelog-19.0.0.xml	2026-11-20 10:48:11.141391	108	EXECUTED	9:9518e495fdd22f78ad6425cc30630221	customChange		\N	4.29.1	\N	\N	5171686913
20.0.0-12964-supported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:48:11.178354	109	EXECUTED	9:e5f243877199fd96bcc842f27a1656ac	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.29.1	\N	\N	5171686913
20.0.0-12964-unsupported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:48:11.179887	110	MARK_RAN	9:1a6fcaa85e20bdeae0a9ce49b41946a5	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.29.1	\N	\N	5171686913
client-attributes-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:48:11.185739	111	EXECUTED	9:3f332e13e90739ed0c35b0b25b7822ca	addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
21.0.2-17277	keycloak	META-INF/jpa-changelog-21.0.2.xml	2026-11-20 10:48:11.189107	112	EXECUTED	9:7ee1f7a3fb8f5588f171fb9a6ab623c0	customChange		\N	4.29.1	\N	\N	5171686913
21.1.0-19404	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:48:11.199853	113	EXECUTED	9:3d7e830b52f33676b9d64f7f2b2ea634	modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER		\N	4.29.1	\N	\N	5171686913
21.1.0-19404-2	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:48:11.202562	114	MARK_RAN	9:627d032e3ef2c06c0e1f73d2ae25c26c	addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...		\N	4.29.1	\N	\N	5171686913
22.0.0-17484-updated	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:48:11.205971	115	EXECUTED	9:90af0bfd30cafc17b9f4d6eccd92b8b3	customChange		\N	4.29.1	\N	\N	5171686913
22.0.5-24031	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:48:11.206933	116	MARK_RAN	9:a60d2d7b315ec2d3eba9e2f145f9df28	customChange		\N	4.29.1	\N	\N	5171686913
23.0.0-12062	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:48:11.212472	117	EXECUTED	9:2168fbe728fec46ae9baf15bf80927b8	addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG		\N	4.29.1	\N	\N	5171686913
23.0.0-17258	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:48:11.215858	118	EXECUTED	9:36506d679a83bbfda85a27ea1864dca8	addColumn tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171686913
24.0.0-9758	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:48:11.391963	119	EXECUTED	9:502c557a5189f600f0f445a9b49ebbce	addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...		\N	4.29.1	\N	\N	5171686913
24.0.0-9758-2	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:48:11.400108	120	EXECUTED	9:bf0fdee10afdf597a987adbf291db7b2	customChange		\N	4.29.1	\N	\N	5171686913
24.0.0-26618-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:48:11.406051	121	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
24.0.0-26618-reindex	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:48:11.436113	122	EXECUTED	9:08707c0f0db1cef6b352db03a60edc7f	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
24.0.2-27228	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:48:11.44203	123	EXECUTED	9:eaee11f6b8aa25d2cc6a84fb86fc6238	customChange		\N	4.29.1	\N	\N	5171686913
24.0.2-27967-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:48:11.443679	124	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
24.0.2-27967-reindex	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:48:11.446593	125	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171686913
25.0.0-28265-tables	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.45303	126	EXECUTED	9:deda2df035df23388af95bbd36c17cef	addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171686913
25.0.0-28265-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.490697	127	EXECUTED	9:3e96709818458ae49f3c679ae58d263a	createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
25.0.0-28265-index-cleanup-uss-createdon	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.536805	128	EXECUTED	9:78ab4fc129ed5e8265dbcc3485fba92f	dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
25.0.0-28265-index-cleanup-uss-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.564781	129	EXECUTED	9:de5f7c1f7e10994ed8b62e621d20eaab	dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
25.0.0-28265-index-cleanup-uss-by-usersess	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.613099	130	EXECUTED	9:6eee220d024e38e89c799417ec33667f	dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
25.0.0-28265-index-cleanup-css-preload	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.644531	131	EXECUTED	9:5411d2fb2891d3e8d63ddb55dfa3c0c9	dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171686913
25.0.0-28265-index-2-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.646221	132	MARK_RAN	9:b7ef76036d3126bb83c2423bf4d449d6	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
25.0.0-28265-index-2-not-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.691616	133	EXECUTED	9:23396cf51ab8bc1ae6f0cac7f9f6fcf7	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171686913
25.0.0-org	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.707764	134	EXECUTED	9:5c859965c2c9b9c72136c360649af157	createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN		\N	4.29.1	\N	\N	5171686913
unique-consentuser	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.718387	135	EXECUTED	9:5857626a2ea8767e9a6c66bf3a2cb32f	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.29.1	\N	\N	5171686913
unique-consentuser-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.720444	136	MARK_RAN	9:b79478aad5adaa1bc428e31563f55e8e	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.29.1	\N	\N	5171686913
25.0.0-28861-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:48:11.809347	137	EXECUTED	9:b9acb58ac958d9ada0fe12a5d4794ab1	createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET		\N	4.29.1	\N	\N	5171686913
26.0.0-org-alias	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:11.814987	138	EXECUTED	9:6ef7d63e4412b3c2d66ed179159886a4	addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG		\N	4.29.1	\N	\N	5171686913
26.0.0-org-group	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:11.824035	139	EXECUTED	9:da8e8087d80ef2ace4f89d8c5b9ca223	addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange		\N	4.29.1	\N	\N	5171686913
26.0.0-org-indexes	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:11.860213	140	EXECUTED	9:79b05dcd610a8c7f25ec05135eec0857	createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN		\N	4.29.1	\N	\N	5171686913
26.0.0-org-group-membership	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:11.865993	141	EXECUTED	9:a6ace2ce583a421d89b01ba2a28dc2d4	addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP		\N	4.29.1	\N	\N	5171686913
31296-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:11.870363	142	EXECUTED	9:64ef94489d42a358e8304b0e245f0ed4	createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN		\N	4.29.1	\N	\N	5171686913
31725-index-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:11.901924	143	EXECUTED	9:b994246ec2bf7c94da881e1d28782c7b	createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN		\N	4.29.1	\N	\N	5171686913
26.0.0-idps-for-login	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:11.966931	144	EXECUTED	9:51f5fffadf986983d4bd59582c6c1604	addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange		\N	4.29.1	\N	\N	5171686913
26.0.0-32583-drop-redundant-index-on-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:11.988864	145	EXECUTED	9:24972d83bf27317a055d234187bb4af9	dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171686913
26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:12.003856	146	EXECUTED	9:febdc0f47f2ed241c59e60f58c3ceea5	dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...		\N	4.29.1	\N	\N	5171686913
26.0.0-33201-org-redirect-url	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:48:12.008508	147	EXECUTED	9:4d0e22b0ac68ebe9794fa9cb752ea660	addColumn tableName=ORG		\N	4.29.1	\N	\N	5171686913
29399-jdbc-ping-default	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:48:12.017508	148	EXECUTED	9:007dbe99d7203fca403b89d4edfdf21e	createTable tableName=JGROUPS_PING; addPrimaryKey constraintName=CONSTRAINT_JGROUPS_PING, tableName=JGROUPS_PING		\N	4.29.1	\N	\N	5171686913
26.1.0-34013	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:48:12.023337	149	EXECUTED	9:e6b686a15759aef99a6d758a5c4c6a26	addColumn tableName=ADMIN_EVENT_ENTITY		\N	4.29.1	\N	\N	5171686913
26.1.0-34380	keycloak	META-INF/jpa-changelog-26.1.0.xml	2026-11-20 10:48:12.028291	150	EXECUTED	9:ac8b9edb7c2b6c17a1c7a11fcf5ccf01	dropTable tableName=USERNAME_LOGIN_FAILURE		\N	4.29.1	\N	\N	5171686913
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
46d739eb-6452-427a-9a80-318cfe0eb586	493a94d5-a2bd-486f-a7b8-2459dd8e6010	f
46d739eb-6452-427a-9a80-318cfe0eb586	2a8ea84a-70ba-49a7-89c8-98956da8abe2	t
46d739eb-6452-427a-9a80-318cfe0eb586	a21c573e-a043-4d38-9ec9-e74aedfbdc8d	t
46d739eb-6452-427a-9a80-318cfe0eb586	4a20739b-5246-4483-a71d-efc69b90d8d7	t
46d739eb-6452-427a-9a80-318cfe0eb586	24c892cf-546b-4800-bed4-ef2e4547132c	t
46d739eb-6452-427a-9a80-318cfe0eb586	94e67701-3c12-4e8f-82ea-1b77ffe5ed16	f
46d739eb-6452-427a-9a80-318cfe0eb586	dc77b012-8651-4c42-9481-e517b9811c83	f
46d739eb-6452-427a-9a80-318cfe0eb586	453ed3d7-02db-416e-98ee-80990f51e9ae	t
46d739eb-6452-427a-9a80-318cfe0eb586	6195f31d-d5be-42d7-84d3-f0f4613a8184	t
46d739eb-6452-427a-9a80-318cfe0eb586	90faaa1b-dc72-4ff4-bc6b-f0123c9f3735	f
46d739eb-6452-427a-9a80-318cfe0eb586	af41ff08-575d-4c80-826c-d9f692c9a89e	t
46d739eb-6452-427a-9a80-318cfe0eb586	43b0328c-4c9b-4d83-9221-3fab3172cdfc	t
46d739eb-6452-427a-9a80-318cfe0eb586	6409ef45-7c06-47f9-9b9a-6e180315fa2c	f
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
060d3304-d2e0-488e-bc34-58bb8ca652f6	46d739eb-6452-427a-9a80-318cfe0eb586	f	${role_default-roles}	default-roles-master	46d739eb-6452-427a-9a80-318cfe0eb586	\N	\N
07752358-b57f-4b58-9a05-b7a9b44f950f	46d739eb-6452-427a-9a80-318cfe0eb586	f	${role_create-realm}	create-realm	46d739eb-6452-427a-9a80-318cfe0eb586	\N	\N
7b196cfb-de78-4fda-8a38-d147bd78079a	46d739eb-6452-427a-9a80-318cfe0eb586	f	${role_admin}	admin	46d739eb-6452-427a-9a80-318cfe0eb586	\N	\N
4e76762f-6c90-4d82-926b-84fa3d57b356	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_create-client}	create-client	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
fbb86fd6-4e0a-4d2f-a993-9b87a57ad5fb	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_view-realm}	view-realm	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
5d046070-0144-4f49-bb95-18e2da62a6fe	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_view-users}	view-users	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
97d65c7c-64e0-40f2-bce8-c837a28ea391	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_view-clients}	view-clients	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
5ec20cd3-4f4c-4a07-9555-d8873d2bbebe	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_view-events}	view-events	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
79efbbb5-57ae-45ec-8551-38bc4ffe845b	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_view-identity-providers}	view-identity-providers	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
a2220cf0-cd68-4a03-89bf-7daae1a450ff	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_view-authorization}	view-authorization	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
0de66381-0464-4de7-b9d4-9494316a790c	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_manage-realm}	manage-realm	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
3b04f79f-8cc5-42d9-932c-63c4ae2af4d7	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_manage-users}	manage-users	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
0cd37957-e8ec-41a8-8add-9f61d75ec301	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_manage-clients}	manage-clients	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
4ba6e45f-a748-40fa-9c99-f3c72edcb22c	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_manage-events}	manage-events	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
6281e889-7324-4064-8d3a-43d64c536e3a	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_manage-identity-providers}	manage-identity-providers	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
239e9507-acea-413f-9455-42152f16019c	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_manage-authorization}	manage-authorization	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
99cdf5e7-1cff-4510-878b-8e6c1976efe6	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_query-users}	query-users	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
e004609e-bb3a-4a36-9526-5bee09bf0902	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_query-clients}	query-clients	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
4573c781-c28b-4b24-be1a-b8cb45b7be07	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_query-realms}	query-realms	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
e5dd1701-8f61-4b61-b3d4-b6494f5845de	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_query-groups}	query-groups	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
94b22e58-761b-4d4d-b59b-b64bd1cb2f6f	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	t	${role_view-profile}	view-profile	46d739eb-6452-427a-9a80-318cfe0eb586	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	\N
ef53f20f-cd16-410c-bf2b-6e79c077faa4	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	t	${role_manage-account}	manage-account	46d739eb-6452-427a-9a80-318cfe0eb586	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	\N
1abe55f8-bc7f-4994-86ee-6e67c34e1411	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	t	${role_manage-account-links}	manage-account-links	46d739eb-6452-427a-9a80-318cfe0eb586	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	\N
94fa3bb2-ee45-4fb5-91d8-c8c188323d09	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	t	${role_view-applications}	view-applications	46d739eb-6452-427a-9a80-318cfe0eb586	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	\N
93d730e7-e3d0-4caa-b9c7-8c3460cc0ba8	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	t	${role_view-consent}	view-consent	46d739eb-6452-427a-9a80-318cfe0eb586	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	\N
7ba56c13-e3e7-440c-bf26-ff280d85301f	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	t	${role_manage-consent}	manage-consent	46d739eb-6452-427a-9a80-318cfe0eb586	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	\N
9711065e-a9bd-4b6c-9f55-da90ae3959e7	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	t	${role_view-groups}	view-groups	46d739eb-6452-427a-9a80-318cfe0eb586	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	\N
4d1118ba-5e38-4dfb-86fc-ab2d00449c0d	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	t	${role_delete-account}	delete-account	46d739eb-6452-427a-9a80-318cfe0eb586	9a9e94d1-71b7-4243-9795-5e83b7eaebd8	\N
83e73b86-50cb-4b4c-98b8-ad7bb6a13668	97a124ee-6df2-4b99-bb49-5fc549789a55	t	${role_read-token}	read-token	46d739eb-6452-427a-9a80-318cfe0eb586	97a124ee-6df2-4b99-bb49-5fc549789a55	\N
b599e860-aec4-4d24-8f95-3ccf0131e4f2	d3cfbd72-eaad-442a-ac61-f5415c69c864	t	${role_impersonation}	impersonation	46d739eb-6452-427a-9a80-318cfe0eb586	d3cfbd72-eaad-442a-ac61-f5415c69c864	\N
4f690efa-01c3-428b-b404-1347cfc13086	46d739eb-6452-427a-9a80-318cfe0eb586	f	${role_offline-access}	offline_access	46d739eb-6452-427a-9a80-318cfe0eb586	\N	\N
bd69f7e8-267a-4384-b2d3-1a0255a8ec67	46d739eb-6452-427a-9a80-318cfe0eb586	f	${role_uma_authorization}	uma_authorization	46d739eb-6452-427a-9a80-318cfe0eb586	\N	\N
\.


--
-- Data for Name: migration_model; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migration_model (id, version, update_time) FROM stdin;
2wre9	26.1.5	1795171693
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
67bc87f2-6ddb-4d00-b3d4-faa1319a5bc2	audience resolve	openid-connect	oidc-audience-resolve-mapper	fe1a0535-a72c-44c3-8dbe-5646af5a89bb	\N
546ff70e-a986-41bd-b727-c23d98aba59f	locale	openid-connect	oidc-usermodel-attribute-mapper	e0617e93-1070-4068-a9c8-1890157e175b	\N
34b448ee-458c-4793-ab66-339e3b174fad	role list	saml	saml-role-list-mapper	\N	2a8ea84a-70ba-49a7-89c8-98956da8abe2
c1a687fa-acd6-46db-a796-6bc22c2c09f4	organization	saml	saml-organization-membership-mapper	\N	a21c573e-a043-4d38-9ec9-e74aedfbdc8d
f1f344c5-17ef-4eec-b299-8e0e647c7f48	full name	openid-connect	oidc-full-name-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
0cff4674-e8c6-4a28-a87f-c2cd8b1e65e0	family name	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
295f471d-5169-4a6d-b468-c879c4657359	given name	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
b2939249-9b45-4504-9a0c-69f20f3a57cb	middle name	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
87702e2b-535e-474b-8935-d2778fbdca6a	nickname	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
b7b9f910-2082-403f-8ebd-11642bb21941	username	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
891b3930-5845-4350-a986-fa3d5c8f8d41	profile	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
13efa316-8a56-432f-bd3b-449f86cf5736	picture	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
d1af2f28-4c4a-4013-96da-29167f2c2cd3	website	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
d6c5600f-c76c-43d8-bfe1-acb799cba33b	gender	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
0d48b94f-a98c-4905-b46a-d2dc5082f2b6	birthdate	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
72a91efb-303b-437a-b37a-67240cd16744	zoneinfo	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
052bc072-aaa4-42c3-8369-846f0821335d	locale	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
f134e8f0-d2a7-4ac9-9e9e-b87a12481da2	updated at	openid-connect	oidc-usermodel-attribute-mapper	\N	4a20739b-5246-4483-a71d-efc69b90d8d7
33c14e11-c592-41d6-b441-56180c1eb07d	email	openid-connect	oidc-usermodel-attribute-mapper	\N	24c892cf-546b-4800-bed4-ef2e4547132c
5f148ef4-5d2e-4fa6-94af-94560faa8c25	email verified	openid-connect	oidc-usermodel-property-mapper	\N	24c892cf-546b-4800-bed4-ef2e4547132c
83d38e76-126e-4bee-a849-191962ff88db	address	openid-connect	oidc-address-mapper	\N	94e67701-3c12-4e8f-82ea-1b77ffe5ed16
b5801cef-017a-4d83-b6cd-86c24fab0411	phone number	openid-connect	oidc-usermodel-attribute-mapper	\N	dc77b012-8651-4c42-9481-e517b9811c83
0139f835-05b5-448d-9a78-38d1ba93bb69	phone number verified	openid-connect	oidc-usermodel-attribute-mapper	\N	dc77b012-8651-4c42-9481-e517b9811c83
720d8dbd-cab3-45f0-bc35-ead33be41638	realm roles	openid-connect	oidc-usermodel-realm-role-mapper	\N	453ed3d7-02db-416e-98ee-80990f51e9ae
5a015b6a-75d3-4195-a666-ce414724c941	client roles	openid-connect	oidc-usermodel-client-role-mapper	\N	453ed3d7-02db-416e-98ee-80990f51e9ae
f100c705-a6c1-4f57-b124-d07a3f8a700b	audience resolve	openid-connect	oidc-audience-resolve-mapper	\N	453ed3d7-02db-416e-98ee-80990f51e9ae
5db1bec0-51e8-4aa0-9be2-53d53b03ea45	allowed web origins	openid-connect	oidc-allowed-origins-mapper	\N	6195f31d-d5be-42d7-84d3-f0f4613a8184
a3b8eecf-847d-4376-aa52-43792c307725	upn	openid-connect	oidc-usermodel-attribute-mapper	\N	90faaa1b-dc72-4ff4-bc6b-f0123c9f3735
f3209c03-040e-432d-81be-86948dd645b8	groups	openid-connect	oidc-usermodel-realm-role-mapper	\N	90faaa1b-dc72-4ff4-bc6b-f0123c9f3735
afe4097e-6ade-4169-96e4-b6d48c5ec24d	acr loa level	openid-connect	oidc-acr-mapper	\N	af41ff08-575d-4c80-826c-d9f692c9a89e
7394fe60-84bc-44b6-8d52-f49d8c74aaec	auth_time	openid-connect	oidc-usersessionmodel-note-mapper	\N	43b0328c-4c9b-4d83-9221-3fab3172cdfc
c271f03e-3b92-4444-9e5c-b9c2009f2720	sub	openid-connect	oidc-sub-mapper	\N	43b0328c-4c9b-4d83-9221-3fab3172cdfc
87ab876e-84db-4ff8-899a-ce267e2fa815	Client ID	openid-connect	oidc-usersessionmodel-note-mapper	\N	c11bf46a-c460-49dd-a53c-2b5dbad0e5aa
bf7c17f9-1e74-403e-8fc5-b2e4bc3bab54	Client Host	openid-connect	oidc-usersessionmodel-note-mapper	\N	c11bf46a-c460-49dd-a53c-2b5dbad0e5aa
d9b4e0ce-a8db-4252-a13f-03ec368f74fd	Client IP Address	openid-connect	oidc-usersessionmodel-note-mapper	\N	c11bf46a-c460-49dd-a53c-2b5dbad0e5aa
c1822a12-c9a7-4e15-8be3-434bb029ca8e	organization	openid-connect	oidc-organization-membership-mapper	\N	6409ef45-7c06-47f9-9b9a-6e180315fa2c
\.


--
-- Data for Name: protocol_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper_config (protocol_mapper_id, value, name) FROM stdin;
546ff70e-a986-41bd-b727-c23d98aba59f	true	introspection.token.claim
546ff70e-a986-41bd-b727-c23d98aba59f	true	userinfo.token.claim
546ff70e-a986-41bd-b727-c23d98aba59f	locale	user.attribute
546ff70e-a986-41bd-b727-c23d98aba59f	true	id.token.claim
546ff70e-a986-41bd-b727-c23d98aba59f	true	access.token.claim
546ff70e-a986-41bd-b727-c23d98aba59f	locale	claim.name
546ff70e-a986-41bd-b727-c23d98aba59f	String	jsonType.label
34b448ee-458c-4793-ab66-339e3b174fad	false	single
34b448ee-458c-4793-ab66-339e3b174fad	Basic	attribute.nameformat
34b448ee-458c-4793-ab66-339e3b174fad	Role	attribute.name
052bc072-aaa4-42c3-8369-846f0821335d	true	introspection.token.claim
052bc072-aaa4-42c3-8369-846f0821335d	true	userinfo.token.claim
052bc072-aaa4-42c3-8369-846f0821335d	locale	user.attribute
052bc072-aaa4-42c3-8369-846f0821335d	true	id.token.claim
052bc072-aaa4-42c3-8369-846f0821335d	true	access.token.claim
052bc072-aaa4-42c3-8369-846f0821335d	locale	claim.name
052bc072-aaa4-42c3-8369-846f0821335d	String	jsonType.label
0cff4674-e8c6-4a28-a87f-c2cd8b1e65e0	true	introspection.token.claim
0cff4674-e8c6-4a28-a87f-c2cd8b1e65e0	true	userinfo.token.claim
0cff4674-e8c6-4a28-a87f-c2cd8b1e65e0	lastName	user.attribute
0cff4674-e8c6-4a28-a87f-c2cd8b1e65e0	true	id.token.claim
0cff4674-e8c6-4a28-a87f-c2cd8b1e65e0	true	access.token.claim
0cff4674-e8c6-4a28-a87f-c2cd8b1e65e0	family_name	claim.name
0cff4674-e8c6-4a28-a87f-c2cd8b1e65e0	String	jsonType.label
0d48b94f-a98c-4905-b46a-d2dc5082f2b6	true	introspection.token.claim
0d48b94f-a98c-4905-b46a-d2dc5082f2b6	true	userinfo.token.claim
0d48b94f-a98c-4905-b46a-d2dc5082f2b6	birthdate	user.attribute
0d48b94f-a98c-4905-b46a-d2dc5082f2b6	true	id.token.claim
0d48b94f-a98c-4905-b46a-d2dc5082f2b6	true	access.token.claim
0d48b94f-a98c-4905-b46a-d2dc5082f2b6	birthdate	claim.name
0d48b94f-a98c-4905-b46a-d2dc5082f2b6	String	jsonType.label
13efa316-8a56-432f-bd3b-449f86cf5736	true	introspection.token.claim
13efa316-8a56-432f-bd3b-449f86cf5736	true	userinfo.token.claim
13efa316-8a56-432f-bd3b-449f86cf5736	picture	user.attribute
13efa316-8a56-432f-bd3b-449f86cf5736	true	id.token.claim
13efa316-8a56-432f-bd3b-449f86cf5736	true	access.token.claim
13efa316-8a56-432f-bd3b-449f86cf5736	picture	claim.name
13efa316-8a56-432f-bd3b-449f86cf5736	String	jsonType.label
295f471d-5169-4a6d-b468-c879c4657359	true	introspection.token.claim
295f471d-5169-4a6d-b468-c879c4657359	true	userinfo.token.claim
295f471d-5169-4a6d-b468-c879c4657359	firstName	user.attribute
295f471d-5169-4a6d-b468-c879c4657359	true	id.token.claim
295f471d-5169-4a6d-b468-c879c4657359	true	access.token.claim
295f471d-5169-4a6d-b468-c879c4657359	given_name	claim.name
295f471d-5169-4a6d-b468-c879c4657359	String	jsonType.label
72a91efb-303b-437a-b37a-67240cd16744	true	introspection.token.claim
72a91efb-303b-437a-b37a-67240cd16744	true	userinfo.token.claim
72a91efb-303b-437a-b37a-67240cd16744	zoneinfo	user.attribute
72a91efb-303b-437a-b37a-67240cd16744	true	id.token.claim
72a91efb-303b-437a-b37a-67240cd16744	true	access.token.claim
72a91efb-303b-437a-b37a-67240cd16744	zoneinfo	claim.name
72a91efb-303b-437a-b37a-67240cd16744	String	jsonType.label
87702e2b-535e-474b-8935-d2778fbdca6a	true	introspection.token.claim
87702e2b-535e-474b-8935-d2778fbdca6a	true	userinfo.token.claim
87702e2b-535e-474b-8935-d2778fbdca6a	nickname	user.attribute
87702e2b-535e-474b-8935-d2778fbdca6a	true	id.token.claim
87702e2b-535e-474b-8935-d2778fbdca6a	true	access.token.claim
87702e2b-535e-474b-8935-d2778fbdca6a	nickname	claim.name
87702e2b-535e-474b-8935-d2778fbdca6a	String	jsonType.label
891b3930-5845-4350-a986-fa3d5c8f8d41	true	introspection.token.claim
891b3930-5845-4350-a986-fa3d5c8f8d41	true	userinfo.token.claim
891b3930-5845-4350-a986-fa3d5c8f8d41	profile	user.attribute
891b3930-5845-4350-a986-fa3d5c8f8d41	true	id.token.claim
891b3930-5845-4350-a986-fa3d5c8f8d41	true	access.token.claim
891b3930-5845-4350-a986-fa3d5c8f8d41	profile	claim.name
891b3930-5845-4350-a986-fa3d5c8f8d41	String	jsonType.label
b2939249-9b45-4504-9a0c-69f20f3a57cb	true	introspection.token.claim
b2939249-9b45-4504-9a0c-69f20f3a57cb	true	userinfo.token.claim
b2939249-9b45-4504-9a0c-69f20f3a57cb	middleName	user.attribute
b2939249-9b45-4504-9a0c-69f20f3a57cb	true	id.token.claim
b2939249-9b45-4504-9a0c-69f20f3a57cb	true	access.token.claim
b2939249-9b45-4504-9a0c-69f20f3a57cb	middle_name	claim.name
b2939249-9b45-4504-9a0c-69f20f3a57cb	String	jsonType.label
b7b9f910-2082-403f-8ebd-11642bb21941	true	introspection.token.claim
b7b9f910-2082-403f-8ebd-11642bb21941	true	userinfo.token.claim
b7b9f910-2082-403f-8ebd-11642bb21941	username	user.attribute
b7b9f910-2082-403f-8ebd-11642bb21941	true	id.token.claim
b7b9f910-2082-403f-8ebd-11642bb21941	true	access.token.claim
b7b9f910-2082-403f-8ebd-11642bb21941	preferred_username	claim.name
b7b9f910-2082-403f-8ebd-11642bb21941	String	jsonType.label
d1af2f28-4c4a-4013-96da-29167f2c2cd3	true	introspection.token.claim
d1af2f28-4c4a-4013-96da-29167f2c2cd3	true	userinfo.token.claim
d1af2f28-4c4a-4013-96da-29167f2c2cd3	website	user.attribute
d1af2f28-4c4a-4013-96da-29167f2c2cd3	true	id.token.claim
d1af2f28-4c4a-4013-96da-29167f2c2cd3	true	access.token.claim
d1af2f28-4c4a-4013-96da-29167f2c2cd3	website	claim.name
d1af2f28-4c4a-4013-96da-29167f2c2cd3	String	jsonType.label
d6c5600f-c76c-43d8-bfe1-acb799cba33b	true	introspection.token.claim
d6c5600f-c76c-43d8-bfe1-acb799cba33b	true	userinfo.token.claim
d6c5600f-c76c-43d8-bfe1-acb799cba33b	gender	user.attribute
d6c5600f-c76c-43d8-bfe1-acb799cba33b	true	id.token.claim
d6c5600f-c76c-43d8-bfe1-acb799cba33b	true	access.token.claim
d6c5600f-c76c-43d8-bfe1-acb799cba33b	gender	claim.name
d6c5600f-c76c-43d8-bfe1-acb799cba33b	String	jsonType.label
f134e8f0-d2a7-4ac9-9e9e-b87a12481da2	true	introspection.token.claim
f134e8f0-d2a7-4ac9-9e9e-b87a12481da2	true	userinfo.token.claim
f134e8f0-d2a7-4ac9-9e9e-b87a12481da2	updatedAt	user.attribute
f134e8f0-d2a7-4ac9-9e9e-b87a12481da2	true	id.token.claim
f134e8f0-d2a7-4ac9-9e9e-b87a12481da2	true	access.token.claim
f134e8f0-d2a7-4ac9-9e9e-b87a12481da2	updated_at	claim.name
f134e8f0-d2a7-4ac9-9e9e-b87a12481da2	long	jsonType.label
f1f344c5-17ef-4eec-b299-8e0e647c7f48	true	introspection.token.claim
f1f344c5-17ef-4eec-b299-8e0e647c7f48	true	userinfo.token.claim
f1f344c5-17ef-4eec-b299-8e0e647c7f48	true	id.token.claim
f1f344c5-17ef-4eec-b299-8e0e647c7f48	true	access.token.claim
33c14e11-c592-41d6-b441-56180c1eb07d	true	introspection.token.claim
33c14e11-c592-41d6-b441-56180c1eb07d	true	userinfo.token.claim
33c14e11-c592-41d6-b441-56180c1eb07d	email	user.attribute
33c14e11-c592-41d6-b441-56180c1eb07d	true	id.token.claim
33c14e11-c592-41d6-b441-56180c1eb07d	true	access.token.claim
33c14e11-c592-41d6-b441-56180c1eb07d	email	claim.name
33c14e11-c592-41d6-b441-56180c1eb07d	String	jsonType.label
5f148ef4-5d2e-4fa6-94af-94560faa8c25	true	introspection.token.claim
5f148ef4-5d2e-4fa6-94af-94560faa8c25	true	userinfo.token.claim
5f148ef4-5d2e-4fa6-94af-94560faa8c25	emailVerified	user.attribute
5f148ef4-5d2e-4fa6-94af-94560faa8c25	true	id.token.claim
5f148ef4-5d2e-4fa6-94af-94560faa8c25	true	access.token.claim
5f148ef4-5d2e-4fa6-94af-94560faa8c25	email_verified	claim.name
5f148ef4-5d2e-4fa6-94af-94560faa8c25	boolean	jsonType.label
83d38e76-126e-4bee-a849-191962ff88db	formatted	user.attribute.formatted
83d38e76-126e-4bee-a849-191962ff88db	country	user.attribute.country
83d38e76-126e-4bee-a849-191962ff88db	true	introspection.token.claim
83d38e76-126e-4bee-a849-191962ff88db	postal_code	user.attribute.postal_code
83d38e76-126e-4bee-a849-191962ff88db	true	userinfo.token.claim
83d38e76-126e-4bee-a849-191962ff88db	street	user.attribute.street
83d38e76-126e-4bee-a849-191962ff88db	true	id.token.claim
83d38e76-126e-4bee-a849-191962ff88db	region	user.attribute.region
83d38e76-126e-4bee-a849-191962ff88db	true	access.token.claim
83d38e76-126e-4bee-a849-191962ff88db	locality	user.attribute.locality
0139f835-05b5-448d-9a78-38d1ba93bb69	true	introspection.token.claim
0139f835-05b5-448d-9a78-38d1ba93bb69	true	userinfo.token.claim
0139f835-05b5-448d-9a78-38d1ba93bb69	phoneNumberVerified	user.attribute
0139f835-05b5-448d-9a78-38d1ba93bb69	true	id.token.claim
0139f835-05b5-448d-9a78-38d1ba93bb69	true	access.token.claim
0139f835-05b5-448d-9a78-38d1ba93bb69	phone_number_verified	claim.name
0139f835-05b5-448d-9a78-38d1ba93bb69	boolean	jsonType.label
b5801cef-017a-4d83-b6cd-86c24fab0411	true	introspection.token.claim
b5801cef-017a-4d83-b6cd-86c24fab0411	true	userinfo.token.claim
b5801cef-017a-4d83-b6cd-86c24fab0411	phoneNumber	user.attribute
b5801cef-017a-4d83-b6cd-86c24fab0411	true	id.token.claim
b5801cef-017a-4d83-b6cd-86c24fab0411	true	access.token.claim
b5801cef-017a-4d83-b6cd-86c24fab0411	phone_number	claim.name
b5801cef-017a-4d83-b6cd-86c24fab0411	String	jsonType.label
5a015b6a-75d3-4195-a666-ce414724c941	true	introspection.token.claim
5a015b6a-75d3-4195-a666-ce414724c941	true	multivalued
5a015b6a-75d3-4195-a666-ce414724c941	foo	user.attribute
5a015b6a-75d3-4195-a666-ce414724c941	true	access.token.claim
5a015b6a-75d3-4195-a666-ce414724c941	resource_access.${client_id}.roles	claim.name
5a015b6a-75d3-4195-a666-ce414724c941	String	jsonType.label
720d8dbd-cab3-45f0-bc35-ead33be41638	true	introspection.token.claim
720d8dbd-cab3-45f0-bc35-ead33be41638	true	multivalued
720d8dbd-cab3-45f0-bc35-ead33be41638	foo	user.attribute
720d8dbd-cab3-45f0-bc35-ead33be41638	true	access.token.claim
720d8dbd-cab3-45f0-bc35-ead33be41638	realm_access.roles	claim.name
720d8dbd-cab3-45f0-bc35-ead33be41638	String	jsonType.label
f100c705-a6c1-4f57-b124-d07a3f8a700b	true	introspection.token.claim
f100c705-a6c1-4f57-b124-d07a3f8a700b	true	access.token.claim
5db1bec0-51e8-4aa0-9be2-53d53b03ea45	true	introspection.token.claim
5db1bec0-51e8-4aa0-9be2-53d53b03ea45	true	access.token.claim
a3b8eecf-847d-4376-aa52-43792c307725	true	introspection.token.claim
a3b8eecf-847d-4376-aa52-43792c307725	true	userinfo.token.claim
a3b8eecf-847d-4376-aa52-43792c307725	username	user.attribute
a3b8eecf-847d-4376-aa52-43792c307725	true	id.token.claim
a3b8eecf-847d-4376-aa52-43792c307725	true	access.token.claim
a3b8eecf-847d-4376-aa52-43792c307725	upn	claim.name
a3b8eecf-847d-4376-aa52-43792c307725	String	jsonType.label
f3209c03-040e-432d-81be-86948dd645b8	true	introspection.token.claim
f3209c03-040e-432d-81be-86948dd645b8	true	multivalued
f3209c03-040e-432d-81be-86948dd645b8	foo	user.attribute
f3209c03-040e-432d-81be-86948dd645b8	true	id.token.claim
f3209c03-040e-432d-81be-86948dd645b8	true	access.token.claim
f3209c03-040e-432d-81be-86948dd645b8	groups	claim.name
f3209c03-040e-432d-81be-86948dd645b8	String	jsonType.label
afe4097e-6ade-4169-96e4-b6d48c5ec24d	true	introspection.token.claim
afe4097e-6ade-4169-96e4-b6d48c5ec24d	true	id.token.claim
afe4097e-6ade-4169-96e4-b6d48c5ec24d	true	access.token.claim
7394fe60-84bc-44b6-8d52-f49d8c74aaec	AUTH_TIME	user.session.note
7394fe60-84bc-44b6-8d52-f49d8c74aaec	true	introspection.token.claim
7394fe60-84bc-44b6-8d52-f49d8c74aaec	true	id.token.claim
7394fe60-84bc-44b6-8d52-f49d8c74aaec	true	access.token.claim
7394fe60-84bc-44b6-8d52-f49d8c74aaec	auth_time	claim.name
7394fe60-84bc-44b6-8d52-f49d8c74aaec	long	jsonType.label
c271f03e-3b92-4444-9e5c-b9c2009f2720	true	introspection.token.claim
c271f03e-3b92-4444-9e5c-b9c2009f2720	true	access.token.claim
87ab876e-84db-4ff8-899a-ce267e2fa815	client_id	user.session.note
87ab876e-84db-4ff8-899a-ce267e2fa815	true	introspection.token.claim
87ab876e-84db-4ff8-899a-ce267e2fa815	true	id.token.claim
87ab876e-84db-4ff8-899a-ce267e2fa815	true	access.token.claim
87ab876e-84db-4ff8-899a-ce267e2fa815	client_id	claim.name
87ab876e-84db-4ff8-899a-ce267e2fa815	String	jsonType.label
bf7c17f9-1e74-403e-8fc5-b2e4bc3bab54	clientHost	user.session.note
bf7c17f9-1e74-403e-8fc5-b2e4bc3bab54	true	introspection.token.claim
bf7c17f9-1e74-403e-8fc5-b2e4bc3bab54	true	id.token.claim
bf7c17f9-1e74-403e-8fc5-b2e4bc3bab54	true	access.token.claim
bf7c17f9-1e74-403e-8fc5-b2e4bc3bab54	clientHost	claim.name
bf7c17f9-1e74-403e-8fc5-b2e4bc3bab54	String	jsonType.label
d9b4e0ce-a8db-4252-a13f-03ec368f74fd	clientAddress	user.session.note
d9b4e0ce-a8db-4252-a13f-03ec368f74fd	true	introspection.token.claim
d9b4e0ce-a8db-4252-a13f-03ec368f74fd	true	id.token.claim
d9b4e0ce-a8db-4252-a13f-03ec368f74fd	true	access.token.claim
d9b4e0ce-a8db-4252-a13f-03ec368f74fd	clientAddress	claim.name
d9b4e0ce-a8db-4252-a13f-03ec368f74fd	String	jsonType.label
c1822a12-c9a7-4e15-8be3-434bb029ca8e	true	introspection.token.claim
c1822a12-c9a7-4e15-8be3-434bb029ca8e	true	multivalued
c1822a12-c9a7-4e15-8be3-434bb029ca8e	true	id.token.claim
c1822a12-c9a7-4e15-8be3-434bb029ca8e	true	access.token.claim
c1822a12-c9a7-4e15-8be3-434bb029ca8e	organization	claim.name
c1822a12-c9a7-4e15-8be3-434bb029ca8e	String	jsonType.label
\.


--
-- Data for Name: realm; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm (id, access_code_lifespan, user_action_lifespan, access_token_lifespan, account_theme, admin_theme, email_theme, enabled, events_enabled, events_expiration, login_theme, name, not_before, password_policy, registration_allowed, remember_me, reset_password_allowed, social, ssl_required, sso_idle_timeout, sso_max_lifespan, update_profile_on_soc_login, verify_email, master_admin_client, login_lifespan, internationalization_enabled, default_locale, reg_email_as_username, admin_events_enabled, admin_events_details_enabled, edit_username_allowed, otp_policy_counter, otp_policy_window, otp_policy_period, otp_policy_digits, otp_policy_alg, otp_policy_type, browser_flow, registration_flow, direct_grant_flow, reset_credentials_flow, client_auth_flow, offline_session_idle_timeout, revoke_refresh_token, access_token_life_implicit, login_with_email_allowed, duplicate_emails_allowed, docker_auth_flow, refresh_token_max_reuse, allow_user_managed_access, sso_max_lifespan_remember_me, sso_idle_timeout_remember_me, default_role) FROM stdin;
46d739eb-6452-427a-9a80-318cfe0eb586	60	300	60	\N	\N	\N	t	f	0	\N	master	0	\N	f	f	f	f	EXTERNAL	1800	36000	f	f	d3cfbd72-eaad-442a-ac61-f5415c69c864	1800	f	\N	f	f	f	f	0	1	30	6	HmacSHA1	totp	1fd65591-d833-4cdb-8533-628e12f1c628	e4615ad3-c3d1-4485-92f9-a25015bb4e19	82dc911a-ff5e-4514-8021-ef911c6a3cc3	7aa2d84f-e447-4eff-867a-2cfae84fc031	c56846f4-4f19-4ae0-8b1c-c91a302a3d87	2592000	f	900	t	f	ba512456-3d2a-4ec3-bafd-baad4e94a1e4	0	f	0	0	060d3304-d2e0-488e-bc34-58bb8ca652f6
\.


--
-- Data for Name: realm_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_attribute (name, realm_id, value) FROM stdin;
_browser_header.contentSecurityPolicyReportOnly	46d739eb-6452-427a-9a80-318cfe0eb586	
_browser_header.xContentTypeOptions	46d739eb-6452-427a-9a80-318cfe0eb586	nosniff
_browser_header.referrerPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	no-referrer
_browser_header.xRobotsTag	46d739eb-6452-427a-9a80-318cfe0eb586	none
_browser_header.xFrameOptions	46d739eb-6452-427a-9a80-318cfe0eb586	SAMEORIGIN
_browser_header.contentSecurityPolicy	46d739eb-6452-427a-9a80-318cfe0eb586	frame-src 'self'; frame-ancestors 'self'; object-src 'none';
_browser_header.xXSSProtection	46d739eb-6452-427a-9a80-318cfe0eb586	1; mode=block
_browser_header.strictTransportSecurity	46d739eb-6452-427a-9a80-318cfe0eb586	max-age=31536000; includeSubDomains
bruteForceProtected	46d739eb-6452-427a-9a80-318cfe0eb586	false
permanentLockout	46d739eb-6452-427a-9a80-318cfe0eb586	false
maxTemporaryLockouts	46d739eb-6452-427a-9a80-318cfe0eb586	0
bruteForceStrategy	46d739eb-6452-427a-9a80-318cfe0eb586	MULTIPLE
maxFailureWaitSeconds	46d739eb-6452-427a-9a80-318cfe0eb586	900
minimumQuickLoginWaitSeconds	46d739eb-6452-427a-9a80-318cfe0eb586	60
waitIncrementSeconds	46d739eb-6452-427a-9a80-318cfe0eb586	60
quickLoginCheckMilliSeconds	46d739eb-6452-427a-9a80-318cfe0eb586	1000
maxDeltaTimeSeconds	46d739eb-6452-427a-9a80-318cfe0eb586	43200
failureFactor	46d739eb-6452-427a-9a80-318cfe0eb586	30
realmReusableOtpCode	46d739eb-6452-427a-9a80-318cfe0eb586	false
firstBrokerLoginFlowId	46d739eb-6452-427a-9a80-318cfe0eb586	0dd0b27e-cdf7-486e-848a-02dfa91c65d5
displayName	46d739eb-6452-427a-9a80-318cfe0eb586	Keycloak
displayNameHtml	46d739eb-6452-427a-9a80-318cfe0eb586	<div class="kc-logo-text"><span>Keycloak</span></div>
defaultSignatureAlgorithm	46d739eb-6452-427a-9a80-318cfe0eb586	RS256
offlineSessionMaxLifespanEnabled	46d739eb-6452-427a-9a80-318cfe0eb586	false
offlineSessionMaxLifespan	46d739eb-6452-427a-9a80-318cfe0eb586	5184000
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
46d739eb-6452-427a-9a80-318cfe0eb586	jboss-logging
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
password	password	t	t	46d739eb-6452-427a-9a80-318cfe0eb586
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
9a9e94d1-71b7-4243-9795-5e83b7eaebd8	/realms/master/account/*
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	/realms/master/account/*
e0617e93-1070-4068-a9c8-1890157e175b	/admin/master/console/*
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
f4ebd745-4e4e-4d82-9961-7dd6cc098db8	VERIFY_EMAIL	Verify Email	46d739eb-6452-427a-9a80-318cfe0eb586	t	f	VERIFY_EMAIL	50
d73dd6d1-fd0a-4e94-ad10-004eb0ec1e84	UPDATE_PROFILE	Update Profile	46d739eb-6452-427a-9a80-318cfe0eb586	t	f	UPDATE_PROFILE	40
c2ad6699-190f-49d7-8169-284905022e12	CONFIGURE_TOTP	Configure OTP	46d739eb-6452-427a-9a80-318cfe0eb586	t	f	CONFIGURE_TOTP	10
71544999-b7be-4196-a041-c082fe8b3e9b	UPDATE_PASSWORD	Update Password	46d739eb-6452-427a-9a80-318cfe0eb586	t	f	UPDATE_PASSWORD	30
040a6f22-53b4-4af8-ae97-cde69e8191d1	TERMS_AND_CONDITIONS	Terms and Conditions	46d739eb-6452-427a-9a80-318cfe0eb586	f	f	TERMS_AND_CONDITIONS	20
b03dc5f1-1a7c-43e1-be10-d967d09ea235	delete_account	Delete Account	46d739eb-6452-427a-9a80-318cfe0eb586	f	f	delete_account	60
fc92a5b9-b84d-4472-8f33-522c77ad7c29	delete_credential	Delete Credential	46d739eb-6452-427a-9a80-318cfe0eb586	t	f	delete_credential	100
a2058801-165e-4610-b84e-840ce10c696d	update_user_locale	Update User Locale	46d739eb-6452-427a-9a80-318cfe0eb586	t	f	update_user_locale	1000
746854a3-2419-4388-b148-45ec092b99c2	webauthn-register	Webauthn Register	46d739eb-6452-427a-9a80-318cfe0eb586	t	f	webauthn-register	70
76217237-1f7c-4975-be02-7f8d652cd70f	webauthn-register-passwordless	Webauthn Register Passwordless	46d739eb-6452-427a-9a80-318cfe0eb586	t	f	webauthn-register-passwordless	80
61b8f59d-0305-4f1c-9ad1-ff91ba568b97	VERIFY_PROFILE	Verify Profile	46d739eb-6452-427a-9a80-318cfe0eb586	t	f	VERIFY_PROFILE	90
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
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	ef53f20f-cd16-410c-bf2b-6e79c077faa4
fe1a0535-a72c-44c3-8dbe-5646af5a89bb	9711065e-a9bd-4b6c-9f55-da90ae3959e7
\.


--
-- Data for Name: scope_policy; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.scope_policy (scope_id, policy_id) FROM stdin;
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
e0617e93-1070-4068-a9c8-1890157e175b	+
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


