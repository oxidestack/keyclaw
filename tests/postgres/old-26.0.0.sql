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
    resource_type character varying(64)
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
-- Name: username_login_failure; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.username_login_failure (
    realm_id character varying(36) NOT NULL,
    username character varying(255) NOT NULL,
    failed_login_not_before integer,
    last_failure bigint,
    last_ip_failure character varying(255),
    num_failures integer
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

COPY public.admin_event_entity (id, admin_event_time, realm_id, operation_type, auth_realm_id, auth_client_id, auth_user_id, ip_address, resource_path, representation, error, resource_type) FROM stdin;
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
f19c5a94-6da8-404f-bd02-02e2b419f089	\N	auth-cookie	b5254078-db58-4514-957f-359883f24d5d	bafa7b49-c454-4f52-8dc4-7e1d6a93fd06	2	10	f	\N	\N
f2903805-a3c9-4d19-bd60-42641b096b18	\N	auth-spnego	b5254078-db58-4514-957f-359883f24d5d	bafa7b49-c454-4f52-8dc4-7e1d6a93fd06	3	20	f	\N	\N
3b2cb0fa-313e-4392-9258-90d8500cb039	\N	identity-provider-redirector	b5254078-db58-4514-957f-359883f24d5d	bafa7b49-c454-4f52-8dc4-7e1d6a93fd06	2	25	f	\N	\N
829c216c-a5e4-4249-8865-4adb8b163828	\N	\N	b5254078-db58-4514-957f-359883f24d5d	bafa7b49-c454-4f52-8dc4-7e1d6a93fd06	2	30	t	6d074a9e-e764-444f-9e94-1cde641a5eb6	\N
e424038e-933e-4938-b297-70505475fdc5	\N	auth-username-password-form	b5254078-db58-4514-957f-359883f24d5d	6d074a9e-e764-444f-9e94-1cde641a5eb6	0	10	f	\N	\N
c785ebbc-b678-4d84-8791-708308eb51f5	\N	\N	b5254078-db58-4514-957f-359883f24d5d	6d074a9e-e764-444f-9e94-1cde641a5eb6	1	20	t	2cccc9df-d504-4b8a-9545-f71ab636039e	\N
ad1d5b4e-a7b4-44a4-9c45-c6cb0ddd624e	\N	conditional-user-configured	b5254078-db58-4514-957f-359883f24d5d	2cccc9df-d504-4b8a-9545-f71ab636039e	0	10	f	\N	\N
274e19a7-9af3-478f-ac1d-4baafa96ae3f	\N	auth-otp-form	b5254078-db58-4514-957f-359883f24d5d	2cccc9df-d504-4b8a-9545-f71ab636039e	0	20	f	\N	\N
0229a015-beab-40a0-a535-4e4f515555ec	\N	direct-grant-validate-username	b5254078-db58-4514-957f-359883f24d5d	e733ae1b-57da-4d18-b57e-5bb228ed9b40	0	10	f	\N	\N
54234ad3-f9a4-4d5d-bef8-d3cbec06f3cc	\N	direct-grant-validate-password	b5254078-db58-4514-957f-359883f24d5d	e733ae1b-57da-4d18-b57e-5bb228ed9b40	0	20	f	\N	\N
1ce40bf2-6715-46ec-a99b-15ca890aa319	\N	\N	b5254078-db58-4514-957f-359883f24d5d	e733ae1b-57da-4d18-b57e-5bb228ed9b40	1	30	t	6656b468-aeff-4bf4-ac1c-e1925339f614	\N
70e4e42b-b2db-4d28-b1d9-65d720914a0d	\N	conditional-user-configured	b5254078-db58-4514-957f-359883f24d5d	6656b468-aeff-4bf4-ac1c-e1925339f614	0	10	f	\N	\N
a2c58249-fdb5-4909-ad1c-88d44598809d	\N	direct-grant-validate-otp	b5254078-db58-4514-957f-359883f24d5d	6656b468-aeff-4bf4-ac1c-e1925339f614	0	20	f	\N	\N
c5c2e76c-5560-46ad-9c5c-d88766495c0a	\N	registration-page-form	b5254078-db58-4514-957f-359883f24d5d	8453e54d-4c70-4c85-90a8-56cf057f6f44	0	10	t	9c6ed818-3012-499e-bae6-af1515303af4	\N
7cd1d23b-a47d-45f1-906e-16a7e886e247	\N	registration-user-creation	b5254078-db58-4514-957f-359883f24d5d	9c6ed818-3012-499e-bae6-af1515303af4	0	20	f	\N	\N
036a7917-3994-4f90-b02e-a284165cdc29	\N	registration-password-action	b5254078-db58-4514-957f-359883f24d5d	9c6ed818-3012-499e-bae6-af1515303af4	0	50	f	\N	\N
2ec87d87-d487-470f-ab21-6ef15148be6f	\N	registration-recaptcha-action	b5254078-db58-4514-957f-359883f24d5d	9c6ed818-3012-499e-bae6-af1515303af4	3	60	f	\N	\N
b2481acb-75df-4c59-96f2-7b058319b098	\N	registration-terms-and-conditions	b5254078-db58-4514-957f-359883f24d5d	9c6ed818-3012-499e-bae6-af1515303af4	3	70	f	\N	\N
a21eb89b-6448-475c-9613-9343d6a0da0f	\N	reset-credentials-choose-user	b5254078-db58-4514-957f-359883f24d5d	8537cf5b-2484-4fdb-a39b-88d45061a788	0	10	f	\N	\N
c9f2a1fd-e5d6-4c0f-8aea-75a33529899a	\N	reset-credential-email	b5254078-db58-4514-957f-359883f24d5d	8537cf5b-2484-4fdb-a39b-88d45061a788	0	20	f	\N	\N
c44c0ef4-ffab-4ef9-961f-5131102e8571	\N	reset-password	b5254078-db58-4514-957f-359883f24d5d	8537cf5b-2484-4fdb-a39b-88d45061a788	0	30	f	\N	\N
a18c22dc-e800-451d-8cb3-b5b42d55f95d	\N	\N	b5254078-db58-4514-957f-359883f24d5d	8537cf5b-2484-4fdb-a39b-88d45061a788	1	40	t	818a543b-7874-4e9a-8bf6-b14f8f8356df	\N
b9d250a0-2ee1-4d3c-a4bc-97906fbb12fa	\N	conditional-user-configured	b5254078-db58-4514-957f-359883f24d5d	818a543b-7874-4e9a-8bf6-b14f8f8356df	0	10	f	\N	\N
e8d48d01-6b6b-4f1c-922c-503de1461db5	\N	reset-otp	b5254078-db58-4514-957f-359883f24d5d	818a543b-7874-4e9a-8bf6-b14f8f8356df	0	20	f	\N	\N
ab780485-bdb0-4615-bc35-c368cf9da260	\N	client-secret	b5254078-db58-4514-957f-359883f24d5d	87962fe4-fc11-465b-8fc2-5c4f81515031	2	10	f	\N	\N
826e5299-2c51-4e7d-ab7d-3c319459196d	\N	client-jwt	b5254078-db58-4514-957f-359883f24d5d	87962fe4-fc11-465b-8fc2-5c4f81515031	2	20	f	\N	\N
0b236ca3-99cc-4175-9374-3012b6a9b5f9	\N	client-secret-jwt	b5254078-db58-4514-957f-359883f24d5d	87962fe4-fc11-465b-8fc2-5c4f81515031	2	30	f	\N	\N
265d8760-854a-4bc2-8335-8c293c28652d	\N	client-x509	b5254078-db58-4514-957f-359883f24d5d	87962fe4-fc11-465b-8fc2-5c4f81515031	2	40	f	\N	\N
38be2eda-8680-4ca4-989a-1df5269921fd	\N	idp-review-profile	b5254078-db58-4514-957f-359883f24d5d	9603aaf0-84d9-43cb-b59b-0787d6b2705a	0	10	f	\N	fde2717a-028b-4ac4-9fee-c0e47ba0c9cc
d698478f-da61-464c-9001-2b7dd5d216a0	\N	\N	b5254078-db58-4514-957f-359883f24d5d	9603aaf0-84d9-43cb-b59b-0787d6b2705a	0	20	t	43448278-e73f-4284-a9c2-98cb0946032c	\N
b88841b0-3429-42ab-a7ee-0ed2051b71fe	\N	idp-create-user-if-unique	b5254078-db58-4514-957f-359883f24d5d	43448278-e73f-4284-a9c2-98cb0946032c	2	10	f	\N	b9dacb62-2fb8-4d61-baaa-fbc7efdfd231
4e676705-44ca-4d2b-9204-2cc7331bcef6	\N	\N	b5254078-db58-4514-957f-359883f24d5d	43448278-e73f-4284-a9c2-98cb0946032c	2	20	t	9438c0d2-381c-4738-af9c-b130eee957f8	\N
b1497e7e-84e0-475b-b914-9a356a3e3faa	\N	idp-confirm-link	b5254078-db58-4514-957f-359883f24d5d	9438c0d2-381c-4738-af9c-b130eee957f8	0	10	f	\N	\N
bbcc32aa-c2e1-40a8-a295-475321003d12	\N	\N	b5254078-db58-4514-957f-359883f24d5d	9438c0d2-381c-4738-af9c-b130eee957f8	0	20	t	3cb9a9a7-8f49-412b-b938-3b40704b6b93	\N
f58c6342-7e02-4139-a049-10244861c9b9	\N	idp-email-verification	b5254078-db58-4514-957f-359883f24d5d	3cb9a9a7-8f49-412b-b938-3b40704b6b93	2	10	f	\N	\N
6e61a493-f43b-437a-967d-66cbf760ddcb	\N	\N	b5254078-db58-4514-957f-359883f24d5d	3cb9a9a7-8f49-412b-b938-3b40704b6b93	2	20	t	b338e81a-a25e-4992-bda0-f4e3eabc2ed4	\N
3ac8742e-1911-47cd-b11e-cbb239693500	\N	idp-username-password-form	b5254078-db58-4514-957f-359883f24d5d	b338e81a-a25e-4992-bda0-f4e3eabc2ed4	0	10	f	\N	\N
de58a465-d4b9-46b1-b338-1f369d9a2a28	\N	\N	b5254078-db58-4514-957f-359883f24d5d	b338e81a-a25e-4992-bda0-f4e3eabc2ed4	1	20	t	93d540f1-6053-4910-88fd-74920a3a613c	\N
2f0d422f-886f-48a4-a98b-ff1ac5b70626	\N	conditional-user-configured	b5254078-db58-4514-957f-359883f24d5d	93d540f1-6053-4910-88fd-74920a3a613c	0	10	f	\N	\N
f2e0bb48-90cc-448f-ac20-db5c9ffb9bf5	\N	auth-otp-form	b5254078-db58-4514-957f-359883f24d5d	93d540f1-6053-4910-88fd-74920a3a613c	0	20	f	\N	\N
b6bf8e8d-caf4-4718-b729-7853f6cddad2	\N	http-basic-authenticator	b5254078-db58-4514-957f-359883f24d5d	b84a7730-2ceb-4853-8941-b3b95e5d9eaa	0	10	f	\N	\N
59979fbd-dcae-43dc-8bdb-4fb2cf35fa27	\N	docker-http-basic-authenticator	b5254078-db58-4514-957f-359883f24d5d	e5170967-ea8c-49d7-9614-5dadf7096466	0	10	f	\N	\N
\.


--
-- Data for Name: authentication_flow; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_flow (id, alias, description, realm_id, provider_id, top_level, built_in) FROM stdin;
bafa7b49-c454-4f52-8dc4-7e1d6a93fd06	browser	Browser based authentication	b5254078-db58-4514-957f-359883f24d5d	basic-flow	t	t
6d074a9e-e764-444f-9e94-1cde641a5eb6	forms	Username, password, otp and other auth forms.	b5254078-db58-4514-957f-359883f24d5d	basic-flow	f	t
2cccc9df-d504-4b8a-9545-f71ab636039e	Browser - Conditional OTP	Flow to determine if the OTP is required for the authentication	b5254078-db58-4514-957f-359883f24d5d	basic-flow	f	t
e733ae1b-57da-4d18-b57e-5bb228ed9b40	direct grant	OpenID Connect Resource Owner Grant	b5254078-db58-4514-957f-359883f24d5d	basic-flow	t	t
6656b468-aeff-4bf4-ac1c-e1925339f614	Direct Grant - Conditional OTP	Flow to determine if the OTP is required for the authentication	b5254078-db58-4514-957f-359883f24d5d	basic-flow	f	t
8453e54d-4c70-4c85-90a8-56cf057f6f44	registration	Registration flow	b5254078-db58-4514-957f-359883f24d5d	basic-flow	t	t
9c6ed818-3012-499e-bae6-af1515303af4	registration form	Registration form	b5254078-db58-4514-957f-359883f24d5d	form-flow	f	t
8537cf5b-2484-4fdb-a39b-88d45061a788	reset credentials	Reset credentials for a user if they forgot their password or something	b5254078-db58-4514-957f-359883f24d5d	basic-flow	t	t
818a543b-7874-4e9a-8bf6-b14f8f8356df	Reset - Conditional OTP	Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.	b5254078-db58-4514-957f-359883f24d5d	basic-flow	f	t
87962fe4-fc11-465b-8fc2-5c4f81515031	clients	Base authentication for clients	b5254078-db58-4514-957f-359883f24d5d	client-flow	t	t
9603aaf0-84d9-43cb-b59b-0787d6b2705a	first broker login	Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account	b5254078-db58-4514-957f-359883f24d5d	basic-flow	t	t
43448278-e73f-4284-a9c2-98cb0946032c	User creation or linking	Flow for the existing/non-existing user alternatives	b5254078-db58-4514-957f-359883f24d5d	basic-flow	f	t
9438c0d2-381c-4738-af9c-b130eee957f8	Handle Existing Account	Handle what to do if there is existing account with same email/username like authenticated identity provider	b5254078-db58-4514-957f-359883f24d5d	basic-flow	f	t
3cb9a9a7-8f49-412b-b938-3b40704b6b93	Account verification options	Method with which to verity the existing account	b5254078-db58-4514-957f-359883f24d5d	basic-flow	f	t
b338e81a-a25e-4992-bda0-f4e3eabc2ed4	Verify Existing Account by Re-authentication	Reauthentication of existing account	b5254078-db58-4514-957f-359883f24d5d	basic-flow	f	t
93d540f1-6053-4910-88fd-74920a3a613c	First broker login - Conditional OTP	Flow to determine if the OTP is required for the authentication	b5254078-db58-4514-957f-359883f24d5d	basic-flow	f	t
b84a7730-2ceb-4853-8941-b3b95e5d9eaa	saml ecp	SAML ECP Profile Authentication Flow	b5254078-db58-4514-957f-359883f24d5d	basic-flow	t	t
e5170967-ea8c-49d7-9614-5dadf7096466	docker auth	Used by Docker clients to authenticate against the IDP	b5254078-db58-4514-957f-359883f24d5d	basic-flow	t	t
\.


--
-- Data for Name: authenticator_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config (id, alias, realm_id) FROM stdin;
fde2717a-028b-4ac4-9fee-c0e47ba0c9cc	review profile config	b5254078-db58-4514-957f-359883f24d5d
b9dacb62-2fb8-4d61-baaa-fbc7efdfd231	create unique user config	b5254078-db58-4514-957f-359883f24d5d
\.


--
-- Data for Name: authenticator_config_entry; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config_entry (authenticator_id, value, name) FROM stdin;
b9dacb62-2fb8-4d61-baaa-fbc7efdfd231	false	require.password.update.after.registration
fde2717a-028b-4ac4-9fee-c0e47ba0c9cc	missing	update.profile.on.first.login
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
fe30d629-7532-422b-b936-55c9b536ce72	t	f	master-realm	0	f	\N	\N	t	\N	f	b5254078-db58-4514-957f-359883f24d5d	\N	0	f	f	master Realm	f	client-secret	\N	\N	\N	t	f	f	f
8eb37595-0e2a-407f-b678-0adbc358a3cf	t	f	account	0	t	\N	/realms/master/account/	f	\N	f	b5254078-db58-4514-957f-359883f24d5d	openid-connect	0	f	f	${client_account}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
4060f6fc-3444-45a9-8df4-2266df3e4631	t	f	account-console	0	t	\N	/realms/master/account/	f	\N	f	b5254078-db58-4514-957f-359883f24d5d	openid-connect	0	f	f	${client_account-console}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	t	f	broker	0	f	\N	\N	t	\N	f	b5254078-db58-4514-957f-359883f24d5d	openid-connect	0	f	f	${client_broker}	f	client-secret	\N	\N	\N	t	f	f	f
49c60472-6abf-4e4e-9276-94c2ce99d87c	t	t	security-admin-console	0	t	\N	/admin/master/console/	f	\N	f	b5254078-db58-4514-957f-359883f24d5d	openid-connect	0	f	f	${client_security-admin-console}	f	client-secret	${authAdminUrl}	\N	\N	t	f	f	f
13524473-36bf-4ded-87ec-7a3f2761504c	t	t	admin-cli	0	t	\N	\N	f	\N	f	b5254078-db58-4514-957f-359883f24d5d	openid-connect	0	f	f	${client_admin-cli}	f	client-secret	\N	\N	\N	f	f	t	f
11111111-1111-4111-8111-111111111111	t	f	saml-client	0	t	\N	/realms/master/account/	f	\N	f	b5254078-db58-4514-957f-359883f24d5d	saml	0	f	f	saml-client	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
\.


--
-- Data for Name: client_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_attributes (client_id, name, value) FROM stdin;
8eb37595-0e2a-407f-b678-0adbc358a3cf	post.logout.redirect.uris	+
4060f6fc-3444-45a9-8df4-2266df3e4631	post.logout.redirect.uris	+
4060f6fc-3444-45a9-8df4-2266df3e4631	pkce.code.challenge.method	S256
49c60472-6abf-4e4e-9276-94c2ce99d87c	post.logout.redirect.uris	+
49c60472-6abf-4e4e-9276-94c2ce99d87c	pkce.code.challenge.method	S256
49c60472-6abf-4e4e-9276-94c2ce99d87c	client.use.lightweight.access.token.enabled	true
13524473-36bf-4ded-87ec-7a3f2761504c	client.use.lightweight.access.token.enabled	true
11111111-1111-4111-8111-111111111111	saml.encryption.algorithm	custom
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
4a5698d2-8bbf-4329-83ad-08f132859d99	offline_access	b5254078-db58-4514-957f-359883f24d5d	OpenID Connect built-in scope: offline_access	openid-connect
78b024af-9dc6-4045-ab7c-6f0f02808f76	role_list	b5254078-db58-4514-957f-359883f24d5d	SAML role list	saml
049c8fed-a64b-4164-9261-47357e2823c8	saml_organization	b5254078-db58-4514-957f-359883f24d5d	Organization Membership	saml
4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	profile	b5254078-db58-4514-957f-359883f24d5d	OpenID Connect built-in scope: profile	openid-connect
d20311cd-41fe-4c63-9a9d-3387acd7e23f	email	b5254078-db58-4514-957f-359883f24d5d	OpenID Connect built-in scope: email	openid-connect
fabff712-d65c-48cb-8658-0f2a1992960b	address	b5254078-db58-4514-957f-359883f24d5d	OpenID Connect built-in scope: address	openid-connect
83c82161-79df-4db2-90b0-8732d481128a	phone	b5254078-db58-4514-957f-359883f24d5d	OpenID Connect built-in scope: phone	openid-connect
e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	roles	b5254078-db58-4514-957f-359883f24d5d	OpenID Connect scope for add user roles to the access token	openid-connect
58c087bf-f666-4e3c-bc50-65a281969afe	web-origins	b5254078-db58-4514-957f-359883f24d5d	OpenID Connect scope for add allowed web origins to the access token	openid-connect
78e60a5d-f5e1-4599-a9fd-d7650c4bede7	microprofile-jwt	b5254078-db58-4514-957f-359883f24d5d	Microprofile - JWT built-in scope	openid-connect
72ce5438-0d41-4413-9e49-45220db0f77f	acr	b5254078-db58-4514-957f-359883f24d5d	OpenID Connect scope for add acr (authentication context class reference) to the token	openid-connect
208c5e9d-49a9-42b2-afff-7141cc47098d	basic	b5254078-db58-4514-957f-359883f24d5d	OpenID Connect scope for add all basic claims to the token	openid-connect
890640c0-b4f4-4674-b0c2-5e4ae6adb179	organization	b5254078-db58-4514-957f-359883f24d5d	Additional claims about the organization a subject belongs to	openid-connect
\.


--
-- Data for Name: client_scope_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_attributes (scope_id, value, name) FROM stdin;
4a5698d2-8bbf-4329-83ad-08f132859d99	true	display.on.consent.screen
4a5698d2-8bbf-4329-83ad-08f132859d99	${offlineAccessScopeConsentText}	consent.screen.text
78b024af-9dc6-4045-ab7c-6f0f02808f76	true	display.on.consent.screen
78b024af-9dc6-4045-ab7c-6f0f02808f76	${samlRoleListScopeConsentText}	consent.screen.text
049c8fed-a64b-4164-9261-47357e2823c8	false	display.on.consent.screen
4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	true	display.on.consent.screen
4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	${profileScopeConsentText}	consent.screen.text
4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	true	include.in.token.scope
d20311cd-41fe-4c63-9a9d-3387acd7e23f	true	display.on.consent.screen
d20311cd-41fe-4c63-9a9d-3387acd7e23f	${emailScopeConsentText}	consent.screen.text
d20311cd-41fe-4c63-9a9d-3387acd7e23f	true	include.in.token.scope
fabff712-d65c-48cb-8658-0f2a1992960b	true	display.on.consent.screen
fabff712-d65c-48cb-8658-0f2a1992960b	${addressScopeConsentText}	consent.screen.text
fabff712-d65c-48cb-8658-0f2a1992960b	true	include.in.token.scope
83c82161-79df-4db2-90b0-8732d481128a	true	display.on.consent.screen
83c82161-79df-4db2-90b0-8732d481128a	${phoneScopeConsentText}	consent.screen.text
83c82161-79df-4db2-90b0-8732d481128a	true	include.in.token.scope
e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	true	display.on.consent.screen
e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	${rolesScopeConsentText}	consent.screen.text
e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	false	include.in.token.scope
58c087bf-f666-4e3c-bc50-65a281969afe	false	display.on.consent.screen
58c087bf-f666-4e3c-bc50-65a281969afe		consent.screen.text
58c087bf-f666-4e3c-bc50-65a281969afe	false	include.in.token.scope
78e60a5d-f5e1-4599-a9fd-d7650c4bede7	false	display.on.consent.screen
78e60a5d-f5e1-4599-a9fd-d7650c4bede7	true	include.in.token.scope
72ce5438-0d41-4413-9e49-45220db0f77f	false	display.on.consent.screen
72ce5438-0d41-4413-9e49-45220db0f77f	false	include.in.token.scope
208c5e9d-49a9-42b2-afff-7141cc47098d	false	display.on.consent.screen
208c5e9d-49a9-42b2-afff-7141cc47098d	false	include.in.token.scope
890640c0-b4f4-4674-b0c2-5e4ae6adb179	true	display.on.consent.screen
890640c0-b4f4-4674-b0c2-5e4ae6adb179	${organizationScopeConsentText}	consent.screen.text
890640c0-b4f4-4674-b0c2-5e4ae6adb179	true	include.in.token.scope
\.


--
-- Data for Name: client_scope_client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_client (client_id, scope_id, default_scope) FROM stdin;
8eb37595-0e2a-407f-b678-0adbc358a3cf	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	t
8eb37595-0e2a-407f-b678-0adbc358a3cf	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	t
8eb37595-0e2a-407f-b678-0adbc358a3cf	72ce5438-0d41-4413-9e49-45220db0f77f	t
8eb37595-0e2a-407f-b678-0adbc358a3cf	d20311cd-41fe-4c63-9a9d-3387acd7e23f	t
8eb37595-0e2a-407f-b678-0adbc358a3cf	58c087bf-f666-4e3c-bc50-65a281969afe	t
8eb37595-0e2a-407f-b678-0adbc358a3cf	208c5e9d-49a9-42b2-afff-7141cc47098d	t
8eb37595-0e2a-407f-b678-0adbc358a3cf	83c82161-79df-4db2-90b0-8732d481128a	f
8eb37595-0e2a-407f-b678-0adbc358a3cf	4a5698d2-8bbf-4329-83ad-08f132859d99	f
8eb37595-0e2a-407f-b678-0adbc358a3cf	890640c0-b4f4-4674-b0c2-5e4ae6adb179	f
8eb37595-0e2a-407f-b678-0adbc358a3cf	fabff712-d65c-48cb-8658-0f2a1992960b	f
8eb37595-0e2a-407f-b678-0adbc358a3cf	78e60a5d-f5e1-4599-a9fd-d7650c4bede7	f
4060f6fc-3444-45a9-8df4-2266df3e4631	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	t
4060f6fc-3444-45a9-8df4-2266df3e4631	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	t
4060f6fc-3444-45a9-8df4-2266df3e4631	72ce5438-0d41-4413-9e49-45220db0f77f	t
4060f6fc-3444-45a9-8df4-2266df3e4631	d20311cd-41fe-4c63-9a9d-3387acd7e23f	t
4060f6fc-3444-45a9-8df4-2266df3e4631	58c087bf-f666-4e3c-bc50-65a281969afe	t
4060f6fc-3444-45a9-8df4-2266df3e4631	208c5e9d-49a9-42b2-afff-7141cc47098d	t
4060f6fc-3444-45a9-8df4-2266df3e4631	83c82161-79df-4db2-90b0-8732d481128a	f
4060f6fc-3444-45a9-8df4-2266df3e4631	4a5698d2-8bbf-4329-83ad-08f132859d99	f
4060f6fc-3444-45a9-8df4-2266df3e4631	890640c0-b4f4-4674-b0c2-5e4ae6adb179	f
4060f6fc-3444-45a9-8df4-2266df3e4631	fabff712-d65c-48cb-8658-0f2a1992960b	f
4060f6fc-3444-45a9-8df4-2266df3e4631	78e60a5d-f5e1-4599-a9fd-d7650c4bede7	f
13524473-36bf-4ded-87ec-7a3f2761504c	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	t
13524473-36bf-4ded-87ec-7a3f2761504c	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	t
13524473-36bf-4ded-87ec-7a3f2761504c	72ce5438-0d41-4413-9e49-45220db0f77f	t
13524473-36bf-4ded-87ec-7a3f2761504c	d20311cd-41fe-4c63-9a9d-3387acd7e23f	t
13524473-36bf-4ded-87ec-7a3f2761504c	58c087bf-f666-4e3c-bc50-65a281969afe	t
13524473-36bf-4ded-87ec-7a3f2761504c	208c5e9d-49a9-42b2-afff-7141cc47098d	t
13524473-36bf-4ded-87ec-7a3f2761504c	83c82161-79df-4db2-90b0-8732d481128a	f
13524473-36bf-4ded-87ec-7a3f2761504c	4a5698d2-8bbf-4329-83ad-08f132859d99	f
13524473-36bf-4ded-87ec-7a3f2761504c	890640c0-b4f4-4674-b0c2-5e4ae6adb179	f
13524473-36bf-4ded-87ec-7a3f2761504c	fabff712-d65c-48cb-8658-0f2a1992960b	f
13524473-36bf-4ded-87ec-7a3f2761504c	78e60a5d-f5e1-4599-a9fd-d7650c4bede7	f
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	t
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	t
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	72ce5438-0d41-4413-9e49-45220db0f77f	t
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	d20311cd-41fe-4c63-9a9d-3387acd7e23f	t
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	58c087bf-f666-4e3c-bc50-65a281969afe	t
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	208c5e9d-49a9-42b2-afff-7141cc47098d	t
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	83c82161-79df-4db2-90b0-8732d481128a	f
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	4a5698d2-8bbf-4329-83ad-08f132859d99	f
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	890640c0-b4f4-4674-b0c2-5e4ae6adb179	f
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	fabff712-d65c-48cb-8658-0f2a1992960b	f
ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	78e60a5d-f5e1-4599-a9fd-d7650c4bede7	f
fe30d629-7532-422b-b936-55c9b536ce72	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	t
fe30d629-7532-422b-b936-55c9b536ce72	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	t
fe30d629-7532-422b-b936-55c9b536ce72	72ce5438-0d41-4413-9e49-45220db0f77f	t
fe30d629-7532-422b-b936-55c9b536ce72	d20311cd-41fe-4c63-9a9d-3387acd7e23f	t
fe30d629-7532-422b-b936-55c9b536ce72	58c087bf-f666-4e3c-bc50-65a281969afe	t
fe30d629-7532-422b-b936-55c9b536ce72	208c5e9d-49a9-42b2-afff-7141cc47098d	t
fe30d629-7532-422b-b936-55c9b536ce72	83c82161-79df-4db2-90b0-8732d481128a	f
fe30d629-7532-422b-b936-55c9b536ce72	4a5698d2-8bbf-4329-83ad-08f132859d99	f
fe30d629-7532-422b-b936-55c9b536ce72	890640c0-b4f4-4674-b0c2-5e4ae6adb179	f
fe30d629-7532-422b-b936-55c9b536ce72	fabff712-d65c-48cb-8658-0f2a1992960b	f
fe30d629-7532-422b-b936-55c9b536ce72	78e60a5d-f5e1-4599-a9fd-d7650c4bede7	f
49c60472-6abf-4e4e-9276-94c2ce99d87c	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	t
49c60472-6abf-4e4e-9276-94c2ce99d87c	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	t
49c60472-6abf-4e4e-9276-94c2ce99d87c	72ce5438-0d41-4413-9e49-45220db0f77f	t
49c60472-6abf-4e4e-9276-94c2ce99d87c	d20311cd-41fe-4c63-9a9d-3387acd7e23f	t
49c60472-6abf-4e4e-9276-94c2ce99d87c	58c087bf-f666-4e3c-bc50-65a281969afe	t
49c60472-6abf-4e4e-9276-94c2ce99d87c	208c5e9d-49a9-42b2-afff-7141cc47098d	t
49c60472-6abf-4e4e-9276-94c2ce99d87c	83c82161-79df-4db2-90b0-8732d481128a	f
49c60472-6abf-4e4e-9276-94c2ce99d87c	4a5698d2-8bbf-4329-83ad-08f132859d99	f
49c60472-6abf-4e4e-9276-94c2ce99d87c	890640c0-b4f4-4674-b0c2-5e4ae6adb179	f
49c60472-6abf-4e4e-9276-94c2ce99d87c	fabff712-d65c-48cb-8658-0f2a1992960b	f
49c60472-6abf-4e4e-9276-94c2ce99d87c	78e60a5d-f5e1-4599-a9fd-d7650c4bede7	f
\.


--
-- Data for Name: client_scope_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_role_mapping (scope_id, role_id) FROM stdin;
4a5698d2-8bbf-4329-83ad-08f132859d99	97d1d135-720a-491a-a943-80d33f3c890c
\.


--
-- Data for Name: component; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component (id, name, parent_id, provider_id, provider_type, realm_id, sub_type) FROM stdin;
38c3a47e-a8f1-4b30-8eee-a2781a2b9226	Trusted Hosts	b5254078-db58-4514-957f-359883f24d5d	trusted-hosts	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b5254078-db58-4514-957f-359883f24d5d	anonymous
ce6c872e-d1ad-45a3-9a93-58c5d8c99f15	Consent Required	b5254078-db58-4514-957f-359883f24d5d	consent-required	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b5254078-db58-4514-957f-359883f24d5d	anonymous
dd953392-eed0-4339-a68b-e2d9d6fdf347	Full Scope Disabled	b5254078-db58-4514-957f-359883f24d5d	scope	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b5254078-db58-4514-957f-359883f24d5d	anonymous
c30802f8-a53a-48b7-b789-3bf1dd6edc54	Max Clients Limit	b5254078-db58-4514-957f-359883f24d5d	max-clients	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b5254078-db58-4514-957f-359883f24d5d	anonymous
fc8a041b-d5d9-474c-9d24-634f64817cb0	Allowed Protocol Mapper Types	b5254078-db58-4514-957f-359883f24d5d	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b5254078-db58-4514-957f-359883f24d5d	anonymous
3dfbd861-5e1b-486a-b614-bd13318fbf58	Allowed Client Scopes	b5254078-db58-4514-957f-359883f24d5d	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b5254078-db58-4514-957f-359883f24d5d	anonymous
47785cad-ab8d-4940-b2f6-5c42973bd886	Allowed Protocol Mapper Types	b5254078-db58-4514-957f-359883f24d5d	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b5254078-db58-4514-957f-359883f24d5d	authenticated
e19e88da-7535-4d2c-ab5a-3b2e5f0a77d7	Allowed Client Scopes	b5254078-db58-4514-957f-359883f24d5d	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b5254078-db58-4514-957f-359883f24d5d	authenticated
dfc5ae1d-fa85-4994-9b74-f2973683d898	rsa-generated	b5254078-db58-4514-957f-359883f24d5d	rsa-generated	org.keycloak.keys.KeyProvider	b5254078-db58-4514-957f-359883f24d5d	\N
bb1b8eb6-37df-49b2-ae2f-1e1461fd898f	rsa-enc-generated	b5254078-db58-4514-957f-359883f24d5d	rsa-enc-generated	org.keycloak.keys.KeyProvider	b5254078-db58-4514-957f-359883f24d5d	\N
f7784205-aba6-4f76-a21a-671ad752ee92	hmac-generated-hs512	b5254078-db58-4514-957f-359883f24d5d	hmac-generated	org.keycloak.keys.KeyProvider	b5254078-db58-4514-957f-359883f24d5d	\N
42b1251a-5fcd-41a7-9244-4e4a8a59d251	aes-generated	b5254078-db58-4514-957f-359883f24d5d	aes-generated	org.keycloak.keys.KeyProvider	b5254078-db58-4514-957f-359883f24d5d	\N
27e2f787-91af-40d8-a69a-8848d52097e9	\N	b5254078-db58-4514-957f-359883f24d5d	declarative-user-profile	org.keycloak.userprofile.UserProfileProvider	b5254078-db58-4514-957f-359883f24d5d	\N
\.


--
-- Data for Name: component_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component_config (id, component_id, name, value) FROM stdin;
6a750e62-807d-49d3-84b7-835d3c714581	38c3a47e-a8f1-4b30-8eee-a2781a2b9226	client-uris-must-match	true
ca0faabd-57ea-4c7f-97ba-459c0fa44e97	38c3a47e-a8f1-4b30-8eee-a2781a2b9226	host-sending-registration-request-must-match	true
9c05a930-b869-4f66-83d6-757d2ec8cb38	c30802f8-a53a-48b7-b789-3bf1dd6edc54	max-clients	200
c3bac078-cb7d-45dc-9a43-e68438987c86	47785cad-ab8d-4940-b2f6-5c42973bd886	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
70af6886-0385-47b9-bf5a-f17eb58e4f88	47785cad-ab8d-4940-b2f6-5c42973bd886	allowed-protocol-mapper-types	saml-role-list-mapper
fc03dd3b-4127-41fd-834a-b8e62e528afe	47785cad-ab8d-4940-b2f6-5c42973bd886	allowed-protocol-mapper-types	saml-user-attribute-mapper
2f7ac9ce-27e1-4646-aa9c-89a031950e5b	47785cad-ab8d-4940-b2f6-5c42973bd886	allowed-protocol-mapper-types	oidc-address-mapper
b32aaaa8-254c-4fe0-9fda-cd2ecbdb50dd	47785cad-ab8d-4940-b2f6-5c42973bd886	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
c7337302-48c2-4131-bb0f-df5cdd031f19	47785cad-ab8d-4940-b2f6-5c42973bd886	allowed-protocol-mapper-types	oidc-full-name-mapper
7c970c2d-0612-4b85-af83-74f978e9e71a	47785cad-ab8d-4940-b2f6-5c42973bd886	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
7e653d43-5c14-464b-b8d7-66c9bf2eca58	47785cad-ab8d-4940-b2f6-5c42973bd886	allowed-protocol-mapper-types	saml-user-property-mapper
5d724f0d-824f-46b8-9afa-530d7f3780a4	fc8a041b-d5d9-474c-9d24-634f64817cb0	allowed-protocol-mapper-types	oidc-full-name-mapper
b08f6810-86ba-417f-820c-4a9e5e901e9b	fc8a041b-d5d9-474c-9d24-634f64817cb0	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
703c31c1-b815-4600-a2ac-532ec839a034	fc8a041b-d5d9-474c-9d24-634f64817cb0	allowed-protocol-mapper-types	saml-user-property-mapper
b597ebe9-7190-4e9c-9e0a-caccfa29d62f	fc8a041b-d5d9-474c-9d24-634f64817cb0	allowed-protocol-mapper-types	oidc-address-mapper
d826956d-2db8-4019-8d8a-c7ffd838308d	fc8a041b-d5d9-474c-9d24-634f64817cb0	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
2037eb7c-8c25-4177-8982-775d41f418b9	fc8a041b-d5d9-474c-9d24-634f64817cb0	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
be73ad22-25cc-433b-8fa2-5a4cc5d204d9	fc8a041b-d5d9-474c-9d24-634f64817cb0	allowed-protocol-mapper-types	saml-user-attribute-mapper
2f745904-33b3-42c3-bf06-d10373e786de	fc8a041b-d5d9-474c-9d24-634f64817cb0	allowed-protocol-mapper-types	saml-role-list-mapper
5f3038e5-ec69-4f24-9cd4-407d76dcfbfd	3dfbd861-5e1b-486a-b614-bd13318fbf58	allow-default-scopes	true
e81a84bf-e978-4696-b913-45c36d27de6b	e19e88da-7535-4d2c-ab5a-3b2e5f0a77d7	allow-default-scopes	true
6a605685-697b-4fbf-9894-211795bac6a8	bb1b8eb6-37df-49b2-ae2f-1e1461fd898f	certificate	MIICmzCCAYMCBgGh+IpMmzANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTAzNzU1WhcNMzYxMTIwMTAzOTM1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDOg8L8rMadMBhoW6di+R9c+zckS7XnDLmLsFN5j/rOE+HeAoIu8e4RwlgDjqwB8q7M1DITqEi2giJ3KZLajvzuIVcp8YV2NgyMuoippU4gFvbVR3QHOTgRDVqbuiGiY3yosPKf1zJvsJrx+YZgOXzAMJkkGt31tIit2Evam9qw0SgGUUpyvoS2RWjYUPC4W4mKXluSlLK4vYQgZEKJO+OCwwcM5csw4Bx4ov0oV4xfvL1AiXDwLzIg2IebroSumyInF14GpZp3jhY8HmTmFaEgWKNfxf53BRbn239nr68+24ACDL2wx7p43+7WvTuRTTLbtiYt9ihKuWUCEkpB1N9PAgMBAAEwDQYJKoZIhvcNAQELBQADggEBACyxuuKUNOxh9N4NkoXue0+2RyADdYOEfgfx1ZJm1FdosLwnmD+kLEcIl84t1d+Cr4uGhs2xS65QqoxboK2dhSvF9s9V3xvvawoTyxWOMXAm0g//794KR23rju/rSqGKDkbLj4Ymgra1Fp0r+ozzFJLT21Fc6GgqaZuy5q1hg4o8d/9oeCH8ucAZ2g9b86pntAb6gb4NXxQpzPmj8gRfZpbpYxMeYwtciravBB1sGQ2B1/lM1QSakNifcnawpaoczTyLqu6808oHrd8rq0ErlGiJ7RydFx0jt5HQ6L9APREYog1qs7uONfawgg7rIorW96xIjiPi4ZKOVGKyB3jy8hc=
a01ca8d9-9451-46a9-a25b-6ddec7feb236	bb1b8eb6-37df-49b2-ae2f-1e1461fd898f	keyUse	ENC
4833d38f-ae52-4ac9-b4f4-e3674aa16057	bb1b8eb6-37df-49b2-ae2f-1e1461fd898f	privateKey	MIIEowIBAAKCAQEAzoPC/KzGnTAYaFunYvkfXPs3JEu15wy5i7BTeY/6zhPh3gKCLvHuEcJYA46sAfKuzNQyE6hItoIidymS2o787iFXKfGFdjYMjLqIqaVOIBb21Ud0Bzk4EQ1am7ohomN8qLDyn9cyb7Ca8fmGYDl8wDCZJBrd9bSIrdhL2pvasNEoBlFKcr6EtkVo2FDwuFuJil5bkpSyuL2EIGRCiTvjgsMHDOXLMOAceKL9KFeMX7y9QIlw8C8yINiHm66ErpsiJxdeBqWad44WPB5k5hWhIFijX8X+dwUW59t/Z6+vPtuAAgy9sMe6eN/u1r07kU0y27YmLfYoSrllAhJKQdTfTwIDAQABAoIBAEz6HznI+yWHUmm/1DZXruGdQFIWqICtpRHVEWBsEywyjAwRek4eXsOe4ei9iw8U0yRFaj8aiLQC8O7i/7rY9p2art9TCBDml6nzM9Ksa+EZPjuErVKt+OCeTipi6HubwtEsV9vNvp6UQUU14elHNGF9G/Ax1Y9rElFeoPOlCZDDUfuz8TGDqzcvZY3U6dW+ufuD8NImUwUaIBOeuooDuPENfyzhzESvLNwTUizTI0q1cScHbKq78NiePzN1iL2l+yUBWH85vdvNwlPJ4xPLa8KC0dF1A2t43yxmmEmu0FshFG+SExaRRolIKbhYuChomukNLLjrawHpV6DOZfIiZDUCgYEA9OOxsodXAzDTM8dvrl43GrHL9Ggy06Uljuv+ANhXUEL+zFRQ+c4aOAXIEtuvnl0Y7ByiqvNmL1O5ApNGjbrmbgsJR8+0FoEIoP9iK/jund8jTllj0KMuY4e8FGrzcH9fI2sT4i4LAIFZEMicjaoIEzoP2h7R+R6qCRxn5sHI5nUCgYEA1+Jbt+irrE+UemrTi4DHolMFaaSdSeqcmohujgQug6MLmRnqcIoFAqSUKkKKOAzO0Oj1VoJqCgAG0ORpXegSPF7Io4EsQ1XE0j4shyuNj1XzqJNZ4r8vhiCKWBr7yERDNJkgI3DgUF510ocOpNkD2n8CLdXJBKB6ofI69PNwXjMCgYBa1KlwQmqvsEhmCC8QSbm+mPvBJ3TSs4p+vGF2Bsg76N2BBDUUsrFe3iYbeIhnALjhuq1LIwRfwXn5zo54uz4EyusiS5PMVQfST2cmUCqRO9ZolRdEp4HpQMst941byKKNDIZPeixyf4d9hisrEEn2d66xhIT1Fb6TqomPOYk+kQKBgQC3znNW71QTXqJFZGT+9sOCcns+SjjdMVLqw9SVN/w+efiq/wS7ktfXOzcnkAXM2SLRfjc808bjAsjK3F7V5Hx6SB0+EQIVxpXQh70zzSI28vCFDAhQ5YTaBySjBT5wcaZixyk046so4nQgrnsKYfdE9jRtwALp3JTtA6es3QREPwKBgBaD5464grOsyi9ukSMklkUzXFjF3s6velw+aFae/IfvHrsuEoE4fdpgnKmLWoH5SnTwEz1eey0S2dIcDW/QOXBRfAMvlWeu5KtOtFzE0uMQ3Dz6sAa0iXrOAWMqfdWsHvzoenPJbbbabsF9/vUPeiXgaYeVVQ/hNVoeGJtu3O7r
edbe1035-a566-4d89-81dc-a4fbf7486b13	bb1b8eb6-37df-49b2-ae2f-1e1461fd898f	priority	100
1bf7d024-c55a-4a95-8065-827cb959ca26	bb1b8eb6-37df-49b2-ae2f-1e1461fd898f	algorithm	RSA-OAEP
99450204-bc48-4c4c-8d2d-8fd667ae71c5	42b1251a-5fcd-41a7-9244-4e4a8a59d251	priority	100
9d3f9bb5-22d9-4e22-a7b2-9782ffef2ee3	42b1251a-5fcd-41a7-9244-4e4a8a59d251	secret	vSLT23-76EpPiSyR6Uo7aw
cec3e472-d305-4ef2-bc4d-9a46fc9702bc	42b1251a-5fcd-41a7-9244-4e4a8a59d251	kid	5eaea8a5-24d9-4e62-b83b-a6f06131c3ec
0d23a02c-4361-457b-b624-bbfe2bc8596b	f7784205-aba6-4f76-a21a-671ad752ee92	kid	36617e7c-4d84-424e-8448-9ca7a5eedf19
60423d74-3bb7-4dac-bd90-e02fcad669cd	f7784205-aba6-4f76-a21a-671ad752ee92	algorithm	HS512
2fd3be94-11a5-4301-8920-fb8d8ce7ab73	f7784205-aba6-4f76-a21a-671ad752ee92	priority	100
2ccd097a-16ff-4ee0-b2c6-af3b563eb2fa	f7784205-aba6-4f76-a21a-671ad752ee92	secret	9cs-HU6DT1E1t5xIyqmzNoubqb9P40LcE15MRHw-RsVo-9QwqW-cOVfAnzjvVvNh04IiAIjE91vwycYuMFawRzH-9ntah9-apIAT_uD4GK2zIcj6NlLn9eBDlD3eLsU0snZPdMYKZwFs5kvFKkhM8dMZWqiEABUyk3rda5dQCQY
3cebdb6a-670b-40ae-a409-98194c19ced4	27e2f787-91af-40d8-a69a-8848d52097e9	kc.user.profile.config	{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}]}
201da9c4-1c8c-49e7-9f2e-77bde5d46a8d	dfc5ae1d-fa85-4994-9b74-f2973683d898	keyUse	SIG
cf76848c-1a95-4daa-aded-ee2faa589a5a	dfc5ae1d-fa85-4994-9b74-f2973683d898	priority	100
89a4aa8b-599a-4cbc-979f-efab2c58b5d9	dfc5ae1d-fa85-4994-9b74-f2973683d898	certificate	MIICmzCCAYMCBgGh+IpLTTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTAzNzU1WhcNMzYxMTIwMTAzOTM1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDj2Varj4uVy24WZsUmLRtS/I+XFVMs+E5Kk1k68+2bTxa4/ELRucAaW+9CK4EzTbYWEKaOoCpWtmE2sQ2Zm3T+JNHqQSrpM8Vhf8MWT5fJhhqhh5l7LrB6qBNqRiJgYv9bspUz8PxFmZ5kVQKo58ftHTNpr/1sXip/sTCxa5ctR3V21F09DqNeS9T4s7Q5gYJpvBLMD9NB2DLet3uiQFAWub2x4G43mqZyDa/hiFQaSkFhAdIhSwslwVb/QaoLH7vF+OSV7zeATZPJ09FN8zVEq/6GAv5mdRU72n511mZudanjHOaRIwCp8SCQaR8rE3+NYyc5li3iFihNHnmvdbnLAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAHnYYwZWdMCgMGvGOrRFNFryc2vYsz0hajx7pOHFH7Tu+Qa14Z10GIKQlPylCGqLh5MbP3TQ8JOw2XQIDy1rE6mumqTzd+vNzMFP3bSfqCZCipa8h6dmQCEFfKXcAGSgNj8wY1JxSV3flWYLI8lVXyOTidq1z3xV3+hiJIoY/6mvDfqdIhHCChCPjODzuGIMtyDu1shHHm9PFXdwG+mi0JeFZLC+ZwDY0ewgFuNHqCb+7aS0hPDJaBq9VLkgLGAjk2h6pIUIpPsPiZCi+7p9N4V2umi2QikyOucP9L0uY6mOt2EaD/cqPbmAOLTqtx78NJI7m/gZ4v1mm78N6WEKEFg=
47cfec08-d22f-4dd1-979f-38c89049335f	dfc5ae1d-fa85-4994-9b74-f2973683d898	privateKey	MIIEpQIBAAKCAQEA49lWq4+LlctuFmbFJi0bUvyPlxVTLPhOSpNZOvPtm08WuPxC0bnAGlvvQiuBM022FhCmjqAqVrZhNrENmZt0/iTR6kEq6TPFYX/DFk+XyYYaoYeZey6weqgTakYiYGL/W7KVM/D8RZmeZFUCqOfH7R0zaa/9bF4qf7EwsWuXLUd1dtRdPQ6jXkvU+LO0OYGCabwSzA/TQdgy3rd7okBQFrm9seBuN5qmcg2v4YhUGkpBYQHSIUsLJcFW/0GqCx+7xfjkle83gE2TydPRTfM1RKv+hgL+ZnUVO9p+ddZmbnWp4xzmkSMAqfEgkGkfKxN/jWMnOZYt4hYoTR55r3W5ywIDAQABAoIBAAigcKOg6mFgM77YDUbba67CA+ht1O8IR7k9yExvHTlFeVAaXP1L0cuDB5VdyE/aSrad0sXmUoljRl2nvngTvA498/oGlaABZyEV5puwT8hAMj9Dabrm6E+nOspJ9YCTaaUIfJWxiMZUgVFogT1Gk/nqTR6x8cpp66SstMdC55UTOUMAYeuj81fk9RgIdaYSpD1L3X/xYzRqa1L7XRJTbn7DVZIdPGrbDuN/JS+H8DflHgWRqX58iVjkmgASYQAhMR+wmHxsiMJ5JjMpDPx2/ifkq2CbtbRgExV8a31qz16y8pXHzXpmNrC0FVAOyc5RyE4r2isJC+eZF5InrrFbDUECgYEA9t4Fiw9RcKClWYO9H70jqcRar2wzufMFEwsFdyFhGcW52+kPqGCFWg2712aejYLUPd9Xe/OFt4vXHy4WHeLNx2Hq8gghH3eUsedJghLnK798Z502bojOzp5S9wVf/7Sfbj05q2k3Jd1P5KAmsOMSTFrXXcVMykL5O7aBuogqHAMCgYEA7Ecz1TPfsXMy95Jg4NiAjE5ucWznvetWqLFNl8s9fnJgI80z98Pg+6fKI//0qzv7qYo6C+F9iYPXfIcfm04yvJZ/1FKvtV45tQIecm1ldMt2giS7Z0bWVxlij+qENrL+rkxdUt1B/iBkoxgkQBWP/fdg+HolLrtY/HxHGLxeVJkCgYEAt6ftD8tRlyysVq//X0Fi6sW9gYxJ3yjAua4VXs9iYb4Ly2LT1zwXeSuGd3VMt5KBO5aQixJchHRwki3DHnDBDnf2RiFuIu7fnIqo0TAm8xD+CEeZWxpEYMrAhi1lgeJqSaUa5j7cXDsNWNUcc7Q6xLtARe6mdkLlEFtyn8b1LOkCgYEA2b1oM+MhExuRbXs00iBSnnos51QwX+H/s2fplKhUXDG1DWkuqfaWX/OpofFfnWmiqwPaKFa95LteGsE/TFUNBqQ+2wD0MdTKo1d3jYXpCG/0H00QcsViA1Q+c1fwTaQ4dZGkMxf5l+JsO6ykw3Xbg3S0pWeS2nUGNW+l6VK2L4kCgYEA4bRC3dFTy/evpQRN7vmp1dJNBuJJKyTEFLuUcsl83eUVLFwOi+VCjbXjzTGYu576egoLy95tuFcIt6PNY5ncauVGbWjLTXlTkgOSk/asBxyaC3ZjJjDGX78IcMWu4D8AjEfY+PUNVuilEHChyobCUMJiTzp11ple5d9tAV0ZN1g=
\.


--
-- Data for Name: composite_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.composite_role (composite, child_role) FROM stdin;
3b9e0823-787b-4c28-8378-b39a8e124cae	b01a125c-65fd-4c06-b46e-c2300fb4a608
3b9e0823-787b-4c28-8378-b39a8e124cae	9c8aeb9f-213e-49ec-9237-3790bc312e8c
3b9e0823-787b-4c28-8378-b39a8e124cae	0ca6b004-3293-475f-beb0-8f594ee5220c
3b9e0823-787b-4c28-8378-b39a8e124cae	31392e7f-d0b5-4ce6-8e24-c72cfeb0fd3d
3b9e0823-787b-4c28-8378-b39a8e124cae	76869851-579b-45a9-b2ca-8a0c29c4512b
3b9e0823-787b-4c28-8378-b39a8e124cae	b32b897a-607c-4b02-9528-f84566c1a154
3b9e0823-787b-4c28-8378-b39a8e124cae	3f129924-e6cf-491d-92ca-4fc0acb937ce
3b9e0823-787b-4c28-8378-b39a8e124cae	4dd7a4eb-eaf3-4bb7-aaf5-91e4ce9680cf
3b9e0823-787b-4c28-8378-b39a8e124cae	5512be5e-38f9-4ba0-a3d9-6dbadaab98aa
3b9e0823-787b-4c28-8378-b39a8e124cae	3b72c030-715c-4a07-a7c8-10f00ce3eda1
3b9e0823-787b-4c28-8378-b39a8e124cae	8ec7769e-1273-4082-a6be-720440fed827
3b9e0823-787b-4c28-8378-b39a8e124cae	cf03dfcd-09bd-4dda-8b90-cc4c202f4068
3b9e0823-787b-4c28-8378-b39a8e124cae	f5e3a432-cb75-4728-8852-32cc8c5dc4b7
3b9e0823-787b-4c28-8378-b39a8e124cae	12b0d6fb-fa5f-4cc0-b007-a4a90a928b3b
3b9e0823-787b-4c28-8378-b39a8e124cae	23e778e8-7326-41ba-989c-07fb3ec1bee7
3b9e0823-787b-4c28-8378-b39a8e124cae	06f82a10-ecfd-469d-a41b-4f7167ac63f3
3b9e0823-787b-4c28-8378-b39a8e124cae	778dae10-48b3-4c5e-8af7-5c47075b2274
3b9e0823-787b-4c28-8378-b39a8e124cae	361c9503-a56c-4ca4-9f6f-15e0818fbd2f
31392e7f-d0b5-4ce6-8e24-c72cfeb0fd3d	361c9503-a56c-4ca4-9f6f-15e0818fbd2f
31392e7f-d0b5-4ce6-8e24-c72cfeb0fd3d	23e778e8-7326-41ba-989c-07fb3ec1bee7
76869851-579b-45a9-b2ca-8a0c29c4512b	06f82a10-ecfd-469d-a41b-4f7167ac63f3
ed9b35ab-4f22-4508-a72e-98bbf47351f3	5837bc18-7c30-4f68-ad6a-07b08f8dfff0
ed9b35ab-4f22-4508-a72e-98bbf47351f3	e095369e-b9c1-49df-9f2a-b1b886e836cd
e095369e-b9c1-49df-9f2a-b1b886e836cd	ba7a9da9-74de-4880-908e-c4263ce7ad2a
31b72736-bcdf-4935-98bd-8236aa7fa78d	fbcbe300-dfbf-4f7f-9434-ae9cd5a775ca
3b9e0823-787b-4c28-8378-b39a8e124cae	69341c5f-caea-40f9-afed-0c25ca437bea
ed9b35ab-4f22-4508-a72e-98bbf47351f3	97d1d135-720a-491a-a943-80d33f3c890c
ed9b35ab-4f22-4508-a72e-98bbf47351f3	105080ec-9746-438e-95f1-5d0aecc778df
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
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/jpa-changelog-1.0.0.Final.xml	2026-11-20 10:39:21.619048	1	EXECUTED	9:6f1016664e21e16d26517a4418f5e3df	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.29.1	\N	\N	5171160669
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/db2-jpa-changelog-1.0.0.Final.xml	2026-11-20 10:39:21.646295	2	MARK_RAN	9:828775b1596a07d1200ba1d49e5e3941	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.29.1	\N	\N	5171160669
1.1.0.Beta1	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Beta1.xml	2026-11-20 10:39:21.82293	3	EXECUTED	9:5f090e44a7d595883c1fb61f4b41fd38	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...		\N	4.29.1	\N	\N	5171160669
1.1.0.Final	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Final.xml	2026-11-20 10:39:21.830113	4	EXECUTED	9:c07e577387a3d2c04d1adc9aaad8730e	renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171160669
1.2.0.Beta1	psilva@redhat.com	META-INF/jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:39:22.119162	5	EXECUTED	9:b68ce996c655922dbcd2fe6b6ae72686	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.29.1	\N	\N	5171160669
1.2.0.Beta1	psilva@redhat.com	META-INF/db2-jpa-changelog-1.2.0.Beta1.xml	2026-11-20 10:39:22.156362	6	MARK_RAN	9:543b5c9989f024fe35c6f6c5a97de88e	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.29.1	\N	\N	5171160669
1.2.0.RC1	bburke@redhat.com	META-INF/jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:39:22.317958	7	EXECUTED	9:765afebbe21cf5bbca048e632df38336	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.29.1	\N	\N	5171160669
1.2.0.RC1	bburke@redhat.com	META-INF/db2-jpa-changelog-1.2.0.CR1.xml	2026-11-20 10:39:22.324955	8	MARK_RAN	9:db4a145ba11a6fdaefb397f6dbf829a1	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.29.1	\N	\N	5171160669
1.2.0.Final	keycloak	META-INF/jpa-changelog-1.2.0.Final.xml	2026-11-20 10:39:22.365422	9	EXECUTED	9:9d05c7be10cdb873f8bcb41bc3a8ab23	update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT		\N	4.29.1	\N	\N	5171160669
1.3.0	bburke@redhat.com	META-INF/jpa-changelog-1.3.0.xml	2026-11-20 10:39:22.803589	10	EXECUTED	9:18593702353128d53111f9b1ff0b82b8	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...		\N	4.29.1	\N	\N	5171160669
1.4.0	bburke@redhat.com	META-INF/jpa-changelog-1.4.0.xml	2026-11-20 10:39:23.00181	11	EXECUTED	9:6122efe5f090e41a85c0f1c9e52cbb62	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171160669
1.4.0	bburke@redhat.com	META-INF/db2-jpa-changelog-1.4.0.xml	2026-11-20 10:39:23.007027	12	MARK_RAN	9:e1ff28bf7568451453f844c5d54bb0b5	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171160669
1.5.0	bburke@redhat.com	META-INF/jpa-changelog-1.5.0.xml	2026-11-20 10:39:23.045933	13	EXECUTED	9:7af32cd8957fbc069f796b61217483fd	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.29.1	\N	\N	5171160669
1.6.1_from15	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:39:23.096746	14	EXECUTED	9:6005e15e84714cd83226bf7879f54190	addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...		\N	4.29.1	\N	\N	5171160669
1.6.1_from16-pre	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:39:23.100401	15	MARK_RAN	9:bf656f5a2b055d07f314431cae76f06c	delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171160669
1.6.1_from16	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:39:23.110542	16	MARK_RAN	9:f8dadc9284440469dcf71e25ca6ab99b	dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...		\N	4.29.1	\N	\N	5171160669
1.6.1	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 10:39:23.150152	17	EXECUTED	9:d41d8cd98f00b204e9800998ecf8427e	empty		\N	4.29.1	\N	\N	5171160669
1.7.0	bburke@redhat.com	META-INF/jpa-changelog-1.7.0.xml	2026-11-20 10:39:23.307961	18	EXECUTED	9:3368ff0be4c2855ee2dd9ca813b38d8e	createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...		\N	4.29.1	\N	\N	5171160669
1.8.0	mposolda@redhat.com	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:39:23.572617	19	EXECUTED	9:8ac2fb5dd030b24c0570a763ed75ed20	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.29.1	\N	\N	5171160669
1.8.0-2	keycloak	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 10:39:23.590508	20	EXECUTED	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171160669
26.0.0-33201-org-redirect-url	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.221614	144	EXECUTED	9:4d0e22b0ac68ebe9794fa9cb752ea660	addColumn tableName=ORG		\N	4.29.1	\N	\N	5171160669
1.8.0	mposolda@redhat.com	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:39:23.593065	21	MARK_RAN	9:831e82914316dc8a57dc09d755f23c51	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.29.1	\N	\N	5171160669
1.8.0-2	keycloak	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 10:39:23.597196	22	MARK_RAN	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.29.1	\N	\N	5171160669
1.9.0	mposolda@redhat.com	META-INF/jpa-changelog-1.9.0.xml	2026-11-20 10:39:23.859142	23	EXECUTED	9:bc3d0f9e823a69dc21e23e94c7a94bb1	update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...		\N	4.29.1	\N	\N	5171160669
1.9.1	keycloak	META-INF/jpa-changelog-1.9.1.xml	2026-11-20 10:39:23.884373	24	EXECUTED	9:c9999da42f543575ab790e76439a2679	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.29.1	\N	\N	5171160669
1.9.1	keycloak	META-INF/db2-jpa-changelog-1.9.1.xml	2026-11-20 10:39:23.888354	25	MARK_RAN	9:0d6c65c6f58732d81569e77b10ba301d	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.29.1	\N	\N	5171160669
1.9.2	keycloak	META-INF/jpa-changelog-1.9.2.xml	2026-11-20 10:39:24.787248	26	EXECUTED	9:fc576660fc016ae53d2d4778d84d86d0	createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...		\N	4.29.1	\N	\N	5171160669
authz-2.0.0	psilva@redhat.com	META-INF/jpa-changelog-authz-2.0.0.xml	2026-11-20 10:39:25.000399	27	EXECUTED	9:43ed6b0da89ff77206289e87eaa9c024	createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...		\N	4.29.1	\N	\N	5171160669
authz-2.5.1	psilva@redhat.com	META-INF/jpa-changelog-authz-2.5.1.xml	2026-11-20 10:39:25.081288	28	EXECUTED	9:44bae577f551b3738740281eceb4ea70	update tableName=RESOURCE_SERVER_POLICY		\N	4.29.1	\N	\N	5171160669
2.1.0-KEYCLOAK-5461	bburke@redhat.com	META-INF/jpa-changelog-2.1.0.xml	2026-11-20 10:39:25.171886	29	EXECUTED	9:bd88e1f833df0420b01e114533aee5e8	createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...		\N	4.29.1	\N	\N	5171160669
2.2.0	bburke@redhat.com	META-INF/jpa-changelog-2.2.0.xml	2026-11-20 10:39:25.194895	30	EXECUTED	9:a7022af5267f019d020edfe316ef4371	addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...		\N	4.29.1	\N	\N	5171160669
2.3.0	bburke@redhat.com	META-INF/jpa-changelog-2.3.0.xml	2026-11-20 10:39:25.224052	31	EXECUTED	9:fc155c394040654d6a79227e56f5e25a	createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...		\N	4.29.1	\N	\N	5171160669
2.4.0	bburke@redhat.com	META-INF/jpa-changelog-2.4.0.xml	2026-11-20 10:39:25.229934	32	EXECUTED	9:eac4ffb2a14795e5dc7b426063e54d88	customChange		\N	4.29.1	\N	\N	5171160669
2.5.0	bburke@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:39:25.246698	33	EXECUTED	9:54937c05672568c4c64fc9524c1e9462	customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171160669
2.5.0-unicode-oracle	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:39:25.251097	34	MARK_RAN	9:3a32bace77c84d7678d035a7f5a8084e	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.29.1	\N	\N	5171160669
2.5.0-unicode-other-dbs	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:39:25.290401	35	EXECUTED	9:33d72168746f81f98ae3a1e8e0ca3554	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.29.1	\N	\N	5171160669
2.5.0-duplicate-email-support	slawomir@dabek.name	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:39:25.330652	36	EXECUTED	9:61b6d3d7a4c0e0024b0c839da283da0c	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171160669
2.5.0-unique-group-names	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 10:39:25.336146	37	EXECUTED	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171160669
2.5.1	bburke@redhat.com	META-INF/jpa-changelog-2.5.1.xml	2026-11-20 10:39:25.360941	38	EXECUTED	9:a2b870802540cb3faa72098db5388af3	addColumn tableName=FED_USER_CONSENT		\N	4.29.1	\N	\N	5171160669
3.0.0	bburke@redhat.com	META-INF/jpa-changelog-3.0.0.xml	2026-11-20 10:39:25.388393	39	EXECUTED	9:132a67499ba24bcc54fb5cbdcfe7e4c0	addColumn tableName=IDENTITY_PROVIDER		\N	4.29.1	\N	\N	5171160669
3.2.0-fix	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:39:25.395323	40	MARK_RAN	9:938f894c032f5430f2b0fafb1a243462	addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS		\N	4.29.1	\N	\N	5171160669
3.2.0-fix-with-keycloak-5416	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:39:25.401285	41	MARK_RAN	9:845c332ff1874dc5d35974b0babf3006	dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS		\N	4.29.1	\N	\N	5171160669
3.2.0-fix-offline-sessions	hmlnarik	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:39:25.40791	42	EXECUTED	9:fc86359c079781adc577c5a217e4d04c	customChange		\N	4.29.1	\N	\N	5171160669
3.2.0-fixed	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 10:39:28.750678	43	EXECUTED	9:59a64800e3c0d09b825f8a3b444fa8f4	addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...		\N	4.29.1	\N	\N	5171160669
3.3.0	keycloak	META-INF/jpa-changelog-3.3.0.xml	2026-11-20 10:39:28.788042	44	EXECUTED	9:d48d6da5c6ccf667807f633fe489ce88	addColumn tableName=USER_ENTITY		\N	4.29.1	\N	\N	5171160669
authz-3.4.0.CR1-resource-server-pk-change-part1	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:39:28.853262	45	EXECUTED	9:dde36f7973e80d71fceee683bc5d2951	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE		\N	4.29.1	\N	\N	5171160669
authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:39:28.862125	46	EXECUTED	9:b855e9b0a406b34fa323235a0cf4f640	customChange		\N	4.29.1	\N	\N	5171160669
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:39:28.864801	47	MARK_RAN	9:51abbacd7b416c50c4421a8cabf7927e	dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE		\N	4.29.1	\N	\N	5171160669
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:39:29.137622	48	EXECUTED	9:bdc99e567b3398bac83263d375aad143	addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...		\N	4.29.1	\N	\N	5171160669
authn-3.4.0.CR1-refresh-token-max-reuse	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 10:39:29.16264	49	EXECUTED	9:d198654156881c46bfba39abd7769e69	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171160669
3.4.0	keycloak	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:39:29.228233	50	EXECUTED	9:cfdd8736332ccdd72c5256ccb42335db	addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...		\N	4.29.1	\N	\N	5171160669
3.4.0-KEYCLOAK-5230	hmlnarik@redhat.com	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 10:39:29.888853	51	EXECUTED	9:7c84de3d9bd84d7f077607c1a4dcb714	createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...		\N	4.29.1	\N	\N	5171160669
3.4.1	psilva@redhat.com	META-INF/jpa-changelog-3.4.1.xml	2026-11-20 10:39:29.905725	52	EXECUTED	9:5a6bb36cbefb6a9d6928452c0852af2d	modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
3.4.2	keycloak	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:39:29.927531	53	EXECUTED	9:8f23e334dbc59f82e0a328373ca6ced0	update tableName=REALM		\N	4.29.1	\N	\N	5171160669
3.4.2-KEYCLOAK-5172	mkanis@redhat.com	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 10:39:29.933005	54	EXECUTED	9:9156214268f09d970cdf0e1564d866af	update tableName=CLIENT		\N	4.29.1	\N	\N	5171160669
4.0.0-KEYCLOAK-6335	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:39:29.941508	55	EXECUTED	9:db806613b1ed154826c02610b7dbdf74	createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS		\N	4.29.1	\N	\N	5171160669
4.0.0-CLEANUP-UNUSED-TABLE	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:39:29.960877	56	EXECUTED	9:229a041fb72d5beac76bb94a5fa709de	dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING		\N	4.29.1	\N	\N	5171160669
4.0.0-KEYCLOAK-6228	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:39:30.13341	57	EXECUTED	9:079899dade9c1e683f26b2aa9ca6ff04	dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...		\N	4.29.1	\N	\N	5171160669
4.0.0-KEYCLOAK-5579-fixed	mposolda@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 10:39:30.875002	58	EXECUTED	9:139b79bcbbfe903bb1c2d2a4dbf001d9	dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...		\N	4.29.1	\N	\N	5171160669
authz-4.0.0.CR1	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.CR1.xml	2026-11-20 10:39:30.913946	59	EXECUTED	9:b55738ad889860c625ba2bf483495a04	createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...		\N	4.29.1	\N	\N	5171160669
authz-4.0.0.Beta3	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.Beta3.xml	2026-11-20 10:39:30.925997	60	EXECUTED	9:e0057eac39aa8fc8e09ac6cfa4ae15fe	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY		\N	4.29.1	\N	\N	5171160669
authz-4.2.0.Final	mhajas@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:39:30.93967	61	EXECUTED	9:42a33806f3a0443fe0e7feeec821326c	createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...		\N	4.29.1	\N	\N	5171160669
authz-4.2.0.Final-KEYCLOAK-9944	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 10:39:30.951209	62	EXECUTED	9:9968206fca46eecc1f51db9c024bfe56	addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS		\N	4.29.1	\N	\N	5171160669
4.2.0-KEYCLOAK-6313	wadahiro@gmail.com	META-INF/jpa-changelog-4.2.0.xml	2026-11-20 10:39:30.95623	63	EXECUTED	9:92143a6daea0a3f3b8f598c97ce55c3d	addColumn tableName=REQUIRED_ACTION_PROVIDER		\N	4.29.1	\N	\N	5171160669
4.3.0-KEYCLOAK-7984	wadahiro@gmail.com	META-INF/jpa-changelog-4.3.0.xml	2026-11-20 10:39:30.959729	64	EXECUTED	9:82bab26a27195d889fb0429003b18f40	update tableName=REQUIRED_ACTION_PROVIDER		\N	4.29.1	\N	\N	5171160669
4.6.0-KEYCLOAK-7950	psilva@redhat.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:39:30.963792	65	EXECUTED	9:e590c88ddc0b38b0ae4249bbfcb5abc3	update tableName=RESOURCE_SERVER_RESOURCE		\N	4.29.1	\N	\N	5171160669
4.6.0-KEYCLOAK-8377	keycloak	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:39:31.006494	66	EXECUTED	9:5c1f475536118dbdc38d5d7977950cc0	createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...		\N	4.29.1	\N	\N	5171160669
4.6.0-KEYCLOAK-8555	gideonray@gmail.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 10:39:31.081602	67	EXECUTED	9:e7c9f5f9c4d67ccbbcc215440c718a17	createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT		\N	4.29.1	\N	\N	5171160669
4.7.0-KEYCLOAK-1267	sguilhen@redhat.com	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:39:31.094364	68	EXECUTED	9:88e0bfdda924690d6f4e430c53447dd5	addColumn tableName=REALM		\N	4.29.1	\N	\N	5171160669
4.7.0-KEYCLOAK-7275	keycloak	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 10:39:31.15532	69	EXECUTED	9:f53177f137e1c46b6a88c59ec1cb5218	renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...		\N	4.29.1	\N	\N	5171160669
4.8.0-KEYCLOAK-8835	sguilhen@redhat.com	META-INF/jpa-changelog-4.8.0.xml	2026-11-20 10:39:31.164191	70	EXECUTED	9:a74d33da4dc42a37ec27121580d1459f	addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM		\N	4.29.1	\N	\N	5171160669
authz-7.0.0-KEYCLOAK-10443	psilva@redhat.com	META-INF/jpa-changelog-authz-7.0.0.xml	2026-11-20 10:39:31.173586	71	EXECUTED	9:fd4ade7b90c3b67fae0bfcfcb42dfb5f	addColumn tableName=RESOURCE_SERVER		\N	4.29.1	\N	\N	5171160669
8.0.0-adding-credential-columns	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:39:31.199539	72	EXECUTED	9:aa072ad090bbba210d8f18781b8cebf4	addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171160669
8.0.0-updating-credential-data-not-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:39:31.223472	73	EXECUTED	9:1ae6be29bab7c2aa376f6983b932be37	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171160669
8.0.0-updating-credential-data-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:39:31.225276	74	MARK_RAN	9:14706f286953fc9a25286dbd8fb30d97	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.29.1	\N	\N	5171160669
8.0.0-credential-cleanup-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:39:31.262679	75	EXECUTED	9:2b9cc12779be32c5b40e2e67711a218b	dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...		\N	4.29.1	\N	\N	5171160669
8.0.0-resource-tag-support	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 10:39:31.345344	76	EXECUTED	9:91fa186ce7a5af127a2d7a91ee083cc5	addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.29.1	\N	\N	5171160669
9.0.0-always-display-client	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:39:31.369446	77	EXECUTED	9:6335e5c94e83a2639ccd68dd24e2e5ad	addColumn tableName=CLIENT		\N	4.29.1	\N	\N	5171160669
9.0.0-drop-constraints-for-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:39:31.389077	78	MARK_RAN	9:6bdb5658951e028bfe16fa0a8228b530	dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...		\N	4.29.1	\N	\N	5171160669
9.0.0-increase-column-size-federated-fk	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:39:31.434424	79	EXECUTED	9:d5bc15a64117ccad481ce8792d4c608f	modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...		\N	4.29.1	\N	\N	5171160669
9.0.0-recreate-constraints-after-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 10:39:31.436532	80	MARK_RAN	9:077cba51999515f4d3e7ad5619ab592c	addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...		\N	4.29.1	\N	\N	5171160669
9.0.1-add-index-to-client.client_id	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:39:31.466621	81	EXECUTED	9:be969f08a163bf47c6b9e9ead8ac2afb	createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT		\N	4.29.1	\N	\N	5171160669
9.0.1-KEYCLOAK-12579-drop-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:39:31.469038	82	MARK_RAN	9:6d3bb4408ba5a72f39bd8a0b301ec6e3	dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171160669
9.0.1-KEYCLOAK-12579-add-not-null-constraint	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:39:31.47642	83	EXECUTED	9:966bda61e46bebf3cc39518fbed52fa7	addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171160669
9.0.1-KEYCLOAK-12579-recreate-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:39:31.478911	84	MARK_RAN	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.29.1	\N	\N	5171160669
9.0.1-add-index-to-events	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 10:39:31.524841	85	EXECUTED	9:7d93d602352a30c0c317e6a609b56599	createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171160669
map-remove-ri	keycloak	META-INF/jpa-changelog-11.0.0.xml	2026-11-20 10:39:31.530484	86	EXECUTED	9:71c5969e6cdd8d7b6f47cebc86d37627	dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9		\N	4.29.1	\N	\N	5171160669
map-remove-ri	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:39:31.548469	87	EXECUTED	9:a9ba7d47f065f041b7da856a81762021	dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...		\N	4.29.1	\N	\N	5171160669
12.1.0-add-realm-localization-table	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 10:39:31.55901	88	EXECUTED	9:fffabce2bc01e1a8f5110d5278500065	createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS		\N	4.29.1	\N	\N	5171160669
default-roles	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:39:31.568242	89	EXECUTED	9:fa8a5b5445e3857f4b010bafb5009957	addColumn tableName=REALM; customChange		\N	4.29.1	\N	\N	5171160669
default-roles-cleanup	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:39:31.578465	90	EXECUTED	9:67ac3241df9a8582d591c5ed87125f39	dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES		\N	4.29.1	\N	\N	5171160669
13.0.0-KEYCLOAK-16844	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:39:31.610753	91	EXECUTED	9:ad1194d66c937e3ffc82386c050ba089	createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171160669
map-remove-ri-13.0.0	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:39:31.62373	92	EXECUTED	9:d9be619d94af5a2f5d07b9f003543b91	dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...		\N	4.29.1	\N	\N	5171160669
13.0.0-KEYCLOAK-17992-drop-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:39:31.626964	93	MARK_RAN	9:544d201116a0fcc5a5da0925fbbc3bde	dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT		\N	4.29.1	\N	\N	5171160669
13.0.0-increase-column-size-federated	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:39:31.636494	94	EXECUTED	9:43c0c1055b6761b4b3e89de76d612ccf	modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT		\N	4.29.1	\N	\N	5171160669
13.0.0-KEYCLOAK-17992-recreate-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:39:31.638459	95	MARK_RAN	9:8bd711fd0330f4fe980494ca43ab1139	addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...		\N	4.29.1	\N	\N	5171160669
json-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 10:39:31.644821	96	EXECUTED	9:e07d2bc0970c348bb06fb63b1f82ddbf	addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE		\N	4.29.1	\N	\N	5171160669
14.0.0-KEYCLOAK-11019	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:39:31.763209	97	EXECUTED	9:24fb8611e97f29989bea412aa38d12b7	createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171160669
14.0.0-KEYCLOAK-18286	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:39:31.782617	98	MARK_RAN	9:259f89014ce2506ee84740cbf7163aa7	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
14.0.0-KEYCLOAK-18286-revert	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:39:31.802667	99	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
14.0.0-KEYCLOAK-18286-supported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:39:31.942989	100	EXECUTED	9:60ca84a0f8c94ec8c3504a5a3bc88ee8	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
14.0.0-KEYCLOAK-18286-unsupported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:39:31.951396	101	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
KEYCLOAK-17267-add-index-to-user-attributes	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:39:32.017197	102	EXECUTED	9:0b305d8d1277f3a89a0a53a659ad274c	createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE		\N	4.29.1	\N	\N	5171160669
KEYCLOAK-18146-add-saml-art-binding-identifier	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 10:39:32.0268	103	EXECUTED	9:2c374ad2cdfe20e2905a84c8fac48460	customChange		\N	4.29.1	\N	\N	5171160669
15.0.0-KEYCLOAK-18467	keycloak	META-INF/jpa-changelog-15.0.0.xml	2026-11-20 10:39:32.045236	104	EXECUTED	9:47a760639ac597360a8219f5b768b4de	addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...		\N	4.29.1	\N	\N	5171160669
17.0.0-9562	keycloak	META-INF/jpa-changelog-17.0.0.xml	2026-11-20 10:39:32.107912	105	EXECUTED	9:a6272f0576727dd8cad2522335f5d99e	createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY		\N	4.29.1	\N	\N	5171160669
18.0.0-10625-IDX_ADMIN_EVENT_TIME	keycloak	META-INF/jpa-changelog-18.0.0.xml	2026-11-20 10:39:32.203114	106	EXECUTED	9:015479dbd691d9cc8669282f4828c41d	createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY		\N	4.29.1	\N	\N	5171160669
18.0.15-30992-index-consent	keycloak	META-INF/jpa-changelog-18.0.15.xml	2026-11-20 10:39:32.242414	107	EXECUTED	9:80071ede7a05604b1f4906f3bf3b00f0	createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE		\N	4.29.1	\N	\N	5171160669
19.0.0-10135	keycloak	META-INF/jpa-changelog-19.0.0.xml	2026-11-20 10:39:32.246431	108	EXECUTED	9:9518e495fdd22f78ad6425cc30630221	customChange		\N	4.29.1	\N	\N	5171160669
20.0.0-12964-supported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:39:32.287574	109	EXECUTED	9:e5f243877199fd96bcc842f27a1656ac	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.29.1	\N	\N	5171160669
20.0.0-12964-unsupported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:39:32.292532	110	MARK_RAN	9:1a6fcaa85e20bdeae0a9ce49b41946a5	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.29.1	\N	\N	5171160669
client-attributes-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 10:39:32.315676	111	EXECUTED	9:3f332e13e90739ed0c35b0b25b7822ca	addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
21.0.2-17277	keycloak	META-INF/jpa-changelog-21.0.2.xml	2026-11-20 10:39:32.323795	112	EXECUTED	9:7ee1f7a3fb8f5588f171fb9a6ab623c0	customChange		\N	4.29.1	\N	\N	5171160669
21.1.0-19404	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:39:32.341729	113	EXECUTED	9:3d7e830b52f33676b9d64f7f2b2ea634	modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER		\N	4.29.1	\N	\N	5171160669
21.1.0-19404-2	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 10:39:32.344475	114	MARK_RAN	9:627d032e3ef2c06c0e1f73d2ae25c26c	addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...		\N	4.29.1	\N	\N	5171160669
22.0.0-17484-updated	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:39:32.358315	115	EXECUTED	9:90af0bfd30cafc17b9f4d6eccd92b8b3	customChange		\N	4.29.1	\N	\N	5171160669
22.0.5-24031	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 10:39:32.363221	116	MARK_RAN	9:a60d2d7b315ec2d3eba9e2f145f9df28	customChange		\N	4.29.1	\N	\N	5171160669
23.0.0-12062	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:39:32.380495	117	EXECUTED	9:2168fbe728fec46ae9baf15bf80927b8	addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG		\N	4.29.1	\N	\N	5171160669
23.0.0-17258	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 10:39:32.383884	118	EXECUTED	9:36506d679a83bbfda85a27ea1864dca8	addColumn tableName=EVENT_ENTITY		\N	4.29.1	\N	\N	5171160669
24.0.0-9758	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:39:32.60586	119	EXECUTED	9:502c557a5189f600f0f445a9b49ebbce	addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...		\N	4.29.1	\N	\N	5171160669
24.0.0-9758-2	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:39:32.621242	120	EXECUTED	9:bf0fdee10afdf597a987adbf291db7b2	customChange		\N	4.29.1	\N	\N	5171160669
24.0.0-26618-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:39:32.649842	121	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
24.0.0-26618-reindex	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 10:39:32.715011	122	EXECUTED	9:08707c0f0db1cef6b352db03a60edc7f	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
24.0.2-27228	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:39:32.733147	123	EXECUTED	9:eaee11f6b8aa25d2cc6a84fb86fc6238	customChange		\N	4.29.1	\N	\N	5171160669
24.0.2-27967-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:39:32.734705	124	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
24.0.2-27967-reindex	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 10:39:32.740836	125	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.29.1	\N	\N	5171160669
25.0.0-28265-tables	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:39:32.765928	126	EXECUTED	9:deda2df035df23388af95bbd36c17cef	addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171160669
25.0.0-28265-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:39:32.82452	127	EXECUTED	9:3e96709818458ae49f3c679ae58d263a	createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171160669
25.0.0-28265-index-cleanup	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:39:32.838814	128	EXECUTED	9:8c0cfa341a0474385b324f5c4b2dfcc1	dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION; dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION; dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION; dropIndex ...		\N	4.29.1	\N	\N	5171160669
25.0.0-28265-index-2-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:39:32.841203	129	MARK_RAN	9:b7ef76036d3126bb83c2423bf4d449d6	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171160669
25.0.0-28265-index-2-not-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:39:32.892459	130	EXECUTED	9:23396cf51ab8bc1ae6f0cac7f9f6fcf7	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.29.1	\N	\N	5171160669
25.0.0-org	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:39:32.919478	131	EXECUTED	9:5c859965c2c9b9c72136c360649af157	createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN		\N	4.29.1	\N	\N	5171160669
unique-consentuser	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:39:32.938015	132	EXECUTED	9:5857626a2ea8767e9a6c66bf3a2cb32f	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.29.1	\N	\N	5171160669
unique-consentuser-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:39:32.942741	133	MARK_RAN	9:b79478aad5adaa1bc428e31563f55e8e	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.29.1	\N	\N	5171160669
25.0.0-28861-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 10:39:33.02777	134	EXECUTED	9:b9acb58ac958d9ada0fe12a5d4794ab1	createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET		\N	4.29.1	\N	\N	5171160669
26.0.0-org-alias	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.035491	135	EXECUTED	9:6ef7d63e4412b3c2d66ed179159886a4	addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG		\N	4.29.1	\N	\N	5171160669
26.0.0-org-group	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.048016	136	EXECUTED	9:da8e8087d80ef2ace4f89d8c5b9ca223	addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange		\N	4.29.1	\N	\N	5171160669
26.0.0-org-indexes	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.071923	137	EXECUTED	9:79b05dcd610a8c7f25ec05135eec0857	createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN		\N	4.29.1	\N	\N	5171160669
26.0.0-org-group-membership	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.081454	138	EXECUTED	9:a6ace2ce583a421d89b01ba2a28dc2d4	addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP		\N	4.29.1	\N	\N	5171160669
31296-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.093154	139	EXECUTED	9:64ef94489d42a358e8304b0e245f0ed4	createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN		\N	4.29.1	\N	\N	5171160669
31725-index-persist-revoked-access-tokens	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.124667	140	EXECUTED	9:b994246ec2bf7c94da881e1d28782c7b	createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN		\N	4.29.1	\N	\N	5171160669
26.0.0-idps-for-login	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.193371	141	EXECUTED	9:51f5fffadf986983d4bd59582c6c1604	addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange		\N	4.29.1	\N	\N	5171160669
26.0.0-32583-drop-redundant-index-on-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.196758	142	EXECUTED	9:24972d83bf27317a055d234187bb4af9	dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION		\N	4.29.1	\N	\N	5171160669
26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session	keycloak	META-INF/jpa-changelog-26.0.0.xml	2026-11-20 10:39:33.215961	143	EXECUTED	9:febdc0f47f2ed241c59e60f58c3ceea5	dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...		\N	4.29.1	\N	\N	5171160669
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
b5254078-db58-4514-957f-359883f24d5d	4a5698d2-8bbf-4329-83ad-08f132859d99	f
b5254078-db58-4514-957f-359883f24d5d	78b024af-9dc6-4045-ab7c-6f0f02808f76	t
b5254078-db58-4514-957f-359883f24d5d	049c8fed-a64b-4164-9261-47357e2823c8	t
b5254078-db58-4514-957f-359883f24d5d	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006	t
b5254078-db58-4514-957f-359883f24d5d	d20311cd-41fe-4c63-9a9d-3387acd7e23f	t
b5254078-db58-4514-957f-359883f24d5d	fabff712-d65c-48cb-8658-0f2a1992960b	f
b5254078-db58-4514-957f-359883f24d5d	83c82161-79df-4db2-90b0-8732d481128a	f
b5254078-db58-4514-957f-359883f24d5d	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a	t
b5254078-db58-4514-957f-359883f24d5d	58c087bf-f666-4e3c-bc50-65a281969afe	t
b5254078-db58-4514-957f-359883f24d5d	78e60a5d-f5e1-4599-a9fd-d7650c4bede7	f
b5254078-db58-4514-957f-359883f24d5d	72ce5438-0d41-4413-9e49-45220db0f77f	t
b5254078-db58-4514-957f-359883f24d5d	208c5e9d-49a9-42b2-afff-7141cc47098d	t
b5254078-db58-4514-957f-359883f24d5d	890640c0-b4f4-4674-b0c2-5e4ae6adb179	f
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
-- Data for Name: keycloak_group; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.keycloak_group (id, name, parent_group, realm_id, type) FROM stdin;
\.


--
-- Data for Name: keycloak_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.keycloak_role (id, client_realm_constraint, client_role, description, name, realm_id, client, realm) FROM stdin;
ed9b35ab-4f22-4508-a72e-98bbf47351f3	b5254078-db58-4514-957f-359883f24d5d	f	${role_default-roles}	default-roles-master	b5254078-db58-4514-957f-359883f24d5d	\N	\N
3b9e0823-787b-4c28-8378-b39a8e124cae	b5254078-db58-4514-957f-359883f24d5d	f	${role_admin}	admin	b5254078-db58-4514-957f-359883f24d5d	\N	\N
b01a125c-65fd-4c06-b46e-c2300fb4a608	b5254078-db58-4514-957f-359883f24d5d	f	${role_create-realm}	create-realm	b5254078-db58-4514-957f-359883f24d5d	\N	\N
9c8aeb9f-213e-49ec-9237-3790bc312e8c	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_create-client}	create-client	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
0ca6b004-3293-475f-beb0-8f594ee5220c	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_view-realm}	view-realm	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
31392e7f-d0b5-4ce6-8e24-c72cfeb0fd3d	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_view-users}	view-users	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
76869851-579b-45a9-b2ca-8a0c29c4512b	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_view-clients}	view-clients	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
b32b897a-607c-4b02-9528-f84566c1a154	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_view-events}	view-events	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
3f129924-e6cf-491d-92ca-4fc0acb937ce	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_view-identity-providers}	view-identity-providers	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
4dd7a4eb-eaf3-4bb7-aaf5-91e4ce9680cf	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_view-authorization}	view-authorization	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
5512be5e-38f9-4ba0-a3d9-6dbadaab98aa	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_manage-realm}	manage-realm	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
3b72c030-715c-4a07-a7c8-10f00ce3eda1	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_manage-users}	manage-users	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
8ec7769e-1273-4082-a6be-720440fed827	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_manage-clients}	manage-clients	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
cf03dfcd-09bd-4dda-8b90-cc4c202f4068	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_manage-events}	manage-events	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
f5e3a432-cb75-4728-8852-32cc8c5dc4b7	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_manage-identity-providers}	manage-identity-providers	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
12b0d6fb-fa5f-4cc0-b007-a4a90a928b3b	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_manage-authorization}	manage-authorization	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
23e778e8-7326-41ba-989c-07fb3ec1bee7	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_query-users}	query-users	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
06f82a10-ecfd-469d-a41b-4f7167ac63f3	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_query-clients}	query-clients	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
778dae10-48b3-4c5e-8af7-5c47075b2274	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_query-realms}	query-realms	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
361c9503-a56c-4ca4-9f6f-15e0818fbd2f	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_query-groups}	query-groups	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
5837bc18-7c30-4f68-ad6a-07b08f8dfff0	8eb37595-0e2a-407f-b678-0adbc358a3cf	t	${role_view-profile}	view-profile	b5254078-db58-4514-957f-359883f24d5d	8eb37595-0e2a-407f-b678-0adbc358a3cf	\N
e095369e-b9c1-49df-9f2a-b1b886e836cd	8eb37595-0e2a-407f-b678-0adbc358a3cf	t	${role_manage-account}	manage-account	b5254078-db58-4514-957f-359883f24d5d	8eb37595-0e2a-407f-b678-0adbc358a3cf	\N
ba7a9da9-74de-4880-908e-c4263ce7ad2a	8eb37595-0e2a-407f-b678-0adbc358a3cf	t	${role_manage-account-links}	manage-account-links	b5254078-db58-4514-957f-359883f24d5d	8eb37595-0e2a-407f-b678-0adbc358a3cf	\N
d41824de-3cd4-409a-b7e9-42b89cf2f90f	8eb37595-0e2a-407f-b678-0adbc358a3cf	t	${role_view-applications}	view-applications	b5254078-db58-4514-957f-359883f24d5d	8eb37595-0e2a-407f-b678-0adbc358a3cf	\N
fbcbe300-dfbf-4f7f-9434-ae9cd5a775ca	8eb37595-0e2a-407f-b678-0adbc358a3cf	t	${role_view-consent}	view-consent	b5254078-db58-4514-957f-359883f24d5d	8eb37595-0e2a-407f-b678-0adbc358a3cf	\N
31b72736-bcdf-4935-98bd-8236aa7fa78d	8eb37595-0e2a-407f-b678-0adbc358a3cf	t	${role_manage-consent}	manage-consent	b5254078-db58-4514-957f-359883f24d5d	8eb37595-0e2a-407f-b678-0adbc358a3cf	\N
8a525539-0abf-4e9a-ab6f-47b6c7bdde80	8eb37595-0e2a-407f-b678-0adbc358a3cf	t	${role_view-groups}	view-groups	b5254078-db58-4514-957f-359883f24d5d	8eb37595-0e2a-407f-b678-0adbc358a3cf	\N
7360d6da-7595-408e-bbfb-817f9d5969de	8eb37595-0e2a-407f-b678-0adbc358a3cf	t	${role_delete-account}	delete-account	b5254078-db58-4514-957f-359883f24d5d	8eb37595-0e2a-407f-b678-0adbc358a3cf	\N
ec8e34a6-751f-4f5c-bc16-6bed95dbe863	ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	t	${role_read-token}	read-token	b5254078-db58-4514-957f-359883f24d5d	ce54adc7-f5e9-4c06-a0bb-7990ef84d0ef	\N
69341c5f-caea-40f9-afed-0c25ca437bea	fe30d629-7532-422b-b936-55c9b536ce72	t	${role_impersonation}	impersonation	b5254078-db58-4514-957f-359883f24d5d	fe30d629-7532-422b-b936-55c9b536ce72	\N
97d1d135-720a-491a-a943-80d33f3c890c	b5254078-db58-4514-957f-359883f24d5d	f	${role_offline-access}	offline_access	b5254078-db58-4514-957f-359883f24d5d	\N	\N
105080ec-9746-438e-95f1-5d0aecc778df	b5254078-db58-4514-957f-359883f24d5d	f	${role_uma_authorization}	uma_authorization	b5254078-db58-4514-957f-359883f24d5d	\N	\N
\.


--
-- Data for Name: migration_model; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migration_model (id, version, update_time) FROM stdin;
1wlk8	26.0.0	1795171173
dupv1	26.0.0	1795171073
dupv2	26.0.0	1795170973
dupt1	24.0.0	1700000000
dupt2	25.0.0	1700000000
dupt3	23.0.0	1700000000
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
c9fa8fcb-5fca-438a-821c-629d351f737b	audience resolve	openid-connect	oidc-audience-resolve-mapper	4060f6fc-3444-45a9-8df4-2266df3e4631	\N
6cb7730c-7762-41b6-93af-89b6c4be54ce	locale	openid-connect	oidc-usermodel-attribute-mapper	49c60472-6abf-4e4e-9276-94c2ce99d87c	\N
a5ec308d-ee27-4f44-a804-296ea413dd8c	role list	saml	saml-role-list-mapper	\N	78b024af-9dc6-4045-ab7c-6f0f02808f76
71729d71-b3f5-4272-b25c-b2141f587639	organization	saml	saml-organization-membership-mapper	\N	049c8fed-a64b-4164-9261-47357e2823c8
f121c182-bae9-47a2-8c9b-7b4ef6a0adf8	full name	openid-connect	oidc-full-name-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
da0b79ae-9231-4636-8054-499421a201b0	family name	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
e636e560-0ff9-4de6-accc-2c467b254658	given name	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
ebf088a0-a16e-46e9-b7ba-8a58bed9e054	middle name	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
3bd94bf2-32d7-4c20-973a-029f98a78ae9	nickname	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
f4894cdd-6508-4984-9656-f41832ddd1a0	username	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
f2c26715-93ee-477b-9893-d543057f2fb9	profile	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
77f1cda7-07e2-445d-8ef1-3e68890cb078	picture	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
eadbc70e-603e-424a-ba4e-ba105acfc585	website	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
0f27837e-2e31-403a-9379-83a56cb9e9f7	gender	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
d3a18ecd-3773-4e6f-9a0c-cf3d6a59b4c0	birthdate	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
7585d63a-958c-4b6f-92c1-652db1e7141c	zoneinfo	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
fad8111f-e724-4c60-a971-6d297f7872c4	locale	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
145d680b-cc71-4d89-8132-e3f1daf0af0d	updated at	openid-connect	oidc-usermodel-attribute-mapper	\N	4b4e8fd8-e9cb-45ac-b251-f1b1533a5006
9b06b889-2bb9-4d1a-a0cc-c9e81334ca01	email	openid-connect	oidc-usermodel-attribute-mapper	\N	d20311cd-41fe-4c63-9a9d-3387acd7e23f
de5c9cc0-cd7b-4b14-bc20-564925188148	email verified	openid-connect	oidc-usermodel-property-mapper	\N	d20311cd-41fe-4c63-9a9d-3387acd7e23f
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	address	openid-connect	oidc-address-mapper	\N	fabff712-d65c-48cb-8658-0f2a1992960b
75a12477-ab9d-4e67-9646-4fb701b678b4	phone number	openid-connect	oidc-usermodel-attribute-mapper	\N	83c82161-79df-4db2-90b0-8732d481128a
f3e97bc8-13f7-4ee5-8048-12960bda875c	phone number verified	openid-connect	oidc-usermodel-attribute-mapper	\N	83c82161-79df-4db2-90b0-8732d481128a
2228ebb5-ae41-492d-8366-a2622d68fb47	realm roles	openid-connect	oidc-usermodel-realm-role-mapper	\N	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a
803f5c90-3ab0-443d-884d-24097cecee99	client roles	openid-connect	oidc-usermodel-client-role-mapper	\N	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a
309bfc38-cd9b-4ad5-a521-fc1abefb8f0e	audience resolve	openid-connect	oidc-audience-resolve-mapper	\N	e61fbdfb-b793-49ea-b6f4-5c8c7854c69a
4a704da0-9433-4e30-ae1b-ee667c279714	allowed web origins	openid-connect	oidc-allowed-origins-mapper	\N	58c087bf-f666-4e3c-bc50-65a281969afe
a03165d1-d1c7-4986-8be4-84d35cf29e93	upn	openid-connect	oidc-usermodel-attribute-mapper	\N	78e60a5d-f5e1-4599-a9fd-d7650c4bede7
ec7f555e-ed3f-42b1-ba57-f26789731ca7	groups	openid-connect	oidc-usermodel-realm-role-mapper	\N	78e60a5d-f5e1-4599-a9fd-d7650c4bede7
b86c4dd3-949c-42fb-9b7c-f5e086e67343	acr loa level	openid-connect	oidc-acr-mapper	\N	72ce5438-0d41-4413-9e49-45220db0f77f
aded88bc-107e-40e4-9dad-91715fcb9194	auth_time	openid-connect	oidc-usersessionmodel-note-mapper	\N	208c5e9d-49a9-42b2-afff-7141cc47098d
54e497b3-4efc-4316-9187-ad1d40f52be1	sub	openid-connect	oidc-sub-mapper	\N	208c5e9d-49a9-42b2-afff-7141cc47098d
6e3fd6ae-6820-4ad8-8368-26c9201bc659	organization	openid-connect	oidc-organization-membership-mapper	\N	890640c0-b4f4-4674-b0c2-5e4ae6adb179
\.


--
-- Data for Name: protocol_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper_config (protocol_mapper_id, value, name) FROM stdin;
6cb7730c-7762-41b6-93af-89b6c4be54ce	true	introspection.token.claim
6cb7730c-7762-41b6-93af-89b6c4be54ce	true	userinfo.token.claim
6cb7730c-7762-41b6-93af-89b6c4be54ce	locale	user.attribute
6cb7730c-7762-41b6-93af-89b6c4be54ce	true	id.token.claim
6cb7730c-7762-41b6-93af-89b6c4be54ce	true	access.token.claim
6cb7730c-7762-41b6-93af-89b6c4be54ce	locale	claim.name
6cb7730c-7762-41b6-93af-89b6c4be54ce	String	jsonType.label
a5ec308d-ee27-4f44-a804-296ea413dd8c	false	single
a5ec308d-ee27-4f44-a804-296ea413dd8c	Basic	attribute.nameformat
a5ec308d-ee27-4f44-a804-296ea413dd8c	Role	attribute.name
0f27837e-2e31-403a-9379-83a56cb9e9f7	true	introspection.token.claim
0f27837e-2e31-403a-9379-83a56cb9e9f7	true	userinfo.token.claim
0f27837e-2e31-403a-9379-83a56cb9e9f7	gender	user.attribute
0f27837e-2e31-403a-9379-83a56cb9e9f7	true	id.token.claim
0f27837e-2e31-403a-9379-83a56cb9e9f7	true	access.token.claim
0f27837e-2e31-403a-9379-83a56cb9e9f7	gender	claim.name
0f27837e-2e31-403a-9379-83a56cb9e9f7	String	jsonType.label
145d680b-cc71-4d89-8132-e3f1daf0af0d	true	introspection.token.claim
145d680b-cc71-4d89-8132-e3f1daf0af0d	true	userinfo.token.claim
145d680b-cc71-4d89-8132-e3f1daf0af0d	updatedAt	user.attribute
145d680b-cc71-4d89-8132-e3f1daf0af0d	true	id.token.claim
145d680b-cc71-4d89-8132-e3f1daf0af0d	true	access.token.claim
145d680b-cc71-4d89-8132-e3f1daf0af0d	updated_at	claim.name
145d680b-cc71-4d89-8132-e3f1daf0af0d	long	jsonType.label
3bd94bf2-32d7-4c20-973a-029f98a78ae9	true	introspection.token.claim
3bd94bf2-32d7-4c20-973a-029f98a78ae9	true	userinfo.token.claim
3bd94bf2-32d7-4c20-973a-029f98a78ae9	nickname	user.attribute
3bd94bf2-32d7-4c20-973a-029f98a78ae9	true	id.token.claim
3bd94bf2-32d7-4c20-973a-029f98a78ae9	true	access.token.claim
3bd94bf2-32d7-4c20-973a-029f98a78ae9	nickname	claim.name
3bd94bf2-32d7-4c20-973a-029f98a78ae9	String	jsonType.label
7585d63a-958c-4b6f-92c1-652db1e7141c	true	introspection.token.claim
7585d63a-958c-4b6f-92c1-652db1e7141c	true	userinfo.token.claim
7585d63a-958c-4b6f-92c1-652db1e7141c	zoneinfo	user.attribute
7585d63a-958c-4b6f-92c1-652db1e7141c	true	id.token.claim
7585d63a-958c-4b6f-92c1-652db1e7141c	true	access.token.claim
7585d63a-958c-4b6f-92c1-652db1e7141c	zoneinfo	claim.name
7585d63a-958c-4b6f-92c1-652db1e7141c	String	jsonType.label
77f1cda7-07e2-445d-8ef1-3e68890cb078	true	introspection.token.claim
77f1cda7-07e2-445d-8ef1-3e68890cb078	true	userinfo.token.claim
77f1cda7-07e2-445d-8ef1-3e68890cb078	picture	user.attribute
77f1cda7-07e2-445d-8ef1-3e68890cb078	true	id.token.claim
77f1cda7-07e2-445d-8ef1-3e68890cb078	true	access.token.claim
77f1cda7-07e2-445d-8ef1-3e68890cb078	picture	claim.name
77f1cda7-07e2-445d-8ef1-3e68890cb078	String	jsonType.label
d3a18ecd-3773-4e6f-9a0c-cf3d6a59b4c0	true	introspection.token.claim
d3a18ecd-3773-4e6f-9a0c-cf3d6a59b4c0	true	userinfo.token.claim
d3a18ecd-3773-4e6f-9a0c-cf3d6a59b4c0	birthdate	user.attribute
d3a18ecd-3773-4e6f-9a0c-cf3d6a59b4c0	true	id.token.claim
d3a18ecd-3773-4e6f-9a0c-cf3d6a59b4c0	true	access.token.claim
d3a18ecd-3773-4e6f-9a0c-cf3d6a59b4c0	birthdate	claim.name
d3a18ecd-3773-4e6f-9a0c-cf3d6a59b4c0	String	jsonType.label
da0b79ae-9231-4636-8054-499421a201b0	true	introspection.token.claim
da0b79ae-9231-4636-8054-499421a201b0	true	userinfo.token.claim
da0b79ae-9231-4636-8054-499421a201b0	lastName	user.attribute
da0b79ae-9231-4636-8054-499421a201b0	true	id.token.claim
da0b79ae-9231-4636-8054-499421a201b0	true	access.token.claim
da0b79ae-9231-4636-8054-499421a201b0	family_name	claim.name
da0b79ae-9231-4636-8054-499421a201b0	String	jsonType.label
e636e560-0ff9-4de6-accc-2c467b254658	true	introspection.token.claim
e636e560-0ff9-4de6-accc-2c467b254658	true	userinfo.token.claim
e636e560-0ff9-4de6-accc-2c467b254658	firstName	user.attribute
e636e560-0ff9-4de6-accc-2c467b254658	true	id.token.claim
e636e560-0ff9-4de6-accc-2c467b254658	true	access.token.claim
e636e560-0ff9-4de6-accc-2c467b254658	given_name	claim.name
e636e560-0ff9-4de6-accc-2c467b254658	String	jsonType.label
eadbc70e-603e-424a-ba4e-ba105acfc585	true	introspection.token.claim
eadbc70e-603e-424a-ba4e-ba105acfc585	true	userinfo.token.claim
eadbc70e-603e-424a-ba4e-ba105acfc585	website	user.attribute
eadbc70e-603e-424a-ba4e-ba105acfc585	true	id.token.claim
eadbc70e-603e-424a-ba4e-ba105acfc585	true	access.token.claim
eadbc70e-603e-424a-ba4e-ba105acfc585	website	claim.name
eadbc70e-603e-424a-ba4e-ba105acfc585	String	jsonType.label
ebf088a0-a16e-46e9-b7ba-8a58bed9e054	true	introspection.token.claim
ebf088a0-a16e-46e9-b7ba-8a58bed9e054	true	userinfo.token.claim
ebf088a0-a16e-46e9-b7ba-8a58bed9e054	middleName	user.attribute
ebf088a0-a16e-46e9-b7ba-8a58bed9e054	true	id.token.claim
ebf088a0-a16e-46e9-b7ba-8a58bed9e054	true	access.token.claim
ebf088a0-a16e-46e9-b7ba-8a58bed9e054	middle_name	claim.name
ebf088a0-a16e-46e9-b7ba-8a58bed9e054	String	jsonType.label
f121c182-bae9-47a2-8c9b-7b4ef6a0adf8	true	introspection.token.claim
f121c182-bae9-47a2-8c9b-7b4ef6a0adf8	true	userinfo.token.claim
f121c182-bae9-47a2-8c9b-7b4ef6a0adf8	true	id.token.claim
f121c182-bae9-47a2-8c9b-7b4ef6a0adf8	true	access.token.claim
f2c26715-93ee-477b-9893-d543057f2fb9	true	introspection.token.claim
f2c26715-93ee-477b-9893-d543057f2fb9	true	userinfo.token.claim
f2c26715-93ee-477b-9893-d543057f2fb9	profile	user.attribute
f2c26715-93ee-477b-9893-d543057f2fb9	true	id.token.claim
f2c26715-93ee-477b-9893-d543057f2fb9	true	access.token.claim
f2c26715-93ee-477b-9893-d543057f2fb9	profile	claim.name
f2c26715-93ee-477b-9893-d543057f2fb9	String	jsonType.label
f4894cdd-6508-4984-9656-f41832ddd1a0	true	introspection.token.claim
f4894cdd-6508-4984-9656-f41832ddd1a0	true	userinfo.token.claim
f4894cdd-6508-4984-9656-f41832ddd1a0	username	user.attribute
f4894cdd-6508-4984-9656-f41832ddd1a0	true	id.token.claim
f4894cdd-6508-4984-9656-f41832ddd1a0	true	access.token.claim
f4894cdd-6508-4984-9656-f41832ddd1a0	preferred_username	claim.name
f4894cdd-6508-4984-9656-f41832ddd1a0	String	jsonType.label
fad8111f-e724-4c60-a971-6d297f7872c4	true	introspection.token.claim
fad8111f-e724-4c60-a971-6d297f7872c4	true	userinfo.token.claim
fad8111f-e724-4c60-a971-6d297f7872c4	locale	user.attribute
fad8111f-e724-4c60-a971-6d297f7872c4	true	id.token.claim
fad8111f-e724-4c60-a971-6d297f7872c4	true	access.token.claim
fad8111f-e724-4c60-a971-6d297f7872c4	locale	claim.name
fad8111f-e724-4c60-a971-6d297f7872c4	String	jsonType.label
9b06b889-2bb9-4d1a-a0cc-c9e81334ca01	true	introspection.token.claim
9b06b889-2bb9-4d1a-a0cc-c9e81334ca01	true	userinfo.token.claim
9b06b889-2bb9-4d1a-a0cc-c9e81334ca01	email	user.attribute
9b06b889-2bb9-4d1a-a0cc-c9e81334ca01	true	id.token.claim
9b06b889-2bb9-4d1a-a0cc-c9e81334ca01	true	access.token.claim
9b06b889-2bb9-4d1a-a0cc-c9e81334ca01	email	claim.name
9b06b889-2bb9-4d1a-a0cc-c9e81334ca01	String	jsonType.label
de5c9cc0-cd7b-4b14-bc20-564925188148	true	introspection.token.claim
de5c9cc0-cd7b-4b14-bc20-564925188148	true	userinfo.token.claim
de5c9cc0-cd7b-4b14-bc20-564925188148	emailVerified	user.attribute
de5c9cc0-cd7b-4b14-bc20-564925188148	true	id.token.claim
de5c9cc0-cd7b-4b14-bc20-564925188148	true	access.token.claim
de5c9cc0-cd7b-4b14-bc20-564925188148	email_verified	claim.name
de5c9cc0-cd7b-4b14-bc20-564925188148	boolean	jsonType.label
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	formatted	user.attribute.formatted
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	country	user.attribute.country
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	true	introspection.token.claim
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	postal_code	user.attribute.postal_code
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	true	userinfo.token.claim
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	street	user.attribute.street
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	true	id.token.claim
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	region	user.attribute.region
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	true	access.token.claim
b54bd27b-c5f3-4058-8d7c-4633e8cf183f	locality	user.attribute.locality
75a12477-ab9d-4e67-9646-4fb701b678b4	true	introspection.token.claim
75a12477-ab9d-4e67-9646-4fb701b678b4	true	userinfo.token.claim
75a12477-ab9d-4e67-9646-4fb701b678b4	phoneNumber	user.attribute
75a12477-ab9d-4e67-9646-4fb701b678b4	true	id.token.claim
75a12477-ab9d-4e67-9646-4fb701b678b4	true	access.token.claim
75a12477-ab9d-4e67-9646-4fb701b678b4	phone_number	claim.name
75a12477-ab9d-4e67-9646-4fb701b678b4	String	jsonType.label
f3e97bc8-13f7-4ee5-8048-12960bda875c	true	introspection.token.claim
f3e97bc8-13f7-4ee5-8048-12960bda875c	true	userinfo.token.claim
f3e97bc8-13f7-4ee5-8048-12960bda875c	phoneNumberVerified	user.attribute
f3e97bc8-13f7-4ee5-8048-12960bda875c	true	id.token.claim
f3e97bc8-13f7-4ee5-8048-12960bda875c	true	access.token.claim
f3e97bc8-13f7-4ee5-8048-12960bda875c	phone_number_verified	claim.name
f3e97bc8-13f7-4ee5-8048-12960bda875c	boolean	jsonType.label
2228ebb5-ae41-492d-8366-a2622d68fb47	true	introspection.token.claim
2228ebb5-ae41-492d-8366-a2622d68fb47	true	multivalued
2228ebb5-ae41-492d-8366-a2622d68fb47	foo	user.attribute
2228ebb5-ae41-492d-8366-a2622d68fb47	true	access.token.claim
2228ebb5-ae41-492d-8366-a2622d68fb47	realm_access.roles	claim.name
2228ebb5-ae41-492d-8366-a2622d68fb47	String	jsonType.label
309bfc38-cd9b-4ad5-a521-fc1abefb8f0e	true	introspection.token.claim
309bfc38-cd9b-4ad5-a521-fc1abefb8f0e	true	access.token.claim
803f5c90-3ab0-443d-884d-24097cecee99	true	introspection.token.claim
803f5c90-3ab0-443d-884d-24097cecee99	true	multivalued
803f5c90-3ab0-443d-884d-24097cecee99	foo	user.attribute
803f5c90-3ab0-443d-884d-24097cecee99	true	access.token.claim
803f5c90-3ab0-443d-884d-24097cecee99	resource_access.${client_id}.roles	claim.name
803f5c90-3ab0-443d-884d-24097cecee99	String	jsonType.label
4a704da0-9433-4e30-ae1b-ee667c279714	true	introspection.token.claim
4a704da0-9433-4e30-ae1b-ee667c279714	true	access.token.claim
a03165d1-d1c7-4986-8be4-84d35cf29e93	true	introspection.token.claim
a03165d1-d1c7-4986-8be4-84d35cf29e93	true	userinfo.token.claim
a03165d1-d1c7-4986-8be4-84d35cf29e93	username	user.attribute
a03165d1-d1c7-4986-8be4-84d35cf29e93	true	id.token.claim
a03165d1-d1c7-4986-8be4-84d35cf29e93	true	access.token.claim
a03165d1-d1c7-4986-8be4-84d35cf29e93	upn	claim.name
a03165d1-d1c7-4986-8be4-84d35cf29e93	String	jsonType.label
ec7f555e-ed3f-42b1-ba57-f26789731ca7	true	introspection.token.claim
ec7f555e-ed3f-42b1-ba57-f26789731ca7	true	multivalued
ec7f555e-ed3f-42b1-ba57-f26789731ca7	foo	user.attribute
ec7f555e-ed3f-42b1-ba57-f26789731ca7	true	id.token.claim
ec7f555e-ed3f-42b1-ba57-f26789731ca7	true	access.token.claim
ec7f555e-ed3f-42b1-ba57-f26789731ca7	groups	claim.name
ec7f555e-ed3f-42b1-ba57-f26789731ca7	String	jsonType.label
b86c4dd3-949c-42fb-9b7c-f5e086e67343	true	introspection.token.claim
b86c4dd3-949c-42fb-9b7c-f5e086e67343	true	id.token.claim
b86c4dd3-949c-42fb-9b7c-f5e086e67343	true	access.token.claim
54e497b3-4efc-4316-9187-ad1d40f52be1	true	introspection.token.claim
54e497b3-4efc-4316-9187-ad1d40f52be1	true	access.token.claim
aded88bc-107e-40e4-9dad-91715fcb9194	AUTH_TIME	user.session.note
aded88bc-107e-40e4-9dad-91715fcb9194	true	introspection.token.claim
aded88bc-107e-40e4-9dad-91715fcb9194	true	id.token.claim
aded88bc-107e-40e4-9dad-91715fcb9194	true	access.token.claim
aded88bc-107e-40e4-9dad-91715fcb9194	auth_time	claim.name
aded88bc-107e-40e4-9dad-91715fcb9194	long	jsonType.label
6e3fd6ae-6820-4ad8-8368-26c9201bc659	true	introspection.token.claim
6e3fd6ae-6820-4ad8-8368-26c9201bc659	true	multivalued
6e3fd6ae-6820-4ad8-8368-26c9201bc659	true	id.token.claim
6e3fd6ae-6820-4ad8-8368-26c9201bc659	true	access.token.claim
6e3fd6ae-6820-4ad8-8368-26c9201bc659	organization	claim.name
6e3fd6ae-6820-4ad8-8368-26c9201bc659	String	jsonType.label
\.


--
-- Data for Name: realm; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm (id, access_code_lifespan, user_action_lifespan, access_token_lifespan, account_theme, admin_theme, email_theme, enabled, events_enabled, events_expiration, login_theme, name, not_before, password_policy, registration_allowed, remember_me, reset_password_allowed, social, ssl_required, sso_idle_timeout, sso_max_lifespan, update_profile_on_soc_login, verify_email, master_admin_client, login_lifespan, internationalization_enabled, default_locale, reg_email_as_username, admin_events_enabled, admin_events_details_enabled, edit_username_allowed, otp_policy_counter, otp_policy_window, otp_policy_period, otp_policy_digits, otp_policy_alg, otp_policy_type, browser_flow, registration_flow, direct_grant_flow, reset_credentials_flow, client_auth_flow, offline_session_idle_timeout, revoke_refresh_token, access_token_life_implicit, login_with_email_allowed, duplicate_emails_allowed, docker_auth_flow, refresh_token_max_reuse, allow_user_managed_access, sso_max_lifespan_remember_me, sso_idle_timeout_remember_me, default_role) FROM stdin;
b5254078-db58-4514-957f-359883f24d5d	60	300	60	\N	\N	\N	t	f	0	\N	master	0	\N	f	f	f	f	EXTERNAL	1800	36000	f	f	fe30d629-7532-422b-b936-55c9b536ce72	1800	f	\N	f	f	f	f	0	1	30	6	HmacSHA1	totp	bafa7b49-c454-4f52-8dc4-7e1d6a93fd06	8453e54d-4c70-4c85-90a8-56cf057f6f44	e733ae1b-57da-4d18-b57e-5bb228ed9b40	8537cf5b-2484-4fdb-a39b-88d45061a788	87962fe4-fc11-465b-8fc2-5c4f81515031	2592000	f	900	t	f	e5170967-ea8c-49d7-9614-5dadf7096466	0	f	0	0	ed9b35ab-4f22-4508-a72e-98bbf47351f3
\.


--
-- Data for Name: realm_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_attribute (name, realm_id, value) FROM stdin;
_browser_header.contentSecurityPolicyReportOnly	b5254078-db58-4514-957f-359883f24d5d	
_browser_header.xContentTypeOptions	b5254078-db58-4514-957f-359883f24d5d	nosniff
_browser_header.referrerPolicy	b5254078-db58-4514-957f-359883f24d5d	no-referrer
_browser_header.xRobotsTag	b5254078-db58-4514-957f-359883f24d5d	none
_browser_header.xFrameOptions	b5254078-db58-4514-957f-359883f24d5d	SAMEORIGIN
_browser_header.contentSecurityPolicy	b5254078-db58-4514-957f-359883f24d5d	frame-src 'self'; frame-ancestors 'self'; object-src 'none';
_browser_header.xXSSProtection	b5254078-db58-4514-957f-359883f24d5d	1; mode=block
_browser_header.strictTransportSecurity	b5254078-db58-4514-957f-359883f24d5d	max-age=31536000; includeSubDomains
bruteForceProtected	b5254078-db58-4514-957f-359883f24d5d	false
permanentLockout	b5254078-db58-4514-957f-359883f24d5d	false
maxTemporaryLockouts	b5254078-db58-4514-957f-359883f24d5d	0
maxFailureWaitSeconds	b5254078-db58-4514-957f-359883f24d5d	900
minimumQuickLoginWaitSeconds	b5254078-db58-4514-957f-359883f24d5d	60
waitIncrementSeconds	b5254078-db58-4514-957f-359883f24d5d	60
quickLoginCheckMilliSeconds	b5254078-db58-4514-957f-359883f24d5d	1000
maxDeltaTimeSeconds	b5254078-db58-4514-957f-359883f24d5d	43200
failureFactor	b5254078-db58-4514-957f-359883f24d5d	30
realmReusableOtpCode	b5254078-db58-4514-957f-359883f24d5d	false
firstBrokerLoginFlowId	b5254078-db58-4514-957f-359883f24d5d	9603aaf0-84d9-43cb-b59b-0787d6b2705a
displayName	b5254078-db58-4514-957f-359883f24d5d	Keycloak
displayNameHtml	b5254078-db58-4514-957f-359883f24d5d	<div class="kc-logo-text"><span>Keycloak</span></div>
defaultSignatureAlgorithm	b5254078-db58-4514-957f-359883f24d5d	RS256
offlineSessionMaxLifespanEnabled	b5254078-db58-4514-957f-359883f24d5d	false
offlineSessionMaxLifespan	b5254078-db58-4514-957f-359883f24d5d	5184000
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
b5254078-db58-4514-957f-359883f24d5d	jboss-logging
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
password	password	t	t	b5254078-db58-4514-957f-359883f24d5d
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
8eb37595-0e2a-407f-b678-0adbc358a3cf	/realms/master/account/*
4060f6fc-3444-45a9-8df4-2266df3e4631	/realms/master/account/*
49c60472-6abf-4e4e-9276-94c2ce99d87c	/admin/master/console/*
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
81849433-9759-4eb8-9272-25ac1c08e543	VERIFY_EMAIL	Verify Email	b5254078-db58-4514-957f-359883f24d5d	t	f	VERIFY_EMAIL	50
fa3f785a-a127-4f9c-8f5d-4bbbaada4f23	UPDATE_PROFILE	Update Profile	b5254078-db58-4514-957f-359883f24d5d	t	f	UPDATE_PROFILE	40
85295862-c04c-4d95-a397-997ca21c83ff	CONFIGURE_TOTP	Configure OTP	b5254078-db58-4514-957f-359883f24d5d	t	f	CONFIGURE_TOTP	10
9b058d48-f7d7-4110-9d0f-0be3b1dde8d5	UPDATE_PASSWORD	Update Password	b5254078-db58-4514-957f-359883f24d5d	t	f	UPDATE_PASSWORD	30
cc28eebe-10b3-4b2c-b020-f3e72114f10e	TERMS_AND_CONDITIONS	Terms and Conditions	b5254078-db58-4514-957f-359883f24d5d	f	f	TERMS_AND_CONDITIONS	20
675a782e-d520-4e29-9ea9-cba8d7161677	delete_account	Delete Account	b5254078-db58-4514-957f-359883f24d5d	f	f	delete_account	60
ea62fe5f-ee53-4067-bce7-02f3204343ac	delete_credential	Delete Credential	b5254078-db58-4514-957f-359883f24d5d	t	f	delete_credential	100
8ae01fa9-bd21-4142-becb-13e56f6166b6	update_user_locale	Update User Locale	b5254078-db58-4514-957f-359883f24d5d	t	f	update_user_locale	1000
4f801f6b-57e5-41ce-8131-e2525519e4c9	webauthn-register	Webauthn Register	b5254078-db58-4514-957f-359883f24d5d	t	f	webauthn-register	70
5cdef587-a338-4d6e-bcf8-575cebd9b442	webauthn-register-passwordless	Webauthn Register Passwordless	b5254078-db58-4514-957f-359883f24d5d	t	f	webauthn-register-passwordless	80
bfa63456-6118-4b27-b9d9-37f60f67efac	VERIFY_PROFILE	Verify Profile	b5254078-db58-4514-957f-359883f24d5d	t	f	VERIFY_PROFILE	90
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
4060f6fc-3444-45a9-8df4-2266df3e4631	8a525539-0abf-4e9a-ab6f-47b6c7bdde80
4060f6fc-3444-45a9-8df4-2266df3e4631	e095369e-b9c1-49df-9f2a-b1b886e836cd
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
-- Data for Name: username_login_failure; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.username_login_failure (realm_id, username, failed_login_not_before, last_failure, last_ip_failure, num_failures) FROM stdin;
\.


--
-- Data for Name: web_origins; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.web_origins (client_id, value) FROM stdin;
49c60472-6abf-4e4e-9276-94c2ce99d87c	+
\.


--
-- Name: username_login_failure CONSTRAINT_17-2; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.username_login_failure
    ADD CONSTRAINT "CONSTRAINT_17-2" PRIMARY KEY (realm_id, username);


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


