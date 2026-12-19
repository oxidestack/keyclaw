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
-- Name: client_session; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_session (
    id character varying(36) NOT NULL,
    client_id character varying(36),
    redirect_uri character varying(255),
    state character varying(255),
    "timestamp" integer,
    session_id character varying(36),
    auth_method character varying(255),
    realm_id character varying(255),
    auth_user_id character varying(36),
    current_action character varying(36)
);


--
-- Name: client_session_auth_status; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_session_auth_status (
    authenticator character varying(36) NOT NULL,
    status integer,
    client_session character varying(36) NOT NULL
);


--
-- Name: client_session_note; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_session_note (
    name character varying(255) NOT NULL,
    value character varying(255),
    client_session character varying(36) NOT NULL
);


--
-- Name: client_session_prot_mapper; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_session_prot_mapper (
    protocol_mapper_id character varying(36) NOT NULL,
    client_session character varying(36) NOT NULL
);


--
-- Name: client_session_role; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_session_role (
    role_id character varying(255) NOT NULL,
    client_session character varying(36) NOT NULL
);


--
-- Name: client_user_session_note; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_user_session_note (
    name character varying(255) NOT NULL,
    value character varying(2048),
    client_session character varying(36) NOT NULL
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
    link_only boolean DEFAULT false NOT NULL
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
    realm_id character varying(36)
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
    external_client_id character varying(255) DEFAULT 'local'::character varying NOT NULL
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
    last_session_refresh integer DEFAULT 0 NOT NULL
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
    user_id character varying(36) NOT NULL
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
-- Name: user_session; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_session (
    id character varying(36) NOT NULL,
    auth_method character varying(255),
    ip_address character varying(255),
    last_session_refresh integer,
    login_username character varying(255),
    realm_id character varying(255),
    remember_me boolean DEFAULT false NOT NULL,
    started integer,
    user_id character varying(255),
    user_session_state integer,
    broker_session_id character varying(255),
    broker_user_id character varying(255)
);


--
-- Name: user_session_note; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_session_note (
    user_session character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    value character varying(2048)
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
cae09895-df34-485f-961f-e040127615e7	\N	auth-cookie	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	d233ffc4-deb9-4ae3-943b-1574bc2bec83	2	10	f	\N	\N
23f66489-63ff-4732-bdb3-8df43f0200e4	\N	auth-spnego	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	d233ffc4-deb9-4ae3-943b-1574bc2bec83	3	20	f	\N	\N
7669952e-ffbe-4958-b4b8-5135168341e0	\N	identity-provider-redirector	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	d233ffc4-deb9-4ae3-943b-1574bc2bec83	2	25	f	\N	\N
95770c9a-adeb-4e4d-82dd-4603f1045331	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	d233ffc4-deb9-4ae3-943b-1574bc2bec83	2	30	t	5abb2871-d878-42a4-b411-d7d7a81c78c5	\N
2e7504f7-4f23-49b8-8690-411a940abd79	\N	auth-username-password-form	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	5abb2871-d878-42a4-b411-d7d7a81c78c5	0	10	f	\N	\N
b321e86d-7c3c-4d12-95fb-7ec35952d80a	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	5abb2871-d878-42a4-b411-d7d7a81c78c5	1	20	t	635bb725-132b-42ae-abdf-bbdd8b853f37	\N
e16d3aef-7e84-4c79-b3e5-3eae21defdce	\N	conditional-user-configured	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	635bb725-132b-42ae-abdf-bbdd8b853f37	0	10	f	\N	\N
4796f496-be5e-476a-a6bd-23fdc0108d78	\N	auth-otp-form	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	635bb725-132b-42ae-abdf-bbdd8b853f37	0	20	f	\N	\N
0a8a5c04-6af6-44d6-86c3-015ed34dbeac	\N	direct-grant-validate-username	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	e66f93cb-e2d9-4e68-a823-a6c1b97f2233	0	10	f	\N	\N
3cb56466-c88e-4bfb-b956-1fdebb01a357	\N	direct-grant-validate-password	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	e66f93cb-e2d9-4e68-a823-a6c1b97f2233	0	20	f	\N	\N
30003b4c-45eb-4c8d-b7d9-3f5f4a550505	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	e66f93cb-e2d9-4e68-a823-a6c1b97f2233	1	30	t	8aec6729-827d-4564-87d4-5926bcda525e	\N
3f3953bc-2b82-401c-b414-d281746bafe6	\N	conditional-user-configured	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	8aec6729-827d-4564-87d4-5926bcda525e	0	10	f	\N	\N
ab6367e0-df25-4da3-b1d2-02d5659ce93d	\N	direct-grant-validate-otp	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	8aec6729-827d-4564-87d4-5926bcda525e	0	20	f	\N	\N
6bacdb6d-e0ba-45db-bd83-e358daa6a072	\N	registration-page-form	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	10421131-037b-4f5e-b7fc-c8b43d1476a7	0	10	t	28b46d20-b264-4caa-836e-ac028858365a	\N
a1818248-bb42-46c3-828d-6abf24875491	\N	registration-user-creation	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	28b46d20-b264-4caa-836e-ac028858365a	0	20	f	\N	\N
d18dfb10-9633-4424-816d-3af7ebbf1e17	\N	registration-password-action	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	28b46d20-b264-4caa-836e-ac028858365a	0	50	f	\N	\N
4e632ca0-68f7-4c79-b72a-96b5fc364fee	\N	registration-recaptcha-action	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	28b46d20-b264-4caa-836e-ac028858365a	3	60	f	\N	\N
60586f63-b23b-4b89-9619-cf1e1c98b5e8	\N	registration-terms-and-conditions	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	28b46d20-b264-4caa-836e-ac028858365a	3	70	f	\N	\N
91f32fac-f9d4-446b-b064-75237443fa87	\N	reset-credentials-choose-user	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	4e91331c-337a-43fa-8e34-0de6f42514bf	0	10	f	\N	\N
72fc5980-381c-439b-acb0-c3c82a195133	\N	reset-credential-email	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	4e91331c-337a-43fa-8e34-0de6f42514bf	0	20	f	\N	\N
61741ded-3031-4328-aec4-a56b39fe2f69	\N	reset-password	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	4e91331c-337a-43fa-8e34-0de6f42514bf	0	30	f	\N	\N
28f20fd6-44d9-4f9d-86af-3945013913a9	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	4e91331c-337a-43fa-8e34-0de6f42514bf	1	40	t	0134ba99-62c8-47f3-ac75-d4437d0bbd04	\N
fad2a2b2-2c95-459a-838b-8c8445e81599	\N	conditional-user-configured	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	0134ba99-62c8-47f3-ac75-d4437d0bbd04	0	10	f	\N	\N
00a381b9-1de6-424a-b703-85377c1d0923	\N	reset-otp	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	0134ba99-62c8-47f3-ac75-d4437d0bbd04	0	20	f	\N	\N
ec620ef4-0a9f-4fee-a07a-ef2ffa3b8a43	\N	client-secret	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	d94877f9-5935-4945-91e3-d1c3c8f3c233	2	10	f	\N	\N
500b5900-1fe8-42a0-89db-c357a09f4140	\N	client-jwt	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	d94877f9-5935-4945-91e3-d1c3c8f3c233	2	20	f	\N	\N
0c7565a7-7ccd-41dd-9175-85c8a94a036f	\N	client-secret-jwt	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	d94877f9-5935-4945-91e3-d1c3c8f3c233	2	30	f	\N	\N
8aa764e5-bd64-4c7e-98c6-c7b5476b27df	\N	client-x509	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	d94877f9-5935-4945-91e3-d1c3c8f3c233	2	40	f	\N	\N
83854214-7598-4c33-a6e6-f339bdd4fe44	\N	idp-review-profile	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	345e5fb1-c3cd-4811-8ec8-2d2153733239	0	10	f	\N	4391b786-8b72-4f05-8a99-7e765db0e24d
a6212fbc-f8df-4f41-8924-5942a6361953	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	345e5fb1-c3cd-4811-8ec8-2d2153733239	0	20	t	4ce35ed4-fc11-461b-941f-115146ea9960	\N
1c2c6093-f915-4537-80b0-cc1857fe060d	\N	idp-create-user-if-unique	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	4ce35ed4-fc11-461b-941f-115146ea9960	2	10	f	\N	45ff7436-7e2c-4bff-a658-6930f8252769
d4d6ce53-f6bb-41fd-903f-e316b7a487b2	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	4ce35ed4-fc11-461b-941f-115146ea9960	2	20	t	a3fa2f0f-6d61-410e-aba5-07050d85704f	\N
a33e5c91-ef9e-48a6-9488-73143f079613	\N	idp-confirm-link	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	a3fa2f0f-6d61-410e-aba5-07050d85704f	0	10	f	\N	\N
2b5055fe-f1f4-410e-b965-cc1261bae434	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	a3fa2f0f-6d61-410e-aba5-07050d85704f	0	20	t	49fcdb1f-852b-4667-b579-6016073a5594	\N
3c193333-c228-4c75-81ec-82617b92ba0d	\N	idp-email-verification	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	49fcdb1f-852b-4667-b579-6016073a5594	2	10	f	\N	\N
bfabee93-7f4f-44a7-9961-310210c8c752	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	49fcdb1f-852b-4667-b579-6016073a5594	2	20	t	cc9e63c6-81c9-4d12-9b2e-1beae3e01f14	\N
7594d3d6-5c07-4f5b-a84a-aed5dd1ef0eb	\N	idp-username-password-form	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	cc9e63c6-81c9-4d12-9b2e-1beae3e01f14	0	10	f	\N	\N
54383992-0423-4175-9e41-19e3f6fc2eb2	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	cc9e63c6-81c9-4d12-9b2e-1beae3e01f14	1	20	t	1e3a41b4-78b6-4bfb-9418-b3cbf22147c8	\N
0bc7c361-61c4-4ad1-bd07-5c962e44020c	\N	conditional-user-configured	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1e3a41b4-78b6-4bfb-9418-b3cbf22147c8	0	10	f	\N	\N
8affadeb-0d3b-4e07-a89e-11e11c70308c	\N	auth-otp-form	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1e3a41b4-78b6-4bfb-9418-b3cbf22147c8	0	20	f	\N	\N
2fb7dc8a-21a2-4673-bd4f-b7c4a5c78b69	\N	http-basic-authenticator	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	138e001f-ecc1-4296-83c0-0069fcbcaf62	0	10	f	\N	\N
0146a690-ccaa-4d43-92f1-4f6197fd8096	\N	docker-http-basic-authenticator	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	b7f5f254-7ca1-4248-a129-afc6913b2380	0	10	f	\N	\N
\.


--
-- Data for Name: authentication_flow; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_flow (id, alias, description, realm_id, provider_id, top_level, built_in) FROM stdin;
d233ffc4-deb9-4ae3-943b-1574bc2bec83	browser	browser based authentication	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	t	t
5abb2871-d878-42a4-b411-d7d7a81c78c5	forms	Username, password, otp and other auth forms.	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	f	t
635bb725-132b-42ae-abdf-bbdd8b853f37	Browser - Conditional OTP	Flow to determine if the OTP is required for the authentication	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	f	t
e66f93cb-e2d9-4e68-a823-a6c1b97f2233	direct grant	OpenID Connect Resource Owner Grant	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	t	t
8aec6729-827d-4564-87d4-5926bcda525e	Direct Grant - Conditional OTP	Flow to determine if the OTP is required for the authentication	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	f	t
10421131-037b-4f5e-b7fc-c8b43d1476a7	registration	registration flow	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	t	t
28b46d20-b264-4caa-836e-ac028858365a	registration form	registration form	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	form-flow	f	t
4e91331c-337a-43fa-8e34-0de6f42514bf	reset credentials	Reset credentials for a user if they forgot their password or something	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	t	t
0134ba99-62c8-47f3-ac75-d4437d0bbd04	Reset - Conditional OTP	Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	f	t
d94877f9-5935-4945-91e3-d1c3c8f3c233	clients	Base authentication for clients	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	client-flow	t	t
345e5fb1-c3cd-4811-8ec8-2d2153733239	first broker login	Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	t	t
4ce35ed4-fc11-461b-941f-115146ea9960	User creation or linking	Flow for the existing/non-existing user alternatives	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	f	t
a3fa2f0f-6d61-410e-aba5-07050d85704f	Handle Existing Account	Handle what to do if there is existing account with same email/username like authenticated identity provider	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	f	t
49fcdb1f-852b-4667-b579-6016073a5594	Account verification options	Method with which to verity the existing account	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	f	t
cc9e63c6-81c9-4d12-9b2e-1beae3e01f14	Verify Existing Account by Re-authentication	Reauthentication of existing account	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	f	t
1e3a41b4-78b6-4bfb-9418-b3cbf22147c8	First broker login - Conditional OTP	Flow to determine if the OTP is required for the authentication	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	f	t
138e001f-ecc1-4296-83c0-0069fcbcaf62	saml ecp	SAML ECP Profile Authentication Flow	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	t	t
b7f5f254-7ca1-4248-a129-afc6913b2380	docker auth	Used by Docker clients to authenticate against the IDP	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	basic-flow	t	t
\.


--
-- Data for Name: authenticator_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config (id, alias, realm_id) FROM stdin;
4391b786-8b72-4f05-8a99-7e765db0e24d	review profile config	cc8d2f8e-8287-40fe-8c57-4c40ab494f35
45ff7436-7e2c-4bff-a658-6930f8252769	create unique user config	cc8d2f8e-8287-40fe-8c57-4c40ab494f35
\.


--
-- Data for Name: authenticator_config_entry; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config_entry (authenticator_id, value, name) FROM stdin;
4391b786-8b72-4f05-8a99-7e765db0e24d	missing	update.profile.on.first.login
45ff7436-7e2c-4bff-a658-6930f8252769	false	require.password.update.after.registration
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
1142f2ef-903c-4b02-9efe-c28b09941357	t	f	master-realm	0	f	\N	\N	t	\N	f	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N	0	f	f	master Realm	f	client-secret	\N	\N	\N	t	f	f	f
20b0b089-2355-402e-bf49-698b84d4495d	t	f	account	0	t	\N	/realms/master/account/	f	\N	f	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	openid-connect	0	f	f	${client_account}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	t	f	account-console	0	t	\N	/realms/master/account/	f	\N	f	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	openid-connect	0	f	f	${client_account-console}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
227d1309-2576-4106-9ea1-5e497338d0ae	t	f	broker	0	f	\N	\N	t	\N	f	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	openid-connect	0	f	f	${client_broker}	f	client-secret	\N	\N	\N	t	f	f	f
7602afaa-570a-4102-ad16-a9e13f89be81	t	f	security-admin-console	0	t	\N	/admin/master/console/	f	\N	f	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	openid-connect	0	f	f	${client_security-admin-console}	f	client-secret	${authAdminUrl}	\N	\N	t	f	f	f
66840aa9-9737-4ca6-ac45-c2e64df144b2	t	f	admin-cli	0	t	\N	\N	f	\N	f	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	openid-connect	0	f	f	${client_admin-cli}	f	client-secret	\N	\N	\N	f	f	t	f
\.


--
-- Data for Name: client_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_attributes (client_id, name, value) FROM stdin;
20b0b089-2355-402e-bf49-698b84d4495d	post.logout.redirect.uris	+
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	post.logout.redirect.uris	+
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	pkce.code.challenge.method	S256
7602afaa-570a-4102-ad16-a9e13f89be81	post.logout.redirect.uris	+
7602afaa-570a-4102-ad16-a9e13f89be81	pkce.code.challenge.method	S256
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
2948e314-2a91-454e-833b-577f3ea6e6b6	offline_access	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	OpenID Connect built-in scope: offline_access	openid-connect
a613d8f7-3a22-4908-8242-5b088c706188	role_list	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	SAML role list	saml
fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	profile	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	OpenID Connect built-in scope: profile	openid-connect
6857e8d5-49a2-4e60-9ad7-ff469c6a828e	email	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	OpenID Connect built-in scope: email	openid-connect
eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	address	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	OpenID Connect built-in scope: address	openid-connect
66e24c83-9a8a-49fd-aeab-1deddaa1c357	phone	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	OpenID Connect built-in scope: phone	openid-connect
fd71d117-dd65-491b-b33a-44659dc7f226	roles	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	OpenID Connect scope for add user roles to the access token	openid-connect
a8952acc-9ad6-479a-96c2-0cac623fc285	web-origins	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	OpenID Connect scope for add allowed web origins to the access token	openid-connect
09456144-eb02-4711-8f05-08128c962c8a	microprofile-jwt	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	Microprofile - JWT built-in scope	openid-connect
e37b1430-eb2b-49ad-86ba-f567158fd5dd	acr	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	OpenID Connect scope for add acr (authentication context class reference) to the token	openid-connect
\.


--
-- Data for Name: client_scope_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_attributes (scope_id, value, name) FROM stdin;
2948e314-2a91-454e-833b-577f3ea6e6b6	true	display.on.consent.screen
2948e314-2a91-454e-833b-577f3ea6e6b6	${offlineAccessScopeConsentText}	consent.screen.text
a613d8f7-3a22-4908-8242-5b088c706188	true	display.on.consent.screen
a613d8f7-3a22-4908-8242-5b088c706188	${samlRoleListScopeConsentText}	consent.screen.text
fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	true	display.on.consent.screen
fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	${profileScopeConsentText}	consent.screen.text
fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	true	include.in.token.scope
6857e8d5-49a2-4e60-9ad7-ff469c6a828e	true	display.on.consent.screen
6857e8d5-49a2-4e60-9ad7-ff469c6a828e	${emailScopeConsentText}	consent.screen.text
6857e8d5-49a2-4e60-9ad7-ff469c6a828e	true	include.in.token.scope
eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	true	display.on.consent.screen
eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	${addressScopeConsentText}	consent.screen.text
eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	true	include.in.token.scope
66e24c83-9a8a-49fd-aeab-1deddaa1c357	true	display.on.consent.screen
66e24c83-9a8a-49fd-aeab-1deddaa1c357	${phoneScopeConsentText}	consent.screen.text
66e24c83-9a8a-49fd-aeab-1deddaa1c357	true	include.in.token.scope
fd71d117-dd65-491b-b33a-44659dc7f226	true	display.on.consent.screen
fd71d117-dd65-491b-b33a-44659dc7f226	${rolesScopeConsentText}	consent.screen.text
fd71d117-dd65-491b-b33a-44659dc7f226	false	include.in.token.scope
a8952acc-9ad6-479a-96c2-0cac623fc285	false	display.on.consent.screen
a8952acc-9ad6-479a-96c2-0cac623fc285		consent.screen.text
a8952acc-9ad6-479a-96c2-0cac623fc285	false	include.in.token.scope
09456144-eb02-4711-8f05-08128c962c8a	false	display.on.consent.screen
09456144-eb02-4711-8f05-08128c962c8a	true	include.in.token.scope
e37b1430-eb2b-49ad-86ba-f567158fd5dd	false	display.on.consent.screen
e37b1430-eb2b-49ad-86ba-f567158fd5dd	false	include.in.token.scope
\.


--
-- Data for Name: client_scope_client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_client (client_id, scope_id, default_scope) FROM stdin;
20b0b089-2355-402e-bf49-698b84d4495d	a8952acc-9ad6-479a-96c2-0cac623fc285	t
20b0b089-2355-402e-bf49-698b84d4495d	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	t
20b0b089-2355-402e-bf49-698b84d4495d	6857e8d5-49a2-4e60-9ad7-ff469c6a828e	t
20b0b089-2355-402e-bf49-698b84d4495d	fd71d117-dd65-491b-b33a-44659dc7f226	t
20b0b089-2355-402e-bf49-698b84d4495d	e37b1430-eb2b-49ad-86ba-f567158fd5dd	t
20b0b089-2355-402e-bf49-698b84d4495d	66e24c83-9a8a-49fd-aeab-1deddaa1c357	f
20b0b089-2355-402e-bf49-698b84d4495d	09456144-eb02-4711-8f05-08128c962c8a	f
20b0b089-2355-402e-bf49-698b84d4495d	eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	f
20b0b089-2355-402e-bf49-698b84d4495d	2948e314-2a91-454e-833b-577f3ea6e6b6	f
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	a8952acc-9ad6-479a-96c2-0cac623fc285	t
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	t
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	6857e8d5-49a2-4e60-9ad7-ff469c6a828e	t
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	fd71d117-dd65-491b-b33a-44659dc7f226	t
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	e37b1430-eb2b-49ad-86ba-f567158fd5dd	t
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	66e24c83-9a8a-49fd-aeab-1deddaa1c357	f
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	09456144-eb02-4711-8f05-08128c962c8a	f
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	f
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	2948e314-2a91-454e-833b-577f3ea6e6b6	f
66840aa9-9737-4ca6-ac45-c2e64df144b2	a8952acc-9ad6-479a-96c2-0cac623fc285	t
66840aa9-9737-4ca6-ac45-c2e64df144b2	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	t
66840aa9-9737-4ca6-ac45-c2e64df144b2	6857e8d5-49a2-4e60-9ad7-ff469c6a828e	t
66840aa9-9737-4ca6-ac45-c2e64df144b2	fd71d117-dd65-491b-b33a-44659dc7f226	t
66840aa9-9737-4ca6-ac45-c2e64df144b2	e37b1430-eb2b-49ad-86ba-f567158fd5dd	t
66840aa9-9737-4ca6-ac45-c2e64df144b2	66e24c83-9a8a-49fd-aeab-1deddaa1c357	f
66840aa9-9737-4ca6-ac45-c2e64df144b2	09456144-eb02-4711-8f05-08128c962c8a	f
66840aa9-9737-4ca6-ac45-c2e64df144b2	eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	f
66840aa9-9737-4ca6-ac45-c2e64df144b2	2948e314-2a91-454e-833b-577f3ea6e6b6	f
227d1309-2576-4106-9ea1-5e497338d0ae	a8952acc-9ad6-479a-96c2-0cac623fc285	t
227d1309-2576-4106-9ea1-5e497338d0ae	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	t
227d1309-2576-4106-9ea1-5e497338d0ae	6857e8d5-49a2-4e60-9ad7-ff469c6a828e	t
227d1309-2576-4106-9ea1-5e497338d0ae	fd71d117-dd65-491b-b33a-44659dc7f226	t
227d1309-2576-4106-9ea1-5e497338d0ae	e37b1430-eb2b-49ad-86ba-f567158fd5dd	t
227d1309-2576-4106-9ea1-5e497338d0ae	66e24c83-9a8a-49fd-aeab-1deddaa1c357	f
227d1309-2576-4106-9ea1-5e497338d0ae	09456144-eb02-4711-8f05-08128c962c8a	f
227d1309-2576-4106-9ea1-5e497338d0ae	eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	f
227d1309-2576-4106-9ea1-5e497338d0ae	2948e314-2a91-454e-833b-577f3ea6e6b6	f
1142f2ef-903c-4b02-9efe-c28b09941357	a8952acc-9ad6-479a-96c2-0cac623fc285	t
1142f2ef-903c-4b02-9efe-c28b09941357	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	t
1142f2ef-903c-4b02-9efe-c28b09941357	6857e8d5-49a2-4e60-9ad7-ff469c6a828e	t
1142f2ef-903c-4b02-9efe-c28b09941357	fd71d117-dd65-491b-b33a-44659dc7f226	t
1142f2ef-903c-4b02-9efe-c28b09941357	e37b1430-eb2b-49ad-86ba-f567158fd5dd	t
1142f2ef-903c-4b02-9efe-c28b09941357	66e24c83-9a8a-49fd-aeab-1deddaa1c357	f
1142f2ef-903c-4b02-9efe-c28b09941357	09456144-eb02-4711-8f05-08128c962c8a	f
1142f2ef-903c-4b02-9efe-c28b09941357	eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	f
1142f2ef-903c-4b02-9efe-c28b09941357	2948e314-2a91-454e-833b-577f3ea6e6b6	f
7602afaa-570a-4102-ad16-a9e13f89be81	a8952acc-9ad6-479a-96c2-0cac623fc285	t
7602afaa-570a-4102-ad16-a9e13f89be81	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	t
7602afaa-570a-4102-ad16-a9e13f89be81	6857e8d5-49a2-4e60-9ad7-ff469c6a828e	t
7602afaa-570a-4102-ad16-a9e13f89be81	fd71d117-dd65-491b-b33a-44659dc7f226	t
7602afaa-570a-4102-ad16-a9e13f89be81	e37b1430-eb2b-49ad-86ba-f567158fd5dd	t
7602afaa-570a-4102-ad16-a9e13f89be81	66e24c83-9a8a-49fd-aeab-1deddaa1c357	f
7602afaa-570a-4102-ad16-a9e13f89be81	09456144-eb02-4711-8f05-08128c962c8a	f
7602afaa-570a-4102-ad16-a9e13f89be81	eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	f
7602afaa-570a-4102-ad16-a9e13f89be81	2948e314-2a91-454e-833b-577f3ea6e6b6	f
\.


--
-- Data for Name: client_scope_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_role_mapping (scope_id, role_id) FROM stdin;
2948e314-2a91-454e-833b-577f3ea6e6b6	03013fd4-5e6b-4b6b-9f91-9a500bc450c8
\.


--
-- Data for Name: client_session; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_session (id, client_id, redirect_uri, state, "timestamp", session_id, auth_method, realm_id, auth_user_id, current_action) FROM stdin;
\.


--
-- Data for Name: client_session_auth_status; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_session_auth_status (authenticator, status, client_session) FROM stdin;
\.


--
-- Data for Name: client_session_note; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_session_note (name, value, client_session) FROM stdin;
\.


--
-- Data for Name: client_session_prot_mapper; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_session_prot_mapper (protocol_mapper_id, client_session) FROM stdin;
\.


--
-- Data for Name: client_session_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_session_role (role_id, client_session) FROM stdin;
\.


--
-- Data for Name: client_user_session_note; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_user_session_note (name, value, client_session) FROM stdin;
\.


--
-- Data for Name: component; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component (id, name, parent_id, provider_id, provider_type, realm_id, sub_type) FROM stdin;
353c9ad0-1578-4ddc-9487-39dc1313fe60	Trusted Hosts	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	trusted-hosts	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	anonymous
be120f1e-ac07-47e1-aeab-315e432c3fb1	Consent Required	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	consent-required	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	anonymous
ca42ae78-6fb4-4d7e-8cbf-4fccba9aede5	Full Scope Disabled	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	scope	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	anonymous
961f0dcf-6ec5-41c2-9320-082f34a04018	Max Clients Limit	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	max-clients	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	anonymous
b43db490-2a04-44cf-8e14-e56fd8a5bc8e	Allowed Protocol Mapper Types	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	anonymous
7eda2508-6682-4e91-a7a2-56baace063ff	Allowed Client Scopes	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	anonymous
dafccc10-ddf9-4062-bbd5-40e0ecbda4a7	Allowed Protocol Mapper Types	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	authenticated
0ff3a16e-b620-4d3f-8066-39a76cf21d88	Allowed Client Scopes	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	authenticated
f9fe3dda-829a-4023-9878-6f92657fff66	rsa-generated	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	rsa-generated	org.keycloak.keys.KeyProvider	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N
32e3adb6-6176-4b2d-b343-645cf939e24d	rsa-enc-generated	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	rsa-enc-generated	org.keycloak.keys.KeyProvider	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N
3ba6fb96-9c45-42f0-8b34-55a216163be0	hmac-generated-hs512	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	hmac-generated	org.keycloak.keys.KeyProvider	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N
878fcfee-e824-4958-8536-da9b4a4fb3a1	aes-generated	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	aes-generated	org.keycloak.keys.KeyProvider	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N
aebebccb-cbd6-41ce-80b2-59b141e3aa18	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	declarative-user-profile	org.keycloak.userprofile.UserProfileProvider	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N
\.


--
-- Data for Name: component_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component_config (id, component_id, name, value) FROM stdin;
4860c2bd-0eab-47ac-ade2-d2fda38d2fa9	961f0dcf-6ec5-41c2-9320-082f34a04018	max-clients	200
1fe4d88b-0b1c-4189-b718-c53922d6b874	0ff3a16e-b620-4d3f-8066-39a76cf21d88	allow-default-scopes	true
404f360f-29e4-43c2-a08f-a8846cadd57c	7eda2508-6682-4e91-a7a2-56baace063ff	allow-default-scopes	true
585408a6-5049-4904-87ec-291b935d24c6	353c9ad0-1578-4ddc-9487-39dc1313fe60	host-sending-registration-request-must-match	true
aaecd78f-7704-4ccf-b7f2-087c720eeb8a	353c9ad0-1578-4ddc-9487-39dc1313fe60	client-uris-must-match	true
37b10753-38d4-4e87-a488-cf3cc42be955	b43db490-2a04-44cf-8e14-e56fd8a5bc8e	allowed-protocol-mapper-types	saml-user-attribute-mapper
8f5a274a-6a6d-4a17-825e-095b9d3c53b1	b43db490-2a04-44cf-8e14-e56fd8a5bc8e	allowed-protocol-mapper-types	oidc-full-name-mapper
1fc3ba9b-3968-4df0-b858-00610fdf7bba	b43db490-2a04-44cf-8e14-e56fd8a5bc8e	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
e96d74d2-cf8b-4ceb-8aea-ded85edbcdbe	b43db490-2a04-44cf-8e14-e56fd8a5bc8e	allowed-protocol-mapper-types	saml-user-property-mapper
cc142327-a315-468d-9ada-3b8811adc58d	b43db490-2a04-44cf-8e14-e56fd8a5bc8e	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
0670ea2a-ed6a-4eb0-98d9-4880dbdfaf44	b43db490-2a04-44cf-8e14-e56fd8a5bc8e	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
e25b8b7e-d244-4e14-bcc2-28f9a1a95d6e	b43db490-2a04-44cf-8e14-e56fd8a5bc8e	allowed-protocol-mapper-types	saml-role-list-mapper
65a49ee3-e544-4283-9fa5-8503d27d34e8	b43db490-2a04-44cf-8e14-e56fd8a5bc8e	allowed-protocol-mapper-types	oidc-address-mapper
938c8ad8-a6c6-4b85-837f-43f801139023	dafccc10-ddf9-4062-bbd5-40e0ecbda4a7	allowed-protocol-mapper-types	saml-user-property-mapper
67804323-fb76-4379-8068-f53bbd799ea7	dafccc10-ddf9-4062-bbd5-40e0ecbda4a7	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
548f28b6-1a37-46b4-afae-c97b5f5a439a	dafccc10-ddf9-4062-bbd5-40e0ecbda4a7	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
a9f35b48-ed20-4b2c-bfb1-4bc3c770c926	dafccc10-ddf9-4062-bbd5-40e0ecbda4a7	allowed-protocol-mapper-types	oidc-address-mapper
9b971801-833b-4a29-a752-df9f84cf258b	dafccc10-ddf9-4062-bbd5-40e0ecbda4a7	allowed-protocol-mapper-types	saml-user-attribute-mapper
5f44ed6a-e08c-484c-9da6-39f326e0122b	dafccc10-ddf9-4062-bbd5-40e0ecbda4a7	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
d4fd4e98-b0e6-4e7c-a0be-147dacd5ff1b	dafccc10-ddf9-4062-bbd5-40e0ecbda4a7	allowed-protocol-mapper-types	oidc-full-name-mapper
8152f996-10c3-4cd5-9fab-f7a2be563fda	dafccc10-ddf9-4062-bbd5-40e0ecbda4a7	allowed-protocol-mapper-types	saml-role-list-mapper
6db7ff66-d117-41e0-9a29-8beb0cb4b7f6	3ba6fb96-9c45-42f0-8b34-55a216163be0	priority	100
927e6be3-a8c2-4c2c-99a3-a30b5d2da98d	3ba6fb96-9c45-42f0-8b34-55a216163be0	algorithm	HS512
697dae1d-edfa-4ff4-9cd4-9a1f54bbd700	3ba6fb96-9c45-42f0-8b34-55a216163be0	kid	2ef8765f-c7cc-476e-87c6-2955d10be1a6
b6442383-0df8-45c3-a205-1234bf937fa9	3ba6fb96-9c45-42f0-8b34-55a216163be0	secret	PCTAJJ6JEBl2evlV6ibVl7UG2oYv7ptsvYa95dSks9qqli1WqZQk_z7YU3KvbjnBPgf4BqHRJkl_dtzMzbZ3QNl2kFMWWLQaQovuOgvRkCSKbctU-IOubpf6NYczSQQ73uYaDcqe5MTbCW64zeubTcAAxdMwt2udMJkqMbSjdLw
458081aa-a042-4276-b17d-885d1ce14248	aebebccb-cbd6-41ce-80b2-59b141e3aa18	kc.user.profile.config	{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}]}
2887deab-f294-4363-9f54-fc44f465ce25	32e3adb6-6176-4b2d-b343-645cf939e24d	priority	100
b6f557d5-8164-4509-bb06-04f74d49249d	32e3adb6-6176-4b2d-b343-645cf939e24d	algorithm	RSA-OAEP
277f44a0-845a-4323-8df2-849cc7a49010	32e3adb6-6176-4b2d-b343-645cf939e24d	certificate	MIICmzCCAYMCBgGh+UX1ujANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTQwMjU0WhcNMzYxMTIwMTQwNDM0WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCvVDI50kbBauoJ97yn+lCt8MqkDRbdkAvy/qH1QmViD0ZYQI2RY2QO/Gu15T9hEMUkicoNiSB6QMrhPesmjh0qfFYoiA0kc4ErxpQzTkWrrwzZyDi9s+lpg0s5iC3hmXsIfPIIvEdXpwHLr6fw1j5XFU39j7dFUPm6uly2kuID+J/LbI+SphMTE+XwuIklfIbc+DVFscTPVuGNCD+52na5PP8GBjSaCn3bhu1srUTxLMLvvCRJ1UJUoS1DVL3zXBi7VZPQqc72tR59RwMMLWRWTDTbyx7FQp4/6/6t/rk0RIFDYCbMUIMlFzmXsyucB8yvPKcrLnIbu39DQ1qHwaR/AgMBAAEwDQYJKoZIhvcNAQELBQADggEBAHTG9BI1rkWcMLdsgJoe8hrQiLY3xykdB7kOWZuIzv7WSULtx3lSDRVMR0aLVhlgLYm6aplktBaFQlTsXRTb0W+F9FqaRzka66/dTMQeValg/8xuOy+X9q0Y5v96W9/+sNp/EJnQzePWP5RLCQ4wPV6M7HsXKubuJFJnbeXDH8YUWEd+5ROB2iiri4qxvwm2ZeS9sNynnXHI/BcZSfE3kaWvmCp0M+/wB0Z/kIKF3OJszRVjjE0BfLdVhkCGuTyt8F0RDqDfAow6G8LFzlNMyCc/bD1TSfIp27XEsuDjSb8o4yAmEh4D639V6kLdiyTzNxGBT5oyCANLQaYs5nm+0uw=
4e46aefe-458f-4a55-92fb-0600a89957e9	32e3adb6-6176-4b2d-b343-645cf939e24d	keyUse	ENC
cceb9816-4dcc-4a10-b143-d6a97fac6c93	32e3adb6-6176-4b2d-b343-645cf939e24d	privateKey	MIIEowIBAAKCAQEAr1QyOdJGwWrqCfe8p/pQrfDKpA0W3ZAL8v6h9UJlYg9GWECNkWNkDvxrteU/YRDFJInKDYkgekDK4T3rJo4dKnxWKIgNJHOBK8aUM05Fq68M2cg4vbPpaYNLOYgt4Zl7CHzyCLxHV6cBy6+n8NY+VxVN/Y+3RVD5urpctpLiA/ify2yPkqYTExPl8LiJJXyG3Pg1RbHEz1bhjQg/udp2uTz/BgY0mgp924btbK1E8SzC77wkSdVCVKEtQ1S981wYu1WT0KnO9rUefUcDDC1kVkw028sexUKeP+v+rf65NESBQ2AmzFCDJRc5l7MrnAfMrzynKy5yG7t/Q0Nah8GkfwIDAQABAoIBACc9pPAkDAoGL9ODSwodkCkeF3yYIWH9d28vZnhKH/7OhGQELqs3n5FrFYBkisbixfzjigF1i3tRPRckkJjUfdqgcXgo2ygpYeO2Uj0Za6Z9S1cC5RAwUDF5XUDHJd20SEEiFdm2qhEII/K+ocvZZ6J99jKmE9LDyODuDQof3c4dXFdTcfP8kKLp7H6DZ+LvfbpxL9+l9abq72M+PXjHEZ1p1hnij1x/H4H8UjZxev5eMrmudJF12iVBQfOv/gNOmkK8sHb8rnddFYSaFxIWU2/QyTGMdFWACq597Q6qoQARFcYUpAN4TJ5kQ2pRNH8eLzK0xy77j8TfDvywoE/9oeECgYEA3cMbYJCwBZq44gKdp4zrzhJykE+M+/hoIyZvnPGwhKk8Q/dU9NVwcXDgitkpL7H3EVA2xg+Xkhw9hK7X8JLXYQs6JIMzpg4djpAwMzMdGP5FxPtmjk4+3jHCyKoSu69KCadJXdrWGoOYY7VSgWGIAr7DoxTG7ueofqeHcjMfUYMCgYEAymXeZAE4FXASs1wPdcP/x+gSRloVDd5AqaDuNnN5ACf1OF/fO7xAM1otZc8j/zBjiofViuiWtJBus9+AVT465ijCpeattGROdC5wmHvpCJD82u1ZXI+DFXX16DwOV/LTaQiasVhON13VF2R+++cY2IO0z815DpwvI5ak/eRF3FUCgYB17KSISyhvMoGSHdX8HSHfqUumlcbgzo2B85RynstBIEVd1w4kS8PJbz7YVvZh2H8Lg948oFn3ZnEIN3m5Ajzp6/B1Lheu+96XyvD2qP2WJtCvGQjGL7GasldkIZxolaQHUh/fetlTrBrDGs7O4jBTVWHvPMM0k5e0Eh4iijDjRQKBgQCWNXANDBKRZnGah1I59lJYDFWzvJsvhai7u2HPK3e7s+v8ALrt3FJRSjWy/z4Z39GgOBs1UlS2gRKHj/HwUZTox4teEIsN+/t1ohmSMTPLVb8ywz+0wBVq0fbEef2zK9XWd7pGr+CsmojRKZZMYUBBP83rAvU68JLTeLPOcaGfWQKBgH5Q5ELcrsb+awgyKdul14y3h+L/b1cLNN/++EpIA+fGe+TdRbPec1AYhrAVwIY0iGzZBsN03L6gBUl4OIVKNylPTizGUbZQ5IkyGWU5+VYf7LVY1V7wDFU1M+bGO6C1TXENdkKZW7Jd/22hHfDzqHArU7hR8htKNr6s1aH/ILDI
248190fe-435d-411c-ba2a-7227d08d55de	f9fe3dda-829a-4023-9878-6f92657fff66	privateKey	MIIEogIBAAKCAQEAywTioG+G/XO7tYOfuQi3Cvm7ZjLoR+OTTYMOV25PqTFkvIlw8k5/GzYvV5lkfMT8yQC1Q6rXWybUdH/5te/qYc3ux1OE4H+A1fNpDKjfxHMaVbFeApefivN/JfwL3v92zErPuCznBIbYZoXoUS5Bv+mMoCPCvAcjXcrj+CP40IjDSsP71iMVODQ3G4sOWo7Q3f5jKV85nwIM/dZacVlj87bXHNkl0zXPnujvFppseYgYqd00O4kEH2rXHzt1zaWblrKNQABNFaIS+k5vzLO4Jd9YFkjQItk+4EAokC7tTmi+XtRUsr5OKQmaGIfgGtNRt9/UoZaRTQCro+PtFxJezwIDAQABAoIBAGH3nIjA6MobdAQ2XPgEPZf9RLIfdLlkFyv7RwtnvuctX6gfRrKWsH1oG1ZRPg17XWR9g/sAUOW6iiEhtFVYTaken8/t/Jv8yyXzTMkAIOMCjD231l633hRGRiAFTZExg5k3rJ76hAxKKdjnW2D5Sl8ai3KnbwwfAbD7/CA8849k4xJZCxJ/IJIe4splq4hKXECRj7CvOqQUVhtREoHqiOvN99aPHuGDDxnbyPuiDiBv1dO+slvwA75mztBJhXUKCcnSixU81udL/U1UrFCaBHUCl12CG42h9U01dWImYvVwCLo8Gh1rGNgJENqqfk408pJ56vdag7xtWhDwrHMY+zkCgYEA9GPMV1K2eUlI7NcQ71BOcJzcdrh0fUMBqd7cMrHH3L59SqLCg1v4CMEBbiQc9RG4zcTvAa2DYPKZQYGxXAPg04uBBkAFXJIRvUdzIgEWeBcxtpVjPAaivQVCl+Ywq5ttXeATydeuRSSFSQ4Aiu1IKcdWvXPuK5ou0jjY31prtg0CgYEA1KnyhfWA5wLYTvGrxIHnCWWqh8eMfiXa7DPDaUCE7xIBRJ9l4ThaUotYgl5YgdocB5rmEcP0fryabrHMVcAXX+uvgik1PuMkBUowtzRVtRWjsghLs+zUXZ0GuUNPzas4EiSNbbnnhLCbM55UdO2qO+XpPNuUgejaKrRR6bVi7UsCgYBR9talwtvoOaf3pvnLCYgFRNa8CoknKb35FwGLDw0U/95NleDe5Y1+ghzUr8/2cYclnBL84RDbBwJXcgPl9HcG/Ba93eLudR71+GyozuyWQlEuB1RM4XzbIFSBVXalV2+KuIhqfae5ENKS+ds8vPAi8vQofiU3AnMJln9GCbFuUQKBgBI7u/p2USX9XXRvTg3cIWXx3IwltMsADeQgkAmPKZah0ZADpqWHwl6/achLtIT1oV+ZjU5KocTYANmqzt0vShHEUFj1lYYdzXHSqZibmRmckFtsUKlNjeu00eXCeq4klvsfPS0COnJq/fOQCKe51NWr4bKBFRuKTmJI8Zj7H08/AoGAUEywLqrehPN/dDvmsmQJd1wy6f/PJt+aMGLGHzCDPPCDPHhtRo412mifdvxsxJ7bYEAKP8lQ9FFt5unZ3ib77GwNQRqZWMv1OzW4u0Dt52MHDQMkJ9mnEpRsni4Uzq3QUL45cQk/P9qNbsxH5a02h9V696kVvnOKoZrnwmwZ6ko=
15629161-344f-4bb7-a444-2cbbba19bbaf	f9fe3dda-829a-4023-9878-6f92657fff66	priority	100
ecff4349-de03-44b7-abdf-5989ee8c8c13	f9fe3dda-829a-4023-9878-6f92657fff66	keyUse	SIG
228404b5-1f73-4e7d-b0a3-a579d809cb4d	f9fe3dda-829a-4023-9878-6f92657fff66	certificate	MIICmzCCAYMCBgGh+UX1MzANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTQwMjUzWhcNMzYxMTIwMTQwNDMzWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDLBOKgb4b9c7u1g5+5CLcK+btmMuhH45NNgw5Xbk+pMWS8iXDyTn8bNi9XmWR8xPzJALVDqtdbJtR0f/m17+phze7HU4Tgf4DV82kMqN/EcxpVsV4Cl5+K838l/Ave/3bMSs+4LOcEhthmhehRLkG/6YygI8K8ByNdyuP4I/jQiMNKw/vWIxU4NDcbiw5ajtDd/mMpXzmfAgz91lpxWWPzttcc2SXTNc+e6O8Wmmx5iBip3TQ7iQQfatcfO3XNpZuWso1AAE0VohL6Tm/Ms7gl31gWSNAi2T7gQCiQLu1OaL5e1FSyvk4pCZoYh+Aa01G339ShlpFNAKuj4+0XEl7PAgMBAAEwDQYJKoZIhvcNAQELBQADggEBABxtN0G9P25sNodmCAX4zv70QFeFpFWKkKYcjA8FpYJtih1Vwps8QlXTa7pPeytmQpo5USP9ZzYJscko3iUiRAitK3BMSA1Gfs05xKrwTebQJ4uG/BAV1ksKv6opcbbXhKZtDvbIe/fww7dsErDkXi68khBtOs9X6GfK0CJAAMrFSqV+X7wd7BReK1/0G8qQRtkNIylPqJHGTigfNsbUz1l96pkUZcsWcF3EulXWhFfJUvJRGN8ud3w3xte0OoQANqn8CjlfS4GHT/QXmEBHf2E2pi49j9zMF5cRfgyD0hSzeNEIbt6/BrYNJpoisuSX+0y6VAxVrx6fE/q24NjFdyI=
9b6795a3-81b9-4653-8aed-a908865eff5c	878fcfee-e824-4958-8536-da9b4a4fb3a1	kid	b7f6cb5a-a644-4cd9-ac63-f655488c8c21
cf4c6bd7-4742-4ff1-9a27-f2faee087a7b	878fcfee-e824-4958-8536-da9b4a4fb3a1	priority	100
c833bb83-8918-4454-97d3-64f419f9971d	878fcfee-e824-4958-8536-da9b4a4fb3a1	secret	8dzfae4VCBnW8NGhArxiGg
\.


--
-- Data for Name: composite_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.composite_role (composite, child_role) FROM stdin;
67cd8b19-4d3d-4c46-b65c-660ba4630d80	f9d061c9-5dab-48c1-b564-49eb451e1e5e
67cd8b19-4d3d-4c46-b65c-660ba4630d80	c118621d-e9a9-40a1-9186-658773ba019f
67cd8b19-4d3d-4c46-b65c-660ba4630d80	4a31bc77-b5e8-4b48-8a83-6285c2274d20
67cd8b19-4d3d-4c46-b65c-660ba4630d80	a16f81a0-b8e2-4b32-9eb8-2fa3830ade10
67cd8b19-4d3d-4c46-b65c-660ba4630d80	c38c9891-1e10-4d4c-b7f2-dad52881870b
67cd8b19-4d3d-4c46-b65c-660ba4630d80	61ccc550-112a-49d1-8f8c-b02edc0456fb
67cd8b19-4d3d-4c46-b65c-660ba4630d80	77e0f8e6-0f11-4cfe-9632-648a74609aee
67cd8b19-4d3d-4c46-b65c-660ba4630d80	6c8f61d2-29dc-4a0c-9a66-8265dfb93b30
67cd8b19-4d3d-4c46-b65c-660ba4630d80	119e6cd0-0df2-4389-b40f-e29056161b62
67cd8b19-4d3d-4c46-b65c-660ba4630d80	0351909f-ac66-4e12-b541-047e01dfeca2
67cd8b19-4d3d-4c46-b65c-660ba4630d80	6b3af69d-592c-4287-aff8-e5935e7069c6
67cd8b19-4d3d-4c46-b65c-660ba4630d80	09a548a4-416e-4f17-8e7d-46673835a28a
67cd8b19-4d3d-4c46-b65c-660ba4630d80	70a6b8b1-4391-45b9-a9c8-d80a1ef9af49
67cd8b19-4d3d-4c46-b65c-660ba4630d80	30ff4d45-7b72-4f20-8bfb-3e32eaa4fb6d
67cd8b19-4d3d-4c46-b65c-660ba4630d80	f9cbfc53-7715-4695-a695-8537941c4d1b
67cd8b19-4d3d-4c46-b65c-660ba4630d80	f2bc0cae-157c-4006-92f6-00bd0cf69506
67cd8b19-4d3d-4c46-b65c-660ba4630d80	30095923-7a80-4fa3-8aa3-c5f30e380d1a
67cd8b19-4d3d-4c46-b65c-660ba4630d80	c6c6c798-0044-4dfa-a37d-f34158f3a2b9
20c283e9-7374-4a2d-920e-63a6a5ab3cb6	c5181296-6dfa-41ac-ad57-8e9b16525442
a16f81a0-b8e2-4b32-9eb8-2fa3830ade10	c6c6c798-0044-4dfa-a37d-f34158f3a2b9
a16f81a0-b8e2-4b32-9eb8-2fa3830ade10	f9cbfc53-7715-4695-a695-8537941c4d1b
c38c9891-1e10-4d4c-b7f2-dad52881870b	f2bc0cae-157c-4006-92f6-00bd0cf69506
20c283e9-7374-4a2d-920e-63a6a5ab3cb6	fbea67e8-74f0-4332-a655-4010c069f0c8
fbea67e8-74f0-4332-a655-4010c069f0c8	92882d80-fc9c-4eae-9bb6-6771d8dc2b2c
52db7d37-711b-4b3a-9dc2-f9525344bf21	3c6edad7-6571-40b0-a9bb-b48bc0b9c12b
67cd8b19-4d3d-4c46-b65c-660ba4630d80	a75fe3c1-7a87-46a0-a455-aaaf8d30f66a
20c283e9-7374-4a2d-920e-63a6a5ab3cb6	03013fd4-5e6b-4b6b-9f91-9a500bc450c8
20c283e9-7374-4a2d-920e-63a6a5ab3cb6	ed1ffc0a-454d-49ab-8959-e446fe126736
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
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/jpa-changelog-1.0.0.Final.xml	2026-11-20 14:04:30.835705	1	EXECUTED	9:6f1016664e21e16d26517a4418f5e3df	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.25.1	\N	\N	5183470440
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/db2-jpa-changelog-1.0.0.Final.xml	2026-11-20 14:04:30.854073	2	MARK_RAN	9:828775b1596a07d1200ba1d49e5e3941	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.25.1	\N	\N	5183470440
1.1.0.Beta1	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Beta1.xml	2026-11-20 14:04:30.906551	3	EXECUTED	9:5f090e44a7d595883c1fb61f4b41fd38	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...		\N	4.25.1	\N	\N	5183470440
1.1.0.Final	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Final.xml	2026-11-20 14:04:30.927576	4	EXECUTED	9:c07e577387a3d2c04d1adc9aaad8730e	renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY		\N	4.25.1	\N	\N	5183470440
1.2.0.Beta1	psilva@redhat.com	META-INF/jpa-changelog-1.2.0.Beta1.xml	2026-11-20 14:04:31.016639	5	EXECUTED	9:b68ce996c655922dbcd2fe6b6ae72686	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.25.1	\N	\N	5183470440
1.2.0.Beta1	psilva@redhat.com	META-INF/db2-jpa-changelog-1.2.0.Beta1.xml	2026-11-20 14:04:31.028739	6	MARK_RAN	9:543b5c9989f024fe35c6f6c5a97de88e	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.25.1	\N	\N	5183470440
1.2.0.RC1	bburke@redhat.com	META-INF/jpa-changelog-1.2.0.CR1.xml	2026-11-20 14:04:31.103506	7	EXECUTED	9:765afebbe21cf5bbca048e632df38336	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.25.1	\N	\N	5183470440
1.2.0.RC1	bburke@redhat.com	META-INF/db2-jpa-changelog-1.2.0.CR1.xml	2026-11-20 14:04:31.111792	8	MARK_RAN	9:db4a145ba11a6fdaefb397f6dbf829a1	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.25.1	\N	\N	5183470440
1.2.0.Final	keycloak	META-INF/jpa-changelog-1.2.0.Final.xml	2026-11-20 14:04:31.11811	9	EXECUTED	9:9d05c7be10cdb873f8bcb41bc3a8ab23	update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT		\N	4.25.1	\N	\N	5183470440
1.3.0	bburke@redhat.com	META-INF/jpa-changelog-1.3.0.xml	2026-11-20 14:04:31.184725	10	EXECUTED	9:18593702353128d53111f9b1ff0b82b8	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...		\N	4.25.1	\N	\N	5183470440
1.4.0	bburke@redhat.com	META-INF/jpa-changelog-1.4.0.xml	2026-11-20 14:04:31.232779	11	EXECUTED	9:6122efe5f090e41a85c0f1c9e52cbb62	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.25.1	\N	\N	5183470440
1.4.0	bburke@redhat.com	META-INF/db2-jpa-changelog-1.4.0.xml	2026-11-20 14:04:31.240904	12	MARK_RAN	9:e1ff28bf7568451453f844c5d54bb0b5	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.25.1	\N	\N	5183470440
1.5.0	bburke@redhat.com	META-INF/jpa-changelog-1.5.0.xml	2026-11-20 14:04:31.280658	13	EXECUTED	9:7af32cd8957fbc069f796b61217483fd	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.25.1	\N	\N	5183470440
1.6.1_from15	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:04:31.297484	14	EXECUTED	9:6005e15e84714cd83226bf7879f54190	addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...		\N	4.25.1	\N	\N	5183470440
1.6.1_from16-pre	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:04:31.305149	15	MARK_RAN	9:bf656f5a2b055d07f314431cae76f06c	delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183470440
1.6.1_from16	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:04:31.313359	16	MARK_RAN	9:f8dadc9284440469dcf71e25ca6ab99b	dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...		\N	4.25.1	\N	\N	5183470440
1.6.1	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:04:31.32069	17	EXECUTED	9:d41d8cd98f00b204e9800998ecf8427e	empty		\N	4.25.1	\N	\N	5183470440
1.7.0	bburke@redhat.com	META-INF/jpa-changelog-1.7.0.xml	2026-11-20 14:04:31.355337	18	EXECUTED	9:3368ff0be4c2855ee2dd9ca813b38d8e	createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...		\N	4.25.1	\N	\N	5183470440
1.8.0	mposolda@redhat.com	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 14:04:31.38858	19	EXECUTED	9:8ac2fb5dd030b24c0570a763ed75ed20	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.25.1	\N	\N	5183470440
1.8.0-2	keycloak	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 14:04:31.401291	20	EXECUTED	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.25.1	\N	\N	5183470440
24.0.0-9758-2	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 14:04:32.833476	119	EXECUTED	9:bf0fdee10afdf597a987adbf291db7b2	customChange		\N	4.25.1	\N	\N	5183470440
1.8.0	mposolda@redhat.com	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 14:04:31.408473	21	MARK_RAN	9:831e82914316dc8a57dc09d755f23c51	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.25.1	\N	\N	5183470440
1.8.0-2	keycloak	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 14:04:31.415379	22	MARK_RAN	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.25.1	\N	\N	5183470440
1.9.0	mposolda@redhat.com	META-INF/jpa-changelog-1.9.0.xml	2026-11-20 14:04:31.441915	23	EXECUTED	9:bc3d0f9e823a69dc21e23e94c7a94bb1	update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...		\N	4.25.1	\N	\N	5183470440
1.9.1	keycloak	META-INF/jpa-changelog-1.9.1.xml	2026-11-20 14:04:31.455776	24	EXECUTED	9:c9999da42f543575ab790e76439a2679	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.25.1	\N	\N	5183470440
1.9.1	keycloak	META-INF/db2-jpa-changelog-1.9.1.xml	2026-11-20 14:04:31.46234	25	MARK_RAN	9:0d6c65c6f58732d81569e77b10ba301d	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.25.1	\N	\N	5183470440
1.9.2	keycloak	META-INF/jpa-changelog-1.9.2.xml	2026-11-20 14:04:31.479424	26	EXECUTED	9:fc576660fc016ae53d2d4778d84d86d0	createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...		\N	4.25.1	\N	\N	5183470440
authz-2.0.0	psilva@redhat.com	META-INF/jpa-changelog-authz-2.0.0.xml	2026-11-20 14:04:31.521542	27	EXECUTED	9:43ed6b0da89ff77206289e87eaa9c024	createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...		\N	4.25.1	\N	\N	5183470440
authz-2.5.1	psilva@redhat.com	META-INF/jpa-changelog-authz-2.5.1.xml	2026-11-20 14:04:31.530086	28	EXECUTED	9:44bae577f551b3738740281eceb4ea70	update tableName=RESOURCE_SERVER_POLICY		\N	4.25.1	\N	\N	5183470440
2.1.0-KEYCLOAK-5461	bburke@redhat.com	META-INF/jpa-changelog-2.1.0.xml	2026-11-20 14:04:31.558444	29	EXECUTED	9:bd88e1f833df0420b01e114533aee5e8	createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...		\N	4.25.1	\N	\N	5183470440
2.2.0	bburke@redhat.com	META-INF/jpa-changelog-2.2.0.xml	2026-11-20 14:04:31.575653	30	EXECUTED	9:a7022af5267f019d020edfe316ef4371	addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...		\N	4.25.1	\N	\N	5183470440
2.3.0	bburke@redhat.com	META-INF/jpa-changelog-2.3.0.xml	2026-11-20 14:04:31.597349	31	EXECUTED	9:fc155c394040654d6a79227e56f5e25a	createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...		\N	4.25.1	\N	\N	5183470440
2.4.0	bburke@redhat.com	META-INF/jpa-changelog-2.4.0.xml	2026-11-20 14:04:31.608524	32	EXECUTED	9:eac4ffb2a14795e5dc7b426063e54d88	customChange		\N	4.25.1	\N	\N	5183470440
2.5.0	bburke@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:31.614216	33	EXECUTED	9:54937c05672568c4c64fc9524c1e9462	customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183470440
2.5.0-unicode-oracle	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:31.623242	34	MARK_RAN	9:3a32bace77c84d7678d035a7f5a8084e	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.25.1	\N	\N	5183470440
2.5.0-unicode-other-dbs	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:31.646717	35	EXECUTED	9:33d72168746f81f98ae3a1e8e0ca3554	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.25.1	\N	\N	5183470440
2.5.0-duplicate-email-support	slawomir@dabek.name	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:31.658906	36	EXECUTED	9:61b6d3d7a4c0e0024b0c839da283da0c	addColumn tableName=REALM		\N	4.25.1	\N	\N	5183470440
2.5.0-unique-group-names	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:31.674778	37	EXECUTED	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.25.1	\N	\N	5183470440
2.5.1	bburke@redhat.com	META-INF/jpa-changelog-2.5.1.xml	2026-11-20 14:04:31.685068	38	EXECUTED	9:a2b870802540cb3faa72098db5388af3	addColumn tableName=FED_USER_CONSENT		\N	4.25.1	\N	\N	5183470440
3.0.0	bburke@redhat.com	META-INF/jpa-changelog-3.0.0.xml	2026-11-20 14:04:31.699585	39	EXECUTED	9:132a67499ba24bcc54fb5cbdcfe7e4c0	addColumn tableName=IDENTITY_PROVIDER		\N	4.25.1	\N	\N	5183470440
3.2.0-fix	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:04:31.706687	40	MARK_RAN	9:938f894c032f5430f2b0fafb1a243462	addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS		\N	4.25.1	\N	\N	5183470440
3.2.0-fix-with-keycloak-5416	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:04:31.71417	41	MARK_RAN	9:845c332ff1874dc5d35974b0babf3006	dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS		\N	4.25.1	\N	\N	5183470440
3.2.0-fix-offline-sessions	hmlnarik	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:04:31.725013	42	EXECUTED	9:fc86359c079781adc577c5a217e4d04c	customChange		\N	4.25.1	\N	\N	5183470440
3.2.0-fixed	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:04:31.769266	43	EXECUTED	9:59a64800e3c0d09b825f8a3b444fa8f4	addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...		\N	4.25.1	\N	\N	5183470440
3.3.0	keycloak	META-INF/jpa-changelog-3.3.0.xml	2026-11-20 14:04:31.776921	44	EXECUTED	9:d48d6da5c6ccf667807f633fe489ce88	addColumn tableName=USER_ENTITY		\N	4.25.1	\N	\N	5183470440
authz-3.4.0.CR1-resource-server-pk-change-part1	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:31.791607	45	EXECUTED	9:dde36f7973e80d71fceee683bc5d2951	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE		\N	4.25.1	\N	\N	5183470440
authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:31.802693	46	EXECUTED	9:b855e9b0a406b34fa323235a0cf4f640	customChange		\N	4.25.1	\N	\N	5183470440
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:31.804377	47	MARK_RAN	9:51abbacd7b416c50c4421a8cabf7927e	dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE		\N	4.25.1	\N	\N	5183470440
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:31.834857	48	EXECUTED	9:bdc99e567b3398bac83263d375aad143	addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...		\N	4.25.1	\N	\N	5183470440
authn-3.4.0.CR1-refresh-token-max-reuse	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:31.846417	49	EXECUTED	9:d198654156881c46bfba39abd7769e69	addColumn tableName=REALM		\N	4.25.1	\N	\N	5183470440
3.4.0	keycloak	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 14:04:31.872314	50	EXECUTED	9:cfdd8736332ccdd72c5256ccb42335db	addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...		\N	4.25.1	\N	\N	5183470440
3.4.0-KEYCLOAK-5230	hmlnarik@redhat.com	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 14:04:31.889458	51	EXECUTED	9:7c84de3d9bd84d7f077607c1a4dcb714	createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...		\N	4.25.1	\N	\N	5183470440
3.4.1	psilva@redhat.com	META-INF/jpa-changelog-3.4.1.xml	2026-11-20 14:04:31.904772	52	EXECUTED	9:5a6bb36cbefb6a9d6928452c0852af2d	modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
3.4.2	keycloak	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 14:04:31.91299	53	EXECUTED	9:8f23e334dbc59f82e0a328373ca6ced0	update tableName=REALM		\N	4.25.1	\N	\N	5183470440
3.4.2-KEYCLOAK-5172	mkanis@redhat.com	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 14:04:31.919975	54	EXECUTED	9:9156214268f09d970cdf0e1564d866af	update tableName=CLIENT		\N	4.25.1	\N	\N	5183470440
4.0.0-KEYCLOAK-6335	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:04:31.93018	55	EXECUTED	9:db806613b1ed154826c02610b7dbdf74	createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS		\N	4.25.1	\N	\N	5183470440
4.0.0-CLEANUP-UNUSED-TABLE	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:04:31.935372	56	EXECUTED	9:229a041fb72d5beac76bb94a5fa709de	dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING		\N	4.25.1	\N	\N	5183470440
4.0.0-KEYCLOAK-6228	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:04:31.959579	57	EXECUTED	9:079899dade9c1e683f26b2aa9ca6ff04	dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...		\N	4.25.1	\N	\N	5183470440
4.0.0-KEYCLOAK-5579-fixed	mposolda@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:04:32.03401	58	EXECUTED	9:139b79bcbbfe903bb1c2d2a4dbf001d9	dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...		\N	4.25.1	\N	\N	5183470440
authz-4.0.0.CR1	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.CR1.xml	2026-11-20 14:04:32.055105	59	EXECUTED	9:b55738ad889860c625ba2bf483495a04	createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...		\N	4.25.1	\N	\N	5183470440
authz-4.0.0.Beta3	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.Beta3.xml	2026-11-20 14:04:32.068938	60	EXECUTED	9:e0057eac39aa8fc8e09ac6cfa4ae15fe	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY		\N	4.25.1	\N	\N	5183470440
authz-4.2.0.Final	mhajas@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 14:04:32.089964	61	EXECUTED	9:42a33806f3a0443fe0e7feeec821326c	createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...		\N	4.25.1	\N	\N	5183470440
authz-4.2.0.Final-KEYCLOAK-9944	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 14:04:32.101073	62	EXECUTED	9:9968206fca46eecc1f51db9c024bfe56	addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS		\N	4.25.1	\N	\N	5183470440
4.2.0-KEYCLOAK-6313	wadahiro@gmail.com	META-INF/jpa-changelog-4.2.0.xml	2026-11-20 14:04:32.115447	63	EXECUTED	9:92143a6daea0a3f3b8f598c97ce55c3d	addColumn tableName=REQUIRED_ACTION_PROVIDER		\N	4.25.1	\N	\N	5183470440
4.3.0-KEYCLOAK-7984	wadahiro@gmail.com	META-INF/jpa-changelog-4.3.0.xml	2026-11-20 14:04:32.1252	64	EXECUTED	9:82bab26a27195d889fb0429003b18f40	update tableName=REQUIRED_ACTION_PROVIDER		\N	4.25.1	\N	\N	5183470440
4.6.0-KEYCLOAK-7950	psilva@redhat.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 14:04:32.129488	65	EXECUTED	9:e590c88ddc0b38b0ae4249bbfcb5abc3	update tableName=RESOURCE_SERVER_RESOURCE		\N	4.25.1	\N	\N	5183470440
4.6.0-KEYCLOAK-8377	keycloak	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 14:04:32.138773	66	EXECUTED	9:5c1f475536118dbdc38d5d7977950cc0	createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...		\N	4.25.1	\N	\N	5183470440
4.6.0-KEYCLOAK-8555	gideonray@gmail.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 14:04:32.152302	67	EXECUTED	9:e7c9f5f9c4d67ccbbcc215440c718a17	createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT		\N	4.25.1	\N	\N	5183470440
4.7.0-KEYCLOAK-1267	sguilhen@redhat.com	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 14:04:32.164508	68	EXECUTED	9:88e0bfdda924690d6f4e430c53447dd5	addColumn tableName=REALM		\N	4.25.1	\N	\N	5183470440
4.7.0-KEYCLOAK-7275	keycloak	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 14:04:32.193654	69	EXECUTED	9:f53177f137e1c46b6a88c59ec1cb5218	renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...		\N	4.25.1	\N	\N	5183470440
4.8.0-KEYCLOAK-8835	sguilhen@redhat.com	META-INF/jpa-changelog-4.8.0.xml	2026-11-20 14:04:32.205762	70	EXECUTED	9:a74d33da4dc42a37ec27121580d1459f	addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM		\N	4.25.1	\N	\N	5183470440
authz-7.0.0-KEYCLOAK-10443	psilva@redhat.com	META-INF/jpa-changelog-authz-7.0.0.xml	2026-11-20 14:04:32.216031	71	EXECUTED	9:fd4ade7b90c3b67fae0bfcfcb42dfb5f	addColumn tableName=RESOURCE_SERVER		\N	4.25.1	\N	\N	5183470440
8.0.0-adding-credential-columns	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:32.22823	72	EXECUTED	9:aa072ad090bbba210d8f18781b8cebf4	addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL		\N	4.25.1	\N	\N	5183470440
8.0.0-updating-credential-data-not-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:32.240149	73	EXECUTED	9:1ae6be29bab7c2aa376f6983b932be37	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.25.1	\N	\N	5183470440
8.0.0-updating-credential-data-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:32.246295	74	MARK_RAN	9:14706f286953fc9a25286dbd8fb30d97	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.25.1	\N	\N	5183470440
8.0.0-credential-cleanup-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:32.265657	75	EXECUTED	9:2b9cc12779be32c5b40e2e67711a218b	dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...		\N	4.25.1	\N	\N	5183470440
8.0.0-resource-tag-support	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:32.277531	76	EXECUTED	9:91fa186ce7a5af127a2d7a91ee083cc5	addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.25.1	\N	\N	5183470440
9.0.0-always-display-client	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:04:32.292916	77	EXECUTED	9:6335e5c94e83a2639ccd68dd24e2e5ad	addColumn tableName=CLIENT		\N	4.25.1	\N	\N	5183470440
9.0.0-drop-constraints-for-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:04:32.294179	78	MARK_RAN	9:6bdb5658951e028bfe16fa0a8228b530	dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...		\N	4.25.1	\N	\N	5183470440
9.0.0-increase-column-size-federated-fk	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:04:32.317583	79	EXECUTED	9:d5bc15a64117ccad481ce8792d4c608f	modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...		\N	4.25.1	\N	\N	5183470440
9.0.0-recreate-constraints-after-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:04:32.32476	80	MARK_RAN	9:077cba51999515f4d3e7ad5619ab592c	addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...		\N	4.25.1	\N	\N	5183470440
9.0.1-add-index-to-client.client_id	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:32.356204	81	EXECUTED	9:be969f08a163bf47c6b9e9ead8ac2afb	createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT		\N	4.25.1	\N	\N	5183470440
9.0.1-KEYCLOAK-12579-drop-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:32.362207	82	MARK_RAN	9:6d3bb4408ba5a72f39bd8a0b301ec6e3	dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.25.1	\N	\N	5183470440
9.0.1-KEYCLOAK-12579-add-not-null-constraint	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:32.374266	83	EXECUTED	9:966bda61e46bebf3cc39518fbed52fa7	addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP		\N	4.25.1	\N	\N	5183470440
9.0.1-KEYCLOAK-12579-recreate-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:32.381539	84	MARK_RAN	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.25.1	\N	\N	5183470440
9.0.1-add-index-to-events	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:32.395606	85	EXECUTED	9:7d93d602352a30c0c317e6a609b56599	createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY		\N	4.25.1	\N	\N	5183470440
map-remove-ri	keycloak	META-INF/jpa-changelog-11.0.0.xml	2026-11-20 14:04:32.40772	86	EXECUTED	9:71c5969e6cdd8d7b6f47cebc86d37627	dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9		\N	4.25.1	\N	\N	5183470440
map-remove-ri	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 14:04:32.420323	87	EXECUTED	9:a9ba7d47f065f041b7da856a81762021	dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...		\N	4.25.1	\N	\N	5183470440
12.1.0-add-realm-localization-table	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 14:04:32.426174	88	EXECUTED	9:fffabce2bc01e1a8f5110d5278500065	createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS		\N	4.25.1	\N	\N	5183470440
default-roles	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:32.440685	89	EXECUTED	9:fa8a5b5445e3857f4b010bafb5009957	addColumn tableName=REALM; customChange		\N	4.25.1	\N	\N	5183470440
default-roles-cleanup	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:32.459218	90	EXECUTED	9:67ac3241df9a8582d591c5ed87125f39	dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES		\N	4.25.1	\N	\N	5183470440
13.0.0-KEYCLOAK-16844	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:32.469069	91	EXECUTED	9:ad1194d66c937e3ffc82386c050ba089	createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183470440
map-remove-ri-13.0.0	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:32.486399	92	EXECUTED	9:d9be619d94af5a2f5d07b9f003543b91	dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...		\N	4.25.1	\N	\N	5183470440
13.0.0-KEYCLOAK-17992-drop-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:32.493361	93	MARK_RAN	9:544d201116a0fcc5a5da0925fbbc3bde	dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT		\N	4.25.1	\N	\N	5183470440
13.0.0-increase-column-size-federated	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:32.504423	94	EXECUTED	9:43c0c1055b6761b4b3e89de76d612ccf	modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT		\N	4.25.1	\N	\N	5183470440
13.0.0-KEYCLOAK-17992-recreate-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:32.508422	95	MARK_RAN	9:8bd711fd0330f4fe980494ca43ab1139	addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...		\N	4.25.1	\N	\N	5183470440
json-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:32.516668	96	EXECUTED	9:e07d2bc0970c348bb06fb63b1f82ddbf	addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE		\N	4.25.1	\N	\N	5183470440
14.0.0-KEYCLOAK-11019	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:32.525998	97	EXECUTED	9:24fb8611e97f29989bea412aa38d12b7	createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183470440
14.0.0-KEYCLOAK-18286	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:32.533607	98	MARK_RAN	9:259f89014ce2506ee84740cbf7163aa7	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
14.0.0-KEYCLOAK-18286-revert	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:32.563623	99	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
14.0.0-KEYCLOAK-18286-supported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:32.573335	100	EXECUTED	9:60ca84a0f8c94ec8c3504a5a3bc88ee8	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
14.0.0-KEYCLOAK-18286-unsupported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:32.582383	101	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
KEYCLOAK-17267-add-index-to-user-attributes	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:32.595766	102	EXECUTED	9:0b305d8d1277f3a89a0a53a659ad274c	createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE		\N	4.25.1	\N	\N	5183470440
KEYCLOAK-18146-add-saml-art-binding-identifier	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:32.609638	103	EXECUTED	9:2c374ad2cdfe20e2905a84c8fac48460	customChange		\N	4.25.1	\N	\N	5183470440
15.0.0-KEYCLOAK-18467	keycloak	META-INF/jpa-changelog-15.0.0.xml	2026-11-20 14:04:32.629953	104	EXECUTED	9:47a760639ac597360a8219f5b768b4de	addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...		\N	4.25.1	\N	\N	5183470440
17.0.0-9562	keycloak	META-INF/jpa-changelog-17.0.0.xml	2026-11-20 14:04:32.641926	105	EXECUTED	9:a6272f0576727dd8cad2522335f5d99e	createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY		\N	4.25.1	\N	\N	5183470440
18.0.0-10625-IDX_ADMIN_EVENT_TIME	keycloak	META-INF/jpa-changelog-18.0.0.xml	2026-11-20 14:04:32.658628	106	EXECUTED	9:015479dbd691d9cc8669282f4828c41d	createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY		\N	4.25.1	\N	\N	5183470440
19.0.0-10135	keycloak	META-INF/jpa-changelog-19.0.0.xml	2026-11-20 14:04:32.66993	107	EXECUTED	9:9518e495fdd22f78ad6425cc30630221	customChange		\N	4.25.1	\N	\N	5183470440
20.0.0-12964-supported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 14:04:32.679079	108	EXECUTED	9:e5f243877199fd96bcc842f27a1656ac	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.25.1	\N	\N	5183470440
20.0.0-12964-unsupported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 14:04:32.686545	109	MARK_RAN	9:1a6fcaa85e20bdeae0a9ce49b41946a5	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.25.1	\N	\N	5183470440
client-attributes-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 14:04:32.698906	110	EXECUTED	9:3f332e13e90739ed0c35b0b25b7822ca	addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
21.0.2-17277	keycloak	META-INF/jpa-changelog-21.0.2.xml	2026-11-20 14:04:32.712036	111	EXECUTED	9:7ee1f7a3fb8f5588f171fb9a6ab623c0	customChange		\N	4.25.1	\N	\N	5183470440
21.1.0-19404	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 14:04:32.748543	112	EXECUTED	9:3d7e830b52f33676b9d64f7f2b2ea634	modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER		\N	4.25.1	\N	\N	5183470440
21.1.0-19404-2	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 14:04:32.75801	113	MARK_RAN	9:627d032e3ef2c06c0e1f73d2ae25c26c	addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...		\N	4.25.1	\N	\N	5183470440
22.0.0-17484-updated	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 14:04:32.770608	114	EXECUTED	9:90af0bfd30cafc17b9f4d6eccd92b8b3	customChange		\N	4.25.1	\N	\N	5183470440
22.0.5-24031	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 14:04:32.775441	115	MARK_RAN	9:a60d2d7b315ec2d3eba9e2f145f9df28	customChange		\N	4.25.1	\N	\N	5183470440
23.0.0-12062	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 14:04:32.793081	116	EXECUTED	9:2168fbe728fec46ae9baf15bf80927b8	addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG		\N	4.25.1	\N	\N	5183470440
23.0.0-17258	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 14:04:32.807299	117	EXECUTED	9:36506d679a83bbfda85a27ea1864dca8	addColumn tableName=EVENT_ENTITY		\N	4.25.1	\N	\N	5183470440
24.0.0-9758	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 14:04:32.822662	118	EXECUTED	9:502c557a5189f600f0f445a9b49ebbce	addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...		\N	4.25.1	\N	\N	5183470440
24.0.0-26618-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 14:04:32.842925	120	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
24.0.0-26618-reindex	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 14:04:32.854008	121	EXECUTED	9:08707c0f0db1cef6b352db03a60edc7f	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
24.0.2-27228	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 14:04:32.868028	122	EXECUTED	9:eaee11f6b8aa25d2cc6a84fb86fc6238	customChange		\N	4.25.1	\N	\N	5183470440
24.0.2-27967-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 14:04:32.869847	123	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
24.0.2-27967-reindex	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 14:04:32.877034	124	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183470440
\.


--
-- Data for Name: databasechangeloglock; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.databasechangeloglock (id, locked, lockgranted, lockedby) FROM stdin;
1	f	\N	\N
1000	f	\N	\N
1001	f	\N	\N
\.


--
-- Data for Name: default_client_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.default_client_scope (realm_id, scope_id, default_scope) FROM stdin;
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	2948e314-2a91-454e-833b-577f3ea6e6b6	f
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	a613d8f7-3a22-4908-8242-5b088c706188	t
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b	t
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	6857e8d5-49a2-4e60-9ad7-ff469c6a828e	t
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	eec5b484-ccab-401c-ad9f-0c1a2e4eb71a	f
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	66e24c83-9a8a-49fd-aeab-1deddaa1c357	f
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	fd71d117-dd65-491b-b33a-44659dc7f226	t
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	a8952acc-9ad6-479a-96c2-0cac623fc285	t
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	09456144-eb02-4711-8f05-08128c962c8a	f
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	e37b1430-eb2b-49ad-86ba-f567158fd5dd	t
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

COPY public.identity_provider (internal_id, enabled, provider_alias, provider_id, store_token, authenticate_by_default, realm_id, add_token_role, trust_email, first_broker_login_flow_id, post_broker_login_flow_id, provider_display_name, link_only) FROM stdin;
idp-1	f	a	oidc	f	f	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	\N	\N	\N	f
idp-2	f	b	oidc	f	f	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	\N	\N	\N	f
idp-3	f	c	oidc	f	f	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	\N	\N	\N	f
\.


--
-- Data for Name: identity_provider_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.identity_provider_config (identity_provider_id, value, name) FROM stdin;
idp-1	org-1	kc.org
idp-1	true	hideOnLoginPage
idp-2	true	kc.org.broker.public
idp-2	it's	kc.org
idp-3	false	kc.org.broker.public
idp-3	false	hideOnLoginPage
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

COPY public.keycloak_group (id, name, parent_group, realm_id) FROM stdin;
\.


--
-- Data for Name: keycloak_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.keycloak_role (id, client_realm_constraint, client_role, description, name, realm_id, client, realm) FROM stdin;
20c283e9-7374-4a2d-920e-63a6a5ab3cb6	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	f	${role_default-roles}	default-roles-master	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N	\N
67cd8b19-4d3d-4c46-b65c-660ba4630d80	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	f	${role_admin}	admin	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N	\N
f9d061c9-5dab-48c1-b564-49eb451e1e5e	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	f	${role_create-realm}	create-realm	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N	\N
c118621d-e9a9-40a1-9186-658773ba019f	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_create-client}	create-client	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
4a31bc77-b5e8-4b48-8a83-6285c2274d20	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_view-realm}	view-realm	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
a16f81a0-b8e2-4b32-9eb8-2fa3830ade10	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_view-users}	view-users	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
c38c9891-1e10-4d4c-b7f2-dad52881870b	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_view-clients}	view-clients	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
61ccc550-112a-49d1-8f8c-b02edc0456fb	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_view-events}	view-events	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
77e0f8e6-0f11-4cfe-9632-648a74609aee	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_view-identity-providers}	view-identity-providers	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
6c8f61d2-29dc-4a0c-9a66-8265dfb93b30	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_view-authorization}	view-authorization	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
119e6cd0-0df2-4389-b40f-e29056161b62	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_manage-realm}	manage-realm	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
0351909f-ac66-4e12-b541-047e01dfeca2	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_manage-users}	manage-users	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
6b3af69d-592c-4287-aff8-e5935e7069c6	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_manage-clients}	manage-clients	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
09a548a4-416e-4f17-8e7d-46673835a28a	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_manage-events}	manage-events	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
70a6b8b1-4391-45b9-a9c8-d80a1ef9af49	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_manage-identity-providers}	manage-identity-providers	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
30ff4d45-7b72-4f20-8bfb-3e32eaa4fb6d	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_manage-authorization}	manage-authorization	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
f9cbfc53-7715-4695-a695-8537941c4d1b	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_query-users}	query-users	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
f2bc0cae-157c-4006-92f6-00bd0cf69506	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_query-clients}	query-clients	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
30095923-7a80-4fa3-8aa3-c5f30e380d1a	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_query-realms}	query-realms	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
c6c6c798-0044-4dfa-a37d-f34158f3a2b9	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_query-groups}	query-groups	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
c5181296-6dfa-41ac-ad57-8e9b16525442	20b0b089-2355-402e-bf49-698b84d4495d	t	${role_view-profile}	view-profile	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	20b0b089-2355-402e-bf49-698b84d4495d	\N
fbea67e8-74f0-4332-a655-4010c069f0c8	20b0b089-2355-402e-bf49-698b84d4495d	t	${role_manage-account}	manage-account	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	20b0b089-2355-402e-bf49-698b84d4495d	\N
92882d80-fc9c-4eae-9bb6-6771d8dc2b2c	20b0b089-2355-402e-bf49-698b84d4495d	t	${role_manage-account-links}	manage-account-links	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	20b0b089-2355-402e-bf49-698b84d4495d	\N
14047ee6-38ab-482e-b47e-891a950c046d	20b0b089-2355-402e-bf49-698b84d4495d	t	${role_view-applications}	view-applications	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	20b0b089-2355-402e-bf49-698b84d4495d	\N
3c6edad7-6571-40b0-a9bb-b48bc0b9c12b	20b0b089-2355-402e-bf49-698b84d4495d	t	${role_view-consent}	view-consent	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	20b0b089-2355-402e-bf49-698b84d4495d	\N
52db7d37-711b-4b3a-9dc2-f9525344bf21	20b0b089-2355-402e-bf49-698b84d4495d	t	${role_manage-consent}	manage-consent	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	20b0b089-2355-402e-bf49-698b84d4495d	\N
64884286-701f-4845-827a-2002bf956756	20b0b089-2355-402e-bf49-698b84d4495d	t	${role_view-groups}	view-groups	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	20b0b089-2355-402e-bf49-698b84d4495d	\N
2c4d8909-4abb-41bf-a1f6-94bd68f0376b	20b0b089-2355-402e-bf49-698b84d4495d	t	${role_delete-account}	delete-account	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	20b0b089-2355-402e-bf49-698b84d4495d	\N
599d2cfc-58b3-40b0-8da9-4c90170295e2	227d1309-2576-4106-9ea1-5e497338d0ae	t	${role_read-token}	read-token	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	227d1309-2576-4106-9ea1-5e497338d0ae	\N
a75fe3c1-7a87-46a0-a455-aaaf8d30f66a	1142f2ef-903c-4b02-9efe-c28b09941357	t	${role_impersonation}	impersonation	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1142f2ef-903c-4b02-9efe-c28b09941357	\N
03013fd4-5e6b-4b6b-9f91-9a500bc450c8	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	f	${role_offline-access}	offline_access	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N	\N
ed1ffc0a-454d-49ab-8959-e446fe126736	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	f	${role_uma_authorization}	uma_authorization	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	\N	\N
\.


--
-- Data for Name: migration_model; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migration_model (id, version, update_time) FROM stdin;
dq4kr	24.0.5	1795183473
\.


--
-- Data for Name: offline_client_session; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.offline_client_session (user_session_id, client_id, offline_flag, "timestamp", data, client_storage_provider, external_client_id) FROM stdin;
\.


--
-- Data for Name: offline_user_session; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.offline_user_session (user_session_id, user_id, realm_id, created_on, offline_flag, data, last_session_refresh) FROM stdin;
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
f75bc1b4-e5b6-456b-9d86-9f06ce736324	audience resolve	openid-connect	oidc-audience-resolve-mapper	5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	\N
ee9db616-beb0-4d0e-a951-5661b269100a	locale	openid-connect	oidc-usermodel-attribute-mapper	7602afaa-570a-4102-ad16-a9e13f89be81	\N
ca451441-2b2b-467a-8c12-72dad604be59	role list	saml	saml-role-list-mapper	\N	a613d8f7-3a22-4908-8242-5b088c706188
25388744-edfe-4eb4-89ae-0a8e69d4df8c	full name	openid-connect	oidc-full-name-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
55e27722-b799-4581-b638-bdd0c0768564	family name	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
fe7b5bb4-335c-40eb-ad31-9b038d458f3a	given name	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
129ee769-4ff5-48b6-a872-eb5b49f94e97	middle name	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
7b5a25c0-364b-4549-86b4-8a6825a0dd2a	nickname	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
b5e8d3a1-3394-4ba7-8093-5de6eec0fe3b	username	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
d2df1f75-6255-40f8-a9c1-5f655ffbc655	profile	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
c3744160-6d9a-4488-9b32-0156fb7a40f1	picture	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
7c8dd61c-1c1d-48e6-87ab-c70dc88bbf51	website	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
ff3ad141-1aa1-4448-b0f3-6af6937d99e9	gender	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
8d17ec2e-f0e0-4c6c-b0b5-3c1d8c3183ca	birthdate	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
96124f59-8850-4d27-a484-a65bdfd6a790	zoneinfo	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
7291c5fd-5cba-4fba-9a6a-0214695a5821	locale	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
fe3a6b60-f049-4a38-9793-70bb94d9d45b	updated at	openid-connect	oidc-usermodel-attribute-mapper	\N	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
953366af-0e24-46f0-ab4a-a4f175c5532a	email	openid-connect	oidc-usermodel-attribute-mapper	\N	6857e8d5-49a2-4e60-9ad7-ff469c6a828e
4aad6540-23f7-4342-bd65-9c0a70784250	email verified	openid-connect	oidc-usermodel-property-mapper	\N	6857e8d5-49a2-4e60-9ad7-ff469c6a828e
a1aed764-5b14-4710-8028-2eb50ba45845	address	openid-connect	oidc-address-mapper	\N	eec5b484-ccab-401c-ad9f-0c1a2e4eb71a
62201af5-6946-4d4c-b045-21c7a48ffaa4	phone number	openid-connect	oidc-usermodel-attribute-mapper	\N	66e24c83-9a8a-49fd-aeab-1deddaa1c357
d82095a8-9c7f-442d-8a17-17477e033597	phone number verified	openid-connect	oidc-usermodel-attribute-mapper	\N	66e24c83-9a8a-49fd-aeab-1deddaa1c357
1c7a3623-21fe-4884-a99f-4deb0fdf81ff	realm roles	openid-connect	oidc-usermodel-realm-role-mapper	\N	fd71d117-dd65-491b-b33a-44659dc7f226
ccb1fc53-da5d-42bd-ba2d-35ac2db59278	client roles	openid-connect	oidc-usermodel-client-role-mapper	\N	fd71d117-dd65-491b-b33a-44659dc7f226
edfddb5d-e4f1-443e-9c5b-f01882423c4b	audience resolve	openid-connect	oidc-audience-resolve-mapper	\N	fd71d117-dd65-491b-b33a-44659dc7f226
62056cbd-0fbb-4d0c-928d-cd6d3a813a06	allowed web origins	openid-connect	oidc-allowed-origins-mapper	\N	a8952acc-9ad6-479a-96c2-0cac623fc285
33e8b93b-9cbe-4f65-8d00-7060140d0db6	upn	openid-connect	oidc-usermodel-attribute-mapper	\N	09456144-eb02-4711-8f05-08128c962c8a
c41608dd-4300-4078-aaa6-5be5cf3f546f	groups	openid-connect	oidc-usermodel-realm-role-mapper	\N	09456144-eb02-4711-8f05-08128c962c8a
81456f71-5893-424f-9ae7-b130071398f8	acr loa level	openid-connect	oidc-acr-mapper	\N	e37b1430-eb2b-49ad-86ba-f567158fd5dd
\.


--
-- Data for Name: protocol_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper_config (protocol_mapper_id, value, name) FROM stdin;
ee9db616-beb0-4d0e-a951-5661b269100a	true	introspection.token.claim
ee9db616-beb0-4d0e-a951-5661b269100a	true	userinfo.token.claim
ee9db616-beb0-4d0e-a951-5661b269100a	locale	user.attribute
ee9db616-beb0-4d0e-a951-5661b269100a	true	id.token.claim
ee9db616-beb0-4d0e-a951-5661b269100a	true	access.token.claim
ee9db616-beb0-4d0e-a951-5661b269100a	locale	claim.name
ee9db616-beb0-4d0e-a951-5661b269100a	String	jsonType.label
ca451441-2b2b-467a-8c12-72dad604be59	false	single
ca451441-2b2b-467a-8c12-72dad604be59	Basic	attribute.nameformat
ca451441-2b2b-467a-8c12-72dad604be59	Role	attribute.name
129ee769-4ff5-48b6-a872-eb5b49f94e97	true	introspection.token.claim
129ee769-4ff5-48b6-a872-eb5b49f94e97	true	userinfo.token.claim
129ee769-4ff5-48b6-a872-eb5b49f94e97	middleName	user.attribute
129ee769-4ff5-48b6-a872-eb5b49f94e97	true	id.token.claim
129ee769-4ff5-48b6-a872-eb5b49f94e97	true	access.token.claim
129ee769-4ff5-48b6-a872-eb5b49f94e97	middle_name	claim.name
129ee769-4ff5-48b6-a872-eb5b49f94e97	String	jsonType.label
25388744-edfe-4eb4-89ae-0a8e69d4df8c	true	introspection.token.claim
25388744-edfe-4eb4-89ae-0a8e69d4df8c	true	userinfo.token.claim
25388744-edfe-4eb4-89ae-0a8e69d4df8c	true	id.token.claim
25388744-edfe-4eb4-89ae-0a8e69d4df8c	true	access.token.claim
55e27722-b799-4581-b638-bdd0c0768564	true	introspection.token.claim
55e27722-b799-4581-b638-bdd0c0768564	true	userinfo.token.claim
55e27722-b799-4581-b638-bdd0c0768564	lastName	user.attribute
55e27722-b799-4581-b638-bdd0c0768564	true	id.token.claim
55e27722-b799-4581-b638-bdd0c0768564	true	access.token.claim
55e27722-b799-4581-b638-bdd0c0768564	family_name	claim.name
55e27722-b799-4581-b638-bdd0c0768564	String	jsonType.label
7291c5fd-5cba-4fba-9a6a-0214695a5821	true	introspection.token.claim
7291c5fd-5cba-4fba-9a6a-0214695a5821	true	userinfo.token.claim
7291c5fd-5cba-4fba-9a6a-0214695a5821	locale	user.attribute
7291c5fd-5cba-4fba-9a6a-0214695a5821	true	id.token.claim
7291c5fd-5cba-4fba-9a6a-0214695a5821	true	access.token.claim
7291c5fd-5cba-4fba-9a6a-0214695a5821	locale	claim.name
7291c5fd-5cba-4fba-9a6a-0214695a5821	String	jsonType.label
7b5a25c0-364b-4549-86b4-8a6825a0dd2a	true	introspection.token.claim
7b5a25c0-364b-4549-86b4-8a6825a0dd2a	true	userinfo.token.claim
7b5a25c0-364b-4549-86b4-8a6825a0dd2a	nickname	user.attribute
7b5a25c0-364b-4549-86b4-8a6825a0dd2a	true	id.token.claim
7b5a25c0-364b-4549-86b4-8a6825a0dd2a	true	access.token.claim
7b5a25c0-364b-4549-86b4-8a6825a0dd2a	nickname	claim.name
7b5a25c0-364b-4549-86b4-8a6825a0dd2a	String	jsonType.label
7c8dd61c-1c1d-48e6-87ab-c70dc88bbf51	true	introspection.token.claim
7c8dd61c-1c1d-48e6-87ab-c70dc88bbf51	true	userinfo.token.claim
7c8dd61c-1c1d-48e6-87ab-c70dc88bbf51	website	user.attribute
7c8dd61c-1c1d-48e6-87ab-c70dc88bbf51	true	id.token.claim
7c8dd61c-1c1d-48e6-87ab-c70dc88bbf51	true	access.token.claim
7c8dd61c-1c1d-48e6-87ab-c70dc88bbf51	website	claim.name
7c8dd61c-1c1d-48e6-87ab-c70dc88bbf51	String	jsonType.label
8d17ec2e-f0e0-4c6c-b0b5-3c1d8c3183ca	true	introspection.token.claim
8d17ec2e-f0e0-4c6c-b0b5-3c1d8c3183ca	true	userinfo.token.claim
8d17ec2e-f0e0-4c6c-b0b5-3c1d8c3183ca	birthdate	user.attribute
8d17ec2e-f0e0-4c6c-b0b5-3c1d8c3183ca	true	id.token.claim
8d17ec2e-f0e0-4c6c-b0b5-3c1d8c3183ca	true	access.token.claim
8d17ec2e-f0e0-4c6c-b0b5-3c1d8c3183ca	birthdate	claim.name
8d17ec2e-f0e0-4c6c-b0b5-3c1d8c3183ca	String	jsonType.label
96124f59-8850-4d27-a484-a65bdfd6a790	true	introspection.token.claim
96124f59-8850-4d27-a484-a65bdfd6a790	true	userinfo.token.claim
96124f59-8850-4d27-a484-a65bdfd6a790	zoneinfo	user.attribute
96124f59-8850-4d27-a484-a65bdfd6a790	true	id.token.claim
96124f59-8850-4d27-a484-a65bdfd6a790	true	access.token.claim
96124f59-8850-4d27-a484-a65bdfd6a790	zoneinfo	claim.name
96124f59-8850-4d27-a484-a65bdfd6a790	String	jsonType.label
b5e8d3a1-3394-4ba7-8093-5de6eec0fe3b	true	introspection.token.claim
b5e8d3a1-3394-4ba7-8093-5de6eec0fe3b	true	userinfo.token.claim
b5e8d3a1-3394-4ba7-8093-5de6eec0fe3b	username	user.attribute
b5e8d3a1-3394-4ba7-8093-5de6eec0fe3b	true	id.token.claim
b5e8d3a1-3394-4ba7-8093-5de6eec0fe3b	true	access.token.claim
b5e8d3a1-3394-4ba7-8093-5de6eec0fe3b	preferred_username	claim.name
b5e8d3a1-3394-4ba7-8093-5de6eec0fe3b	String	jsonType.label
c3744160-6d9a-4488-9b32-0156fb7a40f1	true	introspection.token.claim
c3744160-6d9a-4488-9b32-0156fb7a40f1	true	userinfo.token.claim
c3744160-6d9a-4488-9b32-0156fb7a40f1	picture	user.attribute
c3744160-6d9a-4488-9b32-0156fb7a40f1	true	id.token.claim
c3744160-6d9a-4488-9b32-0156fb7a40f1	true	access.token.claim
c3744160-6d9a-4488-9b32-0156fb7a40f1	picture	claim.name
c3744160-6d9a-4488-9b32-0156fb7a40f1	String	jsonType.label
d2df1f75-6255-40f8-a9c1-5f655ffbc655	true	introspection.token.claim
d2df1f75-6255-40f8-a9c1-5f655ffbc655	true	userinfo.token.claim
d2df1f75-6255-40f8-a9c1-5f655ffbc655	profile	user.attribute
d2df1f75-6255-40f8-a9c1-5f655ffbc655	true	id.token.claim
d2df1f75-6255-40f8-a9c1-5f655ffbc655	true	access.token.claim
d2df1f75-6255-40f8-a9c1-5f655ffbc655	profile	claim.name
d2df1f75-6255-40f8-a9c1-5f655ffbc655	String	jsonType.label
fe3a6b60-f049-4a38-9793-70bb94d9d45b	true	introspection.token.claim
fe3a6b60-f049-4a38-9793-70bb94d9d45b	true	userinfo.token.claim
fe3a6b60-f049-4a38-9793-70bb94d9d45b	updatedAt	user.attribute
fe3a6b60-f049-4a38-9793-70bb94d9d45b	true	id.token.claim
fe3a6b60-f049-4a38-9793-70bb94d9d45b	true	access.token.claim
fe3a6b60-f049-4a38-9793-70bb94d9d45b	updated_at	claim.name
fe3a6b60-f049-4a38-9793-70bb94d9d45b	long	jsonType.label
fe7b5bb4-335c-40eb-ad31-9b038d458f3a	true	introspection.token.claim
fe7b5bb4-335c-40eb-ad31-9b038d458f3a	true	userinfo.token.claim
fe7b5bb4-335c-40eb-ad31-9b038d458f3a	firstName	user.attribute
fe7b5bb4-335c-40eb-ad31-9b038d458f3a	true	id.token.claim
fe7b5bb4-335c-40eb-ad31-9b038d458f3a	true	access.token.claim
fe7b5bb4-335c-40eb-ad31-9b038d458f3a	given_name	claim.name
fe7b5bb4-335c-40eb-ad31-9b038d458f3a	String	jsonType.label
ff3ad141-1aa1-4448-b0f3-6af6937d99e9	true	introspection.token.claim
ff3ad141-1aa1-4448-b0f3-6af6937d99e9	true	userinfo.token.claim
ff3ad141-1aa1-4448-b0f3-6af6937d99e9	gender	user.attribute
ff3ad141-1aa1-4448-b0f3-6af6937d99e9	true	id.token.claim
ff3ad141-1aa1-4448-b0f3-6af6937d99e9	true	access.token.claim
ff3ad141-1aa1-4448-b0f3-6af6937d99e9	gender	claim.name
ff3ad141-1aa1-4448-b0f3-6af6937d99e9	String	jsonType.label
4aad6540-23f7-4342-bd65-9c0a70784250	true	introspection.token.claim
4aad6540-23f7-4342-bd65-9c0a70784250	true	userinfo.token.claim
4aad6540-23f7-4342-bd65-9c0a70784250	emailVerified	user.attribute
4aad6540-23f7-4342-bd65-9c0a70784250	true	id.token.claim
4aad6540-23f7-4342-bd65-9c0a70784250	true	access.token.claim
4aad6540-23f7-4342-bd65-9c0a70784250	email_verified	claim.name
4aad6540-23f7-4342-bd65-9c0a70784250	boolean	jsonType.label
953366af-0e24-46f0-ab4a-a4f175c5532a	true	introspection.token.claim
953366af-0e24-46f0-ab4a-a4f175c5532a	true	userinfo.token.claim
953366af-0e24-46f0-ab4a-a4f175c5532a	email	user.attribute
953366af-0e24-46f0-ab4a-a4f175c5532a	true	id.token.claim
953366af-0e24-46f0-ab4a-a4f175c5532a	true	access.token.claim
953366af-0e24-46f0-ab4a-a4f175c5532a	email	claim.name
953366af-0e24-46f0-ab4a-a4f175c5532a	String	jsonType.label
a1aed764-5b14-4710-8028-2eb50ba45845	formatted	user.attribute.formatted
a1aed764-5b14-4710-8028-2eb50ba45845	country	user.attribute.country
a1aed764-5b14-4710-8028-2eb50ba45845	true	introspection.token.claim
a1aed764-5b14-4710-8028-2eb50ba45845	postal_code	user.attribute.postal_code
a1aed764-5b14-4710-8028-2eb50ba45845	true	userinfo.token.claim
a1aed764-5b14-4710-8028-2eb50ba45845	street	user.attribute.street
a1aed764-5b14-4710-8028-2eb50ba45845	true	id.token.claim
a1aed764-5b14-4710-8028-2eb50ba45845	region	user.attribute.region
a1aed764-5b14-4710-8028-2eb50ba45845	true	access.token.claim
a1aed764-5b14-4710-8028-2eb50ba45845	locality	user.attribute.locality
62201af5-6946-4d4c-b045-21c7a48ffaa4	true	introspection.token.claim
62201af5-6946-4d4c-b045-21c7a48ffaa4	true	userinfo.token.claim
62201af5-6946-4d4c-b045-21c7a48ffaa4	phoneNumber	user.attribute
62201af5-6946-4d4c-b045-21c7a48ffaa4	true	id.token.claim
62201af5-6946-4d4c-b045-21c7a48ffaa4	true	access.token.claim
62201af5-6946-4d4c-b045-21c7a48ffaa4	phone_number	claim.name
62201af5-6946-4d4c-b045-21c7a48ffaa4	String	jsonType.label
d82095a8-9c7f-442d-8a17-17477e033597	true	introspection.token.claim
d82095a8-9c7f-442d-8a17-17477e033597	true	userinfo.token.claim
d82095a8-9c7f-442d-8a17-17477e033597	phoneNumberVerified	user.attribute
d82095a8-9c7f-442d-8a17-17477e033597	true	id.token.claim
d82095a8-9c7f-442d-8a17-17477e033597	true	access.token.claim
d82095a8-9c7f-442d-8a17-17477e033597	phone_number_verified	claim.name
d82095a8-9c7f-442d-8a17-17477e033597	boolean	jsonType.label
1c7a3623-21fe-4884-a99f-4deb0fdf81ff	true	introspection.token.claim
1c7a3623-21fe-4884-a99f-4deb0fdf81ff	true	multivalued
1c7a3623-21fe-4884-a99f-4deb0fdf81ff	foo	user.attribute
1c7a3623-21fe-4884-a99f-4deb0fdf81ff	true	access.token.claim
1c7a3623-21fe-4884-a99f-4deb0fdf81ff	realm_access.roles	claim.name
1c7a3623-21fe-4884-a99f-4deb0fdf81ff	String	jsonType.label
ccb1fc53-da5d-42bd-ba2d-35ac2db59278	true	introspection.token.claim
ccb1fc53-da5d-42bd-ba2d-35ac2db59278	true	multivalued
ccb1fc53-da5d-42bd-ba2d-35ac2db59278	foo	user.attribute
ccb1fc53-da5d-42bd-ba2d-35ac2db59278	true	access.token.claim
ccb1fc53-da5d-42bd-ba2d-35ac2db59278	resource_access.${client_id}.roles	claim.name
ccb1fc53-da5d-42bd-ba2d-35ac2db59278	String	jsonType.label
edfddb5d-e4f1-443e-9c5b-f01882423c4b	true	introspection.token.claim
edfddb5d-e4f1-443e-9c5b-f01882423c4b	true	access.token.claim
62056cbd-0fbb-4d0c-928d-cd6d3a813a06	true	introspection.token.claim
62056cbd-0fbb-4d0c-928d-cd6d3a813a06	true	access.token.claim
33e8b93b-9cbe-4f65-8d00-7060140d0db6	true	introspection.token.claim
33e8b93b-9cbe-4f65-8d00-7060140d0db6	true	userinfo.token.claim
33e8b93b-9cbe-4f65-8d00-7060140d0db6	username	user.attribute
33e8b93b-9cbe-4f65-8d00-7060140d0db6	true	id.token.claim
33e8b93b-9cbe-4f65-8d00-7060140d0db6	true	access.token.claim
33e8b93b-9cbe-4f65-8d00-7060140d0db6	upn	claim.name
33e8b93b-9cbe-4f65-8d00-7060140d0db6	String	jsonType.label
c41608dd-4300-4078-aaa6-5be5cf3f546f	true	introspection.token.claim
c41608dd-4300-4078-aaa6-5be5cf3f546f	true	multivalued
c41608dd-4300-4078-aaa6-5be5cf3f546f	foo	user.attribute
c41608dd-4300-4078-aaa6-5be5cf3f546f	true	id.token.claim
c41608dd-4300-4078-aaa6-5be5cf3f546f	true	access.token.claim
c41608dd-4300-4078-aaa6-5be5cf3f546f	groups	claim.name
c41608dd-4300-4078-aaa6-5be5cf3f546f	String	jsonType.label
81456f71-5893-424f-9ae7-b130071398f8	true	introspection.token.claim
81456f71-5893-424f-9ae7-b130071398f8	true	id.token.claim
81456f71-5893-424f-9ae7-b130071398f8	true	access.token.claim
\.


--
-- Data for Name: realm; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm (id, access_code_lifespan, user_action_lifespan, access_token_lifespan, account_theme, admin_theme, email_theme, enabled, events_enabled, events_expiration, login_theme, name, not_before, password_policy, registration_allowed, remember_me, reset_password_allowed, social, ssl_required, sso_idle_timeout, sso_max_lifespan, update_profile_on_soc_login, verify_email, master_admin_client, login_lifespan, internationalization_enabled, default_locale, reg_email_as_username, admin_events_enabled, admin_events_details_enabled, edit_username_allowed, otp_policy_counter, otp_policy_window, otp_policy_period, otp_policy_digits, otp_policy_alg, otp_policy_type, browser_flow, registration_flow, direct_grant_flow, reset_credentials_flow, client_auth_flow, offline_session_idle_timeout, revoke_refresh_token, access_token_life_implicit, login_with_email_allowed, duplicate_emails_allowed, docker_auth_flow, refresh_token_max_reuse, allow_user_managed_access, sso_max_lifespan_remember_me, sso_idle_timeout_remember_me, default_role) FROM stdin;
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	60	300	60	\N	\N	\N	t	f	0	\N	master	0	\N	f	f	f	f	EXTERNAL	1800	36000	f	f	1142f2ef-903c-4b02-9efe-c28b09941357	1800	f	\N	f	f	f	f	0	1	30	6	HmacSHA1	totp	d233ffc4-deb9-4ae3-943b-1574bc2bec83	10421131-037b-4f5e-b7fc-c8b43d1476a7	e66f93cb-e2d9-4e68-a823-a6c1b97f2233	4e91331c-337a-43fa-8e34-0de6f42514bf	d94877f9-5935-4945-91e3-d1c3c8f3c233	2592000	f	900	t	f	b7f5f254-7ca1-4248-a129-afc6913b2380	0	f	0	0	20c283e9-7374-4a2d-920e-63a6a5ab3cb6
\.


--
-- Data for Name: realm_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_attribute (name, realm_id, value) FROM stdin;
_browser_header.contentSecurityPolicyReportOnly	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	
_browser_header.xContentTypeOptions	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	nosniff
_browser_header.referrerPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	no-referrer
_browser_header.xRobotsTag	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	none
_browser_header.xFrameOptions	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	SAMEORIGIN
_browser_header.contentSecurityPolicy	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	frame-src 'self'; frame-ancestors 'self'; object-src 'none';
_browser_header.xXSSProtection	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1; mode=block
_browser_header.strictTransportSecurity	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	max-age=31536000; includeSubDomains
bruteForceProtected	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	false
permanentLockout	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	false
maxTemporaryLockouts	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	0
maxFailureWaitSeconds	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	900
minimumQuickLoginWaitSeconds	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	60
waitIncrementSeconds	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	60
quickLoginCheckMilliSeconds	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	1000
maxDeltaTimeSeconds	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	43200
failureFactor	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	30
realmReusableOtpCode	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	false
firstBrokerLoginFlowId	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	345e5fb1-c3cd-4811-8ec8-2d2153733239
displayName	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	Keycloak
displayNameHtml	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	<div class="kc-logo-text"><span>Keycloak</span></div>
defaultSignatureAlgorithm	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	RS256
offlineSessionMaxLifespanEnabled	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	false
offlineSessionMaxLifespan	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	5184000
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
cc8d2f8e-8287-40fe-8c57-4c40ab494f35	jboss-logging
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
password	password	t	t	cc8d2f8e-8287-40fe-8c57-4c40ab494f35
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
20b0b089-2355-402e-bf49-698b84d4495d	/realms/master/account/*
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	/realms/master/account/*
7602afaa-570a-4102-ad16-a9e13f89be81	/admin/master/console/*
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
42eb1940-8fec-4901-8d25-c2052bf5083f	VERIFY_EMAIL	Verify Email	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	VERIFY_EMAIL	50
3a03a0aa-7d7b-4875-a224-efc84481e6c1	UPDATE_PROFILE	Update Profile	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	UPDATE_PROFILE	40
43891d31-3925-46bd-962f-1f208cd522ad	CONFIGURE_TOTP	Configure OTP	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	CONFIGURE_TOTP	10
0c234b41-5334-43b0-8df3-dcabf4a5c59a	UPDATE_PASSWORD	Update Password	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	UPDATE_PASSWORD	30
4a9692df-35e8-470d-be6f-a78b710385a0	TERMS_AND_CONDITIONS	Terms and Conditions	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	f	f	TERMS_AND_CONDITIONS	20
4cc9e572-87b3-4e98-adec-bc010194cba1	delete_account	Delete Account	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	f	f	delete_account	60
9e38fb35-d67d-4fdc-816d-0ce31bce6541	delete_credential	Delete Credential	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	delete_credential	100
5b923194-d074-474a-98b2-1ac743dfd377	update_user_locale	Update User Locale	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	update_user_locale	1000
8ee50d41-5353-4a43-bb92-d9ae9e49d81f	webauthn-register	Webauthn Register	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	webauthn-register	70
16625ab7-b8d1-4c56-a83b-da534da6eb7a	webauthn-register-passwordless	Webauthn Register Passwordless	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	webauthn-register-passwordless	80
1f86b55a-da10-432a-8dd4-4e7f46bbcfba	VERIFY_PROFILE	Verify Profile	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	t	f	VERIFY_PROFILE	90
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
-- Data for Name: role_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.role_attribute (id, role_id, name, value) FROM stdin;
\.


--
-- Data for Name: scope_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.scope_mapping (client_id, role_id) FROM stdin;
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	fbea67e8-74f0-4332-a655-4010c069f0c8
5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	64884286-701f-4845-827a-2002bf956756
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
consent-1	20b0b089-2355-402e-bf49-698b84d4495d	user-1	1700000000000	1700000000000	\N	\N
consent-2	20b0b089-2355-402e-bf49-698b84d4495d	user-1	1700000000000	1700000005000	\N	\N
consent-3	5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	user-1	1700000000000	1700000009000	\N	\N
consent-4	5a2ddc85-e4c4-4d41-8275-ea8cf8347f42	user-1	1700000000000	1700000009000	\N	\N
consent-5	\N	user-1	1	2	sp	ext
consent-6	\N	user-1	1	3	sp	ext
consent-7	\N	user-1	1	3	sp	ext
\.


--
-- Data for Name: user_consent_client_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_consent_client_scope (user_consent_id, scope_id) FROM stdin;
consent-2	fa1edce0-5b2f-4add-8fe3-ec1b7edc920b
\.


--
-- Data for Name: user_entity; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_entity (id, email, email_constraint, email_verified, enabled, federation_link, first_name, last_name, realm_id, username, created_timestamp, service_account_client_link, not_before) FROM stdin;
user-1	\N	u1	f	f	\N	\N	\N	cc8d2f8e-8287-40fe-8c57-4c40ab494f35	u1	\N	\N	0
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

COPY public.user_group_membership (group_id, user_id) FROM stdin;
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
-- Data for Name: user_session; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_session (id, auth_method, ip_address, last_session_refresh, login_username, realm_id, remember_me, started, user_id, user_session_state, broker_session_id, broker_user_id) FROM stdin;
\.


--
-- Data for Name: user_session_note; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_session_note (user_session, name, value) FROM stdin;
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
7602afaa-570a-4102-ad16-a9e13f89be81	+
\.


--
-- Name: username_login_failure CONSTRAINT_17-2; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.username_login_failure
    ADD CONSTRAINT "CONSTRAINT_17-2" PRIMARY KEY (realm_id, username);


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
-- Name: client_user_session_note constr_cl_usr_ses_note; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_user_session_note
    ADD CONSTRAINT constr_cl_usr_ses_note PRIMARY KEY (client_session, name);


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
-- Name: client_session_role constraint_5; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session_role
    ADD CONSTRAINT constraint_5 PRIMARY KEY (client_session, role_id);


--
-- Name: user_session constraint_57; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_session
    ADD CONSTRAINT constraint_57 PRIMARY KEY (id);


--
-- Name: user_federation_provider constraint_5c; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_federation_provider
    ADD CONSTRAINT constraint_5c PRIMARY KEY (id);


--
-- Name: client_session_note constraint_5e; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session_note
    ADD CONSTRAINT constraint_5e PRIMARY KEY (client_session, name);


--
-- Name: client constraint_7; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client
    ADD CONSTRAINT constraint_7 PRIMARY KEY (id);


--
-- Name: client_session constraint_8; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session
    ADD CONSTRAINT constraint_8 PRIMARY KEY (id);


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
-- Name: client_session_auth_status constraint_auth_status_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session_auth_status
    ADD CONSTRAINT constraint_auth_status_pk PRIMARY KEY (client_session, authenticator);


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
-- Name: client_session_prot_mapper constraint_cs_pmp_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session_prot_mapper
    ADD CONSTRAINT constraint_cs_pmp_pk PRIMARY KEY (client_session, protocol_mapper_id);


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
-- Name: user_session_note constraint_usn_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_session_note
    ADD CONSTRAINT constraint_usn_pk PRIMARY KEY (user_session, name);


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
-- Name: user_consent uk_jkuwuvd56ontgsuhogm8uewrt; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_consent
    ADD CONSTRAINT uk_jkuwuvd56ontgsuhogm8uewrt UNIQUE (client_id, client_storage_provider, external_client_id, user_id);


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
-- Name: idx_client_session_session; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_client_session_session ON public.client_session USING btree (session_id);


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
-- Name: idx_keycloak_role_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_keycloak_role_client ON public.keycloak_role USING btree (client);


--
-- Name: idx_keycloak_role_realm; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_keycloak_role_realm ON public.keycloak_role USING btree (realm);


--
-- Name: idx_offline_css_preload; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_css_preload ON public.offline_client_session USING btree (client_id, offline_flag);


--
-- Name: idx_offline_uss_by_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_uss_by_user ON public.offline_user_session USING btree (user_id, realm_id, offline_flag);


--
-- Name: idx_offline_uss_by_usersess; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_uss_by_usersess ON public.offline_user_session USING btree (realm_id, offline_flag, user_session_id);


--
-- Name: idx_offline_uss_createdon; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_uss_createdon ON public.offline_user_session USING btree (created_on);


--
-- Name: idx_offline_uss_preload; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_offline_uss_preload ON public.offline_user_session USING btree (offline_flag, created_on, user_session_id);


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
-- Name: idx_us_sess_id_on_cl_sess; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_us_sess_id_on_cl_sess ON public.offline_client_session USING btree (user_session_id);


--
-- Name: idx_usconsent_clscope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_usconsent_clscope ON public.user_consent_client_scope USING btree (user_consent_id);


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
-- Name: client_session_auth_status auth_status_constraint; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session_auth_status
    ADD CONSTRAINT auth_status_constraint FOREIGN KEY (client_session) REFERENCES public.client_session(id);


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
-- Name: client_session_note fk5edfb00ff51c2736; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session_note
    ADD CONSTRAINT fk5edfb00ff51c2736 FOREIGN KEY (client_session) REFERENCES public.client_session(id);


--
-- Name: user_session_note fk5edfb00ff51d3472; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_session_note
    ADD CONSTRAINT fk5edfb00ff51d3472 FOREIGN KEY (user_session) REFERENCES public.user_session(id);


--
-- Name: client_session_role fk_11b7sgqw18i532811v7o2dv76; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session_role
    ADD CONSTRAINT fk_11b7sgqw18i532811v7o2dv76 FOREIGN KEY (client_session) REFERENCES public.client_session(id);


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
-- Name: client_session_prot_mapper fk_33a8sgqw18i532811v7o2dk89; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session_prot_mapper
    ADD CONSTRAINT fk_33a8sgqw18i532811v7o2dk89 FOREIGN KEY (client_session) REFERENCES public.client_session(id);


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
-- Name: client_session fk_b4ao2vcvat6ukau74wbwtfqo1; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_session
    ADD CONSTRAINT fk_b4ao2vcvat6ukau74wbwtfqo1 FOREIGN KEY (session_id) REFERENCES public.user_session(id);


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
-- Name: client_user_session_note fk_cl_usr_ses_note; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_user_session_note
    ADD CONSTRAINT fk_cl_usr_ses_note FOREIGN KEY (client_session) REFERENCES public.client_session(id);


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


