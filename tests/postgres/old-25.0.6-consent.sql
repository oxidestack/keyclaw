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
    description character varying(4000)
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
df60b133-4191-4cd8-9b45-78ccfd46edb0	\N	auth-cookie	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	6f3ccf7b-f6b7-40a1-a7a5-3aa975791174	2	10	f	\N	\N
5a4f4bdf-4d32-409e-aae4-8b23ffa3d996	\N	auth-spnego	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	6f3ccf7b-f6b7-40a1-a7a5-3aa975791174	3	20	f	\N	\N
607cd42e-eb3e-4a63-99ec-1b66c7480022	\N	identity-provider-redirector	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	6f3ccf7b-f6b7-40a1-a7a5-3aa975791174	2	25	f	\N	\N
ad81e950-db52-4459-a222-68cc426423aa	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	6f3ccf7b-f6b7-40a1-a7a5-3aa975791174	2	30	t	953199e2-3015-4410-b296-1c5934509fab	\N
086b0a86-2a87-4f28-998d-261de8429fc3	\N	auth-username-password-form	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	953199e2-3015-4410-b296-1c5934509fab	0	10	f	\N	\N
c082cbf6-829d-4c39-83b2-66e156bae011	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	953199e2-3015-4410-b296-1c5934509fab	1	20	t	e6a52ff0-9c64-4063-a1ee-94a3c5f6680c	\N
6edce2d1-0b68-4e0f-bff9-b84446a97e7a	\N	conditional-user-configured	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	e6a52ff0-9c64-4063-a1ee-94a3c5f6680c	0	10	f	\N	\N
cd0b610e-07b8-4ea1-8421-fab6d37202d4	\N	auth-otp-form	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	e6a52ff0-9c64-4063-a1ee-94a3c5f6680c	0	20	f	\N	\N
9173045b-193e-4079-89d5-a29b5d0b6493	\N	direct-grant-validate-username	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	372665c1-6297-45e8-80cd-31e44bfc8b0e	0	10	f	\N	\N
20ffbcfb-5a0f-46a7-ae14-28b7fb3e3c7c	\N	direct-grant-validate-password	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	372665c1-6297-45e8-80cd-31e44bfc8b0e	0	20	f	\N	\N
9548d7f9-66a9-4576-a484-da4651cb15cc	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	372665c1-6297-45e8-80cd-31e44bfc8b0e	1	30	t	993fcf05-2500-4d7e-a8eb-3524ab15d749	\N
2435382b-b88d-4c29-b146-ea824929c94c	\N	conditional-user-configured	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	993fcf05-2500-4d7e-a8eb-3524ab15d749	0	10	f	\N	\N
f985144f-7d32-408d-a9e0-f00c40548ed0	\N	direct-grant-validate-otp	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	993fcf05-2500-4d7e-a8eb-3524ab15d749	0	20	f	\N	\N
0f62d16c-754f-498c-a51d-1120ff6a3452	\N	registration-page-form	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	4f014ce5-cde4-46d8-a482-1c8959bcf5cf	0	10	t	25189212-39ff-4591-9444-ea1c7df36ac5	\N
a2883965-b677-4f0d-ba18-fb755887b0fe	\N	registration-user-creation	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	25189212-39ff-4591-9444-ea1c7df36ac5	0	20	f	\N	\N
32361d38-023f-4af1-9632-72280b6fddc4	\N	registration-password-action	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	25189212-39ff-4591-9444-ea1c7df36ac5	0	50	f	\N	\N
a8ca259f-3b2c-4265-9398-0b0badcdbd80	\N	registration-recaptcha-action	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	25189212-39ff-4591-9444-ea1c7df36ac5	3	60	f	\N	\N
9f428f76-0508-4cb5-888b-b4d83fb8bf18	\N	registration-terms-and-conditions	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	25189212-39ff-4591-9444-ea1c7df36ac5	3	70	f	\N	\N
c5008c4e-1d5c-4663-b571-5284af0ae412	\N	reset-credentials-choose-user	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	c3ae0c98-57e5-4e5f-b424-88ae8de126b5	0	10	f	\N	\N
39bff4ac-9530-4e1c-93cc-de4a2cd5ecec	\N	reset-credential-email	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	c3ae0c98-57e5-4e5f-b424-88ae8de126b5	0	20	f	\N	\N
57c22c49-4153-48fe-a856-85dc36542009	\N	reset-password	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	c3ae0c98-57e5-4e5f-b424-88ae8de126b5	0	30	f	\N	\N
96f2bcb4-e9a1-4e24-acdd-25b6356eb62d	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	c3ae0c98-57e5-4e5f-b424-88ae8de126b5	1	40	t	0ef6f2ac-7cdb-4adc-9de9-deab69e5aeba	\N
c4a76c83-4362-4aa9-94b5-5f0dfe1feba6	\N	conditional-user-configured	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	0ef6f2ac-7cdb-4adc-9de9-deab69e5aeba	0	10	f	\N	\N
49e1d3d8-b6db-4b94-a69b-02ffdf231118	\N	reset-otp	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	0ef6f2ac-7cdb-4adc-9de9-deab69e5aeba	0	20	f	\N	\N
5c57da14-3bdc-48af-bac2-df6d96148945	\N	client-secret	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	c139cc5e-abf0-45f0-ad60-f9f28a944cde	2	10	f	\N	\N
531dd924-a109-4ea5-a75a-7b3218422011	\N	client-jwt	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	c139cc5e-abf0-45f0-ad60-f9f28a944cde	2	20	f	\N	\N
6a2f5e72-4f73-45ee-8265-003bb414a50a	\N	client-secret-jwt	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	c139cc5e-abf0-45f0-ad60-f9f28a944cde	2	30	f	\N	\N
7f7bf66b-df78-4492-91d8-01c8f6656b8d	\N	client-x509	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	c139cc5e-abf0-45f0-ad60-f9f28a944cde	2	40	f	\N	\N
7e7d56af-f193-439d-891c-8f11dc0439c2	\N	idp-review-profile	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	d51b59b1-fe29-41d7-ab37-5ae11429e506	0	10	f	\N	7e298ebf-35f6-4874-9738-9a6de3d604a3
28e0802c-6f7e-4cd7-90e7-d12a577bbc31	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	d51b59b1-fe29-41d7-ab37-5ae11429e506	0	20	t	194cdfc9-d7b9-453b-8721-7fc2313ec41b	\N
b60bccc8-adf1-411d-b0c5-42ebc3df5e2f	\N	idp-create-user-if-unique	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	194cdfc9-d7b9-453b-8721-7fc2313ec41b	2	10	f	\N	883d386d-7e58-4120-9ede-76c9bc9fb711
8d2bba0e-39c8-40df-b5ff-524ce6ed4fae	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	194cdfc9-d7b9-453b-8721-7fc2313ec41b	2	20	t	6a160bfb-b244-40af-823c-2f00f50ae4eb	\N
fca30a2b-0f33-4cd1-8c33-9f3e52b74a03	\N	idp-confirm-link	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	6a160bfb-b244-40af-823c-2f00f50ae4eb	0	10	f	\N	\N
ccbdd518-6a07-46d7-bc79-0f78384ea33b	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	6a160bfb-b244-40af-823c-2f00f50ae4eb	0	20	t	6ebab433-62b4-4555-94aa-98aed9aab513	\N
9224f345-3853-4d14-b341-347170ea3c7a	\N	idp-email-verification	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	6ebab433-62b4-4555-94aa-98aed9aab513	2	10	f	\N	\N
0829bc75-8886-4545-b844-33ff442b96c6	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	6ebab433-62b4-4555-94aa-98aed9aab513	2	20	t	0251c33a-b6b1-42e5-92e2-50514e877c47	\N
220082ab-4ce0-4460-9350-0d08328f5ed5	\N	idp-username-password-form	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	0251c33a-b6b1-42e5-92e2-50514e877c47	0	10	f	\N	\N
4a6cfb73-1364-4b54-bf62-11aa5b75eeff	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	0251c33a-b6b1-42e5-92e2-50514e877c47	1	20	t	3fef4473-a28e-4632-9e4e-b6647dab9a41	\N
9c26244e-2749-4daa-874c-603d61f66dda	\N	conditional-user-configured	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	3fef4473-a28e-4632-9e4e-b6647dab9a41	0	10	f	\N	\N
bba66241-6456-4793-a2ca-f6a4b45e5ebc	\N	auth-otp-form	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	3fef4473-a28e-4632-9e4e-b6647dab9a41	0	20	f	\N	\N
3ba70f5d-a11e-44c0-8bbf-3f1cfab2dd80	\N	http-basic-authenticator	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	af5173da-601c-4e53-9ce9-e1dbeb7d9bc6	0	10	f	\N	\N
c8dabcde-f553-4d19-8366-e59610e5353c	\N	docker-http-basic-authenticator	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	65389b11-f5c2-489c-a646-53ac27925d65	0	10	f	\N	\N
\.


--
-- Data for Name: authentication_flow; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_flow (id, alias, description, realm_id, provider_id, top_level, built_in) FROM stdin;
6f3ccf7b-f6b7-40a1-a7a5-3aa975791174	browser	browser based authentication	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	t	t
953199e2-3015-4410-b296-1c5934509fab	forms	Username, password, otp and other auth forms.	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	f	t
e6a52ff0-9c64-4063-a1ee-94a3c5f6680c	Browser - Conditional OTP	Flow to determine if the OTP is required for the authentication	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	f	t
372665c1-6297-45e8-80cd-31e44bfc8b0e	direct grant	OpenID Connect Resource Owner Grant	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	t	t
993fcf05-2500-4d7e-a8eb-3524ab15d749	Direct Grant - Conditional OTP	Flow to determine if the OTP is required for the authentication	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	f	t
4f014ce5-cde4-46d8-a482-1c8959bcf5cf	registration	registration flow	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	t	t
25189212-39ff-4591-9444-ea1c7df36ac5	registration form	registration form	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	form-flow	f	t
c3ae0c98-57e5-4e5f-b424-88ae8de126b5	reset credentials	Reset credentials for a user if they forgot their password or something	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	t	t
0ef6f2ac-7cdb-4adc-9de9-deab69e5aeba	Reset - Conditional OTP	Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	f	t
c139cc5e-abf0-45f0-ad60-f9f28a944cde	clients	Base authentication for clients	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	client-flow	t	t
d51b59b1-fe29-41d7-ab37-5ae11429e506	first broker login	Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	t	t
194cdfc9-d7b9-453b-8721-7fc2313ec41b	User creation or linking	Flow for the existing/non-existing user alternatives	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	f	t
6a160bfb-b244-40af-823c-2f00f50ae4eb	Handle Existing Account	Handle what to do if there is existing account with same email/username like authenticated identity provider	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	f	t
6ebab433-62b4-4555-94aa-98aed9aab513	Account verification options	Method with which to verity the existing account	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	f	t
0251c33a-b6b1-42e5-92e2-50514e877c47	Verify Existing Account by Re-authentication	Reauthentication of existing account	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	f	t
3fef4473-a28e-4632-9e4e-b6647dab9a41	First broker login - Conditional OTP	Flow to determine if the OTP is required for the authentication	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	f	t
af5173da-601c-4e53-9ce9-e1dbeb7d9bc6	saml ecp	SAML ECP Profile Authentication Flow	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	t	t
65389b11-f5c2-489c-a646-53ac27925d65	docker auth	Used by Docker clients to authenticate against the IDP	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	basic-flow	t	t
\.


--
-- Data for Name: authenticator_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config (id, alias, realm_id) FROM stdin;
7e298ebf-35f6-4874-9738-9a6de3d604a3	review profile config	637e78f1-aed8-4aa0-b5c2-e907e647ff2c
883d386d-7e58-4120-9ede-76c9bc9fb711	create unique user config	637e78f1-aed8-4aa0-b5c2-e907e647ff2c
\.


--
-- Data for Name: authenticator_config_entry; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config_entry (authenticator_id, value, name) FROM stdin;
7e298ebf-35f6-4874-9738-9a6de3d604a3	missing	update.profile.on.first.login
883d386d-7e58-4120-9ede-76c9bc9fb711	false	require.password.update.after.registration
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
f32de0d5-11db-40f4-9718-cca12de027c5	t	f	master-realm	0	f	\N	\N	t	\N	f	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N	0	f	f	master Realm	f	client-secret	\N	\N	\N	t	f	f	f
01006caf-db31-4ebf-8eb1-05eb5f838118	t	f	account	0	t	\N	/realms/master/account/	f	\N	f	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	openid-connect	0	f	f	${client_account}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	t	f	account-console	0	t	\N	/realms/master/account/	f	\N	f	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	openid-connect	0	f	f	${client_account-console}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
6858d28d-92bb-48d8-918d-60a9ade3f8ac	t	f	broker	0	f	\N	\N	t	\N	f	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	openid-connect	0	f	f	${client_broker}	f	client-secret	\N	\N	\N	t	f	f	f
f845eb74-10bd-49e0-83d4-d4340077610f	t	f	security-admin-console	0	t	\N	/admin/master/console/	f	\N	f	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	openid-connect	0	f	f	${client_security-admin-console}	f	client-secret	${authAdminUrl}	\N	\N	t	f	f	f
60bd10c8-bacc-425c-baa1-0460186e31df	t	f	admin-cli	0	t	\N	\N	f	\N	f	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	openid-connect	0	f	f	${client_admin-cli}	f	client-secret	\N	\N	\N	f	f	t	f
\.


--
-- Data for Name: client_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_attributes (client_id, name, value) FROM stdin;
01006caf-db31-4ebf-8eb1-05eb5f838118	post.logout.redirect.uris	+
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	post.logout.redirect.uris	+
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	pkce.code.challenge.method	S256
f845eb74-10bd-49e0-83d4-d4340077610f	post.logout.redirect.uris	+
f845eb74-10bd-49e0-83d4-d4340077610f	pkce.code.challenge.method	S256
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
48827262-da47-4104-a3bf-97bddd004952	offline_access	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	OpenID Connect built-in scope: offline_access	openid-connect
24b69943-010b-4d5f-89da-b80846aa6d16	role_list	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	SAML role list	saml
3a67cfce-9f5b-414c-b856-b7aceb974d09	profile	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	OpenID Connect built-in scope: profile	openid-connect
a01640cd-cfb1-4296-b1e5-54963fae1421	email	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	OpenID Connect built-in scope: email	openid-connect
8372edd5-323b-4d5b-a2e0-1146295735f1	address	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	OpenID Connect built-in scope: address	openid-connect
d159888b-072e-436a-8846-0a823c3fe817	phone	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	OpenID Connect built-in scope: phone	openid-connect
df683540-f7ff-4b6d-b0f8-c302191f731a	roles	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	OpenID Connect scope for add user roles to the access token	openid-connect
96a66a0f-486a-4108-b490-cecf14296114	web-origins	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	OpenID Connect scope for add allowed web origins to the access token	openid-connect
87371ba3-29fb-4928-a3bc-929cae9d4669	microprofile-jwt	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	Microprofile - JWT built-in scope	openid-connect
94ed1cb4-1093-4944-aa6f-496e399b0e66	acr	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	OpenID Connect scope for add acr (authentication context class reference) to the token	openid-connect
b5385238-de83-4af7-bb25-66a2bccbe0b4	basic	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	OpenID Connect scope for add all basic claims to the token	openid-connect
\.


--
-- Data for Name: client_scope_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_attributes (scope_id, value, name) FROM stdin;
48827262-da47-4104-a3bf-97bddd004952	true	display.on.consent.screen
48827262-da47-4104-a3bf-97bddd004952	${offlineAccessScopeConsentText}	consent.screen.text
24b69943-010b-4d5f-89da-b80846aa6d16	true	display.on.consent.screen
24b69943-010b-4d5f-89da-b80846aa6d16	${samlRoleListScopeConsentText}	consent.screen.text
3a67cfce-9f5b-414c-b856-b7aceb974d09	true	display.on.consent.screen
3a67cfce-9f5b-414c-b856-b7aceb974d09	${profileScopeConsentText}	consent.screen.text
3a67cfce-9f5b-414c-b856-b7aceb974d09	true	include.in.token.scope
a01640cd-cfb1-4296-b1e5-54963fae1421	true	display.on.consent.screen
a01640cd-cfb1-4296-b1e5-54963fae1421	${emailScopeConsentText}	consent.screen.text
a01640cd-cfb1-4296-b1e5-54963fae1421	true	include.in.token.scope
8372edd5-323b-4d5b-a2e0-1146295735f1	true	display.on.consent.screen
8372edd5-323b-4d5b-a2e0-1146295735f1	${addressScopeConsentText}	consent.screen.text
8372edd5-323b-4d5b-a2e0-1146295735f1	true	include.in.token.scope
d159888b-072e-436a-8846-0a823c3fe817	true	display.on.consent.screen
d159888b-072e-436a-8846-0a823c3fe817	${phoneScopeConsentText}	consent.screen.text
d159888b-072e-436a-8846-0a823c3fe817	true	include.in.token.scope
df683540-f7ff-4b6d-b0f8-c302191f731a	true	display.on.consent.screen
df683540-f7ff-4b6d-b0f8-c302191f731a	${rolesScopeConsentText}	consent.screen.text
df683540-f7ff-4b6d-b0f8-c302191f731a	false	include.in.token.scope
96a66a0f-486a-4108-b490-cecf14296114	false	display.on.consent.screen
96a66a0f-486a-4108-b490-cecf14296114		consent.screen.text
96a66a0f-486a-4108-b490-cecf14296114	false	include.in.token.scope
87371ba3-29fb-4928-a3bc-929cae9d4669	false	display.on.consent.screen
87371ba3-29fb-4928-a3bc-929cae9d4669	true	include.in.token.scope
94ed1cb4-1093-4944-aa6f-496e399b0e66	false	display.on.consent.screen
94ed1cb4-1093-4944-aa6f-496e399b0e66	false	include.in.token.scope
b5385238-de83-4af7-bb25-66a2bccbe0b4	false	display.on.consent.screen
b5385238-de83-4af7-bb25-66a2bccbe0b4	false	include.in.token.scope
\.


--
-- Data for Name: client_scope_client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_client (client_id, scope_id, default_scope) FROM stdin;
01006caf-db31-4ebf-8eb1-05eb5f838118	94ed1cb4-1093-4944-aa6f-496e399b0e66	t
01006caf-db31-4ebf-8eb1-05eb5f838118	3a67cfce-9f5b-414c-b856-b7aceb974d09	t
01006caf-db31-4ebf-8eb1-05eb5f838118	a01640cd-cfb1-4296-b1e5-54963fae1421	t
01006caf-db31-4ebf-8eb1-05eb5f838118	df683540-f7ff-4b6d-b0f8-c302191f731a	t
01006caf-db31-4ebf-8eb1-05eb5f838118	96a66a0f-486a-4108-b490-cecf14296114	t
01006caf-db31-4ebf-8eb1-05eb5f838118	b5385238-de83-4af7-bb25-66a2bccbe0b4	t
01006caf-db31-4ebf-8eb1-05eb5f838118	d159888b-072e-436a-8846-0a823c3fe817	f
01006caf-db31-4ebf-8eb1-05eb5f838118	8372edd5-323b-4d5b-a2e0-1146295735f1	f
01006caf-db31-4ebf-8eb1-05eb5f838118	48827262-da47-4104-a3bf-97bddd004952	f
01006caf-db31-4ebf-8eb1-05eb5f838118	87371ba3-29fb-4928-a3bc-929cae9d4669	f
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	94ed1cb4-1093-4944-aa6f-496e399b0e66	t
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	3a67cfce-9f5b-414c-b856-b7aceb974d09	t
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	a01640cd-cfb1-4296-b1e5-54963fae1421	t
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	df683540-f7ff-4b6d-b0f8-c302191f731a	t
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	96a66a0f-486a-4108-b490-cecf14296114	t
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	b5385238-de83-4af7-bb25-66a2bccbe0b4	t
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	d159888b-072e-436a-8846-0a823c3fe817	f
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	8372edd5-323b-4d5b-a2e0-1146295735f1	f
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	48827262-da47-4104-a3bf-97bddd004952	f
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	87371ba3-29fb-4928-a3bc-929cae9d4669	f
60bd10c8-bacc-425c-baa1-0460186e31df	94ed1cb4-1093-4944-aa6f-496e399b0e66	t
60bd10c8-bacc-425c-baa1-0460186e31df	3a67cfce-9f5b-414c-b856-b7aceb974d09	t
60bd10c8-bacc-425c-baa1-0460186e31df	a01640cd-cfb1-4296-b1e5-54963fae1421	t
60bd10c8-bacc-425c-baa1-0460186e31df	df683540-f7ff-4b6d-b0f8-c302191f731a	t
60bd10c8-bacc-425c-baa1-0460186e31df	96a66a0f-486a-4108-b490-cecf14296114	t
60bd10c8-bacc-425c-baa1-0460186e31df	b5385238-de83-4af7-bb25-66a2bccbe0b4	t
60bd10c8-bacc-425c-baa1-0460186e31df	d159888b-072e-436a-8846-0a823c3fe817	f
60bd10c8-bacc-425c-baa1-0460186e31df	8372edd5-323b-4d5b-a2e0-1146295735f1	f
60bd10c8-bacc-425c-baa1-0460186e31df	48827262-da47-4104-a3bf-97bddd004952	f
60bd10c8-bacc-425c-baa1-0460186e31df	87371ba3-29fb-4928-a3bc-929cae9d4669	f
6858d28d-92bb-48d8-918d-60a9ade3f8ac	94ed1cb4-1093-4944-aa6f-496e399b0e66	t
6858d28d-92bb-48d8-918d-60a9ade3f8ac	3a67cfce-9f5b-414c-b856-b7aceb974d09	t
6858d28d-92bb-48d8-918d-60a9ade3f8ac	a01640cd-cfb1-4296-b1e5-54963fae1421	t
6858d28d-92bb-48d8-918d-60a9ade3f8ac	df683540-f7ff-4b6d-b0f8-c302191f731a	t
6858d28d-92bb-48d8-918d-60a9ade3f8ac	96a66a0f-486a-4108-b490-cecf14296114	t
6858d28d-92bb-48d8-918d-60a9ade3f8ac	b5385238-de83-4af7-bb25-66a2bccbe0b4	t
6858d28d-92bb-48d8-918d-60a9ade3f8ac	d159888b-072e-436a-8846-0a823c3fe817	f
6858d28d-92bb-48d8-918d-60a9ade3f8ac	8372edd5-323b-4d5b-a2e0-1146295735f1	f
6858d28d-92bb-48d8-918d-60a9ade3f8ac	48827262-da47-4104-a3bf-97bddd004952	f
6858d28d-92bb-48d8-918d-60a9ade3f8ac	87371ba3-29fb-4928-a3bc-929cae9d4669	f
f32de0d5-11db-40f4-9718-cca12de027c5	94ed1cb4-1093-4944-aa6f-496e399b0e66	t
f32de0d5-11db-40f4-9718-cca12de027c5	3a67cfce-9f5b-414c-b856-b7aceb974d09	t
f32de0d5-11db-40f4-9718-cca12de027c5	a01640cd-cfb1-4296-b1e5-54963fae1421	t
f32de0d5-11db-40f4-9718-cca12de027c5	df683540-f7ff-4b6d-b0f8-c302191f731a	t
f32de0d5-11db-40f4-9718-cca12de027c5	96a66a0f-486a-4108-b490-cecf14296114	t
f32de0d5-11db-40f4-9718-cca12de027c5	b5385238-de83-4af7-bb25-66a2bccbe0b4	t
f32de0d5-11db-40f4-9718-cca12de027c5	d159888b-072e-436a-8846-0a823c3fe817	f
f32de0d5-11db-40f4-9718-cca12de027c5	8372edd5-323b-4d5b-a2e0-1146295735f1	f
f32de0d5-11db-40f4-9718-cca12de027c5	48827262-da47-4104-a3bf-97bddd004952	f
f32de0d5-11db-40f4-9718-cca12de027c5	87371ba3-29fb-4928-a3bc-929cae9d4669	f
f845eb74-10bd-49e0-83d4-d4340077610f	94ed1cb4-1093-4944-aa6f-496e399b0e66	t
f845eb74-10bd-49e0-83d4-d4340077610f	3a67cfce-9f5b-414c-b856-b7aceb974d09	t
f845eb74-10bd-49e0-83d4-d4340077610f	a01640cd-cfb1-4296-b1e5-54963fae1421	t
f845eb74-10bd-49e0-83d4-d4340077610f	df683540-f7ff-4b6d-b0f8-c302191f731a	t
f845eb74-10bd-49e0-83d4-d4340077610f	96a66a0f-486a-4108-b490-cecf14296114	t
f845eb74-10bd-49e0-83d4-d4340077610f	b5385238-de83-4af7-bb25-66a2bccbe0b4	t
f845eb74-10bd-49e0-83d4-d4340077610f	d159888b-072e-436a-8846-0a823c3fe817	f
f845eb74-10bd-49e0-83d4-d4340077610f	8372edd5-323b-4d5b-a2e0-1146295735f1	f
f845eb74-10bd-49e0-83d4-d4340077610f	48827262-da47-4104-a3bf-97bddd004952	f
f845eb74-10bd-49e0-83d4-d4340077610f	87371ba3-29fb-4928-a3bc-929cae9d4669	f
\.


--
-- Data for Name: client_scope_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_role_mapping (scope_id, role_id) FROM stdin;
48827262-da47-4104-a3bf-97bddd004952	fb349df9-d6a3-464f-9505-8217ab35bd3a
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
b3683f27-fb42-429c-bbce-14b3c3a83583	Trusted Hosts	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	trusted-hosts	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	anonymous
4c86a8bd-7f2b-4f13-9518-1ff45e13aef8	Consent Required	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	consent-required	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	anonymous
6b5b802e-7fc5-439f-b020-d6e509dc88ef	Full Scope Disabled	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	scope	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	anonymous
f25bee66-2aea-47b9-9ce2-4b68749482db	Max Clients Limit	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	max-clients	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	anonymous
b80de5f5-7231-4b53-a97e-456564d31c41	Allowed Protocol Mapper Types	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	anonymous
a5dfd039-0b7e-49a4-bfd7-f630f5c66002	Allowed Client Scopes	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	anonymous
2c542bdd-a47c-4591-b0ef-da1cc9239c0a	Allowed Protocol Mapper Types	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	authenticated
c909e509-f535-4e6b-99b2-3047f71e096f	Allowed Client Scopes	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	authenticated
882353f2-e338-4c76-bd81-445f02841c84	rsa-generated	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	rsa-generated	org.keycloak.keys.KeyProvider	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N
e8c237aa-75eb-4afc-987f-bb5b26f48f7a	rsa-enc-generated	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	rsa-enc-generated	org.keycloak.keys.KeyProvider	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N
fda59133-6b70-4c80-8697-3859b504c98e	hmac-generated-hs512	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	hmac-generated	org.keycloak.keys.KeyProvider	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N
97123407-6ec4-4be6-9f40-dfb55632a568	aes-generated	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	aes-generated	org.keycloak.keys.KeyProvider	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N
251e9c22-ae21-4866-830a-8a87a90de8a2	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	declarative-user-profile	org.keycloak.userprofile.UserProfileProvider	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N
\.


--
-- Data for Name: component_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component_config (id, component_id, name, value) FROM stdin;
11fa9424-3c20-4a65-b31a-6a7c2871a882	2c542bdd-a47c-4591-b0ef-da1cc9239c0a	allowed-protocol-mapper-types	saml-user-attribute-mapper
44b83ea8-6efd-45dd-af66-b5b34512352b	2c542bdd-a47c-4591-b0ef-da1cc9239c0a	allowed-protocol-mapper-types	saml-user-property-mapper
05f91aef-2942-482f-8c00-feffc62b65c4	2c542bdd-a47c-4591-b0ef-da1cc9239c0a	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
6d556aac-8eb2-4744-a525-0a8cf84da4a3	2c542bdd-a47c-4591-b0ef-da1cc9239c0a	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
f4025c3b-5818-45b9-ade2-213dcf4e2c00	2c542bdd-a47c-4591-b0ef-da1cc9239c0a	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
03f4a7c9-4bb2-4d6f-a6ca-bca09829c6f4	2c542bdd-a47c-4591-b0ef-da1cc9239c0a	allowed-protocol-mapper-types	saml-role-list-mapper
56749b89-8744-4ee8-93fe-ca226b28c535	2c542bdd-a47c-4591-b0ef-da1cc9239c0a	allowed-protocol-mapper-types	oidc-full-name-mapper
2a212c4d-8aa9-4b93-91d0-e1f5078fe3fe	2c542bdd-a47c-4591-b0ef-da1cc9239c0a	allowed-protocol-mapper-types	oidc-address-mapper
974c6cd3-66a1-4563-86d6-bade1b797d7a	b3683f27-fb42-429c-bbce-14b3c3a83583	host-sending-registration-request-must-match	true
a732403c-6b51-49bb-b8ae-d59a79bd76f8	b3683f27-fb42-429c-bbce-14b3c3a83583	client-uris-must-match	true
b76d865b-c96f-4978-b18d-c82aaf0cda40	b80de5f5-7231-4b53-a97e-456564d31c41	allowed-protocol-mapper-types	oidc-full-name-mapper
734cfc6f-49ec-4efc-b93b-32e71ccee481	b80de5f5-7231-4b53-a97e-456564d31c41	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
3297c1be-9b42-4a20-9e20-88d90e9d6dc6	b80de5f5-7231-4b53-a97e-456564d31c41	allowed-protocol-mapper-types	saml-user-attribute-mapper
3e96fe9c-3a79-4371-bda6-6c23bf8bf6e3	b80de5f5-7231-4b53-a97e-456564d31c41	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
d801d205-c2d1-4a8a-a288-5f0bf8bac857	b80de5f5-7231-4b53-a97e-456564d31c41	allowed-protocol-mapper-types	saml-role-list-mapper
d904dba7-98d5-4e20-8719-df0799c546b3	b80de5f5-7231-4b53-a97e-456564d31c41	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
658c316e-d5e6-420e-a49e-f6f1e04d1b0f	b80de5f5-7231-4b53-a97e-456564d31c41	allowed-protocol-mapper-types	oidc-address-mapper
978b42b3-e3d6-436f-983e-4913f1eab3b6	b80de5f5-7231-4b53-a97e-456564d31c41	allowed-protocol-mapper-types	saml-user-property-mapper
eb46eae0-b0b6-4e25-b5b3-332d190a9ef6	c909e509-f535-4e6b-99b2-3047f71e096f	allow-default-scopes	true
45129c5a-333d-4a18-88dc-a071bd52f1c6	a5dfd039-0b7e-49a4-bfd7-f630f5c66002	allow-default-scopes	true
a8d3c0cf-9954-432c-9e8b-639a19d56e3c	f25bee66-2aea-47b9-9ce2-4b68749482db	max-clients	200
37b35ec4-ec9c-4757-a024-523a12088961	97123407-6ec4-4be6-9f40-dfb55632a568	priority	100
5fe0e554-0abc-4278-8ebd-56c5ed4daa07	97123407-6ec4-4be6-9f40-dfb55632a568	secret	45GaeYVo2HVN4N4po1ZEbA
66674551-544f-49e9-b74b-003fc42a1365	97123407-6ec4-4be6-9f40-dfb55632a568	kid	ecc61377-25f9-45ab-a5b4-ffa66a084106
442f8a36-b9b2-4a95-8736-7d189a4f0c84	251e9c22-ae21-4866-830a-8a87a90de8a2	kc.user.profile.config	{"attributes":[{"name":"username","displayName":"${username}","validations":{"length":{"min":3,"max":255},"username-prohibited-characters":{},"up-username-not-idn-homograph":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"email","displayName":"${email}","validations":{"email":{},"length":{"max":255}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"firstName","displayName":"${firstName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false},{"name":"lastName","displayName":"${lastName}","validations":{"length":{"max":255},"person-name-prohibited-characters":{}},"permissions":{"view":["admin","user"],"edit":["admin","user"]},"multivalued":false}],"groups":[{"name":"user-metadata","displayHeader":"User metadata","displayDescription":"Attributes, which refer to user metadata"}]}
462cc040-7bdd-4f29-a8af-d1485e12be21	882353f2-e338-4c76-bd81-445f02841c84	keyUse	SIG
1a4ec46a-9d31-4d5d-be62-95f08d0a1d42	882353f2-e338-4c76-bd81-445f02841c84	certificate	MIICmzCCAYMCBgGh+UOzCTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTQwMDI1WhcNMzYxMTIwMTQwMjA1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDcLQ6+iXY/M86Y/g+6WHNVMU9W+A9HzL5TWsgMXSY1DhLB+uzTf8akUoM2H3EzMEjLBR5p+hrkqM09aQmzpxH879LS9KTTVfbvag/uPK3nsVWHmS3f+kAXr2VEG1KqPDfe/RoU8roiT/K3PrH66AwnrfFS7+4tOu0EjHfj4qr9JmYkjInqXSFTEPF/3pSE6/HWtCswiLqIWvojqqNOO0FpHA1AZ1DAyjiB/8WzGV3jtLzrgsWq3XASXLxksCPw4Wh6wtBwSUxsCnHgSCdvDD204ao+VRTSxIE/6wzCBM+CXU6VF+iC1vN2dSPPYb/D0BrHY4gAN7DIQNsYkNuVy/LHAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAIdTxv+kwUwQMjUdiSKZSwc3hAHEu/3rbn8TAWvxe8E7kOrPGW2Jo6qqUIhK69J9THl7c7OhPmTWkin4Q7mFYd8gfdD0QZj4nXWUhcVwJOacUwbHbioSaPc1SjABSdaQeqmsuBKYBsaG9vNRde8zT5L3Q3yNOeBZTDzvJZ1MDdVg4HHZD9RXn+HnTAIPxgZxyQUx7gaTHNg9xl/cOvx0LmYPtyiHltSbVPVofrrJdzgihojqqmV8vQkPcd9+bHqZ1W04Xk2jTH11XbIf10Mx1izGTNe/WyuozEmwv1c9zbTPsKkR8gQs3HPqz5jKhdFRbYD5+VTgqUEYM7eQK2VBn4s=
ef69f56a-7452-4095-9235-ee36078a2de8	882353f2-e338-4c76-bd81-445f02841c84	priority	100
17f50e67-6b45-4820-8fe9-c5582453350a	882353f2-e338-4c76-bd81-445f02841c84	privateKey	MIIEpAIBAAKCAQEA3C0Ovol2PzPOmP4PulhzVTFPVvgPR8y+U1rIDF0mNQ4Swfrs03/GpFKDNh9xMzBIywUeafoa5KjNPWkJs6cR/O/S0vSk01X272oP7jyt57FVh5kt3/pAF69lRBtSqjw33v0aFPK6Ik/ytz6x+ugMJ63xUu/uLTrtBIx34+Kq/SZmJIyJ6l0hUxDxf96UhOvx1rQrMIi6iFr6I6qjTjtBaRwNQGdQwMo4gf/Fsxld47S864LFqt1wEly8ZLAj8OFoesLQcElMbApx4Egnbww9tOGqPlUU0sSBP+sMwgTPgl1OlRfogtbzdnUjz2G/w9Aax2OIADewyEDbGJDblcvyxwIDAQABAoIBAAH/8FtHrJ/YxIyepUu+sbz2FHmKFs5C2Jwno7wy9i8EiYNB24hRAhra69Ixf4E8m24VwRYavQjyWuEefKnGw85HQFOauDv2simI2aEj1nz7iBsYh5JoGUAHqwM3QeeBBi4q6KuyhkYxH4WG/WqdBa4crxc3qalbRoprva3YO1aADpRAhyjGHsF6OUx4IP+m8PXChe8G807vsD4oPv+JdZohGXEKm010DoO1r47RTU9XzMj0bkqZXASUkQLNOJahC0bjXO1mNkm637gT1bP9myM514bNMOKmDxtxKMUrGlbNF6n8YFxkRNorDO5v5GF1FIClTo015mV2Soud+q5cpPECgYEA++H1j1QCqLySaRiT6p4SNmeK/ffnnzgEevsJw9G/pyzYIesJDUWX5MGdHobnmSy4Ed5wZqGwF2zeBxKN5WYEAvSG7pWENvSMz/jgu8/2ZtrwrZTBd99BRqY5vgyekwOhcotm9QZtzLo9neC69/Y3jTQmL8MbKttgQm3ZVl8b2LcCgYEA38ZqynRSyeFA6cba1ISxNQmFcadAuBeYxzlmkF5OugA3VXlf5vHp+8N5pXCairanK97d+PZv4WzuZov9T4G1yY08ppyhTS5XXdcqLedFdNVL6T9PNhaysR/caUgytlM1tn0C6z+1awGql4P69fUpyYBPX2TGw+YnDc7rwEj7BnECgYEAq/S91KSQ0Cs0dOUfjitt2ZBkli9ZBByVCnQ5XWLjSTjXMIipfFMHeFcpcX69u5eI7kICUD6P3d4n0YI8NuCnWnEfcN/IDFB1lUGeAvndiKhtaMNGNRTIFnhCsVkiJNF0taMvnZVO/lYi3JZgbgm8MPzqGO9Eq8Rqec9OcaWqeA8CgYAZ2d8uYj/KKKaKGznegTHDkcUDuzGj0r4Ijd4GYY6wuCOsUSg+EsZYGl3sOdTwn2cyjz2PbFDCdwYXfKaXz8FDdniCOuf7dZYMNjYeNXB1rcpmOLUa54ZfJfIdi4SoQXacDVcP/D0mDnw5orqUPW1FZPhGaer4aJcsZjIf9Y5iUQKBgQDV5iAnP03YODmNt/J7DWO7e1xwm3CzGGv4OtytoJ9vfqEUJuz/BuHwn4euLnKfPB0ciF6o5WxoWxB/o+/4j6UliktDdTdAFCsK8fwz/pZrtrXxZ3Yjw8kesyJ1jl/IQ55hs2v46mqgJQfwxKkjEecNCGXTjLJoQgOEfe9DCRY5hQ==
0d57416b-26c5-4f28-bbaa-fbd128bc5863	e8c237aa-75eb-4afc-987f-bb5b26f48f7a	privateKey	MIIEpQIBAAKCAQEAi4crerZU1Tdc9zoVciZGSMiEPMcUe9cgo6pzPZ2w54XM2n+8QdD8qGfc4lc41Oui/NSREMYc8URfYwJQMEH2iZuvuxjAHms/nRi1aWEjKbWmnjDl9gZQjuKwrU/NNwGEiZTIhvZiJ1RWtrPc0124boxSvmYzWL3VgsMpDoTlTWQvk/TY5B7rooyKcgOzg+1WCK3DHil2ymU+5koPTMEaIH0yVNevP97nficWnv6a/DGQx5ZGKtRsltUIHEGfjW5Ynr/90Fy8Vw17sZj0zZ5g2rBJl+216ulmVFKApUxD9EVLvRVUwoYFULZYGjYb/Umo3TnKme8p7orQLkEzHsjsRQIDAQABAoIBAAHeE3MR2VfTOl96u7UVQGU9UyZxxFtApAiyFtcbyGAzlmwplS5NAEdhaypCYESFSjStGatKTjKH0j5ZK76W8ML4aPqNmGtaecr9/NZGEmTpWqtiXH7q/bgJM7PWI26ENYRr5TUykK9rExALSeja/RrJrlqAXq6Q4o3cqSzZvYHy0MUS10twTy5V4RdtB5/TADNgBtmkL64z1bjMfD2uTGB4PWKi8A+fSB/2d6SpxFl8zVHfDb6FLLo72zZIFry/lMZO+VJKecPePdjgwrZpPqq1zY2KCNPqmXSKAayLixuwiP4jJ7RYduvPmxAZ5kr9GAuCapq856nsTv/WYbBEG78CgYEAwwpLpknMqCkgmQOvhXfybZXfAegFv8zjKdOPY7Mxrz5sKMZZtRqUKhS4gXLjm2CT9xwibDm5u9TFknG1zxtPv0fUHOxue16nedWv7UEJXPfFZ+bEyleAF/aSHMHOTEtMIfboWAqTuQB8d5XUNDtB/bAmGr5enUztUhE4Igux+K8CgYEAtyMwjoCPRg8Gcx4I9yxWvF3sNt/vq/srOxJgejqZwuT/6MJ+KaageKijkirFC5jAC8fY8XZ0Q66UULUDd3q7wLkB4AjopMePe/Z8VoqZqXmeGOXDsAEefAAH1LjFIkAoY7RUbtTKSR6zhHnKIE/aUzPAhoQaxLdqJl7I5qouP0sCgYEAg6+63h6r8Mo7+TQ02T/gTj9HoAjhgNu8cOwnv2Ao5rKV4n3x6cZ1TWhKHxTMOoddwBWd5EahcgG6GCNwZtKA6Jx9yb2U5vVEzI0LyHwF72BXR8zXB+tGUGepxYLRYE/iqngD7hXOIbYDU9a0vUNZTgkV4S6xwTFEdwmrRclxs38CgYEAsX7bquGS+xXI7H2pttY0YnCtZin4Qrk2lxQiiZSOPkRwewk1+exTD15y2lG1lJ3BVCmna6+g05A6k1Y9O+mqWwl0dcxsnngD6uNkcwP2FjmXLw5RcR5Ei24EKPnDpoSEIM5AHwMB44hr+POJIXQDaCx6ZmVXBF239eRb1qQOGq0CgYEAvrCCeR3FXkd0SBoKVbCPdiZ7lE6944k+TdeWE+okCewETQJ6eaHS8Xgr6SjDsd0X0jOVelmQUKpsNBIlIdnnmwGlkLlk4QOIARSwUeU9mEDOPhYR/PvXixbRmhgvaijSPeu5klnYgJqblRYJDhGXb2EkPkswVos70h5ScIQT2n4=
c43f4aac-ece9-409e-a54f-4ab085650ce9	e8c237aa-75eb-4afc-987f-bb5b26f48f7a	keyUse	ENC
4bb1e642-dab6-4347-b891-9a9ea09de534	e8c237aa-75eb-4afc-987f-bb5b26f48f7a	certificate	MIICmzCCAYMCBgGh+UO0fDANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTQwMDI2WhcNMzYxMTIwMTQwMjA2WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCLhyt6tlTVN1z3OhVyJkZIyIQ8xxR71yCjqnM9nbDnhczaf7xB0PyoZ9ziVzjU66L81JEQxhzxRF9jAlAwQfaJm6+7GMAeaz+dGLVpYSMptaaeMOX2BlCO4rCtT803AYSJlMiG9mInVFa2s9zTXbhujFK+ZjNYvdWCwykOhOVNZC+T9NjkHuuijIpyA7OD7VYIrcMeKXbKZT7mSg9MwRogfTJU168/3ud+Jxae/pr8MZDHlkYq1GyW1QgcQZ+Nbliev/3QXLxXDXuxmPTNnmDasEmX7bXq6WZUUoClTEP0RUu9FVTChgVQtlgaNhv9SajdOcqZ7ynuitAuQTMeyOxFAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAID1kCyYgS1wygiw10wRfsIh+17sg292xECFj4Te/Ug8knOLQND77+hjD8npzHA7wpoo28mBbGSJbjrChU6z8wB5GJYc8LiP5+pXY341RXaaBJKj869ouEEI8wd+8btgEN5madTR7L2kIMgFaHb7mLaqjO3mi6RfB8H1jeXmuXYDnQyxN+RbyTt+hKRWfIAWIj31r/WADLGnFYw/46DcynOzuT4ENZ6lPpruHxMxDX6qAaGT4yttTYl4d0cGfekowVFu2Ae/QF0OAhrhZ01/zwb70SbEEo2GvllTLxNMVsK7vYj+vubb9yiTueGDmI5wsN7IHgLALAA1v6l9KStZcFo=
202c9ace-1051-4f56-9871-2f49155012e4	e8c237aa-75eb-4afc-987f-bb5b26f48f7a	priority	100
8f29850e-fccb-49b8-be2c-f2d7bfcad076	e8c237aa-75eb-4afc-987f-bb5b26f48f7a	algorithm	RSA-OAEP
0b44f2c4-4598-4e15-9658-cb74d1825ea1	fda59133-6b70-4c80-8697-3859b504c98e	algorithm	HS512
bd0c1b65-97d9-490f-a0c0-c654264b4f6f	fda59133-6b70-4c80-8697-3859b504c98e	priority	100
ec33a567-8a58-4df3-a677-3f05faa10461	fda59133-6b70-4c80-8697-3859b504c98e	secret	hz2HzUX3S781kQdYRdYEEKOTCoSZJokVMUBaRvvkYtHjv4uKArV8PvqJ8gSNVGWJ8YH3Z5SbPML31_pDqB_MLwD3eKkvx-F-3FqOKFTLk9TcF7vDQtFrHW7J0F5ZxnfEiu_lhFwEFuR2eVQp_HKcy5TRWjGkNbQxyCcNtAg4E3U
7f8194ac-44f5-4a8d-b9b2-e2b1ecc1666d	fda59133-6b70-4c80-8697-3859b504c98e	kid	04a7e4ec-aa6a-4cc1-ab60-00f98d54c5b4
\.


--
-- Data for Name: composite_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.composite_role (composite, child_role) FROM stdin;
4d4b0c07-5d8e-4272-a198-c54a00cc5620	58e18ff7-ce4d-4f55-85bb-e68f678249eb
4d4b0c07-5d8e-4272-a198-c54a00cc5620	5d3e4661-0044-40c4-9ee3-7444aa0ae707
4d4b0c07-5d8e-4272-a198-c54a00cc5620	94faff2e-37ce-493f-a1d2-b8c49c9de4f6
4d4b0c07-5d8e-4272-a198-c54a00cc5620	5092ed1b-dbd0-4b48-b6d4-3fc930c8fe62
4d4b0c07-5d8e-4272-a198-c54a00cc5620	047d5374-22e6-4d0f-acfd-79a5fc7c3ba0
4d4b0c07-5d8e-4272-a198-c54a00cc5620	e26a3d0f-31ef-412e-9963-729e2e62169c
4d4b0c07-5d8e-4272-a198-c54a00cc5620	ff487553-8c9f-408c-960d-5556bbe92fa5
4d4b0c07-5d8e-4272-a198-c54a00cc5620	e88fedf6-4fce-477f-928a-eb1791812140
4d4b0c07-5d8e-4272-a198-c54a00cc5620	462a6207-78d1-43ec-9757-b954d2c9d1c1
4d4b0c07-5d8e-4272-a198-c54a00cc5620	d8861bd7-928b-442a-8e26-311002dd9523
4d4b0c07-5d8e-4272-a198-c54a00cc5620	1cf9f4f7-f62b-4f63-b9f4-852504a1b03b
4d4b0c07-5d8e-4272-a198-c54a00cc5620	7746e1ae-2d7d-4d13-a43d-6a856b8d99dc
4d4b0c07-5d8e-4272-a198-c54a00cc5620	49bc947a-8df0-4bd5-8fb0-04df4916d2b9
4d4b0c07-5d8e-4272-a198-c54a00cc5620	0d25a827-b7ff-4708-91f4-7636da3d6409
4d4b0c07-5d8e-4272-a198-c54a00cc5620	91358393-c433-4fec-ae82-29ed2a44ffc2
4d4b0c07-5d8e-4272-a198-c54a00cc5620	294ea2ac-ea08-47ef-bb9d-9dcb6984b67b
4d4b0c07-5d8e-4272-a198-c54a00cc5620	c6074252-c0d8-4dbf-96df-3dcd90f5beb7
4d4b0c07-5d8e-4272-a198-c54a00cc5620	9355337e-eee9-4dd8-81d5-6cb21c94b48f
047d5374-22e6-4d0f-acfd-79a5fc7c3ba0	294ea2ac-ea08-47ef-bb9d-9dcb6984b67b
5092ed1b-dbd0-4b48-b6d4-3fc930c8fe62	9355337e-eee9-4dd8-81d5-6cb21c94b48f
5092ed1b-dbd0-4b48-b6d4-3fc930c8fe62	91358393-c433-4fec-ae82-29ed2a44ffc2
8295db40-3e02-4f9a-b294-df9f849fa8c1	32f61d91-443d-4d54-b765-883627cc0ddc
8295db40-3e02-4f9a-b294-df9f849fa8c1	a66451c4-5187-48d7-ab1a-8322c90b505c
a66451c4-5187-48d7-ab1a-8322c90b505c	2f83c2d5-df62-4765-974c-7976af8ee5f9
5cd6f0c3-c07a-4dbb-baa9-0719dbed2a71	222eecd5-bfea-4619-9b35-fb2b6820a848
4d4b0c07-5d8e-4272-a198-c54a00cc5620	1ce106aa-75fd-41c8-81fb-630424e27a9f
8295db40-3e02-4f9a-b294-df9f849fa8c1	fb349df9-d6a3-464f-9505-8217ab35bd3a
8295db40-3e02-4f9a-b294-df9f849fa8c1	c35c2d66-e638-4bb4-94af-7cb0d5216543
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
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/jpa-changelog-1.0.0.Final.xml	2026-11-20 14:02:02.352454	1	EXECUTED	9:6f1016664e21e16d26517a4418f5e3df	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.25.1	\N	\N	5183321899
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/db2-jpa-changelog-1.0.0.Final.xml	2026-11-20 14:02:02.364711	2	MARK_RAN	9:828775b1596a07d1200ba1d49e5e3941	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.25.1	\N	\N	5183321899
1.1.0.Beta1	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Beta1.xml	2026-11-20 14:02:02.43318	3	EXECUTED	9:5f090e44a7d595883c1fb61f4b41fd38	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...		\N	4.25.1	\N	\N	5183321899
1.1.0.Final	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Final.xml	2026-11-20 14:02:02.439428	4	EXECUTED	9:c07e577387a3d2c04d1adc9aaad8730e	renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY		\N	4.25.1	\N	\N	5183321899
1.2.0.Beta1	psilva@redhat.com	META-INF/jpa-changelog-1.2.0.Beta1.xml	2026-11-20 14:02:02.545654	5	EXECUTED	9:b68ce996c655922dbcd2fe6b6ae72686	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.25.1	\N	\N	5183321899
1.2.0.Beta1	psilva@redhat.com	META-INF/db2-jpa-changelog-1.2.0.Beta1.xml	2026-11-20 14:02:02.549272	6	MARK_RAN	9:543b5c9989f024fe35c6f6c5a97de88e	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.25.1	\N	\N	5183321899
1.2.0.RC1	bburke@redhat.com	META-INF/jpa-changelog-1.2.0.CR1.xml	2026-11-20 14:02:02.676146	7	EXECUTED	9:765afebbe21cf5bbca048e632df38336	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.25.1	\N	\N	5183321899
1.2.0.RC1	bburke@redhat.com	META-INF/db2-jpa-changelog-1.2.0.CR1.xml	2026-11-20 14:02:02.681401	8	MARK_RAN	9:db4a145ba11a6fdaefb397f6dbf829a1	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.25.1	\N	\N	5183321899
1.2.0.Final	keycloak	META-INF/jpa-changelog-1.2.0.Final.xml	2026-11-20 14:02:02.691946	9	EXECUTED	9:9d05c7be10cdb873f8bcb41bc3a8ab23	update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT		\N	4.25.1	\N	\N	5183321899
1.3.0	bburke@redhat.com	META-INF/jpa-changelog-1.3.0.xml	2026-11-20 14:02:02.803921	10	EXECUTED	9:18593702353128d53111f9b1ff0b82b8	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...		\N	4.25.1	\N	\N	5183321899
1.4.0	bburke@redhat.com	META-INF/jpa-changelog-1.4.0.xml	2026-11-20 14:02:02.865403	11	EXECUTED	9:6122efe5f090e41a85c0f1c9e52cbb62	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.25.1	\N	\N	5183321899
1.4.0	bburke@redhat.com	META-INF/db2-jpa-changelog-1.4.0.xml	2026-11-20 14:02:02.873944	12	MARK_RAN	9:e1ff28bf7568451453f844c5d54bb0b5	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.25.1	\N	\N	5183321899
1.5.0	bburke@redhat.com	META-INF/jpa-changelog-1.5.0.xml	2026-11-20 14:02:02.891685	13	EXECUTED	9:7af32cd8957fbc069f796b61217483fd	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.25.1	\N	\N	5183321899
1.6.1_from15	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:02:02.906053	14	EXECUTED	9:6005e15e84714cd83226bf7879f54190	addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...		\N	4.25.1	\N	\N	5183321899
1.6.1_from16-pre	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:02:02.913698	15	MARK_RAN	9:bf656f5a2b055d07f314431cae76f06c	delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183321899
1.6.1_from16	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:02:02.918231	16	MARK_RAN	9:f8dadc9284440469dcf71e25ca6ab99b	dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...		\N	4.25.1	\N	\N	5183321899
1.6.1	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:02:02.923981	17	EXECUTED	9:d41d8cd98f00b204e9800998ecf8427e	empty		\N	4.25.1	\N	\N	5183321899
1.7.0	bburke@redhat.com	META-INF/jpa-changelog-1.7.0.xml	2026-11-20 14:02:02.956034	18	EXECUTED	9:3368ff0be4c2855ee2dd9ca813b38d8e	createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...		\N	4.25.1	\N	\N	5183321899
1.8.0	mposolda@redhat.com	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 14:02:02.986496	19	EXECUTED	9:8ac2fb5dd030b24c0570a763ed75ed20	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.25.1	\N	\N	5183321899
1.8.0-2	keycloak	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 14:02:02.990322	20	EXECUTED	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.25.1	\N	\N	5183321899
1.8.0	mposolda@redhat.com	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 14:02:02.99262	21	MARK_RAN	9:831e82914316dc8a57dc09d755f23c51	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.25.1	\N	\N	5183321899
1.8.0-2	keycloak	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 14:02:02.995401	22	MARK_RAN	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.25.1	\N	\N	5183321899
1.9.0	mposolda@redhat.com	META-INF/jpa-changelog-1.9.0.xml	2026-11-20 14:02:03.027189	23	EXECUTED	9:bc3d0f9e823a69dc21e23e94c7a94bb1	update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...		\N	4.25.1	\N	\N	5183321899
1.9.1	keycloak	META-INF/jpa-changelog-1.9.1.xml	2026-11-20 14:02:03.035966	24	EXECUTED	9:c9999da42f543575ab790e76439a2679	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.25.1	\N	\N	5183321899
1.9.1	keycloak	META-INF/db2-jpa-changelog-1.9.1.xml	2026-11-20 14:02:03.038038	25	MARK_RAN	9:0d6c65c6f58732d81569e77b10ba301d	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.25.1	\N	\N	5183321899
1.9.2	keycloak	META-INF/jpa-changelog-1.9.2.xml	2026-11-20 14:02:03.056302	26	EXECUTED	9:fc576660fc016ae53d2d4778d84d86d0	createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...		\N	4.25.1	\N	\N	5183321899
authz-2.0.0	psilva@redhat.com	META-INF/jpa-changelog-authz-2.0.0.xml	2026-11-20 14:02:03.098502	27	EXECUTED	9:43ed6b0da89ff77206289e87eaa9c024	createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...		\N	4.25.1	\N	\N	5183321899
authz-2.5.1	psilva@redhat.com	META-INF/jpa-changelog-authz-2.5.1.xml	2026-11-20 14:02:03.101731	28	EXECUTED	9:44bae577f551b3738740281eceb4ea70	update tableName=RESOURCE_SERVER_POLICY		\N	4.25.1	\N	\N	5183321899
2.1.0-KEYCLOAK-5461	bburke@redhat.com	META-INF/jpa-changelog-2.1.0.xml	2026-11-20 14:02:03.126904	29	EXECUTED	9:bd88e1f833df0420b01e114533aee5e8	createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...		\N	4.25.1	\N	\N	5183321899
2.2.0	bburke@redhat.com	META-INF/jpa-changelog-2.2.0.xml	2026-11-20 14:02:03.136882	30	EXECUTED	9:a7022af5267f019d020edfe316ef4371	addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...		\N	4.25.1	\N	\N	5183321899
2.3.0	bburke@redhat.com	META-INF/jpa-changelog-2.3.0.xml	2026-11-20 14:02:03.156413	31	EXECUTED	9:fc155c394040654d6a79227e56f5e25a	createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...		\N	4.25.1	\N	\N	5183321899
2.4.0	bburke@redhat.com	META-INF/jpa-changelog-2.4.0.xml	2026-11-20 14:02:03.16216	32	EXECUTED	9:eac4ffb2a14795e5dc7b426063e54d88	customChange		\N	4.25.1	\N	\N	5183321899
2.5.0	bburke@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:02:03.170261	33	EXECUTED	9:54937c05672568c4c64fc9524c1e9462	customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183321899
2.5.0-unicode-oracle	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:02:03.172022	34	MARK_RAN	9:3a32bace77c84d7678d035a7f5a8084e	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.25.1	\N	\N	5183321899
2.5.0-unicode-other-dbs	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:02:03.199685	35	EXECUTED	9:33d72168746f81f98ae3a1e8e0ca3554	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.25.1	\N	\N	5183321899
2.5.0-duplicate-email-support	slawomir@dabek.name	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:02:03.206945	36	EXECUTED	9:61b6d3d7a4c0e0024b0c839da283da0c	addColumn tableName=REALM		\N	4.25.1	\N	\N	5183321899
2.5.0-unique-group-names	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:02:03.216149	37	EXECUTED	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.25.1	\N	\N	5183321899
2.5.1	bburke@redhat.com	META-INF/jpa-changelog-2.5.1.xml	2026-11-20 14:02:03.221742	38	EXECUTED	9:a2b870802540cb3faa72098db5388af3	addColumn tableName=FED_USER_CONSENT		\N	4.25.1	\N	\N	5183321899
3.0.0	bburke@redhat.com	META-INF/jpa-changelog-3.0.0.xml	2026-11-20 14:02:03.226591	39	EXECUTED	9:132a67499ba24bcc54fb5cbdcfe7e4c0	addColumn tableName=IDENTITY_PROVIDER		\N	4.25.1	\N	\N	5183321899
3.2.0-fix	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:02:03.22961	40	MARK_RAN	9:938f894c032f5430f2b0fafb1a243462	addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS		\N	4.25.1	\N	\N	5183321899
3.2.0-fix-with-keycloak-5416	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:02:03.232938	41	MARK_RAN	9:845c332ff1874dc5d35974b0babf3006	dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS		\N	4.25.1	\N	\N	5183321899
3.2.0-fix-offline-sessions	hmlnarik	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:02:03.242475	42	EXECUTED	9:fc86359c079781adc577c5a217e4d04c	customChange		\N	4.25.1	\N	\N	5183321899
3.2.0-fixed	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:02:03.307234	43	EXECUTED	9:59a64800e3c0d09b825f8a3b444fa8f4	addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...		\N	4.25.1	\N	\N	5183321899
3.3.0	keycloak	META-INF/jpa-changelog-3.3.0.xml	2026-11-20 14:02:03.31153	44	EXECUTED	9:d48d6da5c6ccf667807f633fe489ce88	addColumn tableName=USER_ENTITY		\N	4.25.1	\N	\N	5183321899
authz-3.4.0.CR1-resource-server-pk-change-part1	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:02:03.31903	45	EXECUTED	9:dde36f7973e80d71fceee683bc5d2951	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE		\N	4.25.1	\N	\N	5183321899
authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:02:03.327474	46	EXECUTED	9:b855e9b0a406b34fa323235a0cf4f640	customChange		\N	4.25.1	\N	\N	5183321899
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:02:03.330112	47	MARK_RAN	9:51abbacd7b416c50c4421a8cabf7927e	dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE		\N	4.25.1	\N	\N	5183321899
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:02:03.378713	48	EXECUTED	9:bdc99e567b3398bac83263d375aad143	addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...		\N	4.25.1	\N	\N	5183321899
authn-3.4.0.CR1-refresh-token-max-reuse	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:02:03.386237	49	EXECUTED	9:d198654156881c46bfba39abd7769e69	addColumn tableName=REALM		\N	4.25.1	\N	\N	5183321899
3.4.0	keycloak	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 14:02:03.411049	50	EXECUTED	9:cfdd8736332ccdd72c5256ccb42335db	addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...		\N	4.25.1	\N	\N	5183321899
3.4.0-KEYCLOAK-5230	hmlnarik@redhat.com	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 14:02:03.427889	51	EXECUTED	9:7c84de3d9bd84d7f077607c1a4dcb714	createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...		\N	4.25.1	\N	\N	5183321899
3.4.1	psilva@redhat.com	META-INF/jpa-changelog-3.4.1.xml	2026-11-20 14:02:03.432144	52	EXECUTED	9:5a6bb36cbefb6a9d6928452c0852af2d	modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
3.4.2	keycloak	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 14:02:03.436446	53	EXECUTED	9:8f23e334dbc59f82e0a328373ca6ced0	update tableName=REALM		\N	4.25.1	\N	\N	5183321899
3.4.2-KEYCLOAK-5172	mkanis@redhat.com	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 14:02:03.440571	54	EXECUTED	9:9156214268f09d970cdf0e1564d866af	update tableName=CLIENT		\N	4.25.1	\N	\N	5183321899
4.0.0-KEYCLOAK-6335	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:02:03.447148	55	EXECUTED	9:db806613b1ed154826c02610b7dbdf74	createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS		\N	4.25.1	\N	\N	5183321899
4.0.0-CLEANUP-UNUSED-TABLE	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:02:03.456084	56	EXECUTED	9:229a041fb72d5beac76bb94a5fa709de	dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING		\N	4.25.1	\N	\N	5183321899
4.0.0-KEYCLOAK-6228	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:02:03.496351	57	EXECUTED	9:079899dade9c1e683f26b2aa9ca6ff04	dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...		\N	4.25.1	\N	\N	5183321899
4.0.0-KEYCLOAK-5579-fixed	mposolda@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:02:03.588107	58	EXECUTED	9:139b79bcbbfe903bb1c2d2a4dbf001d9	dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...		\N	4.25.1	\N	\N	5183321899
authz-4.0.0.CR1	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.CR1.xml	2026-11-20 14:02:03.606909	59	EXECUTED	9:b55738ad889860c625ba2bf483495a04	createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...		\N	4.25.1	\N	\N	5183321899
authz-4.0.0.Beta3	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.Beta3.xml	2026-11-20 14:02:03.613661	60	EXECUTED	9:e0057eac39aa8fc8e09ac6cfa4ae15fe	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY		\N	4.25.1	\N	\N	5183321899
authz-4.2.0.Final	mhajas@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 14:02:03.628484	61	EXECUTED	9:42a33806f3a0443fe0e7feeec821326c	createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...		\N	4.25.1	\N	\N	5183321899
authz-4.2.0.Final-KEYCLOAK-9944	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 14:02:03.63488	62	EXECUTED	9:9968206fca46eecc1f51db9c024bfe56	addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS		\N	4.25.1	\N	\N	5183321899
4.2.0-KEYCLOAK-6313	wadahiro@gmail.com	META-INF/jpa-changelog-4.2.0.xml	2026-11-20 14:02:03.638699	63	EXECUTED	9:92143a6daea0a3f3b8f598c97ce55c3d	addColumn tableName=REQUIRED_ACTION_PROVIDER		\N	4.25.1	\N	\N	5183321899
4.3.0-KEYCLOAK-7984	wadahiro@gmail.com	META-INF/jpa-changelog-4.3.0.xml	2026-11-20 14:02:03.641789	64	EXECUTED	9:82bab26a27195d889fb0429003b18f40	update tableName=REQUIRED_ACTION_PROVIDER		\N	4.25.1	\N	\N	5183321899
4.6.0-KEYCLOAK-7950	psilva@redhat.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 14:02:03.643892	65	EXECUTED	9:e590c88ddc0b38b0ae4249bbfcb5abc3	update tableName=RESOURCE_SERVER_RESOURCE		\N	4.25.1	\N	\N	5183321899
4.6.0-KEYCLOAK-8377	keycloak	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 14:02:03.65499	66	EXECUTED	9:5c1f475536118dbdc38d5d7977950cc0	createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...		\N	4.25.1	\N	\N	5183321899
4.6.0-KEYCLOAK-8555	gideonray@gmail.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 14:02:03.659041	67	EXECUTED	9:e7c9f5f9c4d67ccbbcc215440c718a17	createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT		\N	4.25.1	\N	\N	5183321899
4.7.0-KEYCLOAK-1267	sguilhen@redhat.com	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 14:02:03.665177	68	EXECUTED	9:88e0bfdda924690d6f4e430c53447dd5	addColumn tableName=REALM		\N	4.25.1	\N	\N	5183321899
4.7.0-KEYCLOAK-7275	keycloak	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 14:02:03.678136	69	EXECUTED	9:f53177f137e1c46b6a88c59ec1cb5218	renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...		\N	4.25.1	\N	\N	5183321899
4.8.0-KEYCLOAK-8835	sguilhen@redhat.com	META-INF/jpa-changelog-4.8.0.xml	2026-11-20 14:02:03.686703	70	EXECUTED	9:a74d33da4dc42a37ec27121580d1459f	addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM		\N	4.25.1	\N	\N	5183321899
authz-7.0.0-KEYCLOAK-10443	psilva@redhat.com	META-INF/jpa-changelog-authz-7.0.0.xml	2026-11-20 14:02:03.695022	71	EXECUTED	9:fd4ade7b90c3b67fae0bfcfcb42dfb5f	addColumn tableName=RESOURCE_SERVER		\N	4.25.1	\N	\N	5183321899
8.0.0-adding-credential-columns	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:02:03.701514	72	EXECUTED	9:aa072ad090bbba210d8f18781b8cebf4	addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL		\N	4.25.1	\N	\N	5183321899
8.0.0-updating-credential-data-not-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:02:03.707373	73	EXECUTED	9:1ae6be29bab7c2aa376f6983b932be37	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.25.1	\N	\N	5183321899
8.0.0-updating-credential-data-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:02:03.709165	74	MARK_RAN	9:14706f286953fc9a25286dbd8fb30d97	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.25.1	\N	\N	5183321899
8.0.0-credential-cleanup-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:02:03.73134	75	EXECUTED	9:2b9cc12779be32c5b40e2e67711a218b	dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...		\N	4.25.1	\N	\N	5183321899
8.0.0-resource-tag-support	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:02:03.741052	76	EXECUTED	9:91fa186ce7a5af127a2d7a91ee083cc5	addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.25.1	\N	\N	5183321899
9.0.0-always-display-client	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:02:03.747452	77	EXECUTED	9:6335e5c94e83a2639ccd68dd24e2e5ad	addColumn tableName=CLIENT		\N	4.25.1	\N	\N	5183321899
9.0.0-drop-constraints-for-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:02:03.749421	78	MARK_RAN	9:6bdb5658951e028bfe16fa0a8228b530	dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...		\N	4.25.1	\N	\N	5183321899
9.0.0-increase-column-size-federated-fk	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:02:03.768996	79	EXECUTED	9:d5bc15a64117ccad481ce8792d4c608f	modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...		\N	4.25.1	\N	\N	5183321899
9.0.0-recreate-constraints-after-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:02:03.771374	80	MARK_RAN	9:077cba51999515f4d3e7ad5619ab592c	addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...		\N	4.25.1	\N	\N	5183321899
9.0.1-add-index-to-client.client_id	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:02:03.775525	81	EXECUTED	9:be969f08a163bf47c6b9e9ead8ac2afb	createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT		\N	4.25.1	\N	\N	5183321899
9.0.1-KEYCLOAK-12579-drop-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:02:03.776472	82	MARK_RAN	9:6d3bb4408ba5a72f39bd8a0b301ec6e3	dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.25.1	\N	\N	5183321899
9.0.1-KEYCLOAK-12579-add-not-null-constraint	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:02:03.78116	83	EXECUTED	9:966bda61e46bebf3cc39518fbed52fa7	addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP		\N	4.25.1	\N	\N	5183321899
9.0.1-KEYCLOAK-12579-recreate-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:02:03.782923	84	MARK_RAN	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.25.1	\N	\N	5183321899
9.0.1-add-index-to-events	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:02:03.787757	85	EXECUTED	9:7d93d602352a30c0c317e6a609b56599	createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY		\N	4.25.1	\N	\N	5183321899
map-remove-ri	keycloak	META-INF/jpa-changelog-11.0.0.xml	2026-11-20 14:02:03.796208	86	EXECUTED	9:71c5969e6cdd8d7b6f47cebc86d37627	dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9		\N	4.25.1	\N	\N	5183321899
map-remove-ri	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 14:02:03.805573	87	EXECUTED	9:a9ba7d47f065f041b7da856a81762021	dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...		\N	4.25.1	\N	\N	5183321899
12.1.0-add-realm-localization-table	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 14:02:03.810315	88	EXECUTED	9:fffabce2bc01e1a8f5110d5278500065	createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS		\N	4.25.1	\N	\N	5183321899
default-roles	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:02:03.816912	89	EXECUTED	9:fa8a5b5445e3857f4b010bafb5009957	addColumn tableName=REALM; customChange		\N	4.25.1	\N	\N	5183321899
default-roles-cleanup	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:02:03.823716	90	EXECUTED	9:67ac3241df9a8582d591c5ed87125f39	dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES		\N	4.25.1	\N	\N	5183321899
13.0.0-KEYCLOAK-16844	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:02:03.828072	91	EXECUTED	9:ad1194d66c937e3ffc82386c050ba089	createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183321899
map-remove-ri-13.0.0	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:02:03.837376	92	EXECUTED	9:d9be619d94af5a2f5d07b9f003543b91	dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...		\N	4.25.1	\N	\N	5183321899
13.0.0-KEYCLOAK-17992-drop-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:02:03.839064	93	MARK_RAN	9:544d201116a0fcc5a5da0925fbbc3bde	dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT		\N	4.25.1	\N	\N	5183321899
13.0.0-increase-column-size-federated	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:02:03.846204	94	EXECUTED	9:43c0c1055b6761b4b3e89de76d612ccf	modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT		\N	4.25.1	\N	\N	5183321899
13.0.0-KEYCLOAK-17992-recreate-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:02:03.848231	95	MARK_RAN	9:8bd711fd0330f4fe980494ca43ab1139	addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...		\N	4.25.1	\N	\N	5183321899
json-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:02:03.855304	96	EXECUTED	9:e07d2bc0970c348bb06fb63b1f82ddbf	addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE		\N	4.25.1	\N	\N	5183321899
14.0.0-KEYCLOAK-11019	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:02:03.861758	97	EXECUTED	9:24fb8611e97f29989bea412aa38d12b7	createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183321899
14.0.0-KEYCLOAK-18286	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:02:03.863151	98	MARK_RAN	9:259f89014ce2506ee84740cbf7163aa7	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
14.0.0-KEYCLOAK-18286-revert	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:02:03.872956	99	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
14.0.0-KEYCLOAK-18286-supported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:02:03.878942	100	EXECUTED	9:60ca84a0f8c94ec8c3504a5a3bc88ee8	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
14.0.0-KEYCLOAK-18286-unsupported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:02:03.880826	101	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
KEYCLOAK-17267-add-index-to-user-attributes	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:02:03.885252	102	EXECUTED	9:0b305d8d1277f3a89a0a53a659ad274c	createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE		\N	4.25.1	\N	\N	5183321899
KEYCLOAK-18146-add-saml-art-binding-identifier	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:02:03.891054	103	EXECUTED	9:2c374ad2cdfe20e2905a84c8fac48460	customChange		\N	4.25.1	\N	\N	5183321899
15.0.0-KEYCLOAK-18467	keycloak	META-INF/jpa-changelog-15.0.0.xml	2026-11-20 14:02:03.901292	104	EXECUTED	9:47a760639ac597360a8219f5b768b4de	addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...		\N	4.25.1	\N	\N	5183321899
17.0.0-9562	keycloak	META-INF/jpa-changelog-17.0.0.xml	2026-11-20 14:02:03.904677	105	EXECUTED	9:a6272f0576727dd8cad2522335f5d99e	createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY		\N	4.25.1	\N	\N	5183321899
18.0.0-10625-IDX_ADMIN_EVENT_TIME	keycloak	META-INF/jpa-changelog-18.0.0.xml	2026-11-20 14:02:03.907805	106	EXECUTED	9:015479dbd691d9cc8669282f4828c41d	createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY		\N	4.25.1	\N	\N	5183321899
18.0.15-30992-index-consent	keycloak	META-INF/jpa-changelog-18.0.15.xml	2026-11-20 14:02:03.918004	107	EXECUTED	9:80071ede7a05604b1f4906f3bf3b00f0	createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE		\N	4.25.1	\N	\N	5183321899
19.0.0-10135	keycloak	META-INF/jpa-changelog-19.0.0.xml	2026-11-20 14:02:03.925191	108	EXECUTED	9:9518e495fdd22f78ad6425cc30630221	customChange		\N	4.25.1	\N	\N	5183321899
20.0.0-12964-supported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 14:02:03.929799	109	EXECUTED	9:e5f243877199fd96bcc842f27a1656ac	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.25.1	\N	\N	5183321899
20.0.0-12964-unsupported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 14:02:03.931779	110	MARK_RAN	9:1a6fcaa85e20bdeae0a9ce49b41946a5	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.25.1	\N	\N	5183321899
client-attributes-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 14:02:03.940787	111	EXECUTED	9:3f332e13e90739ed0c35b0b25b7822ca	addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
21.0.2-17277	keycloak	META-INF/jpa-changelog-21.0.2.xml	2026-11-20 14:02:03.94786	112	EXECUTED	9:7ee1f7a3fb8f5588f171fb9a6ab623c0	customChange		\N	4.25.1	\N	\N	5183321899
21.1.0-19404	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 14:02:03.966878	113	EXECUTED	9:3d7e830b52f33676b9d64f7f2b2ea634	modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER		\N	4.25.1	\N	\N	5183321899
21.1.0-19404-2	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 14:02:03.970863	114	MARK_RAN	9:627d032e3ef2c06c0e1f73d2ae25c26c	addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...		\N	4.25.1	\N	\N	5183321899
22.0.0-17484-updated	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 14:02:03.976777	115	EXECUTED	9:90af0bfd30cafc17b9f4d6eccd92b8b3	customChange		\N	4.25.1	\N	\N	5183321899
22.0.5-24031	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 14:02:03.978776	116	MARK_RAN	9:a60d2d7b315ec2d3eba9e2f145f9df28	customChange		\N	4.25.1	\N	\N	5183321899
23.0.0-12062	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 14:02:03.983606	117	EXECUTED	9:2168fbe728fec46ae9baf15bf80927b8	addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG		\N	4.25.1	\N	\N	5183321899
23.0.0-17258	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 14:02:03.990409	118	EXECUTED	9:36506d679a83bbfda85a27ea1864dca8	addColumn tableName=EVENT_ENTITY		\N	4.25.1	\N	\N	5183321899
24.0.0-9758	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 14:02:04.001078	119	EXECUTED	9:502c557a5189f600f0f445a9b49ebbce	addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...		\N	4.25.1	\N	\N	5183321899
24.0.0-9758-2	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 14:02:04.008761	120	EXECUTED	9:bf0fdee10afdf597a987adbf291db7b2	customChange		\N	4.25.1	\N	\N	5183321899
24.0.0-26618-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 14:02:04.016461	121	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
24.0.0-26618-reindex	keycloak	META-INF/jpa-changelog-24.0.0.xml	2026-11-20 14:02:04.020414	122	EXECUTED	9:08707c0f0db1cef6b352db03a60edc7f	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
24.0.2-27228	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 14:02:04.027812	123	EXECUTED	9:eaee11f6b8aa25d2cc6a84fb86fc6238	customChange		\N	4.25.1	\N	\N	5183321899
24.0.2-27967-drop-index-if-present	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 14:02:04.030597	124	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
24.0.2-27967-reindex	keycloak	META-INF/jpa-changelog-24.0.2.xml	2026-11-20 14:02:04.032366	125	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.25.1	\N	\N	5183321899
25.0.0-28265-tables	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 14:02:04.036656	126	EXECUTED	9:deda2df035df23388af95bbd36c17cef	addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION		\N	4.25.1	\N	\N	5183321899
25.0.0-28265-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 14:02:04.040659	127	EXECUTED	9:3e96709818458ae49f3c679ae58d263a	createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183321899
25.0.0-28265-index-cleanup	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 14:02:04.045117	128	EXECUTED	9:8c0cfa341a0474385b324f5c4b2dfcc1	dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION; dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION; dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION; dropIndex ...		\N	4.25.1	\N	\N	5183321899
25.0.0-28265-index-2-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 14:02:04.048143	129	MARK_RAN	9:b7ef76036d3126bb83c2423bf4d449d6	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183321899
25.0.0-28265-index-2-not-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 14:02:04.053237	130	EXECUTED	9:23396cf51ab8bc1ae6f0cac7f9f6fcf7	createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION		\N	4.25.1	\N	\N	5183321899
25.0.0-org	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 14:02:04.062329	131	EXECUTED	9:5c859965c2c9b9c72136c360649af157	createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN		\N	4.25.1	\N	\N	5183321899
unique-consentuser	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 14:02:04.071378	132	EXECUTED	9:5857626a2ea8767e9a6c66bf3a2cb32f	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.25.1	\N	\N	5183321899
unique-consentuser-mysql	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 14:02:04.078865	133	MARK_RAN	9:b79478aad5adaa1bc428e31563f55e8e	customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...		\N	4.25.1	\N	\N	5183321899
25.0.0-28861-index-creation	keycloak	META-INF/jpa-changelog-25.0.0.xml	2026-11-20 14:02:04.08576	134	EXECUTED	9:b9acb58ac958d9ada0fe12a5d4794ab1	createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET		\N	4.25.1	\N	\N	5183321899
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
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	48827262-da47-4104-a3bf-97bddd004952	f
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	24b69943-010b-4d5f-89da-b80846aa6d16	t
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	3a67cfce-9f5b-414c-b856-b7aceb974d09	t
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	a01640cd-cfb1-4296-b1e5-54963fae1421	t
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	8372edd5-323b-4d5b-a2e0-1146295735f1	f
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	d159888b-072e-436a-8846-0a823c3fe817	f
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	df683540-f7ff-4b6d-b0f8-c302191f731a	t
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	96a66a0f-486a-4108-b490-cecf14296114	t
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	87371ba3-29fb-4928-a3bc-929cae9d4669	f
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	94ed1cb4-1093-4944-aa6f-496e399b0e66	t
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	b5385238-de83-4af7-bb25-66a2bccbe0b4	t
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
idp-1	f	a	oidc	f	f	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	\N	\N	\N	f
idp-2	f	b	oidc	f	f	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	\N	\N	\N	f
idp-3	f	c	oidc	f	f	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	\N	\N	\N	f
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
grp-org	org-id-1	 	637e78f1-aed8-4aa0-b5c2-e907e647ff2c
grp-plain	plain	 	637e78f1-aed8-4aa0-b5c2-e907e647ff2c
\.


--
-- Data for Name: keycloak_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.keycloak_role (id, client_realm_constraint, client_role, description, name, realm_id, client, realm) FROM stdin;
8295db40-3e02-4f9a-b294-df9f849fa8c1	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f	${role_default-roles}	default-roles-master	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N	\N
4d4b0c07-5d8e-4272-a198-c54a00cc5620	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f	${role_admin}	admin	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N	\N
58e18ff7-ce4d-4f55-85bb-e68f678249eb	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f	${role_create-realm}	create-realm	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N	\N
5d3e4661-0044-40c4-9ee3-7444aa0ae707	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_create-client}	create-client	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
94faff2e-37ce-493f-a1d2-b8c49c9de4f6	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_view-realm}	view-realm	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
5092ed1b-dbd0-4b48-b6d4-3fc930c8fe62	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_view-users}	view-users	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
047d5374-22e6-4d0f-acfd-79a5fc7c3ba0	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_view-clients}	view-clients	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
e26a3d0f-31ef-412e-9963-729e2e62169c	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_view-events}	view-events	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
ff487553-8c9f-408c-960d-5556bbe92fa5	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_view-identity-providers}	view-identity-providers	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
e88fedf6-4fce-477f-928a-eb1791812140	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_view-authorization}	view-authorization	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
462a6207-78d1-43ec-9757-b954d2c9d1c1	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_manage-realm}	manage-realm	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
d8861bd7-928b-442a-8e26-311002dd9523	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_manage-users}	manage-users	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
1cf9f4f7-f62b-4f63-b9f4-852504a1b03b	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_manage-clients}	manage-clients	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
7746e1ae-2d7d-4d13-a43d-6a856b8d99dc	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_manage-events}	manage-events	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
49bc947a-8df0-4bd5-8fb0-04df4916d2b9	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_manage-identity-providers}	manage-identity-providers	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
0d25a827-b7ff-4708-91f4-7636da3d6409	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_manage-authorization}	manage-authorization	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
91358393-c433-4fec-ae82-29ed2a44ffc2	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_query-users}	query-users	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
294ea2ac-ea08-47ef-bb9d-9dcb6984b67b	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_query-clients}	query-clients	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
c6074252-c0d8-4dbf-96df-3dcd90f5beb7	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_query-realms}	query-realms	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
9355337e-eee9-4dd8-81d5-6cb21c94b48f	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_query-groups}	query-groups	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
32f61d91-443d-4d54-b765-883627cc0ddc	01006caf-db31-4ebf-8eb1-05eb5f838118	t	${role_view-profile}	view-profile	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	01006caf-db31-4ebf-8eb1-05eb5f838118	\N
a66451c4-5187-48d7-ab1a-8322c90b505c	01006caf-db31-4ebf-8eb1-05eb5f838118	t	${role_manage-account}	manage-account	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	01006caf-db31-4ebf-8eb1-05eb5f838118	\N
2f83c2d5-df62-4765-974c-7976af8ee5f9	01006caf-db31-4ebf-8eb1-05eb5f838118	t	${role_manage-account-links}	manage-account-links	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	01006caf-db31-4ebf-8eb1-05eb5f838118	\N
616e0721-849c-4b29-9bb4-5e6de4abe199	01006caf-db31-4ebf-8eb1-05eb5f838118	t	${role_view-applications}	view-applications	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	01006caf-db31-4ebf-8eb1-05eb5f838118	\N
222eecd5-bfea-4619-9b35-fb2b6820a848	01006caf-db31-4ebf-8eb1-05eb5f838118	t	${role_view-consent}	view-consent	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	01006caf-db31-4ebf-8eb1-05eb5f838118	\N
5cd6f0c3-c07a-4dbb-baa9-0719dbed2a71	01006caf-db31-4ebf-8eb1-05eb5f838118	t	${role_manage-consent}	manage-consent	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	01006caf-db31-4ebf-8eb1-05eb5f838118	\N
3ca45911-f07d-4d39-9fc3-341cef931841	01006caf-db31-4ebf-8eb1-05eb5f838118	t	${role_view-groups}	view-groups	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	01006caf-db31-4ebf-8eb1-05eb5f838118	\N
db2ff8aa-f0ef-466d-8064-fc01ab004ebf	01006caf-db31-4ebf-8eb1-05eb5f838118	t	${role_delete-account}	delete-account	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	01006caf-db31-4ebf-8eb1-05eb5f838118	\N
50503e3b-9ffc-462b-8870-5d0d118cd74a	6858d28d-92bb-48d8-918d-60a9ade3f8ac	t	${role_read-token}	read-token	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	6858d28d-92bb-48d8-918d-60a9ade3f8ac	\N
1ce106aa-75fd-41c8-81fb-630424e27a9f	f32de0d5-11db-40f4-9718-cca12de027c5	t	${role_impersonation}	impersonation	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f32de0d5-11db-40f4-9718-cca12de027c5	\N
fb349df9-d6a3-464f-9505-8217ab35bd3a	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f	${role_offline-access}	offline_access	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N	\N
c35c2d66-e638-4bb4-94af-7cb0d5216543	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f	${role_uma_authorization}	uma_authorization	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	\N	\N
\.


--
-- Data for Name: migration_model; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migration_model (id, version, update_time) FROM stdin;
534it	25.0.6	1795183324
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

COPY public.org (id, enabled, realm_id, group_id, name, description) FROM stdin;
org-id-1	t	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	grp-org	org1	\N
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
3fdca685-9636-40ca-85dc-9ad6d8b6d70c	audience resolve	openid-connect	oidc-audience-resolve-mapper	83cb938c-3250-44c6-9c14-bc44b8bd8e9d	\N
84b7bb8d-25a4-4a25-917c-6984d68702cc	locale	openid-connect	oidc-usermodel-attribute-mapper	f845eb74-10bd-49e0-83d4-d4340077610f	\N
5125a744-beaf-42f8-8709-e528ea948e96	role list	saml	saml-role-list-mapper	\N	24b69943-010b-4d5f-89da-b80846aa6d16
657a8021-b883-4609-96da-850a323673a8	full name	openid-connect	oidc-full-name-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
a5e5ab37-5309-4118-8689-10649c585950	family name	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
320ebd55-8c27-4643-a5f7-4fe127b27dde	given name	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
c8e80de3-8e78-4b6a-9cef-51c8fe281a21	middle name	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
9b200067-428f-4d36-8eb6-68a298b702cb	nickname	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
c431ca45-c01f-47af-b91d-ec0a2f0d336b	username	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
a8818fb8-99ef-4224-acd0-c533164bc463	profile	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
7fbc5480-7cf7-4846-8fab-a9f246e08bd0	picture	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
e72912ba-b0a6-4c4e-a97c-fe41cfafdac6	website	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
1ab7d3f7-61eb-4eb8-be38-d8666034ac27	gender	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
5adcf55d-566b-4946-8a18-6a625504cb90	birthdate	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
7b0871b1-f440-4746-86e5-f5fae5382813	zoneinfo	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
5c9b5fb4-ff78-404b-a7e1-e5ca969de138	locale	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
c247859d-e041-4658-90d0-72d592d08e2c	updated at	openid-connect	oidc-usermodel-attribute-mapper	\N	3a67cfce-9f5b-414c-b856-b7aceb974d09
3fbe19a8-5027-4e8f-a97f-899e4b70dd72	email	openid-connect	oidc-usermodel-attribute-mapper	\N	a01640cd-cfb1-4296-b1e5-54963fae1421
cf37f2fd-a262-4817-ad89-37c6b86f7f97	email verified	openid-connect	oidc-usermodel-property-mapper	\N	a01640cd-cfb1-4296-b1e5-54963fae1421
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	address	openid-connect	oidc-address-mapper	\N	8372edd5-323b-4d5b-a2e0-1146295735f1
4aea0450-e8fb-48aa-8983-73e2bbdbf30b	phone number	openid-connect	oidc-usermodel-attribute-mapper	\N	d159888b-072e-436a-8846-0a823c3fe817
a51c4874-d875-467b-a2f4-b7b393ca58c8	phone number verified	openid-connect	oidc-usermodel-attribute-mapper	\N	d159888b-072e-436a-8846-0a823c3fe817
a549d6c4-2d5e-42aa-b845-8d152f10a9de	realm roles	openid-connect	oidc-usermodel-realm-role-mapper	\N	df683540-f7ff-4b6d-b0f8-c302191f731a
9d28d1fa-33f8-4a35-b801-2737194313eb	client roles	openid-connect	oidc-usermodel-client-role-mapper	\N	df683540-f7ff-4b6d-b0f8-c302191f731a
8ffd5bb1-94da-48c5-8400-4dd663ff3923	audience resolve	openid-connect	oidc-audience-resolve-mapper	\N	df683540-f7ff-4b6d-b0f8-c302191f731a
665d2645-bdcf-4b5c-88df-5048ca32ca8e	allowed web origins	openid-connect	oidc-allowed-origins-mapper	\N	96a66a0f-486a-4108-b490-cecf14296114
a3ea5550-adea-4ec2-a323-fdbc448ff9a3	upn	openid-connect	oidc-usermodel-attribute-mapper	\N	87371ba3-29fb-4928-a3bc-929cae9d4669
9ed3e9ff-5460-4ea0-a94e-46db09584a9d	groups	openid-connect	oidc-usermodel-realm-role-mapper	\N	87371ba3-29fb-4928-a3bc-929cae9d4669
93d71108-a696-425c-a987-b6929e02af6d	acr loa level	openid-connect	oidc-acr-mapper	\N	94ed1cb4-1093-4944-aa6f-496e399b0e66
c32d8b5d-1dfa-4f46-a76b-f8d5ec8c1909	auth_time	openid-connect	oidc-usersessionmodel-note-mapper	\N	b5385238-de83-4af7-bb25-66a2bccbe0b4
8e6a582c-fdbd-4660-ac2e-6349b2df5e15	sub	openid-connect	oidc-sub-mapper	\N	b5385238-de83-4af7-bb25-66a2bccbe0b4
\.


--
-- Data for Name: protocol_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper_config (protocol_mapper_id, value, name) FROM stdin;
84b7bb8d-25a4-4a25-917c-6984d68702cc	true	introspection.token.claim
84b7bb8d-25a4-4a25-917c-6984d68702cc	true	userinfo.token.claim
84b7bb8d-25a4-4a25-917c-6984d68702cc	locale	user.attribute
84b7bb8d-25a4-4a25-917c-6984d68702cc	true	id.token.claim
84b7bb8d-25a4-4a25-917c-6984d68702cc	true	access.token.claim
84b7bb8d-25a4-4a25-917c-6984d68702cc	locale	claim.name
84b7bb8d-25a4-4a25-917c-6984d68702cc	String	jsonType.label
5125a744-beaf-42f8-8709-e528ea948e96	false	single
5125a744-beaf-42f8-8709-e528ea948e96	Basic	attribute.nameformat
5125a744-beaf-42f8-8709-e528ea948e96	Role	attribute.name
1ab7d3f7-61eb-4eb8-be38-d8666034ac27	true	introspection.token.claim
1ab7d3f7-61eb-4eb8-be38-d8666034ac27	true	userinfo.token.claim
1ab7d3f7-61eb-4eb8-be38-d8666034ac27	gender	user.attribute
1ab7d3f7-61eb-4eb8-be38-d8666034ac27	true	id.token.claim
1ab7d3f7-61eb-4eb8-be38-d8666034ac27	true	access.token.claim
1ab7d3f7-61eb-4eb8-be38-d8666034ac27	gender	claim.name
1ab7d3f7-61eb-4eb8-be38-d8666034ac27	String	jsonType.label
320ebd55-8c27-4643-a5f7-4fe127b27dde	true	introspection.token.claim
320ebd55-8c27-4643-a5f7-4fe127b27dde	true	userinfo.token.claim
320ebd55-8c27-4643-a5f7-4fe127b27dde	firstName	user.attribute
320ebd55-8c27-4643-a5f7-4fe127b27dde	true	id.token.claim
320ebd55-8c27-4643-a5f7-4fe127b27dde	true	access.token.claim
320ebd55-8c27-4643-a5f7-4fe127b27dde	given_name	claim.name
320ebd55-8c27-4643-a5f7-4fe127b27dde	String	jsonType.label
5adcf55d-566b-4946-8a18-6a625504cb90	true	introspection.token.claim
5adcf55d-566b-4946-8a18-6a625504cb90	true	userinfo.token.claim
5adcf55d-566b-4946-8a18-6a625504cb90	birthdate	user.attribute
5adcf55d-566b-4946-8a18-6a625504cb90	true	id.token.claim
5adcf55d-566b-4946-8a18-6a625504cb90	true	access.token.claim
5adcf55d-566b-4946-8a18-6a625504cb90	birthdate	claim.name
5adcf55d-566b-4946-8a18-6a625504cb90	String	jsonType.label
5c9b5fb4-ff78-404b-a7e1-e5ca969de138	true	introspection.token.claim
5c9b5fb4-ff78-404b-a7e1-e5ca969de138	true	userinfo.token.claim
5c9b5fb4-ff78-404b-a7e1-e5ca969de138	locale	user.attribute
5c9b5fb4-ff78-404b-a7e1-e5ca969de138	true	id.token.claim
5c9b5fb4-ff78-404b-a7e1-e5ca969de138	true	access.token.claim
5c9b5fb4-ff78-404b-a7e1-e5ca969de138	locale	claim.name
5c9b5fb4-ff78-404b-a7e1-e5ca969de138	String	jsonType.label
657a8021-b883-4609-96da-850a323673a8	true	introspection.token.claim
657a8021-b883-4609-96da-850a323673a8	true	userinfo.token.claim
657a8021-b883-4609-96da-850a323673a8	true	id.token.claim
657a8021-b883-4609-96da-850a323673a8	true	access.token.claim
7b0871b1-f440-4746-86e5-f5fae5382813	true	introspection.token.claim
7b0871b1-f440-4746-86e5-f5fae5382813	true	userinfo.token.claim
7b0871b1-f440-4746-86e5-f5fae5382813	zoneinfo	user.attribute
7b0871b1-f440-4746-86e5-f5fae5382813	true	id.token.claim
7b0871b1-f440-4746-86e5-f5fae5382813	true	access.token.claim
7b0871b1-f440-4746-86e5-f5fae5382813	zoneinfo	claim.name
7b0871b1-f440-4746-86e5-f5fae5382813	String	jsonType.label
7fbc5480-7cf7-4846-8fab-a9f246e08bd0	true	introspection.token.claim
7fbc5480-7cf7-4846-8fab-a9f246e08bd0	true	userinfo.token.claim
7fbc5480-7cf7-4846-8fab-a9f246e08bd0	picture	user.attribute
7fbc5480-7cf7-4846-8fab-a9f246e08bd0	true	id.token.claim
7fbc5480-7cf7-4846-8fab-a9f246e08bd0	true	access.token.claim
7fbc5480-7cf7-4846-8fab-a9f246e08bd0	picture	claim.name
7fbc5480-7cf7-4846-8fab-a9f246e08bd0	String	jsonType.label
9b200067-428f-4d36-8eb6-68a298b702cb	true	introspection.token.claim
9b200067-428f-4d36-8eb6-68a298b702cb	true	userinfo.token.claim
9b200067-428f-4d36-8eb6-68a298b702cb	nickname	user.attribute
9b200067-428f-4d36-8eb6-68a298b702cb	true	id.token.claim
9b200067-428f-4d36-8eb6-68a298b702cb	true	access.token.claim
9b200067-428f-4d36-8eb6-68a298b702cb	nickname	claim.name
9b200067-428f-4d36-8eb6-68a298b702cb	String	jsonType.label
a5e5ab37-5309-4118-8689-10649c585950	true	introspection.token.claim
a5e5ab37-5309-4118-8689-10649c585950	true	userinfo.token.claim
a5e5ab37-5309-4118-8689-10649c585950	lastName	user.attribute
a5e5ab37-5309-4118-8689-10649c585950	true	id.token.claim
a5e5ab37-5309-4118-8689-10649c585950	true	access.token.claim
a5e5ab37-5309-4118-8689-10649c585950	family_name	claim.name
a5e5ab37-5309-4118-8689-10649c585950	String	jsonType.label
a8818fb8-99ef-4224-acd0-c533164bc463	true	introspection.token.claim
a8818fb8-99ef-4224-acd0-c533164bc463	true	userinfo.token.claim
a8818fb8-99ef-4224-acd0-c533164bc463	profile	user.attribute
a8818fb8-99ef-4224-acd0-c533164bc463	true	id.token.claim
a8818fb8-99ef-4224-acd0-c533164bc463	true	access.token.claim
a8818fb8-99ef-4224-acd0-c533164bc463	profile	claim.name
a8818fb8-99ef-4224-acd0-c533164bc463	String	jsonType.label
c247859d-e041-4658-90d0-72d592d08e2c	true	introspection.token.claim
c247859d-e041-4658-90d0-72d592d08e2c	true	userinfo.token.claim
c247859d-e041-4658-90d0-72d592d08e2c	updatedAt	user.attribute
c247859d-e041-4658-90d0-72d592d08e2c	true	id.token.claim
c247859d-e041-4658-90d0-72d592d08e2c	true	access.token.claim
c247859d-e041-4658-90d0-72d592d08e2c	updated_at	claim.name
c247859d-e041-4658-90d0-72d592d08e2c	long	jsonType.label
c431ca45-c01f-47af-b91d-ec0a2f0d336b	true	introspection.token.claim
c431ca45-c01f-47af-b91d-ec0a2f0d336b	true	userinfo.token.claim
c431ca45-c01f-47af-b91d-ec0a2f0d336b	username	user.attribute
c431ca45-c01f-47af-b91d-ec0a2f0d336b	true	id.token.claim
c431ca45-c01f-47af-b91d-ec0a2f0d336b	true	access.token.claim
c431ca45-c01f-47af-b91d-ec0a2f0d336b	preferred_username	claim.name
c431ca45-c01f-47af-b91d-ec0a2f0d336b	String	jsonType.label
c8e80de3-8e78-4b6a-9cef-51c8fe281a21	true	introspection.token.claim
c8e80de3-8e78-4b6a-9cef-51c8fe281a21	true	userinfo.token.claim
c8e80de3-8e78-4b6a-9cef-51c8fe281a21	middleName	user.attribute
c8e80de3-8e78-4b6a-9cef-51c8fe281a21	true	id.token.claim
c8e80de3-8e78-4b6a-9cef-51c8fe281a21	true	access.token.claim
c8e80de3-8e78-4b6a-9cef-51c8fe281a21	middle_name	claim.name
c8e80de3-8e78-4b6a-9cef-51c8fe281a21	String	jsonType.label
e72912ba-b0a6-4c4e-a97c-fe41cfafdac6	true	introspection.token.claim
e72912ba-b0a6-4c4e-a97c-fe41cfafdac6	true	userinfo.token.claim
e72912ba-b0a6-4c4e-a97c-fe41cfafdac6	website	user.attribute
e72912ba-b0a6-4c4e-a97c-fe41cfafdac6	true	id.token.claim
e72912ba-b0a6-4c4e-a97c-fe41cfafdac6	true	access.token.claim
e72912ba-b0a6-4c4e-a97c-fe41cfafdac6	website	claim.name
e72912ba-b0a6-4c4e-a97c-fe41cfafdac6	String	jsonType.label
3fbe19a8-5027-4e8f-a97f-899e4b70dd72	true	introspection.token.claim
3fbe19a8-5027-4e8f-a97f-899e4b70dd72	true	userinfo.token.claim
3fbe19a8-5027-4e8f-a97f-899e4b70dd72	email	user.attribute
3fbe19a8-5027-4e8f-a97f-899e4b70dd72	true	id.token.claim
3fbe19a8-5027-4e8f-a97f-899e4b70dd72	true	access.token.claim
3fbe19a8-5027-4e8f-a97f-899e4b70dd72	email	claim.name
3fbe19a8-5027-4e8f-a97f-899e4b70dd72	String	jsonType.label
cf37f2fd-a262-4817-ad89-37c6b86f7f97	true	introspection.token.claim
cf37f2fd-a262-4817-ad89-37c6b86f7f97	true	userinfo.token.claim
cf37f2fd-a262-4817-ad89-37c6b86f7f97	emailVerified	user.attribute
cf37f2fd-a262-4817-ad89-37c6b86f7f97	true	id.token.claim
cf37f2fd-a262-4817-ad89-37c6b86f7f97	true	access.token.claim
cf37f2fd-a262-4817-ad89-37c6b86f7f97	email_verified	claim.name
cf37f2fd-a262-4817-ad89-37c6b86f7f97	boolean	jsonType.label
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	formatted	user.attribute.formatted
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	country	user.attribute.country
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	true	introspection.token.claim
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	postal_code	user.attribute.postal_code
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	true	userinfo.token.claim
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	street	user.attribute.street
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	true	id.token.claim
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	region	user.attribute.region
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	true	access.token.claim
5c5e5ae6-e220-44b4-bb5c-4c2eae30a6a9	locality	user.attribute.locality
4aea0450-e8fb-48aa-8983-73e2bbdbf30b	true	introspection.token.claim
4aea0450-e8fb-48aa-8983-73e2bbdbf30b	true	userinfo.token.claim
4aea0450-e8fb-48aa-8983-73e2bbdbf30b	phoneNumber	user.attribute
4aea0450-e8fb-48aa-8983-73e2bbdbf30b	true	id.token.claim
4aea0450-e8fb-48aa-8983-73e2bbdbf30b	true	access.token.claim
4aea0450-e8fb-48aa-8983-73e2bbdbf30b	phone_number	claim.name
4aea0450-e8fb-48aa-8983-73e2bbdbf30b	String	jsonType.label
a51c4874-d875-467b-a2f4-b7b393ca58c8	true	introspection.token.claim
a51c4874-d875-467b-a2f4-b7b393ca58c8	true	userinfo.token.claim
a51c4874-d875-467b-a2f4-b7b393ca58c8	phoneNumberVerified	user.attribute
a51c4874-d875-467b-a2f4-b7b393ca58c8	true	id.token.claim
a51c4874-d875-467b-a2f4-b7b393ca58c8	true	access.token.claim
a51c4874-d875-467b-a2f4-b7b393ca58c8	phone_number_verified	claim.name
a51c4874-d875-467b-a2f4-b7b393ca58c8	boolean	jsonType.label
8ffd5bb1-94da-48c5-8400-4dd663ff3923	true	introspection.token.claim
8ffd5bb1-94da-48c5-8400-4dd663ff3923	true	access.token.claim
9d28d1fa-33f8-4a35-b801-2737194313eb	true	introspection.token.claim
9d28d1fa-33f8-4a35-b801-2737194313eb	true	multivalued
9d28d1fa-33f8-4a35-b801-2737194313eb	foo	user.attribute
9d28d1fa-33f8-4a35-b801-2737194313eb	true	access.token.claim
9d28d1fa-33f8-4a35-b801-2737194313eb	resource_access.${client_id}.roles	claim.name
9d28d1fa-33f8-4a35-b801-2737194313eb	String	jsonType.label
a549d6c4-2d5e-42aa-b845-8d152f10a9de	true	introspection.token.claim
a549d6c4-2d5e-42aa-b845-8d152f10a9de	true	multivalued
a549d6c4-2d5e-42aa-b845-8d152f10a9de	foo	user.attribute
a549d6c4-2d5e-42aa-b845-8d152f10a9de	true	access.token.claim
a549d6c4-2d5e-42aa-b845-8d152f10a9de	realm_access.roles	claim.name
a549d6c4-2d5e-42aa-b845-8d152f10a9de	String	jsonType.label
665d2645-bdcf-4b5c-88df-5048ca32ca8e	true	introspection.token.claim
665d2645-bdcf-4b5c-88df-5048ca32ca8e	true	access.token.claim
9ed3e9ff-5460-4ea0-a94e-46db09584a9d	true	introspection.token.claim
9ed3e9ff-5460-4ea0-a94e-46db09584a9d	true	multivalued
9ed3e9ff-5460-4ea0-a94e-46db09584a9d	foo	user.attribute
9ed3e9ff-5460-4ea0-a94e-46db09584a9d	true	id.token.claim
9ed3e9ff-5460-4ea0-a94e-46db09584a9d	true	access.token.claim
9ed3e9ff-5460-4ea0-a94e-46db09584a9d	groups	claim.name
9ed3e9ff-5460-4ea0-a94e-46db09584a9d	String	jsonType.label
a3ea5550-adea-4ec2-a323-fdbc448ff9a3	true	introspection.token.claim
a3ea5550-adea-4ec2-a323-fdbc448ff9a3	true	userinfo.token.claim
a3ea5550-adea-4ec2-a323-fdbc448ff9a3	username	user.attribute
a3ea5550-adea-4ec2-a323-fdbc448ff9a3	true	id.token.claim
a3ea5550-adea-4ec2-a323-fdbc448ff9a3	true	access.token.claim
a3ea5550-adea-4ec2-a323-fdbc448ff9a3	upn	claim.name
a3ea5550-adea-4ec2-a323-fdbc448ff9a3	String	jsonType.label
93d71108-a696-425c-a987-b6929e02af6d	true	introspection.token.claim
93d71108-a696-425c-a987-b6929e02af6d	true	id.token.claim
93d71108-a696-425c-a987-b6929e02af6d	true	access.token.claim
8e6a582c-fdbd-4660-ac2e-6349b2df5e15	true	introspection.token.claim
8e6a582c-fdbd-4660-ac2e-6349b2df5e15	true	access.token.claim
c32d8b5d-1dfa-4f46-a76b-f8d5ec8c1909	AUTH_TIME	user.session.note
c32d8b5d-1dfa-4f46-a76b-f8d5ec8c1909	true	introspection.token.claim
c32d8b5d-1dfa-4f46-a76b-f8d5ec8c1909	true	id.token.claim
c32d8b5d-1dfa-4f46-a76b-f8d5ec8c1909	true	access.token.claim
c32d8b5d-1dfa-4f46-a76b-f8d5ec8c1909	auth_time	claim.name
c32d8b5d-1dfa-4f46-a76b-f8d5ec8c1909	long	jsonType.label
\.


--
-- Data for Name: realm; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm (id, access_code_lifespan, user_action_lifespan, access_token_lifespan, account_theme, admin_theme, email_theme, enabled, events_enabled, events_expiration, login_theme, name, not_before, password_policy, registration_allowed, remember_me, reset_password_allowed, social, ssl_required, sso_idle_timeout, sso_max_lifespan, update_profile_on_soc_login, verify_email, master_admin_client, login_lifespan, internationalization_enabled, default_locale, reg_email_as_username, admin_events_enabled, admin_events_details_enabled, edit_username_allowed, otp_policy_counter, otp_policy_window, otp_policy_period, otp_policy_digits, otp_policy_alg, otp_policy_type, browser_flow, registration_flow, direct_grant_flow, reset_credentials_flow, client_auth_flow, offline_session_idle_timeout, revoke_refresh_token, access_token_life_implicit, login_with_email_allowed, duplicate_emails_allowed, docker_auth_flow, refresh_token_max_reuse, allow_user_managed_access, sso_max_lifespan_remember_me, sso_idle_timeout_remember_me, default_role) FROM stdin;
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	60	300	60	\N	\N	\N	t	f	0	\N	master	0	\N	f	f	f	f	EXTERNAL	1800	36000	f	f	f32de0d5-11db-40f4-9718-cca12de027c5	1800	f	\N	f	f	f	f	0	1	30	6	HmacSHA1	totp	6f3ccf7b-f6b7-40a1-a7a5-3aa975791174	4f014ce5-cde4-46d8-a482-1c8959bcf5cf	372665c1-6297-45e8-80cd-31e44bfc8b0e	c3ae0c98-57e5-4e5f-b424-88ae8de126b5	c139cc5e-abf0-45f0-ad60-f9f28a944cde	2592000	f	900	t	f	65389b11-f5c2-489c-a646-53ac27925d65	0	f	0	0	8295db40-3e02-4f9a-b294-df9f849fa8c1
\.


--
-- Data for Name: realm_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_attribute (name, realm_id, value) FROM stdin;
_browser_header.contentSecurityPolicyReportOnly	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	
_browser_header.xContentTypeOptions	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	nosniff
_browser_header.referrerPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	no-referrer
_browser_header.xRobotsTag	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	none
_browser_header.xFrameOptions	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	SAMEORIGIN
_browser_header.contentSecurityPolicy	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	frame-src 'self'; frame-ancestors 'self'; object-src 'none';
_browser_header.xXSSProtection	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	1; mode=block
_browser_header.strictTransportSecurity	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	max-age=31536000; includeSubDomains
bruteForceProtected	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	false
permanentLockout	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	false
maxTemporaryLockouts	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	0
maxFailureWaitSeconds	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	900
minimumQuickLoginWaitSeconds	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	60
waitIncrementSeconds	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	60
quickLoginCheckMilliSeconds	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	1000
maxDeltaTimeSeconds	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	43200
failureFactor	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	30
realmReusableOtpCode	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	false
firstBrokerLoginFlowId	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	d51b59b1-fe29-41d7-ab37-5ae11429e506
displayName	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	Keycloak
displayNameHtml	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	<div class="kc-logo-text"><span>Keycloak</span></div>
defaultSignatureAlgorithm	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	RS256
offlineSessionMaxLifespanEnabled	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	false
offlineSessionMaxLifespan	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	5184000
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
637e78f1-aed8-4aa0-b5c2-e907e647ff2c	jboss-logging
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
password	password	t	t	637e78f1-aed8-4aa0-b5c2-e907e647ff2c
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
01006caf-db31-4ebf-8eb1-05eb5f838118	/realms/master/account/*
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	/realms/master/account/*
f845eb74-10bd-49e0-83d4-d4340077610f	/admin/master/console/*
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
2fb5f4d1-ba3e-43f4-8a20-74875c36f378	VERIFY_EMAIL	Verify Email	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	VERIFY_EMAIL	50
a36a7b3a-dfd3-43b1-bf79-1ab7cc436dc1	UPDATE_PROFILE	Update Profile	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	UPDATE_PROFILE	40
4488d28b-c78a-4990-a637-8ee18201bddc	CONFIGURE_TOTP	Configure OTP	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	CONFIGURE_TOTP	10
bf8ecf73-62c3-46a9-ab56-6e61d6799f10	UPDATE_PASSWORD	Update Password	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	UPDATE_PASSWORD	30
697c3707-a87f-4a8a-876e-06e68c1ce7fa	TERMS_AND_CONDITIONS	Terms and Conditions	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f	f	TERMS_AND_CONDITIONS	20
369e8891-4695-4194-aa3c-58c5571ee29f	delete_account	Delete Account	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	f	f	delete_account	60
4f6da1ba-ec9d-458b-8126-6bd4a1e2a16b	delete_credential	Delete Credential	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	delete_credential	100
bc64972a-2c44-4c90-b140-5be18bef0c87	update_user_locale	Update User Locale	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	update_user_locale	1000
7d4f0b48-9626-4c9e-8787-3a9000bd61a2	webauthn-register	Webauthn Register	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	webauthn-register	70
2c01d1a0-eeb9-45d7-806f-5172e27f4a34	webauthn-register-passwordless	Webauthn Register Passwordless	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	webauthn-register-passwordless	80
56fcf9aa-8570-4538-a0f4-9b9f50627dba	VERIFY_PROFILE	Verify Profile	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	t	f	VERIFY_PROFILE	90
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
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	3ca45911-f07d-4d39-9fc3-341cef931841
83cb938c-3250-44c6-9c14-bc44b8bd8e9d	a66451c4-5187-48d7-ab1a-8322c90b505c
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
consent-1	01006caf-db31-4ebf-8eb1-05eb5f838118	user-1	1700000000000	1700000000000	\N	\N
consent-2	01006caf-db31-4ebf-8eb1-05eb5f838118	user-1	1700000000000	1700000005000	\N	\N
consent-3	83cb938c-3250-44c6-9c14-bc44b8bd8e9d	user-1	1700000000000	1700000009000	\N	\N
consent-4	83cb938c-3250-44c6-9c14-bc44b8bd8e9d	user-1	1700000000000	1700000009000	\N	\N
consent-5	\N	user-1	1	2	sp	ext
consent-6	\N	user-1	1	3	sp	ext
\.


--
-- Data for Name: user_consent_client_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_consent_client_scope (user_consent_id, scope_id) FROM stdin;
consent-2	3a67cfce-9f5b-414c-b856-b7aceb974d09
\.


--
-- Data for Name: user_entity; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_entity (id, email, email_constraint, email_verified, enabled, federation_link, first_name, last_name, realm_id, username, created_timestamp, service_account_client_link, not_before) FROM stdin;
user-1	\N	u1	f	f	\N	\N	\N	637e78f1-aed8-4aa0-b5c2-e907e647ff2c	u1	\N	\N	0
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
f845eb74-10bd-49e0-83d4-d4340077610f	+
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


