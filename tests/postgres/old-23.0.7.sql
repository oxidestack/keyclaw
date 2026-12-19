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
    value character varying(2024)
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
    id character varying(36) DEFAULT 'sybase-needs-something-here'::character varying NOT NULL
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
84e1d0dd-cedd-4671-91a7-fbf806c94a74	\N	auth-cookie	b1643038-9af1-4d11-916e-334265f18198	5001f3da-0b73-40b8-b144-cbb1193fb9dc	2	10	f	\N	\N
2e95c46e-edb8-4e60-b4d0-91b4ef83887b	\N	auth-spnego	b1643038-9af1-4d11-916e-334265f18198	5001f3da-0b73-40b8-b144-cbb1193fb9dc	3	20	f	\N	\N
c5a87b5d-a60f-4668-94b9-0e909debc765	\N	identity-provider-redirector	b1643038-9af1-4d11-916e-334265f18198	5001f3da-0b73-40b8-b144-cbb1193fb9dc	2	25	f	\N	\N
b8ff9e83-e655-4594-b985-7d518411edc4	\N	\N	b1643038-9af1-4d11-916e-334265f18198	5001f3da-0b73-40b8-b144-cbb1193fb9dc	2	30	t	a01104f0-0f6a-4765-9c7b-5e4c4b82d70b	\N
d17f1652-48a1-400b-a344-18e3f93e2076	\N	auth-username-password-form	b1643038-9af1-4d11-916e-334265f18198	a01104f0-0f6a-4765-9c7b-5e4c4b82d70b	0	10	f	\N	\N
ab0afbd9-e439-42cb-b9a7-c603542d983b	\N	\N	b1643038-9af1-4d11-916e-334265f18198	a01104f0-0f6a-4765-9c7b-5e4c4b82d70b	1	20	t	1859dd48-0790-448c-9ffc-569ee48ef5be	\N
d8fc50ee-0423-4d12-b0f5-5efcdc6c58e6	\N	conditional-user-configured	b1643038-9af1-4d11-916e-334265f18198	1859dd48-0790-448c-9ffc-569ee48ef5be	0	10	f	\N	\N
03e8dd6a-87e8-45e7-8939-0724eccd8305	\N	auth-otp-form	b1643038-9af1-4d11-916e-334265f18198	1859dd48-0790-448c-9ffc-569ee48ef5be	0	20	f	\N	\N
7e18a423-eb34-4d48-944a-a4ead24f37d8	\N	direct-grant-validate-username	b1643038-9af1-4d11-916e-334265f18198	dfcc109b-a54d-4307-a075-5917726fce57	0	10	f	\N	\N
8a9758f8-0bb6-459e-877a-8dba6cae793c	\N	direct-grant-validate-password	b1643038-9af1-4d11-916e-334265f18198	dfcc109b-a54d-4307-a075-5917726fce57	0	20	f	\N	\N
a2103671-32ee-44ca-8671-1bebdcbf2190	\N	\N	b1643038-9af1-4d11-916e-334265f18198	dfcc109b-a54d-4307-a075-5917726fce57	1	30	t	4d595d73-e2b8-47de-b85b-599bdaf23a4e	\N
c8dd89a2-e54e-4118-b33a-8baa2e1bbe20	\N	conditional-user-configured	b1643038-9af1-4d11-916e-334265f18198	4d595d73-e2b8-47de-b85b-599bdaf23a4e	0	10	f	\N	\N
6af84008-2d28-4fa7-a72f-0463d2632842	\N	direct-grant-validate-otp	b1643038-9af1-4d11-916e-334265f18198	4d595d73-e2b8-47de-b85b-599bdaf23a4e	0	20	f	\N	\N
6e157579-a6f7-4fc9-89ed-496a7dc3a24a	\N	registration-page-form	b1643038-9af1-4d11-916e-334265f18198	5d203027-a775-4d36-8147-42af24b6b2fd	0	10	t	e17e770c-8eb5-45fc-a386-54029abfe10c	\N
0a1a6030-660c-4182-9a79-ee7074c572ea	\N	registration-user-creation	b1643038-9af1-4d11-916e-334265f18198	e17e770c-8eb5-45fc-a386-54029abfe10c	0	20	f	\N	\N
f0de30dd-c852-45a9-9477-480134aed4a9	\N	registration-password-action	b1643038-9af1-4d11-916e-334265f18198	e17e770c-8eb5-45fc-a386-54029abfe10c	0	50	f	\N	\N
58127d3d-5c52-4a12-9d6f-feb3381747a5	\N	registration-recaptcha-action	b1643038-9af1-4d11-916e-334265f18198	e17e770c-8eb5-45fc-a386-54029abfe10c	3	60	f	\N	\N
403a7314-0e81-4b7f-a433-50185c100ef3	\N	registration-terms-and-conditions	b1643038-9af1-4d11-916e-334265f18198	e17e770c-8eb5-45fc-a386-54029abfe10c	3	70	f	\N	\N
812a9d7e-a5db-4a3c-be13-dab2125575d7	\N	reset-credentials-choose-user	b1643038-9af1-4d11-916e-334265f18198	8b9d8dc0-2aa3-4849-b94c-2645e7cefe42	0	10	f	\N	\N
e097c6c0-6dba-4c82-8423-17f20480309b	\N	reset-credential-email	b1643038-9af1-4d11-916e-334265f18198	8b9d8dc0-2aa3-4849-b94c-2645e7cefe42	0	20	f	\N	\N
5b24dd94-b834-487a-8940-ca38f2370553	\N	reset-password	b1643038-9af1-4d11-916e-334265f18198	8b9d8dc0-2aa3-4849-b94c-2645e7cefe42	0	30	f	\N	\N
8889ada4-7667-4121-942a-9107232f6ea6	\N	\N	b1643038-9af1-4d11-916e-334265f18198	8b9d8dc0-2aa3-4849-b94c-2645e7cefe42	1	40	t	d7e3d2d6-666d-43a9-bfb0-0e2f49678b0a	\N
86840a9d-4cdf-475b-b613-07595aaa41d7	\N	conditional-user-configured	b1643038-9af1-4d11-916e-334265f18198	d7e3d2d6-666d-43a9-bfb0-0e2f49678b0a	0	10	f	\N	\N
9f722c94-d815-41bf-af38-8bba575d2dd3	\N	reset-otp	b1643038-9af1-4d11-916e-334265f18198	d7e3d2d6-666d-43a9-bfb0-0e2f49678b0a	0	20	f	\N	\N
4b027c57-9ff3-4dcf-8dec-951fae4fad09	\N	client-secret	b1643038-9af1-4d11-916e-334265f18198	bfcb198f-7088-41db-909d-0181b90c9369	2	10	f	\N	\N
9a493580-31df-4578-8a5d-f0600feb2d25	\N	client-jwt	b1643038-9af1-4d11-916e-334265f18198	bfcb198f-7088-41db-909d-0181b90c9369	2	20	f	\N	\N
984975be-2a38-4767-8dd1-2e5591ad2432	\N	client-secret-jwt	b1643038-9af1-4d11-916e-334265f18198	bfcb198f-7088-41db-909d-0181b90c9369	2	30	f	\N	\N
6d52b87d-c4d1-4192-8d80-3465d4cc3f16	\N	client-x509	b1643038-9af1-4d11-916e-334265f18198	bfcb198f-7088-41db-909d-0181b90c9369	2	40	f	\N	\N
78aaaade-d62a-482e-8f79-137a0bc80489	\N	idp-review-profile	b1643038-9af1-4d11-916e-334265f18198	c5d98971-7364-43b5-8c96-97bdc2b4da7f	0	10	f	\N	e04a4174-8e39-46a6-b116-7b6fa8b6ef7f
945bbc13-2bdf-4e7c-ad77-fa46701978d9	\N	\N	b1643038-9af1-4d11-916e-334265f18198	c5d98971-7364-43b5-8c96-97bdc2b4da7f	0	20	t	77e8722a-9161-4716-a68f-f17a79f5eaa0	\N
d666f34b-073d-4545-a82b-7734b8311ff8	\N	idp-create-user-if-unique	b1643038-9af1-4d11-916e-334265f18198	77e8722a-9161-4716-a68f-f17a79f5eaa0	2	10	f	\N	207aa973-b76f-4ddd-8bb1-e84ee6f7b49e
2308d173-b6e3-46b7-bc23-8da927002e9a	\N	\N	b1643038-9af1-4d11-916e-334265f18198	77e8722a-9161-4716-a68f-f17a79f5eaa0	2	20	t	db8ba8f3-4518-468f-a90c-943964ec2dc8	\N
3440348b-e89b-4f55-ac3a-5b096abfe618	\N	idp-confirm-link	b1643038-9af1-4d11-916e-334265f18198	db8ba8f3-4518-468f-a90c-943964ec2dc8	0	10	f	\N	\N
319b0c1c-6bac-4751-9a74-1c1963211c5a	\N	\N	b1643038-9af1-4d11-916e-334265f18198	db8ba8f3-4518-468f-a90c-943964ec2dc8	0	20	t	be5818df-fcd7-4f2e-aa02-96e5cdbe7138	\N
609291bc-eec8-459e-ba6a-a17719b82b65	\N	idp-email-verification	b1643038-9af1-4d11-916e-334265f18198	be5818df-fcd7-4f2e-aa02-96e5cdbe7138	2	10	f	\N	\N
c1abe428-9bff-47d3-b4dc-6fc1fee8bf1f	\N	\N	b1643038-9af1-4d11-916e-334265f18198	be5818df-fcd7-4f2e-aa02-96e5cdbe7138	2	20	t	96dc91ee-1535-4bf6-8b78-b50c936b5e58	\N
05c5011a-049b-4a77-848b-1736684f33ee	\N	idp-username-password-form	b1643038-9af1-4d11-916e-334265f18198	96dc91ee-1535-4bf6-8b78-b50c936b5e58	0	10	f	\N	\N
4b77ee68-30f8-48e3-94a1-2f4c6f383ade	\N	\N	b1643038-9af1-4d11-916e-334265f18198	96dc91ee-1535-4bf6-8b78-b50c936b5e58	1	20	t	1af1bab3-1cc2-4a28-982d-b1fa16543c5d	\N
36f442d5-2c4d-4486-9c67-9066482d2ec4	\N	conditional-user-configured	b1643038-9af1-4d11-916e-334265f18198	1af1bab3-1cc2-4a28-982d-b1fa16543c5d	0	10	f	\N	\N
76761f3a-d228-45a5-b891-ea3415c8c71b	\N	auth-otp-form	b1643038-9af1-4d11-916e-334265f18198	1af1bab3-1cc2-4a28-982d-b1fa16543c5d	0	20	f	\N	\N
97b2fab9-53a3-4c2d-8a7f-b59c51f94e3c	\N	http-basic-authenticator	b1643038-9af1-4d11-916e-334265f18198	98dd5911-81f0-47a7-a75d-f842426d35c7	0	10	f	\N	\N
8eafd31a-b398-4aa8-a45a-f1c536968bf2	\N	docker-http-basic-authenticator	b1643038-9af1-4d11-916e-334265f18198	5822e70c-a8dd-4145-8847-017b6a7d0cc5	0	10	f	\N	\N
\.


--
-- Data for Name: authentication_flow; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authentication_flow (id, alias, description, realm_id, provider_id, top_level, built_in) FROM stdin;
5001f3da-0b73-40b8-b144-cbb1193fb9dc	browser	browser based authentication	b1643038-9af1-4d11-916e-334265f18198	basic-flow	t	t
a01104f0-0f6a-4765-9c7b-5e4c4b82d70b	forms	Username, password, otp and other auth forms.	b1643038-9af1-4d11-916e-334265f18198	basic-flow	f	t
1859dd48-0790-448c-9ffc-569ee48ef5be	Browser - Conditional OTP	Flow to determine if the OTP is required for the authentication	b1643038-9af1-4d11-916e-334265f18198	basic-flow	f	t
dfcc109b-a54d-4307-a075-5917726fce57	direct grant	OpenID Connect Resource Owner Grant	b1643038-9af1-4d11-916e-334265f18198	basic-flow	t	t
4d595d73-e2b8-47de-b85b-599bdaf23a4e	Direct Grant - Conditional OTP	Flow to determine if the OTP is required for the authentication	b1643038-9af1-4d11-916e-334265f18198	basic-flow	f	t
5d203027-a775-4d36-8147-42af24b6b2fd	registration	registration flow	b1643038-9af1-4d11-916e-334265f18198	basic-flow	t	t
e17e770c-8eb5-45fc-a386-54029abfe10c	registration form	registration form	b1643038-9af1-4d11-916e-334265f18198	form-flow	f	t
8b9d8dc0-2aa3-4849-b94c-2645e7cefe42	reset credentials	Reset credentials for a user if they forgot their password or something	b1643038-9af1-4d11-916e-334265f18198	basic-flow	t	t
d7e3d2d6-666d-43a9-bfb0-0e2f49678b0a	Reset - Conditional OTP	Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.	b1643038-9af1-4d11-916e-334265f18198	basic-flow	f	t
bfcb198f-7088-41db-909d-0181b90c9369	clients	Base authentication for clients	b1643038-9af1-4d11-916e-334265f18198	client-flow	t	t
c5d98971-7364-43b5-8c96-97bdc2b4da7f	first broker login	Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account	b1643038-9af1-4d11-916e-334265f18198	basic-flow	t	t
77e8722a-9161-4716-a68f-f17a79f5eaa0	User creation or linking	Flow for the existing/non-existing user alternatives	b1643038-9af1-4d11-916e-334265f18198	basic-flow	f	t
db8ba8f3-4518-468f-a90c-943964ec2dc8	Handle Existing Account	Handle what to do if there is existing account with same email/username like authenticated identity provider	b1643038-9af1-4d11-916e-334265f18198	basic-flow	f	t
be5818df-fcd7-4f2e-aa02-96e5cdbe7138	Account verification options	Method with which to verity the existing account	b1643038-9af1-4d11-916e-334265f18198	basic-flow	f	t
96dc91ee-1535-4bf6-8b78-b50c936b5e58	Verify Existing Account by Re-authentication	Reauthentication of existing account	b1643038-9af1-4d11-916e-334265f18198	basic-flow	f	t
1af1bab3-1cc2-4a28-982d-b1fa16543c5d	First broker login - Conditional OTP	Flow to determine if the OTP is required for the authentication	b1643038-9af1-4d11-916e-334265f18198	basic-flow	f	t
98dd5911-81f0-47a7-a75d-f842426d35c7	saml ecp	SAML ECP Profile Authentication Flow	b1643038-9af1-4d11-916e-334265f18198	basic-flow	t	t
5822e70c-a8dd-4145-8847-017b6a7d0cc5	docker auth	Used by Docker clients to authenticate against the IDP	b1643038-9af1-4d11-916e-334265f18198	basic-flow	t	t
\.


--
-- Data for Name: authenticator_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config (id, alias, realm_id) FROM stdin;
e04a4174-8e39-46a6-b116-7b6fa8b6ef7f	review profile config	b1643038-9af1-4d11-916e-334265f18198
207aa973-b76f-4ddd-8bb1-e84ee6f7b49e	create unique user config	b1643038-9af1-4d11-916e-334265f18198
\.


--
-- Data for Name: authenticator_config_entry; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.authenticator_config_entry (authenticator_id, value, name) FROM stdin;
207aa973-b76f-4ddd-8bb1-e84ee6f7b49e	false	require.password.update.after.registration
e04a4174-8e39-46a6-b116-7b6fa8b6ef7f	missing	update.profile.on.first.login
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
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	f	master-realm	0	f	\N	\N	t	\N	f	b1643038-9af1-4d11-916e-334265f18198	\N	0	f	f	master Realm	f	client-secret	\N	\N	\N	t	f	f	f
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	t	f	account	0	t	\N	/realms/master/account/	f	\N	f	b1643038-9af1-4d11-916e-334265f18198	openid-connect	0	f	f	${client_account}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
4eb969cc-fe17-4986-acf5-bb1eea9f6346	t	f	account-console	0	t	\N	/realms/master/account/	f	\N	f	b1643038-9af1-4d11-916e-334265f18198	openid-connect	0	f	f	${client_account-console}	f	client-secret	${authBaseUrl}	\N	\N	t	f	f	f
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	t	f	broker	0	f	\N	\N	t	\N	f	b1643038-9af1-4d11-916e-334265f18198	openid-connect	0	f	f	${client_broker}	f	client-secret	\N	\N	\N	t	f	f	f
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	t	f	security-admin-console	0	t	\N	/admin/master/console/	f	\N	f	b1643038-9af1-4d11-916e-334265f18198	openid-connect	0	f	f	${client_security-admin-console}	f	client-secret	${authAdminUrl}	\N	\N	t	f	f	f
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	t	f	admin-cli	0	t	\N	\N	f	\N	f	b1643038-9af1-4d11-916e-334265f18198	openid-connect	0	f	f	${client_admin-cli}	f	client-secret	\N	\N	\N	f	f	t	f
\.


--
-- Data for Name: client_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_attributes (client_id, name, value) FROM stdin;
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	post.logout.redirect.uris	+
4eb969cc-fe17-4986-acf5-bb1eea9f6346	post.logout.redirect.uris	+
4eb969cc-fe17-4986-acf5-bb1eea9f6346	pkce.code.challenge.method	S256
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	post.logout.redirect.uris	+
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	pkce.code.challenge.method	S256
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
33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	offline_access	b1643038-9af1-4d11-916e-334265f18198	OpenID Connect built-in scope: offline_access	openid-connect
16368401-266e-44bb-949e-f213a97aa67b	role_list	b1643038-9af1-4d11-916e-334265f18198	SAML role list	saml
ec5fc3a2-aa69-4939-b053-8890d8542871	profile	b1643038-9af1-4d11-916e-334265f18198	OpenID Connect built-in scope: profile	openid-connect
e3f0e94e-14ec-448d-8103-2c0cbb6a3105	email	b1643038-9af1-4d11-916e-334265f18198	OpenID Connect built-in scope: email	openid-connect
383ad279-d900-4e50-8c52-f1e85b1ff675	address	b1643038-9af1-4d11-916e-334265f18198	OpenID Connect built-in scope: address	openid-connect
e5f4c2ba-af02-470e-ab8c-eefc273b62e3	phone	b1643038-9af1-4d11-916e-334265f18198	OpenID Connect built-in scope: phone	openid-connect
2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	roles	b1643038-9af1-4d11-916e-334265f18198	OpenID Connect scope for add user roles to the access token	openid-connect
d8be6413-11b1-43b4-87b2-b7eb53f65dfd	web-origins	b1643038-9af1-4d11-916e-334265f18198	OpenID Connect scope for add allowed web origins to the access token	openid-connect
54f9f642-e58a-4858-9781-4c6ba4dfd85e	microprofile-jwt	b1643038-9af1-4d11-916e-334265f18198	Microprofile - JWT built-in scope	openid-connect
1cabb473-2e06-49c0-b255-ec5b865c31e6	acr	b1643038-9af1-4d11-916e-334265f18198	OpenID Connect scope for add acr (authentication context class reference) to the token	openid-connect
\.


--
-- Data for Name: client_scope_attributes; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_attributes (scope_id, value, name) FROM stdin;
33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	true	display.on.consent.screen
33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	${offlineAccessScopeConsentText}	consent.screen.text
16368401-266e-44bb-949e-f213a97aa67b	true	display.on.consent.screen
16368401-266e-44bb-949e-f213a97aa67b	${samlRoleListScopeConsentText}	consent.screen.text
ec5fc3a2-aa69-4939-b053-8890d8542871	true	display.on.consent.screen
ec5fc3a2-aa69-4939-b053-8890d8542871	${profileScopeConsentText}	consent.screen.text
ec5fc3a2-aa69-4939-b053-8890d8542871	true	include.in.token.scope
e3f0e94e-14ec-448d-8103-2c0cbb6a3105	true	display.on.consent.screen
e3f0e94e-14ec-448d-8103-2c0cbb6a3105	${emailScopeConsentText}	consent.screen.text
e3f0e94e-14ec-448d-8103-2c0cbb6a3105	true	include.in.token.scope
383ad279-d900-4e50-8c52-f1e85b1ff675	true	display.on.consent.screen
383ad279-d900-4e50-8c52-f1e85b1ff675	${addressScopeConsentText}	consent.screen.text
383ad279-d900-4e50-8c52-f1e85b1ff675	true	include.in.token.scope
e5f4c2ba-af02-470e-ab8c-eefc273b62e3	true	display.on.consent.screen
e5f4c2ba-af02-470e-ab8c-eefc273b62e3	${phoneScopeConsentText}	consent.screen.text
e5f4c2ba-af02-470e-ab8c-eefc273b62e3	true	include.in.token.scope
2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	true	display.on.consent.screen
2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	${rolesScopeConsentText}	consent.screen.text
2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	false	include.in.token.scope
d8be6413-11b1-43b4-87b2-b7eb53f65dfd	false	display.on.consent.screen
d8be6413-11b1-43b4-87b2-b7eb53f65dfd		consent.screen.text
d8be6413-11b1-43b4-87b2-b7eb53f65dfd	false	include.in.token.scope
54f9f642-e58a-4858-9781-4c6ba4dfd85e	false	display.on.consent.screen
54f9f642-e58a-4858-9781-4c6ba4dfd85e	true	include.in.token.scope
1cabb473-2e06-49c0-b255-ec5b865c31e6	false	display.on.consent.screen
1cabb473-2e06-49c0-b255-ec5b865c31e6	false	include.in.token.scope
\.


--
-- Data for Name: client_scope_client; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_client (client_id, scope_id, default_scope) FROM stdin;
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	1cabb473-2e06-49c0-b255-ec5b865c31e6	t
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	ec5fc3a2-aa69-4939-b053-8890d8542871	t
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	t
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	e3f0e94e-14ec-448d-8103-2c0cbb6a3105	t
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	d8be6413-11b1-43b4-87b2-b7eb53f65dfd	t
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	383ad279-d900-4e50-8c52-f1e85b1ff675	f
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	e5f4c2ba-af02-470e-ab8c-eefc273b62e3	f
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	f
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	54f9f642-e58a-4858-9781-4c6ba4dfd85e	f
4eb969cc-fe17-4986-acf5-bb1eea9f6346	1cabb473-2e06-49c0-b255-ec5b865c31e6	t
4eb969cc-fe17-4986-acf5-bb1eea9f6346	ec5fc3a2-aa69-4939-b053-8890d8542871	t
4eb969cc-fe17-4986-acf5-bb1eea9f6346	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	t
4eb969cc-fe17-4986-acf5-bb1eea9f6346	e3f0e94e-14ec-448d-8103-2c0cbb6a3105	t
4eb969cc-fe17-4986-acf5-bb1eea9f6346	d8be6413-11b1-43b4-87b2-b7eb53f65dfd	t
4eb969cc-fe17-4986-acf5-bb1eea9f6346	383ad279-d900-4e50-8c52-f1e85b1ff675	f
4eb969cc-fe17-4986-acf5-bb1eea9f6346	e5f4c2ba-af02-470e-ab8c-eefc273b62e3	f
4eb969cc-fe17-4986-acf5-bb1eea9f6346	33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	f
4eb969cc-fe17-4986-acf5-bb1eea9f6346	54f9f642-e58a-4858-9781-4c6ba4dfd85e	f
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	1cabb473-2e06-49c0-b255-ec5b865c31e6	t
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	ec5fc3a2-aa69-4939-b053-8890d8542871	t
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	t
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	e3f0e94e-14ec-448d-8103-2c0cbb6a3105	t
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	d8be6413-11b1-43b4-87b2-b7eb53f65dfd	t
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	383ad279-d900-4e50-8c52-f1e85b1ff675	f
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	e5f4c2ba-af02-470e-ab8c-eefc273b62e3	f
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	f
9b5e3929-10e6-4a10-95b7-2c7cee8dbed5	54f9f642-e58a-4858-9781-4c6ba4dfd85e	f
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	1cabb473-2e06-49c0-b255-ec5b865c31e6	t
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	ec5fc3a2-aa69-4939-b053-8890d8542871	t
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	t
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	e3f0e94e-14ec-448d-8103-2c0cbb6a3105	t
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	d8be6413-11b1-43b4-87b2-b7eb53f65dfd	t
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	383ad279-d900-4e50-8c52-f1e85b1ff675	f
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	e5f4c2ba-af02-470e-ab8c-eefc273b62e3	f
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	f
f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	54f9f642-e58a-4858-9781-4c6ba4dfd85e	f
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	1cabb473-2e06-49c0-b255-ec5b865c31e6	t
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	ec5fc3a2-aa69-4939-b053-8890d8542871	t
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	t
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	e3f0e94e-14ec-448d-8103-2c0cbb6a3105	t
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	d8be6413-11b1-43b4-87b2-b7eb53f65dfd	t
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	383ad279-d900-4e50-8c52-f1e85b1ff675	f
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	e5f4c2ba-af02-470e-ab8c-eefc273b62e3	f
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	f
b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	54f9f642-e58a-4858-9781-4c6ba4dfd85e	f
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	1cabb473-2e06-49c0-b255-ec5b865c31e6	t
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	ec5fc3a2-aa69-4939-b053-8890d8542871	t
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	t
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	e3f0e94e-14ec-448d-8103-2c0cbb6a3105	t
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	d8be6413-11b1-43b4-87b2-b7eb53f65dfd	t
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	383ad279-d900-4e50-8c52-f1e85b1ff675	f
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	e5f4c2ba-af02-470e-ab8c-eefc273b62e3	f
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	f
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	54f9f642-e58a-4858-9781-4c6ba4dfd85e	f
\.


--
-- Data for Name: client_scope_role_mapping; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.client_scope_role_mapping (scope_id, role_id) FROM stdin;
33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	3df85e89-0b62-4c59-a9c7-1f5b7fadb683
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
c12fbb7c-a440-47b4-ac3f-eb305141d3ea	Trusted Hosts	b1643038-9af1-4d11-916e-334265f18198	trusted-hosts	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b1643038-9af1-4d11-916e-334265f18198	anonymous
9fe6d035-7b56-42b3-98fc-fb11b6e1288b	Consent Required	b1643038-9af1-4d11-916e-334265f18198	consent-required	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b1643038-9af1-4d11-916e-334265f18198	anonymous
f3c70eb9-5b3f-49b7-a1a8-fdc9483358cb	Full Scope Disabled	b1643038-9af1-4d11-916e-334265f18198	scope	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b1643038-9af1-4d11-916e-334265f18198	anonymous
a0412071-6ef7-4220-8ef1-3435cc04153b	Max Clients Limit	b1643038-9af1-4d11-916e-334265f18198	max-clients	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b1643038-9af1-4d11-916e-334265f18198	anonymous
2392fa69-001f-4e34-a72a-244929891db5	Allowed Protocol Mapper Types	b1643038-9af1-4d11-916e-334265f18198	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b1643038-9af1-4d11-916e-334265f18198	anonymous
036def53-65cf-4b83-a5c2-df31124dbf9f	Allowed Client Scopes	b1643038-9af1-4d11-916e-334265f18198	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b1643038-9af1-4d11-916e-334265f18198	anonymous
2a4b53b1-9eac-4af6-bc1b-15b02fd2a86c	Allowed Protocol Mapper Types	b1643038-9af1-4d11-916e-334265f18198	allowed-protocol-mappers	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b1643038-9af1-4d11-916e-334265f18198	authenticated
c92bb3af-5821-4054-af84-0fafa4a1ccbf	Allowed Client Scopes	b1643038-9af1-4d11-916e-334265f18198	allowed-client-templates	org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy	b1643038-9af1-4d11-916e-334265f18198	authenticated
62e72a12-9222-4b45-b603-7180fde33182	rsa-generated	b1643038-9af1-4d11-916e-334265f18198	rsa-generated	org.keycloak.keys.KeyProvider	b1643038-9af1-4d11-916e-334265f18198	\N
3bd79db4-1f04-4898-b9a4-dd797a2ec7ae	rsa-enc-generated	b1643038-9af1-4d11-916e-334265f18198	rsa-enc-generated	org.keycloak.keys.KeyProvider	b1643038-9af1-4d11-916e-334265f18198	\N
84f7b928-c85a-4e56-96a8-25fc2c0d3ca3	hmac-generated	b1643038-9af1-4d11-916e-334265f18198	hmac-generated	org.keycloak.keys.KeyProvider	b1643038-9af1-4d11-916e-334265f18198	\N
a9201043-49f2-40c0-b2d6-454a7a50effd	aes-generated	b1643038-9af1-4d11-916e-334265f18198	aes-generated	org.keycloak.keys.KeyProvider	b1643038-9af1-4d11-916e-334265f18198	\N
\.


--
-- Data for Name: component_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.component_config (id, component_id, name, value) FROM stdin;
1dbd4933-8a21-413b-98c7-1cccb109c84f	2a4b53b1-9eac-4af6-bc1b-15b02fd2a86c	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
55aa8da2-d1eb-4cb4-9700-08514e09aa00	2a4b53b1-9eac-4af6-bc1b-15b02fd2a86c	allowed-protocol-mapper-types	oidc-full-name-mapper
f3f0f27c-a03c-4375-a6b1-61ba8da4bb76	2a4b53b1-9eac-4af6-bc1b-15b02fd2a86c	allowed-protocol-mapper-types	saml-user-attribute-mapper
dae0c96b-327a-4c23-b65d-4f747f93dad8	2a4b53b1-9eac-4af6-bc1b-15b02fd2a86c	allowed-protocol-mapper-types	oidc-address-mapper
cbffa0e3-f913-42f3-9ce0-378b08cdcd5d	2a4b53b1-9eac-4af6-bc1b-15b02fd2a86c	allowed-protocol-mapper-types	saml-user-property-mapper
aff2b581-8898-4538-b58a-670c3ea9a756	2a4b53b1-9eac-4af6-bc1b-15b02fd2a86c	allowed-protocol-mapper-types	saml-role-list-mapper
649dd762-88f1-45d3-b985-3fc2887f746a	2a4b53b1-9eac-4af6-bc1b-15b02fd2a86c	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
4389a033-a91b-4c77-8beb-fc77864f62d6	2a4b53b1-9eac-4af6-bc1b-15b02fd2a86c	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
19e06ddf-4335-4ca7-a00c-030444b67963	c12fbb7c-a440-47b4-ac3f-eb305141d3ea	client-uris-must-match	true
467264e9-311e-4351-8eaa-36ef41500bab	c12fbb7c-a440-47b4-ac3f-eb305141d3ea	host-sending-registration-request-must-match	true
9e8bad8f-db1a-4af9-b8f5-cee776374cca	036def53-65cf-4b83-a5c2-df31124dbf9f	allow-default-scopes	true
489a3bc7-2bfd-4d66-aaf2-a98f54ae5f7d	a0412071-6ef7-4220-8ef1-3435cc04153b	max-clients	200
808fbb72-f66f-4891-b30d-c409874b090b	2392fa69-001f-4e34-a72a-244929891db5	allowed-protocol-mapper-types	saml-user-attribute-mapper
596e9196-7311-45b2-bd54-5f1bdb060b1e	2392fa69-001f-4e34-a72a-244929891db5	allowed-protocol-mapper-types	oidc-usermodel-attribute-mapper
bbe0dc12-bd61-419d-80c2-01febc0a3efb	2392fa69-001f-4e34-a72a-244929891db5	allowed-protocol-mapper-types	oidc-usermodel-property-mapper
c66aaefc-b9e9-49a6-b744-dc214e2d66e1	2392fa69-001f-4e34-a72a-244929891db5	allowed-protocol-mapper-types	oidc-full-name-mapper
40407a13-8768-4eda-bcb8-27397fda20a6	2392fa69-001f-4e34-a72a-244929891db5	allowed-protocol-mapper-types	oidc-sha256-pairwise-sub-mapper
94e6d640-5589-416b-9698-0728d519c177	2392fa69-001f-4e34-a72a-244929891db5	allowed-protocol-mapper-types	saml-role-list-mapper
f415ad11-97cd-4df7-96f8-cbcc838ce3ba	2392fa69-001f-4e34-a72a-244929891db5	allowed-protocol-mapper-types	saml-user-property-mapper
8ef140ef-3453-44fe-b986-18bdb25fcf24	2392fa69-001f-4e34-a72a-244929891db5	allowed-protocol-mapper-types	oidc-address-mapper
5204f97c-8a6d-4bbf-a9d8-8d4e82cac273	c92bb3af-5821-4054-af84-0fafa4a1ccbf	allow-default-scopes	true
f23788cb-1fa1-4572-bba0-6df66fe4c5b9	84f7b928-c85a-4e56-96a8-25fc2c0d3ca3	secret	mOcto0ZSMRuCq2ab7U4-HJWqcCx4XQ3PZfCqBl-4PDdzIBiXY8lVPpvpkr9tJvauFcwjCcYDpKPESC_edhkIzA
9dd5895a-0ef2-48ab-b64d-971596607bb3	84f7b928-c85a-4e56-96a8-25fc2c0d3ca3	priority	100
62f5daa3-f303-4873-8a01-b8eadd819063	84f7b928-c85a-4e56-96a8-25fc2c0d3ca3	algorithm	HS256
7cf1b36a-d711-4b39-aa81-39c4ab572e6a	84f7b928-c85a-4e56-96a8-25fc2c0d3ca3	kid	5b367a3a-5e9c-4e0a-9bc1-795639c6553b
e410916d-c0ec-45ec-92f7-effdf2c1216d	a9201043-49f2-40c0-b2d6-454a7a50effd	priority	100
8037d258-dabf-4688-a179-008e78c2d5f2	a9201043-49f2-40c0-b2d6-454a7a50effd	kid	c421ada7-5dc2-4bd5-bcb1-fc3b0d27811d
96181088-615c-45c0-affc-9cda32508bb2	a9201043-49f2-40c0-b2d6-454a7a50effd	secret	rqhMLiU6Jx4DrCJtEtx6Mw
3d43f4d9-68e4-483f-bfb4-b9e738f57c1d	3bd79db4-1f04-4898-b9a4-dd797a2ec7ae	algorithm	RSA-OAEP
d54db845-316a-48fc-b150-96fb33afb04d	3bd79db4-1f04-4898-b9a4-dd797a2ec7ae	priority	100
6b062f71-48aa-4e70-ac68-1debcc1130ea	3bd79db4-1f04-4898-b9a4-dd797a2ec7ae	keyUse	ENC
7421c42b-b1b5-4a96-bf8a-f7d11eed79f1	3bd79db4-1f04-4898-b9a4-dd797a2ec7ae	privateKey	MIIEowIBAAKCAQEA2HpwlkRCmo0nEVsWJJKiR2zq3Srk02nQIIexwo/7EU1rSVIQwGajaYwQpt/afBzbYkOh+s0zmjewxSbqi+xZ691eSQNzHBgnJq9cm1iDN9mJrKUUZm3zFXLQPygaXgCXyYLXdDCqBrGvLc1a1sYTlEA9wwNlNYs3ms0WyGsMBjDmFoyAt7YPo4aFBvODUilLyr07YrwImP7Z5f+hT71Iah5bc7vJln4ZwYEVAKz+tXk5PITPiiuiRy4aTWZkYRE4Xqw9V9eeQZTqTgWtDmT66iBa4lx7WulgLwdPb6tBOjfyQVjjI3bAkL78ylbKeiAzlVqsgY8zDQktDlR4ns+muwIDAQABAoIBAAhEYZK7hJ4JkFmVuu2NBzmAq7xKhd0B1RSI87CHqYG3QGBw2K1Tiux3w6/VXxV1gxAbn4H7RPwGVTyr1P7TxeAmEhKDv5xt2udO5yB5OHmkV+4J8XkZiQdjdrFF9mVrBfqIgdkXSq1hKvZHoC9EXT1zvptF8+vswL2re2VBmuUmXIZSH9KUe/WQW5lcAsxxvokDOzD49p9ikw8byl9+N2wm68Zft7ZetjwotrqnP6yqdB3KLH25PlWA0cOLdFP2oJ7TJ8dGlE3WDM4xVshwvkbUpXCoVFuTFc9+ja60wqVezlj5JPAZcLpl9lX/06hScaWLxy+0TUmZQYkdzVJ2REECgYEA8gSqKAYUrJ2zS7Zpj2ZiPCE9kugS3W5oSM48WRfPeAfxh/lLHeJ158verK/mXiYEB+xKec2gR8MF6ednUkm2jn/70td2hhYVVtSNJFs7Wj2p8PITBEdJ2uaxjntDirPwhcBHGeJUuDLyrEqpPvGFnmGe7I1AY52j/4QGoigKKhECgYEA5PwNKz99SUhmpDYbd+eMfqAxsh0yb6l2m7jWPMt8rKsr+W/atiCdojiDjJbdOB1/qyGD3q/OZ/EIzQ/+Lv7KLUKqVwXtbp63pQryZjtVILzbR846odd+z6/kdvnNKiJ2quu+aYLC8gC6xNzSpf1nR5bDfVExyFOEm1DYsk9KWAsCgYEAoPezSL2KoKie6PuhSAxbyAx/zKbobTiSyeHJx6QLjJUT81E+wdiufQZey1KPEQ2N3sstWcgHE9PFqiYL1XJLpom/LyO5pEMp3D+wxH6dgk7DKguH1G+p0ptfexnG+Yjmr78MS0369SyFtUxPNxsiuQ3KyyDDs73Upwzj8JRa9lECgYByzS9pBF6y0/qpz3q8Bbm5bmUb8Glt9B9D+Upnlnl+NB9K4lpbv0RopT7GyIhGbvun95iel7O7Buwrqx37v7/rKyYtlQox0J8vvqpCuPJ4BFdHy8w3gcvRIlU/lQPYYQjvrlt7mJRWMilxM2jk0YPrL1n5RTDZR44PNFxAIWKbewKBgGZb3HnVnB3lPkUrKCJeCn+5/jirQt9hxjwPLdA9PSZd1cuPKeL9X8pwQGtht0QLSLEgZKGFeRYZFKGeaxvY+NKHOIwCJ3UfEIuqm7NyQqD+p/z+e3aOeKX/qFT8hIYkHfI1AMjPSyUZO5X2LQfG5FciarkLB15KpI/iCKIyGq+S
8b5d517e-9f9b-48dd-9769-4f04a81e7e5c	3bd79db4-1f04-4898-b9a4-dd797a2ec7ae	certificate	MIICmzCCAYMCBgGh+UZKtDANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTQwMzE1WhcNMzYxMTIwMTQwNDU1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDYenCWREKajScRWxYkkqJHbOrdKuTTadAgh7HCj/sRTWtJUhDAZqNpjBCm39p8HNtiQ6H6zTOaN7DFJuqL7Fnr3V5JA3McGCcmr1ybWIM32YmspRRmbfMVctA/KBpeAJfJgtd0MKoGsa8tzVrWxhOUQD3DA2U1izeazRbIawwGMOYWjIC3tg+jhoUG84NSKUvKvTtivAiY/tnl/6FPvUhqHltzu8mWfhnBgRUArP61eTk8hM+KK6JHLhpNZmRhETherD1X155BlOpOBa0OZPrqIFriXHta6WAvB09vq0E6N/JBWOMjdsCQvvzKVsp6IDOVWqyBjzMNCS0OVHiez6a7AgMBAAEwDQYJKoZIhvcNAQELBQADggEBAJvjrtdWkpvIXuLK6fT+Ihx546Opn0P2lFqX0Ahj4mzv/s1R4ll7TVkrq7jy2FGkQu8nExZ6uXBt04jxXrjAt1mGl1uPLWTEuahAnNENIVUIdoE80ZZ0o5g70TUGBcIgF/BUYHoyZurPPVZZaiHiYxCDw+4XAEFd5BIrx8Dv7AXtx+hAEuOdgqZwTCS6yQsx+muboLBJ9WdkRSWmK0kdWj+7TPRiJH2i7KzXWtXz/oGXJu3lE/4dpJdAtjPonzkMp0LBOe2/9MWfEdTP1SjjA7EsCbaTIwHfwe4cmI1+bepLAptI4uHro74k2i9zNY+QGygY7aWh4MBI5C8rZoTraOs=
3054160c-9e77-4cfe-8cd7-895659fd86f7	62e72a12-9222-4b45-b603-7180fde33182	privateKey	MIIEogIBAAKCAQEAqH/ECpqGtYQk48dN5LVgKPX3aMNriR6yYlS3/MLEQh3NS9ZBQ5OCvTwyFkQmyRIAA9SnYqkLL9cLvn65YchT4PU09IzLkR0A2c/kuPhXbWNtjFWwRv9tVSqsihJdJmiS/VZRtlRvYXB14//jWuKv89C7VTcNSDxzbXPOz3niYfsB7TjYy9yyk0h3bz2E6BI/itbwxQRSWe3lknn7s2crVvN24Tlg1ZRqT6fPAyLBzYpsQem1oeHQoNk11nM7C0u2BSoqLSzq9K4RPhwIf58BYIkEpIRJDKxqrqFfD3Or4DJKU8xGKydcSJE23GnuaR8cuz2rqxIfUxEB6BDDGfUSUwIDAQABAoIBACymxvWkY2RAo2H1E9AyvEu+epS5jIqmptDl8Ge72TRIH3okSeE1euTYydEauEh6S6S4Oq8rarp/uy38+PVPl+K6OBFCKkPHMs2FiO/3Z3umaIZSwsbds0RpbZWdLjAacDFQKZEuqOFiYutLiR0xiz0KKEp5rzxgQJpVoQ1cGECsTHcbZhviY/gs3p1g2fMVF2MOtLHc40VkxiWVnz66G88TvYleOK96eqUYULpbRAJaykFe0Y8TU9/oUDEsdxIj7bo+Ru+ZSO2DXkItlmsdPhkEyPq4wfNyYrcsRoLVHCqIrMWJx1Rlu5KxG4sqUErtSm9i621OZDMbaS/Pv4GKWgkCgYEA2JXt5nWSOGzpIVzDMDo3nK4EGzXu7JW6V+Dh9u9AVPn27ozJOEM6tFggA6ELxpIocCNWzZc0b5/J5Qn/Qdw6YDSIaXmK4RJMoOdrsZLNKuT6m24QS1efJXJy+p2GUzrbPpEg4e3jJXElKn0DsciO84OFR8b1P8dKMBb3FmmKpXUCgYEAxymg3cybOnKKGg8+J6IAgzohVOE9NbzFfgEjM64u2S0Ku8IY1Znst4zpisAewk8yc8B0O3XX1SRRCuB2CJBqJjcMqeZaJBTRjyc2LOdt+1waASa+VSzI5rIEiKGxOCmu+BfkO7b+UJKDtBoXVqBGQtOrq/voI34pfSS9SmE7N6cCgYAMUtObhlsQjNnjBRUyHE3nw1sGdVYn7gkRUQFqfIiLjUGIp0gXxHOFqXIA4tv5q31TjB83SYA5Tb0+JAh7Jd3IdZTBc6H8Vn83tJNDIlg8NZUw3N1efBjZF58FNYtcFwA8miNl15RSIBL+TOi15/SCVJxzzhVMULme7N+YTd8OtQKBgE0OIhsuanB2mE/0zctvtlsPRo4chx4fZxmVPxVjsuR7tMdoFUuvPhLWBhWUt1Healq2f0HyGgtw/ZoDticiGK+oZNHnOcDz/RAxz5gYAklaHQWNA97YcPIwtehXBsX/+p4qQDeKWWK7DRHFdnohkI2Sb70evXXd/hdY+5Ongs3JAoGAQWLpUxUQUUi90ZKuug4TxMyPNbCe+v64Dwr1AzQrb4ripFHLQjCW+KjNQ6mnemLJBU1oxNO+Ria5OHdTG8RCkmUmBtV1wPpyqq302E2UFKz0ndgWybv8/PF8STkcVzLItgvSvPvAXD1sCzMkrZCnPJqSG4yosRL3LzET3cr00Xc=
ddefbb08-ee17-4326-a18f-1224a6306848	62e72a12-9222-4b45-b603-7180fde33182	keyUse	SIG
33619352-8cf7-4bf7-b931-e6e6f3fbc81c	62e72a12-9222-4b45-b603-7180fde33182	certificate	MIICmzCCAYMCBgGh+UZKBzANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMTQwMzE1WhcNMzYxMTIwMTQwNDU1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCof8QKmoa1hCTjx03ktWAo9fdow2uJHrJiVLf8wsRCHc1L1kFDk4K9PDIWRCbJEgAD1KdiqQsv1wu+frlhyFPg9TT0jMuRHQDZz+S4+FdtY22MVbBG/21VKqyKEl0maJL9VlG2VG9hcHXj/+Na4q/z0LtVNw1IPHNtc87PeeJh+wHtONjL3LKTSHdvPYToEj+K1vDFBFJZ7eWSefuzZytW83bhOWDVlGpPp88DIsHNimxB6bWh4dCg2TXWczsLS7YFKiotLOr0rhE+HAh/nwFgiQSkhEkMrGquoV8Pc6vgMkpTzEYrJ1xIkTbcae5pHxy7PaurEh9TEQHoEMMZ9RJTAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAG51NPD9QPeexFAlqVT6ySS3kYeX2UDgpSN1XLhe8Y7ithHn0Nmi7v9yk1g+xiBUGkgLYSM/5DV6iVfB4Pekof1ayRfWq/dsDWkCdqVczO6fxLfpSjRXPYj3mk3Ti2NEAHkv/UDCOpHX1Mgcm8s2YsnZyb7NBge5vFpFZqTcmDxltWO+pK7SIOTv8yg1N5yLio5/25jpSLf7Oy4rQE5csPB5RQIsLDqwuzUbvV1MaJpUyhg9dp+jOQ/++zOJQzlJE2UdsFC4yyj5wwJ3vm7nOWTlVcAicHqKLhAHeBQ0GbVQd0rMHI60EjcyF30Zfr6AeOu3xA89hT3JTcFxoN3lYb0=
b2355195-a86e-4767-b30d-a0292fa8160f	62e72a12-9222-4b45-b603-7180fde33182	priority	100
\.


--
-- Data for Name: composite_role; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.composite_role (composite, child_role) FROM stdin;
9818cec3-ad29-49d4-93ed-d91c709f28f9	c6c852cf-a60b-427d-8c83-0499cb47d778
9818cec3-ad29-49d4-93ed-d91c709f28f9	6566fce0-64f6-4efe-93ba-773949ea4f39
9818cec3-ad29-49d4-93ed-d91c709f28f9	f887d619-431e-4c8a-ae20-66ee95e02913
9818cec3-ad29-49d4-93ed-d91c709f28f9	66d736ab-7ee7-447a-b97f-995f255aa7da
9818cec3-ad29-49d4-93ed-d91c709f28f9	a0fe8d5d-995c-4411-b9c8-5827ae498e26
9818cec3-ad29-49d4-93ed-d91c709f28f9	6fdc9ca8-7251-4cee-b5a2-645921429ccb
9818cec3-ad29-49d4-93ed-d91c709f28f9	209d40d6-7b95-4f8c-84dc-3b21d4cb660e
9818cec3-ad29-49d4-93ed-d91c709f28f9	90d85ce5-7507-417f-b8c9-035fc5bb4dee
9818cec3-ad29-49d4-93ed-d91c709f28f9	9ce9233e-aa88-4688-b6cd-1798197b178d
9818cec3-ad29-49d4-93ed-d91c709f28f9	88ddf6d0-e6ce-4b00-b351-a8aee5f6a1f8
9818cec3-ad29-49d4-93ed-d91c709f28f9	cfd23f60-bed6-420e-8604-69841697f0b0
9818cec3-ad29-49d4-93ed-d91c709f28f9	71dab98b-86c4-4806-9d6a-ebb9464b486e
9818cec3-ad29-49d4-93ed-d91c709f28f9	16f6a30f-333a-4bfe-af1d-64ef49243c4d
9818cec3-ad29-49d4-93ed-d91c709f28f9	33d465b8-ac4f-4cd5-b4a5-37a6b508d02f
9818cec3-ad29-49d4-93ed-d91c709f28f9	2716d558-7252-46e1-bbd1-6314895491c4
9818cec3-ad29-49d4-93ed-d91c709f28f9	069b3015-a585-4786-853e-c04afe012364
9818cec3-ad29-49d4-93ed-d91c709f28f9	1db21056-1624-4be4-b604-643eb0dcfc34
9818cec3-ad29-49d4-93ed-d91c709f28f9	3cef5ed2-73ab-4b19-9c3d-de3b6259d83d
66d736ab-7ee7-447a-b97f-995f255aa7da	2716d558-7252-46e1-bbd1-6314895491c4
66d736ab-7ee7-447a-b97f-995f255aa7da	3cef5ed2-73ab-4b19-9c3d-de3b6259d83d
7b4ff21c-d371-4a55-ab1d-da82f5e55604	1241c69f-5259-45aa-941b-494f5a158bf9
a0fe8d5d-995c-4411-b9c8-5827ae498e26	069b3015-a585-4786-853e-c04afe012364
7b4ff21c-d371-4a55-ab1d-da82f5e55604	1082165a-c11d-4b4e-b559-d8f1329ea696
1082165a-c11d-4b4e-b559-d8f1329ea696	4e6f0ca2-45c0-46b6-a99d-dadf9e9532c6
c425226e-efed-46a6-b010-3f3b514a9d9b	ac544eb8-6a7c-4d24-9c56-a59ea1243835
9818cec3-ad29-49d4-93ed-d91c709f28f9	35053180-9d9d-422d-904b-fbebe7552a2d
7b4ff21c-d371-4a55-ab1d-da82f5e55604	3df85e89-0b62-4c59-a9c7-1f5b7fadb683
7b4ff21c-d371-4a55-ab1d-da82f5e55604	1123c1d3-9ff6-4743-ad6c-bbe11a305aeb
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
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/jpa-changelog-1.0.0.Final.xml	2026-11-20 14:04:52.656314	1	EXECUTED	9:6f1016664e21e16d26517a4418f5e3df	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.23.2	\N	\N	5183492188
1.0.0.Final-KEYCLOAK-5461	sthorger@redhat.com	META-INF/db2-jpa-changelog-1.0.0.Final.xml	2026-11-20 14:04:52.685168	2	MARK_RAN	9:828775b1596a07d1200ba1d49e5e3941	createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...		\N	4.23.2	\N	\N	5183492188
1.1.0.Beta1	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Beta1.xml	2026-11-20 14:04:52.724498	3	EXECUTED	9:5f090e44a7d595883c1fb61f4b41fd38	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...		\N	4.23.2	\N	\N	5183492188
1.1.0.Final	sthorger@redhat.com	META-INF/jpa-changelog-1.1.0.Final.xml	2026-11-20 14:04:52.732281	4	EXECUTED	9:c07e577387a3d2c04d1adc9aaad8730e	renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY		\N	4.23.2	\N	\N	5183492188
1.2.0.Beta1	psilva@redhat.com	META-INF/jpa-changelog-1.2.0.Beta1.xml	2026-11-20 14:04:52.81569	5	EXECUTED	9:b68ce996c655922dbcd2fe6b6ae72686	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.23.2	\N	\N	5183492188
1.2.0.Beta1	psilva@redhat.com	META-INF/db2-jpa-changelog-1.2.0.Beta1.xml	2026-11-20 14:04:52.828361	6	MARK_RAN	9:543b5c9989f024fe35c6f6c5a97de88e	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...		\N	4.23.2	\N	\N	5183492188
1.2.0.RC1	bburke@redhat.com	META-INF/jpa-changelog-1.2.0.CR1.xml	2026-11-20 14:04:52.908639	7	EXECUTED	9:765afebbe21cf5bbca048e632df38336	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.23.2	\N	\N	5183492188
1.2.0.RC1	bburke@redhat.com	META-INF/db2-jpa-changelog-1.2.0.CR1.xml	2026-11-20 14:04:52.925502	8	MARK_RAN	9:db4a145ba11a6fdaefb397f6dbf829a1	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...		\N	4.23.2	\N	\N	5183492188
1.2.0.Final	keycloak	META-INF/jpa-changelog-1.2.0.Final.xml	2026-11-20 14:04:52.933573	9	EXECUTED	9:9d05c7be10cdb873f8bcb41bc3a8ab23	update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT		\N	4.23.2	\N	\N	5183492188
1.3.0	bburke@redhat.com	META-INF/jpa-changelog-1.3.0.xml	2026-11-20 14:04:53.006511	10	EXECUTED	9:18593702353128d53111f9b1ff0b82b8	delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...		\N	4.23.2	\N	\N	5183492188
1.4.0	bburke@redhat.com	META-INF/jpa-changelog-1.4.0.xml	2026-11-20 14:04:53.059407	11	EXECUTED	9:6122efe5f090e41a85c0f1c9e52cbb62	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.23.2	\N	\N	5183492188
1.4.0	bburke@redhat.com	META-INF/db2-jpa-changelog-1.4.0.xml	2026-11-20 14:04:53.070669	12	MARK_RAN	9:e1ff28bf7568451453f844c5d54bb0b5	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.23.2	\N	\N	5183492188
1.5.0	bburke@redhat.com	META-INF/jpa-changelog-1.5.0.xml	2026-11-20 14:04:53.091714	13	EXECUTED	9:7af32cd8957fbc069f796b61217483fd	delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...		\N	4.23.2	\N	\N	5183492188
1.6.1_from15	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:04:53.115044	14	EXECUTED	9:6005e15e84714cd83226bf7879f54190	addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...		\N	4.23.2	\N	\N	5183492188
1.6.1_from16-pre	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:04:53.121584	15	MARK_RAN	9:bf656f5a2b055d07f314431cae76f06c	delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION		\N	4.23.2	\N	\N	5183492188
1.6.1_from16	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:04:53.129354	16	MARK_RAN	9:f8dadc9284440469dcf71e25ca6ab99b	dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...		\N	4.23.2	\N	\N	5183492188
1.6.1	mposolda@redhat.com	META-INF/jpa-changelog-1.6.1.xml	2026-11-20 14:04:53.132812	17	EXECUTED	9:d41d8cd98f00b204e9800998ecf8427e	empty		\N	4.23.2	\N	\N	5183492188
1.7.0	bburke@redhat.com	META-INF/jpa-changelog-1.7.0.xml	2026-11-20 14:04:53.172671	18	EXECUTED	9:3368ff0be4c2855ee2dd9ca813b38d8e	createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...		\N	4.23.2	\N	\N	5183492188
1.8.0	mposolda@redhat.com	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 14:04:53.216347	19	EXECUTED	9:8ac2fb5dd030b24c0570a763ed75ed20	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.23.2	\N	\N	5183492188
1.8.0-2	keycloak	META-INF/jpa-changelog-1.8.0.xml	2026-11-20 14:04:53.227499	20	EXECUTED	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.23.2	\N	\N	5183492188
1.8.0	mposolda@redhat.com	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 14:04:53.238311	21	MARK_RAN	9:831e82914316dc8a57dc09d755f23c51	addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...		\N	4.23.2	\N	\N	5183492188
1.8.0-2	keycloak	META-INF/db2-jpa-changelog-1.8.0.xml	2026-11-20 14:04:53.247545	22	MARK_RAN	9:f91ddca9b19743db60e3057679810e6c	dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL		\N	4.23.2	\N	\N	5183492188
1.9.0	mposolda@redhat.com	META-INF/jpa-changelog-1.9.0.xml	2026-11-20 14:04:53.275231	23	EXECUTED	9:bc3d0f9e823a69dc21e23e94c7a94bb1	update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...		\N	4.23.2	\N	\N	5183492188
1.9.1	keycloak	META-INF/jpa-changelog-1.9.1.xml	2026-11-20 14:04:53.284831	24	EXECUTED	9:c9999da42f543575ab790e76439a2679	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.23.2	\N	\N	5183492188
1.9.1	keycloak	META-INF/db2-jpa-changelog-1.9.1.xml	2026-11-20 14:04:53.292143	25	MARK_RAN	9:0d6c65c6f58732d81569e77b10ba301d	modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM		\N	4.23.2	\N	\N	5183492188
1.9.2	keycloak	META-INF/jpa-changelog-1.9.2.xml	2026-11-20 14:04:53.306311	26	EXECUTED	9:fc576660fc016ae53d2d4778d84d86d0	createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...		\N	4.23.2	\N	\N	5183492188
authz-2.0.0	psilva@redhat.com	META-INF/jpa-changelog-authz-2.0.0.xml	2026-11-20 14:04:53.360901	27	EXECUTED	9:43ed6b0da89ff77206289e87eaa9c024	createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...		\N	4.23.2	\N	\N	5183492188
authz-2.5.1	psilva@redhat.com	META-INF/jpa-changelog-authz-2.5.1.xml	2026-11-20 14:04:53.369437	28	EXECUTED	9:44bae577f551b3738740281eceb4ea70	update tableName=RESOURCE_SERVER_POLICY		\N	4.23.2	\N	\N	5183492188
2.1.0-KEYCLOAK-5461	bburke@redhat.com	META-INF/jpa-changelog-2.1.0.xml	2026-11-20 14:04:53.405044	29	EXECUTED	9:bd88e1f833df0420b01e114533aee5e8	createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...		\N	4.23.2	\N	\N	5183492188
2.2.0	bburke@redhat.com	META-INF/jpa-changelog-2.2.0.xml	2026-11-20 14:04:53.421247	30	EXECUTED	9:a7022af5267f019d020edfe316ef4371	addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...		\N	4.23.2	\N	\N	5183492188
2.3.0	bburke@redhat.com	META-INF/jpa-changelog-2.3.0.xml	2026-11-20 14:04:53.440376	31	EXECUTED	9:fc155c394040654d6a79227e56f5e25a	createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...		\N	4.23.2	\N	\N	5183492188
2.4.0	bburke@redhat.com	META-INF/jpa-changelog-2.4.0.xml	2026-11-20 14:04:53.451407	32	EXECUTED	9:eac4ffb2a14795e5dc7b426063e54d88	customChange		\N	4.23.2	\N	\N	5183492188
2.5.0	bburke@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:53.460595	33	EXECUTED	9:54937c05672568c4c64fc9524c1e9462	customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION		\N	4.23.2	\N	\N	5183492188
2.5.0-unicode-oracle	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:53.468979	34	MARK_RAN	9:3a32bace77c84d7678d035a7f5a8084e	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.23.2	\N	\N	5183492188
2.5.0-unicode-other-dbs	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:53.494563	35	EXECUTED	9:33d72168746f81f98ae3a1e8e0ca3554	modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...		\N	4.23.2	\N	\N	5183492188
2.5.0-duplicate-email-support	slawomir@dabek.name	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:53.507024	36	EXECUTED	9:61b6d3d7a4c0e0024b0c839da283da0c	addColumn tableName=REALM		\N	4.23.2	\N	\N	5183492188
2.5.0-unique-group-names	hmlnarik@redhat.com	META-INF/jpa-changelog-2.5.0.xml	2026-11-20 14:04:53.519792	37	EXECUTED	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.23.2	\N	\N	5183492188
2.5.1	bburke@redhat.com	META-INF/jpa-changelog-2.5.1.xml	2026-11-20 14:04:53.527268	38	EXECUTED	9:a2b870802540cb3faa72098db5388af3	addColumn tableName=FED_USER_CONSENT		\N	4.23.2	\N	\N	5183492188
3.0.0	bburke@redhat.com	META-INF/jpa-changelog-3.0.0.xml	2026-11-20 14:04:53.540324	39	EXECUTED	9:132a67499ba24bcc54fb5cbdcfe7e4c0	addColumn tableName=IDENTITY_PROVIDER		\N	4.23.2	\N	\N	5183492188
3.2.0-fix	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:04:53.548089	40	MARK_RAN	9:938f894c032f5430f2b0fafb1a243462	addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS		\N	4.23.2	\N	\N	5183492188
3.2.0-fix-with-keycloak-5416	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:04:53.552809	41	MARK_RAN	9:845c332ff1874dc5d35974b0babf3006	dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS		\N	4.23.2	\N	\N	5183492188
3.2.0-fix-offline-sessions	hmlnarik	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:04:53.562099	42	EXECUTED	9:fc86359c079781adc577c5a217e4d04c	customChange		\N	4.23.2	\N	\N	5183492188
3.2.0-fixed	keycloak	META-INF/jpa-changelog-3.2.0.xml	2026-11-20 14:04:53.617841	43	EXECUTED	9:59a64800e3c0d09b825f8a3b444fa8f4	addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...		\N	4.23.2	\N	\N	5183492188
3.3.0	keycloak	META-INF/jpa-changelog-3.3.0.xml	2026-11-20 14:04:53.629155	44	EXECUTED	9:d48d6da5c6ccf667807f633fe489ce88	addColumn tableName=USER_ENTITY		\N	4.23.2	\N	\N	5183492188
authz-3.4.0.CR1-resource-server-pk-change-part1	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:53.641639	45	EXECUTED	9:dde36f7973e80d71fceee683bc5d2951	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE		\N	4.23.2	\N	\N	5183492188
authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:53.651342	46	EXECUTED	9:b855e9b0a406b34fa323235a0cf4f640	customChange		\N	4.23.2	\N	\N	5183492188
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:53.65492	47	MARK_RAN	9:51abbacd7b416c50c4421a8cabf7927e	dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE		\N	4.23.2	\N	\N	5183492188
authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:53.69332	48	EXECUTED	9:bdc99e567b3398bac83263d375aad143	addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...		\N	4.23.2	\N	\N	5183492188
authn-3.4.0.CR1-refresh-token-max-reuse	glavoie@gmail.com	META-INF/jpa-changelog-authz-3.4.0.CR1.xml	2026-11-20 14:04:53.704641	49	EXECUTED	9:d198654156881c46bfba39abd7769e69	addColumn tableName=REALM		\N	4.23.2	\N	\N	5183492188
3.4.0	keycloak	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 14:04:53.731852	50	EXECUTED	9:cfdd8736332ccdd72c5256ccb42335db	addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...		\N	4.23.2	\N	\N	5183492188
3.4.0-KEYCLOAK-5230	hmlnarik@redhat.com	META-INF/jpa-changelog-3.4.0.xml	2026-11-20 14:04:53.750333	51	EXECUTED	9:7c84de3d9bd84d7f077607c1a4dcb714	createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...		\N	4.23.2	\N	\N	5183492188
3.4.1	psilva@redhat.com	META-INF/jpa-changelog-3.4.1.xml	2026-11-20 14:04:53.765742	52	EXECUTED	9:5a6bb36cbefb6a9d6928452c0852af2d	modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.23.2	\N	\N	5183492188
3.4.2	keycloak	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 14:04:53.772304	53	EXECUTED	9:8f23e334dbc59f82e0a328373ca6ced0	update tableName=REALM		\N	4.23.2	\N	\N	5183492188
3.4.2-KEYCLOAK-5172	mkanis@redhat.com	META-INF/jpa-changelog-3.4.2.xml	2026-11-20 14:04:53.779098	54	EXECUTED	9:9156214268f09d970cdf0e1564d866af	update tableName=CLIENT		\N	4.23.2	\N	\N	5183492188
4.0.0-KEYCLOAK-6335	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:04:53.790216	55	EXECUTED	9:db806613b1ed154826c02610b7dbdf74	createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS		\N	4.23.2	\N	\N	5183492188
4.0.0-CLEANUP-UNUSED-TABLE	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:04:53.795406	56	EXECUTED	9:229a041fb72d5beac76bb94a5fa709de	dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING		\N	4.23.2	\N	\N	5183492188
4.0.0-KEYCLOAK-6228	bburke@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:04:53.817057	57	EXECUTED	9:079899dade9c1e683f26b2aa9ca6ff04	dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...		\N	4.23.2	\N	\N	5183492188
4.0.0-KEYCLOAK-5579-fixed	mposolda@redhat.com	META-INF/jpa-changelog-4.0.0.xml	2026-11-20 14:04:53.89259	58	EXECUTED	9:139b79bcbbfe903bb1c2d2a4dbf001d9	dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...		\N	4.23.2	\N	\N	5183492188
authz-4.0.0.CR1	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.CR1.xml	2026-11-20 14:04:53.913849	59	EXECUTED	9:b55738ad889860c625ba2bf483495a04	createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...		\N	4.23.2	\N	\N	5183492188
authz-4.0.0.Beta3	psilva@redhat.com	META-INF/jpa-changelog-authz-4.0.0.Beta3.xml	2026-11-20 14:04:53.925503	60	EXECUTED	9:e0057eac39aa8fc8e09ac6cfa4ae15fe	addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY		\N	4.23.2	\N	\N	5183492188
authz-4.2.0.Final	mhajas@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 14:04:53.943082	61	EXECUTED	9:42a33806f3a0443fe0e7feeec821326c	createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...		\N	4.23.2	\N	\N	5183492188
authz-4.2.0.Final-KEYCLOAK-9944	hmlnarik@redhat.com	META-INF/jpa-changelog-authz-4.2.0.Final.xml	2026-11-20 14:04:53.956351	62	EXECUTED	9:9968206fca46eecc1f51db9c024bfe56	addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS		\N	4.23.2	\N	\N	5183492188
4.2.0-KEYCLOAK-6313	wadahiro@gmail.com	META-INF/jpa-changelog-4.2.0.xml	2026-11-20 14:04:53.970526	63	EXECUTED	9:92143a6daea0a3f3b8f598c97ce55c3d	addColumn tableName=REQUIRED_ACTION_PROVIDER		\N	4.23.2	\N	\N	5183492188
4.3.0-KEYCLOAK-7984	wadahiro@gmail.com	META-INF/jpa-changelog-4.3.0.xml	2026-11-20 14:04:53.979106	64	EXECUTED	9:82bab26a27195d889fb0429003b18f40	update tableName=REQUIRED_ACTION_PROVIDER		\N	4.23.2	\N	\N	5183492188
4.6.0-KEYCLOAK-7950	psilva@redhat.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 14:04:53.984506	65	EXECUTED	9:e590c88ddc0b38b0ae4249bbfcb5abc3	update tableName=RESOURCE_SERVER_RESOURCE		\N	4.23.2	\N	\N	5183492188
4.6.0-KEYCLOAK-8377	keycloak	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 14:04:54.006368	66	EXECUTED	9:5c1f475536118dbdc38d5d7977950cc0	createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...		\N	4.23.2	\N	\N	5183492188
4.6.0-KEYCLOAK-8555	gideonray@gmail.com	META-INF/jpa-changelog-4.6.0.xml	2026-11-20 14:04:54.021642	67	EXECUTED	9:e7c9f5f9c4d67ccbbcc215440c718a17	createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT		\N	4.23.2	\N	\N	5183492188
4.7.0-KEYCLOAK-1267	sguilhen@redhat.com	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 14:04:54.033789	68	EXECUTED	9:88e0bfdda924690d6f4e430c53447dd5	addColumn tableName=REALM		\N	4.23.2	\N	\N	5183492188
4.7.0-KEYCLOAK-7275	keycloak	META-INF/jpa-changelog-4.7.0.xml	2026-11-20 14:04:54.051188	69	EXECUTED	9:f53177f137e1c46b6a88c59ec1cb5218	renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...		\N	4.23.2	\N	\N	5183492188
4.8.0-KEYCLOAK-8835	sguilhen@redhat.com	META-INF/jpa-changelog-4.8.0.xml	2026-11-20 14:04:54.063336	70	EXECUTED	9:a74d33da4dc42a37ec27121580d1459f	addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM		\N	4.23.2	\N	\N	5183492188
authz-7.0.0-KEYCLOAK-10443	psilva@redhat.com	META-INF/jpa-changelog-authz-7.0.0.xml	2026-11-20 14:04:54.07564	71	EXECUTED	9:fd4ade7b90c3b67fae0bfcfcb42dfb5f	addColumn tableName=RESOURCE_SERVER		\N	4.23.2	\N	\N	5183492188
8.0.0-adding-credential-columns	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:54.087692	72	EXECUTED	9:aa072ad090bbba210d8f18781b8cebf4	addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL		\N	4.23.2	\N	\N	5183492188
8.0.0-updating-credential-data-not-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:54.098024	73	EXECUTED	9:1ae6be29bab7c2aa376f6983b932be37	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.23.2	\N	\N	5183492188
8.0.0-updating-credential-data-oracle-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:54.099809	74	MARK_RAN	9:14706f286953fc9a25286dbd8fb30d97	update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL		\N	4.23.2	\N	\N	5183492188
8.0.0-credential-cleanup-fixed	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:54.122137	75	EXECUTED	9:2b9cc12779be32c5b40e2e67711a218b	dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...		\N	4.23.2	\N	\N	5183492188
8.0.0-resource-tag-support	keycloak	META-INF/jpa-changelog-8.0.0.xml	2026-11-20 14:04:54.133678	76	EXECUTED	9:91fa186ce7a5af127a2d7a91ee083cc5	addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL		\N	4.23.2	\N	\N	5183492188
9.0.0-always-display-client	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:04:54.147198	77	EXECUTED	9:6335e5c94e83a2639ccd68dd24e2e5ad	addColumn tableName=CLIENT		\N	4.23.2	\N	\N	5183492188
9.0.0-drop-constraints-for-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:04:54.154468	78	MARK_RAN	9:6bdb5658951e028bfe16fa0a8228b530	dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...		\N	4.23.2	\N	\N	5183492188
9.0.0-increase-column-size-federated-fk	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:04:54.179905	79	EXECUTED	9:d5bc15a64117ccad481ce8792d4c608f	modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...		\N	4.23.2	\N	\N	5183492188
9.0.0-recreate-constraints-after-column-increase	keycloak	META-INF/jpa-changelog-9.0.0.xml	2026-11-20 14:04:54.186933	80	MARK_RAN	9:077cba51999515f4d3e7ad5619ab592c	addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...		\N	4.23.2	\N	\N	5183492188
9.0.1-add-index-to-client.client_id	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:54.201368	81	EXECUTED	9:be969f08a163bf47c6b9e9ead8ac2afb	createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT		\N	4.23.2	\N	\N	5183492188
9.0.1-KEYCLOAK-12579-drop-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:54.202552	82	MARK_RAN	9:6d3bb4408ba5a72f39bd8a0b301ec6e3	dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.23.2	\N	\N	5183492188
9.0.1-KEYCLOAK-12579-add-not-null-constraint	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:54.211359	83	EXECUTED	9:966bda61e46bebf3cc39518fbed52fa7	addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP		\N	4.23.2	\N	\N	5183492188
9.0.1-KEYCLOAK-12579-recreate-constraints	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:54.212704	84	MARK_RAN	9:8dcac7bdf7378e7d823cdfddebf72fda	addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP		\N	4.23.2	\N	\N	5183492188
9.0.1-add-index-to-events	keycloak	META-INF/jpa-changelog-9.0.1.xml	2026-11-20 14:04:54.227857	85	EXECUTED	9:7d93d602352a30c0c317e6a609b56599	createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY		\N	4.23.2	\N	\N	5183492188
map-remove-ri	keycloak	META-INF/jpa-changelog-11.0.0.xml	2026-11-20 14:04:54.238765	86	EXECUTED	9:71c5969e6cdd8d7b6f47cebc86d37627	dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9		\N	4.23.2	\N	\N	5183492188
map-remove-ri	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 14:04:54.254124	87	EXECUTED	9:a9ba7d47f065f041b7da856a81762021	dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...		\N	4.23.2	\N	\N	5183492188
12.1.0-add-realm-localization-table	keycloak	META-INF/jpa-changelog-12.0.0.xml	2026-11-20 14:04:54.265379	88	EXECUTED	9:fffabce2bc01e1a8f5110d5278500065	createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS		\N	4.23.2	\N	\N	5183492188
default-roles	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:54.277595	89	EXECUTED	9:fa8a5b5445e3857f4b010bafb5009957	addColumn tableName=REALM; customChange		\N	4.23.2	\N	\N	5183492188
default-roles-cleanup	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:54.298049	90	EXECUTED	9:67ac3241df9a8582d591c5ed87125f39	dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES		\N	4.23.2	\N	\N	5183492188
13.0.0-KEYCLOAK-16844	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:54.305217	91	EXECUTED	9:ad1194d66c937e3ffc82386c050ba089	createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION		\N	4.23.2	\N	\N	5183492188
map-remove-ri-13.0.0	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:54.326155	92	EXECUTED	9:d9be619d94af5a2f5d07b9f003543b91	dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...		\N	4.23.2	\N	\N	5183492188
13.0.0-KEYCLOAK-17992-drop-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:54.333	93	MARK_RAN	9:544d201116a0fcc5a5da0925fbbc3bde	dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT		\N	4.23.2	\N	\N	5183492188
13.0.0-increase-column-size-federated	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:54.345151	94	EXECUTED	9:43c0c1055b6761b4b3e89de76d612ccf	modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT		\N	4.23.2	\N	\N	5183492188
13.0.0-KEYCLOAK-17992-recreate-constraints	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:54.353088	95	MARK_RAN	9:8bd711fd0330f4fe980494ca43ab1139	addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...		\N	4.23.2	\N	\N	5183492188
json-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-13.0.0.xml	2026-11-20 14:04:54.362484	96	EXECUTED	9:e07d2bc0970c348bb06fb63b1f82ddbf	addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE		\N	4.23.2	\N	\N	5183492188
14.0.0-KEYCLOAK-11019	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:54.368542	97	EXECUTED	9:24fb8611e97f29989bea412aa38d12b7	createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION		\N	4.23.2	\N	\N	5183492188
14.0.0-KEYCLOAK-18286	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:54.369712	98	MARK_RAN	9:259f89014ce2506ee84740cbf7163aa7	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.23.2	\N	\N	5183492188
14.0.0-KEYCLOAK-18286-revert	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:54.380925	99	MARK_RAN	9:04baaf56c116ed19951cbc2cca584022	dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.23.2	\N	\N	5183492188
14.0.0-KEYCLOAK-18286-supported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:54.392	100	EXECUTED	9:60ca84a0f8c94ec8c3504a5a3bc88ee8	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.23.2	\N	\N	5183492188
14.0.0-KEYCLOAK-18286-unsupported-dbs	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:54.39983	101	MARK_RAN	9:d3d977031d431db16e2c181ce49d73e9	createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES		\N	4.23.2	\N	\N	5183492188
KEYCLOAK-17267-add-index-to-user-attributes	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:54.411367	102	EXECUTED	9:0b305d8d1277f3a89a0a53a659ad274c	createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE		\N	4.23.2	\N	\N	5183492188
KEYCLOAK-18146-add-saml-art-binding-identifier	keycloak	META-INF/jpa-changelog-14.0.0.xml	2026-11-20 14:04:54.421591	103	EXECUTED	9:2c374ad2cdfe20e2905a84c8fac48460	customChange		\N	4.23.2	\N	\N	5183492188
15.0.0-KEYCLOAK-18467	keycloak	META-INF/jpa-changelog-15.0.0.xml	2026-11-20 14:04:54.429723	104	EXECUTED	9:47a760639ac597360a8219f5b768b4de	addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...		\N	4.23.2	\N	\N	5183492188
17.0.0-9562	keycloak	META-INF/jpa-changelog-17.0.0.xml	2026-11-20 14:04:54.435927	105	EXECUTED	9:a6272f0576727dd8cad2522335f5d99e	createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY		\N	4.23.2	\N	\N	5183492188
18.0.0-10625-IDX_ADMIN_EVENT_TIME	keycloak	META-INF/jpa-changelog-18.0.0.xml	2026-11-20 14:04:54.449146	106	EXECUTED	9:015479dbd691d9cc8669282f4828c41d	createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY		\N	4.23.2	\N	\N	5183492188
19.0.0-10135	keycloak	META-INF/jpa-changelog-19.0.0.xml	2026-11-20 14:04:54.45894	107	EXECUTED	9:9518e495fdd22f78ad6425cc30630221	customChange		\N	4.23.2	\N	\N	5183492188
20.0.0-12964-supported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 14:04:54.468797	108	EXECUTED	9:e5f243877199fd96bcc842f27a1656ac	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.23.2	\N	\N	5183492188
20.0.0-12964-unsupported-dbs	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 14:04:54.476436	109	MARK_RAN	9:1a6fcaa85e20bdeae0a9ce49b41946a5	createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE		\N	4.23.2	\N	\N	5183492188
client-attributes-string-accomodation-fixed	keycloak	META-INF/jpa-changelog-20.0.0.xml	2026-11-20 14:04:54.489136	110	EXECUTED	9:3f332e13e90739ed0c35b0b25b7822ca	addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES		\N	4.23.2	\N	\N	5183492188
21.0.2-17277	keycloak	META-INF/jpa-changelog-21.0.2.xml	2026-11-20 14:04:54.497607	111	EXECUTED	9:7ee1f7a3fb8f5588f171fb9a6ab623c0	customChange		\N	4.23.2	\N	\N	5183492188
21.1.0-19404	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 14:04:54.512845	112	EXECUTED	9:3d7e830b52f33676b9d64f7f2b2ea634	modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER		\N	4.23.2	\N	\N	5183492188
21.1.0-19404-2	keycloak	META-INF/jpa-changelog-21.1.0.xml	2026-11-20 14:04:54.520645	113	MARK_RAN	9:627d032e3ef2c06c0e1f73d2ae25c26c	addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...		\N	4.23.2	\N	\N	5183492188
22.0.0-17484-updated	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 14:04:54.530243	114	EXECUTED	9:90af0bfd30cafc17b9f4d6eccd92b8b3	customChange		\N	4.23.2	\N	\N	5183492188
22.0.5-24031	keycloak	META-INF/jpa-changelog-22.0.0.xml	2026-11-20 14:04:54.532674	115	MARK_RAN	9:a60d2d7b315ec2d3eba9e2f145f9df28	customChange		\N	4.23.2	\N	\N	5183492188
23.0.0-12062	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 14:04:54.545071	116	EXECUTED	9:2168fbe728fec46ae9baf15bf80927b8	addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG		\N	4.23.2	\N	\N	5183492188
23.0.0-17258	keycloak	META-INF/jpa-changelog-23.0.0.xml	2026-11-20 14:04:54.559251	117	EXECUTED	9:36506d679a83bbfda85a27ea1864dca8	addColumn tableName=EVENT_ENTITY		\N	4.23.2	\N	\N	5183492188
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
b1643038-9af1-4d11-916e-334265f18198	33104b1a-f7fd-49e8-bd4b-4a2d1b4d6bad	f
b1643038-9af1-4d11-916e-334265f18198	16368401-266e-44bb-949e-f213a97aa67b	t
b1643038-9af1-4d11-916e-334265f18198	ec5fc3a2-aa69-4939-b053-8890d8542871	t
b1643038-9af1-4d11-916e-334265f18198	e3f0e94e-14ec-448d-8103-2c0cbb6a3105	t
b1643038-9af1-4d11-916e-334265f18198	383ad279-d900-4e50-8c52-f1e85b1ff675	f
b1643038-9af1-4d11-916e-334265f18198	e5f4c2ba-af02-470e-ab8c-eefc273b62e3	f
b1643038-9af1-4d11-916e-334265f18198	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58	t
b1643038-9af1-4d11-916e-334265f18198	d8be6413-11b1-43b4-87b2-b7eb53f65dfd	t
b1643038-9af1-4d11-916e-334265f18198	54f9f642-e58a-4858-9781-4c6ba4dfd85e	f
b1643038-9af1-4d11-916e-334265f18198	1cabb473-2e06-49c0-b255-ec5b865c31e6	t
\.


--
-- Data for Name: event_entity; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.event_entity (id, client_id, details_json, error, ip_address, realm_id, session_id, event_time, type, user_id, details_json_long_value) FROM stdin;
\.


--
-- Data for Name: fed_user_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.fed_user_attribute (id, name, user_id, realm_id, storage_provider_id, value) FROM stdin;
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
terms_and_conditions	user-1	b1643038-9af1-4d11-916e-334265f18198	\N
VERIFY_EMAIL	user-1	b1643038-9af1-4d11-916e-334265f18198	\N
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
idp-1	f	a	oidc	f	f	b1643038-9af1-4d11-916e-334265f18198	t	f	\N	\N	\N	f
idp-2	f	b	oidc	f	f	b1643038-9af1-4d11-916e-334265f18198	t	f	\N	\N	\N	f
idp-3	f	c	oidc	f	f	b1643038-9af1-4d11-916e-334265f18198	t	f	\N	\N	\N	f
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
7b4ff21c-d371-4a55-ab1d-da82f5e55604	b1643038-9af1-4d11-916e-334265f18198	f	${role_default-roles}	default-roles-master	b1643038-9af1-4d11-916e-334265f18198	\N	\N
9818cec3-ad29-49d4-93ed-d91c709f28f9	b1643038-9af1-4d11-916e-334265f18198	f	${role_admin}	admin	b1643038-9af1-4d11-916e-334265f18198	\N	\N
c6c852cf-a60b-427d-8c83-0499cb47d778	b1643038-9af1-4d11-916e-334265f18198	f	${role_create-realm}	create-realm	b1643038-9af1-4d11-916e-334265f18198	\N	\N
6566fce0-64f6-4efe-93ba-773949ea4f39	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_create-client}	create-client	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
f887d619-431e-4c8a-ae20-66ee95e02913	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_view-realm}	view-realm	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
66d736ab-7ee7-447a-b97f-995f255aa7da	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_view-users}	view-users	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
a0fe8d5d-995c-4411-b9c8-5827ae498e26	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_view-clients}	view-clients	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
6fdc9ca8-7251-4cee-b5a2-645921429ccb	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_view-events}	view-events	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
209d40d6-7b95-4f8c-84dc-3b21d4cb660e	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_view-identity-providers}	view-identity-providers	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
90d85ce5-7507-417f-b8c9-035fc5bb4dee	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_view-authorization}	view-authorization	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
9ce9233e-aa88-4688-b6cd-1798197b178d	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_manage-realm}	manage-realm	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
88ddf6d0-e6ce-4b00-b351-a8aee5f6a1f8	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_manage-users}	manage-users	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
cfd23f60-bed6-420e-8604-69841697f0b0	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_manage-clients}	manage-clients	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
71dab98b-86c4-4806-9d6a-ebb9464b486e	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_manage-events}	manage-events	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
16f6a30f-333a-4bfe-af1d-64ef49243c4d	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_manage-identity-providers}	manage-identity-providers	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
33d465b8-ac4f-4cd5-b4a5-37a6b508d02f	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_manage-authorization}	manage-authorization	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
2716d558-7252-46e1-bbd1-6314895491c4	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_query-users}	query-users	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
069b3015-a585-4786-853e-c04afe012364	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_query-clients}	query-clients	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
1db21056-1624-4be4-b604-643eb0dcfc34	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_query-realms}	query-realms	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
3cef5ed2-73ab-4b19-9c3d-de3b6259d83d	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_query-groups}	query-groups	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
1241c69f-5259-45aa-941b-494f5a158bf9	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	t	${role_view-profile}	view-profile	b1643038-9af1-4d11-916e-334265f18198	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	\N
1082165a-c11d-4b4e-b559-d8f1329ea696	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	t	${role_manage-account}	manage-account	b1643038-9af1-4d11-916e-334265f18198	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	\N
4e6f0ca2-45c0-46b6-a99d-dadf9e9532c6	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	t	${role_manage-account-links}	manage-account-links	b1643038-9af1-4d11-916e-334265f18198	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	\N
1e5dfec3-6ea3-44a2-8ccc-e2502921f212	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	t	${role_view-applications}	view-applications	b1643038-9af1-4d11-916e-334265f18198	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	\N
ac544eb8-6a7c-4d24-9c56-a59ea1243835	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	t	${role_view-consent}	view-consent	b1643038-9af1-4d11-916e-334265f18198	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	\N
c425226e-efed-46a6-b010-3f3b514a9d9b	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	t	${role_manage-consent}	manage-consent	b1643038-9af1-4d11-916e-334265f18198	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	\N
0d86a08c-0c9c-4ab0-bbf2-ce7493e8d5df	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	t	${role_view-groups}	view-groups	b1643038-9af1-4d11-916e-334265f18198	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	\N
60c28c80-5c33-4b3d-91c5-311438123852	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	t	${role_delete-account}	delete-account	b1643038-9af1-4d11-916e-334265f18198	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	\N
d1218b27-6cce-487b-9677-76307020e34d	f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	t	${role_read-token}	read-token	b1643038-9af1-4d11-916e-334265f18198	f282d5b7-2ea4-4aa3-a9b1-a5192b012a4e	\N
35053180-9d9d-422d-904b-fbebe7552a2d	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	t	${role_impersonation}	impersonation	b1643038-9af1-4d11-916e-334265f18198	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	\N
3df85e89-0b62-4c59-a9c7-1f5b7fadb683	b1643038-9af1-4d11-916e-334265f18198	f	${role_offline-access}	offline_access	b1643038-9af1-4d11-916e-334265f18198	\N	\N
1123c1d3-9ff6-4743-ad6c-bbe11a305aeb	b1643038-9af1-4d11-916e-334265f18198	f	${role_uma_authorization}	uma_authorization	b1643038-9af1-4d11-916e-334265f18198	\N	\N
\.


--
-- Data for Name: migration_model; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.migration_model (id, version, update_time) FROM stdin;
yoakd	23.0.7	1795183494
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
94d6b166-774d-4f93-b94f-e6a9bf45b91b	audience resolve	openid-connect	oidc-audience-resolve-mapper	4eb969cc-fe17-4986-acf5-bb1eea9f6346	\N
413ec3b8-bf59-41a8-b3f8-108868a51857	locale	openid-connect	oidc-usermodel-attribute-mapper	e28e96bc-e38a-48a3-b942-0a2e5f5c4661	\N
ced9d8f3-fb5f-4f3b-9d3a-f4868699074a	role list	saml	saml-role-list-mapper	\N	16368401-266e-44bb-949e-f213a97aa67b
9a5afbe0-944d-4681-98c0-bb7f0fc0ca28	full name	openid-connect	oidc-full-name-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
05775cab-cbbd-4ab5-8039-dd7f0e0f31ea	family name	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
d1cdf38a-79d7-4c9a-930b-8f55e8658d61	given name	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
2e235b35-cfe0-42cc-9cf2-7696874f0443	middle name	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
1e4ef9a9-83cf-42ed-af56-ce2df1c9c3a8	nickname	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
d67c36f0-b692-4784-b090-7e8346741879	username	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
1ccf3a29-c6d5-48a1-bf69-fd0706f3ff0d	profile	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
313ab06a-e93f-4423-af18-bff09b83be67	picture	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
3849aab1-a896-4d11-b945-f239652ae099	website	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
9d34c361-ce53-47f8-b10a-8a0b32bfdc9b	gender	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
b80bc73c-9562-4b01-8403-b62b085d8a0d	birthdate	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
5cdd6f00-6149-46d7-8b30-31bbcdeb2556	zoneinfo	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
20281e60-749f-4f2f-b1e7-4e24955baca9	locale	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
c803fb47-c063-455f-bcef-4ddcc451a8bd	updated at	openid-connect	oidc-usermodel-attribute-mapper	\N	ec5fc3a2-aa69-4939-b053-8890d8542871
31086253-afdd-4355-a002-5e20217c2edb	email	openid-connect	oidc-usermodel-attribute-mapper	\N	e3f0e94e-14ec-448d-8103-2c0cbb6a3105
57fefec0-47b1-478f-bc77-c279dc4ebefd	email verified	openid-connect	oidc-usermodel-property-mapper	\N	e3f0e94e-14ec-448d-8103-2c0cbb6a3105
5972581a-3fff-439f-9043-4f9aa1d9af08	address	openid-connect	oidc-address-mapper	\N	383ad279-d900-4e50-8c52-f1e85b1ff675
74be1657-8c34-4a78-a9fa-7dd614ab324c	phone number	openid-connect	oidc-usermodel-attribute-mapper	\N	e5f4c2ba-af02-470e-ab8c-eefc273b62e3
d7b5faa7-48be-4f79-bb69-ea058d9ddfaa	phone number verified	openid-connect	oidc-usermodel-attribute-mapper	\N	e5f4c2ba-af02-470e-ab8c-eefc273b62e3
a07abebd-c387-49d7-94e7-49420b8c447d	realm roles	openid-connect	oidc-usermodel-realm-role-mapper	\N	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58
be51460d-2dc8-4177-b41c-7a48df52d527	client roles	openid-connect	oidc-usermodel-client-role-mapper	\N	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58
796778c8-9c4d-436d-80fa-22eb104c85e5	audience resolve	openid-connect	oidc-audience-resolve-mapper	\N	2ec9c2b0-8171-4b1e-bdc7-e63071e58e58
18a5bc63-8cbd-4274-b26f-c0156188b484	allowed web origins	openid-connect	oidc-allowed-origins-mapper	\N	d8be6413-11b1-43b4-87b2-b7eb53f65dfd
f9805386-66cc-4393-9ce4-a47c3a29de4c	upn	openid-connect	oidc-usermodel-attribute-mapper	\N	54f9f642-e58a-4858-9781-4c6ba4dfd85e
d0a5da10-6f62-4334-a3d4-a6e8ce1bee70	groups	openid-connect	oidc-usermodel-realm-role-mapper	\N	54f9f642-e58a-4858-9781-4c6ba4dfd85e
749b8ed5-7d5a-42fb-85e1-ab1b34f35bfb	acr loa level	openid-connect	oidc-acr-mapper	\N	1cabb473-2e06-49c0-b255-ec5b865c31e6
\.


--
-- Data for Name: protocol_mapper_config; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.protocol_mapper_config (protocol_mapper_id, value, name) FROM stdin;
413ec3b8-bf59-41a8-b3f8-108868a51857	true	introspection.token.claim
413ec3b8-bf59-41a8-b3f8-108868a51857	true	userinfo.token.claim
413ec3b8-bf59-41a8-b3f8-108868a51857	locale	user.attribute
413ec3b8-bf59-41a8-b3f8-108868a51857	true	id.token.claim
413ec3b8-bf59-41a8-b3f8-108868a51857	true	access.token.claim
413ec3b8-bf59-41a8-b3f8-108868a51857	locale	claim.name
413ec3b8-bf59-41a8-b3f8-108868a51857	String	jsonType.label
ced9d8f3-fb5f-4f3b-9d3a-f4868699074a	false	single
ced9d8f3-fb5f-4f3b-9d3a-f4868699074a	Basic	attribute.nameformat
ced9d8f3-fb5f-4f3b-9d3a-f4868699074a	Role	attribute.name
05775cab-cbbd-4ab5-8039-dd7f0e0f31ea	true	introspection.token.claim
05775cab-cbbd-4ab5-8039-dd7f0e0f31ea	true	userinfo.token.claim
05775cab-cbbd-4ab5-8039-dd7f0e0f31ea	lastName	user.attribute
05775cab-cbbd-4ab5-8039-dd7f0e0f31ea	true	id.token.claim
05775cab-cbbd-4ab5-8039-dd7f0e0f31ea	true	access.token.claim
05775cab-cbbd-4ab5-8039-dd7f0e0f31ea	family_name	claim.name
05775cab-cbbd-4ab5-8039-dd7f0e0f31ea	String	jsonType.label
1ccf3a29-c6d5-48a1-bf69-fd0706f3ff0d	true	introspection.token.claim
1ccf3a29-c6d5-48a1-bf69-fd0706f3ff0d	true	userinfo.token.claim
1ccf3a29-c6d5-48a1-bf69-fd0706f3ff0d	profile	user.attribute
1ccf3a29-c6d5-48a1-bf69-fd0706f3ff0d	true	id.token.claim
1ccf3a29-c6d5-48a1-bf69-fd0706f3ff0d	true	access.token.claim
1ccf3a29-c6d5-48a1-bf69-fd0706f3ff0d	profile	claim.name
1ccf3a29-c6d5-48a1-bf69-fd0706f3ff0d	String	jsonType.label
1e4ef9a9-83cf-42ed-af56-ce2df1c9c3a8	true	introspection.token.claim
1e4ef9a9-83cf-42ed-af56-ce2df1c9c3a8	true	userinfo.token.claim
1e4ef9a9-83cf-42ed-af56-ce2df1c9c3a8	nickname	user.attribute
1e4ef9a9-83cf-42ed-af56-ce2df1c9c3a8	true	id.token.claim
1e4ef9a9-83cf-42ed-af56-ce2df1c9c3a8	true	access.token.claim
1e4ef9a9-83cf-42ed-af56-ce2df1c9c3a8	nickname	claim.name
1e4ef9a9-83cf-42ed-af56-ce2df1c9c3a8	String	jsonType.label
20281e60-749f-4f2f-b1e7-4e24955baca9	true	introspection.token.claim
20281e60-749f-4f2f-b1e7-4e24955baca9	true	userinfo.token.claim
20281e60-749f-4f2f-b1e7-4e24955baca9	locale	user.attribute
20281e60-749f-4f2f-b1e7-4e24955baca9	true	id.token.claim
20281e60-749f-4f2f-b1e7-4e24955baca9	true	access.token.claim
20281e60-749f-4f2f-b1e7-4e24955baca9	locale	claim.name
20281e60-749f-4f2f-b1e7-4e24955baca9	String	jsonType.label
2e235b35-cfe0-42cc-9cf2-7696874f0443	true	introspection.token.claim
2e235b35-cfe0-42cc-9cf2-7696874f0443	true	userinfo.token.claim
2e235b35-cfe0-42cc-9cf2-7696874f0443	middleName	user.attribute
2e235b35-cfe0-42cc-9cf2-7696874f0443	true	id.token.claim
2e235b35-cfe0-42cc-9cf2-7696874f0443	true	access.token.claim
2e235b35-cfe0-42cc-9cf2-7696874f0443	middle_name	claim.name
2e235b35-cfe0-42cc-9cf2-7696874f0443	String	jsonType.label
313ab06a-e93f-4423-af18-bff09b83be67	true	introspection.token.claim
313ab06a-e93f-4423-af18-bff09b83be67	true	userinfo.token.claim
313ab06a-e93f-4423-af18-bff09b83be67	picture	user.attribute
313ab06a-e93f-4423-af18-bff09b83be67	true	id.token.claim
313ab06a-e93f-4423-af18-bff09b83be67	true	access.token.claim
313ab06a-e93f-4423-af18-bff09b83be67	picture	claim.name
313ab06a-e93f-4423-af18-bff09b83be67	String	jsonType.label
3849aab1-a896-4d11-b945-f239652ae099	true	introspection.token.claim
3849aab1-a896-4d11-b945-f239652ae099	true	userinfo.token.claim
3849aab1-a896-4d11-b945-f239652ae099	website	user.attribute
3849aab1-a896-4d11-b945-f239652ae099	true	id.token.claim
3849aab1-a896-4d11-b945-f239652ae099	true	access.token.claim
3849aab1-a896-4d11-b945-f239652ae099	website	claim.name
3849aab1-a896-4d11-b945-f239652ae099	String	jsonType.label
5cdd6f00-6149-46d7-8b30-31bbcdeb2556	true	introspection.token.claim
5cdd6f00-6149-46d7-8b30-31bbcdeb2556	true	userinfo.token.claim
5cdd6f00-6149-46d7-8b30-31bbcdeb2556	zoneinfo	user.attribute
5cdd6f00-6149-46d7-8b30-31bbcdeb2556	true	id.token.claim
5cdd6f00-6149-46d7-8b30-31bbcdeb2556	true	access.token.claim
5cdd6f00-6149-46d7-8b30-31bbcdeb2556	zoneinfo	claim.name
5cdd6f00-6149-46d7-8b30-31bbcdeb2556	String	jsonType.label
9a5afbe0-944d-4681-98c0-bb7f0fc0ca28	true	introspection.token.claim
9a5afbe0-944d-4681-98c0-bb7f0fc0ca28	true	userinfo.token.claim
9a5afbe0-944d-4681-98c0-bb7f0fc0ca28	true	id.token.claim
9a5afbe0-944d-4681-98c0-bb7f0fc0ca28	true	access.token.claim
9d34c361-ce53-47f8-b10a-8a0b32bfdc9b	true	introspection.token.claim
9d34c361-ce53-47f8-b10a-8a0b32bfdc9b	true	userinfo.token.claim
9d34c361-ce53-47f8-b10a-8a0b32bfdc9b	gender	user.attribute
9d34c361-ce53-47f8-b10a-8a0b32bfdc9b	true	id.token.claim
9d34c361-ce53-47f8-b10a-8a0b32bfdc9b	true	access.token.claim
9d34c361-ce53-47f8-b10a-8a0b32bfdc9b	gender	claim.name
9d34c361-ce53-47f8-b10a-8a0b32bfdc9b	String	jsonType.label
b80bc73c-9562-4b01-8403-b62b085d8a0d	true	introspection.token.claim
b80bc73c-9562-4b01-8403-b62b085d8a0d	true	userinfo.token.claim
b80bc73c-9562-4b01-8403-b62b085d8a0d	birthdate	user.attribute
b80bc73c-9562-4b01-8403-b62b085d8a0d	true	id.token.claim
b80bc73c-9562-4b01-8403-b62b085d8a0d	true	access.token.claim
b80bc73c-9562-4b01-8403-b62b085d8a0d	birthdate	claim.name
b80bc73c-9562-4b01-8403-b62b085d8a0d	String	jsonType.label
c803fb47-c063-455f-bcef-4ddcc451a8bd	true	introspection.token.claim
c803fb47-c063-455f-bcef-4ddcc451a8bd	true	userinfo.token.claim
c803fb47-c063-455f-bcef-4ddcc451a8bd	updatedAt	user.attribute
c803fb47-c063-455f-bcef-4ddcc451a8bd	true	id.token.claim
c803fb47-c063-455f-bcef-4ddcc451a8bd	true	access.token.claim
c803fb47-c063-455f-bcef-4ddcc451a8bd	updated_at	claim.name
c803fb47-c063-455f-bcef-4ddcc451a8bd	long	jsonType.label
d1cdf38a-79d7-4c9a-930b-8f55e8658d61	true	introspection.token.claim
d1cdf38a-79d7-4c9a-930b-8f55e8658d61	true	userinfo.token.claim
d1cdf38a-79d7-4c9a-930b-8f55e8658d61	firstName	user.attribute
d1cdf38a-79d7-4c9a-930b-8f55e8658d61	true	id.token.claim
d1cdf38a-79d7-4c9a-930b-8f55e8658d61	true	access.token.claim
d1cdf38a-79d7-4c9a-930b-8f55e8658d61	given_name	claim.name
d1cdf38a-79d7-4c9a-930b-8f55e8658d61	String	jsonType.label
d67c36f0-b692-4784-b090-7e8346741879	true	introspection.token.claim
d67c36f0-b692-4784-b090-7e8346741879	true	userinfo.token.claim
d67c36f0-b692-4784-b090-7e8346741879	username	user.attribute
d67c36f0-b692-4784-b090-7e8346741879	true	id.token.claim
d67c36f0-b692-4784-b090-7e8346741879	true	access.token.claim
d67c36f0-b692-4784-b090-7e8346741879	preferred_username	claim.name
d67c36f0-b692-4784-b090-7e8346741879	String	jsonType.label
31086253-afdd-4355-a002-5e20217c2edb	true	introspection.token.claim
31086253-afdd-4355-a002-5e20217c2edb	true	userinfo.token.claim
31086253-afdd-4355-a002-5e20217c2edb	email	user.attribute
31086253-afdd-4355-a002-5e20217c2edb	true	id.token.claim
31086253-afdd-4355-a002-5e20217c2edb	true	access.token.claim
31086253-afdd-4355-a002-5e20217c2edb	email	claim.name
31086253-afdd-4355-a002-5e20217c2edb	String	jsonType.label
57fefec0-47b1-478f-bc77-c279dc4ebefd	true	introspection.token.claim
57fefec0-47b1-478f-bc77-c279dc4ebefd	true	userinfo.token.claim
57fefec0-47b1-478f-bc77-c279dc4ebefd	emailVerified	user.attribute
57fefec0-47b1-478f-bc77-c279dc4ebefd	true	id.token.claim
57fefec0-47b1-478f-bc77-c279dc4ebefd	true	access.token.claim
57fefec0-47b1-478f-bc77-c279dc4ebefd	email_verified	claim.name
57fefec0-47b1-478f-bc77-c279dc4ebefd	boolean	jsonType.label
5972581a-3fff-439f-9043-4f9aa1d9af08	formatted	user.attribute.formatted
5972581a-3fff-439f-9043-4f9aa1d9af08	country	user.attribute.country
5972581a-3fff-439f-9043-4f9aa1d9af08	true	introspection.token.claim
5972581a-3fff-439f-9043-4f9aa1d9af08	postal_code	user.attribute.postal_code
5972581a-3fff-439f-9043-4f9aa1d9af08	true	userinfo.token.claim
5972581a-3fff-439f-9043-4f9aa1d9af08	street	user.attribute.street
5972581a-3fff-439f-9043-4f9aa1d9af08	true	id.token.claim
5972581a-3fff-439f-9043-4f9aa1d9af08	region	user.attribute.region
5972581a-3fff-439f-9043-4f9aa1d9af08	true	access.token.claim
5972581a-3fff-439f-9043-4f9aa1d9af08	locality	user.attribute.locality
74be1657-8c34-4a78-a9fa-7dd614ab324c	true	introspection.token.claim
74be1657-8c34-4a78-a9fa-7dd614ab324c	true	userinfo.token.claim
74be1657-8c34-4a78-a9fa-7dd614ab324c	phoneNumber	user.attribute
74be1657-8c34-4a78-a9fa-7dd614ab324c	true	id.token.claim
74be1657-8c34-4a78-a9fa-7dd614ab324c	true	access.token.claim
74be1657-8c34-4a78-a9fa-7dd614ab324c	phone_number	claim.name
74be1657-8c34-4a78-a9fa-7dd614ab324c	String	jsonType.label
d7b5faa7-48be-4f79-bb69-ea058d9ddfaa	true	introspection.token.claim
d7b5faa7-48be-4f79-bb69-ea058d9ddfaa	true	userinfo.token.claim
d7b5faa7-48be-4f79-bb69-ea058d9ddfaa	phoneNumberVerified	user.attribute
d7b5faa7-48be-4f79-bb69-ea058d9ddfaa	true	id.token.claim
d7b5faa7-48be-4f79-bb69-ea058d9ddfaa	true	access.token.claim
d7b5faa7-48be-4f79-bb69-ea058d9ddfaa	phone_number_verified	claim.name
d7b5faa7-48be-4f79-bb69-ea058d9ddfaa	boolean	jsonType.label
796778c8-9c4d-436d-80fa-22eb104c85e5	true	introspection.token.claim
796778c8-9c4d-436d-80fa-22eb104c85e5	true	access.token.claim
a07abebd-c387-49d7-94e7-49420b8c447d	true	introspection.token.claim
a07abebd-c387-49d7-94e7-49420b8c447d	true	multivalued
a07abebd-c387-49d7-94e7-49420b8c447d	foo	user.attribute
a07abebd-c387-49d7-94e7-49420b8c447d	true	access.token.claim
a07abebd-c387-49d7-94e7-49420b8c447d	realm_access.roles	claim.name
a07abebd-c387-49d7-94e7-49420b8c447d	String	jsonType.label
be51460d-2dc8-4177-b41c-7a48df52d527	true	introspection.token.claim
be51460d-2dc8-4177-b41c-7a48df52d527	true	multivalued
be51460d-2dc8-4177-b41c-7a48df52d527	foo	user.attribute
be51460d-2dc8-4177-b41c-7a48df52d527	true	access.token.claim
be51460d-2dc8-4177-b41c-7a48df52d527	resource_access.${client_id}.roles	claim.name
be51460d-2dc8-4177-b41c-7a48df52d527	String	jsonType.label
18a5bc63-8cbd-4274-b26f-c0156188b484	true	introspection.token.claim
18a5bc63-8cbd-4274-b26f-c0156188b484	true	access.token.claim
d0a5da10-6f62-4334-a3d4-a6e8ce1bee70	true	introspection.token.claim
d0a5da10-6f62-4334-a3d4-a6e8ce1bee70	true	multivalued
d0a5da10-6f62-4334-a3d4-a6e8ce1bee70	foo	user.attribute
d0a5da10-6f62-4334-a3d4-a6e8ce1bee70	true	id.token.claim
d0a5da10-6f62-4334-a3d4-a6e8ce1bee70	true	access.token.claim
d0a5da10-6f62-4334-a3d4-a6e8ce1bee70	groups	claim.name
d0a5da10-6f62-4334-a3d4-a6e8ce1bee70	String	jsonType.label
f9805386-66cc-4393-9ce4-a47c3a29de4c	true	introspection.token.claim
f9805386-66cc-4393-9ce4-a47c3a29de4c	true	userinfo.token.claim
f9805386-66cc-4393-9ce4-a47c3a29de4c	username	user.attribute
f9805386-66cc-4393-9ce4-a47c3a29de4c	true	id.token.claim
f9805386-66cc-4393-9ce4-a47c3a29de4c	true	access.token.claim
f9805386-66cc-4393-9ce4-a47c3a29de4c	upn	claim.name
f9805386-66cc-4393-9ce4-a47c3a29de4c	String	jsonType.label
749b8ed5-7d5a-42fb-85e1-ab1b34f35bfb	true	introspection.token.claim
749b8ed5-7d5a-42fb-85e1-ab1b34f35bfb	true	id.token.claim
749b8ed5-7d5a-42fb-85e1-ab1b34f35bfb	true	access.token.claim
\.


--
-- Data for Name: realm; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm (id, access_code_lifespan, user_action_lifespan, access_token_lifespan, account_theme, admin_theme, email_theme, enabled, events_enabled, events_expiration, login_theme, name, not_before, password_policy, registration_allowed, remember_me, reset_password_allowed, social, ssl_required, sso_idle_timeout, sso_max_lifespan, update_profile_on_soc_login, verify_email, master_admin_client, login_lifespan, internationalization_enabled, default_locale, reg_email_as_username, admin_events_enabled, admin_events_details_enabled, edit_username_allowed, otp_policy_counter, otp_policy_window, otp_policy_period, otp_policy_digits, otp_policy_alg, otp_policy_type, browser_flow, registration_flow, direct_grant_flow, reset_credentials_flow, client_auth_flow, offline_session_idle_timeout, revoke_refresh_token, access_token_life_implicit, login_with_email_allowed, duplicate_emails_allowed, docker_auth_flow, refresh_token_max_reuse, allow_user_managed_access, sso_max_lifespan_remember_me, sso_idle_timeout_remember_me, default_role) FROM stdin;
b1643038-9af1-4d11-916e-334265f18198	60	300	60	\N	\N	\N	t	f	0	\N	master	0	\N	f	f	f	f	EXTERNAL	1800	36000	f	f	b0ac7e01-cb9f-430b-a50a-8d2db79f2f9f	1800	f	\N	f	f	f	f	0	1	30	6	HmacSHA1	totp	5001f3da-0b73-40b8-b144-cbb1193fb9dc	5d203027-a775-4d36-8147-42af24b6b2fd	dfcc109b-a54d-4307-a075-5917726fce57	8b9d8dc0-2aa3-4849-b94c-2645e7cefe42	bfcb198f-7088-41db-909d-0181b90c9369	2592000	f	900	t	f	5822e70c-a8dd-4145-8847-017b6a7d0cc5	0	f	0	0	7b4ff21c-d371-4a55-ab1d-da82f5e55604
\.


--
-- Data for Name: realm_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.realm_attribute (name, realm_id, value) FROM stdin;
_browser_header.contentSecurityPolicyReportOnly	b1643038-9af1-4d11-916e-334265f18198	
_browser_header.xContentTypeOptions	b1643038-9af1-4d11-916e-334265f18198	nosniff
_browser_header.referrerPolicy	b1643038-9af1-4d11-916e-334265f18198	no-referrer
_browser_header.xRobotsTag	b1643038-9af1-4d11-916e-334265f18198	none
_browser_header.xFrameOptions	b1643038-9af1-4d11-916e-334265f18198	SAMEORIGIN
_browser_header.contentSecurityPolicy	b1643038-9af1-4d11-916e-334265f18198	frame-src 'self'; frame-ancestors 'self'; object-src 'none';
_browser_header.xXSSProtection	b1643038-9af1-4d11-916e-334265f18198	1; mode=block
_browser_header.strictTransportSecurity	b1643038-9af1-4d11-916e-334265f18198	max-age=31536000; includeSubDomains
bruteForceProtected	b1643038-9af1-4d11-916e-334265f18198	false
permanentLockout	b1643038-9af1-4d11-916e-334265f18198	false
maxFailureWaitSeconds	b1643038-9af1-4d11-916e-334265f18198	900
minimumQuickLoginWaitSeconds	b1643038-9af1-4d11-916e-334265f18198	60
waitIncrementSeconds	b1643038-9af1-4d11-916e-334265f18198	60
quickLoginCheckMilliSeconds	b1643038-9af1-4d11-916e-334265f18198	1000
maxDeltaTimeSeconds	b1643038-9af1-4d11-916e-334265f18198	43200
failureFactor	b1643038-9af1-4d11-916e-334265f18198	30
realmReusableOtpCode	b1643038-9af1-4d11-916e-334265f18198	false
displayName	b1643038-9af1-4d11-916e-334265f18198	Keycloak
displayNameHtml	b1643038-9af1-4d11-916e-334265f18198	<div class="kc-logo-text"><span>Keycloak</span></div>
defaultSignatureAlgorithm	b1643038-9af1-4d11-916e-334265f18198	RS256
offlineSessionMaxLifespanEnabled	b1643038-9af1-4d11-916e-334265f18198	false
offlineSessionMaxLifespan	b1643038-9af1-4d11-916e-334265f18198	5184000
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
b1643038-9af1-4d11-916e-334265f18198	jboss-logging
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
password	password	t	t	b1643038-9af1-4d11-916e-334265f18198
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
50bbee87-bfa3-4a5a-8481-a28c81c65b4a	/realms/master/account/*
4eb969cc-fe17-4986-acf5-bb1eea9f6346	/realms/master/account/*
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	/admin/master/console/*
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
5b792b8a-db16-4602-88c1-829f0afd47be	VERIFY_EMAIL	Verify Email	b1643038-9af1-4d11-916e-334265f18198	t	f	VERIFY_EMAIL	50
d2091dec-5a34-4c65-8e54-c2dbcd453201	UPDATE_PROFILE	Update Profile	b1643038-9af1-4d11-916e-334265f18198	t	f	UPDATE_PROFILE	40
6db6b2dd-8e5a-4e18-8489-9a9c08824d8b	CONFIGURE_TOTP	Configure OTP	b1643038-9af1-4d11-916e-334265f18198	t	f	CONFIGURE_TOTP	10
a9222a1d-45b6-45b1-bb2c-d602f473d07f	UPDATE_PASSWORD	Update Password	b1643038-9af1-4d11-916e-334265f18198	t	f	UPDATE_PASSWORD	30
55653dba-adb1-4697-ba60-fd7821338161	TERMS_AND_CONDITIONS	Terms and Conditions	b1643038-9af1-4d11-916e-334265f18198	f	f	TERMS_AND_CONDITIONS	20
9af24387-0c5e-44a3-9f92-a926f21eee5d	delete_account	Delete Account	b1643038-9af1-4d11-916e-334265f18198	f	f	delete_account	60
705ee132-91e5-4cc1-9b3b-5b48025f3e7a	update_user_locale	Update User Locale	b1643038-9af1-4d11-916e-334265f18198	t	f	update_user_locale	1000
6f5c5da7-8eb0-4d26-aeea-8858b9988757	webauthn-register	Webauthn Register	b1643038-9af1-4d11-916e-334265f18198	t	f	webauthn-register	70
9f5265b8-4b0c-4b37-8692-99746e017159	webauthn-register-passwordless	Webauthn Register Passwordless	b1643038-9af1-4d11-916e-334265f18198	t	f	webauthn-register-passwordless	80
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
4eb969cc-fe17-4986-acf5-bb1eea9f6346	0d86a08c-0c9c-4ab0-bbf2-ce7493e8d5df
4eb969cc-fe17-4986-acf5-bb1eea9f6346	1082165a-c11d-4b4e-b559-d8f1329ea696
\.


--
-- Data for Name: scope_policy; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.scope_policy (scope_id, policy_id) FROM stdin;
\.


--
-- Data for Name: user_attribute; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_attribute (name, value, user_id, id) FROM stdin;
\.


--
-- Data for Name: user_consent; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_consent (id, client_id, user_id, created_date, last_updated_date, client_storage_provider, external_client_id) FROM stdin;
consent-1	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	user-1	1700000000000	1700000000000	\N	\N
consent-2	50bbee87-bfa3-4a5a-8481-a28c81c65b4a	user-1	1700000000000	1700000005000	\N	\N
consent-3	4eb969cc-fe17-4986-acf5-bb1eea9f6346	user-1	1700000000000	1700000009000	\N	\N
consent-4	4eb969cc-fe17-4986-acf5-bb1eea9f6346	user-1	1700000000000	1700000009000	\N	\N
consent-5	\N	user-1	1	2	sp	ext
consent-6	\N	user-1	1	3	sp	ext
consent-7	\N	user-1	1	3	sp	ext
\.


--
-- Data for Name: user_consent_client_scope; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_consent_client_scope (user_consent_id, scope_id) FROM stdin;
consent-2	ec5fc3a2-aa69-4939-b053-8890d8542871
\.


--
-- Data for Name: user_entity; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.user_entity (id, email, email_constraint, email_verified, enabled, federation_link, first_name, last_name, realm_id, username, created_timestamp, service_account_client_link, not_before) FROM stdin;
user-1	\N	u1	f	f	\N	\N	\N	b1643038-9af1-4d11-916e-334265f18198	u1	\N	\N	0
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
e28e96bc-e38a-48a3-b942-0a2e5f5c4661	+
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


