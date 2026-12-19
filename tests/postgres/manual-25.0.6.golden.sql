-- *********************************************************************
-- Update Database Script
-- *********************************************************************
-- Change Log: META-INF/jpa-changelog-master.xml
-- Ran at: 11/20/26, 2:03 PM
-- Against: keycloak@jdbc:postgresql://keycloak-rs-1233-pg:5432/kc_old
-- Liquibase version: 4.33.0
-- *********************************************************************

-- Changeset META-INF/jpa-changelog-20.0.0.xml::20.0.0-12964-supported-dbs-edb-migration::keycloak
DROP INDEX public.IDX_GROUP_ATT_BY_NAME_VALUE;

CREATE INDEX IDX_GROUP_ATT_BY_NAME_VALUE ON public.GROUP_ATTRIBUTE(NAME, (value::varchar(250)));

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('20.0.0-12964-supported-dbs-edb-migration', 'keycloak', 'META-INF/jpa-changelog-20.0.0.xml', NOW(), 135, '9:a6b18a8e38062df5793edbe064f4aecd', 'dropIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE; createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-20.0.0.xml::client-attributes-string-accomodation-fixed-pre-drop-index::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('client-attributes-string-accomodation-fixed-pre-drop-index', 'keycloak', 'META-INF/jpa-changelog-20.0.0.xml', NOW(), 136, '9:04baaf56c116ed19951cbc2cca584022', 'dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-20.0.0.xml::client-attributes-string-accomodation-fixed-post-create-index::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('client-attributes-string-accomodation-fixed-post-create-index', 'keycloak', 'META-INF/jpa-changelog-20.0.0.xml', NOW(), 137, '9:bd2bd0fc7768cf0845ac96a8786fa735', 'createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-24.0.0.xml::24.0.0-26618-edb-migration::keycloak
DROP INDEX public.IDX_CLIENT_ATT_BY_NAME_VALUE;

CREATE INDEX IDX_CLIENT_ATT_BY_NAME_VALUE ON public.CLIENT_ATTRIBUTES(NAME, substr(VALUE,1,255));

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('24.0.0-26618-edb-migration', 'keycloak', 'META-INF/jpa-changelog-24.0.0.xml', NOW(), 138, '9:2f684b29d414cd47efe3a3599f390741', 'dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES; createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-25.0.0.xml::25.0.0-28265-index-cleanup-uss-createdon::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('25.0.0-28265-index-cleanup-uss-createdon', 'keycloak', 'META-INF/jpa-changelog-25.0.0.xml', NOW(), 139, '9:78ab4fc129ed5e8265dbcc3485fba92f', 'dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-25.0.0.xml::25.0.0-28265-index-cleanup-uss-preload::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('25.0.0-28265-index-cleanup-uss-preload', 'keycloak', 'META-INF/jpa-changelog-25.0.0.xml', NOW(), 140, '9:de5f7c1f7e10994ed8b62e621d20eaab', 'dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-25.0.0.xml::25.0.0-28265-index-cleanup-uss-by-usersess::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('25.0.0-28265-index-cleanup-uss-by-usersess', 'keycloak', 'META-INF/jpa-changelog-25.0.0.xml', NOW(), 141, '9:6eee220d024e38e89c799417ec33667f', 'dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-25.0.0.xml::25.0.0-28265-index-cleanup-css-preload::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('25.0.0-28265-index-cleanup-css-preload', 'keycloak', 'META-INF/jpa-changelog-25.0.0.xml', NOW(), 142, '9:5411d2fb2891d3e8d63ddb55dfa3c0c9', 'dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-25.0.0.xml::unique-consentuser-edb-migration::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('unique-consentuser-edb-migration', 'keycloak', 'META-INF/jpa-changelog-25.0.0.xml', NOW(), 143, '9:5857626a2ea8767e9a6c66bf3a2cb32f', 'customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::26.0.0-org-alias::keycloak
ALTER TABLE public.ORG ADD ALIAS VARCHAR(255);

UPDATE public.ORG SET ALIAS = NAME;

ALTER TABLE public.ORG ALTER COLUMN  ALIAS SET NOT NULL;

ALTER TABLE public.ORG ADD CONSTRAINT UK_ORG_ALIAS UNIQUE (REALM_ID, ALIAS);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.0.0-org-alias', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 144, '9:6ef7d63e4412b3c2d66ed179159886a4', 'addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::26.0.0-org-group::keycloak
ALTER TABLE public.KEYCLOAK_GROUP ADD TYPE INTEGER DEFAULT 0;

UPDATE public.KEYCLOAK_GROUP SET TYPE = 0;

ALTER TABLE public.KEYCLOAK_GROUP ALTER COLUMN  TYPE SET NOT NULL;

-- WARNING The following SQL may change each run and therefore is possibly incorrect and/or invalid:
UPDATE public.KEYCLOAK_GROUP SET TYPE = 1 WHERE NAME IN (SELECT ID FROM public.ORG);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.0.0-org-group', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 145, '9:da8e8087d80ef2ace4f89d8c5b9ca223', 'addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::26.0.0-org-indexes::keycloak
CREATE INDEX IDX_ORG_DOMAIN_ORG_ID ON public.ORG_DOMAIN(ORG_ID);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.0.0-org-indexes', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 146, '9:79b05dcd610a8c7f25ec05135eec0857', 'createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::26.0.0-org-group-membership::keycloak
ALTER TABLE public.USER_GROUP_MEMBERSHIP ADD MEMBERSHIP_TYPE VARCHAR(255);

UPDATE public.USER_GROUP_MEMBERSHIP SET MEMBERSHIP_TYPE = 'UNMANAGED';

ALTER TABLE public.USER_GROUP_MEMBERSHIP ALTER COLUMN  MEMBERSHIP_TYPE SET NOT NULL;

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.0.0-org-group-membership', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 147, '9:a6ace2ce583a421d89b01ba2a28dc2d4', 'addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::31296-persist-revoked-access-tokens::keycloak
CREATE TABLE public.REVOKED_TOKEN (ID VARCHAR(255) NOT NULL, EXPIRE BIGINT NOT NULL);

ALTER TABLE public.REVOKED_TOKEN ADD CONSTRAINT CONSTRAINT_RT PRIMARY KEY (ID);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('31296-persist-revoked-access-tokens', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 148, '9:64ef94489d42a358e8304b0e245f0ed4', 'createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::31725-index-persist-revoked-access-tokens::keycloak
CREATE INDEX IDX_REV_TOKEN_ON_EXPIRE ON public.REVOKED_TOKEN(EXPIRE);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('31725-index-persist-revoked-access-tokens', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 149, '9:b994246ec2bf7c94da881e1d28782c7b', 'createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::26.0.0-idps-for-login::keycloak
ALTER TABLE public.IDENTITY_PROVIDER ADD ORGANIZATION_ID VARCHAR(255);

ALTER TABLE public.IDENTITY_PROVIDER ADD HIDE_ON_LOGIN BOOLEAN DEFAULT FALSE;

CREATE INDEX IDX_IDP_REALM_ORG ON public.IDENTITY_PROVIDER(REALM_ID, ORGANIZATION_ID);

CREATE INDEX IDX_IDP_FOR_LOGIN ON public.IDENTITY_PROVIDER(REALM_ID, ENABLED, LINK_ONLY, HIDE_ON_LOGIN, ORGANIZATION_ID);

-- WARNING The following SQL may change each run and therefore is possibly incorrect and/or invalid:
UPDATE public.identity_provider SET ORGANIZATION_ID = 'org-1' WHERE INTERNAL_ID='idp-1';

UPDATE public.identity_provider SET ORGANIZATION_ID = 'it''s' WHERE INTERNAL_ID='idp-2';

DELETE FROM public.identity_provider_config WHERE NAME='kc.org';

UPDATE public.identity_provider SET HIDE_ON_LOGIN = TRUE WHERE INTERNAL_ID='idp-1';

UPDATE public.identity_provider SET HIDE_ON_LOGIN = FALSE WHERE INTERNAL_ID='idp-3';

DELETE FROM public.identity_provider_config WHERE NAME='hideOnLoginPage';

UPDATE public.identity_provider SET HIDE_ON_LOGIN = FALSE WHERE INTERNAL_ID='idp-2';

UPDATE public.identity_provider SET HIDE_ON_LOGIN = TRUE WHERE INTERNAL_ID='idp-3';

DELETE FROM public.identity_provider_config WHERE NAME='kc.org.broker.public';

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.0.0-idps-for-login', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 150, '9:51f5fffadf986983d4bd59582c6c1604', 'addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::26.0.0-32583-drop-redundant-index-on-client-session::keycloak
DROP INDEX public.IDX_US_SESS_ID_ON_CL_SESS;

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.0.0-32583-drop-redundant-index-on-client-session', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 151, '9:24972d83bf27317a055d234187bb4af9', 'dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session::keycloak
DROP TABLE public.CLIENT_SESSION_ROLE;

DROP TABLE public.CLIENT_SESSION_NOTE;

DROP TABLE public.CLIENT_SESSION_PROT_MAPPER;

DROP TABLE public.CLIENT_SESSION_AUTH_STATUS;

DROP TABLE public.CLIENT_USER_SESSION_NOTE;

DROP TABLE public.CLIENT_SESSION;

DROP TABLE public.USER_SESSION_NOTE;

DROP TABLE public.USER_SESSION;

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 152, '9:febdc0f47f2ed241c59e60f58c3ceea5', 'dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.0.0.xml::26.0.0-33201-org-redirect-url::keycloak
ALTER TABLE public.ORG ADD REDIRECT_URL VARCHAR(2048);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.0.0-33201-org-redirect-url', 'keycloak', 'META-INF/jpa-changelog-26.0.0.xml', NOW(), 153, '9:4d0e22b0ac68ebe9794fa9cb752ea660', 'addColumn tableName=ORG', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.1.0.xml::29399-jdbc-ping-default::keycloak
CREATE TABLE public.JGROUPS_PING (address VARCHAR(200) NOT NULL, name VARCHAR(200), cluster_name VARCHAR(200) NOT NULL, ip VARCHAR(200) NOT NULL, coord BOOLEAN);

ALTER TABLE public.JGROUPS_PING ADD CONSTRAINT CONSTRAINT_JGROUPS_PING PRIMARY KEY (address);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('29399-jdbc-ping-default', 'keycloak', 'META-INF/jpa-changelog-26.1.0.xml', NOW(), 154, '9:007dbe99d7203fca403b89d4edfdf21e', 'createTable tableName=JGROUPS_PING; addPrimaryKey constraintName=CONSTRAINT_JGROUPS_PING, tableName=JGROUPS_PING', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.1.0.xml::26.1.0-34013::keycloak
ALTER TABLE public.ADMIN_EVENT_ENTITY ADD DETAILS_JSON TEXT;

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.1.0-34013', 'keycloak', 'META-INF/jpa-changelog-26.1.0.xml', NOW(), 155, '9:e6b686a15759aef99a6d758a5c4c6a26', 'addColumn tableName=ADMIN_EVENT_ENTITY', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.1.0.xml::26.1.0-34380::keycloak
DROP TABLE public.USERNAME_LOGIN_FAILURE;

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.1.0-34380', 'keycloak', 'META-INF/jpa-changelog-26.1.0.xml', NOW(), 156, '9:ac8b9edb7c2b6c17a1c7a11fcf5ccf01', 'dropTable tableName=USERNAME_LOGIN_FAILURE', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.2.0.xml::26.2.0-36750::keycloak
CREATE TABLE public.SERVER_CONFIG (SERVER_CONFIG_KEY VARCHAR(255) NOT NULL, VALUE TEXT NOT NULL, VERSION INTEGER DEFAULT 0, CONSTRAINT "SERVER_CONFIG_pkey" PRIMARY KEY (SERVER_CONFIG_KEY));

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.0-36750', 'keycloak', 'META-INF/jpa-changelog-26.2.0.xml', NOW(), 157, '9:b49ce951c22f7eb16480ff085640a33a', 'createTable tableName=SERVER_CONFIG', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.2.0.xml::26.2.0-26106::keycloak
ALTER TABLE public.CREDENTIAL ADD VERSION INTEGER DEFAULT 0;

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.0-26106', 'keycloak', 'META-INF/jpa-changelog-26.2.0.xml', NOW(), 158, '9:b5877d5dab7d10ff3a9d209d7beb6680', 'addColumn tableName=CREDENTIAL', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.2.6.xml::26.2.6-39866-duplicate::keycloak
-- WARNING The following SQL may change each run and therefore is possibly incorrect and/or invalid:
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.6-39866-duplicate', 'keycloak', 'META-INF/jpa-changelog-26.2.6.xml', NOW(), 159, '9:1dc67ccee24f30331db2cba4f372e40e', 'customChange', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.2.6.xml::26.2.6-39866-uk::keycloak
ALTER TABLE public.MIGRATION_MODEL ADD CONSTRAINT UK_MIGRATION_VERSION UNIQUE (VERSION);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.6-39866-uk', 'keycloak', 'META-INF/jpa-changelog-26.2.6.xml', NOW(), 160, '9:b70b76f47210cf0a5f4ef0e219eac7cd', 'addUniqueConstraint constraintName=UK_MIGRATION_VERSION, tableName=MIGRATION_MODEL', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.2.6.xml::26.2.6-40088-duplicate::keycloak
-- WARNING The following SQL may change each run and therefore is possibly incorrect and/or invalid:
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.6-40088-duplicate', 'keycloak', 'META-INF/jpa-changelog-26.2.6.xml', NOW(), 161, '9:cc7e02ed69ab31979afb1982f9670e8f', 'customChange', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.2.6.xml::26.2.6-40088-uk::keycloak
ALTER TABLE public.MIGRATION_MODEL ADD CONSTRAINT UK_MIGRATION_UPDATE_TIME UNIQUE (UPDATE_TIME);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.6-40088-uk', 'keycloak', 'META-INF/jpa-changelog-26.2.6.xml', NOW(), 162, '9:5bb848128da7bc4595cc507383325241', 'addUniqueConstraint constraintName=UK_MIGRATION_UPDATE_TIME, tableName=MIGRATION_MODEL', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.3.0.xml::26.3.0-groups-description::keycloak
ALTER TABLE public.KEYCLOAK_GROUP ADD DESCRIPTION VARCHAR(255);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.3.0-groups-description', 'keycloak', 'META-INF/jpa-changelog-26.3.0.xml', NOW(), 163, '9:e1a3c05574326fb5b246b73b9a4c4d49', 'addColumn tableName=KEYCLOAK_GROUP', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.4.0.xml::26.4.0-40933-saml-encryption-attributes::keycloak
-- WARNING The following SQL may change each run and therefore is possibly incorrect and/or invalid:
INSERT INTO public.CLIENT_ATTRIBUTES (CLIENT_ID,NAME,VALUE) SELECT ID, 'saml.encryption.algorithm', 'http://www.w3.org/2001/04/xmlenc#aes128-cbc' FROM public.CLIENT WHERE PROTOCOL = 'saml' AND ID NOT IN (SELECT CLIENT_ID FROM public.CLIENT_ATTRIBUTES WHERE NAME = 'saml.encryption.algorithm');

INSERT INTO public.CLIENT_ATTRIBUTES (CLIENT_ID,NAME,VALUE) SELECT ID, 'saml.encryption.keyAlgorithm', 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p' FROM public.CLIENT WHERE PROTOCOL = 'saml' AND ID NOT IN (SELECT CLIENT_ID FROM public.CLIENT_ATTRIBUTES WHERE NAME = 'saml.encryption.keyAlgorithm');

INSERT INTO public.CLIENT_ATTRIBUTES (CLIENT_ID,NAME,VALUE) SELECT ID, 'saml.encryption.digestMethod', 'http://www.w3.org/2000/09/xmldsig#sha1' FROM public.CLIENT WHERE PROTOCOL = 'saml' AND ID NOT IN (SELECT CLIENT_ID FROM public.CLIENT_ATTRIBUTES WHERE NAME = 'saml.encryption.digestMethod');

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.4.0-40933-saml-encryption-attributes', 'keycloak', 'META-INF/jpa-changelog-26.4.0.xml', NOW(), 164, '9:7e9eaba362ca105efdda202303a4fe49', 'customChange', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.4.0.xml::26.4.0-51321::keycloak
CREATE INDEX IDX_EVENT_ENTITY_USER_ID_TYPE ON public.EVENT_ENTITY(USER_ID, TYPE, EVENT_TIME);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.4.0-51321', 'keycloak', 'META-INF/jpa-changelog-26.4.0.xml', NOW(), 165, '9:34bab2bc56f75ffd7e347c580874e306', 'createIndex indexName=IDX_EVENT_ENTITY_USER_ID_TYPE, tableName=EVENT_ENTITY', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.4.0.xml::40343-workflow-state-table::keycloak
CREATE TABLE public.WORKFLOW_STATE (EXECUTION_ID VARCHAR(255) NOT NULL, RESOURCE_ID VARCHAR(255) NOT NULL, WORKFLOW_ID VARCHAR(255) NOT NULL, WORKFLOW_PROVIDER_ID VARCHAR(255), RESOURCE_TYPE VARCHAR(255), SCHEDULED_STEP_ID VARCHAR(255), SCHEDULED_STEP_TIMESTAMP BIGINT);

ALTER TABLE public.WORKFLOW_STATE ADD CONSTRAINT PK_WORKFLOW_STATE PRIMARY KEY (EXECUTION_ID);

ALTER TABLE public.WORKFLOW_STATE ADD CONSTRAINT UQ_WORKFLOW_RESOURCE UNIQUE (WORKFLOW_ID, RESOURCE_ID);

CREATE INDEX IDX_WORKFLOW_STATE_STEP ON public.WORKFLOW_STATE(WORKFLOW_ID, SCHEDULED_STEP_ID);

CREATE INDEX IDX_WORKFLOW_STATE_PROVIDER ON public.WORKFLOW_STATE(RESOURCE_ID, WORKFLOW_PROVIDER_ID);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('40343-workflow-state-table', 'keycloak', 'META-INF/jpa-changelog-26.4.0.xml', NOW(), 166, '9:ed3ab4723ceed210e5b5e60ac4562106', 'createTable tableName=WORKFLOW_STATE; addPrimaryKey constraintName=PK_WORKFLOW_STATE, tableName=WORKFLOW_STATE; addUniqueConstraint constraintName=UQ_WORKFLOW_RESOURCE, tableName=WORKFLOW_STATE; createIndex indexName=IDX_WORKFLOW_STATE_STEP, table...', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-index-offline-css-by-client::keycloak
CREATE INDEX IDX_OFFLINE_CSS_BY_CLIENT ON public.OFFLINE_CLIENT_SESSION(CLIENT_ID, OFFLINE_FLAG)WHERE CLIENT_ID != 'external';

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-index-offline-css-by-client', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 167, '9:383e981ce95d16e32af757b7998820f7', 'createIndex indexName=IDX_OFFLINE_CSS_BY_CLIENT, tableName=OFFLINE_CLIENT_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-index-offline-css-by-client-storage-provider::keycloak
CREATE INDEX IDX_OFFLINE_CSS_BY_CLIENT_STORAGE_PROVIDER ON public.OFFLINE_CLIENT_SESSION(CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, OFFLINE_FLAG)WHERE CLIENT_STORAGE_PROVIDER != 'internal';

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-index-offline-css-by-client-storage-provider', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 168, '9:f5bc200e6fa7d7e483854dee535ca425', 'createIndex indexName=IDX_OFFLINE_CSS_BY_CLIENT_STORAGE_PROVIDER, tableName=OFFLINE_CLIENT_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-idp-config-allow-null-fixed-drop-mssql-index::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-idp-config-allow-null-fixed-drop-mssql-index', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 169, '9:50c51d2c98cd1d624eb1c485c3cf1f75', 'dropIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-idp-config-allow-null::keycloak
ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN TRUST_EMAIL DROP DEFAULT;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN  TRUST_EMAIL DROP NOT NULL;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN  STORE_TOKEN DROP NOT NULL;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN STORE_TOKEN DROP DEFAULT;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN ADD_TOKEN_ROLE DROP DEFAULT;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN  ADD_TOKEN_ROLE DROP NOT NULL;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN AUTHENTICATE_BY_DEFAULT DROP DEFAULT;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN  AUTHENTICATE_BY_DEFAULT DROP NOT NULL;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN LINK_ONLY DROP DEFAULT;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN  LINK_ONLY DROP NOT NULL;

ALTER TABLE public.IDENTITY_PROVIDER ALTER COLUMN HIDE_ON_LOGIN DROP DEFAULT;

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-idp-config-allow-null', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 170, '9:b667fb087874303b324c1af7fae4f606', 'dropDefaultValue columnName=TRUST_EMAIL, tableName=IDENTITY_PROVIDER; dropNotNullConstraint columnName=TRUST_EMAIL, tableName=IDENTITY_PROVIDER; dropNotNullConstraint columnName=STORE_TOKEN, tableName=IDENTITY_PROVIDER; dropDefaultValue columnName...', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-idp-config-allow-null-fixed-create-mssql-index::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-idp-config-allow-null-fixed-create-mssql-index', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 171, '9:dcbbb24c151c3b0b59f12fede23cc94d', 'createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-remove-workflow-provider-id-column::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-remove-workflow-provider-id-column', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 172, '9:d8eeb324484d45e946d03b953e168b21', 'dropIndex indexName=IDX_WORKFLOW_STATE_PROVIDER, tableName=WORKFLOW_STATE; createIndex indexName=IDX_WORKFLOW_STATE_PROVIDER, tableName=WORKFLOW_STATE; dropColumn columnName=WORKFLOW_PROVIDER_ID, tableName=WORKFLOW_STATE', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-add-remember-me::keycloak
ALTER TABLE public.OFFLINE_USER_SESSION ADD REMEMBER_ME BOOLEAN;

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-add-remember-me', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 173, '9:a7273ea8b21bd2f674c9c49141999f05', 'addColumn tableName=OFFLINE_USER_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-add-sess-refresh-idx::keycloak
CREATE INDEX IDX_USER_SESSION_EXPIRATION_CREATED ON public.OFFLINE_USER_SESSION(REALM_ID, OFFLINE_FLAG, REMEMBER_ME, CREATED_ON, USER_SESSION_ID, USER_ID);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-add-sess-refresh-idx', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 174, '9:ce49383d317ccbcd3434d1f21172b0b7', 'createIndex indexName=IDX_USER_SESSION_EXPIRATION_CREATED, tableName=OFFLINE_USER_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-add-sess-create-idx::keycloak
CREATE INDEX IDX_USER_SESSION_EXPIRATION_LAST_REFRESH ON public.OFFLINE_USER_SESSION(REALM_ID, OFFLINE_FLAG, REMEMBER_ME, LAST_SESSION_REFRESH, USER_SESSION_ID, USER_ID);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-add-sess-create-idx', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 175, '9:aaee09e23a4d8468fbc5c51b7b314c58', 'createIndex indexName=IDX_USER_SESSION_EXPIRATION_LAST_REFRESH, tableName=OFFLINE_USER_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-drop-sess-refresh-idx::keycloak
DROP INDEX public.IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH;

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-drop-sess-refresh-idx', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 176, '9:f0082210b6ccbbaf81287c27aa23753c', 'dropIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-mysql-mariadb-default-charset-collation::keycloak
INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-mysql-mariadb-default-charset-collation', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 177, '9:1b383fa60d2db0a8952b365e725f9d16', 'customChange', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-invitations-table-fixed2::keycloak
CREATE TABLE public.ORG_INVITATION (ID VARCHAR(36) NOT NULL, ORGANIZATION_ID VARCHAR(255) NOT NULL, EMAIL VARCHAR(255) NOT NULL, FIRST_NAME VARCHAR(255), LAST_NAME VARCHAR(255), CREATED_AT INTEGER NOT NULL, EXPIRES_AT INTEGER, INVITE_LINK VARCHAR(2048), CONSTRAINT CONSTRAINT_ORG_INVITATION PRIMARY KEY (ID));

ALTER TABLE public.ORG_INVITATION ADD CONSTRAINT FK_ORG_INVITATION_ORG FOREIGN KEY (ORGANIZATION_ID) REFERENCES public.ORG (ID) ON DELETE CASCADE;

CREATE INDEX IDX_ORG_INVITATION_ORG_ID ON public.ORG_INVITATION(ORGANIZATION_ID);

CREATE INDEX IDX_ORG_INVITATION_EMAIL ON public.ORG_INVITATION(EMAIL);

CREATE INDEX IDX_ORG_INVITATION_EXPIRES ON public.ORG_INVITATION(EXPIRES_AT);

ALTER TABLE public.ORG_INVITATION ADD CONSTRAINT UK_ORG_INVITATION_EMAIL UNIQUE (ORGANIZATION_ID, EMAIL);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-invitations-table-fixed2', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', NOW(), 178, '9:322cb11fc03181903dcd67a54f8b3cf0', 'createTable tableName=ORG_INVITATION; addForeignKeyConstraint baseTableName=ORG_INVITATION, constraintName=FK_ORG_INVITATION_ORG, referencedTableName=ORG; createIndex indexName=IDX_ORG_INVITATION_ORG_ID, tableName=ORG_INVITATION; createIndex index...', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.6.0.xml::26.6.0-45009-broker-link-user-id::keycloak
CREATE INDEX IDX_BROKER_LINK_USER_ID ON public.BROKER_LINK(USER_ID);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.6.0-45009-broker-link-user-id', 'keycloak', 'META-INF/jpa-changelog-26.6.0.xml', NOW(), 179, '9:05026bbbc8d2ead5afcbda2f5fdf3a2b', 'createIndex indexName=IDX_BROKER_LINK_USER_ID, tableName=BROKER_LINK', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

-- Changeset META-INF/jpa-changelog-26.6.0.xml::26.6.0-45009-broker-link-identity-provider::keycloak
CREATE INDEX IDX_BROKER_LINK_IDENTITY_PROVIDER ON public.BROKER_LINK(REALM_ID, IDENTITY_PROVIDER, BROKER_USER_ID);

INSERT INTO public.databasechangelog (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.6.0-45009-broker-link-identity-provider', 'keycloak', 'META-INF/jpa-changelog-26.6.0.xml', NOW(), 180, '9:7d9a0253c9de7be754efef8bba4265bd', 'createIndex indexName=IDX_BROKER_LINK_IDENTITY_PROVIDER, tableName=BROKER_LINK', '', 'EXECUTED', NULL, NULL, '4.33.0', '5183433261');

