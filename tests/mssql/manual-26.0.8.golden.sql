-- *********************************************************************
-- Update Database Script
-- *********************************************************************
-- Change Log: META-INF/jpa-changelog-master.xml
-- Ran at: 11/21/26, 9:08 AM
-- Against: sa@jdbc:sqlserver://kc1269-mssql:1433;concatNullYieldsNull=ON;quotedIdentifier=ON;connectRetryInterval=10;connectRetryCount=1;maxResultBuffer=-1;sendTemporalDataTypesAsStringForBulkCopy=true;delayLoadingLobs=true;useFmtOnly=false;vectorTypeSupport=v1;cacheBulkCopyMetadata=false;bulkCopyForBatchInsertAllowEncryptedValueModifications=false;bulkCopyForBatchInsertTableLock=false;bulkCopyForBatchInsertKeepNulls=false;bulkCopyForBatchInsertKeepIdentity=false;bulkCopyForBatchInsertFireTriggers=false;bulkCopyForBatchInsertCheckConstraints=false;bulkCopyForBatchInsertBatchSize=0;useBulkCopyForBatchInsert=false;cancelQueryTimeout=-1;sslProtocol=TLS;calcBigDecimalPrecision=false;useDefaultJaasConfig=false;jaasConfigurationName=SQLJDBCDriver;statementPoolingCacheSize=0;serverPreparedStatementDiscardThreshold=10;enablePrepareOnFirstPreparedStatementCall=false;fips=false;socketTimeout=0;authentication=NotSpecified;authenticationScheme=nativeAuthentication;xopenStates=false;datetimeParameterType=datetime2;sendTimeAsDatetime=true;replication=false;trustStoreType=JKS;trustServerCertificate=false;TransparentNetworkIPResolution=true;iPAddressPreference=IPv4First;serverNameAsACE=false;sendStringParametersAsUnicode=true;selectMethod=direct;responseBuffering=adaptive;queryTimeout=-1;packetSize=8000;multiSubnetFailover=false;loginTimeout=30;lockTimeout=-1;lastUpdateCount=true;useDefaultGSSCredential=false;prepareMethod=prepexec;encrypt=false;disableStatementPooling=true;databaseName=man2608;columnEncryptionSetting=Disabled;applicationName=Microsoft JDBC Driver for SQL Server;applicationIntent=readwrite;
-- Liquibase version: 4.33.0
-- *********************************************************************

USE man2608;
GO

-- Changeset META-INF/jpa-changelog-20.0.0.xml::20.0.0-12964-supported-dbs-edb-migration::keycloak
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('20.0.0-12964-supported-dbs-edb-migration', 'keycloak', 'META-INF/jpa-changelog-20.0.0.xml', GETDATE(), 149, '9:a6b18a8e38062df5793edbe064f4aecd', 'dropIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE; createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-20.0.0.xml::client-attributes-string-accomodation-fixed-pre-drop-index::keycloak
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('client-attributes-string-accomodation-fixed-pre-drop-index', 'keycloak', 'META-INF/jpa-changelog-20.0.0.xml', GETDATE(), 150, '9:04baaf56c116ed19951cbc2cca584022', 'dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-20.0.0.xml::client-attributes-string-accomodation-fixed-post-create-index::keycloak
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('client-attributes-string-accomodation-fixed-post-create-index', 'keycloak', 'META-INF/jpa-changelog-20.0.0.xml', GETDATE(), 151, '9:bd2bd0fc7768cf0845ac96a8786fa735', 'createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-24.0.0.xml::24.0.0-26618-edb-migration::keycloak
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('24.0.0-26618-edb-migration', 'keycloak', 'META-INF/jpa-changelog-24.0.0.xml', GETDATE(), 152, '9:2f684b29d414cd47efe3a3599f390741', 'dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES; createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-25.0.0.xml::unique-consentuser-edb-migration::keycloak
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('unique-consentuser-edb-migration', 'keycloak', 'META-INF/jpa-changelog-25.0.0.xml', GETDATE(), 153, '9:5857626a2ea8767e9a6c66bf3a2cb32f', 'customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.1.0.xml::29399-jdbc-ping-default::keycloak
CREATE TABLE JGROUPS_PING (address varchar(200) NOT NULL, name varchar(200), cluster_name varchar(200) NOT NULL, ip varchar(200) NOT NULL, coord bit);
GO

ALTER TABLE JGROUPS_PING ADD CONSTRAINT CONSTRAINT_JGROUPS_PING PRIMARY KEY (address);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('29399-jdbc-ping-default', 'keycloak', 'META-INF/jpa-changelog-26.1.0.xml', GETDATE(), 154, '9:007dbe99d7203fca403b89d4edfdf21e', 'createTable tableName=JGROUPS_PING; addPrimaryKey constraintName=CONSTRAINT_JGROUPS_PING, tableName=JGROUPS_PING', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.1.0.xml::26.1.0-34013::keycloak
ALTER TABLE ADMIN_EVENT_ENTITY ADD DETAILS_JSON nvarchar(MAX);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.1.0-34013', 'keycloak', 'META-INF/jpa-changelog-26.1.0.xml', GETDATE(), 155, '9:e6b686a15759aef99a6d758a5c4c6a26', 'addColumn tableName=ADMIN_EVENT_ENTITY', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.1.0.xml::26.1.0-34380::keycloak
DROP TABLE USERNAME_LOGIN_FAILURE;
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.1.0-34380', 'keycloak', 'META-INF/jpa-changelog-26.1.0.xml', GETDATE(), 156, '9:ac8b9edb7c2b6c17a1c7a11fcf5ccf01', 'dropTable tableName=USERNAME_LOGIN_FAILURE', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.2.0.xml::26.2.0-36750::keycloak
CREATE TABLE SERVER_CONFIG (SERVER_CONFIG_KEY varchar(255) NOT NULL, VALUE varchar(MAX) NOT NULL, VERSION int CONSTRAINT DF_SERVER_CONFIG_VERSION DEFAULT 0, CONSTRAINT PK_SERVER_CONFIG PRIMARY KEY (SERVER_CONFIG_KEY));
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.0-36750', 'keycloak', 'META-INF/jpa-changelog-26.2.0.xml', GETDATE(), 157, '9:b49ce951c22f7eb16480ff085640a33a', 'createTable tableName=SERVER_CONFIG', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.2.0.xml::26.2.0-26106::keycloak
ALTER TABLE CREDENTIAL ADD VERSION int CONSTRAINT DF_CREDENTIAL_VERSION DEFAULT 0 WITH VALUES;
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.0-26106', 'keycloak', 'META-INF/jpa-changelog-26.2.0.xml', GETDATE(), 158, '9:57f5d27e40dee80a4d53af40bf6a5ebb', 'addColumn tableName=CREDENTIAL', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.2.6.xml::26.2.6-39866-duplicate::keycloak
-- WARNING The following SQL may change each run and therefore is possibly incorrect and/or invalid:
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.6-39866-duplicate', 'keycloak', 'META-INF/jpa-changelog-26.2.6.xml', GETDATE(), 159, '9:1dc67ccee24f30331db2cba4f372e40e', 'customChange', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.2.6.xml::26.2.6-39866-uk::keycloak
ALTER TABLE MIGRATION_MODEL ADD CONSTRAINT UK_MIGRATION_VERSION UNIQUE (VERSION);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.6-39866-uk', 'keycloak', 'META-INF/jpa-changelog-26.2.6.xml', GETDATE(), 160, '9:b70b76f47210cf0a5f4ef0e219eac7cd', 'addUniqueConstraint constraintName=UK_MIGRATION_VERSION, tableName=MIGRATION_MODEL', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.2.6.xml::26.2.6-40088-duplicate::keycloak
-- WARNING The following SQL may change each run and therefore is possibly incorrect and/or invalid:
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.6-40088-duplicate', 'keycloak', 'META-INF/jpa-changelog-26.2.6.xml', GETDATE(), 161, '9:cc7e02ed69ab31979afb1982f9670e8f', 'customChange', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.2.6.xml::26.2.6-40088-uk::keycloak
ALTER TABLE MIGRATION_MODEL ADD CONSTRAINT UK_MIGRATION_UPDATE_TIME UNIQUE (UPDATE_TIME);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.2.6-40088-uk', 'keycloak', 'META-INF/jpa-changelog-26.2.6.xml', GETDATE(), 162, '9:5bb848128da7bc4595cc507383325241', 'addUniqueConstraint constraintName=UK_MIGRATION_UPDATE_TIME, tableName=MIGRATION_MODEL', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.3.0.xml::26.3.0-groups-description::keycloak
ALTER TABLE KEYCLOAK_GROUP ADD DESCRIPTION nvarchar(255);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.3.0-groups-description', 'keycloak', 'META-INF/jpa-changelog-26.3.0.xml', GETDATE(), 163, '9:e1a3c05574326fb5b246b73b9a4c4d49', 'addColumn tableName=KEYCLOAK_GROUP', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.4.0.xml::26.4.0-40933-saml-encryption-attributes::keycloak
-- WARNING The following SQL may change each run and therefore is possibly incorrect and/or invalid:
INSERT INTO dbo.CLIENT_ATTRIBUTES (CLIENT_ID,NAME,VALUE) SELECT ID, 'saml.encryption.algorithm', 'http://www.w3.org/2001/04/xmlenc#aes128-cbc' FROM dbo.CLIENT WHERE PROTOCOL = 'saml' AND ID NOT IN (SELECT CLIENT_ID FROM dbo.CLIENT_ATTRIBUTES WHERE NAME = 'saml.encryption.algorithm');
GO

INSERT INTO dbo.CLIENT_ATTRIBUTES (CLIENT_ID,NAME,VALUE) SELECT ID, 'saml.encryption.keyAlgorithm', 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p' FROM dbo.CLIENT WHERE PROTOCOL = 'saml' AND ID NOT IN (SELECT CLIENT_ID FROM dbo.CLIENT_ATTRIBUTES WHERE NAME = 'saml.encryption.keyAlgorithm');
GO

INSERT INTO dbo.CLIENT_ATTRIBUTES (CLIENT_ID,NAME,VALUE) SELECT ID, 'saml.encryption.digestMethod', 'http://www.w3.org/2000/09/xmldsig#sha1' FROM dbo.CLIENT WHERE PROTOCOL = 'saml' AND ID NOT IN (SELECT CLIENT_ID FROM dbo.CLIENT_ATTRIBUTES WHERE NAME = 'saml.encryption.digestMethod');
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.4.0-40933-saml-encryption-attributes', 'keycloak', 'META-INF/jpa-changelog-26.4.0.xml', GETDATE(), 164, '9:7e9eaba362ca105efdda202303a4fe49', 'customChange', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.4.0.xml::26.4.0-51321::keycloak
CREATE NONCLUSTERED INDEX IDX_EVENT_ENTITY_USER_ID_TYPE ON EVENT_ENTITY(USER_ID, TYPE, EVENT_TIME);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.4.0-51321', 'keycloak', 'META-INF/jpa-changelog-26.4.0.xml', GETDATE(), 165, '9:34bab2bc56f75ffd7e347c580874e306', 'createIndex indexName=IDX_EVENT_ENTITY_USER_ID_TYPE, tableName=EVENT_ENTITY', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.4.0.xml::40343-workflow-state-table::keycloak
CREATE TABLE WORKFLOW_STATE (EXECUTION_ID varchar(255) NOT NULL, RESOURCE_ID varchar(255) NOT NULL, WORKFLOW_ID varchar(255) NOT NULL, WORKFLOW_PROVIDER_ID varchar(255), RESOURCE_TYPE varchar(255), SCHEDULED_STEP_ID varchar(255), SCHEDULED_STEP_TIMESTAMP bigint);
GO

ALTER TABLE WORKFLOW_STATE ADD CONSTRAINT PK_WORKFLOW_STATE PRIMARY KEY (EXECUTION_ID);
GO

ALTER TABLE WORKFLOW_STATE ADD CONSTRAINT UQ_WORKFLOW_RESOURCE UNIQUE (WORKFLOW_ID, RESOURCE_ID);
GO

CREATE NONCLUSTERED INDEX IDX_WORKFLOW_STATE_STEP ON WORKFLOW_STATE(WORKFLOW_ID, SCHEDULED_STEP_ID);
GO

CREATE NONCLUSTERED INDEX IDX_WORKFLOW_STATE_PROVIDER ON WORKFLOW_STATE(RESOURCE_ID, WORKFLOW_PROVIDER_ID);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('40343-workflow-state-table', 'keycloak', 'META-INF/jpa-changelog-26.4.0.xml', GETDATE(), 166, '9:ed3ab4723ceed210e5b5e60ac4562106', 'createTable tableName=WORKFLOW_STATE; addPrimaryKey constraintName=PK_WORKFLOW_STATE, tableName=WORKFLOW_STATE; addUniqueConstraint constraintName=UQ_WORKFLOW_RESOURCE, tableName=WORKFLOW_STATE; createIndex indexName=IDX_WORKFLOW_STATE_STEP, table...', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-index-offline-css-by-client::keycloak
CREATE NONCLUSTERED INDEX IDX_OFFLINE_CSS_BY_CLIENT ON OFFLINE_CLIENT_SESSION(CLIENT_ID, OFFLINE_FLAG)WHERE CLIENT_ID != 'external';
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-index-offline-css-by-client', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 167, '9:383e981ce95d16e32af757b7998820f7', 'createIndex indexName=IDX_OFFLINE_CSS_BY_CLIENT, tableName=OFFLINE_CLIENT_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-index-offline-css-by-client-storage-provider::keycloak
CREATE NONCLUSTERED INDEX IDX_OFFLINE_CSS_BY_CLIENT_STORAGE_PROVIDER ON OFFLINE_CLIENT_SESSION(CLIENT_STORAGE_PROVIDER, EXTERNAL_CLIENT_ID, OFFLINE_FLAG)WHERE CLIENT_STORAGE_PROVIDER != 'internal';
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-index-offline-css-by-client-storage-provider', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 168, '9:f5bc200e6fa7d7e483854dee535ca425', 'createIndex indexName=IDX_OFFLINE_CSS_BY_CLIENT_STORAGE_PROVIDER, tableName=OFFLINE_CLIENT_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-idp-config-allow-null-fixed-drop-mssql-index::keycloak
DROP INDEX IDX_IDP_FOR_LOGIN ON IDENTITY_PROVIDER;
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-idp-config-allow-null-fixed-drop-mssql-index', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 169, '9:50c51d2c98cd1d624eb1c485c3cf1f75', 'dropIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-idp-config-allow-null::keycloak
DECLARE @sql [nvarchar](MAX)
SELECT @sql = N'ALTER TABLE IDENTITY_PROVIDER DROP CONSTRAINT ' + QUOTENAME([df].[name]) FROM [sys].[columns] AS [c] INNER JOIN [sys].[default_constraints] AS [df] ON [df].[object_id] = [c].[default_object_id] WHERE [c].[object_id] = OBJECT_ID(N'IDENTITY_PROVIDER') AND [c].[name] = N'TRUST_EMAIL'
EXEC sp_executesql @sql;
GO

ALTER TABLE IDENTITY_PROVIDER ALTER COLUMN TRUST_EMAIL bit NULL;
GO

ALTER TABLE IDENTITY_PROVIDER ALTER COLUMN STORE_TOKEN bit NULL;
GO

DECLARE @sql [nvarchar](MAX)
SELECT @sql = N'ALTER TABLE IDENTITY_PROVIDER DROP CONSTRAINT ' + QUOTENAME([df].[name]) FROM [sys].[columns] AS [c] INNER JOIN [sys].[default_constraints] AS [df] ON [df].[object_id] = [c].[default_object_id] WHERE [c].[object_id] = OBJECT_ID(N'IDENTITY_PROVIDER') AND [c].[name] = N'STORE_TOKEN'
EXEC sp_executesql @sql;
GO

DECLARE @sql [nvarchar](MAX)
SELECT @sql = N'ALTER TABLE IDENTITY_PROVIDER DROP CONSTRAINT ' + QUOTENAME([df].[name]) FROM [sys].[columns] AS [c] INNER JOIN [sys].[default_constraints] AS [df] ON [df].[object_id] = [c].[default_object_id] WHERE [c].[object_id] = OBJECT_ID(N'IDENTITY_PROVIDER') AND [c].[name] = N'ADD_TOKEN_ROLE'
EXEC sp_executesql @sql;
GO

ALTER TABLE IDENTITY_PROVIDER ALTER COLUMN ADD_TOKEN_ROLE bit NULL;
GO

DECLARE @sql [nvarchar](MAX)
SELECT @sql = N'ALTER TABLE IDENTITY_PROVIDER DROP CONSTRAINT ' + QUOTENAME([df].[name]) FROM [sys].[columns] AS [c] INNER JOIN [sys].[default_constraints] AS [df] ON [df].[object_id] = [c].[default_object_id] WHERE [c].[object_id] = OBJECT_ID(N'IDENTITY_PROVIDER') AND [c].[name] = N'AUTHENTICATE_BY_DEFAULT'
EXEC sp_executesql @sql;
GO

ALTER TABLE IDENTITY_PROVIDER ALTER COLUMN AUTHENTICATE_BY_DEFAULT bit NULL;
GO

DECLARE @sql [nvarchar](MAX)
SELECT @sql = N'ALTER TABLE IDENTITY_PROVIDER DROP CONSTRAINT ' + QUOTENAME([df].[name]) FROM [sys].[columns] AS [c] INNER JOIN [sys].[default_constraints] AS [df] ON [df].[object_id] = [c].[default_object_id] WHERE [c].[object_id] = OBJECT_ID(N'IDENTITY_PROVIDER') AND [c].[name] = N'LINK_ONLY'
EXEC sp_executesql @sql;
GO

ALTER TABLE IDENTITY_PROVIDER ALTER COLUMN LINK_ONLY bit NULL;
GO

DECLARE @sql [nvarchar](MAX)
SELECT @sql = N'ALTER TABLE IDENTITY_PROVIDER DROP CONSTRAINT ' + QUOTENAME([df].[name]) FROM [sys].[columns] AS [c] INNER JOIN [sys].[default_constraints] AS [df] ON [df].[object_id] = [c].[default_object_id] WHERE [c].[object_id] = OBJECT_ID(N'IDENTITY_PROVIDER') AND [c].[name] = N'HIDE_ON_LOGIN'
EXEC sp_executesql @sql;
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-idp-config-allow-null', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 170, '9:b667fb087874303b324c1af7fae4f606', 'dropDefaultValue columnName=TRUST_EMAIL, tableName=IDENTITY_PROVIDER; dropNotNullConstraint columnName=TRUST_EMAIL, tableName=IDENTITY_PROVIDER; dropNotNullConstraint columnName=STORE_TOKEN, tableName=IDENTITY_PROVIDER; dropDefaultValue columnName...', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-idp-config-allow-null-fixed-create-mssql-index::keycloak
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-idp-config-allow-null-fixed-create-mssql-index', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 171, '9:dcbbb24c151c3b0b59f12fede23cc94d', 'createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-remove-workflow-provider-id-column::keycloak
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-remove-workflow-provider-id-column', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 172, '9:d8eeb324484d45e946d03b953e168b21', 'dropIndex indexName=IDX_WORKFLOW_STATE_PROVIDER, tableName=WORKFLOW_STATE; createIndex indexName=IDX_WORKFLOW_STATE_PROVIDER, tableName=WORKFLOW_STATE; dropColumn columnName=WORKFLOW_PROVIDER_ID, tableName=WORKFLOW_STATE', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-add-remember-me::keycloak
ALTER TABLE OFFLINE_USER_SESSION ADD REMEMBER_ME bit;
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-add-remember-me', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 173, '9:a7273ea8b21bd2f674c9c49141999f05', 'addColumn tableName=OFFLINE_USER_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-add-sess-refresh-idx::keycloak
CREATE NONCLUSTERED INDEX IDX_USER_SESSION_EXPIRATION_CREATED ON OFFLINE_USER_SESSION(REALM_ID, OFFLINE_FLAG, REMEMBER_ME, CREATED_ON, USER_SESSION_ID, USER_ID);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-add-sess-refresh-idx', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 174, '9:ce49383d317ccbcd3434d1f21172b0b7', 'createIndex indexName=IDX_USER_SESSION_EXPIRATION_CREATED, tableName=OFFLINE_USER_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-add-sess-create-idx::keycloak
CREATE NONCLUSTERED INDEX IDX_USER_SESSION_EXPIRATION_LAST_REFRESH ON OFFLINE_USER_SESSION(REALM_ID, OFFLINE_FLAG, REMEMBER_ME, LAST_SESSION_REFRESH, USER_SESSION_ID, USER_ID);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-add-sess-create-idx', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 175, '9:aaee09e23a4d8468fbc5c51b7b314c58', 'createIndex indexName=IDX_USER_SESSION_EXPIRATION_LAST_REFRESH, tableName=OFFLINE_USER_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-drop-sess-refresh-idx::keycloak
DROP INDEX IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH ON OFFLINE_USER_SESSION;
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-drop-sess-refresh-idx', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 176, '9:f0082210b6ccbbaf81287c27aa23753c', 'dropIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-mysql-mariadb-default-charset-collation::keycloak
INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-mysql-mariadb-default-charset-collation', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 177, '9:1b383fa60d2db0a8952b365e725f9d16', 'customChange', '', 'MARK_RAN', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.5.0.xml::26.5.0-invitations-table-fixed2::keycloak
CREATE TABLE ORG_INVITATION (ID varchar(36) NOT NULL, ORGANIZATION_ID varchar(255) NOT NULL, EMAIL varchar(255) NOT NULL, FIRST_NAME varchar(255), LAST_NAME varchar(255), CREATED_AT int NOT NULL, EXPIRES_AT int, INVITE_LINK varchar(2048), CONSTRAINT CONSTRAINT_ORG_INVITATION PRIMARY KEY (ID));
GO

ALTER TABLE ORG_INVITATION ADD CONSTRAINT FK_ORG_INVITATION_ORG FOREIGN KEY (ORGANIZATION_ID) REFERENCES ORG (ID) ON DELETE CASCADE;
GO

CREATE NONCLUSTERED INDEX IDX_ORG_INVITATION_ORG_ID ON ORG_INVITATION(ORGANIZATION_ID);
GO

CREATE NONCLUSTERED INDEX IDX_ORG_INVITATION_EMAIL ON ORG_INVITATION(EMAIL);
GO

CREATE NONCLUSTERED INDEX IDX_ORG_INVITATION_EXPIRES ON ORG_INVITATION(EXPIRES_AT);
GO

ALTER TABLE ORG_INVITATION ADD CONSTRAINT UK_ORG_INVITATION_EMAIL UNIQUE (ORGANIZATION_ID, EMAIL);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.5.0-invitations-table-fixed2', 'keycloak', 'META-INF/jpa-changelog-26.5.0.xml', GETDATE(), 178, '9:322cb11fc03181903dcd67a54f8b3cf0', 'createTable tableName=ORG_INVITATION; addForeignKeyConstraint baseTableName=ORG_INVITATION, constraintName=FK_ORG_INVITATION_ORG, referencedTableName=ORG; createIndex indexName=IDX_ORG_INVITATION_ORG_ID, tableName=ORG_INVITATION; createIndex index...', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.6.0.xml::26.6.0-45009-broker-link-user-id::keycloak
CREATE NONCLUSTERED INDEX IDX_BROKER_LINK_USER_ID ON BROKER_LINK(USER_ID);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.6.0-45009-broker-link-user-id', 'keycloak', 'META-INF/jpa-changelog-26.6.0.xml', GETDATE(), 179, '9:05026bbbc8d2ead5afcbda2f5fdf3a2b', 'createIndex indexName=IDX_BROKER_LINK_USER_ID, tableName=BROKER_LINK', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

-- Changeset META-INF/jpa-changelog-26.6.0.xml::26.6.0-45009-broker-link-identity-provider::keycloak
CREATE NONCLUSTERED INDEX IDX_BROKER_LINK_IDENTITY_PROVIDER ON BROKER_LINK(REALM_ID, IDENTITY_PROVIDER, BROKER_USER_ID);
GO

INSERT INTO DATABASECHANGELOG (ID, AUTHOR, FILENAME, DATEEXECUTED, ORDEREXECUTED, MD5SUM, DESCRIPTION, COMMENTS, EXECTYPE, CONTEXTS, LABELS, LIQUIBASE, DEPLOYMENT_ID) VALUES ('26.6.0-45009-broker-link-identity-provider', 'keycloak', 'META-INF/jpa-changelog-26.6.0.xml', GETDATE(), 180, '9:7d9a0253c9de7be754efef8bba4265bd', 'createIndex indexName=IDX_BROKER_LINK_IDENTITY_PROVIDER, tableName=BROKER_LINK', '', 'EXECUTED', NULL, NULL, '4.33.0', '5252117607')
GO

