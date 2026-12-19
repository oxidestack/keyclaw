/*M!999999\- enable the sandbox mode */ 
-- MariaDB dump 10.20-11.8.9-MariaDB, for debian-linux-gnu (aarch64)
--
-- Host: 127.0.0.1    Database: kc
-- ------------------------------------------------------
-- Server version	11.8.9-MariaDB-ubu2404

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*M!100616 SET @OLD_NOTE_VERBOSITY=@@NOTE_VERBOSITY, NOTE_VERBOSITY=0 */;

--
-- Table structure for table `ADMIN_EVENT_ENTITY`
--

DROP TABLE IF EXISTS `ADMIN_EVENT_ENTITY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `ADMIN_EVENT_ENTITY` (
  `ID` varchar(36) NOT NULL,
  `ADMIN_EVENT_TIME` bigint(20) DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `OPERATION_TYPE` varchar(255) DEFAULT NULL,
  `AUTH_REALM_ID` varchar(255) DEFAULT NULL,
  `AUTH_CLIENT_ID` varchar(255) DEFAULT NULL,
  `AUTH_USER_ID` varchar(255) DEFAULT NULL,
  `IP_ADDRESS` varchar(255) DEFAULT NULL,
  `RESOURCE_PATH` text DEFAULT NULL,
  `REPRESENTATION` text DEFAULT NULL,
  `ERROR` varchar(255) DEFAULT NULL,
  `RESOURCE_TYPE` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_ADMIN_EVENT_TIME` (`REALM_ID`,`ADMIN_EVENT_TIME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ADMIN_EVENT_ENTITY`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `ADMIN_EVENT_ENTITY` WRITE;
/*!40000 ALTER TABLE `ADMIN_EVENT_ENTITY` DISABLE KEYS */;
/*!40000 ALTER TABLE `ADMIN_EVENT_ENTITY` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `ASSOCIATED_POLICY`
--

DROP TABLE IF EXISTS `ASSOCIATED_POLICY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `ASSOCIATED_POLICY` (
  `POLICY_ID` varchar(36) NOT NULL,
  `ASSOCIATED_POLICY_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`POLICY_ID`,`ASSOCIATED_POLICY_ID`),
  KEY `IDX_ASSOC_POL_ASSOC_POL_ID` (`ASSOCIATED_POLICY_ID`),
  CONSTRAINT `FK_FRSR5S213XCX4WNKOG82SSRFY` FOREIGN KEY (`ASSOCIATED_POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`),
  CONSTRAINT `FK_FRSRPAS14XCX4WNKOG82SSRFY` FOREIGN KEY (`POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ASSOCIATED_POLICY`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `ASSOCIATED_POLICY` WRITE;
/*!40000 ALTER TABLE `ASSOCIATED_POLICY` DISABLE KEYS */;
/*!40000 ALTER TABLE `ASSOCIATED_POLICY` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `AUTHENTICATION_EXECUTION`
--

DROP TABLE IF EXISTS `AUTHENTICATION_EXECUTION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `AUTHENTICATION_EXECUTION` (
  `ID` varchar(36) NOT NULL,
  `ALIAS` varchar(255) DEFAULT NULL,
  `AUTHENTICATOR` varchar(36) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `FLOW_ID` varchar(36) DEFAULT NULL,
  `REQUIREMENT` int(11) DEFAULT NULL,
  `PRIORITY` int(11) DEFAULT NULL,
  `AUTHENTICATOR_FLOW` tinyint(4) NOT NULL DEFAULT 0,
  `AUTH_FLOW_ID` varchar(36) DEFAULT NULL,
  `AUTH_CONFIG` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_AUTH_EXEC_REALM_FLOW` (`REALM_ID`,`FLOW_ID`),
  KEY `IDX_AUTH_EXEC_FLOW` (`FLOW_ID`),
  CONSTRAINT `FK_AUTH_EXEC_FLOW` FOREIGN KEY (`FLOW_ID`) REFERENCES `AUTHENTICATION_FLOW` (`ID`),
  CONSTRAINT `FK_AUTH_EXEC_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `AUTHENTICATION_EXECUTION`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `AUTHENTICATION_EXECUTION` WRITE;
/*!40000 ALTER TABLE `AUTHENTICATION_EXECUTION` DISABLE KEYS */;
INSERT INTO `AUTHENTICATION_EXECUTION` VALUES
('0a955a47-3a39-4a50-8e0a-0fc54feccb13',NULL,'docker-http-basic-authenticator','f19d587e-ba53-45af-92bf-c2a1c30cec20','1598105d-b1ec-40c6-9158-c9dff8627180',0,10,0,NULL,NULL),
('0b2798b7-1005-4dc9-9040-30336703e09e',NULL,'auth-otp-form','f19d587e-ba53-45af-92bf-c2a1c30cec20','3465e82c-48a4-4149-8535-b7dad57216cc',0,20,0,NULL,NULL),
('0fa3e57b-2961-44a0-b9e4-15821758d774',NULL,'registration-recaptcha-action','f19d587e-ba53-45af-92bf-c2a1c30cec20','61ef6856-7271-4583-a868-122b5b93c44f',3,60,0,NULL,NULL),
('14d998c8-567b-44ba-83d8-611f86fecd7d',NULL,'identity-provider-redirector','f19d587e-ba53-45af-92bf-c2a1c30cec20','b70b9737-f9cb-45e4-bd47-744a7bbfb242',2,25,0,NULL,NULL),
('15a76633-dc5d-4abe-b8f3-1e1c9f7ac65c',NULL,'reset-otp','f19d587e-ba53-45af-92bf-c2a1c30cec20','896dce4d-4d94-4c9e-9c46-ccbbae46130f',0,20,0,NULL,NULL),
('1a93e5a9-e76d-4283-80ca-1bc4b41d1d9b',NULL,'client-jwt','f19d587e-ba53-45af-92bf-c2a1c30cec20','4276db1c-535f-40ec-8697-47ba2ce47d09',2,20,0,NULL,NULL),
('1f4bfb7e-62e8-4765-b2b5-f21d0601616f',NULL,'registration-page-form','f19d587e-ba53-45af-92bf-c2a1c30cec20','a6696c32-5d83-4f2d-8958-3917b458aef8',0,10,1,'61ef6856-7271-4583-a868-122b5b93c44f',NULL),
('263531b5-4679-466e-b7e4-cfe98ab84142',NULL,NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','1c23b4ef-dfe8-4abc-9161-e085955e9d5a',0,20,1,'d71f3bf8-12f6-4142-b5fe-d12b03979f62',NULL),
('3794feb6-19ea-41e2-a864-d86cf9d1568d',NULL,NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','a5fcceee-d260-479c-b227-52e931944e7b',1,30,1,'da33021e-a38d-4eaa-8beb-df064e04f4a5',NULL),
('38728913-2575-45f7-9ab2-861581696e04',NULL,'idp-create-user-if-unique','f19d587e-ba53-45af-92bf-c2a1c30cec20','d6e39fb2-6b75-43a0-80dd-a8380a45ce88',2,10,0,NULL,'ffc54b84-cf67-45b8-95c0-3c5f503cc5cd'),
('3beb5a4d-7842-42c5-8511-4847a7495cca',NULL,'auth-username-password-form','f19d587e-ba53-45af-92bf-c2a1c30cec20','5050c08f-cf49-4d49-9471-d36ec54ea8ae',0,10,0,NULL,NULL),
('3fbf6364-afe7-43fa-a2a0-cfc1a8d07f05',NULL,'auth-cookie','f19d587e-ba53-45af-92bf-c2a1c30cec20','b70b9737-f9cb-45e4-bd47-744a7bbfb242',2,10,0,NULL,NULL),
('48dd8176-630a-455e-85e5-3e7d76e35845',NULL,'idp-review-profile','f19d587e-ba53-45af-92bf-c2a1c30cec20','f8cd7dfa-d25e-4bb4-a1b0-349c01970173',0,10,0,NULL,'d67e041d-e511-4a2f-87b7-6dd601fbf4f7'),
('52cdf003-f3d5-4ece-bda8-88d350474700',NULL,NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','f8cd7dfa-d25e-4bb4-a1b0-349c01970173',0,20,1,'d6e39fb2-6b75-43a0-80dd-a8380a45ce88',NULL),
('56b4106b-b655-4262-ba5e-4b888390c5e5',NULL,'registration-terms-and-conditions','f19d587e-ba53-45af-92bf-c2a1c30cec20','61ef6856-7271-4583-a868-122b5b93c44f',3,70,0,NULL,NULL),
('6668b111-b02f-44ee-9871-5158cc65f8f5',NULL,'conditional-user-configured','f19d587e-ba53-45af-92bf-c2a1c30cec20','896dce4d-4d94-4c9e-9c46-ccbbae46130f',0,10,0,NULL,NULL),
('68cfc053-f4a0-405a-93a7-6538e75378d9',NULL,'client-secret-jwt','f19d587e-ba53-45af-92bf-c2a1c30cec20','4276db1c-535f-40ec-8697-47ba2ce47d09',2,30,0,NULL,NULL),
('6b0a344c-3002-41b9-8f4f-1b3484aef8a9',NULL,NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','fcdf350c-c782-447e-8a97-b79db2da8491',1,20,1,'7ab40631-da7e-4cb4-8b24-87d1dece7875',NULL),
('6bb7b6eb-ea3e-492a-a883-b5fa3a45b46c',NULL,'registration-password-action','f19d587e-ba53-45af-92bf-c2a1c30cec20','61ef6856-7271-4583-a868-122b5b93c44f',0,50,0,NULL,NULL),
('7bb7dbe9-882b-4807-b6d6-6faff04865c9',NULL,'direct-grant-validate-otp','f19d587e-ba53-45af-92bf-c2a1c30cec20','da33021e-a38d-4eaa-8beb-df064e04f4a5',0,20,0,NULL,NULL),
('85587d9c-a548-481b-afb7-68c2cb5b01ab',NULL,'conditional-user-configured','f19d587e-ba53-45af-92bf-c2a1c30cec20','7ab40631-da7e-4cb4-8b24-87d1dece7875',0,10,0,NULL,NULL),
('861a3b9c-645b-4a8e-9bd8-d348eb3c32dc',NULL,'idp-username-password-form','f19d587e-ba53-45af-92bf-c2a1c30cec20','fcdf350c-c782-447e-8a97-b79db2da8491',0,10,0,NULL,NULL),
('8787879b-47cf-490f-9b5e-03338313bdbe',NULL,'http-basic-authenticator','f19d587e-ba53-45af-92bf-c2a1c30cec20','60d30aeb-abd0-4701-8107-7144ad065b48',0,10,0,NULL,NULL),
('8c9674e6-9949-47e3-b883-72ffcc4834b4',NULL,'idp-confirm-link','f19d587e-ba53-45af-92bf-c2a1c30cec20','1c23b4ef-dfe8-4abc-9161-e085955e9d5a',0,10,0,NULL,NULL),
('981c5c8d-3b27-4609-9c63-beada7c222ca',NULL,'auth-spnego','f19d587e-ba53-45af-92bf-c2a1c30cec20','b70b9737-f9cb-45e4-bd47-744a7bbfb242',3,20,0,NULL,NULL),
('a3e2df7c-0cfe-4888-a008-ae662510afdb',NULL,NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','d71f3bf8-12f6-4142-b5fe-d12b03979f62',2,20,1,'fcdf350c-c782-447e-8a97-b79db2da8491',NULL),
('a5312ee6-6ea3-41fe-89ba-a18f76d66dec',NULL,'idp-email-verification','f19d587e-ba53-45af-92bf-c2a1c30cec20','d71f3bf8-12f6-4142-b5fe-d12b03979f62',2,10,0,NULL,NULL),
('af94444d-9bc3-4c6e-aa66-597f77aab66d',NULL,'reset-password','f19d587e-ba53-45af-92bf-c2a1c30cec20','9de94e04-4be4-45b5-94b7-b5b650a32311',0,30,0,NULL,NULL),
('b4df499b-e698-46c9-a3c9-3a980db07715',NULL,'client-x509','f19d587e-ba53-45af-92bf-c2a1c30cec20','4276db1c-535f-40ec-8697-47ba2ce47d09',2,40,0,NULL,NULL),
('b8961997-8ea0-48b7-9b39-6d0e18ab8344',NULL,'auth-otp-form','f19d587e-ba53-45af-92bf-c2a1c30cec20','7ab40631-da7e-4cb4-8b24-87d1dece7875',0,20,0,NULL,NULL),
('c11dc82e-a2f4-41bf-ad58-a05d3f5a52c9',NULL,'conditional-user-configured','f19d587e-ba53-45af-92bf-c2a1c30cec20','3465e82c-48a4-4149-8535-b7dad57216cc',0,10,0,NULL,NULL),
('cdca6a34-68f0-445a-9828-a1a1269d716d',NULL,'registration-user-creation','f19d587e-ba53-45af-92bf-c2a1c30cec20','61ef6856-7271-4583-a868-122b5b93c44f',0,20,0,NULL,NULL),
('d2dfda51-8248-479f-a6e9-2f8e8696bdf3',NULL,NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','b70b9737-f9cb-45e4-bd47-744a7bbfb242',2,30,1,'5050c08f-cf49-4d49-9471-d36ec54ea8ae',NULL),
('d504c8d7-f735-40b3-90d3-4c9af2077c36',NULL,'direct-grant-validate-password','f19d587e-ba53-45af-92bf-c2a1c30cec20','a5fcceee-d260-479c-b227-52e931944e7b',0,20,0,NULL,NULL),
('d802739d-651b-4067-a60b-80226d9f10e8',NULL,'client-secret','f19d587e-ba53-45af-92bf-c2a1c30cec20','4276db1c-535f-40ec-8697-47ba2ce47d09',2,10,0,NULL,NULL),
('dc708449-e478-4ee2-b7da-c00b34b55718',NULL,'direct-grant-validate-username','f19d587e-ba53-45af-92bf-c2a1c30cec20','a5fcceee-d260-479c-b227-52e931944e7b',0,10,0,NULL,NULL),
('e49a4811-6a71-4f75-bae0-448484a56e43',NULL,'conditional-user-configured','f19d587e-ba53-45af-92bf-c2a1c30cec20','da33021e-a38d-4eaa-8beb-df064e04f4a5',0,10,0,NULL,NULL),
('e587cce2-c799-402a-894e-f38e42d17091',NULL,NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','d6e39fb2-6b75-43a0-80dd-a8380a45ce88',2,20,1,'1c23b4ef-dfe8-4abc-9161-e085955e9d5a',NULL),
('e968b028-e142-4d5d-8ee1-de7e2e10d65b',NULL,NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','5050c08f-cf49-4d49-9471-d36ec54ea8ae',1,20,1,'3465e82c-48a4-4149-8535-b7dad57216cc',NULL),
('eba433ec-8ccf-42cc-a60d-d1b08f3988a9',NULL,'reset-credentials-choose-user','f19d587e-ba53-45af-92bf-c2a1c30cec20','9de94e04-4be4-45b5-94b7-b5b650a32311',0,10,0,NULL,NULL),
('f19fc52f-4782-4790-913b-417402d63507',NULL,NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','9de94e04-4be4-45b5-94b7-b5b650a32311',1,40,1,'896dce4d-4d94-4c9e-9c46-ccbbae46130f',NULL),
('fd81ec21-b967-4ef5-8d13-6ecf041e0cfe',NULL,'reset-credential-email','f19d587e-ba53-45af-92bf-c2a1c30cec20','9de94e04-4be4-45b5-94b7-b5b650a32311',0,20,0,NULL,NULL);
/*!40000 ALTER TABLE `AUTHENTICATION_EXECUTION` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `AUTHENTICATION_FLOW`
--

DROP TABLE IF EXISTS `AUTHENTICATION_FLOW`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `AUTHENTICATION_FLOW` (
  `ID` varchar(36) NOT NULL,
  `ALIAS` varchar(255) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `PROVIDER_ID` varchar(36) NOT NULL DEFAULT 'basic-flow',
  `TOP_LEVEL` tinyint(4) NOT NULL DEFAULT 0,
  `BUILT_IN` tinyint(4) NOT NULL DEFAULT 0,
  PRIMARY KEY (`ID`),
  KEY `IDX_AUTH_FLOW_REALM` (`REALM_ID`),
  CONSTRAINT `FK_AUTH_FLOW_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `AUTHENTICATION_FLOW`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `AUTHENTICATION_FLOW` WRITE;
/*!40000 ALTER TABLE `AUTHENTICATION_FLOW` DISABLE KEYS */;
INSERT INTO `AUTHENTICATION_FLOW` VALUES
('1598105d-b1ec-40c6-9158-c9dff8627180','docker auth','Used by Docker clients to authenticate against the IDP','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',1,1),
('1c23b4ef-dfe8-4abc-9161-e085955e9d5a','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',0,1),
('3465e82c-48a4-4149-8535-b7dad57216cc','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',0,1),
('4276db1c-535f-40ec-8697-47ba2ce47d09','clients','Base authentication for clients','f19d587e-ba53-45af-92bf-c2a1c30cec20','client-flow',1,1),
('5050c08f-cf49-4d49-9471-d36ec54ea8ae','forms','Username, password, otp and other auth forms.','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',0,1),
('60d30aeb-abd0-4701-8107-7144ad065b48','saml ecp','SAML ECP Profile Authentication Flow','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',1,1),
('61ef6856-7271-4583-a868-122b5b93c44f','registration form','registration form','f19d587e-ba53-45af-92bf-c2a1c30cec20','form-flow',0,1),
('7ab40631-da7e-4cb4-8b24-87d1dece7875','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',0,1),
('896dce4d-4d94-4c9e-9c46-ccbbae46130f','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',0,1),
('9de94e04-4be4-45b5-94b7-b5b650a32311','reset credentials','Reset credentials for a user if they forgot their password or something','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',1,1),
('a5fcceee-d260-479c-b227-52e931944e7b','direct grant','OpenID Connect Resource Owner Grant','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',1,1),
('a6696c32-5d83-4f2d-8958-3917b458aef8','registration','registration flow','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',1,1),
('b70b9737-f9cb-45e4-bd47-744a7bbfb242','browser','browser based authentication','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',1,1),
('d6e39fb2-6b75-43a0-80dd-a8380a45ce88','User creation or linking','Flow for the existing/non-existing user alternatives','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',0,1),
('d71f3bf8-12f6-4142-b5fe-d12b03979f62','Account verification options','Method with which to verity the existing account','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',0,1),
('da33021e-a38d-4eaa-8beb-df064e04f4a5','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',0,1),
('f8cd7dfa-d25e-4bb4-a1b0-349c01970173','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',1,1),
('fcdf350c-c782-447e-8a97-b79db2da8491','Verify Existing Account by Re-authentication','Reauthentication of existing account','f19d587e-ba53-45af-92bf-c2a1c30cec20','basic-flow',0,1);
/*!40000 ALTER TABLE `AUTHENTICATION_FLOW` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `AUTHENTICATOR_CONFIG`
--

DROP TABLE IF EXISTS `AUTHENTICATOR_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `AUTHENTICATOR_CONFIG` (
  `ID` varchar(36) NOT NULL,
  `ALIAS` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_AUTH_CONFIG_REALM` (`REALM_ID`),
  CONSTRAINT `FK_AUTH_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `AUTHENTICATOR_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `AUTHENTICATOR_CONFIG` WRITE;
/*!40000 ALTER TABLE `AUTHENTICATOR_CONFIG` DISABLE KEYS */;
INSERT INTO `AUTHENTICATOR_CONFIG` VALUES
('d67e041d-e511-4a2f-87b7-6dd601fbf4f7','review profile config','f19d587e-ba53-45af-92bf-c2a1c30cec20'),
('ffc54b84-cf67-45b8-95c0-3c5f503cc5cd','create unique user config','f19d587e-ba53-45af-92bf-c2a1c30cec20');
/*!40000 ALTER TABLE `AUTHENTICATOR_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `AUTHENTICATOR_CONFIG_ENTRY`
--

DROP TABLE IF EXISTS `AUTHENTICATOR_CONFIG_ENTRY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `AUTHENTICATOR_CONFIG_ENTRY` (
  `AUTHENTICATOR_ID` varchar(36) NOT NULL,
  `VALUE` longtext DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`AUTHENTICATOR_ID`,`NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `AUTHENTICATOR_CONFIG_ENTRY`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `AUTHENTICATOR_CONFIG_ENTRY` WRITE;
/*!40000 ALTER TABLE `AUTHENTICATOR_CONFIG_ENTRY` DISABLE KEYS */;
INSERT INTO `AUTHENTICATOR_CONFIG_ENTRY` VALUES
('d67e041d-e511-4a2f-87b7-6dd601fbf4f7','missing','update.profile.on.first.login'),
('ffc54b84-cf67-45b8-95c0-3c5f503cc5cd','false','require.password.update.after.registration');
/*!40000 ALTER TABLE `AUTHENTICATOR_CONFIG_ENTRY` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `BROKER_LINK`
--

DROP TABLE IF EXISTS `BROKER_LINK`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `BROKER_LINK` (
  `IDENTITY_PROVIDER` varchar(255) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `BROKER_USER_ID` varchar(255) DEFAULT NULL,
  `BROKER_USERNAME` varchar(255) DEFAULT NULL,
  `TOKEN` text DEFAULT NULL,
  `USER_ID` varchar(255) NOT NULL,
  PRIMARY KEY (`IDENTITY_PROVIDER`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `BROKER_LINK`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `BROKER_LINK` WRITE;
/*!40000 ALTER TABLE `BROKER_LINK` DISABLE KEYS */;
/*!40000 ALTER TABLE `BROKER_LINK` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT`
--

DROP TABLE IF EXISTS `CLIENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT` (
  `ID` varchar(36) NOT NULL,
  `ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `FULL_SCOPE_ALLOWED` tinyint(4) NOT NULL DEFAULT 0,
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int(11) DEFAULT NULL,
  `PUBLIC_CLIENT` tinyint(4) NOT NULL DEFAULT 0,
  `SECRET` varchar(255) DEFAULT NULL,
  `BASE_URL` varchar(255) DEFAULT NULL,
  `BEARER_ONLY` tinyint(4) NOT NULL DEFAULT 0,
  `MANAGEMENT_URL` varchar(255) DEFAULT NULL,
  `SURROGATE_AUTH_REQUIRED` tinyint(4) NOT NULL DEFAULT 0,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `PROTOCOL` varchar(255) DEFAULT NULL,
  `NODE_REREG_TIMEOUT` int(11) DEFAULT 0,
  `FRONTCHANNEL_LOGOUT` tinyint(4) NOT NULL DEFAULT 0,
  `CONSENT_REQUIRED` tinyint(4) NOT NULL DEFAULT 0,
  `NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `SERVICE_ACCOUNTS_ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `CLIENT_AUTHENTICATOR_TYPE` varchar(255) DEFAULT NULL,
  `ROOT_URL` varchar(255) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `REGISTRATION_TOKEN` varchar(255) DEFAULT NULL,
  `STANDARD_FLOW_ENABLED` tinyint(4) NOT NULL DEFAULT 1,
  `IMPLICIT_FLOW_ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `DIRECT_ACCESS_GRANTS_ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `ALWAYS_DISPLAY_IN_CONSOLE` tinyint(4) NOT NULL DEFAULT 0,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_B71CJLBENV945RB6GCON438AT` (`REALM_ID`,`CLIENT_ID`),
  KEY `IDX_CLIENT_ID` (`CLIENT_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT` WRITE;
/*!40000 ALTER TABLE `CLIENT` DISABLE KEYS */;
INSERT INTO `CLIENT` VALUES
('5f2424b6-4f97-42dd-be43-8378036f55d2',1,0,'broker',0,0,NULL,NULL,1,NULL,0,'f19d587e-ba53-45af-92bf-c2a1c30cec20','openid-connect',0,0,0,'${client_broker}',0,'client-secret',NULL,NULL,NULL,1,0,0,0),
('68352df4-0601-4d28-b95f-444ac60e1a00',1,0,'account-console',0,1,NULL,'/realms/master/account/',0,NULL,0,'f19d587e-ba53-45af-92bf-c2a1c30cec20','openid-connect',0,0,0,'${client_account-console}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',1,0,'account',0,1,NULL,'/realms/master/account/',0,NULL,0,'f19d587e-ba53-45af-92bf-c2a1c30cec20','openid-connect',0,0,0,'${client_account}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,0,'master-realm',0,0,NULL,NULL,1,NULL,0,'f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL,0,0,0,'master Realm',0,'client-secret',NULL,NULL,NULL,1,0,0,0),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa',1,0,'security-admin-console',0,1,NULL,'/admin/master/console/',0,NULL,0,'f19d587e-ba53-45af-92bf-c2a1c30cec20','openid-connect',0,0,0,'${client_security-admin-console}',0,'client-secret','${authAdminUrl}',NULL,NULL,1,0,0,0),
('edf412f8-a68c-4649-ad16-f7559f26b3b7',1,0,'admin-cli',0,1,NULL,NULL,0,NULL,0,'f19d587e-ba53-45af-92bf-c2a1c30cec20','openid-connect',0,0,0,'${client_admin-cli}',0,'client-secret',NULL,NULL,NULL,0,0,1,0);
/*!40000 ALTER TABLE `CLIENT` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_ATTRIBUTES`
--

DROP TABLE IF EXISTS `CLIENT_ATTRIBUTES`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_ATTRIBUTES` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  PRIMARY KEY (`CLIENT_ID`,`NAME`),
  KEY `IDX_CLIENT_ATT_BY_NAME_VALUE` (`NAME`,`VALUE`(255)),
  CONSTRAINT `FK3C47C64BEACCA966` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_ATTRIBUTES`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_ATTRIBUTES` WRITE;
/*!40000 ALTER TABLE `CLIENT_ATTRIBUTES` DISABLE KEYS */;
INSERT INTO `CLIENT_ATTRIBUTES` VALUES
('68352df4-0601-4d28-b95f-444ac60e1a00','pkce.code.challenge.method','S256'),
('68352df4-0601-4d28-b95f-444ac60e1a00','post.logout.redirect.uris','+'),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','post.logout.redirect.uris','+'),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','pkce.code.challenge.method','S256'),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','post.logout.redirect.uris','+');
/*!40000 ALTER TABLE `CLIENT_ATTRIBUTES` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_AUTH_FLOW_BINDINGS`
--

DROP TABLE IF EXISTS `CLIENT_AUTH_FLOW_BINDINGS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_AUTH_FLOW_BINDINGS` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `FLOW_ID` varchar(36) DEFAULT NULL,
  `BINDING_NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`BINDING_NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_AUTH_FLOW_BINDINGS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_AUTH_FLOW_BINDINGS` WRITE;
/*!40000 ALTER TABLE `CLIENT_AUTH_FLOW_BINDINGS` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_AUTH_FLOW_BINDINGS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_INITIAL_ACCESS`
--

DROP TABLE IF EXISTS `CLIENT_INITIAL_ACCESS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_INITIAL_ACCESS` (
  `ID` varchar(36) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `TIMESTAMP` int(11) DEFAULT NULL,
  `EXPIRATION` int(11) DEFAULT NULL,
  `COUNT` int(11) DEFAULT NULL,
  `REMAINING_COUNT` int(11) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_CLIENT_INIT_ACC_REALM` (`REALM_ID`),
  CONSTRAINT `FK_CLIENT_INIT_ACC_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_INITIAL_ACCESS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_INITIAL_ACCESS` WRITE;
/*!40000 ALTER TABLE `CLIENT_INITIAL_ACCESS` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_INITIAL_ACCESS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_NODE_REGISTRATIONS`
--

DROP TABLE IF EXISTS `CLIENT_NODE_REGISTRATIONS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_NODE_REGISTRATIONS` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `VALUE` int(11) DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`NAME`),
  CONSTRAINT `FK4129723BA992F594` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_NODE_REGISTRATIONS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_NODE_REGISTRATIONS` WRITE;
/*!40000 ALTER TABLE `CLIENT_NODE_REGISTRATIONS` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_NODE_REGISTRATIONS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_SCOPE`
--

DROP TABLE IF EXISTS `CLIENT_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SCOPE` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `PROTOCOL` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_CLI_SCOPE` (`REALM_ID`,`NAME`),
  KEY `IDX_REALM_CLSCOPE` (`REALM_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SCOPE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_SCOPE` WRITE;
/*!40000 ALTER TABLE `CLIENT_SCOPE` DISABLE KEYS */;
INSERT INTO `CLIENT_SCOPE` VALUES
('2d1c965a-8af5-42a6-a606-3c7fe743b914','address','f19d587e-ba53-45af-92bf-c2a1c30cec20','OpenID Connect built-in scope: address','openid-connect'),
('4df1c36b-3d41-4a67-8946-21b089ebb34c','web-origins','f19d587e-ba53-45af-92bf-c2a1c30cec20','OpenID Connect scope for add allowed web origins to the access token','openid-connect'),
('775cdca7-6841-4106-95b0-1d78c68d5cbc','offline_access','f19d587e-ba53-45af-92bf-c2a1c30cec20','OpenID Connect built-in scope: offline_access','openid-connect'),
('801e1ef2-d60c-4505-a1a8-62a50384320c','microprofile-jwt','f19d587e-ba53-45af-92bf-c2a1c30cec20','Microprofile - JWT built-in scope','openid-connect'),
('8711295f-85d1-4166-aa9c-6ee83ac75e75','email','f19d587e-ba53-45af-92bf-c2a1c30cec20','OpenID Connect built-in scope: email','openid-connect'),
('a95b4067-62cc-49b2-96b0-3c938aa231de','role_list','f19d587e-ba53-45af-92bf-c2a1c30cec20','SAML role list','saml'),
('bc3a8948-2825-45da-be2e-6997e3a9569d','acr','f19d587e-ba53-45af-92bf-c2a1c30cec20','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),
('c4969f3b-0a7e-4359-8aee-27a7dd213bf0','phone','f19d587e-ba53-45af-92bf-c2a1c30cec20','OpenID Connect built-in scope: phone','openid-connect'),
('c504c4a2-8f7f-4736-aed4-d4c51c590460','profile','f19d587e-ba53-45af-92bf-c2a1c30cec20','OpenID Connect built-in scope: profile','openid-connect'),
('cfa25cc9-b4dc-4467-a4e3-b0014ab60c72','roles','f19d587e-ba53-45af-92bf-c2a1c30cec20','OpenID Connect scope for add user roles to the access token','openid-connect');
/*!40000 ALTER TABLE `CLIENT_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_SCOPE_ATTRIBUTES`
--

DROP TABLE IF EXISTS `CLIENT_SCOPE_ATTRIBUTES`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SCOPE_ATTRIBUTES` (
  `SCOPE_ID` varchar(36) NOT NULL,
  `VALUE` text DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`SCOPE_ID`,`NAME`),
  KEY `IDX_CLSCOPE_ATTRS` (`SCOPE_ID`),
  CONSTRAINT `FK_CL_SCOPE_ATTR_SCOPE` FOREIGN KEY (`SCOPE_ID`) REFERENCES `CLIENT_SCOPE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SCOPE_ATTRIBUTES`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_SCOPE_ATTRIBUTES` WRITE;
/*!40000 ALTER TABLE `CLIENT_SCOPE_ATTRIBUTES` DISABLE KEYS */;
INSERT INTO `CLIENT_SCOPE_ATTRIBUTES` VALUES
('2d1c965a-8af5-42a6-a606-3c7fe743b914','${addressScopeConsentText}','consent.screen.text'),
('2d1c965a-8af5-42a6-a606-3c7fe743b914','true','display.on.consent.screen'),
('2d1c965a-8af5-42a6-a606-3c7fe743b914','true','include.in.token.scope'),
('4df1c36b-3d41-4a67-8946-21b089ebb34c','','consent.screen.text'),
('4df1c36b-3d41-4a67-8946-21b089ebb34c','false','display.on.consent.screen'),
('4df1c36b-3d41-4a67-8946-21b089ebb34c','false','include.in.token.scope'),
('775cdca7-6841-4106-95b0-1d78c68d5cbc','${offlineAccessScopeConsentText}','consent.screen.text'),
('775cdca7-6841-4106-95b0-1d78c68d5cbc','true','display.on.consent.screen'),
('801e1ef2-d60c-4505-a1a8-62a50384320c','false','display.on.consent.screen'),
('801e1ef2-d60c-4505-a1a8-62a50384320c','true','include.in.token.scope'),
('8711295f-85d1-4166-aa9c-6ee83ac75e75','${emailScopeConsentText}','consent.screen.text'),
('8711295f-85d1-4166-aa9c-6ee83ac75e75','true','display.on.consent.screen'),
('8711295f-85d1-4166-aa9c-6ee83ac75e75','true','include.in.token.scope'),
('a95b4067-62cc-49b2-96b0-3c938aa231de','${samlRoleListScopeConsentText}','consent.screen.text'),
('a95b4067-62cc-49b2-96b0-3c938aa231de','true','display.on.consent.screen'),
('bc3a8948-2825-45da-be2e-6997e3a9569d','false','display.on.consent.screen'),
('bc3a8948-2825-45da-be2e-6997e3a9569d','false','include.in.token.scope'),
('c4969f3b-0a7e-4359-8aee-27a7dd213bf0','${phoneScopeConsentText}','consent.screen.text'),
('c4969f3b-0a7e-4359-8aee-27a7dd213bf0','true','display.on.consent.screen'),
('c4969f3b-0a7e-4359-8aee-27a7dd213bf0','true','include.in.token.scope'),
('c504c4a2-8f7f-4736-aed4-d4c51c590460','${profileScopeConsentText}','consent.screen.text'),
('c504c4a2-8f7f-4736-aed4-d4c51c590460','true','display.on.consent.screen'),
('c504c4a2-8f7f-4736-aed4-d4c51c590460','true','include.in.token.scope'),
('cfa25cc9-b4dc-4467-a4e3-b0014ab60c72','${rolesScopeConsentText}','consent.screen.text'),
('cfa25cc9-b4dc-4467-a4e3-b0014ab60c72','true','display.on.consent.screen'),
('cfa25cc9-b4dc-4467-a4e3-b0014ab60c72','false','include.in.token.scope');
/*!40000 ALTER TABLE `CLIENT_SCOPE_ATTRIBUTES` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_SCOPE_CLIENT`
--

DROP TABLE IF EXISTS `CLIENT_SCOPE_CLIENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SCOPE_CLIENT` (
  `CLIENT_ID` varchar(255) NOT NULL,
  `SCOPE_ID` varchar(255) NOT NULL,
  `DEFAULT_SCOPE` tinyint(4) NOT NULL DEFAULT 0,
  PRIMARY KEY (`CLIENT_ID`,`SCOPE_ID`),
  KEY `IDX_CLSCOPE_CL` (`CLIENT_ID`),
  KEY `IDX_CL_CLSCOPE` (`SCOPE_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SCOPE_CLIENT`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_SCOPE_CLIENT` WRITE;
/*!40000 ALTER TABLE `CLIENT_SCOPE_CLIENT` DISABLE KEYS */;
INSERT INTO `CLIENT_SCOPE_CLIENT` VALUES
('5f2424b6-4f97-42dd-be43-8378036f55d2','2d1c965a-8af5-42a6-a606-3c7fe743b914',0),
('5f2424b6-4f97-42dd-be43-8378036f55d2','4df1c36b-3d41-4a67-8946-21b089ebb34c',1),
('5f2424b6-4f97-42dd-be43-8378036f55d2','775cdca7-6841-4106-95b0-1d78c68d5cbc',0),
('5f2424b6-4f97-42dd-be43-8378036f55d2','801e1ef2-d60c-4505-a1a8-62a50384320c',0),
('5f2424b6-4f97-42dd-be43-8378036f55d2','8711295f-85d1-4166-aa9c-6ee83ac75e75',1),
('5f2424b6-4f97-42dd-be43-8378036f55d2','bc3a8948-2825-45da-be2e-6997e3a9569d',1),
('5f2424b6-4f97-42dd-be43-8378036f55d2','c4969f3b-0a7e-4359-8aee-27a7dd213bf0',0),
('5f2424b6-4f97-42dd-be43-8378036f55d2','c504c4a2-8f7f-4736-aed4-d4c51c590460',1),
('5f2424b6-4f97-42dd-be43-8378036f55d2','cfa25cc9-b4dc-4467-a4e3-b0014ab60c72',1),
('68352df4-0601-4d28-b95f-444ac60e1a00','2d1c965a-8af5-42a6-a606-3c7fe743b914',0),
('68352df4-0601-4d28-b95f-444ac60e1a00','4df1c36b-3d41-4a67-8946-21b089ebb34c',1),
('68352df4-0601-4d28-b95f-444ac60e1a00','775cdca7-6841-4106-95b0-1d78c68d5cbc',0),
('68352df4-0601-4d28-b95f-444ac60e1a00','801e1ef2-d60c-4505-a1a8-62a50384320c',0),
('68352df4-0601-4d28-b95f-444ac60e1a00','8711295f-85d1-4166-aa9c-6ee83ac75e75',1),
('68352df4-0601-4d28-b95f-444ac60e1a00','bc3a8948-2825-45da-be2e-6997e3a9569d',1),
('68352df4-0601-4d28-b95f-444ac60e1a00','c4969f3b-0a7e-4359-8aee-27a7dd213bf0',0),
('68352df4-0601-4d28-b95f-444ac60e1a00','c504c4a2-8f7f-4736-aed4-d4c51c590460',1),
('68352df4-0601-4d28-b95f-444ac60e1a00','cfa25cc9-b4dc-4467-a4e3-b0014ab60c72',1),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','2d1c965a-8af5-42a6-a606-3c7fe743b914',0),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','4df1c36b-3d41-4a67-8946-21b089ebb34c',1),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','775cdca7-6841-4106-95b0-1d78c68d5cbc',0),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','801e1ef2-d60c-4505-a1a8-62a50384320c',0),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','8711295f-85d1-4166-aa9c-6ee83ac75e75',1),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','bc3a8948-2825-45da-be2e-6997e3a9569d',1),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','c4969f3b-0a7e-4359-8aee-27a7dd213bf0',0),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','c504c4a2-8f7f-4736-aed4-d4c51c590460',1),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','cfa25cc9-b4dc-4467-a4e3-b0014ab60c72',1),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b','2d1c965a-8af5-42a6-a606-3c7fe743b914',0),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b','4df1c36b-3d41-4a67-8946-21b089ebb34c',1),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b','775cdca7-6841-4106-95b0-1d78c68d5cbc',0),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b','801e1ef2-d60c-4505-a1a8-62a50384320c',0),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b','8711295f-85d1-4166-aa9c-6ee83ac75e75',1),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b','bc3a8948-2825-45da-be2e-6997e3a9569d',1),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b','c4969f3b-0a7e-4359-8aee-27a7dd213bf0',0),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b','c504c4a2-8f7f-4736-aed4-d4c51c590460',1),
('8c499ba5-74ac-4b58-a8ca-c5edac480a4b','cfa25cc9-b4dc-4467-a4e3-b0014ab60c72',1),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','2d1c965a-8af5-42a6-a606-3c7fe743b914',0),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','4df1c36b-3d41-4a67-8946-21b089ebb34c',1),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','775cdca7-6841-4106-95b0-1d78c68d5cbc',0),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','801e1ef2-d60c-4505-a1a8-62a50384320c',0),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','8711295f-85d1-4166-aa9c-6ee83ac75e75',1),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','bc3a8948-2825-45da-be2e-6997e3a9569d',1),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','c4969f3b-0a7e-4359-8aee-27a7dd213bf0',0),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','c504c4a2-8f7f-4736-aed4-d4c51c590460',1),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','cfa25cc9-b4dc-4467-a4e3-b0014ab60c72',1),
('edf412f8-a68c-4649-ad16-f7559f26b3b7','2d1c965a-8af5-42a6-a606-3c7fe743b914',0),
('edf412f8-a68c-4649-ad16-f7559f26b3b7','4df1c36b-3d41-4a67-8946-21b089ebb34c',1),
('edf412f8-a68c-4649-ad16-f7559f26b3b7','775cdca7-6841-4106-95b0-1d78c68d5cbc',0),
('edf412f8-a68c-4649-ad16-f7559f26b3b7','801e1ef2-d60c-4505-a1a8-62a50384320c',0),
('edf412f8-a68c-4649-ad16-f7559f26b3b7','8711295f-85d1-4166-aa9c-6ee83ac75e75',1),
('edf412f8-a68c-4649-ad16-f7559f26b3b7','bc3a8948-2825-45da-be2e-6997e3a9569d',1),
('edf412f8-a68c-4649-ad16-f7559f26b3b7','c4969f3b-0a7e-4359-8aee-27a7dd213bf0',0),
('edf412f8-a68c-4649-ad16-f7559f26b3b7','c504c4a2-8f7f-4736-aed4-d4c51c590460',1),
('edf412f8-a68c-4649-ad16-f7559f26b3b7','cfa25cc9-b4dc-4467-a4e3-b0014ab60c72',1);
/*!40000 ALTER TABLE `CLIENT_SCOPE_CLIENT` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_SCOPE_ROLE_MAPPING`
--

DROP TABLE IF EXISTS `CLIENT_SCOPE_ROLE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SCOPE_ROLE_MAPPING` (
  `SCOPE_ID` varchar(36) NOT NULL,
  `ROLE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`SCOPE_ID`,`ROLE_ID`),
  KEY `IDX_CLSCOPE_ROLE` (`SCOPE_ID`),
  KEY `IDX_ROLE_CLSCOPE` (`ROLE_ID`),
  CONSTRAINT `FK_CL_SCOPE_RM_SCOPE` FOREIGN KEY (`SCOPE_ID`) REFERENCES `CLIENT_SCOPE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SCOPE_ROLE_MAPPING`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_SCOPE_ROLE_MAPPING` WRITE;
/*!40000 ALTER TABLE `CLIENT_SCOPE_ROLE_MAPPING` DISABLE KEYS */;
INSERT INTO `CLIENT_SCOPE_ROLE_MAPPING` VALUES
('775cdca7-6841-4106-95b0-1d78c68d5cbc','b7c08b8e-5750-4c04-ad58-e8310701e89d');
/*!40000 ALTER TABLE `CLIENT_SCOPE_ROLE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_SESSION`
--

DROP TABLE IF EXISTS `CLIENT_SESSION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(36) DEFAULT NULL,
  `REDIRECT_URI` varchar(255) DEFAULT NULL,
  `STATE` varchar(255) DEFAULT NULL,
  `TIMESTAMP` int(11) DEFAULT NULL,
  `SESSION_ID` varchar(36) DEFAULT NULL,
  `AUTH_METHOD` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `AUTH_USER_ID` varchar(36) DEFAULT NULL,
  `CURRENT_ACTION` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_CLIENT_SESSION_SESSION` (`SESSION_ID`),
  CONSTRAINT `FK_B4AO2VCVAT6UKAU74WBWTFQO1` FOREIGN KEY (`SESSION_ID`) REFERENCES `USER_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_SESSION` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_SESSION_AUTH_STATUS`
--

DROP TABLE IF EXISTS `CLIENT_SESSION_AUTH_STATUS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION_AUTH_STATUS` (
  `AUTHENTICATOR` varchar(36) NOT NULL,
  `STATUS` int(11) DEFAULT NULL,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`AUTHENTICATOR`),
  CONSTRAINT `AUTH_STATUS_CONSTRAINT` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION_AUTH_STATUS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_SESSION_AUTH_STATUS` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION_AUTH_STATUS` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION_AUTH_STATUS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_SESSION_NOTE`
--

DROP TABLE IF EXISTS `CLIENT_SESSION_NOTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION_NOTE` (
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`NAME`),
  CONSTRAINT `FK5EDFB00FF51C2736` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION_NOTE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_SESSION_NOTE` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION_NOTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION_NOTE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_SESSION_PROT_MAPPER`
--

DROP TABLE IF EXISTS `CLIENT_SESSION_PROT_MAPPER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION_PROT_MAPPER` (
  `PROTOCOL_MAPPER_ID` varchar(36) NOT NULL,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`PROTOCOL_MAPPER_ID`),
  CONSTRAINT `FK_33A8SGQW18I532811V7O2DK89` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION_PROT_MAPPER`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_SESSION_PROT_MAPPER` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION_PROT_MAPPER` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION_PROT_MAPPER` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_SESSION_ROLE`
--

DROP TABLE IF EXISTS `CLIENT_SESSION_ROLE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION_ROLE` (
  `ROLE_ID` varchar(255) NOT NULL,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`ROLE_ID`),
  CONSTRAINT `FK_11B7SGQW18I532811V7O2DV76` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION_ROLE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_SESSION_ROLE` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION_ROLE` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION_ROLE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CLIENT_USER_SESSION_NOTE`
--

DROP TABLE IF EXISTS `CLIENT_USER_SESSION_NOTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_USER_SESSION_NOTE` (
  `NAME` varchar(255) NOT NULL,
  `VALUE` text DEFAULT NULL,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`NAME`),
  CONSTRAINT `FK_CL_USR_SES_NOTE` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_USER_SESSION_NOTE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CLIENT_USER_SESSION_NOTE` WRITE;
/*!40000 ALTER TABLE `CLIENT_USER_SESSION_NOTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_USER_SESSION_NOTE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `COMPONENT`
--

DROP TABLE IF EXISTS `COMPONENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `COMPONENT` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `PARENT_ID` varchar(36) DEFAULT NULL,
  `PROVIDER_ID` varchar(36) DEFAULT NULL,
  `PROVIDER_TYPE` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `SUB_TYPE` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_COMPONENT_REALM` (`REALM_ID`),
  KEY `IDX_COMPONENT_PROVIDER_TYPE` (`PROVIDER_TYPE`),
  CONSTRAINT `FK_COMPONENT_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `COMPONENT`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `COMPONENT` WRITE;
/*!40000 ALTER TABLE `COMPONENT` DISABLE KEYS */;
INSERT INTO `COMPONENT` VALUES
('101c0397-ea7c-4a13-8460-0770dbf338dd','Full Scope Disabled','f19d587e-ba53-45af-92bf-c2a1c30cec20','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','anonymous'),
('1466db9f-f3a0-446f-a718-a78c1377e8ea','hmac-generated-hs512','f19d587e-ba53-45af-92bf-c2a1c30cec20','hmac-generated','org.keycloak.keys.KeyProvider','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL),
('6392eaee-bf52-45e3-8c11-77fadd01d208','aes-generated','f19d587e-ba53-45af-92bf-c2a1c30cec20','aes-generated','org.keycloak.keys.KeyProvider','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL),
('70bccc6b-9bbc-4f8d-b241-85b0c6cf1689','Allowed Client Scopes','f19d587e-ba53-45af-92bf-c2a1c30cec20','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','anonymous'),
('7fba169f-8506-4ddc-82d1-1efb6e9944d4','Max Clients Limit','f19d587e-ba53-45af-92bf-c2a1c30cec20','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','anonymous'),
('841b40d0-6acb-40b2-8c3f-2f4b67106eda','rsa-generated','f19d587e-ba53-45af-92bf-c2a1c30cec20','rsa-generated','org.keycloak.keys.KeyProvider','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL),
('8520dabb-3521-425e-a658-6f6ae17f75a4','rsa-enc-generated','f19d587e-ba53-45af-92bf-c2a1c30cec20','rsa-enc-generated','org.keycloak.keys.KeyProvider','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL),
('8ff8930f-6d52-40a2-96c7-6c26b365570c','Allowed Protocol Mapper Types','f19d587e-ba53-45af-92bf-c2a1c30cec20','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','anonymous'),
('94bfc85e-bdcd-4cf3-9ccf-d1ff858846a2','Trusted Hosts','f19d587e-ba53-45af-92bf-c2a1c30cec20','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','anonymous'),
('d65f39f3-6696-4bc1-bbdf-112b4085be61','Allowed Client Scopes','f19d587e-ba53-45af-92bf-c2a1c30cec20','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','authenticated'),
('e75c09b5-b74b-4d48-a8a0-be68b7b50433','Allowed Protocol Mapper Types','f19d587e-ba53-45af-92bf-c2a1c30cec20','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','authenticated'),
('ee82a24c-70e3-4c4f-9ce8-6ce3494e5826','Consent Required','f19d587e-ba53-45af-92bf-c2a1c30cec20','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','anonymous'),
('f408a680-3035-49a2-a912-95d976b42304',NULL,'f19d587e-ba53-45af-92bf-c2a1c30cec20','declarative-user-profile','org.keycloak.userprofile.UserProfileProvider','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL);
/*!40000 ALTER TABLE `COMPONENT` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `COMPONENT_CONFIG`
--

DROP TABLE IF EXISTS `COMPONENT_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `COMPONENT_CONFIG` (
  `ID` varchar(36) NOT NULL,
  `COMPONENT_ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_COMPO_CONFIG_COMPO` (`COMPONENT_ID`),
  CONSTRAINT `FK_COMPONENT_CONFIG` FOREIGN KEY (`COMPONENT_ID`) REFERENCES `COMPONENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `COMPONENT_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `COMPONENT_CONFIG` WRITE;
/*!40000 ALTER TABLE `COMPONENT_CONFIG` DISABLE KEYS */;
INSERT INTO `COMPONENT_CONFIG` VALUES
('0f38d89a-3d4f-4b25-b9c2-e80569019485','8ff8930f-6d52-40a2-96c7-6c26b365570c','allowed-protocol-mapper-types','saml-user-property-mapper'),
('19a2d773-ed3c-47e0-9f0e-7c30e64ffd57','8ff8930f-6d52-40a2-96c7-6c26b365570c','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('24d02d2f-62b5-489d-bab0-342598821704','8520dabb-3521-425e-a658-6f6ae17f75a4','certificate','MIICmzCCAYMCBgGh92fLzjANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMDUyMDM3WhcNMzYxMTIwMDUyMjE3WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCauB9z5F2IhOd6alkOraQUo7Mu4AJzJmNsz6p9BOhmYHgY35JVPiXaDyP14oQs9KtP5JJxKPqVAD3IP4qRwfZzxm2uMbedbZgB8SeTV1PzlqcHUye0tWqNY+lbFPm+DunBR4ZFuEcLfV01Hm6OBagrjeUY/4pfeVmYPuRwxI6dLdOYgwcK8VQFWsLBne5cgzrlMMQrhP+LIl/QlGXDZ2Cl8HYYy6cjpd7OKJdcbYtkvxLhl3mexm2s9q6DK8P7cS3V+/nSY8WrFOSyG6enez77dIcugO0N3OPpao9T7erBqmRkbxGfL8Bl/HIF81xR8L6rzkBF5TQwUsb7XlYAFPRHAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAI3ZPL+Y42FqK8qrJKZak+7YlEiZO9TSwxX2N8jHXhJ+QmyC5vL8ZBztnNP7x/uJMI/NG39c9/+22yIe7aPM0tirdzDTy4W+iaguOY7cWr/i7P5b1YU8UHo2umqT7/7I4yhNt4+aIBwIygwNuWLqv8u+BWu87f93MPrfJ+hnzvIHNmRQW0x/a/v5Lz1LpUHr367ZISOsRP5E25u6dUiNGxBuPZYME0dwkROfnw5BLz4X7zp6Nz8u4DZlNPZfdw+AiG3Kw+DPnuvCvih7nYe7cUmA1yy8xrcEh31D1VjUmTUrachuqLvPjOGiyfe77d1hYxGof2XvlAyIAG005pus7+g='),
('2c389ad1-1c9a-44a1-ac0e-1c20cccfe7df','6392eaee-bf52-45e3-8c11-77fadd01d208','priority','100'),
('2f2222a4-552b-4cd0-b3e9-0771ca01cadf','e75c09b5-b74b-4d48-a8a0-be68b7b50433','allowed-protocol-mapper-types','saml-role-list-mapper'),
('3349c124-a9fe-4994-a614-637e15cd919c','e75c09b5-b74b-4d48-a8a0-be68b7b50433','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('3c398002-4824-4779-b9fe-6c9a3f9299d4','e75c09b5-b74b-4d48-a8a0-be68b7b50433','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('3c9f19be-f790-44b8-be98-aa90966abb88','e75c09b5-b74b-4d48-a8a0-be68b7b50433','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('510da64f-90c1-4f70-aad7-10560cc38171','6392eaee-bf52-45e3-8c11-77fadd01d208','secret','i-Jz_brKZope44sR8TfgSw'),
('51db47be-ca13-4545-a580-d671ebfdb617','8ff8930f-6d52-40a2-96c7-6c26b365570c','allowed-protocol-mapper-types','oidc-address-mapper'),
('5d895664-6e29-43f9-9670-e14b620aa653','8ff8930f-6d52-40a2-96c7-6c26b365570c','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('6809cd61-9a3b-4b77-a05b-1c2fb3a28b32','8ff8930f-6d52-40a2-96c7-6c26b365570c','allowed-protocol-mapper-types','saml-role-list-mapper'),
('69bd6457-0616-4328-9c1a-0c71da28952b','6392eaee-bf52-45e3-8c11-77fadd01d208','kid','df6edae0-c14e-4e1e-9485-f4b031cc95c3'),
('6ec958e9-c49d-405a-b1bf-32e413a5e785','1466db9f-f3a0-446f-a718-a78c1377e8ea','priority','100'),
('6f9b8ce5-bf8b-406f-9716-6ef52a3dfa16','8520dabb-3521-425e-a658-6f6ae17f75a4','keyUse','ENC'),
('7b29db20-bb63-4bf5-b51e-ba7d705b539d','94bfc85e-bdcd-4cf3-9ccf-d1ff858846a2','client-uris-must-match','true'),
('84071054-fc7a-4ce0-b23f-4ace0cd3b9a2','8520dabb-3521-425e-a658-6f6ae17f75a4','algorithm','RSA-OAEP'),
('8b37c140-db46-42f6-b2f2-6b9ec2773498','841b40d0-6acb-40b2-8c3f-2f4b67106eda','privateKey','MIIEpAIBAAKCAQEAuciT5bKTbuemGaXDCJltUC4wD0jmGuVFNlTumEiJ/IZx+A0KA7pY4hmpFnk9hC/Jykz1wXwIp3EBPdfoXyzR81bQDWhIXE9nkN3KqqFV7MsJqhp3ENaG2MS9Jgz3v/d06SwegBl+uk155ZEwkTgBpzq6HZNEHHaJCZYYT+dMmvsgWjzttmiSFbkF34jN11saRgimk89ddmhvSKewcp2BDjE2rMCLTPC+QpFJLWCYPSJLgGZ2wNdHJ8Y0YGQ7MBTwOstSOJSXl/Q2zBu+o83/a24kQ45Cl60uK6H9OgmNela7020XLqMnxpWb8GsqG36jehY+wfj218GTAuVFvIP7wwIDAQABAoIBADMwEZfjKP4Qs1IzutX+uAC0iSdc9ZGJhBVhN1AcBHDgdjxbE1xNlrnNSipYA1wNcrLbm4bQ7u17lFT+zRaUGdDLJY3cIrvUYPuoMHPs+ejBVItauV2ZThQhuN/oCMcKnlq0fj7bR3B7ck+PPmt0m/gAlVEax1R0UHOkuFQjrZaxjDi/hjlX/Xre2j8SmB3EbjLSAHibjALoie8WMn0lOKOB198wt7QPawMLbA89SIxsJ5qOLV6XOFVG8okJsgEoTkg2E+dOxe5IgGIzELygHrY1SwkdFU+YN1Hya+KKV8ZqJ6uQ3WkDAUlCKatBNuu37a+YuIiUVjU2/MMVc9JX7IECgYEA5SAeS4+l//iOwb9Ijc0Ue2R/tO9SUHxyFUgQMetW/bJqw2VSETfNBl4CUt8W8p42pNPMPCKIRurc3Eddeb/BqR6OnKkoFlbOjHE2WQB4R6PeoTDI4cDVcKxJtZxLV9fL5QPkQ29GFnDrNfIdslhLIZ5DHQBWsa/dGlPHoyaxVEECgYEAz5MLIDQydfIPsjbH8E095u021sDxLr2H3rF3XDqGBDS1tzdf3I+6qc7jq5FXccrqvkw6ZCzo9B+aXWoabuLjTIwMcq4qNVWHKutXrm3GYV0zxF5KvQZX7s3KqjESEF29oqC94QiOIZegWQPj32KywdkDCQM/lbQeHeQ08ae0PwMCgYEAvLB1on57E1DLp8zyYCy6qF98ODI6lKPXg6UkCSgpLKZI+/8t1ZYhlxPGUB7+k/EtSRJPCFrb5aM3HYT7+u6q+q56fZNkuvjkAo6dVjBn3X+bMR2u4RNf8vk/fntnJMFHXaOV0N8LViHJ4lQwlpXV0aq21GRaANy2dh72smqD8MECgYEAkP+Sggh0R1e0BzWlLQOH/kwuRo247IGQ68rkKhTnkQCQ/087M4NjTUMsXqjEgMTSfeQZ1ehZQk7hMefwVw0+4jXibCmlamQ4a47CTSJ5tYG5q66CXtCTlElFDOYCTFRvJ69JdGzZfDXC2OuSvnTfkfHZ4O3X+Oc9Mnw7T6NqkakCgYB/iAp0xCBM4iafYxjdpXLEGaljLPuKZK1/wzPvpvwnv3xaufgKk3D7lM9zX1AbDo5jzAOfER9m82wF3A5A5J3IV/IFMunuF+Mt7dGfJpDUvLFnX0H1bv6tMnTiooq7/hdFveSzcbwSjvuyC7WtiGWwFiW5SfCLqU7alGGJSILjYw=='),
('908ae890-7d5c-4bfd-ba16-5e7ab13796d3','8ff8930f-6d52-40a2-96c7-6c26b365570c','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('9c382457-e0e1-4bd9-af99-e6b2ce96e94a','841b40d0-6acb-40b2-8c3f-2f4b67106eda','keyUse','SIG'),
('9eb2c73b-278e-4e7a-a61a-dcc64289e3df','f408a680-3035-49a2-a912-95d976b42304','kc.user.profile.config','{\"attributes\":[{\"name\":\"username\",\"displayName\":\"${username}\",\"validations\":{\"length\":{\"min\":3,\"max\":255},\"username-prohibited-characters\":{},\"up-username-not-idn-homograph\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"email\",\"displayName\":\"${email}\",\"validations\":{\"email\":{},\"length\":{\"max\":255}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"firstName\",\"displayName\":\"${firstName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"lastName\",\"displayName\":\"${lastName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false}],\"groups\":[{\"name\":\"user-metadata\",\"displayHeader\":\"User metadata\",\"displayDescription\":\"Attributes, which refer to user metadata\"}]}'),
('a3b2d2c0-ca99-4074-9748-618ddc625e6b','e75c09b5-b74b-4d48-a8a0-be68b7b50433','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('a8c87f64-d356-4bae-960d-1e09ca3adec2','8ff8930f-6d52-40a2-96c7-6c26b365570c','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('b7174efa-869c-4255-9f14-db2f004e2d91','d65f39f3-6696-4bc1-bbdf-112b4085be61','allow-default-scopes','true'),
('bdc25d8b-4789-4247-8fa2-786ef3416488','8520dabb-3521-425e-a658-6f6ae17f75a4','privateKey','MIIEpAIBAAKCAQEAmrgfc+RdiITnempZDq2kFKOzLuACcyZjbM+qfQToZmB4GN+SVT4l2g8j9eKELPSrT+SScSj6lQA9yD+KkcH2c8ZtrjG3nW2YAfEnk1dT85anB1MntLVqjWPpWxT5vg7pwUeGRbhHC31dNR5ujgWoK43lGP+KX3lZmD7kcMSOnS3TmIMHCvFUBVrCwZ3uXIM65TDEK4T/iyJf0JRlw2dgpfB2GMunI6XeziiXXG2LZL8S4Zd5nsZtrPaugyvD+3Et1fv50mPFqxTkshunp3s++3SHLoDtDdzj6WqPU+3qwapkZG8Rny/AZfxyBfNcUfC+q85AReU0MFLG+15WABT0RwIDAQABAoIBACo1tEMCWPAvThWMIPrLrZmB5ZcSvyhaH0Lmztzns12G0Qz8JaiC2YHJoqZo42V+ZKRZuAgORXrUA4b3qt7EG3APgQnGf5D//rn86C6e4wTwI2ZwrcLzwXuMd/QE33OWDvjPghbQRPWiAIVG5aNycKRdRFTTFpWgfix2cA1B2qSPmPSYHby6aBi0VM/iYobk50qN9xa04rtfHVIENKFLBp6bCZ66VMazX5ylNOWJ+AiRshB5CUmkPGgct8tzztPkR1VLbXPy0M/GJDeKSVFzz75NwYyn8N9IlUDrxjP684/mCnRabQ/MqyRI0twMGY+hUbJI4SZDQ4bJ+sw5lZt+okkCgYEAxxBlAyfzxXJNRqfPN0xUG1lVlXRHU4Ne4d2U9btXFckabDeSKql0CFGGHB5wiAyQ6ubhwcG/ymEFV4LEayhbXQoOXa+Wscdg4VDooDGupTX8i2bnMLAg9gLrKYwwBzOlnUKpddB1gbCZoNFIOv0gk/P7wmaKp5vQoikCB62aPM8CgYEAxvjFVNm3qm+Q/SdXp4gBgNEWag/OQ5Gy8dhQ0cfwG02jh0JlFa/6dyKnxXapQ/9Grl3KGnoAdXz3Tf4502fn33M5VavbZFzoBhN3ag7i3qAVjlc7gEFzCuijRuKmfheFU995SY+wW/JcKhZHaRGXbURYi6xNyZ/czfyhE/toXwkCgYEAwOzmuTRTUZ0Bv+SLM7DKIudlxr83EX1Uy9qQr8etEvQgo5kIFEi+qAE61K27ql9jZAX37mz0kBOPtcyKyMAILBe+7JVsm0f8YOKlUfxUotG7vO8ySUGp8EPL3ix7r78iV1NwITqzZ8ncWrv6IRGKLVpdOX9gCik8/qx3xzE9NokCgYEAuMW0msNEKGZKwoySfeVzX+jLY9shtOXMw4IaK3X8p55FygoCTU2Kzq/EFT/ImHirbqlyUXwSiQhvsGHx2TyYu40JJWHe7yjH3zycnEUOsab/3ZtsigI9j1fSqLU538Z/7g+NVp61K+25YOwnjI7ljHb3s11jL2Xhavi7rQ6/MeECgYBlsFq4E6e7kY0KXI5rYfkhgMr5uRaaUN2Lwtgf5hEznCD2HiuXFo+gTqgdTRLBF725LSGgG1SUqlPYl/IFQKRKz6e1K6HGRTcBXakPbd5F10XdGL6Ce/+xb7Ee+Ys5H5X0a5FsXE8koUsZ77+Ec0MzonZHguxe+77c/Zmi8RKjaA=='),
('be10ceaf-82ae-4298-b50b-9466f43d2c92','70bccc6b-9bbc-4f8d-b241-85b0c6cf1689','allow-default-scopes','true'),
('cbdbfe0b-375f-4460-b9f1-f990a3de5556','8ff8930f-6d52-40a2-96c7-6c26b365570c','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('dba88ffe-dba5-426b-a7c2-b73d9d3a89c9','e75c09b5-b74b-4d48-a8a0-be68b7b50433','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('e29bf6c5-2ed8-4c6a-ab90-a757f3604fbd','1466db9f-f3a0-446f-a718-a78c1377e8ea','secret','fF6nvAladRn3UrXrEfawwNYmfNmzrs3km95G6jZs1O8nC-L9JVMFi2K0yzG0aKD7aQPivhq4DpoJg6sgpV63v-dAoKm5Yud7RcohXoLqCKBO0Obum9ybJQA4br4T4wZPzVWqek3q_8Hnw5NJmCUy7AK-D4sf6N2o1TXCTMRtqJA'),
('e4c3fb16-2f37-437f-9254-e8ffb5b534de','1466db9f-f3a0-446f-a718-a78c1377e8ea','kid','d8b2cd7e-4369-4c2d-a65d-6ff54b6c8f9a'),
('e78e4d0e-ecfc-4b67-b019-72dbea54f71d','e75c09b5-b74b-4d48-a8a0-be68b7b50433','allowed-protocol-mapper-types','saml-user-property-mapper'),
('e7d5444f-7b41-4ff0-9973-8caa45e6934f','e75c09b5-b74b-4d48-a8a0-be68b7b50433','allowed-protocol-mapper-types','oidc-address-mapper'),
('ead5aa22-f151-45d3-83d1-af9fcb813b24','1466db9f-f3a0-446f-a718-a78c1377e8ea','algorithm','HS512'),
('ed9cda00-7dd9-49c7-9610-cdede315ff23','94bfc85e-bdcd-4cf3-9ccf-d1ff858846a2','host-sending-registration-request-must-match','true'),
('f08c10f1-4888-4b79-8d28-00e4646e99db','8520dabb-3521-425e-a658-6f6ae17f75a4','priority','100'),
('f990d2ae-9ec7-45ca-89a3-91a6a9af322b','841b40d0-6acb-40b2-8c3f-2f4b67106eda','priority','100'),
('fe71affe-f5ce-414a-82b5-8230323ae9a3','7fba169f-8506-4ddc-82d1-1efb6e9944d4','max-clients','200'),
('fea3dd9d-2dec-452f-a4f1-c1d544adcbee','841b40d0-6acb-40b2-8c3f-2f4b67106eda','certificate','MIICmzCCAYMCBgGh92fLDzANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMDUyMDM2WhcNMzYxMTIwMDUyMjE2WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC5yJPlspNu56YZpcMImW1QLjAPSOYa5UU2VO6YSIn8hnH4DQoDuljiGakWeT2EL8nKTPXBfAincQE91+hfLNHzVtANaEhcT2eQ3cqqoVXsywmqGncQ1obYxL0mDPe/93TpLB6AGX66TXnlkTCROAGnOrodk0QcdokJlhhP50ya+yBaPO22aJIVuQXfiM3XWxpGCKaTz112aG9Ip7BynYEOMTaswItM8L5CkUktYJg9IkuAZnbA10cnxjRgZDswFPA6y1I4lJeX9DbMG76jzf9rbiRDjkKXrS4rof06CY16VrvTbRcuoyfGlZvwayobfqN6Fj7B+PbXwZMC5UW8g/vDAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAJo4r7/SI0iIswTxlRctPQKX03cFtLOkDhKvtXvp0Mu7hhML0mQEDIyD2ezt0fvdjyzgI89Q1PuQ3FPIaAeNWmtDpx2bg0iECSYSbVeeJJ+km6R/zHOts8erPuF94GEe4Hhpq8Rt7a9HWly1A48Egos/8y+cD9WZRUVU4n8rAReRKoWbyNYZoL7Q2bpf9NYbc6g1IYg27C/H23c+I2ZST8uzXG9YRIDFCn2htAaOtwMfOiQjDJfTQb6I1zOMezLWatdbtZvfu/pHLLS539//pvtwUle+0FTVC9dAcobH2bFqLGstZswr7M1C34hazhzQubaX4S6uc/ThR0bXVI6KV60=');
/*!40000 ALTER TABLE `COMPONENT_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `COMPOSITE_ROLE`
--

DROP TABLE IF EXISTS `COMPOSITE_ROLE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `COMPOSITE_ROLE` (
  `COMPOSITE` varchar(36) NOT NULL,
  `CHILD_ROLE` varchar(36) NOT NULL,
  PRIMARY KEY (`COMPOSITE`,`CHILD_ROLE`),
  KEY `IDX_COMPOSITE` (`COMPOSITE`),
  KEY `IDX_COMPOSITE_CHILD` (`CHILD_ROLE`),
  CONSTRAINT `FK_A63WVEKFTU8JO1PNJ81E7MCE2` FOREIGN KEY (`COMPOSITE`) REFERENCES `KEYCLOAK_ROLE` (`ID`),
  CONSTRAINT `FK_GR7THLLB9LU8Q4VQA4524JJY8` FOREIGN KEY (`CHILD_ROLE`) REFERENCES `KEYCLOAK_ROLE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `COMPOSITE_ROLE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `COMPOSITE_ROLE` WRITE;
/*!40000 ALTER TABLE `COMPOSITE_ROLE` DISABLE KEYS */;
INSERT INTO `COMPOSITE_ROLE` VALUES
('66cebaeb-52ac-4ace-b909-7f2f712cd1e1','7868f82d-2d51-4a81-a0e7-b0669b4e8df3'),
('66cebaeb-52ac-4ace-b909-7f2f712cd1e1','a1382dcd-83a6-4273-9922-e275ee9ab1f7'),
('79e63723-4c13-4905-8cfc-ffc11be2d7bd','afb37321-b956-4593-8a3e-4cb7a809691a'),
('aa933570-fa60-4e36-985c-ed96b7c99361','c19c7323-dca6-4750-a693-57681dcff4bd'),
('c18e809a-ead9-4a56-877a-f862715b3af7','fa040d86-5d36-4245-9ad8-0ebf00679549'),
('d51e43f6-0805-4dc6-8291-c00597958d0e','73358c4f-dbb2-41b4-9219-02e51186b7cb'),
('d51e43f6-0805-4dc6-8291-c00597958d0e','a6c37b13-2481-4d0e-95af-9eefedc3a334'),
('d51e43f6-0805-4dc6-8291-c00597958d0e','b7c08b8e-5750-4c04-ad58-e8310701e89d'),
('d51e43f6-0805-4dc6-8291-c00597958d0e','c18e809a-ead9-4a56-877a-f862715b3af7'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','15252848-1576-4e33-a6d4-4ae10962b4a8'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','1b3d1cde-f7a2-43bf-be07-495f780efbc1'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','27c8e47e-4516-417d-81e8-b4706146f40e'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','38b51d25-2054-4060-9192-b791b1845fd1'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','4d2fd430-1a28-4506-b2b3-598784f57f92'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','66cebaeb-52ac-4ace-b909-7f2f712cd1e1'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','7868f82d-2d51-4a81-a0e7-b0669b4e8df3'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','a1382dcd-83a6-4273-9922-e275ee9ab1f7'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','a2e981db-fe5c-4b76-9308-c9d9c510f2e7'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','a45df93e-afea-4383-a7a7-3a3c0504495f'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','a85a4147-9ab6-4cb5-9fde-dff8c3be2392'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','aa933570-fa60-4e36-985c-ed96b7c99361'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','c19c7323-dca6-4750-a693-57681dcff4bd'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','cb31d93f-f6d8-438e-afc2-77bbed74c2ed'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','d2948ec5-3033-4952-8b79-26bd159a9511'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','d9c0ccab-c213-4a2e-8631-dcfef14890b4'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','efcd353f-7b56-4e84-b2fa-a23c10c56d28'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','f69faf8f-421a-44c4-9452-eff7a9f92264'),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','fb865d12-f571-4e7e-a7b7-953454ba1b77');
/*!40000 ALTER TABLE `COMPOSITE_ROLE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `CREDENTIAL`
--

DROP TABLE IF EXISTS `CREDENTIAL`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `CREDENTIAL` (
  `ID` varchar(36) NOT NULL,
  `SALT` tinyblob DEFAULT NULL,
  `TYPE` varchar(255) DEFAULT NULL,
  `USER_ID` varchar(36) DEFAULT NULL,
  `CREATED_DATE` bigint(20) DEFAULT NULL,
  `USER_LABEL` varchar(255) DEFAULT NULL,
  `SECRET_DATA` longtext DEFAULT NULL,
  `CREDENTIAL_DATA` longtext DEFAULT NULL,
  `PRIORITY` int(11) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_USER_CREDENTIAL` (`USER_ID`),
  CONSTRAINT `FK_PFYR0GLASQYL0DEI3KL69R6V0` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CREDENTIAL`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `CREDENTIAL` WRITE;
/*!40000 ALTER TABLE `CREDENTIAL` DISABLE KEYS */;
/*!40000 ALTER TABLE `CREDENTIAL` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `DATABASECHANGELOG`
--

DROP TABLE IF EXISTS `DATABASECHANGELOG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `DATABASECHANGELOG` (
  `ID` varchar(255) NOT NULL,
  `AUTHOR` varchar(255) NOT NULL,
  `FILENAME` varchar(255) NOT NULL,
  `DATEEXECUTED` datetime NOT NULL,
  `ORDEREXECUTED` int(11) NOT NULL,
  `EXECTYPE` varchar(10) NOT NULL,
  `MD5SUM` varchar(35) DEFAULT NULL,
  `DESCRIPTION` varchar(255) DEFAULT NULL,
  `COMMENTS` varchar(255) DEFAULT NULL,
  `TAG` varchar(255) DEFAULT NULL,
  `LIQUIBASE` varchar(20) DEFAULT NULL,
  `CONTEXTS` varchar(255) DEFAULT NULL,
  `LABELS` varchar(255) DEFAULT NULL,
  `DEPLOYMENT_ID` varchar(10) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `DATABASECHANGELOG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `DATABASECHANGELOG` WRITE;
/*!40000 ALTER TABLE `DATABASECHANGELOG` DISABLE KEYS */;
INSERT INTO `DATABASECHANGELOG` VALUES
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-20 05:22:09',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-20 05:22:09',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-20 05:22:09',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-20 05:22:09',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-20 05:22:10',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-20 05:22:10',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-20 05:22:10',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-20 05:22:10',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-20 05:22:10',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-20 05:22:11',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-20 05:22:11',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-20 05:22:11',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-20 05:22:11',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:22:11',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:22:11',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:22:11',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:22:11',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-20 05:22:11',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-20 05:22:11',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-20 05:22:11',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-20 05:22:11',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-20 05:22:11',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-20 05:22:11',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-20 05:22:11',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-20 05:22:11',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-20 05:22:11',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-20 05:22:12',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-20 05:22:12',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-20 05:22:12',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-20 05:22:12',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-20 05:22:12',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-20 05:22:12',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:12',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:12',34,'MARK_RAN','9:3a32bace77c84d7678d035a7f5a8084e','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:12',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:12',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:12',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-20 05:22:12',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-20 05:22:12',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:22:12',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:22:12',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:22:12',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:22:13',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-20 05:22:13',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:13',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:13',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:13',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:13',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:13',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-20 05:22:13',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-20 05:22:13',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-20 05:22:13',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-20 05:22:13',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-20 05:22:13',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:22:13',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:22:13',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:22:13',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:22:14',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-20 05:22:14',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-20 05:22:14',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-20 05:22:14',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-20 05:22:14',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-20 05:22:14',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-20 05:22:14',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:22:14',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:22:14',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:22:14',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-20 05:22:14',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-20 05:22:14',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-20 05:22:14',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-20 05:22:14',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:14',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:14',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:14',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:14',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:14',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:22:14',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:22:14',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:22:14',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:22:14',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:14',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:14',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:15',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:15',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:15',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-20 05:22:15',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-20 05:22:15',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-20 05:22:15',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:15',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:15',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:15',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:15',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:15',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:15',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:15',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:15',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:15',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:15',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:15',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:15',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:15',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:15',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:15',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-20 05:22:15',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-20 05:22:15',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-20 05:22:15',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-20 05:22:15',107,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:22:15',108,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:22:15',109,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:22:15',110,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-20 05:22:15',111,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-20 05:22:15',112,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-20 05:22:15',113,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-20 05:22:15',114,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-20 05:22:15',115,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-20 05:22:15',116,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-20 05:22:15',117,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('24.0.0-9758','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-20 05:22:15',118,'EXECUTED','9:502c557a5189f600f0f445a9b49ebbce','addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('24.0.0-9758-2','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-20 05:22:15',119,'EXECUTED','9:bf0fdee10afdf597a987adbf291db7b2','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('24.0.0-26618-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-20 05:22:15',120,'EXECUTED','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('24.0.0-26618-reindex','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-20 05:22:15',121,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('24.0.2-27228','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-20 05:22:15',122,'EXECUTED','9:eaee11f6b8aa25d2cc6a84fb86fc6238','customChange','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('24.0.2-27967-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-20 05:22:15',123,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986'),
('24.0.2-27967-reindex','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-20 05:22:15',124,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128986');
/*!40000 ALTER TABLE `DATABASECHANGELOG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `DATABASECHANGELOGLOCK`
--

DROP TABLE IF EXISTS `DATABASECHANGELOGLOCK`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `DATABASECHANGELOGLOCK` (
  `ID` int(11) NOT NULL,
  `LOCKED` tinyint(4) NOT NULL,
  `LOCKGRANTED` datetime DEFAULT NULL,
  `LOCKEDBY` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `DATABASECHANGELOGLOCK`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `DATABASECHANGELOGLOCK` WRITE;
/*!40000 ALTER TABLE `DATABASECHANGELOGLOCK` DISABLE KEYS */;
INSERT INTO `DATABASECHANGELOGLOCK` VALUES
(1,0,NULL,NULL),
(1000,0,NULL,NULL),
(1001,0,NULL,NULL);
/*!40000 ALTER TABLE `DATABASECHANGELOGLOCK` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `DEFAULT_CLIENT_SCOPE`
--

DROP TABLE IF EXISTS `DEFAULT_CLIENT_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `DEFAULT_CLIENT_SCOPE` (
  `REALM_ID` varchar(36) NOT NULL,
  `SCOPE_ID` varchar(36) NOT NULL,
  `DEFAULT_SCOPE` tinyint(4) NOT NULL DEFAULT 0,
  PRIMARY KEY (`REALM_ID`,`SCOPE_ID`),
  KEY `IDX_DEFCLS_REALM` (`REALM_ID`),
  KEY `IDX_DEFCLS_SCOPE` (`SCOPE_ID`),
  CONSTRAINT `FK_R_DEF_CLI_SCOPE_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `DEFAULT_CLIENT_SCOPE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `DEFAULT_CLIENT_SCOPE` WRITE;
/*!40000 ALTER TABLE `DEFAULT_CLIENT_SCOPE` DISABLE KEYS */;
INSERT INTO `DEFAULT_CLIENT_SCOPE` VALUES
('f19d587e-ba53-45af-92bf-c2a1c30cec20','2d1c965a-8af5-42a6-a606-3c7fe743b914',0),
('f19d587e-ba53-45af-92bf-c2a1c30cec20','4df1c36b-3d41-4a67-8946-21b089ebb34c',1),
('f19d587e-ba53-45af-92bf-c2a1c30cec20','775cdca7-6841-4106-95b0-1d78c68d5cbc',0),
('f19d587e-ba53-45af-92bf-c2a1c30cec20','801e1ef2-d60c-4505-a1a8-62a50384320c',0),
('f19d587e-ba53-45af-92bf-c2a1c30cec20','8711295f-85d1-4166-aa9c-6ee83ac75e75',1),
('f19d587e-ba53-45af-92bf-c2a1c30cec20','a95b4067-62cc-49b2-96b0-3c938aa231de',1),
('f19d587e-ba53-45af-92bf-c2a1c30cec20','bc3a8948-2825-45da-be2e-6997e3a9569d',1),
('f19d587e-ba53-45af-92bf-c2a1c30cec20','c4969f3b-0a7e-4359-8aee-27a7dd213bf0',0),
('f19d587e-ba53-45af-92bf-c2a1c30cec20','c504c4a2-8f7f-4736-aed4-d4c51c590460',1),
('f19d587e-ba53-45af-92bf-c2a1c30cec20','cfa25cc9-b4dc-4467-a4e3-b0014ab60c72',1);
/*!40000 ALTER TABLE `DEFAULT_CLIENT_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `EVENT_ENTITY`
--

DROP TABLE IF EXISTS `EVENT_ENTITY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `EVENT_ENTITY` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `DETAILS_JSON` text DEFAULT NULL,
  `ERROR` varchar(255) DEFAULT NULL,
  `IP_ADDRESS` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `SESSION_ID` varchar(255) DEFAULT NULL,
  `EVENT_TIME` bigint(20) DEFAULT NULL,
  `TYPE` varchar(255) DEFAULT NULL,
  `USER_ID` varchar(255) DEFAULT NULL,
  `DETAILS_JSON_LONG_VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_EVENT_TIME` (`REALM_ID`,`EVENT_TIME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `EVENT_ENTITY`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `EVENT_ENTITY` WRITE;
/*!40000 ALTER TABLE `EVENT_ENTITY` DISABLE KEYS */;
/*!40000 ALTER TABLE `EVENT_ENTITY` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `FEDERATED_IDENTITY`
--

DROP TABLE IF EXISTS `FEDERATED_IDENTITY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `FEDERATED_IDENTITY` (
  `IDENTITY_PROVIDER` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `FEDERATED_USER_ID` varchar(255) DEFAULT NULL,
  `FEDERATED_USERNAME` varchar(255) DEFAULT NULL,
  `TOKEN` text DEFAULT NULL,
  `USER_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`IDENTITY_PROVIDER`,`USER_ID`),
  KEY `IDX_FEDIDENTITY_USER` (`USER_ID`),
  KEY `IDX_FEDIDENTITY_FEDUSER` (`FEDERATED_USER_ID`),
  CONSTRAINT `FK404288B92EF007A6` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FEDERATED_IDENTITY`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `FEDERATED_IDENTITY` WRITE;
/*!40000 ALTER TABLE `FEDERATED_IDENTITY` DISABLE KEYS */;
/*!40000 ALTER TABLE `FEDERATED_IDENTITY` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `FEDERATED_USER`
--

DROP TABLE IF EXISTS `FEDERATED_USER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `FEDERATED_USER` (
  `ID` varchar(255) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FEDERATED_USER`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `FEDERATED_USER` WRITE;
/*!40000 ALTER TABLE `FEDERATED_USER` DISABLE KEYS */;
/*!40000 ALTER TABLE `FEDERATED_USER` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `FED_USER_ATTRIBUTE`
--

DROP TABLE IF EXISTS `FED_USER_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_ATTRIBUTE` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  `VALUE` text DEFAULT NULL,
  `LONG_VALUE_HASH` binary(64) DEFAULT NULL,
  `LONG_VALUE_HASH_LOWER_CASE` binary(64) DEFAULT NULL,
  `LONG_VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_FU_ATTRIBUTE` (`USER_ID`,`REALM_ID`,`NAME`),
  KEY `FED_USER_ATTR_LONG_VALUES` (`LONG_VALUE_HASH`,`NAME`),
  KEY `FED_USER_ATTR_LONG_VALUES_LOWER_CASE` (`LONG_VALUE_HASH_LOWER_CASE`,`NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_ATTRIBUTE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `FED_USER_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `FED_USER_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `FED_USER_CONSENT`
--

DROP TABLE IF EXISTS `FED_USER_CONSENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_CONSENT` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  `CREATED_DATE` bigint(20) DEFAULT NULL,
  `LAST_UPDATED_DATE` bigint(20) DEFAULT NULL,
  `CLIENT_STORAGE_PROVIDER` varchar(36) DEFAULT NULL,
  `EXTERNAL_CLIENT_ID` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_FU_CONSENT` (`USER_ID`,`CLIENT_ID`),
  KEY `IDX_FU_CONSENT_RU` (`REALM_ID`,`USER_ID`),
  KEY `IDX_FU_CNSNT_EXT` (`USER_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_CONSENT`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `FED_USER_CONSENT` WRITE;
/*!40000 ALTER TABLE `FED_USER_CONSENT` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_CONSENT` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `FED_USER_CONSENT_CL_SCOPE`
--

DROP TABLE IF EXISTS `FED_USER_CONSENT_CL_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_CONSENT_CL_SCOPE` (
  `USER_CONSENT_ID` varchar(36) NOT NULL,
  `SCOPE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`USER_CONSENT_ID`,`SCOPE_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_CONSENT_CL_SCOPE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `FED_USER_CONSENT_CL_SCOPE` WRITE;
/*!40000 ALTER TABLE `FED_USER_CONSENT_CL_SCOPE` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_CONSENT_CL_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `FED_USER_CREDENTIAL`
--

DROP TABLE IF EXISTS `FED_USER_CREDENTIAL`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_CREDENTIAL` (
  `ID` varchar(36) NOT NULL,
  `SALT` tinyblob DEFAULT NULL,
  `TYPE` varchar(255) DEFAULT NULL,
  `CREATED_DATE` bigint(20) DEFAULT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  `USER_LABEL` varchar(255) DEFAULT NULL,
  `SECRET_DATA` longtext DEFAULT NULL,
  `CREDENTIAL_DATA` longtext DEFAULT NULL,
  `PRIORITY` int(11) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_FU_CREDENTIAL` (`USER_ID`,`TYPE`),
  KEY `IDX_FU_CREDENTIAL_RU` (`REALM_ID`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_CREDENTIAL`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `FED_USER_CREDENTIAL` WRITE;
/*!40000 ALTER TABLE `FED_USER_CREDENTIAL` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_CREDENTIAL` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `FED_USER_GROUP_MEMBERSHIP`
--

DROP TABLE IF EXISTS `FED_USER_GROUP_MEMBERSHIP`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_GROUP_MEMBERSHIP` (
  `GROUP_ID` varchar(36) NOT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`GROUP_ID`,`USER_ID`),
  KEY `IDX_FU_GROUP_MEMBERSHIP` (`USER_ID`,`GROUP_ID`),
  KEY `IDX_FU_GROUP_MEMBERSHIP_RU` (`REALM_ID`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_GROUP_MEMBERSHIP`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `FED_USER_GROUP_MEMBERSHIP` WRITE;
/*!40000 ALTER TABLE `FED_USER_GROUP_MEMBERSHIP` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_GROUP_MEMBERSHIP` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `FED_USER_REQUIRED_ACTION`
--

DROP TABLE IF EXISTS `FED_USER_REQUIRED_ACTION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_REQUIRED_ACTION` (
  `REQUIRED_ACTION` varchar(255) NOT NULL DEFAULT ' ',
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`REQUIRED_ACTION`,`USER_ID`),
  KEY `IDX_FU_REQUIRED_ACTION` (`USER_ID`,`REQUIRED_ACTION`),
  KEY `IDX_FU_REQUIRED_ACTION_RU` (`REALM_ID`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_REQUIRED_ACTION`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `FED_USER_REQUIRED_ACTION` WRITE;
/*!40000 ALTER TABLE `FED_USER_REQUIRED_ACTION` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_REQUIRED_ACTION` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `FED_USER_ROLE_MAPPING`
--

DROP TABLE IF EXISTS `FED_USER_ROLE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_ROLE_MAPPING` (
  `ROLE_ID` varchar(36) NOT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ROLE_ID`,`USER_ID`),
  KEY `IDX_FU_ROLE_MAPPING` (`USER_ID`,`ROLE_ID`),
  KEY `IDX_FU_ROLE_MAPPING_RU` (`REALM_ID`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_ROLE_MAPPING`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `FED_USER_ROLE_MAPPING` WRITE;
/*!40000 ALTER TABLE `FED_USER_ROLE_MAPPING` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_ROLE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `GROUP_ATTRIBUTE`
--

DROP TABLE IF EXISTS `GROUP_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `GROUP_ATTRIBUTE` (
  `ID` varchar(36) NOT NULL DEFAULT 'sybase-needs-something-here',
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `GROUP_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_GROUP_ATTR_GROUP` (`GROUP_ID`),
  KEY `IDX_GROUP_ATT_BY_NAME_VALUE` (`NAME`,`VALUE`),
  CONSTRAINT `FK_GROUP_ATTRIBUTE_GROUP` FOREIGN KEY (`GROUP_ID`) REFERENCES `KEYCLOAK_GROUP` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `GROUP_ATTRIBUTE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `GROUP_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `GROUP_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `GROUP_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `GROUP_ROLE_MAPPING`
--

DROP TABLE IF EXISTS `GROUP_ROLE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `GROUP_ROLE_MAPPING` (
  `ROLE_ID` varchar(36) NOT NULL,
  `GROUP_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ROLE_ID`,`GROUP_ID`),
  KEY `IDX_GROUP_ROLE_MAPP_GROUP` (`GROUP_ID`),
  CONSTRAINT `FK_GROUP_ROLE_GROUP` FOREIGN KEY (`GROUP_ID`) REFERENCES `KEYCLOAK_GROUP` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `GROUP_ROLE_MAPPING`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `GROUP_ROLE_MAPPING` WRITE;
/*!40000 ALTER TABLE `GROUP_ROLE_MAPPING` DISABLE KEYS */;
/*!40000 ALTER TABLE `GROUP_ROLE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `IDENTITY_PROVIDER`
--

DROP TABLE IF EXISTS `IDENTITY_PROVIDER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `IDENTITY_PROVIDER` (
  `INTERNAL_ID` varchar(36) NOT NULL,
  `ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `PROVIDER_ALIAS` varchar(255) DEFAULT NULL,
  `PROVIDER_ID` varchar(255) DEFAULT NULL,
  `STORE_TOKEN` tinyint(4) NOT NULL DEFAULT 0,
  `AUTHENTICATE_BY_DEFAULT` tinyint(4) NOT NULL DEFAULT 0,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `ADD_TOKEN_ROLE` tinyint(4) NOT NULL DEFAULT 1,
  `TRUST_EMAIL` tinyint(4) NOT NULL DEFAULT 0,
  `FIRST_BROKER_LOGIN_FLOW_ID` varchar(36) DEFAULT NULL,
  `POST_BROKER_LOGIN_FLOW_ID` varchar(36) DEFAULT NULL,
  `PROVIDER_DISPLAY_NAME` varchar(255) DEFAULT NULL,
  `LINK_ONLY` tinyint(4) NOT NULL DEFAULT 0,
  PRIMARY KEY (`INTERNAL_ID`),
  UNIQUE KEY `UK_2DAELWNIBJI49AVXSRTUF6XJ33` (`PROVIDER_ALIAS`,`REALM_ID`),
  KEY `IDX_IDENT_PROV_REALM` (`REALM_ID`),
  CONSTRAINT `FK2B4EBC52AE5C3B34` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `IDENTITY_PROVIDER`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `IDENTITY_PROVIDER` WRITE;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER` DISABLE KEYS */;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `IDENTITY_PROVIDER_CONFIG`
--

DROP TABLE IF EXISTS `IDENTITY_PROVIDER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `IDENTITY_PROVIDER_CONFIG` (
  `IDENTITY_PROVIDER_ID` varchar(36) NOT NULL,
  `VALUE` longtext DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`IDENTITY_PROVIDER_ID`,`NAME`),
  CONSTRAINT `FKDC4897CF864C4E43` FOREIGN KEY (`IDENTITY_PROVIDER_ID`) REFERENCES `IDENTITY_PROVIDER` (`INTERNAL_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `IDENTITY_PROVIDER_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `IDENTITY_PROVIDER_CONFIG` WRITE;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `IDENTITY_PROVIDER_MAPPER`
--

DROP TABLE IF EXISTS `IDENTITY_PROVIDER_MAPPER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `IDENTITY_PROVIDER_MAPPER` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `IDP_ALIAS` varchar(255) NOT NULL,
  `IDP_MAPPER_NAME` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_ID_PROV_MAPP_REALM` (`REALM_ID`),
  CONSTRAINT `FK_IDPM_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `IDENTITY_PROVIDER_MAPPER`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `IDENTITY_PROVIDER_MAPPER` WRITE;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER_MAPPER` DISABLE KEYS */;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER_MAPPER` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `IDP_MAPPER_CONFIG`
--

DROP TABLE IF EXISTS `IDP_MAPPER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `IDP_MAPPER_CONFIG` (
  `IDP_MAPPER_ID` varchar(36) NOT NULL,
  `VALUE` longtext DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`IDP_MAPPER_ID`,`NAME`),
  CONSTRAINT `FK_IDPMCONFIG` FOREIGN KEY (`IDP_MAPPER_ID`) REFERENCES `IDENTITY_PROVIDER_MAPPER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `IDP_MAPPER_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `IDP_MAPPER_CONFIG` WRITE;
/*!40000 ALTER TABLE `IDP_MAPPER_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `IDP_MAPPER_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `KEYCLOAK_GROUP`
--

DROP TABLE IF EXISTS `KEYCLOAK_GROUP`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `KEYCLOAK_GROUP` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `PARENT_GROUP` varchar(36) NOT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `SIBLING_NAMES` (`REALM_ID`,`PARENT_GROUP`,`NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `KEYCLOAK_GROUP`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `KEYCLOAK_GROUP` WRITE;
/*!40000 ALTER TABLE `KEYCLOAK_GROUP` DISABLE KEYS */;
/*!40000 ALTER TABLE `KEYCLOAK_GROUP` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `KEYCLOAK_ROLE`
--

DROP TABLE IF EXISTS `KEYCLOAK_ROLE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `KEYCLOAK_ROLE` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_REALM_CONSTRAINT` varchar(255) DEFAULT NULL,
  `CLIENT_ROLE` tinyint(4) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `CLIENT` varchar(36) DEFAULT NULL,
  `REALM` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_J3RWUVD56ONTGSUHOGM184WW2-2` (`NAME`,`CLIENT_REALM_CONSTRAINT`),
  KEY `IDX_KEYCLOAK_ROLE_CLIENT` (`CLIENT`),
  KEY `IDX_KEYCLOAK_ROLE_REALM` (`REALM`),
  CONSTRAINT `FK_6VYQFE4CN4WLQ8R6KT5VDSJ5C` FOREIGN KEY (`REALM`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `KEYCLOAK_ROLE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `KEYCLOAK_ROLE` WRITE;
/*!40000 ALTER TABLE `KEYCLOAK_ROLE` DISABLE KEYS */;
INSERT INTO `KEYCLOAK_ROLE` VALUES
('15252848-1576-4e33-a6d4-4ae10962b4a8','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_manage-realm}','manage-realm','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('1b3d1cde-f7a2-43bf-be07-495f780efbc1','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_view-realm}','view-realm','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('27c8e47e-4516-417d-81e8-b4706146f40e','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_manage-authorization}','manage-authorization','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('38b51d25-2054-4060-9192-b791b1845fd1','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_view-events}','view-events','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('4d2fd430-1a28-4506-b2b3-598784f57f92','f19d587e-ba53-45af-92bf-c2a1c30cec20',0,'${role_create-realm}','create-realm','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL,NULL),
('63bd0a51-226a-444e-a80f-a523e548b2a5','5f2424b6-4f97-42dd-be43-8378036f55d2',1,'${role_read-token}','read-token','f19d587e-ba53-45af-92bf-c2a1c30cec20','5f2424b6-4f97-42dd-be43-8378036f55d2',NULL),
('66cebaeb-52ac-4ace-b909-7f2f712cd1e1','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_view-users}','view-users','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('73358c4f-dbb2-41b4-9219-02e51186b7cb','f19d587e-ba53-45af-92bf-c2a1c30cec20',0,'${role_uma_authorization}','uma_authorization','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL,NULL),
('7868f82d-2d51-4a81-a0e7-b0669b4e8df3','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_query-users}','query-users','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('79e63723-4c13-4905-8cfc-ffc11be2d7bd','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',1,'${role_manage-consent}','manage-consent','f19d587e-ba53-45af-92bf-c2a1c30cec20','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',NULL),
('9b495f2a-1465-48d2-ab15-41192114d772','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',1,'${role_delete-account}','delete-account','f19d587e-ba53-45af-92bf-c2a1c30cec20','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',NULL),
('a0cabe4d-8b5c-467a-978e-f1eaa95c8ae6','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',1,'${role_view-applications}','view-applications','f19d587e-ba53-45af-92bf-c2a1c30cec20','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',NULL),
('a1382dcd-83a6-4273-9922-e275ee9ab1f7','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_query-groups}','query-groups','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('a2e981db-fe5c-4b76-9308-c9d9c510f2e7','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_create-client}','create-client','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('a45df93e-afea-4383-a7a7-3a3c0504495f','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_view-identity-providers}','view-identity-providers','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('a6c37b13-2481-4d0e-95af-9eefedc3a334','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',1,'${role_view-profile}','view-profile','f19d587e-ba53-45af-92bf-c2a1c30cec20','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',NULL),
('a85a4147-9ab6-4cb5-9fde-dff8c3be2392','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_manage-users}','manage-users','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('aa933570-fa60-4e36-985c-ed96b7c99361','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_view-clients}','view-clients','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('afb37321-b956-4593-8a3e-4cb7a809691a','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',1,'${role_view-consent}','view-consent','f19d587e-ba53-45af-92bf-c2a1c30cec20','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',NULL),
('b7c08b8e-5750-4c04-ad58-e8310701e89d','f19d587e-ba53-45af-92bf-c2a1c30cec20',0,'${role_offline-access}','offline_access','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL,NULL),
('c18e809a-ead9-4a56-877a-f862715b3af7','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',1,'${role_manage-account}','manage-account','f19d587e-ba53-45af-92bf-c2a1c30cec20','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',NULL),
('c19c7323-dca6-4750-a693-57681dcff4bd','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_query-clients}','query-clients','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('cb31d93f-f6d8-438e-afc2-77bbed74c2ed','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_manage-clients}','manage-clients','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('d2948ec5-3033-4952-8b79-26bd159a9511','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_query-realms}','query-realms','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('d51e43f6-0805-4dc6-8291-c00597958d0e','f19d587e-ba53-45af-92bf-c2a1c30cec20',0,'${role_default-roles}','default-roles-master','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL,NULL),
('d8f8752d-c9c5-4a99-9169-b6409c91e6b7','f19d587e-ba53-45af-92bf-c2a1c30cec20',0,'${role_admin}','admin','f19d587e-ba53-45af-92bf-c2a1c30cec20',NULL,NULL),
('d9c0ccab-c213-4a2e-8631-dcfef14890b4','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_impersonation}','impersonation','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('efcd353f-7b56-4e84-b2fa-a23c10c56d28','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_manage-identity-providers}','manage-identity-providers','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('f1fc8c69-a959-4c9b-8871-125217ab0b57','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',1,'${role_view-groups}','view-groups','f19d587e-ba53-45af-92bf-c2a1c30cec20','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',NULL),
('f69faf8f-421a-44c4-9452-eff7a9f92264','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_manage-events}','manage-events','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL),
('fa040d86-5d36-4245-9ad8-0ebf00679549','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',1,'${role_manage-account-links}','manage-account-links','f19d587e-ba53-45af-92bf-c2a1c30cec20','7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd',NULL),
('fb865d12-f571-4e7e-a7b7-953454ba1b77','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1,'${role_view-authorization}','view-authorization','f19d587e-ba53-45af-92bf-c2a1c30cec20','8c499ba5-74ac-4b58-a8ca-c5edac480a4b',NULL);
/*!40000 ALTER TABLE `KEYCLOAK_ROLE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `MIGRATION_MODEL`
--

DROP TABLE IF EXISTS `MIGRATION_MODEL`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `MIGRATION_MODEL` (
  `ID` varchar(36) NOT NULL,
  `VERSION` varchar(36) DEFAULT NULL,
  `UPDATE_TIME` bigint(20) NOT NULL DEFAULT 0,
  PRIMARY KEY (`ID`),
  KEY `IDX_UPDATE_TIME` (`UPDATE_TIME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `MIGRATION_MODEL`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `MIGRATION_MODEL` WRITE;
/*!40000 ALTER TABLE `MIGRATION_MODEL` DISABLE KEYS */;
INSERT INTO `MIGRATION_MODEL` VALUES
('rnexl','24.0.5',1795152135);
/*!40000 ALTER TABLE `MIGRATION_MODEL` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `OFFLINE_CLIENT_SESSION`
--

DROP TABLE IF EXISTS `OFFLINE_CLIENT_SESSION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `OFFLINE_CLIENT_SESSION` (
  `USER_SESSION_ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(255) NOT NULL,
  `OFFLINE_FLAG` varchar(4) NOT NULL,
  `TIMESTAMP` int(11) DEFAULT NULL,
  `DATA` longtext DEFAULT NULL,
  `CLIENT_STORAGE_PROVIDER` varchar(36) NOT NULL DEFAULT 'local',
  `EXTERNAL_CLIENT_ID` varchar(255) NOT NULL DEFAULT 'local',
  PRIMARY KEY (`USER_SESSION_ID`,`CLIENT_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`OFFLINE_FLAG`),
  KEY `IDX_US_SESS_ID_ON_CL_SESS` (`USER_SESSION_ID`),
  KEY `IDX_OFFLINE_CSS_PRELOAD` (`CLIENT_ID`,`OFFLINE_FLAG`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `OFFLINE_CLIENT_SESSION`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `OFFLINE_CLIENT_SESSION` WRITE;
/*!40000 ALTER TABLE `OFFLINE_CLIENT_SESSION` DISABLE KEYS */;
/*!40000 ALTER TABLE `OFFLINE_CLIENT_SESSION` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `OFFLINE_USER_SESSION`
--

DROP TABLE IF EXISTS `OFFLINE_USER_SESSION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `OFFLINE_USER_SESSION` (
  `USER_SESSION_ID` varchar(36) NOT NULL,
  `USER_ID` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `CREATED_ON` int(11) NOT NULL,
  `OFFLINE_FLAG` varchar(4) NOT NULL,
  `DATA` longtext DEFAULT NULL,
  `LAST_SESSION_REFRESH` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`USER_SESSION_ID`,`OFFLINE_FLAG`),
  KEY `IDX_OFFLINE_USS_CREATEDON` (`CREATED_ON`),
  KEY `IDX_OFFLINE_USS_PRELOAD` (`OFFLINE_FLAG`,`CREATED_ON`,`USER_SESSION_ID`),
  KEY `IDX_OFFLINE_USS_BY_USER` (`USER_ID`,`REALM_ID`,`OFFLINE_FLAG`),
  KEY `IDX_OFFLINE_USS_BY_USERSESS` (`REALM_ID`,`OFFLINE_FLAG`,`USER_SESSION_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `OFFLINE_USER_SESSION`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `OFFLINE_USER_SESSION` WRITE;
/*!40000 ALTER TABLE `OFFLINE_USER_SESSION` DISABLE KEYS */;
/*!40000 ALTER TABLE `OFFLINE_USER_SESSION` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `POLICY_CONFIG`
--

DROP TABLE IF EXISTS `POLICY_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `POLICY_CONFIG` (
  `POLICY_ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` longtext DEFAULT NULL,
  PRIMARY KEY (`POLICY_ID`,`NAME`),
  CONSTRAINT `FKDC34197CF864C4E43` FOREIGN KEY (`POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `POLICY_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `POLICY_CONFIG` WRITE;
/*!40000 ALTER TABLE `POLICY_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `POLICY_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `PROTOCOL_MAPPER`
--

DROP TABLE IF EXISTS `PROTOCOL_MAPPER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `PROTOCOL_MAPPER` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `PROTOCOL` varchar(255) NOT NULL,
  `PROTOCOL_MAPPER_NAME` varchar(255) NOT NULL,
  `CLIENT_ID` varchar(36) DEFAULT NULL,
  `CLIENT_SCOPE_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_PROTOCOL_MAPPER_CLIENT` (`CLIENT_ID`),
  KEY `IDX_CLSCOPE_PROTMAP` (`CLIENT_SCOPE_ID`),
  CONSTRAINT `FK_CLI_SCOPE_MAPPER` FOREIGN KEY (`CLIENT_SCOPE_ID`) REFERENCES `CLIENT_SCOPE` (`ID`),
  CONSTRAINT `FK_PCM_REALM` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `PROTOCOL_MAPPER`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `PROTOCOL_MAPPER` WRITE;
/*!40000 ALTER TABLE `PROTOCOL_MAPPER` DISABLE KEYS */;
INSERT INTO `PROTOCOL_MAPPER` VALUES
('0003ec58-f443-461a-80fb-beec647ef414','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c4969f3b-0a7e-4359-8aee-27a7dd213bf0'),
('0b54c4da-28e4-4fad-8006-3a5779c1939f','role list','saml','saml-role-list-mapper',NULL,'a95b4067-62cc-49b2-96b0-3c938aa231de'),
('0c59636d-2d30-41c9-b6c4-49e3f58ea978','locale','openid-connect','oidc-usermodel-attribute-mapper','a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa',NULL),
('0da3d440-a696-4dcc-a398-e03519421592','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'801e1ef2-d60c-4505-a1a8-62a50384320c'),
('10883f5d-1097-4465-9288-ee6e5cc71923','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('17f537eb-8744-41ba-8b22-43591ee224fc','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8711295f-85d1-4166-aa9c-6ee83ac75e75'),
('300b0122-8368-4aaf-af41-cbebaece8aee','full name','openid-connect','oidc-full-name-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('3cc38f0a-c3c7-472a-a8e6-7e0fe60ec0ac','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('40f71341-3b80-4b4e-a479-176a44c24e6d','audience resolve','openid-connect','oidc-audience-resolve-mapper','68352df4-0601-4d28-b95f-444ac60e1a00',NULL),
('439ebd63-b053-42f6-87c6-c02499eca113','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('45d31556-b90f-4b55-b028-68abdd8d569e','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'cfa25cc9-b4dc-4467-a4e3-b0014ab60c72'),
('48f94034-d8de-4676-af40-888b91040709','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('4b065b2a-0443-4357-a0d5-fbbb437c821d','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'801e1ef2-d60c-4505-a1a8-62a50384320c'),
('56e490cb-40a4-4ea3-848d-dff8c5c67a22','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('6e035537-2843-4d02-99f2-e81bc92aeb07','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('8199545b-d68b-4d82-894a-40e9f112af46','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('8653bad4-af73-4de0-ab69-368c6b93c625','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('98ee7855-fc35-4b7c-ab3f-d951572a4f1c','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('a7fb2459-b379-4f5c-ae56-af6c31e5277c','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('bc615205-3f99-4cef-9159-876ef50e1151','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c4969f3b-0a7e-4359-8aee-27a7dd213bf0'),
('c28a2894-c1e3-4a83-a90e-487329734cf2','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('d30c1c89-ea21-4295-b3c9-a086e09a628b','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'cfa25cc9-b4dc-4467-a4e3-b0014ab60c72'),
('dc2db639-4463-4941-a52a-5e6dee57871e','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'4df1c36b-3d41-4a67-8946-21b089ebb34c'),
('ddc5c1d7-ffed-4eb5-8304-1e014c26e940','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'8711295f-85d1-4166-aa9c-6ee83ac75e75'),
('e905d594-c090-432e-b5d9-12fccde79f73','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('ec0dce4c-686c-4d55-b470-9bda669eb052','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'cfa25cc9-b4dc-4467-a4e3-b0014ab60c72'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','address','openid-connect','oidc-address-mapper',NULL,'2d1c965a-8af5-42a6-a606-3c7fe743b914'),
('fc0d0e57-90d1-417b-b67d-cc156e54d9aa','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c504c4a2-8f7f-4736-aed4-d4c51c590460'),
('fd1abf15-7998-4c36-9c39-bf5f10ef4376','acr loa level','openid-connect','oidc-acr-mapper',NULL,'bc3a8948-2825-45da-be2e-6997e3a9569d');
/*!40000 ALTER TABLE `PROTOCOL_MAPPER` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `PROTOCOL_MAPPER_CONFIG`
--

DROP TABLE IF EXISTS `PROTOCOL_MAPPER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `PROTOCOL_MAPPER_CONFIG` (
  `PROTOCOL_MAPPER_ID` varchar(36) NOT NULL,
  `VALUE` longtext DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`PROTOCOL_MAPPER_ID`,`NAME`),
  CONSTRAINT `FK_PMCONFIG` FOREIGN KEY (`PROTOCOL_MAPPER_ID`) REFERENCES `PROTOCOL_MAPPER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `PROTOCOL_MAPPER_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `PROTOCOL_MAPPER_CONFIG` WRITE;
/*!40000 ALTER TABLE `PROTOCOL_MAPPER_CONFIG` DISABLE KEYS */;
INSERT INTO `PROTOCOL_MAPPER_CONFIG` VALUES
('0003ec58-f443-461a-80fb-beec647ef414','true','access.token.claim'),
('0003ec58-f443-461a-80fb-beec647ef414','phone_number_verified','claim.name'),
('0003ec58-f443-461a-80fb-beec647ef414','true','id.token.claim'),
('0003ec58-f443-461a-80fb-beec647ef414','true','introspection.token.claim'),
('0003ec58-f443-461a-80fb-beec647ef414','boolean','jsonType.label'),
('0003ec58-f443-461a-80fb-beec647ef414','phoneNumberVerified','user.attribute'),
('0003ec58-f443-461a-80fb-beec647ef414','true','userinfo.token.claim'),
('0b54c4da-28e4-4fad-8006-3a5779c1939f','Role','attribute.name'),
('0b54c4da-28e4-4fad-8006-3a5779c1939f','Basic','attribute.nameformat'),
('0b54c4da-28e4-4fad-8006-3a5779c1939f','false','single'),
('0c59636d-2d30-41c9-b6c4-49e3f58ea978','true','access.token.claim'),
('0c59636d-2d30-41c9-b6c4-49e3f58ea978','locale','claim.name'),
('0c59636d-2d30-41c9-b6c4-49e3f58ea978','true','id.token.claim'),
('0c59636d-2d30-41c9-b6c4-49e3f58ea978','true','introspection.token.claim'),
('0c59636d-2d30-41c9-b6c4-49e3f58ea978','String','jsonType.label'),
('0c59636d-2d30-41c9-b6c4-49e3f58ea978','locale','user.attribute'),
('0c59636d-2d30-41c9-b6c4-49e3f58ea978','true','userinfo.token.claim'),
('0da3d440-a696-4dcc-a398-e03519421592','true','access.token.claim'),
('0da3d440-a696-4dcc-a398-e03519421592','upn','claim.name'),
('0da3d440-a696-4dcc-a398-e03519421592','true','id.token.claim'),
('0da3d440-a696-4dcc-a398-e03519421592','true','introspection.token.claim'),
('0da3d440-a696-4dcc-a398-e03519421592','String','jsonType.label'),
('0da3d440-a696-4dcc-a398-e03519421592','username','user.attribute'),
('0da3d440-a696-4dcc-a398-e03519421592','true','userinfo.token.claim'),
('10883f5d-1097-4465-9288-ee6e5cc71923','true','access.token.claim'),
('10883f5d-1097-4465-9288-ee6e5cc71923','preferred_username','claim.name'),
('10883f5d-1097-4465-9288-ee6e5cc71923','true','id.token.claim'),
('10883f5d-1097-4465-9288-ee6e5cc71923','true','introspection.token.claim'),
('10883f5d-1097-4465-9288-ee6e5cc71923','String','jsonType.label'),
('10883f5d-1097-4465-9288-ee6e5cc71923','username','user.attribute'),
('10883f5d-1097-4465-9288-ee6e5cc71923','true','userinfo.token.claim'),
('17f537eb-8744-41ba-8b22-43591ee224fc','true','access.token.claim'),
('17f537eb-8744-41ba-8b22-43591ee224fc','email','claim.name'),
('17f537eb-8744-41ba-8b22-43591ee224fc','true','id.token.claim'),
('17f537eb-8744-41ba-8b22-43591ee224fc','true','introspection.token.claim'),
('17f537eb-8744-41ba-8b22-43591ee224fc','String','jsonType.label'),
('17f537eb-8744-41ba-8b22-43591ee224fc','email','user.attribute'),
('17f537eb-8744-41ba-8b22-43591ee224fc','true','userinfo.token.claim'),
('300b0122-8368-4aaf-af41-cbebaece8aee','true','access.token.claim'),
('300b0122-8368-4aaf-af41-cbebaece8aee','true','id.token.claim'),
('300b0122-8368-4aaf-af41-cbebaece8aee','true','introspection.token.claim'),
('300b0122-8368-4aaf-af41-cbebaece8aee','true','userinfo.token.claim'),
('3cc38f0a-c3c7-472a-a8e6-7e0fe60ec0ac','true','access.token.claim'),
('3cc38f0a-c3c7-472a-a8e6-7e0fe60ec0ac','updated_at','claim.name'),
('3cc38f0a-c3c7-472a-a8e6-7e0fe60ec0ac','true','id.token.claim'),
('3cc38f0a-c3c7-472a-a8e6-7e0fe60ec0ac','true','introspection.token.claim'),
('3cc38f0a-c3c7-472a-a8e6-7e0fe60ec0ac','long','jsonType.label'),
('3cc38f0a-c3c7-472a-a8e6-7e0fe60ec0ac','updatedAt','user.attribute'),
('3cc38f0a-c3c7-472a-a8e6-7e0fe60ec0ac','true','userinfo.token.claim'),
('439ebd63-b053-42f6-87c6-c02499eca113','true','access.token.claim'),
('439ebd63-b053-42f6-87c6-c02499eca113','website','claim.name'),
('439ebd63-b053-42f6-87c6-c02499eca113','true','id.token.claim'),
('439ebd63-b053-42f6-87c6-c02499eca113','true','introspection.token.claim'),
('439ebd63-b053-42f6-87c6-c02499eca113','String','jsonType.label'),
('439ebd63-b053-42f6-87c6-c02499eca113','website','user.attribute'),
('439ebd63-b053-42f6-87c6-c02499eca113','true','userinfo.token.claim'),
('45d31556-b90f-4b55-b028-68abdd8d569e','true','access.token.claim'),
('45d31556-b90f-4b55-b028-68abdd8d569e','true','introspection.token.claim'),
('48f94034-d8de-4676-af40-888b91040709','true','access.token.claim'),
('48f94034-d8de-4676-af40-888b91040709','locale','claim.name'),
('48f94034-d8de-4676-af40-888b91040709','true','id.token.claim'),
('48f94034-d8de-4676-af40-888b91040709','true','introspection.token.claim'),
('48f94034-d8de-4676-af40-888b91040709','String','jsonType.label'),
('48f94034-d8de-4676-af40-888b91040709','locale','user.attribute'),
('48f94034-d8de-4676-af40-888b91040709','true','userinfo.token.claim'),
('4b065b2a-0443-4357-a0d5-fbbb437c821d','true','access.token.claim'),
('4b065b2a-0443-4357-a0d5-fbbb437c821d','groups','claim.name'),
('4b065b2a-0443-4357-a0d5-fbbb437c821d','true','id.token.claim'),
('4b065b2a-0443-4357-a0d5-fbbb437c821d','true','introspection.token.claim'),
('4b065b2a-0443-4357-a0d5-fbbb437c821d','String','jsonType.label'),
('4b065b2a-0443-4357-a0d5-fbbb437c821d','true','multivalued'),
('4b065b2a-0443-4357-a0d5-fbbb437c821d','foo','user.attribute'),
('56e490cb-40a4-4ea3-848d-dff8c5c67a22','true','access.token.claim'),
('56e490cb-40a4-4ea3-848d-dff8c5c67a22','nickname','claim.name'),
('56e490cb-40a4-4ea3-848d-dff8c5c67a22','true','id.token.claim'),
('56e490cb-40a4-4ea3-848d-dff8c5c67a22','true','introspection.token.claim'),
('56e490cb-40a4-4ea3-848d-dff8c5c67a22','String','jsonType.label'),
('56e490cb-40a4-4ea3-848d-dff8c5c67a22','nickname','user.attribute'),
('56e490cb-40a4-4ea3-848d-dff8c5c67a22','true','userinfo.token.claim'),
('6e035537-2843-4d02-99f2-e81bc92aeb07','true','access.token.claim'),
('6e035537-2843-4d02-99f2-e81bc92aeb07','zoneinfo','claim.name'),
('6e035537-2843-4d02-99f2-e81bc92aeb07','true','id.token.claim'),
('6e035537-2843-4d02-99f2-e81bc92aeb07','true','introspection.token.claim'),
('6e035537-2843-4d02-99f2-e81bc92aeb07','String','jsonType.label'),
('6e035537-2843-4d02-99f2-e81bc92aeb07','zoneinfo','user.attribute'),
('6e035537-2843-4d02-99f2-e81bc92aeb07','true','userinfo.token.claim'),
('8199545b-d68b-4d82-894a-40e9f112af46','true','access.token.claim'),
('8199545b-d68b-4d82-894a-40e9f112af46','middle_name','claim.name'),
('8199545b-d68b-4d82-894a-40e9f112af46','true','id.token.claim'),
('8199545b-d68b-4d82-894a-40e9f112af46','true','introspection.token.claim'),
('8199545b-d68b-4d82-894a-40e9f112af46','String','jsonType.label'),
('8199545b-d68b-4d82-894a-40e9f112af46','middleName','user.attribute'),
('8199545b-d68b-4d82-894a-40e9f112af46','true','userinfo.token.claim'),
('8653bad4-af73-4de0-ab69-368c6b93c625','true','access.token.claim'),
('8653bad4-af73-4de0-ab69-368c6b93c625','profile','claim.name'),
('8653bad4-af73-4de0-ab69-368c6b93c625','true','id.token.claim'),
('8653bad4-af73-4de0-ab69-368c6b93c625','true','introspection.token.claim'),
('8653bad4-af73-4de0-ab69-368c6b93c625','String','jsonType.label'),
('8653bad4-af73-4de0-ab69-368c6b93c625','profile','user.attribute'),
('8653bad4-af73-4de0-ab69-368c6b93c625','true','userinfo.token.claim'),
('98ee7855-fc35-4b7c-ab3f-d951572a4f1c','true','access.token.claim'),
('98ee7855-fc35-4b7c-ab3f-d951572a4f1c','given_name','claim.name'),
('98ee7855-fc35-4b7c-ab3f-d951572a4f1c','true','id.token.claim'),
('98ee7855-fc35-4b7c-ab3f-d951572a4f1c','true','introspection.token.claim'),
('98ee7855-fc35-4b7c-ab3f-d951572a4f1c','String','jsonType.label'),
('98ee7855-fc35-4b7c-ab3f-d951572a4f1c','firstName','user.attribute'),
('98ee7855-fc35-4b7c-ab3f-d951572a4f1c','true','userinfo.token.claim'),
('a7fb2459-b379-4f5c-ae56-af6c31e5277c','true','access.token.claim'),
('a7fb2459-b379-4f5c-ae56-af6c31e5277c','birthdate','claim.name'),
('a7fb2459-b379-4f5c-ae56-af6c31e5277c','true','id.token.claim'),
('a7fb2459-b379-4f5c-ae56-af6c31e5277c','true','introspection.token.claim'),
('a7fb2459-b379-4f5c-ae56-af6c31e5277c','String','jsonType.label'),
('a7fb2459-b379-4f5c-ae56-af6c31e5277c','birthdate','user.attribute'),
('a7fb2459-b379-4f5c-ae56-af6c31e5277c','true','userinfo.token.claim'),
('bc615205-3f99-4cef-9159-876ef50e1151','true','access.token.claim'),
('bc615205-3f99-4cef-9159-876ef50e1151','phone_number','claim.name'),
('bc615205-3f99-4cef-9159-876ef50e1151','true','id.token.claim'),
('bc615205-3f99-4cef-9159-876ef50e1151','true','introspection.token.claim'),
('bc615205-3f99-4cef-9159-876ef50e1151','String','jsonType.label'),
('bc615205-3f99-4cef-9159-876ef50e1151','phoneNumber','user.attribute'),
('bc615205-3f99-4cef-9159-876ef50e1151','true','userinfo.token.claim'),
('c28a2894-c1e3-4a83-a90e-487329734cf2','true','access.token.claim'),
('c28a2894-c1e3-4a83-a90e-487329734cf2','picture','claim.name'),
('c28a2894-c1e3-4a83-a90e-487329734cf2','true','id.token.claim'),
('c28a2894-c1e3-4a83-a90e-487329734cf2','true','introspection.token.claim'),
('c28a2894-c1e3-4a83-a90e-487329734cf2','String','jsonType.label'),
('c28a2894-c1e3-4a83-a90e-487329734cf2','picture','user.attribute'),
('c28a2894-c1e3-4a83-a90e-487329734cf2','true','userinfo.token.claim'),
('d30c1c89-ea21-4295-b3c9-a086e09a628b','true','access.token.claim'),
('d30c1c89-ea21-4295-b3c9-a086e09a628b','resource_access.${client_id}.roles','claim.name'),
('d30c1c89-ea21-4295-b3c9-a086e09a628b','true','introspection.token.claim'),
('d30c1c89-ea21-4295-b3c9-a086e09a628b','String','jsonType.label'),
('d30c1c89-ea21-4295-b3c9-a086e09a628b','true','multivalued'),
('d30c1c89-ea21-4295-b3c9-a086e09a628b','foo','user.attribute'),
('dc2db639-4463-4941-a52a-5e6dee57871e','true','access.token.claim'),
('dc2db639-4463-4941-a52a-5e6dee57871e','true','introspection.token.claim'),
('ddc5c1d7-ffed-4eb5-8304-1e014c26e940','true','access.token.claim'),
('ddc5c1d7-ffed-4eb5-8304-1e014c26e940','email_verified','claim.name'),
('ddc5c1d7-ffed-4eb5-8304-1e014c26e940','true','id.token.claim'),
('ddc5c1d7-ffed-4eb5-8304-1e014c26e940','true','introspection.token.claim'),
('ddc5c1d7-ffed-4eb5-8304-1e014c26e940','boolean','jsonType.label'),
('ddc5c1d7-ffed-4eb5-8304-1e014c26e940','emailVerified','user.attribute'),
('ddc5c1d7-ffed-4eb5-8304-1e014c26e940','true','userinfo.token.claim'),
('e905d594-c090-432e-b5d9-12fccde79f73','true','access.token.claim'),
('e905d594-c090-432e-b5d9-12fccde79f73','gender','claim.name'),
('e905d594-c090-432e-b5d9-12fccde79f73','true','id.token.claim'),
('e905d594-c090-432e-b5d9-12fccde79f73','true','introspection.token.claim'),
('e905d594-c090-432e-b5d9-12fccde79f73','String','jsonType.label'),
('e905d594-c090-432e-b5d9-12fccde79f73','gender','user.attribute'),
('e905d594-c090-432e-b5d9-12fccde79f73','true','userinfo.token.claim'),
('ec0dce4c-686c-4d55-b470-9bda669eb052','true','access.token.claim'),
('ec0dce4c-686c-4d55-b470-9bda669eb052','realm_access.roles','claim.name'),
('ec0dce4c-686c-4d55-b470-9bda669eb052','true','introspection.token.claim'),
('ec0dce4c-686c-4d55-b470-9bda669eb052','String','jsonType.label'),
('ec0dce4c-686c-4d55-b470-9bda669eb052','true','multivalued'),
('ec0dce4c-686c-4d55-b470-9bda669eb052','foo','user.attribute'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','true','access.token.claim'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','true','id.token.claim'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','true','introspection.token.claim'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','country','user.attribute.country'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','formatted','user.attribute.formatted'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','locality','user.attribute.locality'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','postal_code','user.attribute.postal_code'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','region','user.attribute.region'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','street','user.attribute.street'),
('f1fad048-6d5d-4a53-b883-a89d230b5d6d','true','userinfo.token.claim'),
('fc0d0e57-90d1-417b-b67d-cc156e54d9aa','true','access.token.claim'),
('fc0d0e57-90d1-417b-b67d-cc156e54d9aa','family_name','claim.name'),
('fc0d0e57-90d1-417b-b67d-cc156e54d9aa','true','id.token.claim'),
('fc0d0e57-90d1-417b-b67d-cc156e54d9aa','true','introspection.token.claim'),
('fc0d0e57-90d1-417b-b67d-cc156e54d9aa','String','jsonType.label'),
('fc0d0e57-90d1-417b-b67d-cc156e54d9aa','lastName','user.attribute'),
('fc0d0e57-90d1-417b-b67d-cc156e54d9aa','true','userinfo.token.claim'),
('fd1abf15-7998-4c36-9c39-bf5f10ef4376','true','access.token.claim'),
('fd1abf15-7998-4c36-9c39-bf5f10ef4376','true','id.token.claim'),
('fd1abf15-7998-4c36-9c39-bf5f10ef4376','true','introspection.token.claim');
/*!40000 ALTER TABLE `PROTOCOL_MAPPER_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REALM`
--

DROP TABLE IF EXISTS `REALM`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM` (
  `ID` varchar(36) NOT NULL,
  `ACCESS_CODE_LIFESPAN` int(11) DEFAULT NULL,
  `USER_ACTION_LIFESPAN` int(11) DEFAULT NULL,
  `ACCESS_TOKEN_LIFESPAN` int(11) DEFAULT NULL,
  `ACCOUNT_THEME` varchar(255) DEFAULT NULL,
  `ADMIN_THEME` varchar(255) DEFAULT NULL,
  `EMAIL_THEME` varchar(255) DEFAULT NULL,
  `ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `EVENTS_ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `EVENTS_EXPIRATION` bigint(20) DEFAULT NULL,
  `LOGIN_THEME` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int(11) DEFAULT NULL,
  `PASSWORD_POLICY` text DEFAULT NULL,
  `REGISTRATION_ALLOWED` tinyint(4) NOT NULL DEFAULT 0,
  `REMEMBER_ME` tinyint(4) NOT NULL DEFAULT 0,
  `RESET_PASSWORD_ALLOWED` tinyint(4) NOT NULL DEFAULT 0,
  `SOCIAL` tinyint(4) NOT NULL DEFAULT 0,
  `SSL_REQUIRED` varchar(255) DEFAULT NULL,
  `SSO_IDLE_TIMEOUT` int(11) DEFAULT NULL,
  `SSO_MAX_LIFESPAN` int(11) DEFAULT NULL,
  `UPDATE_PROFILE_ON_SOC_LOGIN` tinyint(4) NOT NULL DEFAULT 0,
  `VERIFY_EMAIL` tinyint(4) NOT NULL DEFAULT 0,
  `MASTER_ADMIN_CLIENT` varchar(36) DEFAULT NULL,
  `LOGIN_LIFESPAN` int(11) DEFAULT NULL,
  `INTERNATIONALIZATION_ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `DEFAULT_LOCALE` varchar(255) DEFAULT NULL,
  `REG_EMAIL_AS_USERNAME` tinyint(4) NOT NULL DEFAULT 0,
  `ADMIN_EVENTS_ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `ADMIN_EVENTS_DETAILS_ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `EDIT_USERNAME_ALLOWED` tinyint(4) NOT NULL DEFAULT 0,
  `OTP_POLICY_COUNTER` int(11) DEFAULT 0,
  `OTP_POLICY_WINDOW` int(11) DEFAULT 1,
  `OTP_POLICY_PERIOD` int(11) DEFAULT 30,
  `OTP_POLICY_DIGITS` int(11) DEFAULT 6,
  `OTP_POLICY_ALG` varchar(36) DEFAULT 'HmacSHA1',
  `OTP_POLICY_TYPE` varchar(36) DEFAULT 'totp',
  `BROWSER_FLOW` varchar(36) DEFAULT NULL,
  `REGISTRATION_FLOW` varchar(36) DEFAULT NULL,
  `DIRECT_GRANT_FLOW` varchar(36) DEFAULT NULL,
  `RESET_CREDENTIALS_FLOW` varchar(36) DEFAULT NULL,
  `CLIENT_AUTH_FLOW` varchar(36) DEFAULT NULL,
  `OFFLINE_SESSION_IDLE_TIMEOUT` int(11) DEFAULT 0,
  `REVOKE_REFRESH_TOKEN` tinyint(4) NOT NULL DEFAULT 0,
  `ACCESS_TOKEN_LIFE_IMPLICIT` int(11) DEFAULT 0,
  `LOGIN_WITH_EMAIL_ALLOWED` tinyint(4) NOT NULL DEFAULT 1,
  `DUPLICATE_EMAILS_ALLOWED` tinyint(4) NOT NULL DEFAULT 0,
  `DOCKER_AUTH_FLOW` varchar(36) DEFAULT NULL,
  `REFRESH_TOKEN_MAX_REUSE` int(11) DEFAULT 0,
  `ALLOW_USER_MANAGED_ACCESS` tinyint(4) NOT NULL DEFAULT 0,
  `SSO_MAX_LIFESPAN_REMEMBER_ME` int(11) NOT NULL,
  `SSO_IDLE_TIMEOUT_REMEMBER_ME` int(11) NOT NULL,
  `DEFAULT_ROLE` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_ORVSDMLA56612EAEFIQ6WL5OI` (`NAME`),
  KEY `IDX_REALM_MASTER_ADM_CLI` (`MASTER_ADMIN_CLIENT`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REALM` WRITE;
/*!40000 ALTER TABLE `REALM` DISABLE KEYS */;
INSERT INTO `REALM` VALUES
('f19d587e-ba53-45af-92bf-c2a1c30cec20',60,300,60,NULL,NULL,NULL,1,0,0,NULL,'master',0,NULL,0,0,0,0,'EXTERNAL',1800,36000,0,0,'8c499ba5-74ac-4b58-a8ca-c5edac480a4b',1800,0,NULL,0,0,0,0,0,1,30,6,'HmacSHA1','totp','b70b9737-f9cb-45e4-bd47-744a7bbfb242','a6696c32-5d83-4f2d-8958-3917b458aef8','a5fcceee-d260-479c-b227-52e931944e7b','9de94e04-4be4-45b5-94b7-b5b650a32311','4276db1c-535f-40ec-8697-47ba2ce47d09',2592000,0,900,1,0,'1598105d-b1ec-40c6-9158-c9dff8627180',0,0,0,0,'d51e43f6-0805-4dc6-8291-c00597958d0e');
/*!40000 ALTER TABLE `REALM` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REALM_ATTRIBUTE`
--

DROP TABLE IF EXISTS `REALM_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_ATTRIBUTE` (
  `NAME` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  PRIMARY KEY (`NAME`,`REALM_ID`),
  KEY `IDX_REALM_ATTR_REALM` (`REALM_ID`),
  CONSTRAINT `FK_8SHXD6L3E9ATQUKACXGPFFPTW` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_ATTRIBUTE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REALM_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `REALM_ATTRIBUTE` DISABLE KEYS */;
INSERT INTO `REALM_ATTRIBUTE` VALUES
('_browser_header.contentSecurityPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),
('_browser_header.contentSecurityPolicyReportOnly','f19d587e-ba53-45af-92bf-c2a1c30cec20',''),
('_browser_header.referrerPolicy','f19d587e-ba53-45af-92bf-c2a1c30cec20','no-referrer'),
('_browser_header.strictTransportSecurity','f19d587e-ba53-45af-92bf-c2a1c30cec20','max-age=31536000; includeSubDomains'),
('_browser_header.xContentTypeOptions','f19d587e-ba53-45af-92bf-c2a1c30cec20','nosniff'),
('_browser_header.xFrameOptions','f19d587e-ba53-45af-92bf-c2a1c30cec20','SAMEORIGIN'),
('_browser_header.xRobotsTag','f19d587e-ba53-45af-92bf-c2a1c30cec20','none'),
('_browser_header.xXSSProtection','f19d587e-ba53-45af-92bf-c2a1c30cec20','1; mode=block'),
('bruteForceProtected','f19d587e-ba53-45af-92bf-c2a1c30cec20','false'),
('defaultSignatureAlgorithm','f19d587e-ba53-45af-92bf-c2a1c30cec20','RS256'),
('displayName','f19d587e-ba53-45af-92bf-c2a1c30cec20','Keycloak'),
('displayNameHtml','f19d587e-ba53-45af-92bf-c2a1c30cec20','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),
('failureFactor','f19d587e-ba53-45af-92bf-c2a1c30cec20','30'),
('firstBrokerLoginFlowId','f19d587e-ba53-45af-92bf-c2a1c30cec20','f8cd7dfa-d25e-4bb4-a1b0-349c01970173'),
('maxDeltaTimeSeconds','f19d587e-ba53-45af-92bf-c2a1c30cec20','43200'),
('maxFailureWaitSeconds','f19d587e-ba53-45af-92bf-c2a1c30cec20','900'),
('maxTemporaryLockouts','f19d587e-ba53-45af-92bf-c2a1c30cec20','0'),
('minimumQuickLoginWaitSeconds','f19d587e-ba53-45af-92bf-c2a1c30cec20','60'),
('offlineSessionMaxLifespan','f19d587e-ba53-45af-92bf-c2a1c30cec20','5184000'),
('offlineSessionMaxLifespanEnabled','f19d587e-ba53-45af-92bf-c2a1c30cec20','false'),
('permanentLockout','f19d587e-ba53-45af-92bf-c2a1c30cec20','false'),
('quickLoginCheckMilliSeconds','f19d587e-ba53-45af-92bf-c2a1c30cec20','1000'),
('realmReusableOtpCode','f19d587e-ba53-45af-92bf-c2a1c30cec20','false'),
('waitIncrementSeconds','f19d587e-ba53-45af-92bf-c2a1c30cec20','60');
/*!40000 ALTER TABLE `REALM_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REALM_DEFAULT_GROUPS`
--

DROP TABLE IF EXISTS `REALM_DEFAULT_GROUPS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_DEFAULT_GROUPS` (
  `REALM_ID` varchar(36) NOT NULL,
  `GROUP_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`GROUP_ID`),
  UNIQUE KEY `CON_GROUP_ID_DEF_GROUPS` (`GROUP_ID`),
  KEY `IDX_REALM_DEF_GRP_REALM` (`REALM_ID`),
  CONSTRAINT `FK_DEF_GROUPS_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_DEFAULT_GROUPS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REALM_DEFAULT_GROUPS` WRITE;
/*!40000 ALTER TABLE `REALM_DEFAULT_GROUPS` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_DEFAULT_GROUPS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REALM_ENABLED_EVENT_TYPES`
--

DROP TABLE IF EXISTS `REALM_ENABLED_EVENT_TYPES`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_ENABLED_EVENT_TYPES` (
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`VALUE`),
  KEY `IDX_REALM_EVT_TYPES_REALM` (`REALM_ID`),
  CONSTRAINT `FK_H846O4H0W8EPX5NWEDRF5Y69J` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_ENABLED_EVENT_TYPES`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REALM_ENABLED_EVENT_TYPES` WRITE;
/*!40000 ALTER TABLE `REALM_ENABLED_EVENT_TYPES` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_ENABLED_EVENT_TYPES` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REALM_EVENTS_LISTENERS`
--

DROP TABLE IF EXISTS `REALM_EVENTS_LISTENERS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_EVENTS_LISTENERS` (
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`VALUE`),
  KEY `IDX_REALM_EVT_LIST_REALM` (`REALM_ID`),
  CONSTRAINT `FK_H846O4H0W8EPX5NXEV9F5Y69J` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_EVENTS_LISTENERS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REALM_EVENTS_LISTENERS` WRITE;
/*!40000 ALTER TABLE `REALM_EVENTS_LISTENERS` DISABLE KEYS */;
INSERT INTO `REALM_EVENTS_LISTENERS` VALUES
('f19d587e-ba53-45af-92bf-c2a1c30cec20','jboss-logging');
/*!40000 ALTER TABLE `REALM_EVENTS_LISTENERS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REALM_LOCALIZATIONS`
--

DROP TABLE IF EXISTS `REALM_LOCALIZATIONS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_LOCALIZATIONS` (
  `REALM_ID` varchar(255) NOT NULL,
  `LOCALE` varchar(255) NOT NULL,
  `TEXTS` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci NOT NULL,
  PRIMARY KEY (`REALM_ID`,`LOCALE`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_LOCALIZATIONS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REALM_LOCALIZATIONS` WRITE;
/*!40000 ALTER TABLE `REALM_LOCALIZATIONS` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_LOCALIZATIONS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REALM_REQUIRED_CREDENTIAL`
--

DROP TABLE IF EXISTS `REALM_REQUIRED_CREDENTIAL`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_REQUIRED_CREDENTIAL` (
  `TYPE` varchar(255) NOT NULL,
  `FORM_LABEL` varchar(255) DEFAULT NULL,
  `INPUT` tinyint(4) NOT NULL DEFAULT 0,
  `SECRET` tinyint(4) NOT NULL DEFAULT 0,
  `REALM_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`TYPE`),
  CONSTRAINT `FK_5HG65LYBEVAVKQFKI3KPONH9V` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_REQUIRED_CREDENTIAL`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REALM_REQUIRED_CREDENTIAL` WRITE;
/*!40000 ALTER TABLE `REALM_REQUIRED_CREDENTIAL` DISABLE KEYS */;
INSERT INTO `REALM_REQUIRED_CREDENTIAL` VALUES
('password','password',1,1,'f19d587e-ba53-45af-92bf-c2a1c30cec20');
/*!40000 ALTER TABLE `REALM_REQUIRED_CREDENTIAL` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REALM_SMTP_CONFIG`
--

DROP TABLE IF EXISTS `REALM_SMTP_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_SMTP_CONFIG` (
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`NAME`),
  CONSTRAINT `FK_70EJ8XDXGXD0B9HH6180IRR0O` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_SMTP_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REALM_SMTP_CONFIG` WRITE;
/*!40000 ALTER TABLE `REALM_SMTP_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_SMTP_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REALM_SUPPORTED_LOCALES`
--

DROP TABLE IF EXISTS `REALM_SUPPORTED_LOCALES`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_SUPPORTED_LOCALES` (
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`VALUE`),
  KEY `IDX_REALM_SUPP_LOCAL_REALM` (`REALM_ID`),
  CONSTRAINT `FK_SUPPORTED_LOCALES_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_SUPPORTED_LOCALES`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REALM_SUPPORTED_LOCALES` WRITE;
/*!40000 ALTER TABLE `REALM_SUPPORTED_LOCALES` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_SUPPORTED_LOCALES` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REDIRECT_URIS`
--

DROP TABLE IF EXISTS `REDIRECT_URIS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REDIRECT_URIS` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`VALUE`),
  KEY `IDX_REDIR_URI_CLIENT` (`CLIENT_ID`),
  CONSTRAINT `FK_1BURS8PB4OUJ97H5WUPPAHV9F` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REDIRECT_URIS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REDIRECT_URIS` WRITE;
/*!40000 ALTER TABLE `REDIRECT_URIS` DISABLE KEYS */;
INSERT INTO `REDIRECT_URIS` VALUES
('68352df4-0601-4d28-b95f-444ac60e1a00','/realms/master/account/*'),
('7807aedd-6dd7-4cb8-bfe9-1ee5e8915dcd','/realms/master/account/*'),
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','/admin/master/console/*');
/*!40000 ALTER TABLE `REDIRECT_URIS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REQUIRED_ACTION_CONFIG`
--

DROP TABLE IF EXISTS `REQUIRED_ACTION_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REQUIRED_ACTION_CONFIG` (
  `REQUIRED_ACTION_ID` varchar(36) NOT NULL,
  `VALUE` longtext DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`REQUIRED_ACTION_ID`,`NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REQUIRED_ACTION_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REQUIRED_ACTION_CONFIG` WRITE;
/*!40000 ALTER TABLE `REQUIRED_ACTION_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `REQUIRED_ACTION_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `REQUIRED_ACTION_PROVIDER`
--

DROP TABLE IF EXISTS `REQUIRED_ACTION_PROVIDER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REQUIRED_ACTION_PROVIDER` (
  `ID` varchar(36) NOT NULL,
  `ALIAS` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `DEFAULT_ACTION` tinyint(4) NOT NULL DEFAULT 0,
  `PROVIDER_ID` varchar(255) DEFAULT NULL,
  `PRIORITY` int(11) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_REQ_ACT_PROV_REALM` (`REALM_ID`),
  CONSTRAINT `FK_REQ_ACT_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REQUIRED_ACTION_PROVIDER`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REQUIRED_ACTION_PROVIDER` WRITE;
/*!40000 ALTER TABLE `REQUIRED_ACTION_PROVIDER` DISABLE KEYS */;
INSERT INTO `REQUIRED_ACTION_PROVIDER` VALUES
('01442f4b-ab67-4d7e-88d0-59d7f52de2fc','TERMS_AND_CONDITIONS','Terms and Conditions','f19d587e-ba53-45af-92bf-c2a1c30cec20',0,0,'TERMS_AND_CONDITIONS',20),
('0da28f33-6130-45c2-8c24-45319c96f170','CONFIGURE_TOTP','Configure OTP','f19d587e-ba53-45af-92bf-c2a1c30cec20',1,0,'CONFIGURE_TOTP',10),
('14e59ba6-a5f6-4562-b7bc-5a4590039f58','update_user_locale','Update User Locale','f19d587e-ba53-45af-92bf-c2a1c30cec20',1,0,'update_user_locale',1000),
('175e1f43-d7a3-450d-8628-83500326dae3','UPDATE_PASSWORD','Update Password','f19d587e-ba53-45af-92bf-c2a1c30cec20',1,0,'UPDATE_PASSWORD',30),
('4a53bcf7-6870-4485-b7ca-79b1fd95f150','delete_credential','Delete Credential','f19d587e-ba53-45af-92bf-c2a1c30cec20',1,0,'delete_credential',100),
('5396bd2f-c42a-4462-af75-1f97eb5becd3','webauthn-register-passwordless','Webauthn Register Passwordless','f19d587e-ba53-45af-92bf-c2a1c30cec20',1,0,'webauthn-register-passwordless',80),
('ab7c6e2d-d3c5-46b2-a978-57cb5d0e4276','VERIFY_PROFILE','Verify Profile','f19d587e-ba53-45af-92bf-c2a1c30cec20',1,0,'VERIFY_PROFILE',90),
('b957250e-d4ea-4079-b0ab-6b96a07852ce','UPDATE_PROFILE','Update Profile','f19d587e-ba53-45af-92bf-c2a1c30cec20',1,0,'UPDATE_PROFILE',40),
('baadc35d-a9d3-43a9-bef5-611950605a9a','VERIFY_EMAIL','Verify Email','f19d587e-ba53-45af-92bf-c2a1c30cec20',1,0,'VERIFY_EMAIL',50),
('bc532e39-9f0d-4e90-b0ba-1fdeedaf0ffd','webauthn-register','Webauthn Register','f19d587e-ba53-45af-92bf-c2a1c30cec20',1,0,'webauthn-register',70),
('f088beff-61ca-46a9-bbf2-ed8fa8389f6c','delete_account','Delete Account','f19d587e-ba53-45af-92bf-c2a1c30cec20',0,0,'delete_account',60);
/*!40000 ALTER TABLE `REQUIRED_ACTION_PROVIDER` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `RESOURCE_ATTRIBUTE`
--

DROP TABLE IF EXISTS `RESOURCE_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_ATTRIBUTE` (
  `ID` varchar(36) NOT NULL DEFAULT 'sybase-needs-something-here',
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `RESOURCE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ID`),
  KEY `FK_5HRM2VLF9QL5FU022KQEPOVBR` (`RESOURCE_ID`),
  CONSTRAINT `FK_5HRM2VLF9QL5FU022KQEPOVBR` FOREIGN KEY (`RESOURCE_ID`) REFERENCES `RESOURCE_SERVER_RESOURCE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_ATTRIBUTE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `RESOURCE_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `RESOURCE_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `RESOURCE_POLICY`
--

DROP TABLE IF EXISTS `RESOURCE_POLICY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_POLICY` (
  `RESOURCE_ID` varchar(36) NOT NULL,
  `POLICY_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`RESOURCE_ID`,`POLICY_ID`),
  KEY `IDX_RES_POLICY_POLICY` (`POLICY_ID`),
  CONSTRAINT `FK_FRSRPOS53XCX4WNKOG82SSRFY` FOREIGN KEY (`RESOURCE_ID`) REFERENCES `RESOURCE_SERVER_RESOURCE` (`ID`),
  CONSTRAINT `FK_FRSRPP213XCX4WNKOG82SSRFY` FOREIGN KEY (`POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_POLICY`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `RESOURCE_POLICY` WRITE;
/*!40000 ALTER TABLE `RESOURCE_POLICY` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_POLICY` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `RESOURCE_SCOPE`
--

DROP TABLE IF EXISTS `RESOURCE_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SCOPE` (
  `RESOURCE_ID` varchar(36) NOT NULL,
  `SCOPE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`RESOURCE_ID`,`SCOPE_ID`),
  KEY `IDX_RES_SCOPE_SCOPE` (`SCOPE_ID`),
  CONSTRAINT `FK_FRSRPOS13XCX4WNKOG82SSRFY` FOREIGN KEY (`RESOURCE_ID`) REFERENCES `RESOURCE_SERVER_RESOURCE` (`ID`),
  CONSTRAINT `FK_FRSRPS213XCX4WNKOG82SSRFY` FOREIGN KEY (`SCOPE_ID`) REFERENCES `RESOURCE_SERVER_SCOPE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SCOPE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `RESOURCE_SCOPE` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SCOPE` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `RESOURCE_SERVER`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SERVER` (
  `ID` varchar(36) NOT NULL,
  `ALLOW_RS_REMOTE_MGMT` tinyint(4) NOT NULL DEFAULT 0,
  `POLICY_ENFORCE_MODE` tinyint(4) DEFAULT NULL,
  `DECISION_STRATEGY` tinyint(4) NOT NULL DEFAULT 1,
  PRIMARY KEY (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `RESOURCE_SERVER` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `RESOURCE_SERVER_PERM_TICKET`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER_PERM_TICKET`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SERVER_PERM_TICKET` (
  `ID` varchar(36) NOT NULL,
  `OWNER` varchar(255) DEFAULT NULL,
  `REQUESTER` varchar(255) DEFAULT NULL,
  `CREATED_TIMESTAMP` bigint(20) NOT NULL,
  `GRANTED_TIMESTAMP` bigint(20) DEFAULT NULL,
  `RESOURCE_ID` varchar(36) NOT NULL,
  `SCOPE_ID` varchar(36) DEFAULT NULL,
  `RESOURCE_SERVER_ID` varchar(36) NOT NULL,
  `POLICY_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_FRSR6T700S9V50BU18WS5PMT` (`OWNER`,`REQUESTER`,`RESOURCE_SERVER_ID`,`RESOURCE_ID`,`SCOPE_ID`),
  KEY `FK_FRSRHO213XCX4WNKOG82SSPMT` (`RESOURCE_SERVER_ID`),
  KEY `FK_FRSRHO213XCX4WNKOG83SSPMT` (`RESOURCE_ID`),
  KEY `FK_FRSRHO213XCX4WNKOG84SSPMT` (`SCOPE_ID`),
  KEY `FK_FRSRPO2128CX4WNKOG82SSRFY` (`POLICY_ID`),
  CONSTRAINT `FK_FRSRHO213XCX4WNKOG82SSPMT` FOREIGN KEY (`RESOURCE_SERVER_ID`) REFERENCES `RESOURCE_SERVER` (`ID`),
  CONSTRAINT `FK_FRSRHO213XCX4WNKOG83SSPMT` FOREIGN KEY (`RESOURCE_ID`) REFERENCES `RESOURCE_SERVER_RESOURCE` (`ID`),
  CONSTRAINT `FK_FRSRHO213XCX4WNKOG84SSPMT` FOREIGN KEY (`SCOPE_ID`) REFERENCES `RESOURCE_SERVER_SCOPE` (`ID`),
  CONSTRAINT `FK_FRSRPO2128CX4WNKOG82SSRFY` FOREIGN KEY (`POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER_PERM_TICKET`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `RESOURCE_SERVER_PERM_TICKET` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER_PERM_TICKET` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER_PERM_TICKET` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `RESOURCE_SERVER_POLICY`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER_POLICY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SERVER_POLICY` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `TYPE` varchar(255) NOT NULL,
  `DECISION_STRATEGY` tinyint(4) DEFAULT NULL,
  `LOGIC` tinyint(4) DEFAULT NULL,
  `RESOURCE_SERVER_ID` varchar(36) DEFAULT NULL,
  `OWNER` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_FRSRPT700S9V50BU18WS5HA6` (`NAME`,`RESOURCE_SERVER_ID`),
  KEY `IDX_RES_SERV_POL_RES_SERV` (`RESOURCE_SERVER_ID`),
  CONSTRAINT `FK_FRSRPO213XCX4WNKOG82SSRFY` FOREIGN KEY (`RESOURCE_SERVER_ID`) REFERENCES `RESOURCE_SERVER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER_POLICY`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `RESOURCE_SERVER_POLICY` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER_POLICY` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER_POLICY` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `RESOURCE_SERVER_RESOURCE`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER_RESOURCE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SERVER_RESOURCE` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `TYPE` varchar(255) DEFAULT NULL,
  `ICON_URI` varchar(255) DEFAULT NULL,
  `OWNER` varchar(255) DEFAULT NULL,
  `RESOURCE_SERVER_ID` varchar(36) DEFAULT NULL,
  `OWNER_MANAGED_ACCESS` tinyint(4) NOT NULL DEFAULT 0,
  `DISPLAY_NAME` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_FRSR6T700S9V50BU18WS5HA6` (`NAME`,`OWNER`,`RESOURCE_SERVER_ID`),
  KEY `IDX_RES_SRV_RES_RES_SRV` (`RESOURCE_SERVER_ID`),
  CONSTRAINT `FK_FRSRHO213XCX4WNKOG82SSRFY` FOREIGN KEY (`RESOURCE_SERVER_ID`) REFERENCES `RESOURCE_SERVER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER_RESOURCE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `RESOURCE_SERVER_RESOURCE` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER_RESOURCE` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER_RESOURCE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `RESOURCE_SERVER_SCOPE`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SERVER_SCOPE` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `ICON_URI` varchar(255) DEFAULT NULL,
  `RESOURCE_SERVER_ID` varchar(36) DEFAULT NULL,
  `DISPLAY_NAME` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_FRSRST700S9V50BU18WS5HA6` (`NAME`,`RESOURCE_SERVER_ID`),
  KEY `IDX_RES_SRV_SCOPE_RES_SRV` (`RESOURCE_SERVER_ID`),
  CONSTRAINT `FK_FRSRSO213XCX4WNKOG82SSRFY` FOREIGN KEY (`RESOURCE_SERVER_ID`) REFERENCES `RESOURCE_SERVER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER_SCOPE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `RESOURCE_SERVER_SCOPE` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER_SCOPE` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `RESOURCE_URIS`
--

DROP TABLE IF EXISTS `RESOURCE_URIS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_URIS` (
  `RESOURCE_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`RESOURCE_ID`,`VALUE`),
  CONSTRAINT `FK_RESOURCE_SERVER_URIS` FOREIGN KEY (`RESOURCE_ID`) REFERENCES `RESOURCE_SERVER_RESOURCE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_URIS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `RESOURCE_URIS` WRITE;
/*!40000 ALTER TABLE `RESOURCE_URIS` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_URIS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `ROLE_ATTRIBUTE`
--

DROP TABLE IF EXISTS `ROLE_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `ROLE_ATTRIBUTE` (
  `ID` varchar(36) NOT NULL,
  `ROLE_ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_ROLE_ATTRIBUTE` (`ROLE_ID`),
  CONSTRAINT `FK_ROLE_ATTRIBUTE_ID` FOREIGN KEY (`ROLE_ID`) REFERENCES `KEYCLOAK_ROLE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ROLE_ATTRIBUTE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `ROLE_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `ROLE_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `ROLE_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `SCOPE_MAPPING`
--

DROP TABLE IF EXISTS `SCOPE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `SCOPE_MAPPING` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `ROLE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`ROLE_ID`),
  KEY `IDX_SCOPE_MAPPING_ROLE` (`ROLE_ID`),
  CONSTRAINT `FK_OUSE064PLMLR732LXJCN1Q5F1` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `SCOPE_MAPPING`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `SCOPE_MAPPING` WRITE;
/*!40000 ALTER TABLE `SCOPE_MAPPING` DISABLE KEYS */;
INSERT INTO `SCOPE_MAPPING` VALUES
('68352df4-0601-4d28-b95f-444ac60e1a00','c18e809a-ead9-4a56-877a-f862715b3af7'),
('68352df4-0601-4d28-b95f-444ac60e1a00','f1fc8c69-a959-4c9b-8871-125217ab0b57');
/*!40000 ALTER TABLE `SCOPE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `SCOPE_POLICY`
--

DROP TABLE IF EXISTS `SCOPE_POLICY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `SCOPE_POLICY` (
  `SCOPE_ID` varchar(36) NOT NULL,
  `POLICY_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`SCOPE_ID`,`POLICY_ID`),
  KEY `IDX_SCOPE_POLICY_POLICY` (`POLICY_ID`),
  CONSTRAINT `FK_FRSRASP13XCX4WNKOG82SSRFY` FOREIGN KEY (`POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`),
  CONSTRAINT `FK_FRSRPASS3XCX4WNKOG82SSRFY` FOREIGN KEY (`SCOPE_ID`) REFERENCES `RESOURCE_SERVER_SCOPE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `SCOPE_POLICY`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `SCOPE_POLICY` WRITE;
/*!40000 ALTER TABLE `SCOPE_POLICY` DISABLE KEYS */;
/*!40000 ALTER TABLE `SCOPE_POLICY` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USERNAME_LOGIN_FAILURE`
--

DROP TABLE IF EXISTS `USERNAME_LOGIN_FAILURE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USERNAME_LOGIN_FAILURE` (
  `REALM_ID` varchar(36) NOT NULL,
  `USERNAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci NOT NULL,
  `FAILED_LOGIN_NOT_BEFORE` int(11) DEFAULT NULL,
  `LAST_FAILURE` bigint(20) DEFAULT NULL,
  `LAST_IP_FAILURE` varchar(255) DEFAULT NULL,
  `NUM_FAILURES` int(11) DEFAULT NULL,
  PRIMARY KEY (`REALM_ID`,`USERNAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USERNAME_LOGIN_FAILURE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USERNAME_LOGIN_FAILURE` WRITE;
/*!40000 ALTER TABLE `USERNAME_LOGIN_FAILURE` DISABLE KEYS */;
/*!40000 ALTER TABLE `USERNAME_LOGIN_FAILURE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_ATTRIBUTE`
--

DROP TABLE IF EXISTS `USER_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_ATTRIBUTE` (
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `USER_ID` varchar(36) NOT NULL,
  `ID` varchar(36) NOT NULL DEFAULT 'sybase-needs-something-here',
  `LONG_VALUE_HASH` binary(64) DEFAULT NULL,
  `LONG_VALUE_HASH_LOWER_CASE` binary(64) DEFAULT NULL,
  `LONG_VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_USER_ATTRIBUTE` (`USER_ID`),
  KEY `IDX_USER_ATTRIBUTE_NAME` (`NAME`,`VALUE`),
  KEY `USER_ATTR_LONG_VALUES` (`LONG_VALUE_HASH`,`NAME`),
  KEY `USER_ATTR_LONG_VALUES_LOWER_CASE` (`LONG_VALUE_HASH_LOWER_CASE`,`NAME`),
  CONSTRAINT `FK_5HRM2VLF9QL5FU043KQEPOVBR` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_ATTRIBUTE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `USER_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_CONSENT`
--

DROP TABLE IF EXISTS `USER_CONSENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_CONSENT` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `USER_ID` varchar(36) NOT NULL,
  `CREATED_DATE` bigint(20) DEFAULT NULL,
  `LAST_UPDATED_DATE` bigint(20) DEFAULT NULL,
  `CLIENT_STORAGE_PROVIDER` varchar(36) DEFAULT NULL,
  `EXTERNAL_CLIENT_ID` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_JKUWUVD56ONTGSUHOGM8UEWRT` (`CLIENT_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`USER_ID`),
  KEY `IDX_USER_CONSENT` (`USER_ID`),
  CONSTRAINT `FK_GRNTCSNT_USER` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_CONSENT`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_CONSENT` WRITE;
/*!40000 ALTER TABLE `USER_CONSENT` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_CONSENT` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_CONSENT_CLIENT_SCOPE`
--

DROP TABLE IF EXISTS `USER_CONSENT_CLIENT_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_CONSENT_CLIENT_SCOPE` (
  `USER_CONSENT_ID` varchar(36) NOT NULL,
  `SCOPE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`USER_CONSENT_ID`,`SCOPE_ID`),
  KEY `IDX_USCONSENT_CLSCOPE` (`USER_CONSENT_ID`),
  CONSTRAINT `FK_GRNTCSNT_CLSC_USC` FOREIGN KEY (`USER_CONSENT_ID`) REFERENCES `USER_CONSENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_CONSENT_CLIENT_SCOPE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_CONSENT_CLIENT_SCOPE` WRITE;
/*!40000 ALTER TABLE `USER_CONSENT_CLIENT_SCOPE` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_CONSENT_CLIENT_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_ENTITY`
--

DROP TABLE IF EXISTS `USER_ENTITY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_ENTITY` (
  `ID` varchar(36) NOT NULL,
  `EMAIL` varchar(255) DEFAULT NULL,
  `EMAIL_CONSTRAINT` varchar(255) DEFAULT NULL,
  `EMAIL_VERIFIED` tinyint(4) NOT NULL DEFAULT 0,
  `ENABLED` tinyint(4) NOT NULL DEFAULT 0,
  `FEDERATION_LINK` varchar(255) DEFAULT NULL,
  `FIRST_NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `LAST_NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `USERNAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `CREATED_TIMESTAMP` bigint(20) DEFAULT NULL,
  `SERVICE_ACCOUNT_CLIENT_LINK` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int(11) NOT NULL DEFAULT 0,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_DYKN684SL8UP1CRFEI6ECKHD7` (`REALM_ID`,`EMAIL_CONSTRAINT`),
  UNIQUE KEY `UK_RU8TT6T700S9V50BU18WS5HA6` (`REALM_ID`,`USERNAME`),
  KEY `IDX_USER_EMAIL` (`EMAIL`),
  KEY `IDX_USER_SERVICE_ACCOUNT` (`REALM_ID`,`SERVICE_ACCOUNT_CLIENT_LINK`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_ENTITY`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_ENTITY` WRITE;
/*!40000 ALTER TABLE `USER_ENTITY` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_ENTITY` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_FEDERATION_CONFIG`
--

DROP TABLE IF EXISTS `USER_FEDERATION_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_FEDERATION_CONFIG` (
  `USER_FEDERATION_PROVIDER_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`USER_FEDERATION_PROVIDER_ID`,`NAME`),
  CONSTRAINT `FK_T13HPU1J94R2EBPEKR39X5EU5` FOREIGN KEY (`USER_FEDERATION_PROVIDER_ID`) REFERENCES `USER_FEDERATION_PROVIDER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_FEDERATION_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_FEDERATION_CONFIG` WRITE;
/*!40000 ALTER TABLE `USER_FEDERATION_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_FEDERATION_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_FEDERATION_MAPPER`
--

DROP TABLE IF EXISTS `USER_FEDERATION_MAPPER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_FEDERATION_MAPPER` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `FEDERATION_PROVIDER_ID` varchar(36) NOT NULL,
  `FEDERATION_MAPPER_TYPE` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_USR_FED_MAP_FED_PRV` (`FEDERATION_PROVIDER_ID`),
  KEY `IDX_USR_FED_MAP_REALM` (`REALM_ID`),
  CONSTRAINT `FK_FEDMAPPERPM_FEDPRV` FOREIGN KEY (`FEDERATION_PROVIDER_ID`) REFERENCES `USER_FEDERATION_PROVIDER` (`ID`),
  CONSTRAINT `FK_FEDMAPPERPM_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_FEDERATION_MAPPER`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_FEDERATION_MAPPER` WRITE;
/*!40000 ALTER TABLE `USER_FEDERATION_MAPPER` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_FEDERATION_MAPPER` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_FEDERATION_MAPPER_CONFIG`
--

DROP TABLE IF EXISTS `USER_FEDERATION_MAPPER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_FEDERATION_MAPPER_CONFIG` (
  `USER_FEDERATION_MAPPER_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`USER_FEDERATION_MAPPER_ID`,`NAME`),
  CONSTRAINT `FK_FEDMAPPER_CFG` FOREIGN KEY (`USER_FEDERATION_MAPPER_ID`) REFERENCES `USER_FEDERATION_MAPPER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_FEDERATION_MAPPER_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_FEDERATION_MAPPER_CONFIG` WRITE;
/*!40000 ALTER TABLE `USER_FEDERATION_MAPPER_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_FEDERATION_MAPPER_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_FEDERATION_PROVIDER`
--

DROP TABLE IF EXISTS `USER_FEDERATION_PROVIDER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_FEDERATION_PROVIDER` (
  `ID` varchar(36) NOT NULL,
  `CHANGED_SYNC_PERIOD` int(11) DEFAULT NULL,
  `DISPLAY_NAME` varchar(255) DEFAULT NULL,
  `FULL_SYNC_PERIOD` int(11) DEFAULT NULL,
  `LAST_SYNC` int(11) DEFAULT NULL,
  `PRIORITY` int(11) DEFAULT NULL,
  `PROVIDER_NAME` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_USR_FED_PRV_REALM` (`REALM_ID`),
  CONSTRAINT `FK_1FJ32F6PTOLW2QY60CD8N01E8` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_FEDERATION_PROVIDER`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_FEDERATION_PROVIDER` WRITE;
/*!40000 ALTER TABLE `USER_FEDERATION_PROVIDER` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_FEDERATION_PROVIDER` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_GROUP_MEMBERSHIP`
--

DROP TABLE IF EXISTS `USER_GROUP_MEMBERSHIP`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_GROUP_MEMBERSHIP` (
  `GROUP_ID` varchar(36) NOT NULL,
  `USER_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`GROUP_ID`,`USER_ID`),
  KEY `IDX_USER_GROUP_MAPPING` (`USER_ID`),
  CONSTRAINT `FK_USER_GROUP_USER` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_GROUP_MEMBERSHIP`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_GROUP_MEMBERSHIP` WRITE;
/*!40000 ALTER TABLE `USER_GROUP_MEMBERSHIP` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_GROUP_MEMBERSHIP` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_REQUIRED_ACTION`
--

DROP TABLE IF EXISTS `USER_REQUIRED_ACTION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_REQUIRED_ACTION` (
  `USER_ID` varchar(36) NOT NULL,
  `REQUIRED_ACTION` varchar(255) NOT NULL DEFAULT ' ',
  PRIMARY KEY (`REQUIRED_ACTION`,`USER_ID`),
  KEY `IDX_USER_REQACTIONS` (`USER_ID`),
  CONSTRAINT `FK_6QJ3W1JW9CVAFHE19BWSIUVMD` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_REQUIRED_ACTION`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_REQUIRED_ACTION` WRITE;
/*!40000 ALTER TABLE `USER_REQUIRED_ACTION` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_REQUIRED_ACTION` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_ROLE_MAPPING`
--

DROP TABLE IF EXISTS `USER_ROLE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_ROLE_MAPPING` (
  `ROLE_ID` varchar(255) NOT NULL,
  `USER_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ROLE_ID`,`USER_ID`),
  KEY `IDX_USER_ROLE_MAPPING` (`USER_ID`),
  CONSTRAINT `FK_C4FQV34P1MBYLLOXANG7B1Q3L` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_ROLE_MAPPING`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_ROLE_MAPPING` WRITE;
/*!40000 ALTER TABLE `USER_ROLE_MAPPING` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_ROLE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_SESSION`
--

DROP TABLE IF EXISTS `USER_SESSION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_SESSION` (
  `ID` varchar(36) NOT NULL,
  `AUTH_METHOD` varchar(255) DEFAULT NULL,
  `IP_ADDRESS` varchar(255) DEFAULT NULL,
  `LAST_SESSION_REFRESH` int(11) DEFAULT NULL,
  `LOGIN_USERNAME` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `REMEMBER_ME` tinyint(4) NOT NULL DEFAULT 0,
  `STARTED` int(11) DEFAULT NULL,
  `USER_ID` varchar(255) DEFAULT NULL,
  `USER_SESSION_STATE` int(11) DEFAULT NULL,
  `BROKER_SESSION_ID` varchar(255) DEFAULT NULL,
  `BROKER_USER_ID` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_SESSION`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_SESSION` WRITE;
/*!40000 ALTER TABLE `USER_SESSION` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_SESSION` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `USER_SESSION_NOTE`
--

DROP TABLE IF EXISTS `USER_SESSION_NOTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_SESSION_NOTE` (
  `USER_SESSION` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` text DEFAULT NULL,
  PRIMARY KEY (`USER_SESSION`,`NAME`),
  CONSTRAINT `FK5EDFB00FF51D3472` FOREIGN KEY (`USER_SESSION`) REFERENCES `USER_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_SESSION_NOTE`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `USER_SESSION_NOTE` WRITE;
/*!40000 ALTER TABLE `USER_SESSION_NOTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_SESSION_NOTE` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `WEB_ORIGINS`
--

DROP TABLE IF EXISTS `WEB_ORIGINS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `WEB_ORIGINS` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`VALUE`),
  KEY `IDX_WEB_ORIG_CLIENT` (`CLIENT_ID`),
  CONSTRAINT `FK_LOJPHO213XCX4WNKOG82SSRFY` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `WEB_ORIGINS`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `WEB_ORIGINS` WRITE;
/*!40000 ALTER TABLE `WEB_ORIGINS` DISABLE KEYS */;
INSERT INTO `WEB_ORIGINS` VALUES
('a4c115a2-5ba4-4a9a-8cfa-b8235769c9aa','+');
/*!40000 ALTER TABLE `WEB_ORIGINS` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*M!100616 SET NOTE_VERBOSITY=@OLD_NOTE_VERBOSITY */;

-- Dump completed on 2026-11-20  5:22:26
