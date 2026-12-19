-- MySQL dump 10.13  Distrib 8.4.13, for Linux (aarch64)
--
-- Host: 127.0.0.1    Database: kc
-- ------------------------------------------------------
-- Server version	8.4.13

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

--
-- Table structure for table `ADMIN_EVENT_ENTITY`
--

DROP TABLE IF EXISTS `ADMIN_EVENT_ENTITY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `ADMIN_EVENT_ENTITY` (
  `ID` varchar(36) NOT NULL,
  `ADMIN_EVENT_TIME` bigint DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `OPERATION_TYPE` varchar(255) DEFAULT NULL,
  `AUTH_REALM_ID` varchar(255) DEFAULT NULL,
  `AUTH_CLIENT_ID` varchar(255) DEFAULT NULL,
  `AUTH_USER_ID` varchar(255) DEFAULT NULL,
  `IP_ADDRESS` varchar(255) DEFAULT NULL,
  `RESOURCE_PATH` text,
  `REPRESENTATION` text,
  `ERROR` varchar(255) DEFAULT NULL,
  `RESOURCE_TYPE` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_ADMIN_EVENT_TIME` (`REALM_ID`,`ADMIN_EVENT_TIME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ADMIN_EVENT_ENTITY`
--

LOCK TABLES `ADMIN_EVENT_ENTITY` WRITE;
/*!40000 ALTER TABLE `ADMIN_EVENT_ENTITY` DISABLE KEYS */;
/*!40000 ALTER TABLE `ADMIN_EVENT_ENTITY` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `ASSOCIATED_POLICY`
--

DROP TABLE IF EXISTS `ASSOCIATED_POLICY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `ASSOCIATED_POLICY` (
  `POLICY_ID` varchar(36) NOT NULL,
  `ASSOCIATED_POLICY_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`POLICY_ID`,`ASSOCIATED_POLICY_ID`),
  KEY `IDX_ASSOC_POL_ASSOC_POL_ID` (`ASSOCIATED_POLICY_ID`),
  CONSTRAINT `FK_FRSR5S213XCX4WNKOG82SSRFY` FOREIGN KEY (`ASSOCIATED_POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`),
  CONSTRAINT `FK_FRSRPAS14XCX4WNKOG82SSRFY` FOREIGN KEY (`POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ASSOCIATED_POLICY`
--

LOCK TABLES `ASSOCIATED_POLICY` WRITE;
/*!40000 ALTER TABLE `ASSOCIATED_POLICY` DISABLE KEYS */;
/*!40000 ALTER TABLE `ASSOCIATED_POLICY` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `AUTHENTICATION_EXECUTION`
--

DROP TABLE IF EXISTS `AUTHENTICATION_EXECUTION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `AUTHENTICATION_EXECUTION` (
  `ID` varchar(36) NOT NULL,
  `ALIAS` varchar(255) DEFAULT NULL,
  `AUTHENTICATOR` varchar(36) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `FLOW_ID` varchar(36) DEFAULT NULL,
  `REQUIREMENT` int DEFAULT NULL,
  `PRIORITY` int DEFAULT NULL,
  `AUTHENTICATOR_FLOW` tinyint NOT NULL DEFAULT '0',
  `AUTH_FLOW_ID` varchar(36) DEFAULT NULL,
  `AUTH_CONFIG` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_AUTH_EXEC_REALM_FLOW` (`REALM_ID`,`FLOW_ID`),
  KEY `IDX_AUTH_EXEC_FLOW` (`FLOW_ID`),
  CONSTRAINT `FK_AUTH_EXEC_FLOW` FOREIGN KEY (`FLOW_ID`) REFERENCES `AUTHENTICATION_FLOW` (`ID`),
  CONSTRAINT `FK_AUTH_EXEC_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `AUTHENTICATION_EXECUTION`
--

LOCK TABLES `AUTHENTICATION_EXECUTION` WRITE;
/*!40000 ALTER TABLE `AUTHENTICATION_EXECUTION` DISABLE KEYS */;
INSERT INTO `AUTHENTICATION_EXECUTION` VALUES ('05ce1547-598d-4826-b1f6-02e4d60faaae',NULL,NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','a08c52d0-31e7-46a4-ac37-fe9c7ac8b358',2,20,1,'47d5791b-e467-4010-a24d-4c3f6605a6f6',NULL),('09f1583b-af62-44c1-9a94-2fbd30182d1a',NULL,NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','09209a7e-2942-448a-acb8-964dfed596f3',2,20,1,'e5a810c3-8965-47e2-aec4-c8145449f0eb',NULL),('14ef4909-a167-4d34-9d58-916bc8dae6ce',NULL,NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','ab1948e3-8add-4858-8311-ee47f37c9ec7',2,30,1,'5574e65e-aee9-46a0-a6e5-110aa8e8971f',NULL),('14f24920-c08e-4017-bad9-011dbd5a60ed',NULL,NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','5574e65e-aee9-46a0-a6e5-110aa8e8971f',1,20,1,'34b6f682-b78f-49bc-9031-13ec7ff1cc29',NULL),('1972f2fa-2978-4472-bab4-e92d7fe08b7a',NULL,'registration-recaptcha-action','619e83b1-225f-4422-ae18-1418fa9deba3','89f96050-4b53-4bc9-a171-d56288d03a8d',3,60,0,NULL,NULL),('23eaaa46-b1be-4898-8911-773f9e5b4b16',NULL,'idp-confirm-link','619e83b1-225f-4422-ae18-1418fa9deba3','e5a810c3-8965-47e2-aec4-c8145449f0eb',0,10,0,NULL,NULL),('249669fe-149b-46f8-8f84-8fa3a8f0e376',NULL,'idp-username-password-form','619e83b1-225f-4422-ae18-1418fa9deba3','47d5791b-e467-4010-a24d-4c3f6605a6f6',0,10,0,NULL,NULL),('30a0a553-3c98-4cc3-94b2-84cc332e6210',NULL,'direct-grant-validate-otp','619e83b1-225f-4422-ae18-1418fa9deba3','71a0562b-b2e5-4ead-bad3-5b1f2a406f49',0,20,0,NULL,NULL),('3228df67-2f12-4d4c-b97f-83647d6172d1',NULL,'http-basic-authenticator','619e83b1-225f-4422-ae18-1418fa9deba3','5330c646-ff42-41fa-a762-0aad9a93abb3',0,10,0,NULL,NULL),('3421f4e8-db04-4969-855d-9df382699a4a',NULL,'direct-grant-validate-username','619e83b1-225f-4422-ae18-1418fa9deba3','1aa88843-5fa7-40e9-90c1-40a9751f95fc',0,10,0,NULL,NULL),('3918b8cf-c2ff-4ef5-84b4-34b236f51965',NULL,'docker-http-basic-authenticator','619e83b1-225f-4422-ae18-1418fa9deba3','cfe90eac-0988-4fd0-87ff-5d50a5f0c98d',0,10,0,NULL,NULL),('3b5fa904-3b95-41bf-a6b2-e595e5866723',NULL,'auth-otp-form','619e83b1-225f-4422-ae18-1418fa9deba3','64aa871a-82ec-4b6d-9faa-42ba4890d06f',0,20,0,NULL,NULL),('3d83c1e6-3a4d-4c98-bfee-86239b5aecbe',NULL,'conditional-user-configured','619e83b1-225f-4422-ae18-1418fa9deba3','34b6f682-b78f-49bc-9031-13ec7ff1cc29',0,10,0,NULL,NULL),('3f659382-1aa7-408a-af47-7c42c893e778',NULL,'registration-page-form','619e83b1-225f-4422-ae18-1418fa9deba3','48c77dd6-5ace-4e8a-8474-1f14c68fb8a8',0,10,1,'89f96050-4b53-4bc9-a171-d56288d03a8d',NULL),('4369375e-388a-4410-99ea-15b3852858f3',NULL,NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','47d5791b-e467-4010-a24d-4c3f6605a6f6',1,20,1,'64aa871a-82ec-4b6d-9faa-42ba4890d06f',NULL),('485822e6-44c1-4c82-ad87-6590b1cd725b',NULL,'conditional-user-configured','619e83b1-225f-4422-ae18-1418fa9deba3','64aa871a-82ec-4b6d-9faa-42ba4890d06f',0,10,0,NULL,NULL),('48f4ae61-4d95-4f42-8f8d-d46054e5a708',NULL,'conditional-user-configured','619e83b1-225f-4422-ae18-1418fa9deba3','71a0562b-b2e5-4ead-bad3-5b1f2a406f49',0,10,0,NULL,NULL),('4e61cd84-68d4-43f8-98dd-b25da7684f73',NULL,'reset-otp','619e83b1-225f-4422-ae18-1418fa9deba3','bfbcaa1e-8ec9-4de9-95ee-9c16f1cf27d8',0,20,0,NULL,NULL),('5682eec1-195e-4e97-8c0f-f389919f7dfd',NULL,'direct-grant-validate-password','619e83b1-225f-4422-ae18-1418fa9deba3','1aa88843-5fa7-40e9-90c1-40a9751f95fc',0,20,0,NULL,NULL),('5ebc6eb8-873d-4bcd-aadb-41b825e6a69b',NULL,'reset-credentials-choose-user','619e83b1-225f-4422-ae18-1418fa9deba3','6ed0fcc5-8f44-4a1d-8e9a-ec848e2f40dc',0,10,0,NULL,NULL),('63dc5eca-378c-4465-b83f-e9eaac5bc120',NULL,NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','1aa88843-5fa7-40e9-90c1-40a9751f95fc',1,30,1,'71a0562b-b2e5-4ead-bad3-5b1f2a406f49',NULL),('694e54b0-c401-422c-80d2-7ca4a9b9ffd1',NULL,'identity-provider-redirector','619e83b1-225f-4422-ae18-1418fa9deba3','ab1948e3-8add-4858-8311-ee47f37c9ec7',2,25,0,NULL,NULL),('69606396-7159-40e1-a036-e2a9abb5e738',NULL,NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','e5a810c3-8965-47e2-aec4-c8145449f0eb',0,20,1,'a08c52d0-31e7-46a4-ac37-fe9c7ac8b358',NULL),('7359670c-0ebb-433a-b137-1e9162709fd8',NULL,NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','6ed0fcc5-8f44-4a1d-8e9a-ec848e2f40dc',1,40,1,'bfbcaa1e-8ec9-4de9-95ee-9c16f1cf27d8',NULL),('7cc69e11-014f-4b96-b3bd-9dcec78dfe21',NULL,'auth-spnego','619e83b1-225f-4422-ae18-1418fa9deba3','ab1948e3-8add-4858-8311-ee47f37c9ec7',3,20,0,NULL,NULL),('80c50eeb-77f2-4255-8476-0235d75f25d3',NULL,'registration-user-creation','619e83b1-225f-4422-ae18-1418fa9deba3','89f96050-4b53-4bc9-a171-d56288d03a8d',0,20,0,NULL,NULL),('8fc37068-5822-42d7-a569-1352ad16d0e2',NULL,'client-x509','619e83b1-225f-4422-ae18-1418fa9deba3','6466b8b4-6f69-4760-aed0-7f7f07723a26',2,40,0,NULL,NULL),('9561fde6-00b0-47a1-a046-98a2dbb773e2',NULL,'registration-password-action','619e83b1-225f-4422-ae18-1418fa9deba3','89f96050-4b53-4bc9-a171-d56288d03a8d',0,50,0,NULL,NULL),('9bf863c7-9718-4cf7-b222-3ab899776851',NULL,NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','621bd88e-ca59-4ec3-9559-044af2a4e20a',0,20,1,'09209a7e-2942-448a-acb8-964dfed596f3',NULL),('ace837d6-a8ec-4ff2-9cf8-96ccbe427bd3',NULL,'idp-review-profile','619e83b1-225f-4422-ae18-1418fa9deba3','621bd88e-ca59-4ec3-9559-044af2a4e20a',0,10,0,NULL,'c5f6f38d-6db0-406b-8b55-ba25c2d36c7f'),('bca62b13-f1ce-4417-847c-7910eaca510a',NULL,'auth-otp-form','619e83b1-225f-4422-ae18-1418fa9deba3','34b6f682-b78f-49bc-9031-13ec7ff1cc29',0,20,0,NULL,NULL),('bcd3d75d-43bd-4356-8d12-74cae01a1804',NULL,'conditional-user-configured','619e83b1-225f-4422-ae18-1418fa9deba3','bfbcaa1e-8ec9-4de9-95ee-9c16f1cf27d8',0,10,0,NULL,NULL),('bf3103c3-db55-4a05-94f3-792f2ade021e',NULL,'registration-terms-and-conditions','619e83b1-225f-4422-ae18-1418fa9deba3','89f96050-4b53-4bc9-a171-d56288d03a8d',3,70,0,NULL,NULL),('bf54c0f9-86e5-4c0d-9de6-adc699c82a14',NULL,'client-secret','619e83b1-225f-4422-ae18-1418fa9deba3','6466b8b4-6f69-4760-aed0-7f7f07723a26',2,10,0,NULL,NULL),('c0b03368-a411-40f9-801e-5eb8465aa680',NULL,'client-jwt','619e83b1-225f-4422-ae18-1418fa9deba3','6466b8b4-6f69-4760-aed0-7f7f07723a26',2,20,0,NULL,NULL),('c0c21c77-94b0-4cf2-9f5c-a8ff6bb661e6',NULL,'reset-credential-email','619e83b1-225f-4422-ae18-1418fa9deba3','6ed0fcc5-8f44-4a1d-8e9a-ec848e2f40dc',0,20,0,NULL,NULL),('c1c06d00-6bce-4cd3-98a2-e22da1698cc8',NULL,'auth-cookie','619e83b1-225f-4422-ae18-1418fa9deba3','ab1948e3-8add-4858-8311-ee47f37c9ec7',2,10,0,NULL,NULL),('cd0d6f8c-647c-49d6-af61-596157cb88a9',NULL,'auth-username-password-form','619e83b1-225f-4422-ae18-1418fa9deba3','5574e65e-aee9-46a0-a6e5-110aa8e8971f',0,10,0,NULL,NULL),('d67bd39c-fd8b-4880-91ae-ee8fb586e028',NULL,'client-secret-jwt','619e83b1-225f-4422-ae18-1418fa9deba3','6466b8b4-6f69-4760-aed0-7f7f07723a26',2,30,0,NULL,NULL),('e7df7a39-b001-4eef-95b6-a1b075b05bd0',NULL,'idp-email-verification','619e83b1-225f-4422-ae18-1418fa9deba3','a08c52d0-31e7-46a4-ac37-fe9c7ac8b358',2,10,0,NULL,NULL),('ee4d6e34-8b3c-44b7-b673-d5da1c944ef2',NULL,'idp-create-user-if-unique','619e83b1-225f-4422-ae18-1418fa9deba3','09209a7e-2942-448a-acb8-964dfed596f3',2,10,0,NULL,'c537cd02-f432-407a-8c6a-63f24ec3c54e'),('ef2bad8d-418c-42bc-93f6-cea6ccb606e7',NULL,'reset-password','619e83b1-225f-4422-ae18-1418fa9deba3','6ed0fcc5-8f44-4a1d-8e9a-ec848e2f40dc',0,30,0,NULL,NULL);
/*!40000 ALTER TABLE `AUTHENTICATION_EXECUTION` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `AUTHENTICATION_FLOW`
--

DROP TABLE IF EXISTS `AUTHENTICATION_FLOW`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `AUTHENTICATION_FLOW` (
  `ID` varchar(36) NOT NULL,
  `ALIAS` varchar(255) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `PROVIDER_ID` varchar(36) NOT NULL DEFAULT 'basic-flow',
  `TOP_LEVEL` tinyint NOT NULL DEFAULT '0',
  `BUILT_IN` tinyint NOT NULL DEFAULT '0',
  PRIMARY KEY (`ID`),
  KEY `IDX_AUTH_FLOW_REALM` (`REALM_ID`),
  CONSTRAINT `FK_AUTH_FLOW_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `AUTHENTICATION_FLOW`
--

LOCK TABLES `AUTHENTICATION_FLOW` WRITE;
/*!40000 ALTER TABLE `AUTHENTICATION_FLOW` DISABLE KEYS */;
INSERT INTO `AUTHENTICATION_FLOW` VALUES ('09209a7e-2942-448a-acb8-964dfed596f3','User creation or linking','Flow for the existing/non-existing user alternatives','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',0,1),('1aa88843-5fa7-40e9-90c1-40a9751f95fc','direct grant','OpenID Connect Resource Owner Grant','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',1,1),('34b6f682-b78f-49bc-9031-13ec7ff1cc29','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',0,1),('47d5791b-e467-4010-a24d-4c3f6605a6f6','Verify Existing Account by Re-authentication','Reauthentication of existing account','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',0,1),('48c77dd6-5ace-4e8a-8474-1f14c68fb8a8','registration','registration flow','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',1,1),('5330c646-ff42-41fa-a762-0aad9a93abb3','saml ecp','SAML ECP Profile Authentication Flow','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',1,1),('5574e65e-aee9-46a0-a6e5-110aa8e8971f','forms','Username, password, otp and other auth forms.','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',0,1),('621bd88e-ca59-4ec3-9559-044af2a4e20a','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',1,1),('6466b8b4-6f69-4760-aed0-7f7f07723a26','clients','Base authentication for clients','619e83b1-225f-4422-ae18-1418fa9deba3','client-flow',1,1),('64aa871a-82ec-4b6d-9faa-42ba4890d06f','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',0,1),('6ed0fcc5-8f44-4a1d-8e9a-ec848e2f40dc','reset credentials','Reset credentials for a user if they forgot their password or something','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',1,1),('71a0562b-b2e5-4ead-bad3-5b1f2a406f49','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',0,1),('89f96050-4b53-4bc9-a171-d56288d03a8d','registration form','registration form','619e83b1-225f-4422-ae18-1418fa9deba3','form-flow',0,1),('a08c52d0-31e7-46a4-ac37-fe9c7ac8b358','Account verification options','Method with which to verity the existing account','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',0,1),('ab1948e3-8add-4858-8311-ee47f37c9ec7','browser','browser based authentication','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',1,1),('bfbcaa1e-8ec9-4de9-95ee-9c16f1cf27d8','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',0,1),('cfe90eac-0988-4fd0-87ff-5d50a5f0c98d','docker auth','Used by Docker clients to authenticate against the IDP','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',1,1),('e5a810c3-8965-47e2-aec4-c8145449f0eb','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','619e83b1-225f-4422-ae18-1418fa9deba3','basic-flow',0,1);
/*!40000 ALTER TABLE `AUTHENTICATION_FLOW` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `AUTHENTICATOR_CONFIG`
--

DROP TABLE IF EXISTS `AUTHENTICATOR_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `AUTHENTICATOR_CONFIG` (
  `ID` varchar(36) NOT NULL,
  `ALIAS` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_AUTH_CONFIG_REALM` (`REALM_ID`),
  CONSTRAINT `FK_AUTH_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `AUTHENTICATOR_CONFIG`
--

LOCK TABLES `AUTHENTICATOR_CONFIG` WRITE;
/*!40000 ALTER TABLE `AUTHENTICATOR_CONFIG` DISABLE KEYS */;
INSERT INTO `AUTHENTICATOR_CONFIG` VALUES ('c537cd02-f432-407a-8c6a-63f24ec3c54e','create unique user config','619e83b1-225f-4422-ae18-1418fa9deba3'),('c5f6f38d-6db0-406b-8b55-ba25c2d36c7f','review profile config','619e83b1-225f-4422-ae18-1418fa9deba3');
/*!40000 ALTER TABLE `AUTHENTICATOR_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `AUTHENTICATOR_CONFIG_ENTRY`
--

DROP TABLE IF EXISTS `AUTHENTICATOR_CONFIG_ENTRY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `AUTHENTICATOR_CONFIG_ENTRY` (
  `AUTHENTICATOR_ID` varchar(36) NOT NULL,
  `VALUE` longtext,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`AUTHENTICATOR_ID`,`NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `AUTHENTICATOR_CONFIG_ENTRY`
--

LOCK TABLES `AUTHENTICATOR_CONFIG_ENTRY` WRITE;
/*!40000 ALTER TABLE `AUTHENTICATOR_CONFIG_ENTRY` DISABLE KEYS */;
INSERT INTO `AUTHENTICATOR_CONFIG_ENTRY` VALUES ('c537cd02-f432-407a-8c6a-63f24ec3c54e','false','require.password.update.after.registration'),('c5f6f38d-6db0-406b-8b55-ba25c2d36c7f','missing','update.profile.on.first.login');
/*!40000 ALTER TABLE `AUTHENTICATOR_CONFIG_ENTRY` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `BROKER_LINK`
--

DROP TABLE IF EXISTS `BROKER_LINK`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `BROKER_LINK` (
  `IDENTITY_PROVIDER` varchar(255) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `BROKER_USER_ID` varchar(255) DEFAULT NULL,
  `BROKER_USERNAME` varchar(255) DEFAULT NULL,
  `TOKEN` text,
  `USER_ID` varchar(255) NOT NULL,
  PRIMARY KEY (`IDENTITY_PROVIDER`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `BROKER_LINK`
--

LOCK TABLES `BROKER_LINK` WRITE;
/*!40000 ALTER TABLE `BROKER_LINK` DISABLE KEYS */;
/*!40000 ALTER TABLE `BROKER_LINK` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT`
--

DROP TABLE IF EXISTS `CLIENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT` (
  `ID` varchar(36) NOT NULL,
  `ENABLED` tinyint NOT NULL DEFAULT '0',
  `FULL_SCOPE_ALLOWED` tinyint NOT NULL DEFAULT '0',
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int DEFAULT NULL,
  `PUBLIC_CLIENT` tinyint NOT NULL DEFAULT '0',
  `SECRET` varchar(255) DEFAULT NULL,
  `BASE_URL` varchar(255) DEFAULT NULL,
  `BEARER_ONLY` tinyint NOT NULL DEFAULT '0',
  `MANAGEMENT_URL` varchar(255) DEFAULT NULL,
  `SURROGATE_AUTH_REQUIRED` tinyint NOT NULL DEFAULT '0',
  `REALM_ID` varchar(36) DEFAULT NULL,
  `PROTOCOL` varchar(255) DEFAULT NULL,
  `NODE_REREG_TIMEOUT` int DEFAULT '0',
  `FRONTCHANNEL_LOGOUT` tinyint NOT NULL DEFAULT '0',
  `CONSENT_REQUIRED` tinyint NOT NULL DEFAULT '0',
  `NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `SERVICE_ACCOUNTS_ENABLED` tinyint NOT NULL DEFAULT '0',
  `CLIENT_AUTHENTICATOR_TYPE` varchar(255) DEFAULT NULL,
  `ROOT_URL` varchar(255) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `REGISTRATION_TOKEN` varchar(255) DEFAULT NULL,
  `STANDARD_FLOW_ENABLED` tinyint NOT NULL DEFAULT '1',
  `IMPLICIT_FLOW_ENABLED` tinyint NOT NULL DEFAULT '0',
  `DIRECT_ACCESS_GRANTS_ENABLED` tinyint NOT NULL DEFAULT '0',
  `ALWAYS_DISPLAY_IN_CONSOLE` tinyint NOT NULL DEFAULT '0',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_B71CJLBENV945RB6GCON438AT` (`REALM_ID`,`CLIENT_ID`),
  KEY `IDX_CLIENT_ID` (`CLIENT_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT`
--

LOCK TABLES `CLIENT` WRITE;
/*!40000 ALTER TABLE `CLIENT` DISABLE KEYS */;
INSERT INTO `CLIENT` VALUES ('0b073c15-ad22-4341-bf18-637d33b64369',1,0,'broker',0,0,NULL,NULL,1,NULL,0,'619e83b1-225f-4422-ae18-1418fa9deba3','openid-connect',0,0,0,'${client_broker}',0,'client-secret',NULL,NULL,NULL,1,0,0,0),('0ed2be49-89e3-4474-8b62-6fd48bb489d7',1,0,'admin-cli',0,1,NULL,NULL,0,NULL,0,'619e83b1-225f-4422-ae18-1418fa9deba3','openid-connect',0,0,0,'${client_admin-cli}',0,'client-secret',NULL,NULL,NULL,0,0,1,0),('12773ecd-f4a4-4b10-8c37-ee1830e741e7',1,0,'account',0,1,NULL,'/realms/master/account/',0,NULL,0,'619e83b1-225f-4422-ae18-1418fa9deba3','openid-connect',0,0,0,'${client_account}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0',1,0,'account-console',0,1,NULL,'/realms/master/account/',0,NULL,0,'619e83b1-225f-4422-ae18-1418fa9deba3','openid-connect',0,0,0,'${client_account-console}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd',1,0,'security-admin-console',0,1,NULL,'/admin/master/console/',0,NULL,0,'619e83b1-225f-4422-ae18-1418fa9deba3','openid-connect',0,0,0,'${client_security-admin-console}',0,'client-secret','${authAdminUrl}',NULL,NULL,1,0,0,0),('ba4e278c-041a-4e32-a434-202fca2a9da8',1,0,'master-realm',0,0,NULL,NULL,1,NULL,0,'619e83b1-225f-4422-ae18-1418fa9deba3',NULL,0,0,0,'master Realm',0,'client-secret',NULL,NULL,NULL,1,0,0,0);
/*!40000 ALTER TABLE `CLIENT` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_ATTRIBUTES`
--

DROP TABLE IF EXISTS `CLIENT_ATTRIBUTES`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_ATTRIBUTES` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci,
  PRIMARY KEY (`CLIENT_ID`,`NAME`),
  KEY `IDX_CLIENT_ATT_BY_NAME_VALUE` (`NAME`,`VALUE`(255)),
  CONSTRAINT `FK3C47C64BEACCA966` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_ATTRIBUTES`
--

LOCK TABLES `CLIENT_ATTRIBUTES` WRITE;
/*!40000 ALTER TABLE `CLIENT_ATTRIBUTES` DISABLE KEYS */;
INSERT INTO `CLIENT_ATTRIBUTES` VALUES ('12773ecd-f4a4-4b10-8c37-ee1830e741e7','post.logout.redirect.uris','+'),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','pkce.code.challenge.method','S256'),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','post.logout.redirect.uris','+'),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','pkce.code.challenge.method','S256'),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','post.logout.redirect.uris','+');
/*!40000 ALTER TABLE `CLIENT_ATTRIBUTES` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_AUTH_FLOW_BINDINGS`
--

DROP TABLE IF EXISTS `CLIENT_AUTH_FLOW_BINDINGS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_AUTH_FLOW_BINDINGS` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `FLOW_ID` varchar(36) DEFAULT NULL,
  `BINDING_NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`BINDING_NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_AUTH_FLOW_BINDINGS`
--

LOCK TABLES `CLIENT_AUTH_FLOW_BINDINGS` WRITE;
/*!40000 ALTER TABLE `CLIENT_AUTH_FLOW_BINDINGS` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_AUTH_FLOW_BINDINGS` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_INITIAL_ACCESS`
--

DROP TABLE IF EXISTS `CLIENT_INITIAL_ACCESS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_INITIAL_ACCESS` (
  `ID` varchar(36) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `TIMESTAMP` int DEFAULT NULL,
  `EXPIRATION` int DEFAULT NULL,
  `COUNT` int DEFAULT NULL,
  `REMAINING_COUNT` int DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_CLIENT_INIT_ACC_REALM` (`REALM_ID`),
  CONSTRAINT `FK_CLIENT_INIT_ACC_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_INITIAL_ACCESS`
--

LOCK TABLES `CLIENT_INITIAL_ACCESS` WRITE;
/*!40000 ALTER TABLE `CLIENT_INITIAL_ACCESS` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_INITIAL_ACCESS` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_NODE_REGISTRATIONS`
--

DROP TABLE IF EXISTS `CLIENT_NODE_REGISTRATIONS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_NODE_REGISTRATIONS` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `VALUE` int DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`NAME`),
  CONSTRAINT `FK4129723BA992F594` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_NODE_REGISTRATIONS`
--

LOCK TABLES `CLIENT_NODE_REGISTRATIONS` WRITE;
/*!40000 ALTER TABLE `CLIENT_NODE_REGISTRATIONS` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_NODE_REGISTRATIONS` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_SCOPE`
--

DROP TABLE IF EXISTS `CLIENT_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SCOPE` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `PROTOCOL` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_CLI_SCOPE` (`REALM_ID`,`NAME`),
  KEY `IDX_REALM_CLSCOPE` (`REALM_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SCOPE`
--

LOCK TABLES `CLIENT_SCOPE` WRITE;
/*!40000 ALTER TABLE `CLIENT_SCOPE` DISABLE KEYS */;
INSERT INTO `CLIENT_SCOPE` VALUES ('0284ed15-146f-4353-8b59-cd6a0ba7dbf8','acr','619e83b1-225f-4422-ae18-1418fa9deba3','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),('0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9','phone','619e83b1-225f-4422-ae18-1418fa9deba3','OpenID Connect built-in scope: phone','openid-connect'),('5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8','email','619e83b1-225f-4422-ae18-1418fa9deba3','OpenID Connect built-in scope: email','openid-connect'),('726367ad-8a82-4b7b-bac9-d61a26d811a2','profile','619e83b1-225f-4422-ae18-1418fa9deba3','OpenID Connect built-in scope: profile','openid-connect'),('7d0c8f09-81b4-400d-8f13-3ab5df1efa49','microprofile-jwt','619e83b1-225f-4422-ae18-1418fa9deba3','Microprofile - JWT built-in scope','openid-connect'),('893bd245-fa8b-4d94-bbcc-144f06da804e','address','619e83b1-225f-4422-ae18-1418fa9deba3','OpenID Connect built-in scope: address','openid-connect'),('a2e8cbf7-09a6-4443-afb7-927c11f4e879','role_list','619e83b1-225f-4422-ae18-1418fa9deba3','SAML role list','saml'),('cdc0daf0-92c7-4c57-89fb-04673505772e','offline_access','619e83b1-225f-4422-ae18-1418fa9deba3','OpenID Connect built-in scope: offline_access','openid-connect'),('e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51','roles','619e83b1-225f-4422-ae18-1418fa9deba3','OpenID Connect scope for add user roles to the access token','openid-connect'),('e6019d3c-2d6d-4413-b830-eee711576623','web-origins','619e83b1-225f-4422-ae18-1418fa9deba3','OpenID Connect scope for add allowed web origins to the access token','openid-connect');
/*!40000 ALTER TABLE `CLIENT_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_SCOPE_ATTRIBUTES`
--

DROP TABLE IF EXISTS `CLIENT_SCOPE_ATTRIBUTES`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SCOPE_ATTRIBUTES` (
  `SCOPE_ID` varchar(36) NOT NULL,
  `VALUE` text,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`SCOPE_ID`,`NAME`),
  KEY `IDX_CLSCOPE_ATTRS` (`SCOPE_ID`),
  CONSTRAINT `FK_CL_SCOPE_ATTR_SCOPE` FOREIGN KEY (`SCOPE_ID`) REFERENCES `CLIENT_SCOPE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SCOPE_ATTRIBUTES`
--

LOCK TABLES `CLIENT_SCOPE_ATTRIBUTES` WRITE;
/*!40000 ALTER TABLE `CLIENT_SCOPE_ATTRIBUTES` DISABLE KEYS */;
INSERT INTO `CLIENT_SCOPE_ATTRIBUTES` VALUES ('0284ed15-146f-4353-8b59-cd6a0ba7dbf8','false','display.on.consent.screen'),('0284ed15-146f-4353-8b59-cd6a0ba7dbf8','false','include.in.token.scope'),('0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9','${phoneScopeConsentText}','consent.screen.text'),('0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9','true','display.on.consent.screen'),('0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9','true','include.in.token.scope'),('5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8','${emailScopeConsentText}','consent.screen.text'),('5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8','true','display.on.consent.screen'),('5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8','true','include.in.token.scope'),('726367ad-8a82-4b7b-bac9-d61a26d811a2','${profileScopeConsentText}','consent.screen.text'),('726367ad-8a82-4b7b-bac9-d61a26d811a2','true','display.on.consent.screen'),('726367ad-8a82-4b7b-bac9-d61a26d811a2','true','include.in.token.scope'),('7d0c8f09-81b4-400d-8f13-3ab5df1efa49','false','display.on.consent.screen'),('7d0c8f09-81b4-400d-8f13-3ab5df1efa49','true','include.in.token.scope'),('893bd245-fa8b-4d94-bbcc-144f06da804e','${addressScopeConsentText}','consent.screen.text'),('893bd245-fa8b-4d94-bbcc-144f06da804e','true','display.on.consent.screen'),('893bd245-fa8b-4d94-bbcc-144f06da804e','true','include.in.token.scope'),('a2e8cbf7-09a6-4443-afb7-927c11f4e879','${samlRoleListScopeConsentText}','consent.screen.text'),('a2e8cbf7-09a6-4443-afb7-927c11f4e879','true','display.on.consent.screen'),('cdc0daf0-92c7-4c57-89fb-04673505772e','${offlineAccessScopeConsentText}','consent.screen.text'),('cdc0daf0-92c7-4c57-89fb-04673505772e','true','display.on.consent.screen'),('e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51','${rolesScopeConsentText}','consent.screen.text'),('e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51','true','display.on.consent.screen'),('e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51','false','include.in.token.scope'),('e6019d3c-2d6d-4413-b830-eee711576623','','consent.screen.text'),('e6019d3c-2d6d-4413-b830-eee711576623','false','display.on.consent.screen'),('e6019d3c-2d6d-4413-b830-eee711576623','false','include.in.token.scope');
/*!40000 ALTER TABLE `CLIENT_SCOPE_ATTRIBUTES` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_SCOPE_CLIENT`
--

DROP TABLE IF EXISTS `CLIENT_SCOPE_CLIENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SCOPE_CLIENT` (
  `CLIENT_ID` varchar(255) NOT NULL,
  `SCOPE_ID` varchar(255) NOT NULL,
  `DEFAULT_SCOPE` tinyint NOT NULL DEFAULT '0',
  PRIMARY KEY (`CLIENT_ID`,`SCOPE_ID`),
  KEY `IDX_CLSCOPE_CL` (`CLIENT_ID`),
  KEY `IDX_CL_CLSCOPE` (`SCOPE_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SCOPE_CLIENT`
--

LOCK TABLES `CLIENT_SCOPE_CLIENT` WRITE;
/*!40000 ALTER TABLE `CLIENT_SCOPE_CLIENT` DISABLE KEYS */;
INSERT INTO `CLIENT_SCOPE_CLIENT` VALUES ('0b073c15-ad22-4341-bf18-637d33b64369','0284ed15-146f-4353-8b59-cd6a0ba7dbf8',1),('0b073c15-ad22-4341-bf18-637d33b64369','0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9',0),('0b073c15-ad22-4341-bf18-637d33b64369','5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8',1),('0b073c15-ad22-4341-bf18-637d33b64369','726367ad-8a82-4b7b-bac9-d61a26d811a2',1),('0b073c15-ad22-4341-bf18-637d33b64369','7d0c8f09-81b4-400d-8f13-3ab5df1efa49',0),('0b073c15-ad22-4341-bf18-637d33b64369','893bd245-fa8b-4d94-bbcc-144f06da804e',0),('0b073c15-ad22-4341-bf18-637d33b64369','cdc0daf0-92c7-4c57-89fb-04673505772e',0),('0b073c15-ad22-4341-bf18-637d33b64369','e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51',1),('0b073c15-ad22-4341-bf18-637d33b64369','e6019d3c-2d6d-4413-b830-eee711576623',1),('0ed2be49-89e3-4474-8b62-6fd48bb489d7','0284ed15-146f-4353-8b59-cd6a0ba7dbf8',1),('0ed2be49-89e3-4474-8b62-6fd48bb489d7','0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9',0),('0ed2be49-89e3-4474-8b62-6fd48bb489d7','5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8',1),('0ed2be49-89e3-4474-8b62-6fd48bb489d7','726367ad-8a82-4b7b-bac9-d61a26d811a2',1),('0ed2be49-89e3-4474-8b62-6fd48bb489d7','7d0c8f09-81b4-400d-8f13-3ab5df1efa49',0),('0ed2be49-89e3-4474-8b62-6fd48bb489d7','893bd245-fa8b-4d94-bbcc-144f06da804e',0),('0ed2be49-89e3-4474-8b62-6fd48bb489d7','cdc0daf0-92c7-4c57-89fb-04673505772e',0),('0ed2be49-89e3-4474-8b62-6fd48bb489d7','e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51',1),('0ed2be49-89e3-4474-8b62-6fd48bb489d7','e6019d3c-2d6d-4413-b830-eee711576623',1),('12773ecd-f4a4-4b10-8c37-ee1830e741e7','0284ed15-146f-4353-8b59-cd6a0ba7dbf8',1),('12773ecd-f4a4-4b10-8c37-ee1830e741e7','0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9',0),('12773ecd-f4a4-4b10-8c37-ee1830e741e7','5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8',1),('12773ecd-f4a4-4b10-8c37-ee1830e741e7','726367ad-8a82-4b7b-bac9-d61a26d811a2',1),('12773ecd-f4a4-4b10-8c37-ee1830e741e7','7d0c8f09-81b4-400d-8f13-3ab5df1efa49',0),('12773ecd-f4a4-4b10-8c37-ee1830e741e7','893bd245-fa8b-4d94-bbcc-144f06da804e',0),('12773ecd-f4a4-4b10-8c37-ee1830e741e7','cdc0daf0-92c7-4c57-89fb-04673505772e',0),('12773ecd-f4a4-4b10-8c37-ee1830e741e7','e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51',1),('12773ecd-f4a4-4b10-8c37-ee1830e741e7','e6019d3c-2d6d-4413-b830-eee711576623',1),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','0284ed15-146f-4353-8b59-cd6a0ba7dbf8',1),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9',0),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8',1),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','726367ad-8a82-4b7b-bac9-d61a26d811a2',1),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','7d0c8f09-81b4-400d-8f13-3ab5df1efa49',0),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','893bd245-fa8b-4d94-bbcc-144f06da804e',0),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','cdc0daf0-92c7-4c57-89fb-04673505772e',0),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51',1),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','e6019d3c-2d6d-4413-b830-eee711576623',1),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','0284ed15-146f-4353-8b59-cd6a0ba7dbf8',1),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9',0),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8',1),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','726367ad-8a82-4b7b-bac9-d61a26d811a2',1),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','7d0c8f09-81b4-400d-8f13-3ab5df1efa49',0),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','893bd245-fa8b-4d94-bbcc-144f06da804e',0),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','cdc0daf0-92c7-4c57-89fb-04673505772e',0),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51',1),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','e6019d3c-2d6d-4413-b830-eee711576623',1),('ba4e278c-041a-4e32-a434-202fca2a9da8','0284ed15-146f-4353-8b59-cd6a0ba7dbf8',1),('ba4e278c-041a-4e32-a434-202fca2a9da8','0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9',0),('ba4e278c-041a-4e32-a434-202fca2a9da8','5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8',1),('ba4e278c-041a-4e32-a434-202fca2a9da8','726367ad-8a82-4b7b-bac9-d61a26d811a2',1),('ba4e278c-041a-4e32-a434-202fca2a9da8','7d0c8f09-81b4-400d-8f13-3ab5df1efa49',0),('ba4e278c-041a-4e32-a434-202fca2a9da8','893bd245-fa8b-4d94-bbcc-144f06da804e',0),('ba4e278c-041a-4e32-a434-202fca2a9da8','cdc0daf0-92c7-4c57-89fb-04673505772e',0),('ba4e278c-041a-4e32-a434-202fca2a9da8','e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51',1),('ba4e278c-041a-4e32-a434-202fca2a9da8','e6019d3c-2d6d-4413-b830-eee711576623',1);
/*!40000 ALTER TABLE `CLIENT_SCOPE_CLIENT` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_SCOPE_ROLE_MAPPING`
--

DROP TABLE IF EXISTS `CLIENT_SCOPE_ROLE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SCOPE_ROLE_MAPPING` (
  `SCOPE_ID` varchar(36) NOT NULL,
  `ROLE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`SCOPE_ID`,`ROLE_ID`),
  KEY `IDX_CLSCOPE_ROLE` (`SCOPE_ID`),
  KEY `IDX_ROLE_CLSCOPE` (`ROLE_ID`),
  CONSTRAINT `FK_CL_SCOPE_RM_SCOPE` FOREIGN KEY (`SCOPE_ID`) REFERENCES `CLIENT_SCOPE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SCOPE_ROLE_MAPPING`
--

LOCK TABLES `CLIENT_SCOPE_ROLE_MAPPING` WRITE;
/*!40000 ALTER TABLE `CLIENT_SCOPE_ROLE_MAPPING` DISABLE KEYS */;
INSERT INTO `CLIENT_SCOPE_ROLE_MAPPING` VALUES ('cdc0daf0-92c7-4c57-89fb-04673505772e','b3a6de7d-e25b-4dd4-b29e-6d4286b2b6f0');
/*!40000 ALTER TABLE `CLIENT_SCOPE_ROLE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_SESSION`
--

DROP TABLE IF EXISTS `CLIENT_SESSION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(36) DEFAULT NULL,
  `REDIRECT_URI` varchar(255) DEFAULT NULL,
  `STATE` varchar(255) DEFAULT NULL,
  `TIMESTAMP` int DEFAULT NULL,
  `SESSION_ID` varchar(36) DEFAULT NULL,
  `AUTH_METHOD` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `AUTH_USER_ID` varchar(36) DEFAULT NULL,
  `CURRENT_ACTION` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_CLIENT_SESSION_SESSION` (`SESSION_ID`),
  CONSTRAINT `FK_B4AO2VCVAT6UKAU74WBWTFQO1` FOREIGN KEY (`SESSION_ID`) REFERENCES `USER_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION`
--

LOCK TABLES `CLIENT_SESSION` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_SESSION_AUTH_STATUS`
--

DROP TABLE IF EXISTS `CLIENT_SESSION_AUTH_STATUS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION_AUTH_STATUS` (
  `AUTHENTICATOR` varchar(36) NOT NULL,
  `STATUS` int DEFAULT NULL,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`AUTHENTICATOR`),
  CONSTRAINT `AUTH_STATUS_CONSTRAINT` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION_AUTH_STATUS`
--

LOCK TABLES `CLIENT_SESSION_AUTH_STATUS` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION_AUTH_STATUS` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION_AUTH_STATUS` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_SESSION_NOTE`
--

DROP TABLE IF EXISTS `CLIENT_SESSION_NOTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION_NOTE` (
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`NAME`),
  CONSTRAINT `FK5EDFB00FF51C2736` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION_NOTE`
--

LOCK TABLES `CLIENT_SESSION_NOTE` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION_NOTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION_NOTE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_SESSION_PROT_MAPPER`
--

DROP TABLE IF EXISTS `CLIENT_SESSION_PROT_MAPPER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION_PROT_MAPPER` (
  `PROTOCOL_MAPPER_ID` varchar(36) NOT NULL,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`PROTOCOL_MAPPER_ID`),
  CONSTRAINT `FK_33A8SGQW18I532811V7O2DK89` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION_PROT_MAPPER`
--

LOCK TABLES `CLIENT_SESSION_PROT_MAPPER` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION_PROT_MAPPER` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION_PROT_MAPPER` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_SESSION_ROLE`
--

DROP TABLE IF EXISTS `CLIENT_SESSION_ROLE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_SESSION_ROLE` (
  `ROLE_ID` varchar(255) NOT NULL,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`ROLE_ID`),
  CONSTRAINT `FK_11B7SGQW18I532811V7O2DV76` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_SESSION_ROLE`
--

LOCK TABLES `CLIENT_SESSION_ROLE` WRITE;
/*!40000 ALTER TABLE `CLIENT_SESSION_ROLE` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_SESSION_ROLE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CLIENT_USER_SESSION_NOTE`
--

DROP TABLE IF EXISTS `CLIENT_USER_SESSION_NOTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CLIENT_USER_SESSION_NOTE` (
  `NAME` varchar(255) NOT NULL,
  `VALUE` text,
  `CLIENT_SESSION` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_SESSION`,`NAME`),
  CONSTRAINT `FK_CL_USR_SES_NOTE` FOREIGN KEY (`CLIENT_SESSION`) REFERENCES `CLIENT_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_USER_SESSION_NOTE`
--

LOCK TABLES `CLIENT_USER_SESSION_NOTE` WRITE;
/*!40000 ALTER TABLE `CLIENT_USER_SESSION_NOTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `CLIENT_USER_SESSION_NOTE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `COMPONENT`
--

DROP TABLE IF EXISTS `COMPONENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `COMPONENT`
--

LOCK TABLES `COMPONENT` WRITE;
/*!40000 ALTER TABLE `COMPONENT` DISABLE KEYS */;
INSERT INTO `COMPONENT` VALUES ('0a42ff9b-15eb-4b58-b1d6-6aa87f626a2d','rsa-generated','619e83b1-225f-4422-ae18-1418fa9deba3','rsa-generated','org.keycloak.keys.KeyProvider','619e83b1-225f-4422-ae18-1418fa9deba3',NULL),('20db56b5-311b-429b-962c-c3d6da91eb65','Full Scope Disabled','619e83b1-225f-4422-ae18-1418fa9deba3','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','anonymous'),('216d5f1d-5e36-49c3-9e15-4ddb1bfb1bec','Allowed Client Scopes','619e83b1-225f-4422-ae18-1418fa9deba3','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','authenticated'),('277a8463-a277-4bef-9570-2de48ba2e4b4','aes-generated','619e83b1-225f-4422-ae18-1418fa9deba3','aes-generated','org.keycloak.keys.KeyProvider','619e83b1-225f-4422-ae18-1418fa9deba3',NULL),('3402a973-3909-41cf-bbc0-14c518d086cd','Allowed Protocol Mapper Types','619e83b1-225f-4422-ae18-1418fa9deba3','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','authenticated'),('4828d548-4f9f-4606-b0e5-43554dc5de9c','Allowed Client Scopes','619e83b1-225f-4422-ae18-1418fa9deba3','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','anonymous'),('6c4eaa7e-6585-4dcd-98f9-ae2555bc313d','rsa-enc-generated','619e83b1-225f-4422-ae18-1418fa9deba3','rsa-enc-generated','org.keycloak.keys.KeyProvider','619e83b1-225f-4422-ae18-1418fa9deba3',NULL),('7635f010-6dcf-4cfe-af27-173eb61c3ac1','Allowed Protocol Mapper Types','619e83b1-225f-4422-ae18-1418fa9deba3','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','anonymous'),('8922f00f-4a6a-4a98-92e0-fb2751e0c723','hmac-generated-hs512','619e83b1-225f-4422-ae18-1418fa9deba3','hmac-generated','org.keycloak.keys.KeyProvider','619e83b1-225f-4422-ae18-1418fa9deba3',NULL),('8b3c8b51-4e79-454d-9114-2adb93db992c',NULL,'619e83b1-225f-4422-ae18-1418fa9deba3','declarative-user-profile','org.keycloak.userprofile.UserProfileProvider','619e83b1-225f-4422-ae18-1418fa9deba3',NULL),('a0c8ca08-0c56-410c-ae34-c6fda1da9f69','Trusted Hosts','619e83b1-225f-4422-ae18-1418fa9deba3','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','anonymous'),('b05c8f15-f1bd-44e3-bcd9-db97c4a9ed88','Consent Required','619e83b1-225f-4422-ae18-1418fa9deba3','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','anonymous'),('ec27623b-3972-4d29-ac0b-d0f10b43f974','Max Clients Limit','619e83b1-225f-4422-ae18-1418fa9deba3','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','anonymous');
/*!40000 ALTER TABLE `COMPONENT` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `COMPONENT_CONFIG`
--

DROP TABLE IF EXISTS `COMPONENT_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `COMPONENT_CONFIG` (
  `ID` varchar(36) NOT NULL,
  `COMPONENT_ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci,
  PRIMARY KEY (`ID`),
  KEY `IDX_COMPO_CONFIG_COMPO` (`COMPONENT_ID`),
  CONSTRAINT `FK_COMPONENT_CONFIG` FOREIGN KEY (`COMPONENT_ID`) REFERENCES `COMPONENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `COMPONENT_CONFIG`
--

LOCK TABLES `COMPONENT_CONFIG` WRITE;
/*!40000 ALTER TABLE `COMPONENT_CONFIG` DISABLE KEYS */;
INSERT INTO `COMPONENT_CONFIG` VALUES ('1648ad58-d7a7-42ef-b737-df39365dbb15','8922f00f-4a6a-4a98-92e0-fb2751e0c723','kid','06854d6e-2040-4eba-bbab-ee5a9212c35b'),('1b05a742-3549-446c-81de-b7a59b215d33','6c4eaa7e-6585-4dcd-98f9-ae2555bc313d','keyUse','ENC'),('1c6ba800-2220-4e1f-abd4-6ec8750ae6cd','6c4eaa7e-6585-4dcd-98f9-ae2555bc313d','privateKey','MIIEogIBAAKCAQEAtJHhaxpTIYz5s+ZJwWpss7YuPJLZWkHEBpaIvB+9Y3zi4xxDPgmn1Y4QOnECXiqX1PJL5ppRpb6KsTDl7OjE8F7iLmmVMoqQ0YUwelQzeiX/v44vY999vpgzeTAv8x3kurXCz4kj5zIvY48NCmNkg/EpKcyHDz86zbKFMXPPSlmbDztD8AceRIpFkvsXRKHx1EiV5h1ez2A50MvM/TCUNdYSbz984E6aPrsF7o0HvnexfTx3BH30Rktk1O2wgygNPhoGcx6DfT5FBdeUX67HjbP9p1QcN2T+wL6oXGYVdD5915jCbl+TfN5TlA+HLjhSiWEvtM1bS0xSRTg0T2JKCQIDAQABAoIBAAm+M1O0RGxeLxz/XdcYrHaClnprPAdsNAJc/fy/Q630ukih05kAgV9QU9zWEILPOTO4F9NWBqDIUrMeiHwgz9DedcV7qfK5BPkL1Df4MhzdpFqMIU96FXlYEghFytiLMjZxgepGeTr2JhYbomBUnkL7m1/SKtluQniAhkJLADzVLbjtPAbfVILaFhsp3ZvWT4kNAljgW7FKWdLWP8ThzBwLL2/+o7RTCBY/7C7SxQGcRgWh4zIk3v1wMwZ1/CCTJ/4pPEgD1fD5y6XqD/I8V5NOn6+E8bUxJA2x7fjUzf21u6n0Rzc6VHObaAq60s3YP+YuM6QPOY/iWvedWAnyqXcCgYEA/Vu2+CjfaHusoM2oGpzzeDQTvA5dILCma90dnr9F/OcNsoqGeZoMn9e+R5uhZcJ49mgHQ1uHTmfs46XhgLCHy0qsReh/3mcXsB5QCYBbZWhUTsauFB09utuBFh/Va2XgqFom/Nl+7YrLmBnY2x0/elZ7HeMRbrMnblDBq8By7esCgYEAtnPfccPxo77CeXkCkqRt+weI4nEg6KjHjR7uVr/S8VSBMycK9hnpMT6/RenhCgxojOCuDZ1BOp4UuZRsdynabxot+fsNaXuq0FZf8MhbDw/rHbEHDGArivmSljk6GuT28is+jWDuVHUwvcKR4AJqtC/+4LRjQYR+seJRUs7nxtsCgYBO7/ti+EEbKaVQeKMOn6YP5pHbftIvNDq10q++3TNuJ4MSBKz/SCr0xmBHqUqxDNVpWGIi72qJ2EFrcCyBTv8QLNTd9yGX5qDvw5IGU9KmFsplvOtR4wZvqKJghUyWaKiFa4lIMG+mjR7/5dW19zfm4vj7B9tPlUwMx+Z/n7dvPwKBgHWkVxHSxu7O5DRQ22DUVvnCjPd8/Dwn/6s1o3YZ75id5USnSwEOCfcvv0MEH49MGumjQXcTy2hRX4mdcyaOvQJgPf7uamJ2U9hLqUbm2RfoKrCVYbcQF2Nfsq3cLmQC+FuDmKyuMF4Sxh/E4iwvQr/2JoCar1kiZlKqW8dqE7Z7AoGARHcBOAE7mnLGXK1o+/kQSIG6SmLvE6F91rgiBNP+sWT7WA0xEiR7Uo73GKMP1tjj26Vpo+JNLlPDufdhjbV3wgt328VOndODmzOobbQCsY2vEmC9xBFByw/kCcAJUnBrMhDgsrAnnLzs9O622nDME/z4KU28wOJ+Kc26QHMhww4='),('236c2fea-0e2e-4e8e-8b8a-a15ac203292c','ec27623b-3972-4d29-ac0b-d0f10b43f974','max-clients','200'),('2c424926-3f53-4bc7-bef2-1c398412c038','7635f010-6dcf-4cfe-af27-173eb61c3ac1','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('2d027fd7-bf8c-4742-a82f-49030754e4b5','0a42ff9b-15eb-4b58-b1d6-6aa87f626a2d','priority','100'),('2e821d55-e878-4b1a-a187-57ed385e3cff','3402a973-3909-41cf-bbc0-14c518d086cd','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('31c70bcf-07bc-4909-92df-5314edfbca50','7635f010-6dcf-4cfe-af27-173eb61c3ac1','allowed-protocol-mapper-types','oidc-address-mapper'),('33fa7994-276d-4396-b202-ceafda86a41a','7635f010-6dcf-4cfe-af27-173eb61c3ac1','allowed-protocol-mapper-types','saml-user-property-mapper'),('477021e4-7b55-49b8-a364-eddc5841530f','0a42ff9b-15eb-4b58-b1d6-6aa87f626a2d','keyUse','SIG'),('496d0da6-6731-48e2-baaa-368c193d1d4f','3402a973-3909-41cf-bbc0-14c518d086cd','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('541258c5-7434-4adc-abe0-05b0dc37f4b3','8922f00f-4a6a-4a98-92e0-fb2751e0c723','priority','100'),('56b87484-5a55-4982-b0ac-45a8e8a509fe','7635f010-6dcf-4cfe-af27-173eb61c3ac1','allowed-protocol-mapper-types','oidc-full-name-mapper'),('56ed0f13-9e4b-437b-bf61-957788003bed','8b3c8b51-4e79-454d-9114-2adb93db992c','kc.user.profile.config','{\"attributes\":[{\"name\":\"username\",\"displayName\":\"${username}\",\"validations\":{\"length\":{\"min\":3,\"max\":255},\"username-prohibited-characters\":{},\"up-username-not-idn-homograph\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"email\",\"displayName\":\"${email}\",\"validations\":{\"email\":{},\"length\":{\"max\":255}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"firstName\",\"displayName\":\"${firstName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"lastName\",\"displayName\":\"${lastName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false}],\"groups\":[{\"name\":\"user-metadata\",\"displayHeader\":\"User metadata\",\"displayDescription\":\"Attributes, which refer to user metadata\"}]}'),('65faa671-671a-4f57-a47c-2bd0f84007dd','216d5f1d-5e36-49c3-9e15-4ddb1bfb1bec','allow-default-scopes','true'),('6e143713-242e-4020-a203-1a2e32f3c7e5','3402a973-3909-41cf-bbc0-14c518d086cd','allowed-protocol-mapper-types','oidc-address-mapper'),('7b49707a-cc23-4764-ac07-947b75846b04','8922f00f-4a6a-4a98-92e0-fb2751e0c723','secret','Z3z4gwmKyg0QFW62Usg7H8mQfBLihPuJLS8xlNKdhUYTYg0Csn-53nJQxHPlEBI_7y7jDAG-ZYCLl2yRaI4PUySNotrFegjurzkhnAe0nXHkD-5kHKZseD5FZ9KdKFYiyWvOOAFvETro2Q-usSe6-OThuJjFIZ-usA2RuhaOBHI'),('89c3dd34-9cf6-4e44-ae0d-1744bc4af315','0a42ff9b-15eb-4b58-b1d6-6aa87f626a2d','certificate','MIICmzCCAYMCBgGh92flvTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMDUyMDQzWhcNMzYxMTIwMDUyMjIzWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDMM/spQtuImv8W9Q8heS/lUcbOSSf1+PHm8LcB0ohdb2hGsCmR8AD+EQ/ky45IiTCNb8LVuQxIZ6VuIRUAxARofRcP51vXTOEw/lnj5VnPSZuHZomEybyBzRbzv9AVFSAyJeijQD2XcBzAq57iISZLxrVimhNZBT18unFSiZO4u83XNdMdB+3v+h2qdBmRK9pfwrMcM3PGPqT9ybs2LTJ3v4FqSaMW6Nsvuqa5+AzpTd6ux9+jzeDXkmSBN61wEJ9dYNtVnX++ErNDSEjgSVmcenjHfpVTMGqVf0FGhSy4FLQA4765quObkB0U9kQaWSsxT4lhpelBJALqzeD3KyQlAgMBAAEwDQYJKoZIhvcNAQELBQADggEBACbcnUoblqkm0wQctZbwGzptdKtVDlVhjpeqw+b3oP/9fc2tk+diWz+pwPs8BxexhuswcCvvVMhKiP4ZlBXIW6UiQZeds/sjp/NF5zFQ5Fo0+RIyW1q0CXbtWNcUQJntjW0zVrzrzrHTm/0J1RUlPiZWuy8AuduQQr0fne6ENGoD7wn8mPACWcX0RjzOqM3abL8UDTc1VUSycGHQLqSgfxN8FHB0d4R9KGekUqZKK/GBEhFLPcZhXejyTIRqbknBEp9C6KjkK2433PQx1YHbzU5Lek4YPxqi5vzy2/crt+W912JqdTNrsjLyjo43zIAd7s06H6CtXJJbkSJFV1mJy6o='),('90af93eb-b7b2-4c65-8f03-b0d4d21578b7','7635f010-6dcf-4cfe-af27-173eb61c3ac1','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('935d344f-6b84-4c82-83ac-cff887cfc6a5','3402a973-3909-41cf-bbc0-14c518d086cd','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),('9d1b9a93-0fac-480d-b153-10de97b06f05','8922f00f-4a6a-4a98-92e0-fb2751e0c723','algorithm','HS512'),('9da020b0-1f59-4a6b-a16f-80c609ae4604','3402a973-3909-41cf-bbc0-14c518d086cd','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('9eb017d2-3144-43a8-84a7-607adb5a8e24','4828d548-4f9f-4606-b0e5-43554dc5de9c','allow-default-scopes','true'),('a0baac62-6a52-41e7-9630-bba693ab67cc','3402a973-3909-41cf-bbc0-14c518d086cd','allowed-protocol-mapper-types','saml-user-property-mapper'),('a9906360-4f2e-4398-95b5-415c709b2ced','3402a973-3909-41cf-bbc0-14c518d086cd','allowed-protocol-mapper-types','saml-role-list-mapper'),('b14b7556-7386-4b4b-8c74-9117a809b6a9','277a8463-a277-4bef-9570-2de48ba2e4b4','priority','100'),('b2f93054-047b-4749-9f9d-dc5b7d012122','6c4eaa7e-6585-4dcd-98f9-ae2555bc313d','algorithm','RSA-OAEP'),('bfd0ba15-b7f0-48e2-a80d-272dbdd49b47','0a42ff9b-15eb-4b58-b1d6-6aa87f626a2d','privateKey','MIIEpAIBAAKCAQEAzDP7KULbiJr/FvUPIXkv5VHGzkkn9fjx5vC3AdKIXW9oRrApkfAA/hEP5MuOSIkwjW/C1bkMSGelbiEVAMQEaH0XD+db10zhMP5Z4+VZz0mbh2aJhMm8gc0W87/QFRUgMiXoo0A9l3AcwKue4iEmS8a1YpoTWQU9fLpxUomTuLvN1zXTHQft7/odqnQZkSvaX8KzHDNzxj6k/cm7Ni0yd7+BakmjFujbL7qmufgM6U3ersffo83g15JkgTetcBCfXWDbVZ1/vhKzQ0hI4ElZnHp4x36VUzBqlX9BRoUsuBS0AOO+uarjm5AdFPZEGlkrMU+JYaXpQSQC6s3g9yskJQIDAQABAoIBACm9M0iZC54Fzn/PCe914aoeN8R5FBO1NZ7Wk5WqBqkQiVAvmGOl2tITwzupNtVRQ20Zi8nbN+1B0EDtPqmIJ32DGhhsWiutIXd9+fo46k1SNpnrxc6wXJlshhU/HwV8KrdNY9qgmiZO6nWgbsq6a2VAQdmcdDl1Nn787gZorBrtXLzMXM6PNQM8rKs6Pn54B3A5a1exLAVlzZ4hqkfeRWuqaCCFoiiejGwIeFJ4lf93440vsunmUPbl+ztmZUrkMVsA/vLraYakupUm4tkYVZcSLL7eCv/mV+2UGzspbTktcZMDf5pxYNPKWPx99UsKfY/+JJy8i2Xm3jY1oJ43+HkCgYEA8GNoqW06v0hWAvwL3NNBqs7IeMOq1RptMaJjg4C3rUZlQFlaThBJxR41DuzuKEbSx8dtUso/rZ5alo8ehlXz++QUqKGRemak5AI/iKEIj5cdlsdy2IPBKKkiqlkqi/jimsrVgmiB/axi0YXo32/6rw5qVhEpPLBHblAQabkTIJkCgYEA2Xb4y4LwcdCsLOojiksKeFWbxw8zlCAm82w68sCpYEDZh4+/WM4PURvghhANL3wflAnArz81p20CMml9KMc60G13XqKhXuqUeu+Te+JfVDrssqmeIa+1lmwJ3RnIcuYQNyh+y2EwZ0kX7J2tfvFIaj/JWX/jQIov3ef+JNh7O20CgYEAv8xxO419bBWJGwSDaoPcRy6J4WEtMq7NJOcOQ2Q2KTibnMYuOU7hrTc22lvMgbJQhznlTkM0n5BTcwFqN4DpFLecjBetfV3cflgU3SyvKfJGl4E3bu1g9tJMaGKQgfHoy9y+kjhUT1R12/reHTi5aWc1DMrQfi2gMLINBm22hzECgYAnVy6LIpT9AhMjzPfA/PJX8qTLziQ2l9p0DxBa+h+qGhFARPEIz75VngVwO1cnT/0met0w1u6N61qKZCsQRXqOWj9OD33B/g3+b3ju4HT+d+p6J9VDotXm8ISYSyHIJ3ang9vsTxjClqaNV7kbTesbzY5PcqNZ+aXPLzj60W75wQKBgQDYbzlR4yJDYRpFiL+/RxziAAw9cD3gKHydKkKHWuZir6MgyRY77nAvvfvbXkFNbM9nwoEootG6k4BAqDSNgyymoPqlLI7qnT0bOgP7I1y5zt8VkgL+LgCCYdZNO7spOB3BUJTOYbN08KUhccXIJ55UbqDill1Li18lLEAO3X41xQ=='),('c66fc3fb-7eca-4e4b-8df4-15bef0bd5801','7635f010-6dcf-4cfe-af27-173eb61c3ac1','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),('c6ff3b1c-e714-4662-b359-a118d194c66b','7635f010-6dcf-4cfe-af27-173eb61c3ac1','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('cd95bb37-6e46-4249-9c93-ffb61824fa13','3402a973-3909-41cf-bbc0-14c518d086cd','allowed-protocol-mapper-types','oidc-full-name-mapper'),('df8f0f4d-5631-43e1-bee2-42ba603aa93b','a0c8ca08-0c56-410c-ae34-c6fda1da9f69','host-sending-registration-request-must-match','true'),('e20361b5-2368-44bc-a494-cec49f32e3ee','a0c8ca08-0c56-410c-ae34-c6fda1da9f69','client-uris-must-match','true'),('e75a5715-9aac-455c-a84d-86f7a1a93cfe','6c4eaa7e-6585-4dcd-98f9-ae2555bc313d','priority','100'),('edbb3581-88b4-457d-a914-9ad5ff318bf9','7635f010-6dcf-4cfe-af27-173eb61c3ac1','allowed-protocol-mapper-types','saml-role-list-mapper'),('f1948b4e-1c0e-4a82-889b-63eb07162c05','277a8463-a277-4bef-9570-2de48ba2e4b4','secret','NuB6a7Jb28Qx1X62YU3XLw'),('f6b19efc-bc1c-40e4-9a74-67375b1f1a21','277a8463-a277-4bef-9570-2de48ba2e4b4','kid','9886ea9c-605d-4ab8-bff2-061319ed8968'),('ff02b815-076a-4523-8d9f-0282fc024577','6c4eaa7e-6585-4dcd-98f9-ae2555bc313d','certificate','MIICmzCCAYMCBgGh92fmaTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMDUyMDQzWhcNMzYxMTIwMDUyMjIzWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC0keFrGlMhjPmz5knBamyzti48ktlaQcQGloi8H71jfOLjHEM+CafVjhA6cQJeKpfU8kvmmlGlvoqxMOXs6MTwXuIuaZUyipDRhTB6VDN6Jf+/ji9j332+mDN5MC/zHeS6tcLPiSPnMi9jjw0KY2SD8SkpzIcPPzrNsoUxc89KWZsPO0PwBx5EikWS+xdEofHUSJXmHV7PYDnQy8z9MJQ11hJvP3zgTpo+uwXujQe+d7F9PHcEffRGS2TU7bCDKA0+GgZzHoN9PkUF15RfrseNs/2nVBw3ZP7AvqhcZhV0Pn3XmMJuX5N83lOUD4cuOFKJYS+0zVtLTFJFODRPYkoJAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAHuVM2AcV3wVexskmhzULB3oHIziMlfH46aEQfWS6aXDVCpXAd5iEfeF08G1wRTobBx27q1oLL4utClshMSrUdWq0ljvK7lIgM293UuRfUP2boxiPs0ZCjY0QhZ+8lQlhic/bEMxrMIcJgHl5qajIXWvG4hPs4w7rt9NONT71w/2IcT0u6V59EBe/V+fq4DDRT42qb55vBI9B70VTsrjLWwZF3+pimSZMHYExU6xgOnG+C1I9YQuWtNIljBt/YzlXCNGzYlpQMXsdfnSM2qAgCMN4hhbi1L6mi9A41Xv4w+ymHa/CjiQmV1Xgjdkv4DFDg8/44SeiO3qLc/x1VDoGQs=');
/*!40000 ALTER TABLE `COMPONENT_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `COMPOSITE_ROLE`
--

DROP TABLE IF EXISTS `COMPOSITE_ROLE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `COMPOSITE_ROLE` (
  `COMPOSITE` varchar(36) NOT NULL,
  `CHILD_ROLE` varchar(36) NOT NULL,
  PRIMARY KEY (`COMPOSITE`,`CHILD_ROLE`),
  KEY `IDX_COMPOSITE` (`COMPOSITE`),
  KEY `IDX_COMPOSITE_CHILD` (`CHILD_ROLE`),
  CONSTRAINT `FK_A63WVEKFTU8JO1PNJ81E7MCE2` FOREIGN KEY (`COMPOSITE`) REFERENCES `KEYCLOAK_ROLE` (`ID`),
  CONSTRAINT `FK_GR7THLLB9LU8Q4VQA4524JJY8` FOREIGN KEY (`CHILD_ROLE`) REFERENCES `KEYCLOAK_ROLE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `COMPOSITE_ROLE`
--

LOCK TABLES `COMPOSITE_ROLE` WRITE;
/*!40000 ALTER TABLE `COMPOSITE_ROLE` DISABLE KEYS */;
INSERT INTO `COMPOSITE_ROLE` VALUES ('0164956e-6709-43e8-9617-c0d05665c2cb','4dcd42fc-f2da-4cdf-b20a-08e77ba0097b'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','0432f333-dd98-4201-9c94-9dd3e6c0e157'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','3930f7a4-8967-4371-8c4d-9f75a51fa800'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','39b79fd4-2c77-460d-ba9d-5b5fa74f5a52'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','44f129f8-38da-4ec3-8266-dd7bae922242'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','48195143-c76f-406b-9e3b-b657b6d244ce'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','5f1a5c53-c677-4001-a40c-42f2aa2126fd'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','7157dfcd-fca1-42ab-af7f-b4e3c26143f3'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','7bd5b9f3-7ba9-44c2-aaba-8b0e10b592b7'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','95af8ced-df6f-4668-b2fd-b530e77180dd'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','99a4bfe5-28ef-4490-a8f4-e0bd47cfff8d'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','a70cf0d9-cba0-4ea3-b0fc-f8646e1d829d'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','a8150228-c7c9-4e98-bac2-e9b1be4e33d0'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','aaef4365-f7d8-4736-a506-57b5e0b36c52'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','bd6875f4-b887-415d-b780-28676cafdd1e'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','bef888ac-2ec2-44de-a193-137c35ffeec0'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','cf04d78a-03ac-4f28-afd2-b53bea049f20'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','db1c20d5-7bba-421a-a2ea-749d3492087e'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','eaf66ab5-68b9-4b87-b5f2-bece18c3df60'),('051b1267-8d5c-4da8-ae57-0af5378b50a8','ee73328f-a651-4f76-83b9-db687a9ad8bd'),('35423776-df23-4b9a-b9fd-4f50bbfc730c','1d171f63-0d31-4abb-a3cf-629fc217d1ed'),('5f1a5c53-c677-4001-a40c-42f2aa2126fd','95af8ced-df6f-4668-b2fd-b530e77180dd'),('b4a4b1a7-93f9-499b-859e-089e1f38dabf','35423776-df23-4b9a-b9fd-4f50bbfc730c'),('b4a4b1a7-93f9-499b-859e-089e1f38dabf','7e6d5021-88b9-49f1-8d57-52c1981ace73'),('b4a4b1a7-93f9-499b-859e-089e1f38dabf','81861274-a3ab-4645-8515-755db6e4d238'),('b4a4b1a7-93f9-499b-859e-089e1f38dabf','b3a6de7d-e25b-4dd4-b29e-6d4286b2b6f0'),('bd6875f4-b887-415d-b780-28676cafdd1e','3930f7a4-8967-4371-8c4d-9f75a51fa800'),('bd6875f4-b887-415d-b780-28676cafdd1e','99a4bfe5-28ef-4490-a8f4-e0bd47cfff8d');
/*!40000 ALTER TABLE `COMPOSITE_ROLE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `CREDENTIAL`
--

DROP TABLE IF EXISTS `CREDENTIAL`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `CREDENTIAL` (
  `ID` varchar(36) NOT NULL,
  `SALT` tinyblob,
  `TYPE` varchar(255) DEFAULT NULL,
  `USER_ID` varchar(36) DEFAULT NULL,
  `CREATED_DATE` bigint DEFAULT NULL,
  `USER_LABEL` varchar(255) DEFAULT NULL,
  `SECRET_DATA` longtext,
  `CREDENTIAL_DATA` longtext,
  `PRIORITY` int DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_USER_CREDENTIAL` (`USER_ID`),
  CONSTRAINT `FK_PFYR0GLASQYL0DEI3KL69R6V0` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CREDENTIAL`
--

LOCK TABLES `CREDENTIAL` WRITE;
/*!40000 ALTER TABLE `CREDENTIAL` DISABLE KEYS */;
/*!40000 ALTER TABLE `CREDENTIAL` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `DATABASECHANGELOG`
--

DROP TABLE IF EXISTS `DATABASECHANGELOG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `DATABASECHANGELOG` (
  `ID` varchar(255) NOT NULL,
  `AUTHOR` varchar(255) NOT NULL,
  `FILENAME` varchar(255) NOT NULL,
  `DATEEXECUTED` datetime NOT NULL,
  `ORDEREXECUTED` int NOT NULL,
  `EXECTYPE` varchar(10) NOT NULL,
  `MD5SUM` varchar(35) DEFAULT NULL,
  `DESCRIPTION` varchar(255) DEFAULT NULL,
  `COMMENTS` varchar(255) DEFAULT NULL,
  `TAG` varchar(255) DEFAULT NULL,
  `LIQUIBASE` varchar(20) DEFAULT NULL,
  `CONTEXTS` varchar(255) DEFAULT NULL,
  `LABELS` varchar(255) DEFAULT NULL,
  `DEPLOYMENT_ID` varchar(10) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `DATABASECHANGELOG`
--

LOCK TABLES `DATABASECHANGELOG` WRITE;
/*!40000 ALTER TABLE `DATABASECHANGELOG` DISABLE KEYS */;
INSERT INTO `DATABASECHANGELOG` VALUES ('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-20 05:22:10',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-20 05:22:10',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-20 05:22:11',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-20 05:22:11',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-20 05:22:11',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-20 05:22:11',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-20 05:22:12',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-20 05:22:12',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-20 05:22:12',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-20 05:22:13',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-20 05:22:14',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-20 05:22:14',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-20 05:22:14',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:22:14',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:22:14',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:22:14',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:22:14',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-20 05:22:14',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-20 05:22:15',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-20 05:22:15',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-20 05:22:15',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-20 05:22:15',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-20 05:22:15',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-20 05:22:15',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-20 05:22:15',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128815'),('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-20 05:22:15',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-20 05:22:16',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-20 05:22:16',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-20 05:22:16',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-20 05:22:16',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-20 05:22:17',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-20 05:22:17',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:17',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:17',34,'MARK_RAN','9:3a32bace77c84d7678d035a7f5a8084e','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:17',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:17',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:22:17',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5152128815'),('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-20 05:22:17',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-20 05:22:17',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:22:17',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:22:17',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:22:17',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:22:18',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-20 05:22:18',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:18',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:18',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:18',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:18',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:22:18',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-20 05:22:19',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-20 05:22:19',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-20 05:22:19',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-20 05:22:19',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128815'),('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-20 05:22:19',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:22:19',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:22:19',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:22:19',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:22:20',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-20 05:22:20',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-20 05:22:20',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-20 05:22:20',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-20 05:22:20',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-20 05:22:20',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-20 05:22:20',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:22:20',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:22:20',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:22:20',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-20 05:22:21',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-20 05:22:21',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-20 05:22:21',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5152128815'),('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-20 05:22:21',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.25.1',NULL,NULL,'5152128815'),('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:21',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128815'),('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:21',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128815'),('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:21',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5152128815'),('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:21',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:22:21',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.25.1',NULL,NULL,'5152128815'),('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:22:21',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128815'),('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:22:21',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:22:21',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:22:21',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:21',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128815'),('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:21',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5152128815'),('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:21',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5152128815'),('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:21',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5152128815'),('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:22:21',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128815'),('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-20 05:22:21',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.25.1',NULL,NULL,'5152128815'),('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-20 05:22:21',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-20 05:22:21',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.25.1',NULL,NULL,'5152128815'),('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:22',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:22',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:22',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5152128815'),('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:22',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:22',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128815'),('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:22',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.25.1',NULL,NULL,'5152128815'),('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:22',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:22:22',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5152128815'),('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:22',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5152128815'),('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:22',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:22',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:22',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:22',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:22',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5152128815'),('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:22:22',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-20 05:22:22',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-20 05:22:22',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128815'),('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-20 05:22:22',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128815'),('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-20 05:22:22',107,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:22:22',108,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5152128815'),('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:22:22',109,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5152128815'),('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:22:22',110,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-20 05:22:22',111,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-20 05:22:22',112,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.25.1',NULL,NULL,'5152128815'),('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-20 05:22:22',113,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-20 05:22:22',114,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-20 05:22:22',115,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-20 05:22:22',116,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.25.1',NULL,NULL,'5152128815'),('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-20 05:22:22',117,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5152128815'),('24.0.0-9758','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-20 05:22:22',118,'EXECUTED','9:502c557a5189f600f0f445a9b49ebbce','addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...','',NULL,'4.25.1',NULL,NULL,'5152128815'),('24.0.0-9758-2','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-20 05:22:22',119,'EXECUTED','9:bf0fdee10afdf597a987adbf291db7b2','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('24.0.0-26618-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-20 05:22:22',120,'EXECUTED','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('24.0.0-26618-reindex','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-20 05:22:22',121,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('24.0.2-27228','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-20 05:22:22',122,'EXECUTED','9:eaee11f6b8aa25d2cc6a84fb86fc6238','customChange','',NULL,'4.25.1',NULL,NULL,'5152128815'),('24.0.2-27967-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-20 05:22:22',123,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815'),('24.0.2-27967-reindex','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-20 05:22:22',124,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5152128815');
/*!40000 ALTER TABLE `DATABASECHANGELOG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `DATABASECHANGELOGLOCK`
--

DROP TABLE IF EXISTS `DATABASECHANGELOGLOCK`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `DATABASECHANGELOGLOCK` (
  `ID` int NOT NULL,
  `LOCKED` tinyint NOT NULL,
  `LOCKGRANTED` datetime DEFAULT NULL,
  `LOCKEDBY` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `DATABASECHANGELOGLOCK`
--

LOCK TABLES `DATABASECHANGELOGLOCK` WRITE;
/*!40000 ALTER TABLE `DATABASECHANGELOGLOCK` DISABLE KEYS */;
INSERT INTO `DATABASECHANGELOGLOCK` VALUES (1,0,NULL,NULL),(1000,0,NULL,NULL),(1001,0,NULL,NULL);
/*!40000 ALTER TABLE `DATABASECHANGELOGLOCK` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `DEFAULT_CLIENT_SCOPE`
--

DROP TABLE IF EXISTS `DEFAULT_CLIENT_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `DEFAULT_CLIENT_SCOPE` (
  `REALM_ID` varchar(36) NOT NULL,
  `SCOPE_ID` varchar(36) NOT NULL,
  `DEFAULT_SCOPE` tinyint NOT NULL DEFAULT '0',
  PRIMARY KEY (`REALM_ID`,`SCOPE_ID`),
  KEY `IDX_DEFCLS_REALM` (`REALM_ID`),
  KEY `IDX_DEFCLS_SCOPE` (`SCOPE_ID`),
  CONSTRAINT `FK_R_DEF_CLI_SCOPE_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `DEFAULT_CLIENT_SCOPE`
--

LOCK TABLES `DEFAULT_CLIENT_SCOPE` WRITE;
/*!40000 ALTER TABLE `DEFAULT_CLIENT_SCOPE` DISABLE KEYS */;
INSERT INTO `DEFAULT_CLIENT_SCOPE` VALUES ('619e83b1-225f-4422-ae18-1418fa9deba3','0284ed15-146f-4353-8b59-cd6a0ba7dbf8',1),('619e83b1-225f-4422-ae18-1418fa9deba3','0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9',0),('619e83b1-225f-4422-ae18-1418fa9deba3','5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8',1),('619e83b1-225f-4422-ae18-1418fa9deba3','726367ad-8a82-4b7b-bac9-d61a26d811a2',1),('619e83b1-225f-4422-ae18-1418fa9deba3','7d0c8f09-81b4-400d-8f13-3ab5df1efa49',0),('619e83b1-225f-4422-ae18-1418fa9deba3','893bd245-fa8b-4d94-bbcc-144f06da804e',0),('619e83b1-225f-4422-ae18-1418fa9deba3','a2e8cbf7-09a6-4443-afb7-927c11f4e879',1),('619e83b1-225f-4422-ae18-1418fa9deba3','cdc0daf0-92c7-4c57-89fb-04673505772e',0),('619e83b1-225f-4422-ae18-1418fa9deba3','e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51',1),('619e83b1-225f-4422-ae18-1418fa9deba3','e6019d3c-2d6d-4413-b830-eee711576623',1);
/*!40000 ALTER TABLE `DEFAULT_CLIENT_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `EVENT_ENTITY`
--

DROP TABLE IF EXISTS `EVENT_ENTITY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `EVENT_ENTITY` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `DETAILS_JSON` text,
  `ERROR` varchar(255) DEFAULT NULL,
  `IP_ADDRESS` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `SESSION_ID` varchar(255) DEFAULT NULL,
  `EVENT_TIME` bigint DEFAULT NULL,
  `TYPE` varchar(255) DEFAULT NULL,
  `USER_ID` varchar(255) DEFAULT NULL,
  `DETAILS_JSON_LONG_VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci,
  PRIMARY KEY (`ID`),
  KEY `IDX_EVENT_TIME` (`REALM_ID`,`EVENT_TIME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `EVENT_ENTITY`
--

LOCK TABLES `EVENT_ENTITY` WRITE;
/*!40000 ALTER TABLE `EVENT_ENTITY` DISABLE KEYS */;
/*!40000 ALTER TABLE `EVENT_ENTITY` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `FEDERATED_IDENTITY`
--

DROP TABLE IF EXISTS `FEDERATED_IDENTITY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `FEDERATED_IDENTITY` (
  `IDENTITY_PROVIDER` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `FEDERATED_USER_ID` varchar(255) DEFAULT NULL,
  `FEDERATED_USERNAME` varchar(255) DEFAULT NULL,
  `TOKEN` text,
  `USER_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`IDENTITY_PROVIDER`,`USER_ID`),
  KEY `IDX_FEDIDENTITY_USER` (`USER_ID`),
  KEY `IDX_FEDIDENTITY_FEDUSER` (`FEDERATED_USER_ID`),
  CONSTRAINT `FK404288B92EF007A6` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FEDERATED_IDENTITY`
--

LOCK TABLES `FEDERATED_IDENTITY` WRITE;
/*!40000 ALTER TABLE `FEDERATED_IDENTITY` DISABLE KEYS */;
/*!40000 ALTER TABLE `FEDERATED_IDENTITY` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `FEDERATED_USER`
--

DROP TABLE IF EXISTS `FEDERATED_USER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `FEDERATED_USER` (
  `ID` varchar(255) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FEDERATED_USER`
--

LOCK TABLES `FEDERATED_USER` WRITE;
/*!40000 ALTER TABLE `FEDERATED_USER` DISABLE KEYS */;
/*!40000 ALTER TABLE `FEDERATED_USER` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `FED_USER_ATTRIBUTE`
--

DROP TABLE IF EXISTS `FED_USER_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_ATTRIBUTE` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  `VALUE` text,
  `LONG_VALUE_HASH` binary(64) DEFAULT NULL,
  `LONG_VALUE_HASH_LOWER_CASE` binary(64) DEFAULT NULL,
  `LONG_VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci,
  PRIMARY KEY (`ID`),
  KEY `IDX_FU_ATTRIBUTE` (`USER_ID`,`REALM_ID`,`NAME`),
  KEY `FED_USER_ATTR_LONG_VALUES` (`LONG_VALUE_HASH`,`NAME`),
  KEY `FED_USER_ATTR_LONG_VALUES_LOWER_CASE` (`LONG_VALUE_HASH_LOWER_CASE`,`NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_ATTRIBUTE`
--

LOCK TABLES `FED_USER_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `FED_USER_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `FED_USER_CONSENT`
--

DROP TABLE IF EXISTS `FED_USER_CONSENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_CONSENT` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  `CREATED_DATE` bigint DEFAULT NULL,
  `LAST_UPDATED_DATE` bigint DEFAULT NULL,
  `CLIENT_STORAGE_PROVIDER` varchar(36) DEFAULT NULL,
  `EXTERNAL_CLIENT_ID` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_FU_CONSENT` (`USER_ID`,`CLIENT_ID`),
  KEY `IDX_FU_CONSENT_RU` (`REALM_ID`,`USER_ID`),
  KEY `IDX_FU_CNSNT_EXT` (`USER_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_CONSENT`
--

LOCK TABLES `FED_USER_CONSENT` WRITE;
/*!40000 ALTER TABLE `FED_USER_CONSENT` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_CONSENT` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `FED_USER_CONSENT_CL_SCOPE`
--

DROP TABLE IF EXISTS `FED_USER_CONSENT_CL_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_CONSENT_CL_SCOPE` (
  `USER_CONSENT_ID` varchar(36) NOT NULL,
  `SCOPE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`USER_CONSENT_ID`,`SCOPE_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_CONSENT_CL_SCOPE`
--

LOCK TABLES `FED_USER_CONSENT_CL_SCOPE` WRITE;
/*!40000 ALTER TABLE `FED_USER_CONSENT_CL_SCOPE` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_CONSENT_CL_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `FED_USER_CREDENTIAL`
--

DROP TABLE IF EXISTS `FED_USER_CREDENTIAL`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_CREDENTIAL` (
  `ID` varchar(36) NOT NULL,
  `SALT` tinyblob,
  `TYPE` varchar(255) DEFAULT NULL,
  `CREATED_DATE` bigint DEFAULT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  `USER_LABEL` varchar(255) DEFAULT NULL,
  `SECRET_DATA` longtext,
  `CREDENTIAL_DATA` longtext,
  `PRIORITY` int DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_FU_CREDENTIAL` (`USER_ID`,`TYPE`),
  KEY `IDX_FU_CREDENTIAL_RU` (`REALM_ID`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_CREDENTIAL`
--

LOCK TABLES `FED_USER_CREDENTIAL` WRITE;
/*!40000 ALTER TABLE `FED_USER_CREDENTIAL` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_CREDENTIAL` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `FED_USER_GROUP_MEMBERSHIP`
--

DROP TABLE IF EXISTS `FED_USER_GROUP_MEMBERSHIP`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_GROUP_MEMBERSHIP` (
  `GROUP_ID` varchar(36) NOT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`GROUP_ID`,`USER_ID`),
  KEY `IDX_FU_GROUP_MEMBERSHIP` (`USER_ID`,`GROUP_ID`),
  KEY `IDX_FU_GROUP_MEMBERSHIP_RU` (`REALM_ID`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_GROUP_MEMBERSHIP`
--

LOCK TABLES `FED_USER_GROUP_MEMBERSHIP` WRITE;
/*!40000 ALTER TABLE `FED_USER_GROUP_MEMBERSHIP` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_GROUP_MEMBERSHIP` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `FED_USER_REQUIRED_ACTION`
--

DROP TABLE IF EXISTS `FED_USER_REQUIRED_ACTION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_REQUIRED_ACTION` (
  `REQUIRED_ACTION` varchar(255) NOT NULL DEFAULT ' ',
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`REQUIRED_ACTION`,`USER_ID`),
  KEY `IDX_FU_REQUIRED_ACTION` (`USER_ID`,`REQUIRED_ACTION`),
  KEY `IDX_FU_REQUIRED_ACTION_RU` (`REALM_ID`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_REQUIRED_ACTION`
--

LOCK TABLES `FED_USER_REQUIRED_ACTION` WRITE;
/*!40000 ALTER TABLE `FED_USER_REQUIRED_ACTION` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_REQUIRED_ACTION` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `FED_USER_ROLE_MAPPING`
--

DROP TABLE IF EXISTS `FED_USER_ROLE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `FED_USER_ROLE_MAPPING` (
  `ROLE_ID` varchar(36) NOT NULL,
  `USER_ID` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `STORAGE_PROVIDER_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ROLE_ID`,`USER_ID`),
  KEY `IDX_FU_ROLE_MAPPING` (`USER_ID`,`ROLE_ID`),
  KEY `IDX_FU_ROLE_MAPPING_RU` (`REALM_ID`,`USER_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `FED_USER_ROLE_MAPPING`
--

LOCK TABLES `FED_USER_ROLE_MAPPING` WRITE;
/*!40000 ALTER TABLE `FED_USER_ROLE_MAPPING` DISABLE KEYS */;
/*!40000 ALTER TABLE `FED_USER_ROLE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `GROUP_ATTRIBUTE`
--

DROP TABLE IF EXISTS `GROUP_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `GROUP_ATTRIBUTE` (
  `ID` varchar(36) NOT NULL DEFAULT 'sybase-needs-something-here',
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `GROUP_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_GROUP_ATTR_GROUP` (`GROUP_ID`),
  KEY `IDX_GROUP_ATT_BY_NAME_VALUE` (`NAME`,`VALUE`),
  CONSTRAINT `FK_GROUP_ATTRIBUTE_GROUP` FOREIGN KEY (`GROUP_ID`) REFERENCES `KEYCLOAK_GROUP` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `GROUP_ATTRIBUTE`
--

LOCK TABLES `GROUP_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `GROUP_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `GROUP_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `GROUP_ROLE_MAPPING`
--

DROP TABLE IF EXISTS `GROUP_ROLE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `GROUP_ROLE_MAPPING` (
  `ROLE_ID` varchar(36) NOT NULL,
  `GROUP_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ROLE_ID`,`GROUP_ID`),
  KEY `IDX_GROUP_ROLE_MAPP_GROUP` (`GROUP_ID`),
  CONSTRAINT `FK_GROUP_ROLE_GROUP` FOREIGN KEY (`GROUP_ID`) REFERENCES `KEYCLOAK_GROUP` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `GROUP_ROLE_MAPPING`
--

LOCK TABLES `GROUP_ROLE_MAPPING` WRITE;
/*!40000 ALTER TABLE `GROUP_ROLE_MAPPING` DISABLE KEYS */;
/*!40000 ALTER TABLE `GROUP_ROLE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `IDENTITY_PROVIDER`
--

DROP TABLE IF EXISTS `IDENTITY_PROVIDER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `IDENTITY_PROVIDER` (
  `INTERNAL_ID` varchar(36) NOT NULL,
  `ENABLED` tinyint NOT NULL DEFAULT '0',
  `PROVIDER_ALIAS` varchar(255) DEFAULT NULL,
  `PROVIDER_ID` varchar(255) DEFAULT NULL,
  `STORE_TOKEN` tinyint NOT NULL DEFAULT '0',
  `AUTHENTICATE_BY_DEFAULT` tinyint NOT NULL DEFAULT '0',
  `REALM_ID` varchar(36) DEFAULT NULL,
  `ADD_TOKEN_ROLE` tinyint NOT NULL DEFAULT '1',
  `TRUST_EMAIL` tinyint NOT NULL DEFAULT '0',
  `FIRST_BROKER_LOGIN_FLOW_ID` varchar(36) DEFAULT NULL,
  `POST_BROKER_LOGIN_FLOW_ID` varchar(36) DEFAULT NULL,
  `PROVIDER_DISPLAY_NAME` varchar(255) DEFAULT NULL,
  `LINK_ONLY` tinyint NOT NULL DEFAULT '0',
  PRIMARY KEY (`INTERNAL_ID`),
  UNIQUE KEY `UK_2DAELWNIBJI49AVXSRTUF6XJ33` (`PROVIDER_ALIAS`,`REALM_ID`),
  KEY `IDX_IDENT_PROV_REALM` (`REALM_ID`),
  CONSTRAINT `FK2B4EBC52AE5C3B34` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `IDENTITY_PROVIDER`
--

LOCK TABLES `IDENTITY_PROVIDER` WRITE;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER` DISABLE KEYS */;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `IDENTITY_PROVIDER_CONFIG`
--

DROP TABLE IF EXISTS `IDENTITY_PROVIDER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `IDENTITY_PROVIDER_CONFIG` (
  `IDENTITY_PROVIDER_ID` varchar(36) NOT NULL,
  `VALUE` longtext,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`IDENTITY_PROVIDER_ID`,`NAME`),
  CONSTRAINT `FKDC4897CF864C4E43` FOREIGN KEY (`IDENTITY_PROVIDER_ID`) REFERENCES `IDENTITY_PROVIDER` (`INTERNAL_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `IDENTITY_PROVIDER_CONFIG`
--

LOCK TABLES `IDENTITY_PROVIDER_CONFIG` WRITE;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `IDENTITY_PROVIDER_MAPPER`
--

DROP TABLE IF EXISTS `IDENTITY_PROVIDER_MAPPER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `IDENTITY_PROVIDER_MAPPER` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `IDP_ALIAS` varchar(255) NOT NULL,
  `IDP_MAPPER_NAME` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_ID_PROV_MAPP_REALM` (`REALM_ID`),
  CONSTRAINT `FK_IDPM_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `IDENTITY_PROVIDER_MAPPER`
--

LOCK TABLES `IDENTITY_PROVIDER_MAPPER` WRITE;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER_MAPPER` DISABLE KEYS */;
/*!40000 ALTER TABLE `IDENTITY_PROVIDER_MAPPER` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `IDP_MAPPER_CONFIG`
--

DROP TABLE IF EXISTS `IDP_MAPPER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `IDP_MAPPER_CONFIG` (
  `IDP_MAPPER_ID` varchar(36) NOT NULL,
  `VALUE` longtext,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`IDP_MAPPER_ID`,`NAME`),
  CONSTRAINT `FK_IDPMCONFIG` FOREIGN KEY (`IDP_MAPPER_ID`) REFERENCES `IDENTITY_PROVIDER_MAPPER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `IDP_MAPPER_CONFIG`
--

LOCK TABLES `IDP_MAPPER_CONFIG` WRITE;
/*!40000 ALTER TABLE `IDP_MAPPER_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `IDP_MAPPER_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `KEYCLOAK_GROUP`
--

DROP TABLE IF EXISTS `KEYCLOAK_GROUP`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `KEYCLOAK_GROUP` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `PARENT_GROUP` varchar(36) NOT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `SIBLING_NAMES` (`REALM_ID`,`PARENT_GROUP`,`NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `KEYCLOAK_GROUP`
--

LOCK TABLES `KEYCLOAK_GROUP` WRITE;
/*!40000 ALTER TABLE `KEYCLOAK_GROUP` DISABLE KEYS */;
/*!40000 ALTER TABLE `KEYCLOAK_GROUP` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `KEYCLOAK_ROLE`
--

DROP TABLE IF EXISTS `KEYCLOAK_ROLE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `KEYCLOAK_ROLE` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_REALM_CONSTRAINT` varchar(255) DEFAULT NULL,
  `CLIENT_ROLE` tinyint DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `CLIENT` varchar(36) DEFAULT NULL,
  `REALM` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_J3RWUVD56ONTGSUHOGM184WW2-2` (`NAME`,`CLIENT_REALM_CONSTRAINT`),
  KEY `IDX_KEYCLOAK_ROLE_CLIENT` (`CLIENT`),
  KEY `IDX_KEYCLOAK_ROLE_REALM` (`REALM`),
  CONSTRAINT `FK_6VYQFE4CN4WLQ8R6KT5VDSJ5C` FOREIGN KEY (`REALM`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `KEYCLOAK_ROLE`
--

LOCK TABLES `KEYCLOAK_ROLE` WRITE;
/*!40000 ALTER TABLE `KEYCLOAK_ROLE` DISABLE KEYS */;
INSERT INTO `KEYCLOAK_ROLE` VALUES ('0164956e-6709-43e8-9617-c0d05665c2cb','12773ecd-f4a4-4b10-8c37-ee1830e741e7',1,'${role_manage-consent}','manage-consent','619e83b1-225f-4422-ae18-1418fa9deba3','12773ecd-f4a4-4b10-8c37-ee1830e741e7',NULL),('0432f333-dd98-4201-9c94-9dd3e6c0e157','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_manage-authorization}','manage-authorization','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('051b1267-8d5c-4da8-ae57-0af5378b50a8','619e83b1-225f-4422-ae18-1418fa9deba3',0,'${role_admin}','admin','619e83b1-225f-4422-ae18-1418fa9deba3',NULL,NULL),('1d171f63-0d31-4abb-a3cf-629fc217d1ed','12773ecd-f4a4-4b10-8c37-ee1830e741e7',1,'${role_manage-account-links}','manage-account-links','619e83b1-225f-4422-ae18-1418fa9deba3','12773ecd-f4a4-4b10-8c37-ee1830e741e7',NULL),('35423776-df23-4b9a-b9fd-4f50bbfc730c','12773ecd-f4a4-4b10-8c37-ee1830e741e7',1,'${role_manage-account}','manage-account','619e83b1-225f-4422-ae18-1418fa9deba3','12773ecd-f4a4-4b10-8c37-ee1830e741e7',NULL),('3930f7a4-8967-4371-8c4d-9f75a51fa800','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_query-users}','query-users','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('39b79fd4-2c77-460d-ba9d-5b5fa74f5a52','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_view-identity-providers}','view-identity-providers','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('44f129f8-38da-4ec3-8266-dd7bae922242','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_impersonation}','impersonation','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('48195143-c76f-406b-9e3b-b657b6d244ce','619e83b1-225f-4422-ae18-1418fa9deba3',0,'${role_create-realm}','create-realm','619e83b1-225f-4422-ae18-1418fa9deba3',NULL,NULL),('492b6a0a-de54-4a69-9500-21395795315b','12773ecd-f4a4-4b10-8c37-ee1830e741e7',1,'${role_view-groups}','view-groups','619e83b1-225f-4422-ae18-1418fa9deba3','12773ecd-f4a4-4b10-8c37-ee1830e741e7',NULL),('4dcd42fc-f2da-4cdf-b20a-08e77ba0097b','12773ecd-f4a4-4b10-8c37-ee1830e741e7',1,'${role_view-consent}','view-consent','619e83b1-225f-4422-ae18-1418fa9deba3','12773ecd-f4a4-4b10-8c37-ee1830e741e7',NULL),('5f1a5c53-c677-4001-a40c-42f2aa2126fd','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_view-clients}','view-clients','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('6b1decaa-6266-4bbf-956d-93c775d2e1af','12773ecd-f4a4-4b10-8c37-ee1830e741e7',1,'${role_view-applications}','view-applications','619e83b1-225f-4422-ae18-1418fa9deba3','12773ecd-f4a4-4b10-8c37-ee1830e741e7',NULL),('6daf7289-512d-4ae6-9ee8-6dcfa9cbfc51','0b073c15-ad22-4341-bf18-637d33b64369',1,'${role_read-token}','read-token','619e83b1-225f-4422-ae18-1418fa9deba3','0b073c15-ad22-4341-bf18-637d33b64369',NULL),('7157dfcd-fca1-42ab-af7f-b4e3c26143f3','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_view-events}','view-events','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('7bd5b9f3-7ba9-44c2-aaba-8b0e10b592b7','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_query-realms}','query-realms','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('7e6d5021-88b9-49f1-8d57-52c1981ace73','619e83b1-225f-4422-ae18-1418fa9deba3',0,'${role_uma_authorization}','uma_authorization','619e83b1-225f-4422-ae18-1418fa9deba3',NULL,NULL),('81861274-a3ab-4645-8515-755db6e4d238','12773ecd-f4a4-4b10-8c37-ee1830e741e7',1,'${role_view-profile}','view-profile','619e83b1-225f-4422-ae18-1418fa9deba3','12773ecd-f4a4-4b10-8c37-ee1830e741e7',NULL),('95af8ced-df6f-4668-b2fd-b530e77180dd','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_query-clients}','query-clients','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('99a4bfe5-28ef-4490-a8f4-e0bd47cfff8d','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_query-groups}','query-groups','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('a70cf0d9-cba0-4ea3-b0fc-f8646e1d829d','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_manage-clients}','manage-clients','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('a8150228-c7c9-4e98-bac2-e9b1be4e33d0','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_manage-identity-providers}','manage-identity-providers','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('aaef4365-f7d8-4736-a506-57b5e0b36c52','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_manage-users}','manage-users','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('b3a6de7d-e25b-4dd4-b29e-6d4286b2b6f0','619e83b1-225f-4422-ae18-1418fa9deba3',0,'${role_offline-access}','offline_access','619e83b1-225f-4422-ae18-1418fa9deba3',NULL,NULL),('b4a4b1a7-93f9-499b-859e-089e1f38dabf','619e83b1-225f-4422-ae18-1418fa9deba3',0,'${role_default-roles}','default-roles-master','619e83b1-225f-4422-ae18-1418fa9deba3',NULL,NULL),('bd6875f4-b887-415d-b780-28676cafdd1e','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_view-users}','view-users','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('bef888ac-2ec2-44de-a193-137c35ffeec0','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_manage-events}','manage-events','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('cf04d78a-03ac-4f28-afd2-b53bea049f20','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_create-client}','create-client','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('db1c20d5-7bba-421a-a2ea-749d3492087e','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_view-authorization}','view-authorization','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('e730b1f0-7937-46f4-b276-46ef8886beaa','12773ecd-f4a4-4b10-8c37-ee1830e741e7',1,'${role_delete-account}','delete-account','619e83b1-225f-4422-ae18-1418fa9deba3','12773ecd-f4a4-4b10-8c37-ee1830e741e7',NULL),('eaf66ab5-68b9-4b87-b5f2-bece18c3df60','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_view-realm}','view-realm','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL),('ee73328f-a651-4f76-83b9-db687a9ad8bd','ba4e278c-041a-4e32-a434-202fca2a9da8',1,'${role_manage-realm}','manage-realm','619e83b1-225f-4422-ae18-1418fa9deba3','ba4e278c-041a-4e32-a434-202fca2a9da8',NULL);
/*!40000 ALTER TABLE `KEYCLOAK_ROLE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `MIGRATION_MODEL`
--

DROP TABLE IF EXISTS `MIGRATION_MODEL`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `MIGRATION_MODEL` (
  `ID` varchar(36) NOT NULL,
  `VERSION` varchar(36) DEFAULT NULL,
  `UPDATE_TIME` bigint NOT NULL DEFAULT '0',
  PRIMARY KEY (`ID`),
  KEY `IDX_UPDATE_TIME` (`UPDATE_TIME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `MIGRATION_MODEL`
--

LOCK TABLES `MIGRATION_MODEL` WRITE;
/*!40000 ALTER TABLE `MIGRATION_MODEL` DISABLE KEYS */;
INSERT INTO `MIGRATION_MODEL` VALUES ('976z6','24.0.5',1795152142);
/*!40000 ALTER TABLE `MIGRATION_MODEL` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `OFFLINE_CLIENT_SESSION`
--

DROP TABLE IF EXISTS `OFFLINE_CLIENT_SESSION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `OFFLINE_CLIENT_SESSION` (
  `USER_SESSION_ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(255) NOT NULL,
  `OFFLINE_FLAG` varchar(4) NOT NULL,
  `TIMESTAMP` int DEFAULT NULL,
  `DATA` longtext,
  `CLIENT_STORAGE_PROVIDER` varchar(36) NOT NULL DEFAULT 'local',
  `EXTERNAL_CLIENT_ID` varchar(255) NOT NULL DEFAULT 'local',
  PRIMARY KEY (`USER_SESSION_ID`,`CLIENT_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`OFFLINE_FLAG`),
  KEY `IDX_US_SESS_ID_ON_CL_SESS` (`USER_SESSION_ID`),
  KEY `IDX_OFFLINE_CSS_PRELOAD` (`CLIENT_ID`,`OFFLINE_FLAG`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `OFFLINE_CLIENT_SESSION`
--

LOCK TABLES `OFFLINE_CLIENT_SESSION` WRITE;
/*!40000 ALTER TABLE `OFFLINE_CLIENT_SESSION` DISABLE KEYS */;
/*!40000 ALTER TABLE `OFFLINE_CLIENT_SESSION` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `OFFLINE_USER_SESSION`
--

DROP TABLE IF EXISTS `OFFLINE_USER_SESSION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `OFFLINE_USER_SESSION` (
  `USER_SESSION_ID` varchar(36) NOT NULL,
  `USER_ID` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `CREATED_ON` int NOT NULL,
  `OFFLINE_FLAG` varchar(4) NOT NULL,
  `DATA` longtext,
  `LAST_SESSION_REFRESH` int NOT NULL DEFAULT '0',
  PRIMARY KEY (`USER_SESSION_ID`,`OFFLINE_FLAG`),
  KEY `IDX_OFFLINE_USS_CREATEDON` (`CREATED_ON`),
  KEY `IDX_OFFLINE_USS_PRELOAD` (`OFFLINE_FLAG`,`CREATED_ON`,`USER_SESSION_ID`),
  KEY `IDX_OFFLINE_USS_BY_USER` (`USER_ID`,`REALM_ID`,`OFFLINE_FLAG`),
  KEY `IDX_OFFLINE_USS_BY_USERSESS` (`REALM_ID`,`OFFLINE_FLAG`,`USER_SESSION_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `OFFLINE_USER_SESSION`
--

LOCK TABLES `OFFLINE_USER_SESSION` WRITE;
/*!40000 ALTER TABLE `OFFLINE_USER_SESSION` DISABLE KEYS */;
/*!40000 ALTER TABLE `OFFLINE_USER_SESSION` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `POLICY_CONFIG`
--

DROP TABLE IF EXISTS `POLICY_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `POLICY_CONFIG` (
  `POLICY_ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` longtext,
  PRIMARY KEY (`POLICY_ID`,`NAME`),
  CONSTRAINT `FKDC34197CF864C4E43` FOREIGN KEY (`POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `POLICY_CONFIG`
--

LOCK TABLES `POLICY_CONFIG` WRITE;
/*!40000 ALTER TABLE `POLICY_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `POLICY_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `PROTOCOL_MAPPER`
--

DROP TABLE IF EXISTS `PROTOCOL_MAPPER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `PROTOCOL_MAPPER`
--

LOCK TABLES `PROTOCOL_MAPPER` WRITE;
/*!40000 ALTER TABLE `PROTOCOL_MAPPER` DISABLE KEYS */;
INSERT INTO `PROTOCOL_MAPPER` VALUES ('0adb265e-b511-4d07-8a18-3ce90518d3ab','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('0dfdd4bb-09e4-4c8b-a118-9733cb93d8b7','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('18bf2ab5-221e-499d-b07d-08e27baf9d2f','role list','saml','saml-role-list-mapper',NULL,'a2e8cbf7-09a6-4443-afb7-927c11f4e879'),('36890c87-6166-477b-8976-fd29e1e7aadf','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('3f8ec0db-8c44-43f9-9313-f2e007294fb3','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('4b6c5914-140d-4a49-95ff-993c8aed508a','address','openid-connect','oidc-address-mapper',NULL,'893bd245-fa8b-4d94-bbcc-144f06da804e'),('507509d3-9ef1-413b-9a07-a22673381290','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9'),('5d4a5fe0-8ec5-40bc-a64d-f61aacc636b1','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('687b2d80-79c0-497e-b08b-d7130dfbed9a','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('696bfe44-de82-4867-90c9-a2536c087b24','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('6dc215ae-baa3-4ad0-9c43-dce2b8105b5f','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('79bdb134-786d-460f-8c01-88ab96b0c419','acr loa level','openid-connect','oidc-acr-mapper',NULL,'0284ed15-146f-4353-8b59-cd6a0ba7dbf8'),('8012499b-1441-4025-9503-5c5a9b416692','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('86d499f5-95bc-4c96-8139-7c583005aca0','full name','openid-connect','oidc-full-name-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('8a7c7454-f13c-4eeb-b929-1b741a417c41','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'7d0c8f09-81b4-400d-8f13-3ab5df1efa49'),('8bab6b02-212c-4634-a625-e101267d6447','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'e6019d3c-2d6d-4413-b830-eee711576623'),('a96e2466-4a4a-4822-9803-c7f62322d13c','audience resolve','openid-connect','oidc-audience-resolve-mapper','22c6c3f5-6b35-47f6-931d-52cd006fd7d0',NULL),('b6413723-3a2b-471a-a270-1425c71b102d','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('ba81db38-5056-4410-8efb-e362262fdaf3','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'0b7bd8e1-bdfd-42a3-a5c7-0c03399ea7b9'),('bd799f98-dc88-4d23-96c2-4dc8f82ce078','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8'),('c1adf5a9-9d8e-4a91-bfe1-cbc7da10fd93','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('c284bba6-6745-49c7-aeda-6f17221e07f5','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('c7c95f26-ea74-4fbd-b0eb-2891b82c5cab','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51'),('d30b502e-24c7-42a7-aca6-f18121bd0799','locale','openid-connect','oidc-usermodel-attribute-mapper','8d6621e8-4415-42c7-bb33-ec862ae8a1dd',NULL),('da442812-0559-4fd2-8f4b-8de8bda0c4be','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51'),('e852b068-0354-4f60-a297-72a1c75757d3','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'726367ad-8a82-4b7b-bac9-d61a26d811a2'),('e8df3eb1-8d6d-4918-8461-fb5c4490a570','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'7d0c8f09-81b4-400d-8f13-3ab5df1efa49'),('f88e5baf-5c5e-46b6-87fb-1ebb04b74d7f','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'e5ef44e6-73c6-40cf-a1a0-6a9f035b6e51'),('ff8b1425-24f0-4bdb-a450-8c1ee597b38a','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'5d553e68-7d3a-4e44-8ec3-c4a6bcf9cfd8');
/*!40000 ALTER TABLE `PROTOCOL_MAPPER` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `PROTOCOL_MAPPER_CONFIG`
--

DROP TABLE IF EXISTS `PROTOCOL_MAPPER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `PROTOCOL_MAPPER_CONFIG` (
  `PROTOCOL_MAPPER_ID` varchar(36) NOT NULL,
  `VALUE` longtext,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`PROTOCOL_MAPPER_ID`,`NAME`),
  CONSTRAINT `FK_PMCONFIG` FOREIGN KEY (`PROTOCOL_MAPPER_ID`) REFERENCES `PROTOCOL_MAPPER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `PROTOCOL_MAPPER_CONFIG`
--

LOCK TABLES `PROTOCOL_MAPPER_CONFIG` WRITE;
/*!40000 ALTER TABLE `PROTOCOL_MAPPER_CONFIG` DISABLE KEYS */;
INSERT INTO `PROTOCOL_MAPPER_CONFIG` VALUES ('0adb265e-b511-4d07-8a18-3ce90518d3ab','true','access.token.claim'),('0adb265e-b511-4d07-8a18-3ce90518d3ab','preferred_username','claim.name'),('0adb265e-b511-4d07-8a18-3ce90518d3ab','true','id.token.claim'),('0adb265e-b511-4d07-8a18-3ce90518d3ab','true','introspection.token.claim'),('0adb265e-b511-4d07-8a18-3ce90518d3ab','String','jsonType.label'),('0adb265e-b511-4d07-8a18-3ce90518d3ab','username','user.attribute'),('0adb265e-b511-4d07-8a18-3ce90518d3ab','true','userinfo.token.claim'),('0dfdd4bb-09e4-4c8b-a118-9733cb93d8b7','true','access.token.claim'),('0dfdd4bb-09e4-4c8b-a118-9733cb93d8b7','website','claim.name'),('0dfdd4bb-09e4-4c8b-a118-9733cb93d8b7','true','id.token.claim'),('0dfdd4bb-09e4-4c8b-a118-9733cb93d8b7','true','introspection.token.claim'),('0dfdd4bb-09e4-4c8b-a118-9733cb93d8b7','String','jsonType.label'),('0dfdd4bb-09e4-4c8b-a118-9733cb93d8b7','website','user.attribute'),('0dfdd4bb-09e4-4c8b-a118-9733cb93d8b7','true','userinfo.token.claim'),('18bf2ab5-221e-499d-b07d-08e27baf9d2f','Role','attribute.name'),('18bf2ab5-221e-499d-b07d-08e27baf9d2f','Basic','attribute.nameformat'),('18bf2ab5-221e-499d-b07d-08e27baf9d2f','false','single'),('36890c87-6166-477b-8976-fd29e1e7aadf','true','access.token.claim'),('36890c87-6166-477b-8976-fd29e1e7aadf','locale','claim.name'),('36890c87-6166-477b-8976-fd29e1e7aadf','true','id.token.claim'),('36890c87-6166-477b-8976-fd29e1e7aadf','true','introspection.token.claim'),('36890c87-6166-477b-8976-fd29e1e7aadf','String','jsonType.label'),('36890c87-6166-477b-8976-fd29e1e7aadf','locale','user.attribute'),('36890c87-6166-477b-8976-fd29e1e7aadf','true','userinfo.token.claim'),('3f8ec0db-8c44-43f9-9313-f2e007294fb3','true','access.token.claim'),('3f8ec0db-8c44-43f9-9313-f2e007294fb3','birthdate','claim.name'),('3f8ec0db-8c44-43f9-9313-f2e007294fb3','true','id.token.claim'),('3f8ec0db-8c44-43f9-9313-f2e007294fb3','true','introspection.token.claim'),('3f8ec0db-8c44-43f9-9313-f2e007294fb3','String','jsonType.label'),('3f8ec0db-8c44-43f9-9313-f2e007294fb3','birthdate','user.attribute'),('3f8ec0db-8c44-43f9-9313-f2e007294fb3','true','userinfo.token.claim'),('4b6c5914-140d-4a49-95ff-993c8aed508a','true','access.token.claim'),('4b6c5914-140d-4a49-95ff-993c8aed508a','true','id.token.claim'),('4b6c5914-140d-4a49-95ff-993c8aed508a','true','introspection.token.claim'),('4b6c5914-140d-4a49-95ff-993c8aed508a','country','user.attribute.country'),('4b6c5914-140d-4a49-95ff-993c8aed508a','formatted','user.attribute.formatted'),('4b6c5914-140d-4a49-95ff-993c8aed508a','locality','user.attribute.locality'),('4b6c5914-140d-4a49-95ff-993c8aed508a','postal_code','user.attribute.postal_code'),('4b6c5914-140d-4a49-95ff-993c8aed508a','region','user.attribute.region'),('4b6c5914-140d-4a49-95ff-993c8aed508a','street','user.attribute.street'),('4b6c5914-140d-4a49-95ff-993c8aed508a','true','userinfo.token.claim'),('507509d3-9ef1-413b-9a07-a22673381290','true','access.token.claim'),('507509d3-9ef1-413b-9a07-a22673381290','phone_number_verified','claim.name'),('507509d3-9ef1-413b-9a07-a22673381290','true','id.token.claim'),('507509d3-9ef1-413b-9a07-a22673381290','true','introspection.token.claim'),('507509d3-9ef1-413b-9a07-a22673381290','boolean','jsonType.label'),('507509d3-9ef1-413b-9a07-a22673381290','phoneNumberVerified','user.attribute'),('507509d3-9ef1-413b-9a07-a22673381290','true','userinfo.token.claim'),('5d4a5fe0-8ec5-40bc-a64d-f61aacc636b1','true','access.token.claim'),('5d4a5fe0-8ec5-40bc-a64d-f61aacc636b1','updated_at','claim.name'),('5d4a5fe0-8ec5-40bc-a64d-f61aacc636b1','true','id.token.claim'),('5d4a5fe0-8ec5-40bc-a64d-f61aacc636b1','true','introspection.token.claim'),('5d4a5fe0-8ec5-40bc-a64d-f61aacc636b1','long','jsonType.label'),('5d4a5fe0-8ec5-40bc-a64d-f61aacc636b1','updatedAt','user.attribute'),('5d4a5fe0-8ec5-40bc-a64d-f61aacc636b1','true','userinfo.token.claim'),('687b2d80-79c0-497e-b08b-d7130dfbed9a','true','access.token.claim'),('687b2d80-79c0-497e-b08b-d7130dfbed9a','middle_name','claim.name'),('687b2d80-79c0-497e-b08b-d7130dfbed9a','true','id.token.claim'),('687b2d80-79c0-497e-b08b-d7130dfbed9a','true','introspection.token.claim'),('687b2d80-79c0-497e-b08b-d7130dfbed9a','String','jsonType.label'),('687b2d80-79c0-497e-b08b-d7130dfbed9a','middleName','user.attribute'),('687b2d80-79c0-497e-b08b-d7130dfbed9a','true','userinfo.token.claim'),('696bfe44-de82-4867-90c9-a2536c087b24','true','access.token.claim'),('696bfe44-de82-4867-90c9-a2536c087b24','family_name','claim.name'),('696bfe44-de82-4867-90c9-a2536c087b24','true','id.token.claim'),('696bfe44-de82-4867-90c9-a2536c087b24','true','introspection.token.claim'),('696bfe44-de82-4867-90c9-a2536c087b24','String','jsonType.label'),('696bfe44-de82-4867-90c9-a2536c087b24','lastName','user.attribute'),('696bfe44-de82-4867-90c9-a2536c087b24','true','userinfo.token.claim'),('6dc215ae-baa3-4ad0-9c43-dce2b8105b5f','true','access.token.claim'),('6dc215ae-baa3-4ad0-9c43-dce2b8105b5f','nickname','claim.name'),('6dc215ae-baa3-4ad0-9c43-dce2b8105b5f','true','id.token.claim'),('6dc215ae-baa3-4ad0-9c43-dce2b8105b5f','true','introspection.token.claim'),('6dc215ae-baa3-4ad0-9c43-dce2b8105b5f','String','jsonType.label'),('6dc215ae-baa3-4ad0-9c43-dce2b8105b5f','nickname','user.attribute'),('6dc215ae-baa3-4ad0-9c43-dce2b8105b5f','true','userinfo.token.claim'),('79bdb134-786d-460f-8c01-88ab96b0c419','true','access.token.claim'),('79bdb134-786d-460f-8c01-88ab96b0c419','true','id.token.claim'),('79bdb134-786d-460f-8c01-88ab96b0c419','true','introspection.token.claim'),('8012499b-1441-4025-9503-5c5a9b416692','true','access.token.claim'),('8012499b-1441-4025-9503-5c5a9b416692','profile','claim.name'),('8012499b-1441-4025-9503-5c5a9b416692','true','id.token.claim'),('8012499b-1441-4025-9503-5c5a9b416692','true','introspection.token.claim'),('8012499b-1441-4025-9503-5c5a9b416692','String','jsonType.label'),('8012499b-1441-4025-9503-5c5a9b416692','profile','user.attribute'),('8012499b-1441-4025-9503-5c5a9b416692','true','userinfo.token.claim'),('86d499f5-95bc-4c96-8139-7c583005aca0','true','access.token.claim'),('86d499f5-95bc-4c96-8139-7c583005aca0','true','id.token.claim'),('86d499f5-95bc-4c96-8139-7c583005aca0','true','introspection.token.claim'),('86d499f5-95bc-4c96-8139-7c583005aca0','true','userinfo.token.claim'),('8a7c7454-f13c-4eeb-b929-1b741a417c41','true','access.token.claim'),('8a7c7454-f13c-4eeb-b929-1b741a417c41','groups','claim.name'),('8a7c7454-f13c-4eeb-b929-1b741a417c41','true','id.token.claim'),('8a7c7454-f13c-4eeb-b929-1b741a417c41','true','introspection.token.claim'),('8a7c7454-f13c-4eeb-b929-1b741a417c41','String','jsonType.label'),('8a7c7454-f13c-4eeb-b929-1b741a417c41','true','multivalued'),('8a7c7454-f13c-4eeb-b929-1b741a417c41','foo','user.attribute'),('8bab6b02-212c-4634-a625-e101267d6447','true','access.token.claim'),('8bab6b02-212c-4634-a625-e101267d6447','true','introspection.token.claim'),('b6413723-3a2b-471a-a270-1425c71b102d','true','access.token.claim'),('b6413723-3a2b-471a-a270-1425c71b102d','gender','claim.name'),('b6413723-3a2b-471a-a270-1425c71b102d','true','id.token.claim'),('b6413723-3a2b-471a-a270-1425c71b102d','true','introspection.token.claim'),('b6413723-3a2b-471a-a270-1425c71b102d','String','jsonType.label'),('b6413723-3a2b-471a-a270-1425c71b102d','gender','user.attribute'),('b6413723-3a2b-471a-a270-1425c71b102d','true','userinfo.token.claim'),('ba81db38-5056-4410-8efb-e362262fdaf3','true','access.token.claim'),('ba81db38-5056-4410-8efb-e362262fdaf3','phone_number','claim.name'),('ba81db38-5056-4410-8efb-e362262fdaf3','true','id.token.claim'),('ba81db38-5056-4410-8efb-e362262fdaf3','true','introspection.token.claim'),('ba81db38-5056-4410-8efb-e362262fdaf3','String','jsonType.label'),('ba81db38-5056-4410-8efb-e362262fdaf3','phoneNumber','user.attribute'),('ba81db38-5056-4410-8efb-e362262fdaf3','true','userinfo.token.claim'),('bd799f98-dc88-4d23-96c2-4dc8f82ce078','true','access.token.claim'),('bd799f98-dc88-4d23-96c2-4dc8f82ce078','email','claim.name'),('bd799f98-dc88-4d23-96c2-4dc8f82ce078','true','id.token.claim'),('bd799f98-dc88-4d23-96c2-4dc8f82ce078','true','introspection.token.claim'),('bd799f98-dc88-4d23-96c2-4dc8f82ce078','String','jsonType.label'),('bd799f98-dc88-4d23-96c2-4dc8f82ce078','email','user.attribute'),('bd799f98-dc88-4d23-96c2-4dc8f82ce078','true','userinfo.token.claim'),('c1adf5a9-9d8e-4a91-bfe1-cbc7da10fd93','true','access.token.claim'),('c1adf5a9-9d8e-4a91-bfe1-cbc7da10fd93','given_name','claim.name'),('c1adf5a9-9d8e-4a91-bfe1-cbc7da10fd93','true','id.token.claim'),('c1adf5a9-9d8e-4a91-bfe1-cbc7da10fd93','true','introspection.token.claim'),('c1adf5a9-9d8e-4a91-bfe1-cbc7da10fd93','String','jsonType.label'),('c1adf5a9-9d8e-4a91-bfe1-cbc7da10fd93','firstName','user.attribute'),('c1adf5a9-9d8e-4a91-bfe1-cbc7da10fd93','true','userinfo.token.claim'),('c284bba6-6745-49c7-aeda-6f17221e07f5','true','access.token.claim'),('c284bba6-6745-49c7-aeda-6f17221e07f5','picture','claim.name'),('c284bba6-6745-49c7-aeda-6f17221e07f5','true','id.token.claim'),('c284bba6-6745-49c7-aeda-6f17221e07f5','true','introspection.token.claim'),('c284bba6-6745-49c7-aeda-6f17221e07f5','String','jsonType.label'),('c284bba6-6745-49c7-aeda-6f17221e07f5','picture','user.attribute'),('c284bba6-6745-49c7-aeda-6f17221e07f5','true','userinfo.token.claim'),('c7c95f26-ea74-4fbd-b0eb-2891b82c5cab','true','access.token.claim'),('c7c95f26-ea74-4fbd-b0eb-2891b82c5cab','resource_access.${client_id}.roles','claim.name'),('c7c95f26-ea74-4fbd-b0eb-2891b82c5cab','true','introspection.token.claim'),('c7c95f26-ea74-4fbd-b0eb-2891b82c5cab','String','jsonType.label'),('c7c95f26-ea74-4fbd-b0eb-2891b82c5cab','true','multivalued'),('c7c95f26-ea74-4fbd-b0eb-2891b82c5cab','foo','user.attribute'),('d30b502e-24c7-42a7-aca6-f18121bd0799','true','access.token.claim'),('d30b502e-24c7-42a7-aca6-f18121bd0799','locale','claim.name'),('d30b502e-24c7-42a7-aca6-f18121bd0799','true','id.token.claim'),('d30b502e-24c7-42a7-aca6-f18121bd0799','true','introspection.token.claim'),('d30b502e-24c7-42a7-aca6-f18121bd0799','String','jsonType.label'),('d30b502e-24c7-42a7-aca6-f18121bd0799','locale','user.attribute'),('d30b502e-24c7-42a7-aca6-f18121bd0799','true','userinfo.token.claim'),('da442812-0559-4fd2-8f4b-8de8bda0c4be','true','access.token.claim'),('da442812-0559-4fd2-8f4b-8de8bda0c4be','true','introspection.token.claim'),('e852b068-0354-4f60-a297-72a1c75757d3','true','access.token.claim'),('e852b068-0354-4f60-a297-72a1c75757d3','zoneinfo','claim.name'),('e852b068-0354-4f60-a297-72a1c75757d3','true','id.token.claim'),('e852b068-0354-4f60-a297-72a1c75757d3','true','introspection.token.claim'),('e852b068-0354-4f60-a297-72a1c75757d3','String','jsonType.label'),('e852b068-0354-4f60-a297-72a1c75757d3','zoneinfo','user.attribute'),('e852b068-0354-4f60-a297-72a1c75757d3','true','userinfo.token.claim'),('e8df3eb1-8d6d-4918-8461-fb5c4490a570','true','access.token.claim'),('e8df3eb1-8d6d-4918-8461-fb5c4490a570','upn','claim.name'),('e8df3eb1-8d6d-4918-8461-fb5c4490a570','true','id.token.claim'),('e8df3eb1-8d6d-4918-8461-fb5c4490a570','true','introspection.token.claim'),('e8df3eb1-8d6d-4918-8461-fb5c4490a570','String','jsonType.label'),('e8df3eb1-8d6d-4918-8461-fb5c4490a570','username','user.attribute'),('e8df3eb1-8d6d-4918-8461-fb5c4490a570','true','userinfo.token.claim'),('f88e5baf-5c5e-46b6-87fb-1ebb04b74d7f','true','access.token.claim'),('f88e5baf-5c5e-46b6-87fb-1ebb04b74d7f','realm_access.roles','claim.name'),('f88e5baf-5c5e-46b6-87fb-1ebb04b74d7f','true','introspection.token.claim'),('f88e5baf-5c5e-46b6-87fb-1ebb04b74d7f','String','jsonType.label'),('f88e5baf-5c5e-46b6-87fb-1ebb04b74d7f','true','multivalued'),('f88e5baf-5c5e-46b6-87fb-1ebb04b74d7f','foo','user.attribute'),('ff8b1425-24f0-4bdb-a450-8c1ee597b38a','true','access.token.claim'),('ff8b1425-24f0-4bdb-a450-8c1ee597b38a','email_verified','claim.name'),('ff8b1425-24f0-4bdb-a450-8c1ee597b38a','true','id.token.claim'),('ff8b1425-24f0-4bdb-a450-8c1ee597b38a','true','introspection.token.claim'),('ff8b1425-24f0-4bdb-a450-8c1ee597b38a','boolean','jsonType.label'),('ff8b1425-24f0-4bdb-a450-8c1ee597b38a','emailVerified','user.attribute'),('ff8b1425-24f0-4bdb-a450-8c1ee597b38a','true','userinfo.token.claim');
/*!40000 ALTER TABLE `PROTOCOL_MAPPER_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REALM`
--

DROP TABLE IF EXISTS `REALM`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM` (
  `ID` varchar(36) NOT NULL,
  `ACCESS_CODE_LIFESPAN` int DEFAULT NULL,
  `USER_ACTION_LIFESPAN` int DEFAULT NULL,
  `ACCESS_TOKEN_LIFESPAN` int DEFAULT NULL,
  `ACCOUNT_THEME` varchar(255) DEFAULT NULL,
  `ADMIN_THEME` varchar(255) DEFAULT NULL,
  `EMAIL_THEME` varchar(255) DEFAULT NULL,
  `ENABLED` tinyint NOT NULL DEFAULT '0',
  `EVENTS_ENABLED` tinyint NOT NULL DEFAULT '0',
  `EVENTS_EXPIRATION` bigint DEFAULT NULL,
  `LOGIN_THEME` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int DEFAULT NULL,
  `PASSWORD_POLICY` text,
  `REGISTRATION_ALLOWED` tinyint NOT NULL DEFAULT '0',
  `REMEMBER_ME` tinyint NOT NULL DEFAULT '0',
  `RESET_PASSWORD_ALLOWED` tinyint NOT NULL DEFAULT '0',
  `SOCIAL` tinyint NOT NULL DEFAULT '0',
  `SSL_REQUIRED` varchar(255) DEFAULT NULL,
  `SSO_IDLE_TIMEOUT` int DEFAULT NULL,
  `SSO_MAX_LIFESPAN` int DEFAULT NULL,
  `UPDATE_PROFILE_ON_SOC_LOGIN` tinyint NOT NULL DEFAULT '0',
  `VERIFY_EMAIL` tinyint NOT NULL DEFAULT '0',
  `MASTER_ADMIN_CLIENT` varchar(36) DEFAULT NULL,
  `LOGIN_LIFESPAN` int DEFAULT NULL,
  `INTERNATIONALIZATION_ENABLED` tinyint NOT NULL DEFAULT '0',
  `DEFAULT_LOCALE` varchar(255) DEFAULT NULL,
  `REG_EMAIL_AS_USERNAME` tinyint NOT NULL DEFAULT '0',
  `ADMIN_EVENTS_ENABLED` tinyint NOT NULL DEFAULT '0',
  `ADMIN_EVENTS_DETAILS_ENABLED` tinyint NOT NULL DEFAULT '0',
  `EDIT_USERNAME_ALLOWED` tinyint NOT NULL DEFAULT '0',
  `OTP_POLICY_COUNTER` int DEFAULT '0',
  `OTP_POLICY_WINDOW` int DEFAULT '1',
  `OTP_POLICY_PERIOD` int DEFAULT '30',
  `OTP_POLICY_DIGITS` int DEFAULT '6',
  `OTP_POLICY_ALG` varchar(36) DEFAULT 'HmacSHA1',
  `OTP_POLICY_TYPE` varchar(36) DEFAULT 'totp',
  `BROWSER_FLOW` varchar(36) DEFAULT NULL,
  `REGISTRATION_FLOW` varchar(36) DEFAULT NULL,
  `DIRECT_GRANT_FLOW` varchar(36) DEFAULT NULL,
  `RESET_CREDENTIALS_FLOW` varchar(36) DEFAULT NULL,
  `CLIENT_AUTH_FLOW` varchar(36) DEFAULT NULL,
  `OFFLINE_SESSION_IDLE_TIMEOUT` int DEFAULT '0',
  `REVOKE_REFRESH_TOKEN` tinyint NOT NULL DEFAULT '0',
  `ACCESS_TOKEN_LIFE_IMPLICIT` int DEFAULT '0',
  `LOGIN_WITH_EMAIL_ALLOWED` tinyint NOT NULL DEFAULT '1',
  `DUPLICATE_EMAILS_ALLOWED` tinyint NOT NULL DEFAULT '0',
  `DOCKER_AUTH_FLOW` varchar(36) DEFAULT NULL,
  `REFRESH_TOKEN_MAX_REUSE` int DEFAULT '0',
  `ALLOW_USER_MANAGED_ACCESS` tinyint NOT NULL DEFAULT '0',
  `SSO_MAX_LIFESPAN_REMEMBER_ME` int NOT NULL,
  `SSO_IDLE_TIMEOUT_REMEMBER_ME` int NOT NULL,
  `DEFAULT_ROLE` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_ORVSDMLA56612EAEFIQ6WL5OI` (`NAME`),
  KEY `IDX_REALM_MASTER_ADM_CLI` (`MASTER_ADMIN_CLIENT`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM`
--

LOCK TABLES `REALM` WRITE;
/*!40000 ALTER TABLE `REALM` DISABLE KEYS */;
INSERT INTO `REALM` VALUES ('619e83b1-225f-4422-ae18-1418fa9deba3',60,300,60,NULL,NULL,NULL,1,0,0,NULL,'master',0,NULL,0,0,0,0,'EXTERNAL',1800,36000,0,0,'ba4e278c-041a-4e32-a434-202fca2a9da8',1800,0,NULL,0,0,0,0,0,1,30,6,'HmacSHA1','totp','ab1948e3-8add-4858-8311-ee47f37c9ec7','48c77dd6-5ace-4e8a-8474-1f14c68fb8a8','1aa88843-5fa7-40e9-90c1-40a9751f95fc','6ed0fcc5-8f44-4a1d-8e9a-ec848e2f40dc','6466b8b4-6f69-4760-aed0-7f7f07723a26',2592000,0,900,1,0,'cfe90eac-0988-4fd0-87ff-5d50a5f0c98d',0,0,0,0,'b4a4b1a7-93f9-499b-859e-089e1f38dabf');
/*!40000 ALTER TABLE `REALM` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REALM_ATTRIBUTE`
--

DROP TABLE IF EXISTS `REALM_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_ATTRIBUTE` (
  `NAME` varchar(255) NOT NULL,
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci,
  PRIMARY KEY (`NAME`,`REALM_ID`),
  KEY `IDX_REALM_ATTR_REALM` (`REALM_ID`),
  CONSTRAINT `FK_8SHXD6L3E9ATQUKACXGPFFPTW` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_ATTRIBUTE`
--

LOCK TABLES `REALM_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `REALM_ATTRIBUTE` DISABLE KEYS */;
INSERT INTO `REALM_ATTRIBUTE` VALUES ('_browser_header.contentSecurityPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),('_browser_header.contentSecurityPolicyReportOnly','619e83b1-225f-4422-ae18-1418fa9deba3',''),('_browser_header.referrerPolicy','619e83b1-225f-4422-ae18-1418fa9deba3','no-referrer'),('_browser_header.strictTransportSecurity','619e83b1-225f-4422-ae18-1418fa9deba3','max-age=31536000; includeSubDomains'),('_browser_header.xContentTypeOptions','619e83b1-225f-4422-ae18-1418fa9deba3','nosniff'),('_browser_header.xFrameOptions','619e83b1-225f-4422-ae18-1418fa9deba3','SAMEORIGIN'),('_browser_header.xRobotsTag','619e83b1-225f-4422-ae18-1418fa9deba3','none'),('_browser_header.xXSSProtection','619e83b1-225f-4422-ae18-1418fa9deba3','1; mode=block'),('bruteForceProtected','619e83b1-225f-4422-ae18-1418fa9deba3','false'),('defaultSignatureAlgorithm','619e83b1-225f-4422-ae18-1418fa9deba3','RS256'),('displayName','619e83b1-225f-4422-ae18-1418fa9deba3','Keycloak'),('displayNameHtml','619e83b1-225f-4422-ae18-1418fa9deba3','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),('failureFactor','619e83b1-225f-4422-ae18-1418fa9deba3','30'),('firstBrokerLoginFlowId','619e83b1-225f-4422-ae18-1418fa9deba3','621bd88e-ca59-4ec3-9559-044af2a4e20a'),('maxDeltaTimeSeconds','619e83b1-225f-4422-ae18-1418fa9deba3','43200'),('maxFailureWaitSeconds','619e83b1-225f-4422-ae18-1418fa9deba3','900'),('maxTemporaryLockouts','619e83b1-225f-4422-ae18-1418fa9deba3','0'),('minimumQuickLoginWaitSeconds','619e83b1-225f-4422-ae18-1418fa9deba3','60'),('offlineSessionMaxLifespan','619e83b1-225f-4422-ae18-1418fa9deba3','5184000'),('offlineSessionMaxLifespanEnabled','619e83b1-225f-4422-ae18-1418fa9deba3','false'),('permanentLockout','619e83b1-225f-4422-ae18-1418fa9deba3','false'),('quickLoginCheckMilliSeconds','619e83b1-225f-4422-ae18-1418fa9deba3','1000'),('realmReusableOtpCode','619e83b1-225f-4422-ae18-1418fa9deba3','false'),('waitIncrementSeconds','619e83b1-225f-4422-ae18-1418fa9deba3','60');
/*!40000 ALTER TABLE `REALM_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REALM_DEFAULT_GROUPS`
--

DROP TABLE IF EXISTS `REALM_DEFAULT_GROUPS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_DEFAULT_GROUPS` (
  `REALM_ID` varchar(36) NOT NULL,
  `GROUP_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`GROUP_ID`),
  UNIQUE KEY `CON_GROUP_ID_DEF_GROUPS` (`GROUP_ID`),
  KEY `IDX_REALM_DEF_GRP_REALM` (`REALM_ID`),
  CONSTRAINT `FK_DEF_GROUPS_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_DEFAULT_GROUPS`
--

LOCK TABLES `REALM_DEFAULT_GROUPS` WRITE;
/*!40000 ALTER TABLE `REALM_DEFAULT_GROUPS` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_DEFAULT_GROUPS` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REALM_ENABLED_EVENT_TYPES`
--

DROP TABLE IF EXISTS `REALM_ENABLED_EVENT_TYPES`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_ENABLED_EVENT_TYPES` (
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`VALUE`),
  KEY `IDX_REALM_EVT_TYPES_REALM` (`REALM_ID`),
  CONSTRAINT `FK_H846O4H0W8EPX5NWEDRF5Y69J` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_ENABLED_EVENT_TYPES`
--

LOCK TABLES `REALM_ENABLED_EVENT_TYPES` WRITE;
/*!40000 ALTER TABLE `REALM_ENABLED_EVENT_TYPES` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_ENABLED_EVENT_TYPES` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REALM_EVENTS_LISTENERS`
--

DROP TABLE IF EXISTS `REALM_EVENTS_LISTENERS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_EVENTS_LISTENERS` (
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`VALUE`),
  KEY `IDX_REALM_EVT_LIST_REALM` (`REALM_ID`),
  CONSTRAINT `FK_H846O4H0W8EPX5NXEV9F5Y69J` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_EVENTS_LISTENERS`
--

LOCK TABLES `REALM_EVENTS_LISTENERS` WRITE;
/*!40000 ALTER TABLE `REALM_EVENTS_LISTENERS` DISABLE KEYS */;
INSERT INTO `REALM_EVENTS_LISTENERS` VALUES ('619e83b1-225f-4422-ae18-1418fa9deba3','jboss-logging');
/*!40000 ALTER TABLE `REALM_EVENTS_LISTENERS` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REALM_LOCALIZATIONS`
--

DROP TABLE IF EXISTS `REALM_LOCALIZATIONS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_LOCALIZATIONS` (
  `REALM_ID` varchar(255) NOT NULL,
  `LOCALE` varchar(255) NOT NULL,
  `TEXTS` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci NOT NULL,
  PRIMARY KEY (`REALM_ID`,`LOCALE`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_LOCALIZATIONS`
--

LOCK TABLES `REALM_LOCALIZATIONS` WRITE;
/*!40000 ALTER TABLE `REALM_LOCALIZATIONS` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_LOCALIZATIONS` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REALM_REQUIRED_CREDENTIAL`
--

DROP TABLE IF EXISTS `REALM_REQUIRED_CREDENTIAL`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_REQUIRED_CREDENTIAL` (
  `TYPE` varchar(255) NOT NULL,
  `FORM_LABEL` varchar(255) DEFAULT NULL,
  `INPUT` tinyint NOT NULL DEFAULT '0',
  `SECRET` tinyint NOT NULL DEFAULT '0',
  `REALM_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`TYPE`),
  CONSTRAINT `FK_5HG65LYBEVAVKQFKI3KPONH9V` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_REQUIRED_CREDENTIAL`
--

LOCK TABLES `REALM_REQUIRED_CREDENTIAL` WRITE;
/*!40000 ALTER TABLE `REALM_REQUIRED_CREDENTIAL` DISABLE KEYS */;
INSERT INTO `REALM_REQUIRED_CREDENTIAL` VALUES ('password','password',1,1,'619e83b1-225f-4422-ae18-1418fa9deba3');
/*!40000 ALTER TABLE `REALM_REQUIRED_CREDENTIAL` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REALM_SMTP_CONFIG`
--

DROP TABLE IF EXISTS `REALM_SMTP_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_SMTP_CONFIG` (
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`NAME`),
  CONSTRAINT `FK_70EJ8XDXGXD0B9HH6180IRR0O` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_SMTP_CONFIG`
--

LOCK TABLES `REALM_SMTP_CONFIG` WRITE;
/*!40000 ALTER TABLE `REALM_SMTP_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_SMTP_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REALM_SUPPORTED_LOCALES`
--

DROP TABLE IF EXISTS `REALM_SUPPORTED_LOCALES`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REALM_SUPPORTED_LOCALES` (
  `REALM_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`REALM_ID`,`VALUE`),
  KEY `IDX_REALM_SUPP_LOCAL_REALM` (`REALM_ID`),
  CONSTRAINT `FK_SUPPORTED_LOCALES_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REALM_SUPPORTED_LOCALES`
--

LOCK TABLES `REALM_SUPPORTED_LOCALES` WRITE;
/*!40000 ALTER TABLE `REALM_SUPPORTED_LOCALES` DISABLE KEYS */;
/*!40000 ALTER TABLE `REALM_SUPPORTED_LOCALES` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REDIRECT_URIS`
--

DROP TABLE IF EXISTS `REDIRECT_URIS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REDIRECT_URIS` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`VALUE`),
  KEY `IDX_REDIR_URI_CLIENT` (`CLIENT_ID`),
  CONSTRAINT `FK_1BURS8PB4OUJ97H5WUPPAHV9F` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REDIRECT_URIS`
--

LOCK TABLES `REDIRECT_URIS` WRITE;
/*!40000 ALTER TABLE `REDIRECT_URIS` DISABLE KEYS */;
INSERT INTO `REDIRECT_URIS` VALUES ('12773ecd-f4a4-4b10-8c37-ee1830e741e7','/realms/master/account/*'),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','/realms/master/account/*'),('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','/admin/master/console/*');
/*!40000 ALTER TABLE `REDIRECT_URIS` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REQUIRED_ACTION_CONFIG`
--

DROP TABLE IF EXISTS `REQUIRED_ACTION_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REQUIRED_ACTION_CONFIG` (
  `REQUIRED_ACTION_ID` varchar(36) NOT NULL,
  `VALUE` longtext,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`REQUIRED_ACTION_ID`,`NAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REQUIRED_ACTION_CONFIG`
--

LOCK TABLES `REQUIRED_ACTION_CONFIG` WRITE;
/*!40000 ALTER TABLE `REQUIRED_ACTION_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `REQUIRED_ACTION_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `REQUIRED_ACTION_PROVIDER`
--

DROP TABLE IF EXISTS `REQUIRED_ACTION_PROVIDER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REQUIRED_ACTION_PROVIDER` (
  `ID` varchar(36) NOT NULL,
  `ALIAS` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `ENABLED` tinyint NOT NULL DEFAULT '0',
  `DEFAULT_ACTION` tinyint NOT NULL DEFAULT '0',
  `PROVIDER_ID` varchar(255) DEFAULT NULL,
  `PRIORITY` int DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_REQ_ACT_PROV_REALM` (`REALM_ID`),
  CONSTRAINT `FK_REQ_ACT_REALM` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REQUIRED_ACTION_PROVIDER`
--

LOCK TABLES `REQUIRED_ACTION_PROVIDER` WRITE;
/*!40000 ALTER TABLE `REQUIRED_ACTION_PROVIDER` DISABLE KEYS */;
INSERT INTO `REQUIRED_ACTION_PROVIDER` VALUES ('243ce320-a5b9-4413-86f9-575c303452e7','TERMS_AND_CONDITIONS','Terms and Conditions','619e83b1-225f-4422-ae18-1418fa9deba3',0,0,'TERMS_AND_CONDITIONS',20),('35ebaa31-b0f7-44b2-b01d-22bc16202507','VERIFY_PROFILE','Verify Profile','619e83b1-225f-4422-ae18-1418fa9deba3',1,0,'VERIFY_PROFILE',90),('38ecbb33-2d29-401c-9145-f37afe73c1b8','webauthn-register-passwordless','Webauthn Register Passwordless','619e83b1-225f-4422-ae18-1418fa9deba3',1,0,'webauthn-register-passwordless',80),('62d65fbe-671b-4939-a161-2344caa31ce8','webauthn-register','Webauthn Register','619e83b1-225f-4422-ae18-1418fa9deba3',1,0,'webauthn-register',70),('7f77aaba-b736-4979-97ad-23805edb800c','update_user_locale','Update User Locale','619e83b1-225f-4422-ae18-1418fa9deba3',1,0,'update_user_locale',1000),('abe942fd-6ce8-42bc-9b06-82e7223d373f','UPDATE_PASSWORD','Update Password','619e83b1-225f-4422-ae18-1418fa9deba3',1,0,'UPDATE_PASSWORD',30),('c0568a8b-30d9-4d53-9fea-37591298c043','VERIFY_EMAIL','Verify Email','619e83b1-225f-4422-ae18-1418fa9deba3',1,0,'VERIFY_EMAIL',50),('cefd5c3f-544f-4420-b64d-d09e0c1cc02c','CONFIGURE_TOTP','Configure OTP','619e83b1-225f-4422-ae18-1418fa9deba3',1,0,'CONFIGURE_TOTP',10),('e9018b3a-f92a-407e-85d2-8d9f39efa44d','UPDATE_PROFILE','Update Profile','619e83b1-225f-4422-ae18-1418fa9deba3',1,0,'UPDATE_PROFILE',40),('ea52d41b-e10a-4cfb-b66b-aeebc51039a7','delete_credential','Delete Credential','619e83b1-225f-4422-ae18-1418fa9deba3',1,0,'delete_credential',100),('fa1d9b8c-054f-47b0-b3cb-0bc1c24d4b46','delete_account','Delete Account','619e83b1-225f-4422-ae18-1418fa9deba3',0,0,'delete_account',60);
/*!40000 ALTER TABLE `REQUIRED_ACTION_PROVIDER` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `RESOURCE_ATTRIBUTE`
--

DROP TABLE IF EXISTS `RESOURCE_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_ATTRIBUTE` (
  `ID` varchar(36) NOT NULL DEFAULT 'sybase-needs-something-here',
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `RESOURCE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ID`),
  KEY `FK_5HRM2VLF9QL5FU022KQEPOVBR` (`RESOURCE_ID`),
  CONSTRAINT `FK_5HRM2VLF9QL5FU022KQEPOVBR` FOREIGN KEY (`RESOURCE_ID`) REFERENCES `RESOURCE_SERVER_RESOURCE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_ATTRIBUTE`
--

LOCK TABLES `RESOURCE_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `RESOURCE_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `RESOURCE_POLICY`
--

DROP TABLE IF EXISTS `RESOURCE_POLICY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_POLICY` (
  `RESOURCE_ID` varchar(36) NOT NULL,
  `POLICY_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`RESOURCE_ID`,`POLICY_ID`),
  KEY `IDX_RES_POLICY_POLICY` (`POLICY_ID`),
  CONSTRAINT `FK_FRSRPOS53XCX4WNKOG82SSRFY` FOREIGN KEY (`RESOURCE_ID`) REFERENCES `RESOURCE_SERVER_RESOURCE` (`ID`),
  CONSTRAINT `FK_FRSRPP213XCX4WNKOG82SSRFY` FOREIGN KEY (`POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_POLICY`
--

LOCK TABLES `RESOURCE_POLICY` WRITE;
/*!40000 ALTER TABLE `RESOURCE_POLICY` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_POLICY` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `RESOURCE_SCOPE`
--

DROP TABLE IF EXISTS `RESOURCE_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SCOPE` (
  `RESOURCE_ID` varchar(36) NOT NULL,
  `SCOPE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`RESOURCE_ID`,`SCOPE_ID`),
  KEY `IDX_RES_SCOPE_SCOPE` (`SCOPE_ID`),
  CONSTRAINT `FK_FRSRPOS13XCX4WNKOG82SSRFY` FOREIGN KEY (`RESOURCE_ID`) REFERENCES `RESOURCE_SERVER_RESOURCE` (`ID`),
  CONSTRAINT `FK_FRSRPS213XCX4WNKOG82SSRFY` FOREIGN KEY (`SCOPE_ID`) REFERENCES `RESOURCE_SERVER_SCOPE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SCOPE`
--

LOCK TABLES `RESOURCE_SCOPE` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SCOPE` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `RESOURCE_SERVER`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SERVER` (
  `ID` varchar(36) NOT NULL,
  `ALLOW_RS_REMOTE_MGMT` tinyint NOT NULL DEFAULT '0',
  `POLICY_ENFORCE_MODE` tinyint DEFAULT NULL,
  `DECISION_STRATEGY` tinyint NOT NULL DEFAULT '1',
  PRIMARY KEY (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER`
--

LOCK TABLES `RESOURCE_SERVER` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `RESOURCE_SERVER_PERM_TICKET`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER_PERM_TICKET`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SERVER_PERM_TICKET` (
  `ID` varchar(36) NOT NULL,
  `OWNER` varchar(255) DEFAULT NULL,
  `REQUESTER` varchar(255) DEFAULT NULL,
  `CREATED_TIMESTAMP` bigint NOT NULL,
  `GRANTED_TIMESTAMP` bigint DEFAULT NULL,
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER_PERM_TICKET`
--

LOCK TABLES `RESOURCE_SERVER_PERM_TICKET` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER_PERM_TICKET` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER_PERM_TICKET` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `RESOURCE_SERVER_POLICY`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER_POLICY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SERVER_POLICY` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `TYPE` varchar(255) NOT NULL,
  `DECISION_STRATEGY` tinyint DEFAULT NULL,
  `LOGIC` tinyint DEFAULT NULL,
  `RESOURCE_SERVER_ID` varchar(36) DEFAULT NULL,
  `OWNER` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_FRSRPT700S9V50BU18WS5HA6` (`NAME`,`RESOURCE_SERVER_ID`),
  KEY `IDX_RES_SERV_POL_RES_SERV` (`RESOURCE_SERVER_ID`),
  CONSTRAINT `FK_FRSRPO213XCX4WNKOG82SSRFY` FOREIGN KEY (`RESOURCE_SERVER_ID`) REFERENCES `RESOURCE_SERVER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER_POLICY`
--

LOCK TABLES `RESOURCE_SERVER_POLICY` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER_POLICY` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER_POLICY` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `RESOURCE_SERVER_RESOURCE`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER_RESOURCE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_SERVER_RESOURCE` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `TYPE` varchar(255) DEFAULT NULL,
  `ICON_URI` varchar(255) DEFAULT NULL,
  `OWNER` varchar(255) DEFAULT NULL,
  `RESOURCE_SERVER_ID` varchar(36) DEFAULT NULL,
  `OWNER_MANAGED_ACCESS` tinyint NOT NULL DEFAULT '0',
  `DISPLAY_NAME` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_FRSR6T700S9V50BU18WS5HA6` (`NAME`,`OWNER`,`RESOURCE_SERVER_ID`),
  KEY `IDX_RES_SRV_RES_RES_SRV` (`RESOURCE_SERVER_ID`),
  CONSTRAINT `FK_FRSRHO213XCX4WNKOG82SSRFY` FOREIGN KEY (`RESOURCE_SERVER_ID`) REFERENCES `RESOURCE_SERVER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER_RESOURCE`
--

LOCK TABLES `RESOURCE_SERVER_RESOURCE` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER_RESOURCE` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER_RESOURCE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `RESOURCE_SERVER_SCOPE`
--

DROP TABLE IF EXISTS `RESOURCE_SERVER_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_SERVER_SCOPE`
--

LOCK TABLES `RESOURCE_SERVER_SCOPE` WRITE;
/*!40000 ALTER TABLE `RESOURCE_SERVER_SCOPE` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_SERVER_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `RESOURCE_URIS`
--

DROP TABLE IF EXISTS `RESOURCE_URIS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `RESOURCE_URIS` (
  `RESOURCE_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`RESOURCE_ID`,`VALUE`),
  CONSTRAINT `FK_RESOURCE_SERVER_URIS` FOREIGN KEY (`RESOURCE_ID`) REFERENCES `RESOURCE_SERVER_RESOURCE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `RESOURCE_URIS`
--

LOCK TABLES `RESOURCE_URIS` WRITE;
/*!40000 ALTER TABLE `RESOURCE_URIS` DISABLE KEYS */;
/*!40000 ALTER TABLE `RESOURCE_URIS` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `ROLE_ATTRIBUTE`
--

DROP TABLE IF EXISTS `ROLE_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `ROLE_ATTRIBUTE` (
  `ID` varchar(36) NOT NULL,
  `ROLE_ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_ROLE_ATTRIBUTE` (`ROLE_ID`),
  CONSTRAINT `FK_ROLE_ATTRIBUTE_ID` FOREIGN KEY (`ROLE_ID`) REFERENCES `KEYCLOAK_ROLE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ROLE_ATTRIBUTE`
--

LOCK TABLES `ROLE_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `ROLE_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `ROLE_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `SCOPE_MAPPING`
--

DROP TABLE IF EXISTS `SCOPE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `SCOPE_MAPPING` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `ROLE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`ROLE_ID`),
  KEY `IDX_SCOPE_MAPPING_ROLE` (`ROLE_ID`),
  CONSTRAINT `FK_OUSE064PLMLR732LXJCN1Q5F1` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `SCOPE_MAPPING`
--

LOCK TABLES `SCOPE_MAPPING` WRITE;
/*!40000 ALTER TABLE `SCOPE_MAPPING` DISABLE KEYS */;
INSERT INTO `SCOPE_MAPPING` VALUES ('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','35423776-df23-4b9a-b9fd-4f50bbfc730c'),('22c6c3f5-6b35-47f6-931d-52cd006fd7d0','492b6a0a-de54-4a69-9500-21395795315b');
/*!40000 ALTER TABLE `SCOPE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `SCOPE_POLICY`
--

DROP TABLE IF EXISTS `SCOPE_POLICY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `SCOPE_POLICY` (
  `SCOPE_ID` varchar(36) NOT NULL,
  `POLICY_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`SCOPE_ID`,`POLICY_ID`),
  KEY `IDX_SCOPE_POLICY_POLICY` (`POLICY_ID`),
  CONSTRAINT `FK_FRSRASP13XCX4WNKOG82SSRFY` FOREIGN KEY (`POLICY_ID`) REFERENCES `RESOURCE_SERVER_POLICY` (`ID`),
  CONSTRAINT `FK_FRSRPASS3XCX4WNKOG82SSRFY` FOREIGN KEY (`SCOPE_ID`) REFERENCES `RESOURCE_SERVER_SCOPE` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `SCOPE_POLICY`
--

LOCK TABLES `SCOPE_POLICY` WRITE;
/*!40000 ALTER TABLE `SCOPE_POLICY` DISABLE KEYS */;
/*!40000 ALTER TABLE `SCOPE_POLICY` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USERNAME_LOGIN_FAILURE`
--

DROP TABLE IF EXISTS `USERNAME_LOGIN_FAILURE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USERNAME_LOGIN_FAILURE` (
  `REALM_ID` varchar(36) NOT NULL,
  `USERNAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci NOT NULL,
  `FAILED_LOGIN_NOT_BEFORE` int DEFAULT NULL,
  `LAST_FAILURE` bigint DEFAULT NULL,
  `LAST_IP_FAILURE` varchar(255) DEFAULT NULL,
  `NUM_FAILURES` int DEFAULT NULL,
  PRIMARY KEY (`REALM_ID`,`USERNAME`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USERNAME_LOGIN_FAILURE`
--

LOCK TABLES `USERNAME_LOGIN_FAILURE` WRITE;
/*!40000 ALTER TABLE `USERNAME_LOGIN_FAILURE` DISABLE KEYS */;
/*!40000 ALTER TABLE `USERNAME_LOGIN_FAILURE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_ATTRIBUTE`
--

DROP TABLE IF EXISTS `USER_ATTRIBUTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_ATTRIBUTE` (
  `NAME` varchar(255) NOT NULL,
  `VALUE` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `USER_ID` varchar(36) NOT NULL,
  `ID` varchar(36) NOT NULL DEFAULT 'sybase-needs-something-here',
  `LONG_VALUE_HASH` binary(64) DEFAULT NULL,
  `LONG_VALUE_HASH_LOWER_CASE` binary(64) DEFAULT NULL,
  `LONG_VALUE` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci,
  PRIMARY KEY (`ID`),
  KEY `IDX_USER_ATTRIBUTE` (`USER_ID`),
  KEY `IDX_USER_ATTRIBUTE_NAME` (`NAME`,`VALUE`),
  KEY `USER_ATTR_LONG_VALUES` (`LONG_VALUE_HASH`,`NAME`),
  KEY `USER_ATTR_LONG_VALUES_LOWER_CASE` (`LONG_VALUE_HASH_LOWER_CASE`,`NAME`),
  CONSTRAINT `FK_5HRM2VLF9QL5FU043KQEPOVBR` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_ATTRIBUTE`
--

LOCK TABLES `USER_ATTRIBUTE` WRITE;
/*!40000 ALTER TABLE `USER_ATTRIBUTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_ATTRIBUTE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_CONSENT`
--

DROP TABLE IF EXISTS `USER_CONSENT`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_CONSENT` (
  `ID` varchar(36) NOT NULL,
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `USER_ID` varchar(36) NOT NULL,
  `CREATED_DATE` bigint DEFAULT NULL,
  `LAST_UPDATED_DATE` bigint DEFAULT NULL,
  `CLIENT_STORAGE_PROVIDER` varchar(36) DEFAULT NULL,
  `EXTERNAL_CLIENT_ID` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_JKUWUVD56ONTGSUHOGM8UEWRT` (`CLIENT_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`USER_ID`),
  KEY `IDX_USER_CONSENT` (`USER_ID`),
  CONSTRAINT `FK_GRNTCSNT_USER` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_CONSENT`
--

LOCK TABLES `USER_CONSENT` WRITE;
/*!40000 ALTER TABLE `USER_CONSENT` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_CONSENT` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_CONSENT_CLIENT_SCOPE`
--

DROP TABLE IF EXISTS `USER_CONSENT_CLIENT_SCOPE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_CONSENT_CLIENT_SCOPE` (
  `USER_CONSENT_ID` varchar(36) NOT NULL,
  `SCOPE_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`USER_CONSENT_ID`,`SCOPE_ID`),
  KEY `IDX_USCONSENT_CLSCOPE` (`USER_CONSENT_ID`),
  CONSTRAINT `FK_GRNTCSNT_CLSC_USC` FOREIGN KEY (`USER_CONSENT_ID`) REFERENCES `USER_CONSENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_CONSENT_CLIENT_SCOPE`
--

LOCK TABLES `USER_CONSENT_CLIENT_SCOPE` WRITE;
/*!40000 ALTER TABLE `USER_CONSENT_CLIENT_SCOPE` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_CONSENT_CLIENT_SCOPE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_ENTITY`
--

DROP TABLE IF EXISTS `USER_ENTITY`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_ENTITY` (
  `ID` varchar(36) NOT NULL,
  `EMAIL` varchar(255) DEFAULT NULL,
  `EMAIL_CONSTRAINT` varchar(255) DEFAULT NULL,
  `EMAIL_VERIFIED` tinyint NOT NULL DEFAULT '0',
  `ENABLED` tinyint NOT NULL DEFAULT '0',
  `FEDERATION_LINK` varchar(255) DEFAULT NULL,
  `FIRST_NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `LAST_NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `USERNAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `CREATED_TIMESTAMP` bigint DEFAULT NULL,
  `SERVICE_ACCOUNT_CLIENT_LINK` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int NOT NULL DEFAULT '0',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_DYKN684SL8UP1CRFEI6ECKHD7` (`REALM_ID`,`EMAIL_CONSTRAINT`),
  UNIQUE KEY `UK_RU8TT6T700S9V50BU18WS5HA6` (`REALM_ID`,`USERNAME`),
  KEY `IDX_USER_EMAIL` (`EMAIL`),
  KEY `IDX_USER_SERVICE_ACCOUNT` (`REALM_ID`,`SERVICE_ACCOUNT_CLIENT_LINK`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_ENTITY`
--

LOCK TABLES `USER_ENTITY` WRITE;
/*!40000 ALTER TABLE `USER_ENTITY` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_ENTITY` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_FEDERATION_CONFIG`
--

DROP TABLE IF EXISTS `USER_FEDERATION_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_FEDERATION_CONFIG` (
  `USER_FEDERATION_PROVIDER_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`USER_FEDERATION_PROVIDER_ID`,`NAME`),
  CONSTRAINT `FK_T13HPU1J94R2EBPEKR39X5EU5` FOREIGN KEY (`USER_FEDERATION_PROVIDER_ID`) REFERENCES `USER_FEDERATION_PROVIDER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_FEDERATION_CONFIG`
--

LOCK TABLES `USER_FEDERATION_CONFIG` WRITE;
/*!40000 ALTER TABLE `USER_FEDERATION_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_FEDERATION_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_FEDERATION_MAPPER`
--

DROP TABLE IF EXISTS `USER_FEDERATION_MAPPER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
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
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_FEDERATION_MAPPER`
--

LOCK TABLES `USER_FEDERATION_MAPPER` WRITE;
/*!40000 ALTER TABLE `USER_FEDERATION_MAPPER` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_FEDERATION_MAPPER` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_FEDERATION_MAPPER_CONFIG`
--

DROP TABLE IF EXISTS `USER_FEDERATION_MAPPER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_FEDERATION_MAPPER_CONFIG` (
  `USER_FEDERATION_MAPPER_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) NOT NULL,
  PRIMARY KEY (`USER_FEDERATION_MAPPER_ID`,`NAME`),
  CONSTRAINT `FK_FEDMAPPER_CFG` FOREIGN KEY (`USER_FEDERATION_MAPPER_ID`) REFERENCES `USER_FEDERATION_MAPPER` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_FEDERATION_MAPPER_CONFIG`
--

LOCK TABLES `USER_FEDERATION_MAPPER_CONFIG` WRITE;
/*!40000 ALTER TABLE `USER_FEDERATION_MAPPER_CONFIG` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_FEDERATION_MAPPER_CONFIG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_FEDERATION_PROVIDER`
--

DROP TABLE IF EXISTS `USER_FEDERATION_PROVIDER`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_FEDERATION_PROVIDER` (
  `ID` varchar(36) NOT NULL,
  `CHANGED_SYNC_PERIOD` int DEFAULT NULL,
  `DISPLAY_NAME` varchar(255) DEFAULT NULL,
  `FULL_SYNC_PERIOD` int DEFAULT NULL,
  `LAST_SYNC` int DEFAULT NULL,
  `PRIORITY` int DEFAULT NULL,
  `PROVIDER_NAME` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(36) DEFAULT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_USR_FED_PRV_REALM` (`REALM_ID`),
  CONSTRAINT `FK_1FJ32F6PTOLW2QY60CD8N01E8` FOREIGN KEY (`REALM_ID`) REFERENCES `REALM` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_FEDERATION_PROVIDER`
--

LOCK TABLES `USER_FEDERATION_PROVIDER` WRITE;
/*!40000 ALTER TABLE `USER_FEDERATION_PROVIDER` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_FEDERATION_PROVIDER` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_GROUP_MEMBERSHIP`
--

DROP TABLE IF EXISTS `USER_GROUP_MEMBERSHIP`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_GROUP_MEMBERSHIP` (
  `GROUP_ID` varchar(36) NOT NULL,
  `USER_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`GROUP_ID`,`USER_ID`),
  KEY `IDX_USER_GROUP_MAPPING` (`USER_ID`),
  CONSTRAINT `FK_USER_GROUP_USER` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_GROUP_MEMBERSHIP`
--

LOCK TABLES `USER_GROUP_MEMBERSHIP` WRITE;
/*!40000 ALTER TABLE `USER_GROUP_MEMBERSHIP` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_GROUP_MEMBERSHIP` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_REQUIRED_ACTION`
--

DROP TABLE IF EXISTS `USER_REQUIRED_ACTION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_REQUIRED_ACTION` (
  `USER_ID` varchar(36) NOT NULL,
  `REQUIRED_ACTION` varchar(255) NOT NULL DEFAULT ' ',
  PRIMARY KEY (`REQUIRED_ACTION`,`USER_ID`),
  KEY `IDX_USER_REQACTIONS` (`USER_ID`),
  CONSTRAINT `FK_6QJ3W1JW9CVAFHE19BWSIUVMD` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_REQUIRED_ACTION`
--

LOCK TABLES `USER_REQUIRED_ACTION` WRITE;
/*!40000 ALTER TABLE `USER_REQUIRED_ACTION` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_REQUIRED_ACTION` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_ROLE_MAPPING`
--

DROP TABLE IF EXISTS `USER_ROLE_MAPPING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_ROLE_MAPPING` (
  `ROLE_ID` varchar(255) NOT NULL,
  `USER_ID` varchar(36) NOT NULL,
  PRIMARY KEY (`ROLE_ID`,`USER_ID`),
  KEY `IDX_USER_ROLE_MAPPING` (`USER_ID`),
  CONSTRAINT `FK_C4FQV34P1MBYLLOXANG7B1Q3L` FOREIGN KEY (`USER_ID`) REFERENCES `USER_ENTITY` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_ROLE_MAPPING`
--

LOCK TABLES `USER_ROLE_MAPPING` WRITE;
/*!40000 ALTER TABLE `USER_ROLE_MAPPING` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_ROLE_MAPPING` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_SESSION`
--

DROP TABLE IF EXISTS `USER_SESSION`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_SESSION` (
  `ID` varchar(36) NOT NULL,
  `AUTH_METHOD` varchar(255) DEFAULT NULL,
  `IP_ADDRESS` varchar(255) DEFAULT NULL,
  `LAST_SESSION_REFRESH` int DEFAULT NULL,
  `LOGIN_USERNAME` varchar(255) DEFAULT NULL,
  `REALM_ID` varchar(255) DEFAULT NULL,
  `REMEMBER_ME` tinyint NOT NULL DEFAULT '0',
  `STARTED` int DEFAULT NULL,
  `USER_ID` varchar(255) DEFAULT NULL,
  `USER_SESSION_STATE` int DEFAULT NULL,
  `BROKER_SESSION_ID` varchar(255) DEFAULT NULL,
  `BROKER_USER_ID` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_SESSION`
--

LOCK TABLES `USER_SESSION` WRITE;
/*!40000 ALTER TABLE `USER_SESSION` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_SESSION` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `USER_SESSION_NOTE`
--

DROP TABLE IF EXISTS `USER_SESSION_NOTE`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `USER_SESSION_NOTE` (
  `USER_SESSION` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VALUE` text,
  PRIMARY KEY (`USER_SESSION`,`NAME`),
  CONSTRAINT `FK5EDFB00FF51D3472` FOREIGN KEY (`USER_SESSION`) REFERENCES `USER_SESSION` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `USER_SESSION_NOTE`
--

LOCK TABLES `USER_SESSION_NOTE` WRITE;
/*!40000 ALTER TABLE `USER_SESSION_NOTE` DISABLE KEYS */;
/*!40000 ALTER TABLE `USER_SESSION_NOTE` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `WEB_ORIGINS`
--

DROP TABLE IF EXISTS `WEB_ORIGINS`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `WEB_ORIGINS` (
  `CLIENT_ID` varchar(36) NOT NULL,
  `VALUE` varchar(255) NOT NULL,
  PRIMARY KEY (`CLIENT_ID`,`VALUE`),
  KEY `IDX_WEB_ORIG_CLIENT` (`CLIENT_ID`),
  CONSTRAINT `FK_LOJPHO213XCX4WNKOG82SSRFY` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `WEB_ORIGINS`
--

LOCK TABLES `WEB_ORIGINS` WRITE;
/*!40000 ALTER TABLE `WEB_ORIGINS` DISABLE KEYS */;
INSERT INTO `WEB_ORIGINS` VALUES ('8d6621e8-4415-42c7-bb33-ec862ae8a1dd','+');
/*!40000 ALTER TABLE `WEB_ORIGINS` ENABLE KEYS */;
UNLOCK TABLES;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-11-20  5:22:32
