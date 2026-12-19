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
  `DETAILS_JSON` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci,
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
INSERT INTO `AUTHENTICATION_EXECUTION` VALUES ('11244d7a-8212-42e4-99f6-28253584fa20',NULL,NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','7f04ce8a-74ae-4192-9105-ee920b75332f',2,20,1,'f0247c81-893a-41f0-bf05-cab3397af82d',NULL),('13ff2bfd-5f22-4a04-832a-39da63ac84e4',NULL,'client-jwt','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','75fc7d5f-5cac-45d3-8347-4eae0c5bbaab',2,20,0,NULL,NULL),('1abd8f79-62a4-445d-9789-885d9ce18c46',NULL,'reset-password','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','410cc25c-2e66-40c8-a5a0-b08bfa620a8e',0,30,0,NULL,NULL),('25a30ce1-3bd8-4bb5-955f-2271bf8afb10',NULL,'client-secret-jwt','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','75fc7d5f-5cac-45d3-8347-4eae0c5bbaab',2,30,0,NULL,NULL),('27226a6b-439b-4956-9540-952262e4cc2b',NULL,'registration-password-action','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','8e032119-c648-4e1a-9854-500b7fff121f',0,50,0,NULL,NULL),('2d061695-e723-446a-adf7-f836bed14b66',NULL,'registration-terms-and-conditions','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','8e032119-c648-4e1a-9854-500b7fff121f',3,70,0,NULL,NULL),('2f821981-9e77-4d6b-958d-2b209ab853e1',NULL,'identity-provider-redirector','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','75a3bfc9-dddd-4e5c-8847-8c0e5d29c7a3',2,25,0,NULL,NULL),('309c4691-51dc-4b6a-939c-7c3915e8dec6',NULL,NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','fd3be390-a631-450c-b427-d7ce8ee85798',0,20,1,'7f04ce8a-74ae-4192-9105-ee920b75332f',NULL),('35f45ae3-2a4b-4fe5-ae2f-88acafa106e2',NULL,NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','3496b7c6-438f-47e5-9751-2b97d7e20027',2,20,1,'fd3be390-a631-450c-b427-d7ce8ee85798',NULL),('365ffba8-4c99-429a-ac54-5ad916dc3aef',NULL,'client-secret','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','75fc7d5f-5cac-45d3-8347-4eae0c5bbaab',2,10,0,NULL,NULL),('3d472560-6236-43ee-b02e-175aa9ebe38d',NULL,NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','411c19e1-8277-4711-b3f6-c5cf7aec9933',0,20,1,'3496b7c6-438f-47e5-9751-2b97d7e20027',NULL),('3ee40d7f-5538-42b9-8e19-86b28686aa69',NULL,'idp-review-profile','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','411c19e1-8277-4711-b3f6-c5cf7aec9933',0,10,0,NULL,'f595224f-1f67-4ab6-89dc-4f739faae8c6'),('46e69e2f-6daf-4264-ab55-33b63c253bbc',NULL,'registration-user-creation','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','8e032119-c648-4e1a-9854-500b7fff121f',0,20,0,NULL,NULL),('4e52823b-c2a4-4ba9-b6a5-8ee1ef59707e',NULL,NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','75a3bfc9-dddd-4e5c-8847-8c0e5d29c7a3',2,30,1,'62cbe7f3-7a16-40d6-9e37-a4325f32c76f',NULL),('53a750ab-d964-4755-bd5a-93fd42653ec7',NULL,'http-basic-authenticator','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','f6eac224-bf4d-40c4-9ac3-a648229ff487',0,10,0,NULL,NULL),('549d8835-2f64-41ea-a5ea-f02831830d2e',NULL,NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','410cc25c-2e66-40c8-a5a0-b08bfa620a8e',1,40,1,'46df3ab4-ec85-481f-9268-786b05c7b61b',NULL),('56eecbe6-ae1c-4d99-9ca2-19de82ef562b',NULL,NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','62cbe7f3-7a16-40d6-9e37-a4325f32c76f',1,20,1,'2d183101-dfec-44ba-a8a9-6b666775a1ab',NULL),('60d8e374-c08f-4864-af68-20fbe7867ff9',NULL,'idp-email-verification','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','7f04ce8a-74ae-4192-9105-ee920b75332f',2,10,0,NULL,NULL),('624e9e06-e881-4a45-87d5-3506e454af9b',NULL,'direct-grant-validate-otp','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','89864a8d-aac1-4f18-a401-25d270885b15',0,20,0,NULL,NULL),('67cfe3c5-1d15-4bbe-9f29-563376f5dc8d',NULL,'reset-otp','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','46df3ab4-ec85-481f-9268-786b05c7b61b',0,20,0,NULL,NULL),('7169f73f-8d64-4712-9d1d-bc20f3126bf0',NULL,'conditional-user-configured','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','46df3ab4-ec85-481f-9268-786b05c7b61b',0,10,0,NULL,NULL),('719bdf26-33d2-4164-a380-c59cde62b98e',NULL,'idp-create-user-if-unique','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','3496b7c6-438f-47e5-9751-2b97d7e20027',2,10,0,NULL,'5739bf5e-1726-49f3-9386-8311276ebf9d'),('78c5dfb9-6b84-4296-9558-ea816beb48a7',NULL,'docker-http-basic-authenticator','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','51b31873-4288-43e1-8e8c-e29a652364df',0,10,0,NULL,NULL),('7a8ed75c-5721-4df2-88d3-74bb83a84a95',NULL,'auth-cookie','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','75a3bfc9-dddd-4e5c-8847-8c0e5d29c7a3',2,10,0,NULL,NULL),('7b38148e-7042-407f-8180-55c333c20650',NULL,'auth-username-password-form','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','62cbe7f3-7a16-40d6-9e37-a4325f32c76f',0,10,0,NULL,NULL),('86007461-4c27-42a2-a620-fbbc8e500162',NULL,'reset-credentials-choose-user','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','410cc25c-2e66-40c8-a5a0-b08bfa620a8e',0,10,0,NULL,NULL),('869ceb36-42b0-44b0-9816-b80f3bf6d8fe',NULL,'reset-credential-email','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','410cc25c-2e66-40c8-a5a0-b08bfa620a8e',0,20,0,NULL,NULL),('95cbd98e-01ab-4bca-b072-36131e79cc77',NULL,'idp-confirm-link','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','fd3be390-a631-450c-b427-d7ce8ee85798',0,10,0,NULL,NULL),('9681adba-84a1-47cc-9734-c9e36fc238f3',NULL,'conditional-user-configured','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','2d183101-dfec-44ba-a8a9-6b666775a1ab',0,10,0,NULL,NULL),('96d008d1-2850-46d4-a4c4-ea833e51a037',NULL,'idp-username-password-form','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','f0247c81-893a-41f0-bf05-cab3397af82d',0,10,0,NULL,NULL),('ab729cb8-4def-486c-bc45-87ede3055ec1',NULL,'auth-otp-form','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','2d183101-dfec-44ba-a8a9-6b666775a1ab',0,20,0,NULL,NULL),('abc4e349-b48f-4c60-a2b3-14d78ab48b6e',NULL,'auth-otp-form','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','fb8563cb-3f73-4cb4-91b8-3911e901d231',0,20,0,NULL,NULL),('afeff928-045b-4da5-b205-a85338008977',NULL,'conditional-user-configured','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','fb8563cb-3f73-4cb4-91b8-3911e901d231',0,10,0,NULL,NULL),('c4336037-64ee-45c7-b93a-d84487a7cb57',NULL,'registration-page-form','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','94e7cc36-34f8-418a-b5a1-ac485178de5f',0,10,1,'8e032119-c648-4e1a-9854-500b7fff121f',NULL),('cee726f1-117d-42d5-a407-f15b126b78f6',NULL,'direct-grant-validate-username','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','e21a2034-2503-4cdd-ba82-bc7013f82c5a',0,10,0,NULL,NULL),('cfe3323c-c07d-48e1-8819-d544bff223c5',NULL,'registration-recaptcha-action','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','8e032119-c648-4e1a-9854-500b7fff121f',3,60,0,NULL,NULL),('d204b38d-8a08-43d3-913a-b4c418cae85b',NULL,'client-x509','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','75fc7d5f-5cac-45d3-8347-4eae0c5bbaab',2,40,0,NULL,NULL),('db6e71db-278c-4a5a-966a-ec82d1d3d851',NULL,'direct-grant-validate-password','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','e21a2034-2503-4cdd-ba82-bc7013f82c5a',0,20,0,NULL,NULL),('ea86d0ce-0819-4e55-a3d3-528e29a8a5bb',NULL,NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','f0247c81-893a-41f0-bf05-cab3397af82d',1,20,1,'fb8563cb-3f73-4cb4-91b8-3911e901d231',NULL),('ee8dc3b1-6e40-4774-8941-f0ed754719f7',NULL,NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','e21a2034-2503-4cdd-ba82-bc7013f82c5a',1,30,1,'89864a8d-aac1-4f18-a401-25d270885b15',NULL),('fb4cf9e4-304c-4e04-8ac7-d5c9fd7aadf0',NULL,'conditional-user-configured','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','89864a8d-aac1-4f18-a401-25d270885b15',0,10,0,NULL,NULL),('fdc4ed21-1cd5-45c1-9376-328f34a138fd',NULL,'auth-spnego','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','75a3bfc9-dddd-4e5c-8847-8c0e5d29c7a3',3,20,0,NULL,NULL);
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
INSERT INTO `AUTHENTICATION_FLOW` VALUES ('2d183101-dfec-44ba-a8a9-6b666775a1ab','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',0,1),('3496b7c6-438f-47e5-9751-2b97d7e20027','User creation or linking','Flow for the existing/non-existing user alternatives','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',0,1),('410cc25c-2e66-40c8-a5a0-b08bfa620a8e','reset credentials','Reset credentials for a user if they forgot their password or something','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',1,1),('411c19e1-8277-4711-b3f6-c5cf7aec9933','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',1,1),('46df3ab4-ec85-481f-9268-786b05c7b61b','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',0,1),('51b31873-4288-43e1-8e8c-e29a652364df','docker auth','Used by Docker clients to authenticate against the IDP','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',1,1),('62cbe7f3-7a16-40d6-9e37-a4325f32c76f','forms','Username, password, otp and other auth forms.','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',0,1),('75a3bfc9-dddd-4e5c-8847-8c0e5d29c7a3','browser','Browser based authentication','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',1,1),('75fc7d5f-5cac-45d3-8347-4eae0c5bbaab','clients','Base authentication for clients','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','client-flow',1,1),('7f04ce8a-74ae-4192-9105-ee920b75332f','Account verification options','Method with which to verity the existing account','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',0,1),('89864a8d-aac1-4f18-a401-25d270885b15','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',0,1),('8e032119-c648-4e1a-9854-500b7fff121f','registration form','Registration form','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','form-flow',0,1),('94e7cc36-34f8-418a-b5a1-ac485178de5f','registration','Registration flow','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',1,1),('e21a2034-2503-4cdd-ba82-bc7013f82c5a','direct grant','OpenID Connect Resource Owner Grant','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',1,1),('f0247c81-893a-41f0-bf05-cab3397af82d','Verify Existing Account by Re-authentication','Reauthentication of existing account','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',0,1),('f6eac224-bf4d-40c4-9ac3-a648229ff487','saml ecp','SAML ECP Profile Authentication Flow','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',1,1),('fb8563cb-3f73-4cb4-91b8-3911e901d231','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',0,1),('fd3be390-a631-450c-b427-d7ce8ee85798','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','basic-flow',0,1);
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
INSERT INTO `AUTHENTICATOR_CONFIG` VALUES ('5739bf5e-1726-49f3-9386-8311276ebf9d','create unique user config','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917'),('f595224f-1f67-4ab6-89dc-4f739faae8c6','review profile config','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917');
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
INSERT INTO `AUTHENTICATOR_CONFIG_ENTRY` VALUES ('5739bf5e-1726-49f3-9386-8311276ebf9d','false','require.password.update.after.registration'),('f595224f-1f67-4ab6-89dc-4f739faae8c6','missing','update.profile.on.first.login');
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
INSERT INTO `CLIENT` VALUES ('12f68115-4350-46eb-9d69-8058b83949b9',1,0,'account-console',0,1,NULL,'/realms/master/account/',0,NULL,0,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','openid-connect',0,0,0,'${client_account-console}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),('31de5dc1-d6d0-45d7-a257-87a74cab7593',1,1,'security-admin-console',0,1,NULL,'/admin/master/console/',0,NULL,0,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','openid-connect',0,0,0,'${client_security-admin-console}',0,'client-secret','${authAdminUrl}',NULL,NULL,1,0,0,0),('4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,0,'master-realm',0,0,NULL,NULL,1,NULL,0,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL,0,0,0,'master Realm',0,'client-secret',NULL,NULL,NULL,1,0,0,0),('65704f63-5eae-4b22-ad16-85533d2ece49',1,1,'admin-cli',0,1,NULL,NULL,0,NULL,0,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','openid-connect',0,0,0,'${client_admin-cli}',0,'client-secret',NULL,NULL,NULL,0,0,1,0),('8c078d03-56ce-410b-8cc6-bb41fe0f162e',1,0,'broker',0,0,NULL,NULL,1,NULL,0,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','openid-connect',0,0,0,'${client_broker}',0,'client-secret',NULL,NULL,NULL,1,0,0,0),('adbfd994-15be-40f0-91fd-1e2b8f2bb487',1,0,'account',0,1,NULL,'/realms/master/account/',0,NULL,0,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','openid-connect',0,0,0,'${client_account}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0);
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
INSERT INTO `CLIENT_ATTRIBUTES` VALUES ('12f68115-4350-46eb-9d69-8058b83949b9','pkce.code.challenge.method','S256'),('12f68115-4350-46eb-9d69-8058b83949b9','post.logout.redirect.uris','+'),('31de5dc1-d6d0-45d7-a257-87a74cab7593','client.use.lightweight.access.token.enabled','true'),('31de5dc1-d6d0-45d7-a257-87a74cab7593','pkce.code.challenge.method','S256'),('31de5dc1-d6d0-45d7-a257-87a74cab7593','post.logout.redirect.uris','+'),('65704f63-5eae-4b22-ad16-85533d2ece49','client.use.lightweight.access.token.enabled','true'),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','post.logout.redirect.uris','+');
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
INSERT INTO `CLIENT_SCOPE` VALUES ('195bf03f-674d-4a6b-b074-19274cd96b26','saml_organization','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','Organization Membership','saml'),('25164663-9e78-4c78-89ff-22e05c49272c','acr','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),('43ce073e-8515-4c59-8d2a-ec9cd810df1b','microprofile-jwt','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','Microprofile - JWT built-in scope','openid-connect'),('5121903f-867f-4ef7-a63f-f38efdaee7fb','offline_access','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','OpenID Connect built-in scope: offline_access','openid-connect'),('55802a25-eb0d-4cea-a3b8-0126ddc83218','web-origins','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','OpenID Connect scope for add allowed web origins to the access token','openid-connect'),('5db341e1-9839-4adc-8acb-c7d0afc41136','role_list','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','SAML role list','saml'),('6adeda2b-dc92-4771-800e-860652a8e07c','basic','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','OpenID Connect scope for add all basic claims to the token','openid-connect'),('9850973b-b519-43cc-bf4c-9d665fdba637','profile','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','OpenID Connect built-in scope: profile','openid-connect'),('9e851537-a40f-4e0a-803b-abf9ab5a0282','address','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','OpenID Connect built-in scope: address','openid-connect'),('ad9948f0-e072-40df-bead-6e7c4b3e510c','roles','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','OpenID Connect scope for add user roles to the access token','openid-connect'),('be6b5c7f-9594-4944-a364-abc4a2ebd19b','organization','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','Additional claims about the organization a subject belongs to','openid-connect'),('e38915ff-18e6-4c78-af71-34681bceb9c7','phone','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','OpenID Connect built-in scope: phone','openid-connect'),('ec6bd326-2dcb-47e7-8d19-09cb0034bb9d','email','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','OpenID Connect built-in scope: email','openid-connect');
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
INSERT INTO `CLIENT_SCOPE_ATTRIBUTES` VALUES ('195bf03f-674d-4a6b-b074-19274cd96b26','false','display.on.consent.screen'),('25164663-9e78-4c78-89ff-22e05c49272c','false','display.on.consent.screen'),('25164663-9e78-4c78-89ff-22e05c49272c','false','include.in.token.scope'),('43ce073e-8515-4c59-8d2a-ec9cd810df1b','false','display.on.consent.screen'),('43ce073e-8515-4c59-8d2a-ec9cd810df1b','true','include.in.token.scope'),('5121903f-867f-4ef7-a63f-f38efdaee7fb','${offlineAccessScopeConsentText}','consent.screen.text'),('5121903f-867f-4ef7-a63f-f38efdaee7fb','true','display.on.consent.screen'),('55802a25-eb0d-4cea-a3b8-0126ddc83218','','consent.screen.text'),('55802a25-eb0d-4cea-a3b8-0126ddc83218','false','display.on.consent.screen'),('55802a25-eb0d-4cea-a3b8-0126ddc83218','false','include.in.token.scope'),('5db341e1-9839-4adc-8acb-c7d0afc41136','${samlRoleListScopeConsentText}','consent.screen.text'),('5db341e1-9839-4adc-8acb-c7d0afc41136','true','display.on.consent.screen'),('6adeda2b-dc92-4771-800e-860652a8e07c','false','display.on.consent.screen'),('6adeda2b-dc92-4771-800e-860652a8e07c','false','include.in.token.scope'),('9850973b-b519-43cc-bf4c-9d665fdba637','${profileScopeConsentText}','consent.screen.text'),('9850973b-b519-43cc-bf4c-9d665fdba637','true','display.on.consent.screen'),('9850973b-b519-43cc-bf4c-9d665fdba637','true','include.in.token.scope'),('9e851537-a40f-4e0a-803b-abf9ab5a0282','${addressScopeConsentText}','consent.screen.text'),('9e851537-a40f-4e0a-803b-abf9ab5a0282','true','display.on.consent.screen'),('9e851537-a40f-4e0a-803b-abf9ab5a0282','true','include.in.token.scope'),('ad9948f0-e072-40df-bead-6e7c4b3e510c','${rolesScopeConsentText}','consent.screen.text'),('ad9948f0-e072-40df-bead-6e7c4b3e510c','true','display.on.consent.screen'),('ad9948f0-e072-40df-bead-6e7c4b3e510c','false','include.in.token.scope'),('be6b5c7f-9594-4944-a364-abc4a2ebd19b','${organizationScopeConsentText}','consent.screen.text'),('be6b5c7f-9594-4944-a364-abc4a2ebd19b','true','display.on.consent.screen'),('be6b5c7f-9594-4944-a364-abc4a2ebd19b','true','include.in.token.scope'),('e38915ff-18e6-4c78-af71-34681bceb9c7','${phoneScopeConsentText}','consent.screen.text'),('e38915ff-18e6-4c78-af71-34681bceb9c7','true','display.on.consent.screen'),('e38915ff-18e6-4c78-af71-34681bceb9c7','true','include.in.token.scope'),('ec6bd326-2dcb-47e7-8d19-09cb0034bb9d','${emailScopeConsentText}','consent.screen.text'),('ec6bd326-2dcb-47e7-8d19-09cb0034bb9d','true','display.on.consent.screen'),('ec6bd326-2dcb-47e7-8d19-09cb0034bb9d','true','include.in.token.scope');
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
INSERT INTO `CLIENT_SCOPE_CLIENT` VALUES ('12f68115-4350-46eb-9d69-8058b83949b9','25164663-9e78-4c78-89ff-22e05c49272c',1),('12f68115-4350-46eb-9d69-8058b83949b9','43ce073e-8515-4c59-8d2a-ec9cd810df1b',0),('12f68115-4350-46eb-9d69-8058b83949b9','5121903f-867f-4ef7-a63f-f38efdaee7fb',0),('12f68115-4350-46eb-9d69-8058b83949b9','55802a25-eb0d-4cea-a3b8-0126ddc83218',1),('12f68115-4350-46eb-9d69-8058b83949b9','6adeda2b-dc92-4771-800e-860652a8e07c',1),('12f68115-4350-46eb-9d69-8058b83949b9','9850973b-b519-43cc-bf4c-9d665fdba637',1),('12f68115-4350-46eb-9d69-8058b83949b9','9e851537-a40f-4e0a-803b-abf9ab5a0282',0),('12f68115-4350-46eb-9d69-8058b83949b9','ad9948f0-e072-40df-bead-6e7c4b3e510c',1),('12f68115-4350-46eb-9d69-8058b83949b9','be6b5c7f-9594-4944-a364-abc4a2ebd19b',0),('12f68115-4350-46eb-9d69-8058b83949b9','e38915ff-18e6-4c78-af71-34681bceb9c7',0),('12f68115-4350-46eb-9d69-8058b83949b9','ec6bd326-2dcb-47e7-8d19-09cb0034bb9d',1),('31de5dc1-d6d0-45d7-a257-87a74cab7593','25164663-9e78-4c78-89ff-22e05c49272c',1),('31de5dc1-d6d0-45d7-a257-87a74cab7593','43ce073e-8515-4c59-8d2a-ec9cd810df1b',0),('31de5dc1-d6d0-45d7-a257-87a74cab7593','5121903f-867f-4ef7-a63f-f38efdaee7fb',0),('31de5dc1-d6d0-45d7-a257-87a74cab7593','55802a25-eb0d-4cea-a3b8-0126ddc83218',1),('31de5dc1-d6d0-45d7-a257-87a74cab7593','6adeda2b-dc92-4771-800e-860652a8e07c',1),('31de5dc1-d6d0-45d7-a257-87a74cab7593','9850973b-b519-43cc-bf4c-9d665fdba637',1),('31de5dc1-d6d0-45d7-a257-87a74cab7593','9e851537-a40f-4e0a-803b-abf9ab5a0282',0),('31de5dc1-d6d0-45d7-a257-87a74cab7593','ad9948f0-e072-40df-bead-6e7c4b3e510c',1),('31de5dc1-d6d0-45d7-a257-87a74cab7593','be6b5c7f-9594-4944-a364-abc4a2ebd19b',0),('31de5dc1-d6d0-45d7-a257-87a74cab7593','e38915ff-18e6-4c78-af71-34681bceb9c7',0),('31de5dc1-d6d0-45d7-a257-87a74cab7593','ec6bd326-2dcb-47e7-8d19-09cb0034bb9d',1),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','25164663-9e78-4c78-89ff-22e05c49272c',1),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','43ce073e-8515-4c59-8d2a-ec9cd810df1b',0),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','5121903f-867f-4ef7-a63f-f38efdaee7fb',0),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','55802a25-eb0d-4cea-a3b8-0126ddc83218',1),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','6adeda2b-dc92-4771-800e-860652a8e07c',1),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','9850973b-b519-43cc-bf4c-9d665fdba637',1),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','9e851537-a40f-4e0a-803b-abf9ab5a0282',0),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','ad9948f0-e072-40df-bead-6e7c4b3e510c',1),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','be6b5c7f-9594-4944-a364-abc4a2ebd19b',0),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','e38915ff-18e6-4c78-af71-34681bceb9c7',0),('4db3928a-8619-49a0-8d65-cbb7c3b69c27','ec6bd326-2dcb-47e7-8d19-09cb0034bb9d',1),('65704f63-5eae-4b22-ad16-85533d2ece49','25164663-9e78-4c78-89ff-22e05c49272c',1),('65704f63-5eae-4b22-ad16-85533d2ece49','43ce073e-8515-4c59-8d2a-ec9cd810df1b',0),('65704f63-5eae-4b22-ad16-85533d2ece49','5121903f-867f-4ef7-a63f-f38efdaee7fb',0),('65704f63-5eae-4b22-ad16-85533d2ece49','55802a25-eb0d-4cea-a3b8-0126ddc83218',1),('65704f63-5eae-4b22-ad16-85533d2ece49','6adeda2b-dc92-4771-800e-860652a8e07c',1),('65704f63-5eae-4b22-ad16-85533d2ece49','9850973b-b519-43cc-bf4c-9d665fdba637',1),('65704f63-5eae-4b22-ad16-85533d2ece49','9e851537-a40f-4e0a-803b-abf9ab5a0282',0),('65704f63-5eae-4b22-ad16-85533d2ece49','ad9948f0-e072-40df-bead-6e7c4b3e510c',1),('65704f63-5eae-4b22-ad16-85533d2ece49','be6b5c7f-9594-4944-a364-abc4a2ebd19b',0),('65704f63-5eae-4b22-ad16-85533d2ece49','e38915ff-18e6-4c78-af71-34681bceb9c7',0),('65704f63-5eae-4b22-ad16-85533d2ece49','ec6bd326-2dcb-47e7-8d19-09cb0034bb9d',1),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','25164663-9e78-4c78-89ff-22e05c49272c',1),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','43ce073e-8515-4c59-8d2a-ec9cd810df1b',0),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','5121903f-867f-4ef7-a63f-f38efdaee7fb',0),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','55802a25-eb0d-4cea-a3b8-0126ddc83218',1),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','6adeda2b-dc92-4771-800e-860652a8e07c',1),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','9850973b-b519-43cc-bf4c-9d665fdba637',1),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','9e851537-a40f-4e0a-803b-abf9ab5a0282',0),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','ad9948f0-e072-40df-bead-6e7c4b3e510c',1),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','be6b5c7f-9594-4944-a364-abc4a2ebd19b',0),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','e38915ff-18e6-4c78-af71-34681bceb9c7',0),('8c078d03-56ce-410b-8cc6-bb41fe0f162e','ec6bd326-2dcb-47e7-8d19-09cb0034bb9d',1),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','25164663-9e78-4c78-89ff-22e05c49272c',1),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','43ce073e-8515-4c59-8d2a-ec9cd810df1b',0),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','5121903f-867f-4ef7-a63f-f38efdaee7fb',0),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','55802a25-eb0d-4cea-a3b8-0126ddc83218',1),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','6adeda2b-dc92-4771-800e-860652a8e07c',1),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','9850973b-b519-43cc-bf4c-9d665fdba637',1),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','9e851537-a40f-4e0a-803b-abf9ab5a0282',0),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','ad9948f0-e072-40df-bead-6e7c4b3e510c',1),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','be6b5c7f-9594-4944-a364-abc4a2ebd19b',0),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','e38915ff-18e6-4c78-af71-34681bceb9c7',0),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','ec6bd326-2dcb-47e7-8d19-09cb0034bb9d',1);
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
INSERT INTO `CLIENT_SCOPE_ROLE_MAPPING` VALUES ('5121903f-867f-4ef7-a63f-f38efdaee7fb','77e47830-21d8-4700-b469-baed0e7fbb5a');
/*!40000 ALTER TABLE `CLIENT_SCOPE_ROLE_MAPPING` ENABLE KEYS */;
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
INSERT INTO `COMPONENT` VALUES ('1a0139f8-e853-4b03-ab69-df3f611661fa','Full Scope Disabled','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','anonymous'),('239862f7-56b8-4d73-9cd3-78d57f2c3535','Allowed Client Scopes','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','authenticated'),('28892197-5692-4a71-8c7b-e0a2aaa6b794','Allowed Protocol Mapper Types','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','anonymous'),('43ed8af6-71c6-4ceb-bf20-1a8489814d54','Max Clients Limit','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','anonymous'),('6a399baa-3675-497b-8f2a-afb87808c433','rsa-enc-generated','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','rsa-enc-generated','org.keycloak.keys.KeyProvider','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL),('72c2d7f1-5667-4fe4-8726-f0451aa850a0','Allowed Client Scopes','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','anonymous'),('81bb55c5-c9d6-4a34-82f3-e5ab21325dad','aes-generated','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','aes-generated','org.keycloak.keys.KeyProvider','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL),('9cb5bcdd-229f-4c2a-a856-3bbb5f200f23',NULL,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','declarative-user-profile','org.keycloak.userprofile.UserProfileProvider','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL),('a76deefc-0fa2-4a74-89eb-89833fece317','Allowed Protocol Mapper Types','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','authenticated'),('de5c3255-5038-478f-80d8-14d97342d53c','Consent Required','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','anonymous'),('e4a62203-3843-442f-9acb-eee817a27884','rsa-generated','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','rsa-generated','org.keycloak.keys.KeyProvider','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL),('f6326ea5-2362-4e27-937a-c03b270534a8','hmac-generated-hs512','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','hmac-generated','org.keycloak.keys.KeyProvider','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL),('fc052067-1a28-4c26-9ab9-202856bc359b','Trusted Hosts','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','anonymous');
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
INSERT INTO `COMPONENT_CONFIG` VALUES ('020aa7f2-6f92-4cb5-bedc-c611fd2ece26','6a399baa-3675-497b-8f2a-afb87808c433','keyUse','ENC'),('0ba7cc4e-4203-4619-bd84-d13a53d77ea8','6a399baa-3675-497b-8f2a-afb87808c433','privateKey','MIIEpAIBAAKCAQEAt+VV+kkRyPSYrnJnSZBKl8BMkGue99cbsWYdjxNnyFsdVPBGU5dZ6rznE5PNbGnhltJunMttk+FqGYTRT0NydjcNHC8WZu9qGpPHu9TPOcJ0Ebl1oUkR4s4Y38mVZcpjAs4FtkiJAGkXhx0Dlra/u/PYqgNkx4fCpyuWdgkmv4cPQUty89HAAwV2HMvJgvzE2B4IPkfB4ShZzed93xKPUHjRpm6JWP6FB6qGAfobuXbfftM6k2f5jnV9x0dkFCw3oO6Lts6hFVNOtoAG3cwRUN+5ZFOOqkZn9cG2h4lPgftwTkMszEniIk9Zpaj5H28MilCr3bdH71Ba4AYuPsxT3QIDAQABAoIBAEagx7E9cB24x400djP8PZHj8uQC2YbBsKqlGBQz9UevqufM8o23UvsDe1J7EUoirlhBUOdagCbsS9YqO0OQmX0KrrfU4+s754n2mR8sYDyEURTfoGyGBl8QHeCRaRYzsWxJ2UrFuAyW0Ej93Tt8y83xnRTLAeFaZGnVJVAHOsETBQyxgQRFC3fIkvVvKAwBKVS/2PIIrFcdTKo9Nx8yvlDIEtCihdl03sZHo1oPUP1BOiqd307t6xLhf7IwIGjaD2nYSc1U5LOuxF4a59CqKKRNybaqVnZhrc69ikm5jeg8i2LsjX12S+p4WWzpYpEHq5qTXySqk5UZkEohIBsQYocCgYEA35Ece1B7rThuyO+3G09PKFwLDJT5MISg5f/pf3MoztWPziJH83OvPEV2k9KzdkVX9Bxht2PU97EnU9pyo95AgCogtL3aSiz1Ts9ZDmFnWeEQuodULGraj7O0+FkjqcffxE+1QTVojR6YrNHfUslXmiClOcouKtLDV6+LBYoKNgsCgYEA0pLpbbYUgDqp2codPo1UiI5jwE04g5pMjnOKc6Tiod3Cfx4qk+HVjfp6WdYx2hiZHYmcMbx/DCDxxJFXyIFHyJzcS7mesoI9MuUMmVgPIKW0GBOmI+ZGMju9jdUZuOP9w4t2zaRMJTW1sIrBGLIfjoBmvaDlIUjnSxGB3TkIVrcCgYEAglbXhA0oDZUZAYy/8+wI+j6vMman4OFx7KWGPAengu5/KG5UBFstjrXwq73rYsiKvobNcV2Ci+V8SCbTLzYj5JSq/LSyzwvm+EtqYDfpST0tw5GiQUMKqTzcBO3zHMiqbIkL4zh/+8YavKaezGUV7YWazlZRFCZMPJLbOh+AVIECgYEAuwqd58LVQPVay8ZY5agaD1YTSswMx/D10Y7Vy1UJrefSDKHaBhOSYpO7vDKjg2tYDkGeiRs66qYUupqzk7kp7wtOLsFJMpy3CY8k+syaW1B0wPIrIDY54gLoo6RHPdDeJqSpuY4XyPGFWrRVQr9tgmGRYR0aic89C5QYe01el88CgYAtbIucluto598x0DurfMCDENtI5EGST5aih/pfPeBx205eVWtzQ9qYrZ6w4IsNWqPdjHOSej/4njeSAijXQHuBzMNPS0zNojspFciaalNwxNm2/GBDtWJKV7BXsDYH7pRhStBpO/7xXBkJJSlyRB0JFQFducEhBjgMumLepJgkjA=='),('0f5d5c96-96ad-44a1-9de9-096527872eb8','81bb55c5-c9d6-4a34-82f3-e5ab21325dad','secret','BgMzlpJ1w4HreEtf9ud07g'),('116ad4ee-af39-48da-a418-e68b25ae46b4','a76deefc-0fa2-4a74-89eb-89833fece317','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('188856a5-471d-42a1-8dcb-6294ec4dfe54','a76deefc-0fa2-4a74-89eb-89833fece317','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('19eebe13-415d-486b-be3b-cc7b02bce376','6a399baa-3675-497b-8f2a-afb87808c433','priority','100'),('350c3062-fd47-4e5f-a0ef-043340c056ef','a76deefc-0fa2-4a74-89eb-89833fece317','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('40461dc8-7b15-4c9b-b01d-911cadc1873e','28892197-5692-4a71-8c7b-e0a2aaa6b794','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('41800017-e846-490e-8880-c72c736f9efb','a76deefc-0fa2-4a74-89eb-89833fece317','allowed-protocol-mapper-types','oidc-full-name-mapper'),('4a442a60-a8b0-4ed6-84a4-c11d9f8d6b61','239862f7-56b8-4d73-9cd3-78d57f2c3535','allow-default-scopes','true'),('4d23a721-fac4-47a2-ae7e-1edd9fa63df8','28892197-5692-4a71-8c7b-e0a2aaa6b794','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('53065f07-903d-43f0-97bb-8cd11b300381','f6326ea5-2362-4e27-937a-c03b270534a8','kid','58d925d8-5884-4475-8bc6-82c58d5187d1'),('595fa05d-3080-40cc-9099-6560e0adefa8','81bb55c5-c9d6-4a34-82f3-e5ab21325dad','kid','c4139090-1f09-44aa-addd-9deef1c3e99c'),('6681d7f4-91dd-418b-bc48-1a1761d3b243','e4a62203-3843-442f-9acb-eee817a27884','privateKey','MIIEpAIBAAKCAQEAzJvL9kq4GPBA/W1iREN6QqZ8+kjeRqeiHm59yFsWhBIJC1ilH9jRZraka+05wWCq+kVXUvM/Y0b+2hF4mlU6N971EovnehgIIqxwnri5oTTk8O7Z3Acirb1hB9KQUYU8PqYVGYxTl+yWPLfg16/erlb3bWnK6Z7yBj7NjXtl4m1eD6yLfMFdmeEF0/rYa4Tp+zwl96B2f4Ska4PGhDbPm4iZgoPjmiH+TO5HFTN+dQnlJB8ZEnL4MniYlIJYssAgmMQo+lz4Obq84owngyckAG+N9FypYbgB0cwAo195MtqXzOs54gBz3GCGxrRdA5DkYfqyzLBiFVExN0g/BNJjLQIDAQABAoIBAAIkR1hGo/Ku4R9F+9dXFXqJH5nHFXyL2KiU44ArY+rx/WI/BUt2C4sVslbm3snlZyTDgQx/O1Sgs544vJhw9/EJxmrxR/UBN2SVhYBD0r2bPiI/fcxNztEewFtCmvwfduf4+RORYnaepVvxWMspLh2JD4H3r4YOgd4K3j/y4LgkBCKK2tR9Qn5Gm/JZEZX418DvcwjcrLlV81JNRWrcz5mqWqDJKamkRUg46Bxr+JBGdrOqE18Tab3T+nI2WqOjJfTc9MQ/lJpHBlJo4/fLCOjWifIAwFzb0qQ2g7MccjGYz8+43J9+AOTjxCuqqUC1jmBS4L00/U/Y24tAbUAWkskCgYEA7eHUDI331b/ucKk0oAhgI+2exK2EYfDr10lvEJ6X4vWuUToS0+RY8Lp4VSf67yCBMm+rOS7MhslMoXXaHUuX6rLwJeXA6LcjHO5RKWUbIZr8hzUuNuXN2wzwENRyTYnXFeA2RY1nPQ5RCkONtHMEk4z+sMuYsbL2W3vMfYLNAjsCgYEA3DE1RzNrH4juBYJ3IZu07DM6306yQJaOG2gEZT2bBRmOC2cey33VZXVISv5bRVlgB73deHZjtlvXhllSFVeQGwZTxuwtSElDEB5R/R2sNrBKbkm+W34VoGlfU/WuvG/qWismRY0WdSpctjF85IIQwxG3sV297sQQbTOoWZKBsbcCgYBSnOLvmT5A1W8RYTINgdshnxxMYZZgDTNaiP4xX2KQR5JKU0jGnb7lm1y+9iuHcFpuEan9KeuNw8sBJ9Sf5+jScWJFRw0/xJpFKd616Y8KlLCupCFwn05mjI+yyJUJqJ0x07QFY54+7gHm9p731Bn6xDSPYaWd0PENxGi4Dfz0kQKBgQCOAKokbfOi1bLzGK1tnjYyseNAykbIwo+I+y8Cf5Vu14k0r187yr4JfXaO7rS756S3uWmP24H4xAgdm5MFMoA7/Xuf6QZW/PBj/7nObAl5B34o3CQIayrVVb9lrSbwXZicaAF5j0CxdQ1vbkDmOT9IHjACEbuAtS8Gze6/PW2oxwKBgQCG/B6wJHOLcDfl8AmsTG1TD6PMl9XReQ3cZzc3Jhfvx8EMLU1A1/ClC49Sp54/7Fp1WD2JUgC8Zvo5MeMCA8eHbiWtSCscTVJLFA+DI7PfqV/GpapVRFjrUBUXE19wJ3dPg6qvlGN/G3ubKkcgI3ZJHkUOmdu7qkQj4jxp+1wB2g=='),('68d24e1b-3e99-4b33-a481-e35357a05b4a','a76deefc-0fa2-4a74-89eb-89833fece317','allowed-protocol-mapper-types','oidc-address-mapper'),('7718af1c-9606-439a-93e0-38347888916b','81bb55c5-c9d6-4a34-82f3-e5ab21325dad','priority','100'),('838af9b3-61a1-401c-b4e2-5577db962edd','a76deefc-0fa2-4a74-89eb-89833fece317','allowed-protocol-mapper-types','saml-role-list-mapper'),('8d0d5d46-4543-4a80-9673-9dc383cc2cda','28892197-5692-4a71-8c7b-e0a2aaa6b794','allowed-protocol-mapper-types','oidc-full-name-mapper'),('969b6689-3adb-42b1-b92c-78db923ef1c9','28892197-5692-4a71-8c7b-e0a2aaa6b794','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),('9ba93715-3f83-45c3-b0c8-ba3bbb07bbb6','28892197-5692-4a71-8c7b-e0a2aaa6b794','allowed-protocol-mapper-types','saml-role-list-mapper'),('a2027de4-6d4a-4610-bbe4-d5ded955c393','28892197-5692-4a71-8c7b-e0a2aaa6b794','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('a3e661e4-f1bd-40ce-b03c-ecdede86fd17','f6326ea5-2362-4e27-937a-c03b270534a8','algorithm','HS512'),('b632a37c-20ea-45d1-a273-8d9d4e28d4ef','72c2d7f1-5667-4fe4-8726-f0451aa850a0','allow-default-scopes','true'),('c2c18b4a-a545-44de-9a43-6d7bffcf938e','6a399baa-3675-497b-8f2a-afb87808c433','certificate','MIICmzCCAYMCBgGh84Pj0zANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTExMjQ5WhcNMzYxMTE5MTExNDI5WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC35VX6SRHI9JiucmdJkEqXwEyQa5731xuxZh2PE2fIWx1U8EZTl1nqvOcTk81saeGW0m6cy22T4WoZhNFPQ3J2Nw0cLxZm72oak8e71M85wnQRuXWhSRHizhjfyZVlymMCzgW2SIkAaReHHQOWtr+789iqA2THh8KnK5Z2CSa/hw9BS3Lz0cADBXYcy8mC/MTYHgg+R8HhKFnN533fEo9QeNGmbolY/oUHqoYB+hu5dt9+0zqTZ/mOdX3HR2QULDeg7ou2zqEVU062gAbdzBFQ37lkU46qRmf1wbaHiU+B+3BOQyzMSeIiT1mlqPkfbwyKUKvdt0fvUFrgBi4+zFPdAgMBAAEwDQYJKoZIhvcNAQELBQADggEBADoK+fAOwIAU5dPN47UwHLlE7Gyj2VfQx2zMggStMHwNLeJV4NNny3bXnbzVM99vwmK9b3hjE6aI74QpmMFjDgWLoogNWmp+W3UcUNDDThJcMSiuuehSRCk2UMbu1KXtVRkZGixA6yLSOcIy/nl2ylgBseVFCgZUBxZxIMSTMcs7NIM1Amqoq0rJhg2RzgrkFc2ugL6AKVP1RsbrZP9g68vBFMz2FObAr8LbDf9ICvo2kjvOfWtdQ5qtDQxpE5nN7QsX3HP9kNrAQ64aIXTMLxqaPR8R6pUIf7F0daeY+dYfCCMi3KNhk9H2cA5l6d0maY123kdqPPOtaVNsbIvCFb8='),('c8b2d30f-1b2d-4579-ad35-e5d2f274e600','e4a62203-3843-442f-9acb-eee817a27884','certificate','MIICmzCCAYMCBgGh84Pi3TANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTExMjQ5WhcNMzYxMTE5MTExNDI5WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDMm8v2SrgY8ED9bWJEQ3pCpnz6SN5Gp6Iebn3IWxaEEgkLWKUf2NFmtqRr7TnBYKr6RVdS8z9jRv7aEXiaVTo33vUSi+d6GAgirHCeuLmhNOTw7tncByKtvWEH0pBRhTw+phUZjFOX7JY8t+DXr96uVvdtacrpnvIGPs2Ne2XibV4PrIt8wV2Z4QXT+thrhOn7PCX3oHZ/hKRrg8aENs+biJmCg+OaIf5M7kcVM351CeUkHxkScvgyeJiUgliywCCYxCj6XPg5urzijCeDJyQAb430XKlhuAHRzACjX3ky2pfM6zniAHPcYIbGtF0DkORh+rLMsGIVUTE3SD8E0mMtAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAB+gmxQCYfqS58ftFQMD8r9xJKbHhHs42WK4+JYaNYqtKITsEXX83NSgUrkMZ3HHTBDFHImeicPvEGVwTsr8x+M4tFovFEEGZQq0fcoX9iWCzUxPnFns/roqJZmeNxCsiZkL09T4cj+F4x5wmAt8o9NW6wodNclxm14ykJFT6cjRB2D+h/VTWCzemMGEDLl8O2KtVliUg6n/9hZCj9c423FVeoiEe1RwbBzTbRHWKi0mBGIUPoSiaXmP2QKmPcryiD1Wu8ov9dlDDYoj9Dl2S0ijNlPoQQQO9OvpPybw31WXUvO/dfznHkkoI+A1aT9rlB+onTw94LpxrDuqXOdTmLk='),('ca8adb52-5923-4d48-9c4a-4e4dab2f1ee7','6a399baa-3675-497b-8f2a-afb87808c433','algorithm','RSA-OAEP'),('cb76e4ae-a3e1-4a41-ba72-7f916e6fd543','fc052067-1a28-4c26-9ab9-202856bc359b','client-uris-must-match','true'),('ceb3c0d8-d390-48bd-a502-4af92870bd24','e4a62203-3843-442f-9acb-eee817a27884','priority','100'),('d453970c-ab85-4517-86d1-4d47380c44e7','28892197-5692-4a71-8c7b-e0a2aaa6b794','allowed-protocol-mapper-types','oidc-address-mapper'),('d5d4cf51-21f2-44e6-aad5-862f45a19251','f6326ea5-2362-4e27-937a-c03b270534a8','priority','100'),('d7454be0-b98b-400a-8806-0110432d4341','e4a62203-3843-442f-9acb-eee817a27884','keyUse','SIG'),('d86b2bf6-c63f-44cb-a8ef-48ce44a2655f','a76deefc-0fa2-4a74-89eb-89833fece317','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),('dc3800b1-c47b-4747-9c14-67d6b63aeded','43ed8af6-71c6-4ceb-bf20-1a8489814d54','max-clients','200'),('e103bc5d-ba79-4897-8e01-71b1b7ddc31d','a76deefc-0fa2-4a74-89eb-89833fece317','allowed-protocol-mapper-types','saml-user-property-mapper'),('f2f4d7b5-e7d7-4ff1-b38a-75441ce59d5f','28892197-5692-4a71-8c7b-e0a2aaa6b794','allowed-protocol-mapper-types','saml-user-property-mapper'),('f4658cfb-9d21-4d84-aefc-213f0d0b8315','f6326ea5-2362-4e27-937a-c03b270534a8','secret','7D8KRyTMteDnuoMVYrks6_JdNfyAY1Qvm7hVNMRKKuTShiSWbGh-uFThFfk5PSL8AdWIEG1v6wuEjxYRnTz0EJyFxIhNriaZIKSae8Y9STNhZUW6QpxidVU3uTxf9FIuKBUQrXcFpAkSf0S1QbXmMMW4-iQIjIq0z_P8HEjomR0'),('fd4070d9-0ec1-4092-98fe-f9bb820856ff','9cb5bcdd-229f-4c2a-a856-3bbb5f200f23','kc.user.profile.config','{\"attributes\":[{\"name\":\"username\",\"displayName\":\"${username}\",\"validations\":{\"length\":{\"min\":3,\"max\":255},\"username-prohibited-characters\":{},\"up-username-not-idn-homograph\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"email\",\"displayName\":\"${email}\",\"validations\":{\"email\":{},\"length\":{\"max\":255}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"firstName\",\"displayName\":\"${firstName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"lastName\",\"displayName\":\"${lastName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false}],\"groups\":[{\"name\":\"user-metadata\",\"displayHeader\":\"User metadata\",\"displayDescription\":\"Attributes, which refer to user metadata\"}]}'),('fec36492-c765-4d4d-8639-002fd9ab53ad','fc052067-1a28-4c26-9ab9-202856bc359b','host-sending-registration-request-must-match','true');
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
INSERT INTO `COMPOSITE_ROLE` VALUES ('0ddee909-3edf-453b-ad38-12fd5196c9aa','02fdd1b5-6d7b-48ce-bbac-6610bae2f883'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','17b534aa-05a1-453d-9677-3397d6702d9e'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','17d228ab-ba0a-4388-9f43-af94fdbc6940'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','1b5a79fe-3fd3-46d6-9b14-7f204a367344'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','45a89003-8166-4fd0-bbb6-8bee4b029a8c'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','4a7cd235-cf9d-433e-846c-afec8bfd314a'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','59acecc7-d12a-4af9-b568-49cb47352449'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','5a3e1545-f90a-46d4-b983-30850b4526b0'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','80b3861f-e878-4cce-85ed-ecad80a888ca'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','8a9f7742-141b-4a79-88b1-e44b2c29a6f0'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','9febfa59-e2fd-4e3c-8c3e-edfec9107565'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','aa69182d-b156-4f1a-a263-254c5720df85'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','b66cdd8d-7c7b-4dcd-acfa-c5a97cfe7fce'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','c1b9b055-7717-469d-8e40-55851bfb75c7'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','c1fe67e5-72ec-4bcb-b301-15a15bd5e8b0'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','c2211c89-7692-40cf-ab1f-4cd223429c23'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','ccf9d290-1ce5-48de-b31c-69398ce1ee0f'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','d6b7f200-dbf9-49a5-bf20-89e97e289f72'),('0ddee909-3edf-453b-ad38-12fd5196c9aa','e16d2679-64b9-4205-9568-42287d813347'),('21d10545-b02d-44bd-9ccb-39fa7012c697','5a368b99-c0a6-4c9b-abe9-06d64bab006a'),('3d864dc8-09df-4251-8306-953f2100b696','21d10545-b02d-44bd-9ccb-39fa7012c697'),('3d864dc8-09df-4251-8306-953f2100b696','77e47830-21d8-4700-b469-baed0e7fbb5a'),('3d864dc8-09df-4251-8306-953f2100b696','a14dc81a-501f-4690-8246-f0dd31fba0ea'),('3d864dc8-09df-4251-8306-953f2100b696','b9544eb8-77ec-49c3-8e67-7c794da7ee87'),('8deab9e1-af69-4674-bd63-c2f7b74cae3c','e038a4d5-be16-4ea7-9a85-ea83e5dd4871'),('9febfa59-e2fd-4e3c-8c3e-edfec9107565','1b5a79fe-3fd3-46d6-9b14-7f204a367344'),('c2211c89-7692-40cf-ab1f-4cd223429c23','80b3861f-e878-4cce-85ed-ecad80a888ca'),('c2211c89-7692-40cf-ab1f-4cd223429c23','ccf9d290-1ce5-48de-b31c-69398ce1ee0f');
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
INSERT INTO `DATABASECHANGELOG` VALUES ('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-19 11:14:08',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-19 11:14:08',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-19 11:14:08',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-19 11:14:09',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-19 11:14:09',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-19 11:14:09',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-19 11:14:10',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-19 11:14:10',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-19 11:14:11',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-19 11:14:12',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-19 11:14:12',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-19 11:14:12',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-19 11:14:12',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:14:12',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:14:12',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:14:12',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:14:12',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-19 11:14:13',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 11:14:14',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 11:14:14',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 11:14:14',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 11:14:14',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-19 11:14:14',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-19 11:14:14',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-19 11:14:14',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086845839'),('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-19 11:14:14',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-19 11:14:15',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-19 11:14:15',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-19 11:14:15',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-19 11:14:15',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-19 11:14:15',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-19 11:14:16',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:14:16',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:14:16',34,'MARK_RAN','9:3a32bace77c84d7678d035a7f5a8084e','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:14:16',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:14:16',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:14:16',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086845839'),('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-19 11:14:16',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-19 11:14:16',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:14:16',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:14:16',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:14:16',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:14:18',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-19 11:14:18',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:14:18',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:14:18',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:14:18',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:14:19',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:14:19',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 11:14:20',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 11:14:20',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-19 11:14:20',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 11:14:20',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086845839'),('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 11:14:20',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:14:20',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:14:20',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:14:20',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:14:22',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-19 11:14:22',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-19 11:14:22',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 11:14:22',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 11:14:22',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-19 11:14:22',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-19 11:14:22',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:14:22',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:14:23',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:14:23',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 11:14:23',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 11:14:23',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-19 11:14:23',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086845839'),('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-19 11:14:23',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.29.1',NULL,NULL,'5086845839'),('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:14:23',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086845839'),('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:14:23',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086845839'),('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:14:23',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086845839'),('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:14:23',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:14:23',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.29.1',NULL,NULL,'5086845839'),('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:14:23',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086845839'),('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:14:23',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:14:24',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:14:24',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:14:24',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086845839'),('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:14:24',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086845839'),('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:14:24',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086845839'),('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:14:24',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086845839'),('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:14:24',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086845839'),('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-19 11:14:24',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.29.1',NULL,NULL,'5086845839'),('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 11:14:24',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 11:14:24',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.29.1',NULL,NULL,'5086845839'),('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:14:24',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:14:24',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:14:24',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:14:24',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:14:24',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.29.1',NULL,NULL,'5086845839'),('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:14:24',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.29.1',NULL,NULL,'5086845839'),('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:14:24',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:14:24',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086845839'),('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:14:25',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:14:25',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:14:25',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:14:25',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:14:25',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:14:25',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086845839'),('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:14:25',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-19 11:14:25',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-19 11:14:25',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086845839'),('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-19 11:14:25',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086845839'),('18.0.15-30992-index-consent','keycloak','META-INF/jpa-changelog-18.0.15.xml','2026-11-19 11:14:25',107,'EXECUTED','9:80071ede7a05604b1f4906f3bf3b00f0','createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086845839'),('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-19 11:14:25',108,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:14:25',109,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086845839'),('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:14:25',110,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086845839'),('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:14:25',111,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-19 11:14:25',112,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 11:14:25',113,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.29.1',NULL,NULL,'5086845839'),('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 11:14:25',114,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 11:14:25',115,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 11:14:25',116,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 11:14:25',117,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.29.1',NULL,NULL,'5086845839'),('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 11:14:25',118,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086845839'),('24.0.0-9758','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:14:25',119,'EXECUTED','9:502c557a5189f600f0f445a9b49ebbce','addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('24.0.0-9758-2','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:14:25',120,'EXECUTED','9:bf0fdee10afdf597a987adbf291db7b2','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('24.0.0-26618-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:14:25',121,'EXECUTED','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('24.0.0-26618-reindex','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:14:25',122,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('24.0.2-27228','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:14:25',123,'EXECUTED','9:eaee11f6b8aa25d2cc6a84fb86fc6238','customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('24.0.2-27967-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:14:25',124,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('24.0.2-27967-reindex','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:14:25',125,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-28265-tables','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:25',126,'EXECUTED','9:deda2df035df23388af95bbd36c17cef','addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-28265-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',127,'EXECUTED','9:3e96709818458ae49f3c679ae58d263a','createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-28265-index-cleanup-uss-createdon','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',128,'EXECUTED','9:78ab4fc129ed5e8265dbcc3485fba92f','dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-28265-index-cleanup-uss-preload','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',129,'EXECUTED','9:de5f7c1f7e10994ed8b62e621d20eaab','dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-28265-index-cleanup-uss-by-usersess','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',130,'EXECUTED','9:6eee220d024e38e89c799417ec33667f','dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-28265-index-cleanup-css-preload','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',131,'EXECUTED','9:5411d2fb2891d3e8d63ddb55dfa3c0c9','dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-28265-index-2-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',132,'EXECUTED','9:b7ef76036d3126bb83c2423bf4d449d6','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-28265-index-2-not-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',133,'MARK_RAN','9:23396cf51ab8bc1ae6f0cac7f9f6fcf7','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-org','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',134,'EXECUTED','9:5c859965c2c9b9c72136c360649af157','createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN','',NULL,'4.29.1',NULL,NULL,'5086845839'),('unique-consentuser','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',135,'MARK_RAN','9:5857626a2ea8767e9a6c66bf3a2cb32f','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('unique-consentuser-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',136,'EXECUTED','9:b79478aad5adaa1bc428e31563f55e8e','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('25.0.0-28861-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:14:26',137,'EXECUTED','9:b9acb58ac958d9ada0fe12a5d4794ab1','createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET','',NULL,'4.29.1',NULL,NULL,'5086845839'),('26.0.0-org-alias','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',138,'EXECUTED','9:6ef7d63e4412b3c2d66ed179159886a4','addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG','',NULL,'4.29.1',NULL,NULL,'5086845839'),('26.0.0-org-group','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',139,'EXECUTED','9:da8e8087d80ef2ace4f89d8c5b9ca223','addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('26.0.0-org-indexes','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',140,'EXECUTED','9:79b05dcd610a8c7f25ec05135eec0857','createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN','',NULL,'4.29.1',NULL,NULL,'5086845839'),('26.0.0-org-group-membership','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',141,'EXECUTED','9:a6ace2ce583a421d89b01ba2a28dc2d4','addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP','',NULL,'4.29.1',NULL,NULL,'5086845839'),('31296-persist-revoked-access-tokens','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',142,'EXECUTED','9:64ef94489d42a358e8304b0e245f0ed4','createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN','',NULL,'4.29.1',NULL,NULL,'5086845839'),('31725-index-persist-revoked-access-tokens','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',143,'EXECUTED','9:b994246ec2bf7c94da881e1d28782c7b','createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN','',NULL,'4.29.1',NULL,NULL,'5086845839'),('26.0.0-idps-for-login','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',144,'EXECUTED','9:51f5fffadf986983d4bd59582c6c1604','addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange','',NULL,'4.29.1',NULL,NULL,'5086845839'),('26.0.0-32583-drop-redundant-index-on-client-session','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',145,'EXECUTED','9:24972d83bf27317a055d234187bb4af9','dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086845839'),('26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',146,'EXECUTED','9:febdc0f47f2ed241c59e60f58c3ceea5','dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...','',NULL,'4.29.1',NULL,NULL,'5086845839'),('26.0.0-33201-org-redirect-url','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:14:26',147,'EXECUTED','9:4d0e22b0ac68ebe9794fa9cb752ea660','addColumn tableName=ORG','',NULL,'4.29.1',NULL,NULL,'5086845839'),('26.0.6-34013','keycloak','META-INF/jpa-changelog-26.0.6.xml','2026-11-19 11:14:26',148,'EXECUTED','9:e6b686a15759aef99a6d758a5c4c6a26','addColumn tableName=ADMIN_EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086845839');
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
INSERT INTO `DATABASECHANGELOGLOCK` VALUES (1,0,NULL,NULL),(1000,0,NULL,NULL);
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
INSERT INTO `DEFAULT_CLIENT_SCOPE` VALUES ('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','195bf03f-674d-4a6b-b074-19274cd96b26',1),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','25164663-9e78-4c78-89ff-22e05c49272c',1),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','43ce073e-8515-4c59-8d2a-ec9cd810df1b',0),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','5121903f-867f-4ef7-a63f-f38efdaee7fb',0),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','55802a25-eb0d-4cea-a3b8-0126ddc83218',1),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','5db341e1-9839-4adc-8acb-c7d0afc41136',1),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','6adeda2b-dc92-4771-800e-860652a8e07c',1),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','9850973b-b519-43cc-bf4c-9d665fdba637',1),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','9e851537-a40f-4e0a-803b-abf9ab5a0282',0),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','ad9948f0-e072-40df-bead-6e7c4b3e510c',1),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','be6b5c7f-9594-4944-a364-abc4a2ebd19b',0),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','e38915ff-18e6-4c78-af71-34681bceb9c7',0),('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','ec6bd326-2dcb-47e7-8d19-09cb0034bb9d',1);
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
  `ORGANIZATION_ID` varchar(255) DEFAULT NULL,
  `HIDE_ON_LOGIN` tinyint DEFAULT '0',
  PRIMARY KEY (`INTERNAL_ID`),
  UNIQUE KEY `UK_2DAELWNIBJI49AVXSRTUF6XJ33` (`PROVIDER_ALIAS`,`REALM_ID`),
  KEY `IDX_IDENT_PROV_REALM` (`REALM_ID`),
  KEY `IDX_IDP_REALM_ORG` (`REALM_ID`,`ORGANIZATION_ID`),
  KEY `IDX_IDP_FOR_LOGIN` (`REALM_ID`,`ENABLED`,`LINK_ONLY`,`HIDE_ON_LOGIN`,`ORGANIZATION_ID`),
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
  `TYPE` int NOT NULL,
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
INSERT INTO `KEYCLOAK_ROLE` VALUES ('02fdd1b5-6d7b-48ce-bbac-6610bae2f883','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_manage-users}','manage-users','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('0ddee909-3edf-453b-ad38-12fd5196c9aa','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',0,'${role_admin}','admin','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL,NULL),('17b534aa-05a1-453d-9677-3397d6702d9e','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_create-client}','create-client','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('17d228ab-ba0a-4388-9f43-af94fdbc6940','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_query-realms}','query-realms','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('1b5a79fe-3fd3-46d6-9b14-7f204a367344','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_query-clients}','query-clients','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('21d10545-b02d-44bd-9ccb-39fa7012c697','adbfd994-15be-40f0-91fd-1e2b8f2bb487',1,'${role_manage-account}','manage-account','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','adbfd994-15be-40f0-91fd-1e2b8f2bb487',NULL),('2ba94439-3f7d-4577-b448-f90126185ba8','adbfd994-15be-40f0-91fd-1e2b8f2bb487',1,'${role_view-applications}','view-applications','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','adbfd994-15be-40f0-91fd-1e2b8f2bb487',NULL),('3d864dc8-09df-4251-8306-953f2100b696','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',0,'${role_default-roles}','default-roles-master','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL,NULL),('45a89003-8166-4fd0-bbb6-8bee4b029a8c','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_manage-events}','manage-events','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('4a7cd235-cf9d-433e-846c-afec8bfd314a','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_manage-clients}','manage-clients','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('4e753342-dc7e-4ecc-b07a-2c0ee2fb09b8','adbfd994-15be-40f0-91fd-1e2b8f2bb487',1,'${role_view-groups}','view-groups','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','adbfd994-15be-40f0-91fd-1e2b8f2bb487',NULL),('59acecc7-d12a-4af9-b568-49cb47352449','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_manage-realm}','manage-realm','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('5a368b99-c0a6-4c9b-abe9-06d64bab006a','adbfd994-15be-40f0-91fd-1e2b8f2bb487',1,'${role_manage-account-links}','manage-account-links','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','adbfd994-15be-40f0-91fd-1e2b8f2bb487',NULL),('5a3e1545-f90a-46d4-b983-30850b4526b0','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_view-identity-providers}','view-identity-providers','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('77e47830-21d8-4700-b469-baed0e7fbb5a','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',0,'${role_offline-access}','offline_access','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL,NULL),('7b676860-509d-4efd-b05c-35c64eda2338','adbfd994-15be-40f0-91fd-1e2b8f2bb487',1,'${role_delete-account}','delete-account','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','adbfd994-15be-40f0-91fd-1e2b8f2bb487',NULL),('80b3861f-e878-4cce-85ed-ecad80a888ca','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_query-users}','query-users','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('8a9f7742-141b-4a79-88b1-e44b2c29a6f0','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_view-realm}','view-realm','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('8deab9e1-af69-4674-bd63-c2f7b74cae3c','adbfd994-15be-40f0-91fd-1e2b8f2bb487',1,'${role_manage-consent}','manage-consent','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','adbfd994-15be-40f0-91fd-1e2b8f2bb487',NULL),('9febfa59-e2fd-4e3c-8c3e-edfec9107565','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_view-clients}','view-clients','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('a14dc81a-501f-4690-8246-f0dd31fba0ea','adbfd994-15be-40f0-91fd-1e2b8f2bb487',1,'${role_view-profile}','view-profile','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','adbfd994-15be-40f0-91fd-1e2b8f2bb487',NULL),('aa69182d-b156-4f1a-a263-254c5720df85','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_manage-authorization}','manage-authorization','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('b66cdd8d-7c7b-4dcd-acfa-c5a97cfe7fce','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_view-authorization}','view-authorization','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('b91bbb1d-f0bd-4e85-ae0b-d89dd24d723c','8c078d03-56ce-410b-8cc6-bb41fe0f162e',1,'${role_read-token}','read-token','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','8c078d03-56ce-410b-8cc6-bb41fe0f162e',NULL),('b9544eb8-77ec-49c3-8e67-7c794da7ee87','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',0,'${role_uma_authorization}','uma_authorization','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL,NULL),('c1b9b055-7717-469d-8e40-55851bfb75c7','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',0,'${role_create-realm}','create-realm','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',NULL,NULL),('c1fe67e5-72ec-4bcb-b301-15a15bd5e8b0','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_manage-identity-providers}','manage-identity-providers','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('c2211c89-7692-40cf-ab1f-4cd223429c23','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_view-users}','view-users','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('ccf9d290-1ce5-48de-b31c-69398ce1ee0f','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_query-groups}','query-groups','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('d6b7f200-dbf9-49a5-bf20-89e97e289f72','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_impersonation}','impersonation','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL),('e038a4d5-be16-4ea7-9a85-ea83e5dd4871','adbfd994-15be-40f0-91fd-1e2b8f2bb487',1,'${role_view-consent}','view-consent','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','adbfd994-15be-40f0-91fd-1e2b8f2bb487',NULL),('e16d2679-64b9-4205-9568-42287d813347','4db3928a-8619-49a0-8d65-cbb7c3b69c27',1,'${role_view-events}','view-events','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','4db3928a-8619-49a0-8d65-cbb7c3b69c27',NULL);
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
INSERT INTO `MIGRATION_MODEL` VALUES ('qr1cu','26.0.8',1795086867);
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
  `VERSION` int DEFAULT '0',
  PRIMARY KEY (`USER_SESSION_ID`,`CLIENT_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`OFFLINE_FLAG`)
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
  `BROKER_SESSION_ID` text,
  `VERSION` int DEFAULT '0',
  PRIMARY KEY (`USER_SESSION_ID`,`OFFLINE_FLAG`),
  KEY `IDX_OFFLINE_USS_BY_USER` (`USER_ID`,`REALM_ID`,`OFFLINE_FLAG`),
  KEY `IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH` (`REALM_ID`,`OFFLINE_FLAG`,`LAST_SESSION_REFRESH`),
  KEY `IDX_OFFLINE_USS_BY_BROKER_SESSION_ID` (`BROKER_SESSION_ID`(255),`REALM_ID`)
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
-- Table structure for table `ORG`
--

DROP TABLE IF EXISTS `ORG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `ORG` (
  `ID` varchar(255) NOT NULL,
  `ENABLED` tinyint NOT NULL,
  `REALM_ID` varchar(255) NOT NULL,
  `GROUP_ID` varchar(255) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `DESCRIPTION` text,
  `ALIAS` varchar(255) NOT NULL,
  `REDIRECT_URL` text,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_ORG_NAME` (`REALM_ID`,`NAME`),
  UNIQUE KEY `UK_ORG_GROUP` (`GROUP_ID`),
  UNIQUE KEY `UK_ORG_ALIAS` (`REALM_ID`,`ALIAS`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ORG`
--

LOCK TABLES `ORG` WRITE;
/*!40000 ALTER TABLE `ORG` DISABLE KEYS */;
/*!40000 ALTER TABLE `ORG` ENABLE KEYS */;
UNLOCK TABLES;

--
-- Table structure for table `ORG_DOMAIN`
--

DROP TABLE IF EXISTS `ORG_DOMAIN`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `ORG_DOMAIN` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VERIFIED` tinyint NOT NULL,
  `ORG_ID` varchar(255) NOT NULL,
  PRIMARY KEY (`ID`,`NAME`),
  KEY `IDX_ORG_DOMAIN_ORG_ID` (`ORG_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ORG_DOMAIN`
--

LOCK TABLES `ORG_DOMAIN` WRITE;
/*!40000 ALTER TABLE `ORG_DOMAIN` DISABLE KEYS */;
/*!40000 ALTER TABLE `ORG_DOMAIN` ENABLE KEYS */;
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
INSERT INTO `PROTOCOL_MAPPER` VALUES ('01eb87f5-e0c9-4736-a714-25aadaaebe55','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','address','openid-connect','oidc-address-mapper',NULL,'9e851537-a40f-4e0a-803b-abf9ab5a0282'),('0b8680ae-680b-4acb-bfe2-663c96e02c13','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('0eedbb9f-60f1-4bba-9444-7ff2bfdd9d60','acr loa level','openid-connect','oidc-acr-mapper',NULL,'25164663-9e78-4c78-89ff-22e05c49272c'),('1077b4dd-d049-467b-9b29-df639c158d54','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('17aa22eb-056e-4349-ace0-ce89ac739799','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('1ea06496-4a05-43ca-a1a7-925e68275122','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('229dd71f-7a2f-41b2-a73a-8e88533f3c20','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'ad9948f0-e072-40df-bead-6e7c4b3e510c'),('2b69d897-bd40-49b5-b009-6213e8909787','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('2ccd8b3b-db25-4de5-8ddf-c9e4147efcb2','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('34e7b351-6e53-4ed7-9cc3-78b9ec88f497','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('38fe9237-cfb8-46bb-86bb-7727b80fb0ba','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'ec6bd326-2dcb-47e7-8d19-09cb0034bb9d'),('3b5425d2-fa25-43d2-95af-bd046ea693b1','full name','openid-connect','oidc-full-name-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('3f9ea710-bf4a-479b-a4c9-f4254802e82a','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('422b3acd-986f-4226-b83a-82cc2ed09695','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('50a83d06-b577-4053-b699-beeec7ab62c6','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'43ce073e-8515-4c59-8d2a-ec9cd810df1b'),('53bb0bde-7f09-479a-ad33-a4a0e0f75089','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'e38915ff-18e6-4c78-af71-34681bceb9c7'),('572783df-7e0d-4bd6-a800-4790c00b556d','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'ad9948f0-e072-40df-bead-6e7c4b3e510c'),('5791e73a-4bc9-40d5-8be3-6b4d17d7f00d','audience resolve','openid-connect','oidc-audience-resolve-mapper','12f68115-4350-46eb-9d69-8058b83949b9',NULL),('6311db98-16f7-4531-a3da-a660242a5ec0','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'ad9948f0-e072-40df-bead-6e7c4b3e510c'),('668a142b-3a09-4390-928c-f68bb74d0a6e','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ec6bd326-2dcb-47e7-8d19-09cb0034bb9d'),('916a1329-c246-4b3b-aa79-f95675bffb8d','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'55802a25-eb0d-4cea-a3b8-0126ddc83218'),('93f6a777-e64a-4d14-855e-dfe272085492','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('a36042f3-59e5-4bfa-8fb5-65811d1fa571','organization','saml','saml-organization-membership-mapper',NULL,'195bf03f-674d-4a6b-b074-19274cd96b26'),('ac03a00a-3fa5-4a27-94d0-b7440bfbfa9c','auth_time','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'6adeda2b-dc92-4771-800e-860652a8e07c'),('b25d1739-0212-4c9b-8a8e-46a71ba49bad','role list','saml','saml-role-list-mapper',NULL,'5db341e1-9839-4adc-8acb-c7d0afc41136'),('c177a7c8-4694-4e4c-b4a6-6008657e3109','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'43ce073e-8515-4c59-8d2a-ec9cd810df1b'),('c421c16d-0f1e-4aa4-9682-37f1112bb789','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637'),('d9239f43-e6a6-47ab-8113-1caba26db31f','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'e38915ff-18e6-4c78-af71-34681bceb9c7'),('dbcce194-279d-4403-8945-d0bc75987be1','locale','openid-connect','oidc-usermodel-attribute-mapper','31de5dc1-d6d0-45d7-a257-87a74cab7593',NULL),('e68b2a00-e5ba-4410-b9f5-3d5549ed1976','organization','openid-connect','oidc-organization-membership-mapper',NULL,'be6b5c7f-9594-4944-a364-abc4a2ebd19b'),('ee710872-e705-4521-bb14-75147d59861f','sub','openid-connect','oidc-sub-mapper',NULL,'6adeda2b-dc92-4771-800e-860652a8e07c'),('fd6bf249-4527-496f-b16b-3980e23d3077','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9850973b-b519-43cc-bf4c-9d665fdba637');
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
INSERT INTO `PROTOCOL_MAPPER_CONFIG` VALUES ('01eb87f5-e0c9-4736-a714-25aadaaebe55','true','access.token.claim'),('01eb87f5-e0c9-4736-a714-25aadaaebe55','updated_at','claim.name'),('01eb87f5-e0c9-4736-a714-25aadaaebe55','true','id.token.claim'),('01eb87f5-e0c9-4736-a714-25aadaaebe55','true','introspection.token.claim'),('01eb87f5-e0c9-4736-a714-25aadaaebe55','long','jsonType.label'),('01eb87f5-e0c9-4736-a714-25aadaaebe55','updatedAt','user.attribute'),('01eb87f5-e0c9-4736-a714-25aadaaebe55','true','userinfo.token.claim'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','true','access.token.claim'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','true','id.token.claim'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','true','introspection.token.claim'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','country','user.attribute.country'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','formatted','user.attribute.formatted'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','locality','user.attribute.locality'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','postal_code','user.attribute.postal_code'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','region','user.attribute.region'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','street','user.attribute.street'),('0571c23b-b1c1-4715-8b56-c8a5c8a6ce20','true','userinfo.token.claim'),('0b8680ae-680b-4acb-bfe2-663c96e02c13','true','access.token.claim'),('0b8680ae-680b-4acb-bfe2-663c96e02c13','preferred_username','claim.name'),('0b8680ae-680b-4acb-bfe2-663c96e02c13','true','id.token.claim'),('0b8680ae-680b-4acb-bfe2-663c96e02c13','true','introspection.token.claim'),('0b8680ae-680b-4acb-bfe2-663c96e02c13','String','jsonType.label'),('0b8680ae-680b-4acb-bfe2-663c96e02c13','username','user.attribute'),('0b8680ae-680b-4acb-bfe2-663c96e02c13','true','userinfo.token.claim'),('0eedbb9f-60f1-4bba-9444-7ff2bfdd9d60','true','access.token.claim'),('0eedbb9f-60f1-4bba-9444-7ff2bfdd9d60','true','id.token.claim'),('0eedbb9f-60f1-4bba-9444-7ff2bfdd9d60','true','introspection.token.claim'),('1077b4dd-d049-467b-9b29-df639c158d54','true','access.token.claim'),('1077b4dd-d049-467b-9b29-df639c158d54','website','claim.name'),('1077b4dd-d049-467b-9b29-df639c158d54','true','id.token.claim'),('1077b4dd-d049-467b-9b29-df639c158d54','true','introspection.token.claim'),('1077b4dd-d049-467b-9b29-df639c158d54','String','jsonType.label'),('1077b4dd-d049-467b-9b29-df639c158d54','website','user.attribute'),('1077b4dd-d049-467b-9b29-df639c158d54','true','userinfo.token.claim'),('17aa22eb-056e-4349-ace0-ce89ac739799','true','access.token.claim'),('17aa22eb-056e-4349-ace0-ce89ac739799','given_name','claim.name'),('17aa22eb-056e-4349-ace0-ce89ac739799','true','id.token.claim'),('17aa22eb-056e-4349-ace0-ce89ac739799','true','introspection.token.claim'),('17aa22eb-056e-4349-ace0-ce89ac739799','String','jsonType.label'),('17aa22eb-056e-4349-ace0-ce89ac739799','firstName','user.attribute'),('17aa22eb-056e-4349-ace0-ce89ac739799','true','userinfo.token.claim'),('1ea06496-4a05-43ca-a1a7-925e68275122','true','access.token.claim'),('1ea06496-4a05-43ca-a1a7-925e68275122','birthdate','claim.name'),('1ea06496-4a05-43ca-a1a7-925e68275122','true','id.token.claim'),('1ea06496-4a05-43ca-a1a7-925e68275122','true','introspection.token.claim'),('1ea06496-4a05-43ca-a1a7-925e68275122','String','jsonType.label'),('1ea06496-4a05-43ca-a1a7-925e68275122','birthdate','user.attribute'),('1ea06496-4a05-43ca-a1a7-925e68275122','true','userinfo.token.claim'),('229dd71f-7a2f-41b2-a73a-8e88533f3c20','true','access.token.claim'),('229dd71f-7a2f-41b2-a73a-8e88533f3c20','realm_access.roles','claim.name'),('229dd71f-7a2f-41b2-a73a-8e88533f3c20','true','introspection.token.claim'),('229dd71f-7a2f-41b2-a73a-8e88533f3c20','String','jsonType.label'),('229dd71f-7a2f-41b2-a73a-8e88533f3c20','true','multivalued'),('229dd71f-7a2f-41b2-a73a-8e88533f3c20','foo','user.attribute'),('2b69d897-bd40-49b5-b009-6213e8909787','true','access.token.claim'),('2b69d897-bd40-49b5-b009-6213e8909787','gender','claim.name'),('2b69d897-bd40-49b5-b009-6213e8909787','true','id.token.claim'),('2b69d897-bd40-49b5-b009-6213e8909787','true','introspection.token.claim'),('2b69d897-bd40-49b5-b009-6213e8909787','String','jsonType.label'),('2b69d897-bd40-49b5-b009-6213e8909787','gender','user.attribute'),('2b69d897-bd40-49b5-b009-6213e8909787','true','userinfo.token.claim'),('2ccd8b3b-db25-4de5-8ddf-c9e4147efcb2','true','access.token.claim'),('2ccd8b3b-db25-4de5-8ddf-c9e4147efcb2','picture','claim.name'),('2ccd8b3b-db25-4de5-8ddf-c9e4147efcb2','true','id.token.claim'),('2ccd8b3b-db25-4de5-8ddf-c9e4147efcb2','true','introspection.token.claim'),('2ccd8b3b-db25-4de5-8ddf-c9e4147efcb2','String','jsonType.label'),('2ccd8b3b-db25-4de5-8ddf-c9e4147efcb2','picture','user.attribute'),('2ccd8b3b-db25-4de5-8ddf-c9e4147efcb2','true','userinfo.token.claim'),('34e7b351-6e53-4ed7-9cc3-78b9ec88f497','true','access.token.claim'),('34e7b351-6e53-4ed7-9cc3-78b9ec88f497','zoneinfo','claim.name'),('34e7b351-6e53-4ed7-9cc3-78b9ec88f497','true','id.token.claim'),('34e7b351-6e53-4ed7-9cc3-78b9ec88f497','true','introspection.token.claim'),('34e7b351-6e53-4ed7-9cc3-78b9ec88f497','String','jsonType.label'),('34e7b351-6e53-4ed7-9cc3-78b9ec88f497','zoneinfo','user.attribute'),('34e7b351-6e53-4ed7-9cc3-78b9ec88f497','true','userinfo.token.claim'),('38fe9237-cfb8-46bb-86bb-7727b80fb0ba','true','access.token.claim'),('38fe9237-cfb8-46bb-86bb-7727b80fb0ba','email_verified','claim.name'),('38fe9237-cfb8-46bb-86bb-7727b80fb0ba','true','id.token.claim'),('38fe9237-cfb8-46bb-86bb-7727b80fb0ba','true','introspection.token.claim'),('38fe9237-cfb8-46bb-86bb-7727b80fb0ba','boolean','jsonType.label'),('38fe9237-cfb8-46bb-86bb-7727b80fb0ba','emailVerified','user.attribute'),('38fe9237-cfb8-46bb-86bb-7727b80fb0ba','true','userinfo.token.claim'),('3b5425d2-fa25-43d2-95af-bd046ea693b1','true','access.token.claim'),('3b5425d2-fa25-43d2-95af-bd046ea693b1','true','id.token.claim'),('3b5425d2-fa25-43d2-95af-bd046ea693b1','true','introspection.token.claim'),('3b5425d2-fa25-43d2-95af-bd046ea693b1','true','userinfo.token.claim'),('3f9ea710-bf4a-479b-a4c9-f4254802e82a','true','access.token.claim'),('3f9ea710-bf4a-479b-a4c9-f4254802e82a','nickname','claim.name'),('3f9ea710-bf4a-479b-a4c9-f4254802e82a','true','id.token.claim'),('3f9ea710-bf4a-479b-a4c9-f4254802e82a','true','introspection.token.claim'),('3f9ea710-bf4a-479b-a4c9-f4254802e82a','String','jsonType.label'),('3f9ea710-bf4a-479b-a4c9-f4254802e82a','nickname','user.attribute'),('3f9ea710-bf4a-479b-a4c9-f4254802e82a','true','userinfo.token.claim'),('422b3acd-986f-4226-b83a-82cc2ed09695','true','access.token.claim'),('422b3acd-986f-4226-b83a-82cc2ed09695','profile','claim.name'),('422b3acd-986f-4226-b83a-82cc2ed09695','true','id.token.claim'),('422b3acd-986f-4226-b83a-82cc2ed09695','true','introspection.token.claim'),('422b3acd-986f-4226-b83a-82cc2ed09695','String','jsonType.label'),('422b3acd-986f-4226-b83a-82cc2ed09695','profile','user.attribute'),('422b3acd-986f-4226-b83a-82cc2ed09695','true','userinfo.token.claim'),('50a83d06-b577-4053-b699-beeec7ab62c6','true','access.token.claim'),('50a83d06-b577-4053-b699-beeec7ab62c6','upn','claim.name'),('50a83d06-b577-4053-b699-beeec7ab62c6','true','id.token.claim'),('50a83d06-b577-4053-b699-beeec7ab62c6','true','introspection.token.claim'),('50a83d06-b577-4053-b699-beeec7ab62c6','String','jsonType.label'),('50a83d06-b577-4053-b699-beeec7ab62c6','username','user.attribute'),('50a83d06-b577-4053-b699-beeec7ab62c6','true','userinfo.token.claim'),('53bb0bde-7f09-479a-ad33-a4a0e0f75089','true','access.token.claim'),('53bb0bde-7f09-479a-ad33-a4a0e0f75089','phone_number','claim.name'),('53bb0bde-7f09-479a-ad33-a4a0e0f75089','true','id.token.claim'),('53bb0bde-7f09-479a-ad33-a4a0e0f75089','true','introspection.token.claim'),('53bb0bde-7f09-479a-ad33-a4a0e0f75089','String','jsonType.label'),('53bb0bde-7f09-479a-ad33-a4a0e0f75089','phoneNumber','user.attribute'),('53bb0bde-7f09-479a-ad33-a4a0e0f75089','true','userinfo.token.claim'),('572783df-7e0d-4bd6-a800-4790c00b556d','true','access.token.claim'),('572783df-7e0d-4bd6-a800-4790c00b556d','resource_access.${client_id}.roles','claim.name'),('572783df-7e0d-4bd6-a800-4790c00b556d','true','introspection.token.claim'),('572783df-7e0d-4bd6-a800-4790c00b556d','String','jsonType.label'),('572783df-7e0d-4bd6-a800-4790c00b556d','true','multivalued'),('572783df-7e0d-4bd6-a800-4790c00b556d','foo','user.attribute'),('6311db98-16f7-4531-a3da-a660242a5ec0','true','access.token.claim'),('6311db98-16f7-4531-a3da-a660242a5ec0','true','introspection.token.claim'),('668a142b-3a09-4390-928c-f68bb74d0a6e','true','access.token.claim'),('668a142b-3a09-4390-928c-f68bb74d0a6e','email','claim.name'),('668a142b-3a09-4390-928c-f68bb74d0a6e','true','id.token.claim'),('668a142b-3a09-4390-928c-f68bb74d0a6e','true','introspection.token.claim'),('668a142b-3a09-4390-928c-f68bb74d0a6e','String','jsonType.label'),('668a142b-3a09-4390-928c-f68bb74d0a6e','email','user.attribute'),('668a142b-3a09-4390-928c-f68bb74d0a6e','true','userinfo.token.claim'),('916a1329-c246-4b3b-aa79-f95675bffb8d','true','access.token.claim'),('916a1329-c246-4b3b-aa79-f95675bffb8d','true','introspection.token.claim'),('93f6a777-e64a-4d14-855e-dfe272085492','true','access.token.claim'),('93f6a777-e64a-4d14-855e-dfe272085492','locale','claim.name'),('93f6a777-e64a-4d14-855e-dfe272085492','true','id.token.claim'),('93f6a777-e64a-4d14-855e-dfe272085492','true','introspection.token.claim'),('93f6a777-e64a-4d14-855e-dfe272085492','String','jsonType.label'),('93f6a777-e64a-4d14-855e-dfe272085492','locale','user.attribute'),('93f6a777-e64a-4d14-855e-dfe272085492','true','userinfo.token.claim'),('ac03a00a-3fa5-4a27-94d0-b7440bfbfa9c','true','access.token.claim'),('ac03a00a-3fa5-4a27-94d0-b7440bfbfa9c','auth_time','claim.name'),('ac03a00a-3fa5-4a27-94d0-b7440bfbfa9c','true','id.token.claim'),('ac03a00a-3fa5-4a27-94d0-b7440bfbfa9c','true','introspection.token.claim'),('ac03a00a-3fa5-4a27-94d0-b7440bfbfa9c','long','jsonType.label'),('ac03a00a-3fa5-4a27-94d0-b7440bfbfa9c','AUTH_TIME','user.session.note'),('b25d1739-0212-4c9b-8a8e-46a71ba49bad','Role','attribute.name'),('b25d1739-0212-4c9b-8a8e-46a71ba49bad','Basic','attribute.nameformat'),('b25d1739-0212-4c9b-8a8e-46a71ba49bad','false','single'),('c177a7c8-4694-4e4c-b4a6-6008657e3109','true','access.token.claim'),('c177a7c8-4694-4e4c-b4a6-6008657e3109','groups','claim.name'),('c177a7c8-4694-4e4c-b4a6-6008657e3109','true','id.token.claim'),('c177a7c8-4694-4e4c-b4a6-6008657e3109','true','introspection.token.claim'),('c177a7c8-4694-4e4c-b4a6-6008657e3109','String','jsonType.label'),('c177a7c8-4694-4e4c-b4a6-6008657e3109','true','multivalued'),('c177a7c8-4694-4e4c-b4a6-6008657e3109','foo','user.attribute'),('c421c16d-0f1e-4aa4-9682-37f1112bb789','true','access.token.claim'),('c421c16d-0f1e-4aa4-9682-37f1112bb789','family_name','claim.name'),('c421c16d-0f1e-4aa4-9682-37f1112bb789','true','id.token.claim'),('c421c16d-0f1e-4aa4-9682-37f1112bb789','true','introspection.token.claim'),('c421c16d-0f1e-4aa4-9682-37f1112bb789','String','jsonType.label'),('c421c16d-0f1e-4aa4-9682-37f1112bb789','lastName','user.attribute'),('c421c16d-0f1e-4aa4-9682-37f1112bb789','true','userinfo.token.claim'),('d9239f43-e6a6-47ab-8113-1caba26db31f','true','access.token.claim'),('d9239f43-e6a6-47ab-8113-1caba26db31f','phone_number_verified','claim.name'),('d9239f43-e6a6-47ab-8113-1caba26db31f','true','id.token.claim'),('d9239f43-e6a6-47ab-8113-1caba26db31f','true','introspection.token.claim'),('d9239f43-e6a6-47ab-8113-1caba26db31f','boolean','jsonType.label'),('d9239f43-e6a6-47ab-8113-1caba26db31f','phoneNumberVerified','user.attribute'),('d9239f43-e6a6-47ab-8113-1caba26db31f','true','userinfo.token.claim'),('dbcce194-279d-4403-8945-d0bc75987be1','true','access.token.claim'),('dbcce194-279d-4403-8945-d0bc75987be1','locale','claim.name'),('dbcce194-279d-4403-8945-d0bc75987be1','true','id.token.claim'),('dbcce194-279d-4403-8945-d0bc75987be1','true','introspection.token.claim'),('dbcce194-279d-4403-8945-d0bc75987be1','String','jsonType.label'),('dbcce194-279d-4403-8945-d0bc75987be1','locale','user.attribute'),('dbcce194-279d-4403-8945-d0bc75987be1','true','userinfo.token.claim'),('e68b2a00-e5ba-4410-b9f5-3d5549ed1976','true','access.token.claim'),('e68b2a00-e5ba-4410-b9f5-3d5549ed1976','organization','claim.name'),('e68b2a00-e5ba-4410-b9f5-3d5549ed1976','true','id.token.claim'),('e68b2a00-e5ba-4410-b9f5-3d5549ed1976','true','introspection.token.claim'),('e68b2a00-e5ba-4410-b9f5-3d5549ed1976','String','jsonType.label'),('e68b2a00-e5ba-4410-b9f5-3d5549ed1976','true','multivalued'),('ee710872-e705-4521-bb14-75147d59861f','true','access.token.claim'),('ee710872-e705-4521-bb14-75147d59861f','true','introspection.token.claim'),('fd6bf249-4527-496f-b16b-3980e23d3077','true','access.token.claim'),('fd6bf249-4527-496f-b16b-3980e23d3077','middle_name','claim.name'),('fd6bf249-4527-496f-b16b-3980e23d3077','true','id.token.claim'),('fd6bf249-4527-496f-b16b-3980e23d3077','true','introspection.token.claim'),('fd6bf249-4527-496f-b16b-3980e23d3077','String','jsonType.label'),('fd6bf249-4527-496f-b16b-3980e23d3077','middleName','user.attribute'),('fd6bf249-4527-496f-b16b-3980e23d3077','true','userinfo.token.claim');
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
INSERT INTO `REALM` VALUES ('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',60,300,60,NULL,NULL,NULL,1,0,0,NULL,'master',0,NULL,0,0,0,0,'EXTERNAL',1800,36000,0,0,'4db3928a-8619-49a0-8d65-cbb7c3b69c27',1800,0,NULL,0,0,0,0,0,1,30,6,'HmacSHA1','totp','75a3bfc9-dddd-4e5c-8847-8c0e5d29c7a3','94e7cc36-34f8-418a-b5a1-ac485178de5f','e21a2034-2503-4cdd-ba82-bc7013f82c5a','410cc25c-2e66-40c8-a5a0-b08bfa620a8e','75fc7d5f-5cac-45d3-8347-4eae0c5bbaab',2592000,0,900,1,0,'51b31873-4288-43e1-8e8c-e29a652364df',0,0,0,0,'3d864dc8-09df-4251-8306-953f2100b696');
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
INSERT INTO `REALM_ATTRIBUTE` VALUES ('_browser_header.contentSecurityPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),('_browser_header.contentSecurityPolicyReportOnly','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',''),('_browser_header.referrerPolicy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','no-referrer'),('_browser_header.strictTransportSecurity','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','max-age=31536000; includeSubDomains'),('_browser_header.xContentTypeOptions','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','nosniff'),('_browser_header.xFrameOptions','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','SAMEORIGIN'),('_browser_header.xRobotsTag','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','none'),('_browser_header.xXSSProtection','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','1; mode=block'),('bruteForceProtected','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','false'),('bruteForceStrategy','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','MULTIPLE'),('defaultSignatureAlgorithm','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','RS256'),('displayName','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','Keycloak'),('displayNameHtml','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),('failureFactor','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','30'),('firstBrokerLoginFlowId','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','411c19e1-8277-4711-b3f6-c5cf7aec9933'),('maxDeltaTimeSeconds','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','43200'),('maxFailureWaitSeconds','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','900'),('maxTemporaryLockouts','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','0'),('minimumQuickLoginWaitSeconds','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','60'),('offlineSessionMaxLifespan','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','5184000'),('offlineSessionMaxLifespanEnabled','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','false'),('permanentLockout','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','false'),('quickLoginCheckMilliSeconds','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','1000'),('realmReusableOtpCode','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','false'),('waitIncrementSeconds','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','60');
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
INSERT INTO `REALM_EVENTS_LISTENERS` VALUES ('2c3a490b-f351-4f2d-bd0e-ce9b2ec29917','jboss-logging');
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
INSERT INTO `REALM_REQUIRED_CREDENTIAL` VALUES ('password','password',1,1,'2c3a490b-f351-4f2d-bd0e-ce9b2ec29917');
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
INSERT INTO `REDIRECT_URIS` VALUES ('12f68115-4350-46eb-9d69-8058b83949b9','/realms/master/account/*'),('31de5dc1-d6d0-45d7-a257-87a74cab7593','/admin/master/console/*'),('adbfd994-15be-40f0-91fd-1e2b8f2bb487','/realms/master/account/*');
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
INSERT INTO `REQUIRED_ACTION_PROVIDER` VALUES ('07be49bb-a50c-4b04-a2bf-aec4f83979ff','delete_credential','Delete Credential','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',1,0,'delete_credential',100),('122fbb9e-9144-4cfd-8ffd-e2099aa980e4','CONFIGURE_TOTP','Configure OTP','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',1,0,'CONFIGURE_TOTP',10),('1aba1700-f473-4228-adfa-da8da172d07a','UPDATE_PROFILE','Update Profile','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',1,0,'UPDATE_PROFILE',40),('2bb4b727-1e04-418b-9712-1ea70fa2059f','UPDATE_PASSWORD','Update Password','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',1,0,'UPDATE_PASSWORD',30),('34ce8262-34de-448e-8a9c-d56362b4ff64','update_user_locale','Update User Locale','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',1,0,'update_user_locale',1000),('4062effb-f70a-4574-beef-4f7b4c1dcca2','webauthn-register','Webauthn Register','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',1,0,'webauthn-register',70),('40cc09cb-d8ae-42bb-bb64-9405b72cfe19','webauthn-register-passwordless','Webauthn Register Passwordless','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',1,0,'webauthn-register-passwordless',80),('517e964b-3300-4172-b269-d757b174ef0f','VERIFY_EMAIL','Verify Email','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',1,0,'VERIFY_EMAIL',50),('669aa204-bf35-4af1-a482-1264bf0b34cc','delete_account','Delete Account','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',0,0,'delete_account',60),('75334804-6e4b-47bf-a090-7f7a7be66b8c','VERIFY_PROFILE','Verify Profile','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',1,0,'VERIFY_PROFILE',90),('a6b9ecd2-02db-4b0a-86b1-362b1fa989fd','TERMS_AND_CONDITIONS','Terms and Conditions','2c3a490b-f351-4f2d-bd0e-ce9b2ec29917',0,0,'TERMS_AND_CONDITIONS',20);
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
  KEY `IDX_PERM_TICKET_REQUESTER` (`REQUESTER`),
  KEY `IDX_PERM_TICKET_OWNER` (`OWNER`),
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
-- Table structure for table `REVOKED_TOKEN`
--

DROP TABLE IF EXISTS `REVOKED_TOKEN`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `REVOKED_TOKEN` (
  `ID` varchar(255) NOT NULL,
  `EXPIRE` bigint NOT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_REV_TOKEN_ON_EXPIRE` (`EXPIRE`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REVOKED_TOKEN`
--

LOCK TABLES `REVOKED_TOKEN` WRITE;
/*!40000 ALTER TABLE `REVOKED_TOKEN` DISABLE KEYS */;
/*!40000 ALTER TABLE `REVOKED_TOKEN` ENABLE KEYS */;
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
INSERT INTO `SCOPE_MAPPING` VALUES ('12f68115-4350-46eb-9d69-8058b83949b9','21d10545-b02d-44bd-9ccb-39fa7012c697'),('12f68115-4350-46eb-9d69-8058b83949b9','4e753342-dc7e-4ecc-b07a-2c0ee2fb09b8');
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
  UNIQUE KEY `UK_LOCAL_CONSENT` (`CLIENT_ID`,`USER_ID`),
  UNIQUE KEY `UK_EXTERNAL_CONSENT` (`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`USER_ID`),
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
  KEY `IDX_USCONSENT_SCOPE_ID` (`SCOPE_ID`),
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
  `MEMBERSHIP_TYPE` varchar(255) NOT NULL,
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
INSERT INTO `WEB_ORIGINS` VALUES ('31de5dc1-d6d0-45d7-a257-87a74cab7593','+');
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

-- Dump completed on 2026-11-19 11:14:32
