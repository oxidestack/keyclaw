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
INSERT INTO `AUTHENTICATION_EXECUTION` VALUES ('035bfa86-b268-4e17-80ad-5312c3151ecb',NULL,'direct-grant-validate-otp','6d41a6b1-e427-4e98-9839-3febcee98979','3c06ad2a-ebea-40a6-b339-b05d5fb3a68c',0,20,0,NULL,NULL),('0b3f7bf4-be40-4df1-8212-902ea00243ed',NULL,'http-basic-authenticator','6d41a6b1-e427-4e98-9839-3febcee98979','e7c1b48f-5793-4e6f-ba1e-ab4295e0fbab',0,10,0,NULL,NULL),('0c7064d7-bc37-45ff-be96-ea0b4f78ac7f',NULL,'client-x509','6d41a6b1-e427-4e98-9839-3febcee98979','e45eef12-ac4d-4467-a8f9-d11425021f7e',2,40,0,NULL,NULL),('0f5f0c6e-f6f2-4610-bcd3-78e6bfa5af47',NULL,'reset-password','6d41a6b1-e427-4e98-9839-3febcee98979','624d13e7-0056-41a2-af51-63e5f1d0f796',0,30,0,NULL,NULL),('12c29871-5b75-411c-8d28-75dda611a49d',NULL,'auth-spnego','6d41a6b1-e427-4e98-9839-3febcee98979','69997411-968f-4cb1-83af-abe925c3def2',3,20,0,NULL,NULL),('1453b3da-8a30-45db-9e79-3637d6038f99',NULL,'identity-provider-redirector','6d41a6b1-e427-4e98-9839-3febcee98979','69997411-968f-4cb1-83af-abe925c3def2',2,25,0,NULL,NULL),('16b5aec3-bba0-47d4-8ca1-60df0ca050a9',NULL,NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','624d13e7-0056-41a2-af51-63e5f1d0f796',1,40,1,'241b4ff5-9ae8-488b-aae1-10d0add3c05d',NULL),('16fdc8fe-b555-415b-b584-6443fbbf520f',NULL,NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','6719c65b-04d9-4a01-a167-56ea47f5dfaf',0,20,1,'ec957354-e769-44e3-8020-f217ad8654c5',NULL),('1f5d19de-dde4-4ba3-87ae-f8608e4bc938',NULL,NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','1d3fd153-4989-49d0-885c-063d58a98f3b',1,20,1,'6e2d7c0b-b31f-44a8-815f-0ead6a3368ce',NULL),('285e1bd3-14d5-4bc1-aafd-55e2a405e4de',NULL,'conditional-user-configured','6d41a6b1-e427-4e98-9839-3febcee98979','3c06ad2a-ebea-40a6-b339-b05d5fb3a68c',0,10,0,NULL,NULL),('30c7a470-3378-428d-8cb9-9406558b2f31',NULL,'auth-cookie','6d41a6b1-e427-4e98-9839-3febcee98979','69997411-968f-4cb1-83af-abe925c3def2',2,10,0,NULL,NULL),('349f8581-238a-42f3-ab64-555b51cef0ae',NULL,'idp-username-password-form','6d41a6b1-e427-4e98-9839-3febcee98979','93a4546e-6104-41a2-bb0e-fe4b4a3587e1',0,10,0,NULL,NULL),('388ce5a9-2289-4264-9091-54a96cb3f1e4',NULL,'idp-email-verification','6d41a6b1-e427-4e98-9839-3febcee98979','ec957354-e769-44e3-8020-f217ad8654c5',2,10,0,NULL,NULL),('4015dbed-55ab-4181-b662-0830c54ae655',NULL,'conditional-user-configured','6d41a6b1-e427-4e98-9839-3febcee98979','c9b05c80-902c-441a-92d9-926da7659cb5',0,10,0,NULL,NULL),('494c939a-40e6-451b-adb9-0dd0aa0ac2ba',NULL,NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','6cf52536-481a-477e-8a62-e265c7694acb',1,30,1,'3c06ad2a-ebea-40a6-b339-b05d5fb3a68c',NULL),('4d4a727f-ab5a-469a-8d77-ddc1f8ee4192',NULL,'auth-otp-form','6d41a6b1-e427-4e98-9839-3febcee98979','c9b05c80-902c-441a-92d9-926da7659cb5',0,20,0,NULL,NULL),('4d8f2b19-3909-4984-9c74-bda256f40672',NULL,'registration-terms-and-conditions','6d41a6b1-e427-4e98-9839-3febcee98979','c3a5616d-55d6-42a8-b036-e4f710d1d7c0',3,70,0,NULL,NULL),('524d48aa-07b5-49ff-9415-d50223ee67a6',NULL,'docker-http-basic-authenticator','6d41a6b1-e427-4e98-9839-3febcee98979','a12409ad-38b0-4ebb-8acf-7a297ad48957',0,10,0,NULL,NULL),('5a534d48-cf2b-46b1-9f5c-11253ee3c2e7',NULL,'client-secret-jwt','6d41a6b1-e427-4e98-9839-3febcee98979','e45eef12-ac4d-4467-a8f9-d11425021f7e',2,30,0,NULL,NULL),('6196d859-e6e0-49f5-bcc6-03bacff7a198',NULL,'client-jwt','6d41a6b1-e427-4e98-9839-3febcee98979','e45eef12-ac4d-4467-a8f9-d11425021f7e',2,20,0,NULL,NULL),('733f410e-a1b4-4502-8698-b9c1ba2d11d4',NULL,'registration-page-form','6d41a6b1-e427-4e98-9839-3febcee98979','635f3d5e-de5a-4522-a29f-a03818c01b39',0,10,1,'c3a5616d-55d6-42a8-b036-e4f710d1d7c0',NULL),('82386ee4-3b6d-4c45-a286-27e146dd2989',NULL,'registration-recaptcha-action','6d41a6b1-e427-4e98-9839-3febcee98979','c3a5616d-55d6-42a8-b036-e4f710d1d7c0',3,60,0,NULL,NULL),('9556b885-87df-40e9-9a2f-cadde398ce33',NULL,'auth-username-password-form','6d41a6b1-e427-4e98-9839-3febcee98979','1d3fd153-4989-49d0-885c-063d58a98f3b',0,10,0,NULL,NULL),('961f4914-8922-415c-9896-d7d2d4e70a0c',NULL,'reset-credential-email','6d41a6b1-e427-4e98-9839-3febcee98979','624d13e7-0056-41a2-af51-63e5f1d0f796',0,20,0,NULL,NULL),('99f7aa11-4610-4b39-805a-367f0ae9833c',NULL,'direct-grant-validate-password','6d41a6b1-e427-4e98-9839-3febcee98979','6cf52536-481a-477e-8a62-e265c7694acb',0,20,0,NULL,NULL),('9d438403-78d2-466f-9c83-b8c052249ace',NULL,'client-secret','6d41a6b1-e427-4e98-9839-3febcee98979','e45eef12-ac4d-4467-a8f9-d11425021f7e',2,10,0,NULL,NULL),('a0cf4d88-6458-4fb4-a61f-2bdab477901c',NULL,'conditional-user-configured','6d41a6b1-e427-4e98-9839-3febcee98979','6e2d7c0b-b31f-44a8-815f-0ead6a3368ce',0,10,0,NULL,NULL),('a2bc54e5-6cda-4fe9-a3d2-4b32bc9f5192',NULL,NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','ec957354-e769-44e3-8020-f217ad8654c5',2,20,1,'93a4546e-6104-41a2-bb0e-fe4b4a3587e1',NULL),('a7045f4e-7318-445e-8253-dfad562e1087',NULL,'idp-create-user-if-unique','6d41a6b1-e427-4e98-9839-3febcee98979','e4c54b59-d35b-4822-9d4e-29c9a8be6da9',2,10,0,NULL,'96f7a337-019c-4d5f-928a-648ddebe90a3'),('aaf8e4aa-a2a8-4a44-b030-f8fe63d93406',NULL,'conditional-user-configured','6d41a6b1-e427-4e98-9839-3febcee98979','241b4ff5-9ae8-488b-aae1-10d0add3c05d',0,10,0,NULL,NULL),('af701638-ba5c-4587-a5e8-d9579b2b5aea',NULL,'reset-credentials-choose-user','6d41a6b1-e427-4e98-9839-3febcee98979','624d13e7-0056-41a2-af51-63e5f1d0f796',0,10,0,NULL,NULL),('becc5c88-5d0e-4c9a-b765-7b80460f4e94',NULL,NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','93a4546e-6104-41a2-bb0e-fe4b4a3587e1',1,20,1,'c9b05c80-902c-441a-92d9-926da7659cb5',NULL),('c01c94ef-8967-416f-a1f7-1d903c8daeed',NULL,'idp-confirm-link','6d41a6b1-e427-4e98-9839-3febcee98979','6719c65b-04d9-4a01-a167-56ea47f5dfaf',0,10,0,NULL,NULL),('c4a1ae79-0119-4b85-9ecc-4a2d2e7865ba',NULL,'idp-review-profile','6d41a6b1-e427-4e98-9839-3febcee98979','792df058-025f-4797-b2ef-ea1d0e10c6e9',0,10,0,NULL,'fe257ec4-ccdf-4dbb-9e8f-797c16e7c6f9'),('c4ac6fcc-ab34-4847-881a-f61388b967b1',NULL,'reset-otp','6d41a6b1-e427-4e98-9839-3febcee98979','241b4ff5-9ae8-488b-aae1-10d0add3c05d',0,20,0,NULL,NULL),('d072f1f9-9ae2-4962-8013-03bc16b971ed',NULL,'registration-user-creation','6d41a6b1-e427-4e98-9839-3febcee98979','c3a5616d-55d6-42a8-b036-e4f710d1d7c0',0,20,0,NULL,NULL),('d0c935cb-6c8b-4d5c-95bb-4f7d2a6ab7ad',NULL,'direct-grant-validate-username','6d41a6b1-e427-4e98-9839-3febcee98979','6cf52536-481a-477e-8a62-e265c7694acb',0,10,0,NULL,NULL),('d52c4526-4edb-4455-8fa9-80db3a175ceb',NULL,'auth-otp-form','6d41a6b1-e427-4e98-9839-3febcee98979','6e2d7c0b-b31f-44a8-815f-0ead6a3368ce',0,20,0,NULL,NULL),('ddca8007-6862-47d7-90de-4686362cf326',NULL,NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','69997411-968f-4cb1-83af-abe925c3def2',2,30,1,'1d3fd153-4989-49d0-885c-063d58a98f3b',NULL),('ef3ea5d0-f37f-4c65-bae0-3fcba6adb326',NULL,NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','e4c54b59-d35b-4822-9d4e-29c9a8be6da9',2,20,1,'6719c65b-04d9-4a01-a167-56ea47f5dfaf',NULL),('fa548a3a-8423-4209-8695-3b686d93c055',NULL,NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','792df058-025f-4797-b2ef-ea1d0e10c6e9',0,20,1,'e4c54b59-d35b-4822-9d4e-29c9a8be6da9',NULL),('ff03debd-f06b-40e8-a4a8-7d2724d8a32b',NULL,'registration-password-action','6d41a6b1-e427-4e98-9839-3febcee98979','c3a5616d-55d6-42a8-b036-e4f710d1d7c0',0,50,0,NULL,NULL);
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
INSERT INTO `AUTHENTICATION_FLOW` VALUES ('1d3fd153-4989-49d0-885c-063d58a98f3b','forms','Username, password, otp and other auth forms.','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',0,1),('241b4ff5-9ae8-488b-aae1-10d0add3c05d','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',0,1),('3c06ad2a-ebea-40a6-b339-b05d5fb3a68c','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',0,1),('624d13e7-0056-41a2-af51-63e5f1d0f796','reset credentials','Reset credentials for a user if they forgot their password or something','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',1,1),('635f3d5e-de5a-4522-a29f-a03818c01b39','registration','Registration flow','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',1,1),('6719c65b-04d9-4a01-a167-56ea47f5dfaf','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',0,1),('69997411-968f-4cb1-83af-abe925c3def2','browser','Browser based authentication','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',1,1),('6cf52536-481a-477e-8a62-e265c7694acb','direct grant','OpenID Connect Resource Owner Grant','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',1,1),('6e2d7c0b-b31f-44a8-815f-0ead6a3368ce','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',0,1),('792df058-025f-4797-b2ef-ea1d0e10c6e9','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',1,1),('93a4546e-6104-41a2-bb0e-fe4b4a3587e1','Verify Existing Account by Re-authentication','Reauthentication of existing account','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',0,1),('a12409ad-38b0-4ebb-8acf-7a297ad48957','docker auth','Used by Docker clients to authenticate against the IDP','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',1,1),('c3a5616d-55d6-42a8-b036-e4f710d1d7c0','registration form','Registration form','6d41a6b1-e427-4e98-9839-3febcee98979','form-flow',0,1),('c9b05c80-902c-441a-92d9-926da7659cb5','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',0,1),('e45eef12-ac4d-4467-a8f9-d11425021f7e','clients','Base authentication for clients','6d41a6b1-e427-4e98-9839-3febcee98979','client-flow',1,1),('e4c54b59-d35b-4822-9d4e-29c9a8be6da9','User creation or linking','Flow for the existing/non-existing user alternatives','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',0,1),('e7c1b48f-5793-4e6f-ba1e-ab4295e0fbab','saml ecp','SAML ECP Profile Authentication Flow','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',1,1),('ec957354-e769-44e3-8020-f217ad8654c5','Account verification options','Method with which to verity the existing account','6d41a6b1-e427-4e98-9839-3febcee98979','basic-flow',0,1);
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
INSERT INTO `AUTHENTICATOR_CONFIG` VALUES ('96f7a337-019c-4d5f-928a-648ddebe90a3','create unique user config','6d41a6b1-e427-4e98-9839-3febcee98979'),('fe257ec4-ccdf-4dbb-9e8f-797c16e7c6f9','review profile config','6d41a6b1-e427-4e98-9839-3febcee98979');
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
INSERT INTO `AUTHENTICATOR_CONFIG_ENTRY` VALUES ('96f7a337-019c-4d5f-928a-648ddebe90a3','false','require.password.update.after.registration'),('fe257ec4-ccdf-4dbb-9e8f-797c16e7c6f9','missing','update.profile.on.first.login');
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
INSERT INTO `CLIENT` VALUES ('194de826-1179-4289-b4a6-e628119308e8',1,0,'broker',0,0,NULL,NULL,1,NULL,0,'6d41a6b1-e427-4e98-9839-3febcee98979','openid-connect',0,0,0,'${client_broker}',0,'client-secret',NULL,NULL,NULL,1,0,0,0),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',1,0,'account',0,1,NULL,'/realms/master/account/',0,NULL,0,'6d41a6b1-e427-4e98-9839-3febcee98979','openid-connect',0,0,0,'${client_account}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),('5a45851a-be1b-4a97-9b79-d94f343416ca',1,0,'account-console',0,1,NULL,'/realms/master/account/',0,NULL,0,'6d41a6b1-e427-4e98-9839-3febcee98979','openid-connect',0,0,0,'${client_account-console}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6',1,1,'security-admin-console',0,1,NULL,'/admin/master/console/',0,NULL,0,'6d41a6b1-e427-4e98-9839-3febcee98979','openid-connect',0,0,0,'${client_security-admin-console}',0,'client-secret','${authAdminUrl}',NULL,NULL,1,0,0,0),('abc7980e-667c-4433-90ee-78101d7c1c76',1,0,'master-realm',0,0,NULL,NULL,1,NULL,0,'6d41a6b1-e427-4e98-9839-3febcee98979',NULL,0,0,0,'master Realm',0,'client-secret',NULL,NULL,NULL,1,0,0,0),('f681e29a-ebca-453a-a1ff-a195e6f6d060',1,1,'admin-cli',0,1,NULL,NULL,0,NULL,0,'6d41a6b1-e427-4e98-9839-3febcee98979','openid-connect',0,0,0,'${client_admin-cli}',0,'client-secret',NULL,NULL,NULL,0,0,1,0);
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
INSERT INTO `CLIENT_ATTRIBUTES` VALUES ('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','post.logout.redirect.uris','+'),('5a45851a-be1b-4a97-9b79-d94f343416ca','pkce.code.challenge.method','S256'),('5a45851a-be1b-4a97-9b79-d94f343416ca','post.logout.redirect.uris','+'),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','client.use.lightweight.access.token.enabled','true'),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','pkce.code.challenge.method','S256'),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','post.logout.redirect.uris','+'),('f681e29a-ebca-453a-a1ff-a195e6f6d060','client.use.lightweight.access.token.enabled','true');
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
INSERT INTO `CLIENT_SCOPE` VALUES ('0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1','phone','6d41a6b1-e427-4e98-9839-3febcee98979','OpenID Connect built-in scope: phone','openid-connect'),('08847fc8-c9ec-46e5-86e7-eb274ee2b91c','acr','6d41a6b1-e427-4e98-9839-3febcee98979','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),('203b6229-5265-40e1-818d-f503d44781b9','organization','6d41a6b1-e427-4e98-9839-3febcee98979','Additional claims about the organization a subject belongs to','openid-connect'),('4dedc955-c3f1-4f56-a2d8-239b0598f616','saml_organization','6d41a6b1-e427-4e98-9839-3febcee98979','Organization Membership','saml'),('50d65d9c-2ec8-435c-8247-db0cf15b5212','web-origins','6d41a6b1-e427-4e98-9839-3febcee98979','OpenID Connect scope for add allowed web origins to the access token','openid-connect'),('5b78e79d-79b7-4729-9aae-7fc9f45b2381','offline_access','6d41a6b1-e427-4e98-9839-3febcee98979','OpenID Connect built-in scope: offline_access','openid-connect'),('6dad222e-3ad5-4fbc-8718-d55434a21259','basic','6d41a6b1-e427-4e98-9839-3febcee98979','OpenID Connect scope for add all basic claims to the token','openid-connect'),('8c552fdb-4cb8-49ac-a602-627d86847358','profile','6d41a6b1-e427-4e98-9839-3febcee98979','OpenID Connect built-in scope: profile','openid-connect'),('93666132-3b47-406c-931d-7db6a38174d8','service_account','6d41a6b1-e427-4e98-9839-3febcee98979','Specific scope for a client enabled for service accounts','openid-connect'),('befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3','email','6d41a6b1-e427-4e98-9839-3febcee98979','OpenID Connect built-in scope: email','openid-connect'),('e21924aa-5ce1-484e-8e16-064bd0b3aaed','roles','6d41a6b1-e427-4e98-9839-3febcee98979','OpenID Connect scope for add user roles to the access token','openid-connect'),('ed708fb6-56e6-46a3-9484-c1745496a14c','role_list','6d41a6b1-e427-4e98-9839-3febcee98979','SAML role list','saml'),('f21d1a2c-1976-46d4-b62b-084fb64d2fa1','address','6d41a6b1-e427-4e98-9839-3febcee98979','OpenID Connect built-in scope: address','openid-connect'),('f3bc3457-f425-4ceb-991d-615b5dc44b61','microprofile-jwt','6d41a6b1-e427-4e98-9839-3febcee98979','Microprofile - JWT built-in scope','openid-connect');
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
INSERT INTO `CLIENT_SCOPE_ATTRIBUTES` VALUES ('0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1','${phoneScopeConsentText}','consent.screen.text'),('0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1','true','display.on.consent.screen'),('0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1','true','include.in.token.scope'),('08847fc8-c9ec-46e5-86e7-eb274ee2b91c','false','display.on.consent.screen'),('08847fc8-c9ec-46e5-86e7-eb274ee2b91c','false','include.in.token.scope'),('203b6229-5265-40e1-818d-f503d44781b9','${organizationScopeConsentText}','consent.screen.text'),('203b6229-5265-40e1-818d-f503d44781b9','true','display.on.consent.screen'),('203b6229-5265-40e1-818d-f503d44781b9','true','include.in.token.scope'),('4dedc955-c3f1-4f56-a2d8-239b0598f616','false','display.on.consent.screen'),('50d65d9c-2ec8-435c-8247-db0cf15b5212','','consent.screen.text'),('50d65d9c-2ec8-435c-8247-db0cf15b5212','false','display.on.consent.screen'),('50d65d9c-2ec8-435c-8247-db0cf15b5212','false','include.in.token.scope'),('5b78e79d-79b7-4729-9aae-7fc9f45b2381','${offlineAccessScopeConsentText}','consent.screen.text'),('5b78e79d-79b7-4729-9aae-7fc9f45b2381','true','display.on.consent.screen'),('6dad222e-3ad5-4fbc-8718-d55434a21259','false','display.on.consent.screen'),('6dad222e-3ad5-4fbc-8718-d55434a21259','false','include.in.token.scope'),('8c552fdb-4cb8-49ac-a602-627d86847358','${profileScopeConsentText}','consent.screen.text'),('8c552fdb-4cb8-49ac-a602-627d86847358','true','display.on.consent.screen'),('8c552fdb-4cb8-49ac-a602-627d86847358','true','include.in.token.scope'),('93666132-3b47-406c-931d-7db6a38174d8','false','display.on.consent.screen'),('93666132-3b47-406c-931d-7db6a38174d8','false','include.in.token.scope'),('befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3','${emailScopeConsentText}','consent.screen.text'),('befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3','true','display.on.consent.screen'),('befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3','true','include.in.token.scope'),('e21924aa-5ce1-484e-8e16-064bd0b3aaed','${rolesScopeConsentText}','consent.screen.text'),('e21924aa-5ce1-484e-8e16-064bd0b3aaed','true','display.on.consent.screen'),('e21924aa-5ce1-484e-8e16-064bd0b3aaed','false','include.in.token.scope'),('ed708fb6-56e6-46a3-9484-c1745496a14c','${samlRoleListScopeConsentText}','consent.screen.text'),('ed708fb6-56e6-46a3-9484-c1745496a14c','true','display.on.consent.screen'),('f21d1a2c-1976-46d4-b62b-084fb64d2fa1','${addressScopeConsentText}','consent.screen.text'),('f21d1a2c-1976-46d4-b62b-084fb64d2fa1','true','display.on.consent.screen'),('f21d1a2c-1976-46d4-b62b-084fb64d2fa1','true','include.in.token.scope'),('f3bc3457-f425-4ceb-991d-615b5dc44b61','false','display.on.consent.screen'),('f3bc3457-f425-4ceb-991d-615b5dc44b61','true','include.in.token.scope');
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
INSERT INTO `CLIENT_SCOPE_CLIENT` VALUES ('194de826-1179-4289-b4a6-e628119308e8','0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1',0),('194de826-1179-4289-b4a6-e628119308e8','08847fc8-c9ec-46e5-86e7-eb274ee2b91c',1),('194de826-1179-4289-b4a6-e628119308e8','203b6229-5265-40e1-818d-f503d44781b9',0),('194de826-1179-4289-b4a6-e628119308e8','50d65d9c-2ec8-435c-8247-db0cf15b5212',1),('194de826-1179-4289-b4a6-e628119308e8','5b78e79d-79b7-4729-9aae-7fc9f45b2381',0),('194de826-1179-4289-b4a6-e628119308e8','6dad222e-3ad5-4fbc-8718-d55434a21259',1),('194de826-1179-4289-b4a6-e628119308e8','8c552fdb-4cb8-49ac-a602-627d86847358',1),('194de826-1179-4289-b4a6-e628119308e8','befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3',1),('194de826-1179-4289-b4a6-e628119308e8','e21924aa-5ce1-484e-8e16-064bd0b3aaed',1),('194de826-1179-4289-b4a6-e628119308e8','f21d1a2c-1976-46d4-b62b-084fb64d2fa1',0),('194de826-1179-4289-b4a6-e628119308e8','f3bc3457-f425-4ceb-991d-615b5dc44b61',0),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1',0),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','08847fc8-c9ec-46e5-86e7-eb274ee2b91c',1),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','203b6229-5265-40e1-818d-f503d44781b9',0),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','50d65d9c-2ec8-435c-8247-db0cf15b5212',1),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','5b78e79d-79b7-4729-9aae-7fc9f45b2381',0),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','6dad222e-3ad5-4fbc-8718-d55434a21259',1),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','8c552fdb-4cb8-49ac-a602-627d86847358',1),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3',1),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','e21924aa-5ce1-484e-8e16-064bd0b3aaed',1),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','f21d1a2c-1976-46d4-b62b-084fb64d2fa1',0),('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','f3bc3457-f425-4ceb-991d-615b5dc44b61',0),('5a45851a-be1b-4a97-9b79-d94f343416ca','0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1',0),('5a45851a-be1b-4a97-9b79-d94f343416ca','08847fc8-c9ec-46e5-86e7-eb274ee2b91c',1),('5a45851a-be1b-4a97-9b79-d94f343416ca','203b6229-5265-40e1-818d-f503d44781b9',0),('5a45851a-be1b-4a97-9b79-d94f343416ca','50d65d9c-2ec8-435c-8247-db0cf15b5212',1),('5a45851a-be1b-4a97-9b79-d94f343416ca','5b78e79d-79b7-4729-9aae-7fc9f45b2381',0),('5a45851a-be1b-4a97-9b79-d94f343416ca','6dad222e-3ad5-4fbc-8718-d55434a21259',1),('5a45851a-be1b-4a97-9b79-d94f343416ca','8c552fdb-4cb8-49ac-a602-627d86847358',1),('5a45851a-be1b-4a97-9b79-d94f343416ca','befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3',1),('5a45851a-be1b-4a97-9b79-d94f343416ca','e21924aa-5ce1-484e-8e16-064bd0b3aaed',1),('5a45851a-be1b-4a97-9b79-d94f343416ca','f21d1a2c-1976-46d4-b62b-084fb64d2fa1',0),('5a45851a-be1b-4a97-9b79-d94f343416ca','f3bc3457-f425-4ceb-991d-615b5dc44b61',0),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1',0),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','08847fc8-c9ec-46e5-86e7-eb274ee2b91c',1),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','203b6229-5265-40e1-818d-f503d44781b9',0),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','50d65d9c-2ec8-435c-8247-db0cf15b5212',1),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','5b78e79d-79b7-4729-9aae-7fc9f45b2381',0),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','6dad222e-3ad5-4fbc-8718-d55434a21259',1),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','8c552fdb-4cb8-49ac-a602-627d86847358',1),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3',1),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','e21924aa-5ce1-484e-8e16-064bd0b3aaed',1),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','f21d1a2c-1976-46d4-b62b-084fb64d2fa1',0),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','f3bc3457-f425-4ceb-991d-615b5dc44b61',0),('abc7980e-667c-4433-90ee-78101d7c1c76','0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1',0),('abc7980e-667c-4433-90ee-78101d7c1c76','08847fc8-c9ec-46e5-86e7-eb274ee2b91c',1),('abc7980e-667c-4433-90ee-78101d7c1c76','203b6229-5265-40e1-818d-f503d44781b9',0),('abc7980e-667c-4433-90ee-78101d7c1c76','50d65d9c-2ec8-435c-8247-db0cf15b5212',1),('abc7980e-667c-4433-90ee-78101d7c1c76','5b78e79d-79b7-4729-9aae-7fc9f45b2381',0),('abc7980e-667c-4433-90ee-78101d7c1c76','6dad222e-3ad5-4fbc-8718-d55434a21259',1),('abc7980e-667c-4433-90ee-78101d7c1c76','8c552fdb-4cb8-49ac-a602-627d86847358',1),('abc7980e-667c-4433-90ee-78101d7c1c76','befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3',1),('abc7980e-667c-4433-90ee-78101d7c1c76','e21924aa-5ce1-484e-8e16-064bd0b3aaed',1),('abc7980e-667c-4433-90ee-78101d7c1c76','f21d1a2c-1976-46d4-b62b-084fb64d2fa1',0),('abc7980e-667c-4433-90ee-78101d7c1c76','f3bc3457-f425-4ceb-991d-615b5dc44b61',0),('f681e29a-ebca-453a-a1ff-a195e6f6d060','0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1',0),('f681e29a-ebca-453a-a1ff-a195e6f6d060','08847fc8-c9ec-46e5-86e7-eb274ee2b91c',1),('f681e29a-ebca-453a-a1ff-a195e6f6d060','203b6229-5265-40e1-818d-f503d44781b9',0),('f681e29a-ebca-453a-a1ff-a195e6f6d060','50d65d9c-2ec8-435c-8247-db0cf15b5212',1),('f681e29a-ebca-453a-a1ff-a195e6f6d060','5b78e79d-79b7-4729-9aae-7fc9f45b2381',0),('f681e29a-ebca-453a-a1ff-a195e6f6d060','6dad222e-3ad5-4fbc-8718-d55434a21259',1),('f681e29a-ebca-453a-a1ff-a195e6f6d060','8c552fdb-4cb8-49ac-a602-627d86847358',1),('f681e29a-ebca-453a-a1ff-a195e6f6d060','befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3',1),('f681e29a-ebca-453a-a1ff-a195e6f6d060','e21924aa-5ce1-484e-8e16-064bd0b3aaed',1),('f681e29a-ebca-453a-a1ff-a195e6f6d060','f21d1a2c-1976-46d4-b62b-084fb64d2fa1',0),('f681e29a-ebca-453a-a1ff-a195e6f6d060','f3bc3457-f425-4ceb-991d-615b5dc44b61',0);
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
INSERT INTO `CLIENT_SCOPE_ROLE_MAPPING` VALUES ('5b78e79d-79b7-4729-9aae-7fc9f45b2381','46dc3dc3-520e-453b-86c4-6740c7da0441');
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
INSERT INTO `COMPONENT` VALUES ('028e7d30-bb0d-4c3d-9dd4-78c6105c5179','Allowed Client Scopes','6d41a6b1-e427-4e98-9839-3febcee98979','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','authenticated'),('067af079-d5ac-457e-8416-495e38e10c93','Max Clients Limit','6d41a6b1-e427-4e98-9839-3febcee98979','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','anonymous'),('61925ea4-59a8-4f71-9578-8e0a69b85607','Full Scope Disabled','6d41a6b1-e427-4e98-9839-3febcee98979','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','anonymous'),('68e37ab1-57b2-48a8-99f6-a604e8d7bb5d',NULL,'6d41a6b1-e427-4e98-9839-3febcee98979','declarative-user-profile','org.keycloak.userprofile.UserProfileProvider','6d41a6b1-e427-4e98-9839-3febcee98979',NULL),('829c0df3-7c0c-41ab-8d3e-44952ed549cf','rsa-enc-generated','6d41a6b1-e427-4e98-9839-3febcee98979','rsa-enc-generated','org.keycloak.keys.KeyProvider','6d41a6b1-e427-4e98-9839-3febcee98979',NULL),('ada6c04e-c9a6-489a-8f21-9d8d586d0037','aes-generated','6d41a6b1-e427-4e98-9839-3febcee98979','aes-generated','org.keycloak.keys.KeyProvider','6d41a6b1-e427-4e98-9839-3febcee98979',NULL),('b4fd78af-63b4-4e64-9f2f-8ed1a6cd2086','Consent Required','6d41a6b1-e427-4e98-9839-3febcee98979','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','anonymous'),('c94c67ad-c8a8-43a4-ae7e-8c8f3dfa6f23','hmac-generated-hs512','6d41a6b1-e427-4e98-9839-3febcee98979','hmac-generated','org.keycloak.keys.KeyProvider','6d41a6b1-e427-4e98-9839-3febcee98979',NULL),('d4c82981-de26-4588-9fdf-6e47cfe0a589','Allowed Client Scopes','6d41a6b1-e427-4e98-9839-3febcee98979','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','anonymous'),('d874948c-4424-48b1-bf10-61b872c3de0c','Allowed Protocol Mapper Types','6d41a6b1-e427-4e98-9839-3febcee98979','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','anonymous'),('d9093bcb-c08e-48ce-8e6d-c115f936e300','Allowed Protocol Mapper Types','6d41a6b1-e427-4e98-9839-3febcee98979','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','authenticated'),('ddc744ca-be75-4d70-9491-29ca8fd919ed','rsa-generated','6d41a6b1-e427-4e98-9839-3febcee98979','rsa-generated','org.keycloak.keys.KeyProvider','6d41a6b1-e427-4e98-9839-3febcee98979',NULL),('e2a0b6b4-62a7-46e9-9fd6-abcf42c58ccc','Trusted Hosts','6d41a6b1-e427-4e98-9839-3febcee98979','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','anonymous');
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
INSERT INTO `COMPONENT_CONFIG` VALUES ('022694e6-bd42-48d9-b301-59b1ee56a412','d9093bcb-c08e-48ce-8e6d-c115f936e300','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),('03a1a2da-c198-422e-ad70-91a947a7fa75','829c0df3-7c0c-41ab-8d3e-44952ed549cf','algorithm','RSA-OAEP'),('051fb810-8038-4157-9b97-e4b0df1805e5','ada6c04e-c9a6-489a-8f21-9d8d586d0037','kid','0477480d-70ba-4360-9d18-eeed1b92bfba'),('0db19994-b426-4f31-86fb-0a0f12593d61','ddc744ca-be75-4d70-9491-29ca8fd919ed','priority','100'),('14d48569-9424-403f-ba1b-902306702feb','d874948c-4424-48b1-bf10-61b872c3de0c','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('25ee1959-e423-43be-be4d-0dd0909d3e0f','d874948c-4424-48b1-bf10-61b872c3de0c','allowed-protocol-mapper-types','oidc-full-name-mapper'),('299ff803-2aa1-46c1-96aa-048c2a32e863','d9093bcb-c08e-48ce-8e6d-c115f936e300','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('2ba9726a-dd43-4c14-98c1-ec782d400bbd','d9093bcb-c08e-48ce-8e6d-c115f936e300','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('3341ca50-52c6-4a80-8ea2-4b5ba7716907','d874948c-4424-48b1-bf10-61b872c3de0c','allowed-protocol-mapper-types','oidc-address-mapper'),('3a7c3543-4de5-480f-8741-b7202267884c','e2a0b6b4-62a7-46e9-9fd6-abcf42c58ccc','client-uris-must-match','true'),('3e09861e-2b08-4a24-b873-5da74746ac23','028e7d30-bb0d-4c3d-9dd4-78c6105c5179','allow-default-scopes','true'),('4931751c-5111-40ec-a9b5-846bd1b5d1b8','d4c82981-de26-4588-9fdf-6e47cfe0a589','allow-default-scopes','true'),('5257f480-4674-4edd-add0-06d903b4827c','829c0df3-7c0c-41ab-8d3e-44952ed549cf','keyUse','ENC'),('52ad3f1e-c4bb-4014-81a9-72514cb26d98','68e37ab1-57b2-48a8-99f6-a604e8d7bb5d','kc.user.profile.config','{\"attributes\":[{\"name\":\"username\",\"displayName\":\"${username}\",\"validations\":{\"length\":{\"min\":3,\"max\":255},\"username-prohibited-characters\":{},\"up-username-not-idn-homograph\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"email\",\"displayName\":\"${email}\",\"validations\":{\"email\":{},\"length\":{\"max\":255}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"firstName\",\"displayName\":\"${firstName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"lastName\",\"displayName\":\"${lastName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false}],\"groups\":[{\"name\":\"user-metadata\",\"displayHeader\":\"User metadata\",\"displayDescription\":\"Attributes, which refer to user metadata\"}]}'),('6400d746-6a43-4dcd-ae51-c2b3bd5c9f3d','c94c67ad-c8a8-43a4-ae7e-8c8f3dfa6f23','kid','9ce3cb2f-dfa8-4b28-b98f-64dadfdc47c0'),('66e5d4d3-f835-4445-bbff-51b26b766d68','d874948c-4424-48b1-bf10-61b872c3de0c','allowed-protocol-mapper-types','saml-role-list-mapper'),('67d11b85-9b46-4bf6-9459-6c508c83ec7c','ada6c04e-c9a6-489a-8f21-9d8d586d0037','secret','7-fdZzUFLZzksM3PnPZp7g'),('765b2332-74f1-40a6-9e12-c235211cbb0b','d874948c-4424-48b1-bf10-61b872c3de0c','allowed-protocol-mapper-types','saml-user-property-mapper'),('81fa07b9-eabc-4c60-b599-189eb1386bdc','c94c67ad-c8a8-43a4-ae7e-8c8f3dfa6f23','algorithm','HS512'),('8407a47c-f911-498c-a655-3f2be7ab4788','829c0df3-7c0c-41ab-8d3e-44952ed549cf','privateKey','MIIEpQIBAAKCAQEAm2nCRFwWwdq0x9TmVr6B2ecdI8AlCaROMK75BDmyGo9SONlBOCvBi9PDFkdWMdvYOG8CEPy6NVMZx88/xEeKSa127fMutLLBqHtOW9jyJUk0Da7Yyey7JTBPnHXjHgEvJPGs4kNADCpGHu+Pbbs0szKw91PgxZDbkMq94N1fglw9d3VJABdxdsbihHPMV/uyNzB65i/LNzY377WGhH7gO4r99LjZTBfZBlJzBKaJbW+tYjfNrQ+4KgPnB2mvQN8cluVrK8Km0AlLZUi/VEmLD4w3PIPlV86HiFjewo4XjzxFhippCc6nxjICYQuMY9NLRm2peemo4+7v1htGMih4OwIDAQABAoIBAD+xE5slbHQs+BrPb0jMkXXmiCQvKl6tthewlcA8DvhglU9UBi0JjawK8LBQMwyC7zWNlPi2Qm/5Kx8emiEMOqngS9XP7GvEuKYeRqpQmkhanFkhN5pliPsANhhGnfodfR80ZmhiLDzwFEW4Yv0TFFF+bFUoTH1bVQiddjzSLMLE+5QykEy9PkSd1jI5hZB25lwtHl1YWkFmYuTP/uNdfFsACAXDlX3ZoNFinkr2CTNxuEH6kl2JibPk33imiOlhedM/3bHnNbQoCgsvNQhcmw+cLrcoMOqf5N5teAScGBbv4p+ckShA1RJvPvYulDA1hh/S/2c6L41uky7y/cqfBbkCgYEA2avLn021Cifn+jcwKR7OpcKpFz/ViDHJskRQcf8Tk64g7wUZgdtqejTDz6zyA5ypMfOHJHmI69sviPyJcWuM0opLIZeBvK0r9kmhGIGLbIQ1JCntxbgtiaCsEpY8vOest1ITSLHq23VdJwVfhOPG5fClGmacmW1/aO4/S8foG5kCgYEAtsd9y2M2DIg0wQqPqFUTJ0ainYtJN/jLHTLGjmQy0rxt3a31mT2ztQowVRWBmD/f3MjYQsGi6dxccHsW5iFvju5Fl3U4WraVzoH8mm6Dd+d5MaVttt2F5hZu2AA5bG4sGCqOnVXiMZgeaXQROwPMpXzjxhMK9kZTFE3leVWkNvMCgYEAr3GHytvgOtJVaNkIqWwaVYKjtYiO/JpcnqHvUSKuTc8A3oZ2u7L1jJBw7zfPTVf9C7TkzWJkGO5uzvP1eASe2af7zJSITmIp1/YasVzg2tNo3cAp1L6RfaeSadzMEdqN3Kh7wJEe4kojjesHxV2uF/GxsajZOdUG57V4MQVssKkCgYEAmCgYG2F61BHrQKxnDO3NpQuTQe16xWKSy7rCOjVFbdM47qrrYmdQG6zgsWPW34SE+ookJeaGlYJBXc3KMUeyU90dB8moYTPQH/pr66+GOCH07RRW8j0VQ4Z3Pc9p/k703CVJVcbyJvEImCbsVSGDklwWTYT6wium66cxGcHmk2sCgYEAuxBS48dxcPTX/S7U13z+LJWqbUkpMNIWmB4PdpJz91hx5oclSyJfoeM/LxcSW1ysPMbO2/dG1Ybwa3zFnuc5ILnjZbo3zoUTrxQYpx28wiGh7rfXRmorox2X4bxRwpAmgp8Qs+ao7w3p+z7VaUxx9kdegfoRBumnYIvKd2bimOY='),('96b3b008-bd89-4457-933e-5f425b941ed1','ddc744ca-be75-4d70-9491-29ca8fd919ed','privateKey','MIIEpAIBAAKCAQEAv3wKhYnDgmEHpiglpmkSD9l/76w90n9UrpuiMva5f4NtSd2kSi1j9X4LLhVXjyeNXIlfbiIIT2UXktFjj67eNbRwN3wZnYFw7awSLY0Me1aq95gQqjk92sx+tC09aEvDjuDUOcqEPwiOtZ6c+fMQXlBpQqO6lzcN6hxp+MiMZXJbF02rslFANF18MH0dqtvVwqF5cekAYivUkh1xr2QfZ+FQrtcGNnsBmtUn2G8jYGd/ZRC8G7BrDKYMn2/ouzRQ4MmzZq5E22js2DRTzeZmbiO2Q7tMqduBLZwxUWhg1bYf/G0kfiKiNtZ0sO5FGeLBHrB9z/lmr7y2lDRwuSwzbQIDAQABAoIBABt7RDBPqgtVfSlL5EFqnYDAVLPzaqkCBMeNhx0c21kRZfc+s+RAePLj/NtHjVo6kTd5cMSH5lzss5Iq8ojNzk7zX1KbQTrhd7Foq3A1qNevw9hGjwe7MOUsybd2sbQ9AWtJWbQUnF/GjOLEiZ920r/SdxTtFiu7J0hU/SGLONkbLZQsqgMmwpKLCbW5Hz5q2M///Ob7r+thlyZyn0jX15Owquu7r4ofdOFqP/NFdGTRY1jVXt6PX3fO8IjgYBB9UOPjgawanBvhl7dUT1CMr2J9/T4qUevwo/VBAtFyn5LWqbiq6Rmsild2gpO0pzN9AkqBOsOfyVNET6RKP5D8jSECgYEA6RuxBmp3d+zpCrB47c9dPmzPWX/UFggD+q//SCe8eE+CWOWBF2143syEgrsjWYadVd9bYEI/pGeemaaJg1azGkvKTkCn1+JnmL0QV8M5A7Z4dZ8uAEQHreIGjnfzN058W/1e5pClTJ44Sw3ygAu1B+dJO2OB2sYcHoc2iW1Pk00CgYEA0knv25Pcie+s/oUXFWFvhSNFGbvqqb/0i6OXkN5VAKH7dUZj0CFIAL8xNKwIkFb7ZplRx0c/0yAtPOjwfs3AN8tfvjbmJZhl+4yvG/ABFnMSKXFLB0yhFo8h0vwJ+QVkaeQUYQI0etKaCcJb3r6oQyBncxCuhuxvDdFSFz860KECgYEA5KXX1x45PvWvhF+izkiXAnNCU1xyEIYeORfGw+TOFgiPJ1k+bVdgttFOrNiYjOjgjOmAPIPe3wkQZVAYFC7HkOSEdIsw1y3pRcU1MZB47S5fK6hOO85+5c0Nd1MqyrX+f1CgdHGu4d9UAjKVCYnyMOVpTIqHRasKy9r+4H/LDQUCgYAThL9ZrzDCMNfqy+mnl2Klhe+NAu82EFYfe/C+hpR3OZHAgecT03L+dsCXdfxZgWlWTZbUm11mOE9anvhrnKdhxmO9oRTdmnak0ZsTScSgE9A0vopLRCaTlHd8QN6gGYsHdR8bHfxHBjM8AqlKVIIDsQdJG9xHM7zfGHW5KKpJ4QKBgQCiVm0TRBvoKYaqVFs49+hdI1VLQr+tq08lI4O1k/1FtjLT2V3QkZlvKKwQRbRKzcIQrT/Dc+7BaShQfu+Rhp7I/iGAnzNJRAa6VcgepQSwtLBCCl2oZGnU4rw4fIijTlj9wdoKLijW+S+k+6oQcEfF5a2HIu/MU/fUT5WCmPf3JA=='),('a2a4c871-a092-463f-ae52-aaef1c5964da','829c0df3-7c0c-41ab-8d3e-44952ed549cf','priority','100'),('a30b65d4-0c70-4ac6-94e9-de08cdef2a62','d9093bcb-c08e-48ce-8e6d-c115f936e300','allowed-protocol-mapper-types','oidc-full-name-mapper'),('a62e9b97-48c1-41fc-bf85-ec91bbc870b3','d874948c-4424-48b1-bf10-61b872c3de0c','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('b06cbb8d-430c-4445-84c2-8b3a34f3615d','c94c67ad-c8a8-43a4-ae7e-8c8f3dfa6f23','secret','HJcdm0gqXvVn2ySbkabLNr6ac1Vloku_ggPjkRYFtzGTeu8o2MEG4upZKqmu9OSVkqS0Z0SaGVwm5QkqKv8sR7Jsy1tZPDQ4cSJeynRQbsqm05Jsy5TdeJmcTQETp0LfeB9IV0GljRj-YzNmQd7neQSco6qVSr6fmImIu4-Z__4'),('b11a5e15-0910-4f5d-adcd-2f802a2bd0de','d874948c-4424-48b1-bf10-61b872c3de0c','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('b39f0bf6-07c9-423b-8429-cfa76b26c954','d9093bcb-c08e-48ce-8e6d-c115f936e300','allowed-protocol-mapper-types','saml-user-property-mapper'),('b6eb4239-9ad5-470f-87f1-b5e5e66b741b','d9093bcb-c08e-48ce-8e6d-c115f936e300','allowed-protocol-mapper-types','oidc-address-mapper'),('bcd5bb17-7d9e-4b9a-8741-926d1ba6a3c7','c94c67ad-c8a8-43a4-ae7e-8c8f3dfa6f23','priority','100'),('c081236e-4876-4e65-b813-cbb4e523effa','d9093bcb-c08e-48ce-8e6d-c115f936e300','allowed-protocol-mapper-types','saml-role-list-mapper'),('c7f55002-dfdd-426f-b186-c716bf494196','067af079-d5ac-457e-8416-495e38e10c93','max-clients','200'),('cc344a2d-e513-4d60-ad83-8862af546e01','e2a0b6b4-62a7-46e9-9fd6-abcf42c58ccc','host-sending-registration-request-must-match','true'),('cee8b758-2092-485e-911b-81f625cbcdd2','ddc744ca-be75-4d70-9491-29ca8fd919ed','certificate','MIICmzCCAYMCBgGh84TW9DANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTExMzUxWhcNMzYxMTE5MTExNTMxWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC/fAqFicOCYQemKCWmaRIP2X/vrD3Sf1Sum6Iy9rl/g21J3aRKLWP1fgsuFVePJ41ciV9uIghPZReS0WOPrt41tHA3fBmdgXDtrBItjQx7Vqr3mBCqOT3azH60LT1oS8OO4NQ5yoQ/CI61npz58xBeUGlCo7qXNw3qHGn4yIxlclsXTauyUUA0XXwwfR2q29XCoXlx6QBiK9SSHXGvZB9n4VCu1wY2ewGa1SfYbyNgZ39lELwbsGsMpgyfb+i7NFDgybNmrkTbaOzYNFPN5mZuI7ZDu0yp24EtnDFRaGDVth/8bSR+IqI21nSw7kUZ4sEesH3P+WavvLaUNHC5LDNtAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAH1vKvgyvwJENekFKT+Dxy7jqkuegiyFW213PHeGqj9ry8s38Nq0DjZWGszlWpk5+VAcwVzhyjUBtVKOsLtw6lWQJpFkUosWLaHrv7kCxCwL39fLAk0dCmqfONsARZt53jWUgTlE5dGZDY5CE0M4KksxPx4AWT5VbclZraKuU4bNZ5UeteNfizVxb12fTW9b4ylOl0NU5QvblIrgqE1ShIR9ddfkhE8FWxBvvh7+GeT8XKclhEc4vIFU2BIRM7Z//Afbj0Qtu/58oWSpc1/T03Hd0YIuAXbxPBBxEt98VEGRZfhR0dz2X2GhyMF6Qqi56NY+GsMbgrL/wz+LDUn9VYs='),('d5f1d180-4e17-4492-9b65-9438fa6f0e96','ddc744ca-be75-4d70-9491-29ca8fd919ed','keyUse','SIG'),('d601529f-c022-4d05-86e5-fe36b056f5fa','d9093bcb-c08e-48ce-8e6d-c115f936e300','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('d73ac056-fd67-432e-89c9-c7bf9fd943b6','829c0df3-7c0c-41ab-8d3e-44952ed549cf','certificate','MIICmzCCAYMCBgGh84TXszANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTExMzUxWhcNMzYxMTE5MTExNTMxWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCbacJEXBbB2rTH1OZWvoHZ5x0jwCUJpE4wrvkEObIaj1I42UE4K8GL08MWR1Yx29g4bwIQ/Lo1UxnHzz/ER4pJrXbt8y60ssGoe05b2PIlSTQNrtjJ7LslME+cdeMeAS8k8aziQ0AMKkYe749tuzSzMrD3U+DFkNuQyr3g3V+CXD13dUkAF3F2xuKEc8xX+7I3MHrmL8s3NjfvtYaEfuA7iv30uNlMF9kGUnMEpoltb61iN82tD7gqA+cHaa9A3xyW5WsrwqbQCUtlSL9USYsPjDc8g+VXzoeIWN7CjhePPEWGKmkJzqfGMgJhC4xj00tGbal56ajj7u/WG0YyKHg7AgMBAAEwDQYJKoZIhvcNAQELBQADggEBAE998OlRsjBh7ZYZ3UR4BrXUTn3qJwsv3RWGzoQUnuJKZyItniw09ZYV5lrUItHsjRWOl/+gV6gdPgR5Ct0M5wyGqaTUJja757O/zMKUOnHKSu4TWlEXwB1qZ0hL/1TffVf43dMbddw+zOaXVggH//q8Mvf4db2O5AKL0iIQBh+IhyhU4comuNLmB42bfQzjNGN1GDuHw4woVo+9eZFitvEbprAdBbRHGebG+JqA+6nDCYfQo6QA/KMysTj8ekmpXVgy88nl1llQML6YCIbtN/ejivI/c56cizi5CwU2TeeS2hT3AqPBeB1sSgjw9jybE8pDHqKTklxuC9ZHELoSxn8='),('dd69106f-ea39-402d-934c-ecdeb11b8ca1','ada6c04e-c9a6-489a-8f21-9d8d586d0037','priority','100'),('ee933ff2-bd57-4bc9-9e4f-afde3960b230','d874948c-4424-48b1-bf10-61b872c3de0c','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper');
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
INSERT INTO `COMPOSITE_ROLE` VALUES ('1f97f9ae-f187-4726-a3ba-9d35f0de9fb3','31917748-ae32-4f01-8315-e11aeb3bfbfc'),('4c9c6475-da2f-4a38-8874-9a288adaaaba','5cd3ee51-efcd-4a5f-98b2-16ca83ea771f'),('6ea0cd37-f9ad-4d28-86ba-2ffe581b5dfa','8686c2a3-6062-47cd-b3be-947a55c29244'),('b2fd2a59-fff7-4111-a148-ddb74190b739','0b272169-7dfc-4507-89a9-96409b481f87'),('b2fd2a59-fff7-4111-a148-ddb74190b739','1f97f9ae-f187-4726-a3ba-9d35f0de9fb3'),('b2fd2a59-fff7-4111-a148-ddb74190b739','2773c837-c56a-4353-9d74-924e2245eb54'),('b2fd2a59-fff7-4111-a148-ddb74190b739','2ef540fb-da9a-49de-beaf-cf14e5cffa47'),('b2fd2a59-fff7-4111-a148-ddb74190b739','31917748-ae32-4f01-8315-e11aeb3bfbfc'),('b2fd2a59-fff7-4111-a148-ddb74190b739','3bf2aab0-bbf9-4105-be2b-e2a2deb11961'),('b2fd2a59-fff7-4111-a148-ddb74190b739','3d8e7d60-2539-4ab6-8871-a5d64b37813e'),('b2fd2a59-fff7-4111-a148-ddb74190b739','5d208425-7c08-46f3-8f95-6efda337eb76'),('b2fd2a59-fff7-4111-a148-ddb74190b739','66b43ca1-56de-47f7-a45a-af54d39bb9cc'),('b2fd2a59-fff7-4111-a148-ddb74190b739','67ab8e76-42e0-4034-affe-3c3e544f5fe5'),('b2fd2a59-fff7-4111-a148-ddb74190b739','6d638609-2df3-4779-8466-adf877bb6698'),('b2fd2a59-fff7-4111-a148-ddb74190b739','8dbbcfb4-3ab5-4006-ae71-aae545f15c46'),('b2fd2a59-fff7-4111-a148-ddb74190b739','969e8ece-bb25-46ff-801f-555797789eb2'),('b2fd2a59-fff7-4111-a148-ddb74190b739','9ec375f0-631e-456d-b361-32066cff3cf5'),('b2fd2a59-fff7-4111-a148-ddb74190b739','9ee37d4b-d12b-40a0-bb74-589b49e4aef7'),('b2fd2a59-fff7-4111-a148-ddb74190b739','abc09212-eacb-41a2-bc3b-dbe3c7c179a3'),('b2fd2a59-fff7-4111-a148-ddb74190b739','c3dbe7a5-5ef8-44a0-926e-2251b39eff5a'),('b2fd2a59-fff7-4111-a148-ddb74190b739','db0e4263-a4bd-4a11-bff3-ded95ec39298'),('b2fd2a59-fff7-4111-a148-ddb74190b739','dc3e0331-740e-482c-ae66-060dba6ee169'),('c2bcb9ee-0cef-4096-94b2-7055fc17e65b','1707d6dc-e4fe-4800-8639-3baa0132d02e'),('c2bcb9ee-0cef-4096-94b2-7055fc17e65b','24f3bf64-68f7-400d-84b5-1ad615e89ebf'),('c2bcb9ee-0cef-4096-94b2-7055fc17e65b','46dc3dc3-520e-453b-86c4-6740c7da0441'),('c2bcb9ee-0cef-4096-94b2-7055fc17e65b','4c9c6475-da2f-4a38-8874-9a288adaaaba'),('c3dbe7a5-5ef8-44a0-926e-2251b39eff5a','2ef540fb-da9a-49de-beaf-cf14e5cffa47'),('c3dbe7a5-5ef8-44a0-926e-2251b39eff5a','9ee37d4b-d12b-40a0-bb74-589b49e4aef7');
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
  `VERSION` int DEFAULT '0',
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
INSERT INTO `DATABASECHANGELOG` VALUES ('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-19 11:15:07',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-19 11:15:07',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-19 11:15:08',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-19 11:15:08',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-19 11:15:09',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-19 11:15:09',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-19 11:15:10',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-19 11:15:10',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-19 11:15:10',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-19 11:15:11',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-19 11:15:12',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-19 11:15:12',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-19 11:15:12',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:15:12',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:15:12',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:15:12',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:15:12',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-19 11:15:13',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 11:15:13',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 11:15:13',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 11:15:13',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 11:15:13',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-19 11:15:13',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-19 11:15:13',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-19 11:15:13',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086905391'),('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-19 11:15:14',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-19 11:15:14',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-19 11:15:14',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-19 11:15:15',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-19 11:15:15',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-19 11:15:16',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-19 11:15:16',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:15:16',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:15:16',34,'MARK_RAN','9:aee49ba5209001b43085bdc06a4ce996','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:15:17',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:15:17',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:15:17',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086905391'),('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-19 11:15:17',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-19 11:15:17',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:15:17',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:15:17',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:15:17',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:15:18',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-19 11:15:18',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:15:18',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:15:18',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:15:18',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:15:19',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:15:19',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 11:15:19',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 11:15:19',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-19 11:15:19',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 11:15:19',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086905391'),('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 11:15:19',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:15:20',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:15:20',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:15:20',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:15:21',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-19 11:15:22',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-19 11:15:22',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 11:15:22',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 11:15:22',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-19 11:15:22',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-19 11:15:22',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:15:22',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:15:22',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:15:22',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 11:15:22',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 11:15:22',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-19 11:15:22',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086905391'),('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-19 11:15:22',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.29.1',NULL,NULL,'5086905391'),('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:15:22',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086905391'),('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:15:22',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086905391'),('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:15:22',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086905391'),('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:15:23',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:15:23',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.29.1',NULL,NULL,'5086905391'),('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:15:23',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086905391'),('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:15:23',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:15:23',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:15:23',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:15:23',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086905391'),('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:15:23',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086905391'),('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:15:24',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086905391'),('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:15:24',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086905391'),('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:15:24',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086905391'),('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-19 11:15:24',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.29.1',NULL,NULL,'5086905391'),('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 11:15:24',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 11:15:24',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.29.1',NULL,NULL,'5086905391'),('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:15:24',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:15:24',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:15:24',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:15:24',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:15:24',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.29.1',NULL,NULL,'5086905391'),('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:15:24',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.29.1',NULL,NULL,'5086905391'),('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:15:24',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:15:24',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086905391'),('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:15:25',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:15:25',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:15:25',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:15:25',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:15:25',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:15:25',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086905391'),('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:15:25',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-19 11:15:25',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-19 11:15:25',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086905391'),('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-19 11:15:25',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086905391'),('18.0.15-30992-index-consent','keycloak','META-INF/jpa-changelog-18.0.15.xml','2026-11-19 11:15:25',107,'EXECUTED','9:80071ede7a05604b1f4906f3bf3b00f0','createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086905391'),('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-19 11:15:25',108,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:15:25',109,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086905391'),('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:15:25',110,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086905391'),('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:15:25',111,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-19 11:15:25',112,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 11:15:25',113,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.29.1',NULL,NULL,'5086905391'),('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 11:15:25',114,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 11:15:25',115,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 11:15:25',116,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 11:15:25',117,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.29.1',NULL,NULL,'5086905391'),('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 11:15:25',118,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086905391'),('24.0.0-9758','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:15:25',119,'EXECUTED','9:502c557a5189f600f0f445a9b49ebbce','addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('24.0.0-9758-2','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:15:25',120,'EXECUTED','9:bf0fdee10afdf597a987adbf291db7b2','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('24.0.0-26618-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:15:25',121,'EXECUTED','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('24.0.0-26618-reindex','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:15:25',122,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('24.0.2-27228','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:15:25',123,'EXECUTED','9:eaee11f6b8aa25d2cc6a84fb86fc6238','customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('24.0.2-27967-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:15:25',124,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('24.0.2-27967-reindex','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:15:25',125,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-28265-tables','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:25',126,'EXECUTED','9:deda2df035df23388af95bbd36c17cef','addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-28265-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:25',127,'EXECUTED','9:3e96709818458ae49f3c679ae58d263a','createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-28265-index-cleanup-uss-createdon','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:25',128,'EXECUTED','9:78ab4fc129ed5e8265dbcc3485fba92f','dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-28265-index-cleanup-uss-preload','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:26',129,'EXECUTED','9:de5f7c1f7e10994ed8b62e621d20eaab','dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-28265-index-cleanup-uss-by-usersess','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:26',130,'EXECUTED','9:6eee220d024e38e89c799417ec33667f','dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-28265-index-cleanup-css-preload','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:26',131,'EXECUTED','9:5411d2fb2891d3e8d63ddb55dfa3c0c9','dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-28265-index-2-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:26',132,'EXECUTED','9:b7ef76036d3126bb83c2423bf4d449d6','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-28265-index-2-not-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:26',133,'MARK_RAN','9:23396cf51ab8bc1ae6f0cac7f9f6fcf7','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-org','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:26',134,'EXECUTED','9:5c859965c2c9b9c72136c360649af157','createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN','',NULL,'4.29.1',NULL,NULL,'5086905391'),('unique-consentuser','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:26',135,'MARK_RAN','9:5857626a2ea8767e9a6c66bf3a2cb32f','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('unique-consentuser-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:26',136,'EXECUTED','9:b79478aad5adaa1bc428e31563f55e8e','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('25.0.0-28861-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:15:26',137,'EXECUTED','9:b9acb58ac958d9ada0fe12a5d4794ab1','createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.0.0-org-alias','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',138,'EXECUTED','9:6ef7d63e4412b3c2d66ed179159886a4','addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.0.0-org-group','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',139,'EXECUTED','9:da8e8087d80ef2ace4f89d8c5b9ca223','addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.0.0-org-indexes','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',140,'EXECUTED','9:79b05dcd610a8c7f25ec05135eec0857','createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.0.0-org-group-membership','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',141,'EXECUTED','9:a6ace2ce583a421d89b01ba2a28dc2d4','addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP','',NULL,'4.29.1',NULL,NULL,'5086905391'),('31296-persist-revoked-access-tokens','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',142,'EXECUTED','9:64ef94489d42a358e8304b0e245f0ed4','createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN','',NULL,'4.29.1',NULL,NULL,'5086905391'),('31725-index-persist-revoked-access-tokens','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',143,'EXECUTED','9:b994246ec2bf7c94da881e1d28782c7b','createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.0.0-idps-for-login','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',144,'EXECUTED','9:51f5fffadf986983d4bd59582c6c1604','addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.0.0-32583-drop-redundant-index-on-client-session','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',145,'EXECUTED','9:24972d83bf27317a055d234187bb4af9','dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',146,'EXECUTED','9:febdc0f47f2ed241c59e60f58c3ceea5','dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.0.0-33201-org-redirect-url','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:15:26',147,'EXECUTED','9:4d0e22b0ac68ebe9794fa9cb752ea660','addColumn tableName=ORG','',NULL,'4.29.1',NULL,NULL,'5086905391'),('29399-jdbc-ping-default','keycloak','META-INF/jpa-changelog-26.1.0.xml','2026-11-19 11:15:26',148,'EXECUTED','9:007dbe99d7203fca403b89d4edfdf21e','createTable tableName=JGROUPS_PING; addPrimaryKey constraintName=CONSTRAINT_JGROUPS_PING, tableName=JGROUPS_PING','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.1.0-34013','keycloak','META-INF/jpa-changelog-26.1.0.xml','2026-11-19 11:15:26',149,'EXECUTED','9:e6b686a15759aef99a6d758a5c4c6a26','addColumn tableName=ADMIN_EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.1.0-34380','keycloak','META-INF/jpa-changelog-26.1.0.xml','2026-11-19 11:15:26',150,'EXECUTED','9:ac8b9edb7c2b6c17a1c7a11fcf5ccf01','dropTable tableName=USERNAME_LOGIN_FAILURE','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.2.0-36750','keycloak','META-INF/jpa-changelog-26.2.0.xml','2026-11-19 11:15:27',151,'EXECUTED','9:b49ce951c22f7eb16480ff085640a33a','createTable tableName=SERVER_CONFIG','',NULL,'4.29.1',NULL,NULL,'5086905391'),('26.2.0-26106','keycloak','META-INF/jpa-changelog-26.2.0.xml','2026-11-19 11:15:27',152,'EXECUTED','9:b5877d5dab7d10ff3a9d209d7beb6680','addColumn tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086905391');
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
INSERT INTO `DEFAULT_CLIENT_SCOPE` VALUES ('6d41a6b1-e427-4e98-9839-3febcee98979','0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1',0),('6d41a6b1-e427-4e98-9839-3febcee98979','08847fc8-c9ec-46e5-86e7-eb274ee2b91c',1),('6d41a6b1-e427-4e98-9839-3febcee98979','203b6229-5265-40e1-818d-f503d44781b9',0),('6d41a6b1-e427-4e98-9839-3febcee98979','4dedc955-c3f1-4f56-a2d8-239b0598f616',1),('6d41a6b1-e427-4e98-9839-3febcee98979','50d65d9c-2ec8-435c-8247-db0cf15b5212',1),('6d41a6b1-e427-4e98-9839-3febcee98979','5b78e79d-79b7-4729-9aae-7fc9f45b2381',0),('6d41a6b1-e427-4e98-9839-3febcee98979','6dad222e-3ad5-4fbc-8718-d55434a21259',1),('6d41a6b1-e427-4e98-9839-3febcee98979','8c552fdb-4cb8-49ac-a602-627d86847358',1),('6d41a6b1-e427-4e98-9839-3febcee98979','befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3',1),('6d41a6b1-e427-4e98-9839-3febcee98979','e21924aa-5ce1-484e-8e16-064bd0b3aaed',1),('6d41a6b1-e427-4e98-9839-3febcee98979','ed708fb6-56e6-46a3-9484-c1745496a14c',1),('6d41a6b1-e427-4e98-9839-3febcee98979','f21d1a2c-1976-46d4-b62b-084fb64d2fa1',0),('6d41a6b1-e427-4e98-9839-3febcee98979','f3bc3457-f425-4ceb-991d-615b5dc44b61',0);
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
-- Table structure for table `JGROUPS_PING`
--

DROP TABLE IF EXISTS `JGROUPS_PING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `JGROUPS_PING` (
  `address` varchar(200) NOT NULL,
  `name` varchar(200) DEFAULT NULL,
  `cluster_name` varchar(200) NOT NULL,
  `ip` varchar(200) NOT NULL,
  `coord` tinyint DEFAULT NULL,
  PRIMARY KEY (`address`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `JGROUPS_PING`
--

LOCK TABLES `JGROUPS_PING` WRITE;
/*!40000 ALTER TABLE `JGROUPS_PING` DISABLE KEYS */;
INSERT INTO `JGROUPS_PING` VALUES ('uuid://40967578-062f-41bd-8f4f-7c6c4b2e81ec','9c48dde89471-49470','ISPN','192.168.80.3:7800',1);
/*!40000 ALTER TABLE `JGROUPS_PING` ENABLE KEYS */;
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
INSERT INTO `KEYCLOAK_ROLE` VALUES ('0b272169-7dfc-4507-89a9-96409b481f87','6d41a6b1-e427-4e98-9839-3febcee98979',0,'${role_create-realm}','create-realm','6d41a6b1-e427-4e98-9839-3febcee98979',NULL,NULL),('1707d6dc-e4fe-4800-8639-3baa0132d02e','6d41a6b1-e427-4e98-9839-3febcee98979',0,'${role_uma_authorization}','uma_authorization','6d41a6b1-e427-4e98-9839-3febcee98979',NULL,NULL),('1f97f9ae-f187-4726-a3ba-9d35f0de9fb3','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_view-clients}','view-clients','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('24f3bf64-68f7-400d-84b5-1ad615e89ebf','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',1,'${role_view-profile}','view-profile','6d41a6b1-e427-4e98-9839-3febcee98979','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',NULL),('2773c837-c56a-4353-9d74-924e2245eb54','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_manage-users}','manage-users','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('2ef540fb-da9a-49de-beaf-cf14e5cffa47','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_query-users}','query-users','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('31917748-ae32-4f01-8315-e11aeb3bfbfc','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_query-clients}','query-clients','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('3bf2aab0-bbf9-4105-be2b-e2a2deb11961','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_view-events}','view-events','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('3d8e7d60-2539-4ab6-8871-a5d64b37813e','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_manage-events}','manage-events','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('46dc3dc3-520e-453b-86c4-6740c7da0441','6d41a6b1-e427-4e98-9839-3febcee98979',0,'${role_offline-access}','offline_access','6d41a6b1-e427-4e98-9839-3febcee98979',NULL,NULL),('4c9c6475-da2f-4a38-8874-9a288adaaaba','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',1,'${role_manage-account}','manage-account','6d41a6b1-e427-4e98-9839-3febcee98979','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',NULL),('5cd3ee51-efcd-4a5f-98b2-16ca83ea771f','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',1,'${role_manage-account-links}','manage-account-links','6d41a6b1-e427-4e98-9839-3febcee98979','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',NULL),('5d208425-7c08-46f3-8f95-6efda337eb76','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_impersonation}','impersonation','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('66b43ca1-56de-47f7-a45a-af54d39bb9cc','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_create-client}','create-client','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('67ab8e76-42e0-4034-affe-3c3e544f5fe5','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_manage-authorization}','manage-authorization','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('6d638609-2df3-4779-8466-adf877bb6698','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_view-realm}','view-realm','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('6ea0cd37-f9ad-4d28-86ba-2ffe581b5dfa','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',1,'${role_manage-consent}','manage-consent','6d41a6b1-e427-4e98-9839-3febcee98979','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',NULL),('6faea7b7-ec92-46e3-a300-3fbe39796544','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',1,'${role_view-applications}','view-applications','6d41a6b1-e427-4e98-9839-3febcee98979','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',NULL),('8686c2a3-6062-47cd-b3be-947a55c29244','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',1,'${role_view-consent}','view-consent','6d41a6b1-e427-4e98-9839-3febcee98979','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',NULL),('8dbbcfb4-3ab5-4006-ae71-aae545f15c46','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_manage-clients}','manage-clients','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('969e8ece-bb25-46ff-801f-555797789eb2','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_view-authorization}','view-authorization','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('9bea161c-3131-4ca0-a35d-89627c256286','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',1,'${role_view-groups}','view-groups','6d41a6b1-e427-4e98-9839-3febcee98979','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',NULL),('9ec375f0-631e-456d-b361-32066cff3cf5','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_manage-realm}','manage-realm','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('9ee37d4b-d12b-40a0-bb74-589b49e4aef7','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_query-groups}','query-groups','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('abc09212-eacb-41a2-bc3b-dbe3c7c179a3','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_query-realms}','query-realms','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('b2fd2a59-fff7-4111-a148-ddb74190b739','6d41a6b1-e427-4e98-9839-3febcee98979',0,'${role_admin}','admin','6d41a6b1-e427-4e98-9839-3febcee98979',NULL,NULL),('b5d15c63-1807-4b6f-b6aa-e4a5fb098f22','194de826-1179-4289-b4a6-e628119308e8',1,'${role_read-token}','read-token','6d41a6b1-e427-4e98-9839-3febcee98979','194de826-1179-4289-b4a6-e628119308e8',NULL),('c2bcb9ee-0cef-4096-94b2-7055fc17e65b','6d41a6b1-e427-4e98-9839-3febcee98979',0,'${role_default-roles}','default-roles-master','6d41a6b1-e427-4e98-9839-3febcee98979',NULL,NULL),('c3dbe7a5-5ef8-44a0-926e-2251b39eff5a','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_view-users}','view-users','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('d3c001dc-e414-4a1e-99fa-ac53e2f1c40f','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',1,'${role_delete-account}','delete-account','6d41a6b1-e427-4e98-9839-3febcee98979','4168aec0-bc9b-409d-aa35-d1fd05d9d1ae',NULL),('db0e4263-a4bd-4a11-bff3-ded95ec39298','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_manage-identity-providers}','manage-identity-providers','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL),('dc3e0331-740e-482c-ae66-060dba6ee169','abc7980e-667c-4433-90ee-78101d7c1c76',1,'${role_view-identity-providers}','view-identity-providers','6d41a6b1-e427-4e98-9839-3febcee98979','abc7980e-667c-4433-90ee-78101d7c1c76',NULL);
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
INSERT INTO `MIGRATION_MODEL` VALUES ('ejpfj','26.2.5',1795086929);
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
INSERT INTO `PROTOCOL_MAPPER` VALUES ('0072713a-c6d3-471a-b605-b3b018c9bf71','organization','saml','saml-organization-membership-mapper',NULL,'4dedc955-c3f1-4f56-a2d8-239b0598f616'),('19628ff5-7fe9-422f-8f32-8a3c7bc76f8d','acr loa level','openid-connect','oidc-acr-mapper',NULL,'08847fc8-c9ec-46e5-86e7-eb274ee2b91c'),('1c9074b8-c1e6-4930-ba67-ad049ce9253c','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1'),('1d5873b7-eb2b-4f36-9e4f-d73ea7a3d675','auth_time','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'6dad222e-3ad5-4fbc-8718-d55434a21259'),('23bdcfda-7d0e-45ec-811e-e1f69c1656c8','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'0048e8fd-c5e9-4ef2-8018-28ce4cd38ee1'),('2a1f075f-57ec-4b26-a51c-e6dfa4bfd2d9','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('32fac5de-9169-4291-9c55-0390f7de81cf','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('437defd8-50fe-4f91-a752-cdf3358a281c','role list','saml','saml-role-list-mapper',NULL,'ed708fb6-56e6-46a3-9484-c1745496a14c'),('46b05e2e-f105-483e-b8f5-2ce55cfed42a','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('49d4a681-6c57-4fa1-8d79-6514c0cf9689','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'50d65d9c-2ec8-435c-8247-db0cf15b5212'),('578431b9-8fcf-48b5-aac2-add49d341894','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('59e6d786-a236-4a0a-8238-a513327084d9','Client IP Address','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'93666132-3b47-406c-931d-7db6a38174d8'),('609b7c60-a0ad-4ec7-9332-38101433fcd8','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3'),('6972c043-1622-4dea-ad66-d89c68876fae','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('6a8ace23-94b9-49ba-80af-b07684341fda','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('6ace119a-876d-4127-9f38-0c1c5f5ae27c','locale','openid-connect','oidc-usermodel-attribute-mapper','9d357e3b-3809-448c-9a8b-ca901f6cfcb6',NULL),('718eedd2-da12-4242-af9f-ad3f82c70351','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('724f81c9-cd96-47f3-9195-709ef26dee8c','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'e21924aa-5ce1-484e-8e16-064bd0b3aaed'),('72ebd3ca-9e43-475a-b900-d872c5a60ee5','audience resolve','openid-connect','oidc-audience-resolve-mapper','5a45851a-be1b-4a97-9b79-d94f343416ca',NULL),('744fd223-31e6-46b1-ad33-07fb2d8edd35','full name','openid-connect','oidc-full-name-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('77d8ba34-469d-4d2f-8082-f3192cc65b89','sub','openid-connect','oidc-sub-mapper',NULL,'6dad222e-3ad5-4fbc-8718-d55434a21259'),('782c571c-29b5-4f83-ab74-b548dc3edd99','address','openid-connect','oidc-address-mapper',NULL,'f21d1a2c-1976-46d4-b62b-084fb64d2fa1'),('841844e1-70c5-4e03-9817-e0f6ed977671','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('862a1201-5e50-4672-9fc0-da6c029a0bd7','Client ID','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'93666132-3b47-406c-931d-7db6a38174d8'),('862a1d9d-7840-4b25-98cc-5484f3360a81','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('90494e2c-adad-40ad-95de-25b5f7cd48e1','Client Host','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'93666132-3b47-406c-931d-7db6a38174d8'),('9ae3c411-f048-41fa-87ed-89f1eb4c29de','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'f3bc3457-f425-4ceb-991d-615b5dc44b61'),('b5b851cd-9762-4ca9-bec3-ba508c924fc2','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'e21924aa-5ce1-484e-8e16-064bd0b3aaed'),('b76db309-61c3-49e4-a3c5-d16f83148844','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('c2a6ebd2-9fb4-4898-a344-e2d50a62a018','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'e21924aa-5ce1-484e-8e16-064bd0b3aaed'),('caa8609d-c6f4-44c9-85b0-d7c63428982a','organization','openid-connect','oidc-organization-membership-mapper',NULL,'203b6229-5265-40e1-818d-f503d44781b9'),('cdf08d4a-d56b-4d97-9c0c-b91cf8b78ec2','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('d8f808a4-3871-44dc-9341-40ad27d35364','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'befdc7d7-8d22-42a6-a4f6-f7be2b93c9a3'),('d9dcf405-acb1-4446-9340-2ba3bc7e64ea','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'f3bc3457-f425-4ceb-991d-615b5dc44b61'),('ea004d72-f7f0-4d62-9ba0-54fd0b96d02d','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358'),('f65b2952-1235-432e-90ab-aa194b9f5731','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8c552fdb-4cb8-49ac-a602-627d86847358');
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
INSERT INTO `PROTOCOL_MAPPER_CONFIG` VALUES ('19628ff5-7fe9-422f-8f32-8a3c7bc76f8d','true','access.token.claim'),('19628ff5-7fe9-422f-8f32-8a3c7bc76f8d','true','id.token.claim'),('19628ff5-7fe9-422f-8f32-8a3c7bc76f8d','true','introspection.token.claim'),('1c9074b8-c1e6-4930-ba67-ad049ce9253c','true','access.token.claim'),('1c9074b8-c1e6-4930-ba67-ad049ce9253c','phone_number','claim.name'),('1c9074b8-c1e6-4930-ba67-ad049ce9253c','true','id.token.claim'),('1c9074b8-c1e6-4930-ba67-ad049ce9253c','true','introspection.token.claim'),('1c9074b8-c1e6-4930-ba67-ad049ce9253c','String','jsonType.label'),('1c9074b8-c1e6-4930-ba67-ad049ce9253c','phoneNumber','user.attribute'),('1c9074b8-c1e6-4930-ba67-ad049ce9253c','true','userinfo.token.claim'),('1d5873b7-eb2b-4f36-9e4f-d73ea7a3d675','true','access.token.claim'),('1d5873b7-eb2b-4f36-9e4f-d73ea7a3d675','auth_time','claim.name'),('1d5873b7-eb2b-4f36-9e4f-d73ea7a3d675','true','id.token.claim'),('1d5873b7-eb2b-4f36-9e4f-d73ea7a3d675','true','introspection.token.claim'),('1d5873b7-eb2b-4f36-9e4f-d73ea7a3d675','long','jsonType.label'),('1d5873b7-eb2b-4f36-9e4f-d73ea7a3d675','AUTH_TIME','user.session.note'),('23bdcfda-7d0e-45ec-811e-e1f69c1656c8','true','access.token.claim'),('23bdcfda-7d0e-45ec-811e-e1f69c1656c8','phone_number_verified','claim.name'),('23bdcfda-7d0e-45ec-811e-e1f69c1656c8','true','id.token.claim'),('23bdcfda-7d0e-45ec-811e-e1f69c1656c8','true','introspection.token.claim'),('23bdcfda-7d0e-45ec-811e-e1f69c1656c8','boolean','jsonType.label'),('23bdcfda-7d0e-45ec-811e-e1f69c1656c8','phoneNumberVerified','user.attribute'),('23bdcfda-7d0e-45ec-811e-e1f69c1656c8','true','userinfo.token.claim'),('2a1f075f-57ec-4b26-a51c-e6dfa4bfd2d9','true','access.token.claim'),('2a1f075f-57ec-4b26-a51c-e6dfa4bfd2d9','gender','claim.name'),('2a1f075f-57ec-4b26-a51c-e6dfa4bfd2d9','true','id.token.claim'),('2a1f075f-57ec-4b26-a51c-e6dfa4bfd2d9','true','introspection.token.claim'),('2a1f075f-57ec-4b26-a51c-e6dfa4bfd2d9','String','jsonType.label'),('2a1f075f-57ec-4b26-a51c-e6dfa4bfd2d9','gender','user.attribute'),('2a1f075f-57ec-4b26-a51c-e6dfa4bfd2d9','true','userinfo.token.claim'),('32fac5de-9169-4291-9c55-0390f7de81cf','true','access.token.claim'),('32fac5de-9169-4291-9c55-0390f7de81cf','preferred_username','claim.name'),('32fac5de-9169-4291-9c55-0390f7de81cf','true','id.token.claim'),('32fac5de-9169-4291-9c55-0390f7de81cf','true','introspection.token.claim'),('32fac5de-9169-4291-9c55-0390f7de81cf','String','jsonType.label'),('32fac5de-9169-4291-9c55-0390f7de81cf','username','user.attribute'),('32fac5de-9169-4291-9c55-0390f7de81cf','true','userinfo.token.claim'),('437defd8-50fe-4f91-a752-cdf3358a281c','Role','attribute.name'),('437defd8-50fe-4f91-a752-cdf3358a281c','Basic','attribute.nameformat'),('437defd8-50fe-4f91-a752-cdf3358a281c','false','single'),('46b05e2e-f105-483e-b8f5-2ce55cfed42a','true','access.token.claim'),('46b05e2e-f105-483e-b8f5-2ce55cfed42a','given_name','claim.name'),('46b05e2e-f105-483e-b8f5-2ce55cfed42a','true','id.token.claim'),('46b05e2e-f105-483e-b8f5-2ce55cfed42a','true','introspection.token.claim'),('46b05e2e-f105-483e-b8f5-2ce55cfed42a','String','jsonType.label'),('46b05e2e-f105-483e-b8f5-2ce55cfed42a','firstName','user.attribute'),('46b05e2e-f105-483e-b8f5-2ce55cfed42a','true','userinfo.token.claim'),('49d4a681-6c57-4fa1-8d79-6514c0cf9689','true','access.token.claim'),('49d4a681-6c57-4fa1-8d79-6514c0cf9689','true','introspection.token.claim'),('578431b9-8fcf-48b5-aac2-add49d341894','true','access.token.claim'),('578431b9-8fcf-48b5-aac2-add49d341894','picture','claim.name'),('578431b9-8fcf-48b5-aac2-add49d341894','true','id.token.claim'),('578431b9-8fcf-48b5-aac2-add49d341894','true','introspection.token.claim'),('578431b9-8fcf-48b5-aac2-add49d341894','String','jsonType.label'),('578431b9-8fcf-48b5-aac2-add49d341894','picture','user.attribute'),('578431b9-8fcf-48b5-aac2-add49d341894','true','userinfo.token.claim'),('59e6d786-a236-4a0a-8238-a513327084d9','true','access.token.claim'),('59e6d786-a236-4a0a-8238-a513327084d9','clientAddress','claim.name'),('59e6d786-a236-4a0a-8238-a513327084d9','true','id.token.claim'),('59e6d786-a236-4a0a-8238-a513327084d9','true','introspection.token.claim'),('59e6d786-a236-4a0a-8238-a513327084d9','String','jsonType.label'),('59e6d786-a236-4a0a-8238-a513327084d9','clientAddress','user.session.note'),('609b7c60-a0ad-4ec7-9332-38101433fcd8','true','access.token.claim'),('609b7c60-a0ad-4ec7-9332-38101433fcd8','email','claim.name'),('609b7c60-a0ad-4ec7-9332-38101433fcd8','true','id.token.claim'),('609b7c60-a0ad-4ec7-9332-38101433fcd8','true','introspection.token.claim'),('609b7c60-a0ad-4ec7-9332-38101433fcd8','String','jsonType.label'),('609b7c60-a0ad-4ec7-9332-38101433fcd8','email','user.attribute'),('609b7c60-a0ad-4ec7-9332-38101433fcd8','true','userinfo.token.claim'),('6972c043-1622-4dea-ad66-d89c68876fae','true','access.token.claim'),('6972c043-1622-4dea-ad66-d89c68876fae','nickname','claim.name'),('6972c043-1622-4dea-ad66-d89c68876fae','true','id.token.claim'),('6972c043-1622-4dea-ad66-d89c68876fae','true','introspection.token.claim'),('6972c043-1622-4dea-ad66-d89c68876fae','String','jsonType.label'),('6972c043-1622-4dea-ad66-d89c68876fae','nickname','user.attribute'),('6972c043-1622-4dea-ad66-d89c68876fae','true','userinfo.token.claim'),('6a8ace23-94b9-49ba-80af-b07684341fda','true','access.token.claim'),('6a8ace23-94b9-49ba-80af-b07684341fda','website','claim.name'),('6a8ace23-94b9-49ba-80af-b07684341fda','true','id.token.claim'),('6a8ace23-94b9-49ba-80af-b07684341fda','true','introspection.token.claim'),('6a8ace23-94b9-49ba-80af-b07684341fda','String','jsonType.label'),('6a8ace23-94b9-49ba-80af-b07684341fda','website','user.attribute'),('6a8ace23-94b9-49ba-80af-b07684341fda','true','userinfo.token.claim'),('6ace119a-876d-4127-9f38-0c1c5f5ae27c','true','access.token.claim'),('6ace119a-876d-4127-9f38-0c1c5f5ae27c','locale','claim.name'),('6ace119a-876d-4127-9f38-0c1c5f5ae27c','true','id.token.claim'),('6ace119a-876d-4127-9f38-0c1c5f5ae27c','true','introspection.token.claim'),('6ace119a-876d-4127-9f38-0c1c5f5ae27c','String','jsonType.label'),('6ace119a-876d-4127-9f38-0c1c5f5ae27c','locale','user.attribute'),('6ace119a-876d-4127-9f38-0c1c5f5ae27c','true','userinfo.token.claim'),('718eedd2-da12-4242-af9f-ad3f82c70351','true','access.token.claim'),('718eedd2-da12-4242-af9f-ad3f82c70351','locale','claim.name'),('718eedd2-da12-4242-af9f-ad3f82c70351','true','id.token.claim'),('718eedd2-da12-4242-af9f-ad3f82c70351','true','introspection.token.claim'),('718eedd2-da12-4242-af9f-ad3f82c70351','String','jsonType.label'),('718eedd2-da12-4242-af9f-ad3f82c70351','locale','user.attribute'),('718eedd2-da12-4242-af9f-ad3f82c70351','true','userinfo.token.claim'),('724f81c9-cd96-47f3-9195-709ef26dee8c','true','access.token.claim'),('724f81c9-cd96-47f3-9195-709ef26dee8c','realm_access.roles','claim.name'),('724f81c9-cd96-47f3-9195-709ef26dee8c','true','introspection.token.claim'),('724f81c9-cd96-47f3-9195-709ef26dee8c','String','jsonType.label'),('724f81c9-cd96-47f3-9195-709ef26dee8c','true','multivalued'),('724f81c9-cd96-47f3-9195-709ef26dee8c','foo','user.attribute'),('744fd223-31e6-46b1-ad33-07fb2d8edd35','true','access.token.claim'),('744fd223-31e6-46b1-ad33-07fb2d8edd35','true','id.token.claim'),('744fd223-31e6-46b1-ad33-07fb2d8edd35','true','introspection.token.claim'),('744fd223-31e6-46b1-ad33-07fb2d8edd35','true','userinfo.token.claim'),('77d8ba34-469d-4d2f-8082-f3192cc65b89','true','access.token.claim'),('77d8ba34-469d-4d2f-8082-f3192cc65b89','true','introspection.token.claim'),('782c571c-29b5-4f83-ab74-b548dc3edd99','true','access.token.claim'),('782c571c-29b5-4f83-ab74-b548dc3edd99','true','id.token.claim'),('782c571c-29b5-4f83-ab74-b548dc3edd99','true','introspection.token.claim'),('782c571c-29b5-4f83-ab74-b548dc3edd99','country','user.attribute.country'),('782c571c-29b5-4f83-ab74-b548dc3edd99','formatted','user.attribute.formatted'),('782c571c-29b5-4f83-ab74-b548dc3edd99','locality','user.attribute.locality'),('782c571c-29b5-4f83-ab74-b548dc3edd99','postal_code','user.attribute.postal_code'),('782c571c-29b5-4f83-ab74-b548dc3edd99','region','user.attribute.region'),('782c571c-29b5-4f83-ab74-b548dc3edd99','street','user.attribute.street'),('782c571c-29b5-4f83-ab74-b548dc3edd99','true','userinfo.token.claim'),('841844e1-70c5-4e03-9817-e0f6ed977671','true','access.token.claim'),('841844e1-70c5-4e03-9817-e0f6ed977671','zoneinfo','claim.name'),('841844e1-70c5-4e03-9817-e0f6ed977671','true','id.token.claim'),('841844e1-70c5-4e03-9817-e0f6ed977671','true','introspection.token.claim'),('841844e1-70c5-4e03-9817-e0f6ed977671','String','jsonType.label'),('841844e1-70c5-4e03-9817-e0f6ed977671','zoneinfo','user.attribute'),('841844e1-70c5-4e03-9817-e0f6ed977671','true','userinfo.token.claim'),('862a1201-5e50-4672-9fc0-da6c029a0bd7','true','access.token.claim'),('862a1201-5e50-4672-9fc0-da6c029a0bd7','client_id','claim.name'),('862a1201-5e50-4672-9fc0-da6c029a0bd7','true','id.token.claim'),('862a1201-5e50-4672-9fc0-da6c029a0bd7','true','introspection.token.claim'),('862a1201-5e50-4672-9fc0-da6c029a0bd7','String','jsonType.label'),('862a1201-5e50-4672-9fc0-da6c029a0bd7','client_id','user.session.note'),('862a1d9d-7840-4b25-98cc-5484f3360a81','true','access.token.claim'),('862a1d9d-7840-4b25-98cc-5484f3360a81','middle_name','claim.name'),('862a1d9d-7840-4b25-98cc-5484f3360a81','true','id.token.claim'),('862a1d9d-7840-4b25-98cc-5484f3360a81','true','introspection.token.claim'),('862a1d9d-7840-4b25-98cc-5484f3360a81','String','jsonType.label'),('862a1d9d-7840-4b25-98cc-5484f3360a81','middleName','user.attribute'),('862a1d9d-7840-4b25-98cc-5484f3360a81','true','userinfo.token.claim'),('90494e2c-adad-40ad-95de-25b5f7cd48e1','true','access.token.claim'),('90494e2c-adad-40ad-95de-25b5f7cd48e1','clientHost','claim.name'),('90494e2c-adad-40ad-95de-25b5f7cd48e1','true','id.token.claim'),('90494e2c-adad-40ad-95de-25b5f7cd48e1','true','introspection.token.claim'),('90494e2c-adad-40ad-95de-25b5f7cd48e1','String','jsonType.label'),('90494e2c-adad-40ad-95de-25b5f7cd48e1','clientHost','user.session.note'),('9ae3c411-f048-41fa-87ed-89f1eb4c29de','true','access.token.claim'),('9ae3c411-f048-41fa-87ed-89f1eb4c29de','upn','claim.name'),('9ae3c411-f048-41fa-87ed-89f1eb4c29de','true','id.token.claim'),('9ae3c411-f048-41fa-87ed-89f1eb4c29de','true','introspection.token.claim'),('9ae3c411-f048-41fa-87ed-89f1eb4c29de','String','jsonType.label'),('9ae3c411-f048-41fa-87ed-89f1eb4c29de','username','user.attribute'),('9ae3c411-f048-41fa-87ed-89f1eb4c29de','true','userinfo.token.claim'),('b5b851cd-9762-4ca9-bec3-ba508c924fc2','true','access.token.claim'),('b5b851cd-9762-4ca9-bec3-ba508c924fc2','resource_access.${client_id}.roles','claim.name'),('b5b851cd-9762-4ca9-bec3-ba508c924fc2','true','introspection.token.claim'),('b5b851cd-9762-4ca9-bec3-ba508c924fc2','String','jsonType.label'),('b5b851cd-9762-4ca9-bec3-ba508c924fc2','true','multivalued'),('b5b851cd-9762-4ca9-bec3-ba508c924fc2','foo','user.attribute'),('b76db309-61c3-49e4-a3c5-d16f83148844','true','access.token.claim'),('b76db309-61c3-49e4-a3c5-d16f83148844','family_name','claim.name'),('b76db309-61c3-49e4-a3c5-d16f83148844','true','id.token.claim'),('b76db309-61c3-49e4-a3c5-d16f83148844','true','introspection.token.claim'),('b76db309-61c3-49e4-a3c5-d16f83148844','String','jsonType.label'),('b76db309-61c3-49e4-a3c5-d16f83148844','lastName','user.attribute'),('b76db309-61c3-49e4-a3c5-d16f83148844','true','userinfo.token.claim'),('c2a6ebd2-9fb4-4898-a344-e2d50a62a018','true','access.token.claim'),('c2a6ebd2-9fb4-4898-a344-e2d50a62a018','true','introspection.token.claim'),('caa8609d-c6f4-44c9-85b0-d7c63428982a','true','access.token.claim'),('caa8609d-c6f4-44c9-85b0-d7c63428982a','organization','claim.name'),('caa8609d-c6f4-44c9-85b0-d7c63428982a','true','id.token.claim'),('caa8609d-c6f4-44c9-85b0-d7c63428982a','true','introspection.token.claim'),('caa8609d-c6f4-44c9-85b0-d7c63428982a','String','jsonType.label'),('caa8609d-c6f4-44c9-85b0-d7c63428982a','true','multivalued'),('cdf08d4a-d56b-4d97-9c0c-b91cf8b78ec2','true','access.token.claim'),('cdf08d4a-d56b-4d97-9c0c-b91cf8b78ec2','profile','claim.name'),('cdf08d4a-d56b-4d97-9c0c-b91cf8b78ec2','true','id.token.claim'),('cdf08d4a-d56b-4d97-9c0c-b91cf8b78ec2','true','introspection.token.claim'),('cdf08d4a-d56b-4d97-9c0c-b91cf8b78ec2','String','jsonType.label'),('cdf08d4a-d56b-4d97-9c0c-b91cf8b78ec2','profile','user.attribute'),('cdf08d4a-d56b-4d97-9c0c-b91cf8b78ec2','true','userinfo.token.claim'),('d8f808a4-3871-44dc-9341-40ad27d35364','true','access.token.claim'),('d8f808a4-3871-44dc-9341-40ad27d35364','email_verified','claim.name'),('d8f808a4-3871-44dc-9341-40ad27d35364','true','id.token.claim'),('d8f808a4-3871-44dc-9341-40ad27d35364','true','introspection.token.claim'),('d8f808a4-3871-44dc-9341-40ad27d35364','boolean','jsonType.label'),('d8f808a4-3871-44dc-9341-40ad27d35364','emailVerified','user.attribute'),('d8f808a4-3871-44dc-9341-40ad27d35364','true','userinfo.token.claim'),('d9dcf405-acb1-4446-9340-2ba3bc7e64ea','true','access.token.claim'),('d9dcf405-acb1-4446-9340-2ba3bc7e64ea','groups','claim.name'),('d9dcf405-acb1-4446-9340-2ba3bc7e64ea','true','id.token.claim'),('d9dcf405-acb1-4446-9340-2ba3bc7e64ea','true','introspection.token.claim'),('d9dcf405-acb1-4446-9340-2ba3bc7e64ea','String','jsonType.label'),('d9dcf405-acb1-4446-9340-2ba3bc7e64ea','true','multivalued'),('d9dcf405-acb1-4446-9340-2ba3bc7e64ea','foo','user.attribute'),('ea004d72-f7f0-4d62-9ba0-54fd0b96d02d','true','access.token.claim'),('ea004d72-f7f0-4d62-9ba0-54fd0b96d02d','birthdate','claim.name'),('ea004d72-f7f0-4d62-9ba0-54fd0b96d02d','true','id.token.claim'),('ea004d72-f7f0-4d62-9ba0-54fd0b96d02d','true','introspection.token.claim'),('ea004d72-f7f0-4d62-9ba0-54fd0b96d02d','String','jsonType.label'),('ea004d72-f7f0-4d62-9ba0-54fd0b96d02d','birthdate','user.attribute'),('ea004d72-f7f0-4d62-9ba0-54fd0b96d02d','true','userinfo.token.claim'),('f65b2952-1235-432e-90ab-aa194b9f5731','true','access.token.claim'),('f65b2952-1235-432e-90ab-aa194b9f5731','updated_at','claim.name'),('f65b2952-1235-432e-90ab-aa194b9f5731','true','id.token.claim'),('f65b2952-1235-432e-90ab-aa194b9f5731','true','introspection.token.claim'),('f65b2952-1235-432e-90ab-aa194b9f5731','long','jsonType.label'),('f65b2952-1235-432e-90ab-aa194b9f5731','updatedAt','user.attribute'),('f65b2952-1235-432e-90ab-aa194b9f5731','true','userinfo.token.claim');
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
INSERT INTO `REALM` VALUES ('6d41a6b1-e427-4e98-9839-3febcee98979',60,300,60,NULL,NULL,NULL,1,0,0,NULL,'master',0,NULL,0,0,0,0,'EXTERNAL',1800,36000,0,0,'abc7980e-667c-4433-90ee-78101d7c1c76',1800,0,NULL,0,0,0,0,0,1,30,6,'HmacSHA1','totp','69997411-968f-4cb1-83af-abe925c3def2','635f3d5e-de5a-4522-a29f-a03818c01b39','6cf52536-481a-477e-8a62-e265c7694acb','624d13e7-0056-41a2-af51-63e5f1d0f796','e45eef12-ac4d-4467-a8f9-d11425021f7e',2592000,0,900,1,0,'a12409ad-38b0-4ebb-8acf-7a297ad48957',0,0,0,0,'c2bcb9ee-0cef-4096-94b2-7055fc17e65b');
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
INSERT INTO `REALM_ATTRIBUTE` VALUES ('_browser_header.contentSecurityPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),('_browser_header.contentSecurityPolicyReportOnly','6d41a6b1-e427-4e98-9839-3febcee98979',''),('_browser_header.referrerPolicy','6d41a6b1-e427-4e98-9839-3febcee98979','no-referrer'),('_browser_header.strictTransportSecurity','6d41a6b1-e427-4e98-9839-3febcee98979','max-age=31536000; includeSubDomains'),('_browser_header.xContentTypeOptions','6d41a6b1-e427-4e98-9839-3febcee98979','nosniff'),('_browser_header.xFrameOptions','6d41a6b1-e427-4e98-9839-3febcee98979','SAMEORIGIN'),('_browser_header.xRobotsTag','6d41a6b1-e427-4e98-9839-3febcee98979','none'),('bruteForceProtected','6d41a6b1-e427-4e98-9839-3febcee98979','false'),('bruteForceStrategy','6d41a6b1-e427-4e98-9839-3febcee98979','MULTIPLE'),('defaultSignatureAlgorithm','6d41a6b1-e427-4e98-9839-3febcee98979','RS256'),('displayName','6d41a6b1-e427-4e98-9839-3febcee98979','Keycloak'),('displayNameHtml','6d41a6b1-e427-4e98-9839-3febcee98979','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),('failureFactor','6d41a6b1-e427-4e98-9839-3febcee98979','30'),('firstBrokerLoginFlowId','6d41a6b1-e427-4e98-9839-3febcee98979','792df058-025f-4797-b2ef-ea1d0e10c6e9'),('maxDeltaTimeSeconds','6d41a6b1-e427-4e98-9839-3febcee98979','43200'),('maxFailureWaitSeconds','6d41a6b1-e427-4e98-9839-3febcee98979','900'),('maxTemporaryLockouts','6d41a6b1-e427-4e98-9839-3febcee98979','0'),('minimumQuickLoginWaitSeconds','6d41a6b1-e427-4e98-9839-3febcee98979','60'),('offlineSessionMaxLifespan','6d41a6b1-e427-4e98-9839-3febcee98979','5184000'),('offlineSessionMaxLifespanEnabled','6d41a6b1-e427-4e98-9839-3febcee98979','false'),('permanentLockout','6d41a6b1-e427-4e98-9839-3febcee98979','false'),('quickLoginCheckMilliSeconds','6d41a6b1-e427-4e98-9839-3febcee98979','1000'),('realmReusableOtpCode','6d41a6b1-e427-4e98-9839-3febcee98979','false'),('waitIncrementSeconds','6d41a6b1-e427-4e98-9839-3febcee98979','60');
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
INSERT INTO `REALM_EVENTS_LISTENERS` VALUES ('6d41a6b1-e427-4e98-9839-3febcee98979','jboss-logging');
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
INSERT INTO `REALM_REQUIRED_CREDENTIAL` VALUES ('password','password',1,1,'6d41a6b1-e427-4e98-9839-3febcee98979');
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
INSERT INTO `REDIRECT_URIS` VALUES ('4168aec0-bc9b-409d-aa35-d1fd05d9d1ae','/realms/master/account/*'),('5a45851a-be1b-4a97-9b79-d94f343416ca','/realms/master/account/*'),('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','/admin/master/console/*');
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
INSERT INTO `REQUIRED_ACTION_PROVIDER` VALUES ('18c9c353-654b-42c3-b77b-5aa4c00c3ee8','update_user_locale','Update User Locale','6d41a6b1-e427-4e98-9839-3febcee98979',1,0,'update_user_locale',1000),('25cc634b-2fbb-409c-a794-0818267dfca2','webauthn-register','Webauthn Register','6d41a6b1-e427-4e98-9839-3febcee98979',1,0,'webauthn-register',70),('675d7719-77c7-409b-861f-8c7cc24fd8ed','VERIFY_PROFILE','Verify Profile','6d41a6b1-e427-4e98-9839-3febcee98979',1,0,'VERIFY_PROFILE',90),('92adcdeb-ce70-4ab5-98bd-adc089a1def5','delete_account','Delete Account','6d41a6b1-e427-4e98-9839-3febcee98979',0,0,'delete_account',60),('9e989407-08a8-4838-9852-2eec3218af1c','webauthn-register-passwordless','Webauthn Register Passwordless','6d41a6b1-e427-4e98-9839-3febcee98979',1,0,'webauthn-register-passwordless',80),('a3bd6c73-2a37-4dc0-a902-80aef4f961c6','UPDATE_PASSWORD','Update Password','6d41a6b1-e427-4e98-9839-3febcee98979',1,0,'UPDATE_PASSWORD',30),('ac45e482-7d57-47dc-82f4-9a89b58068be','UPDATE_PROFILE','Update Profile','6d41a6b1-e427-4e98-9839-3febcee98979',1,0,'UPDATE_PROFILE',40),('c137be35-8173-46ea-94e4-7f183fe9a1d7','TERMS_AND_CONDITIONS','Terms and Conditions','6d41a6b1-e427-4e98-9839-3febcee98979',0,0,'TERMS_AND_CONDITIONS',20),('c5b8af3c-7f51-4657-ace0-7c7cf1df96e0','delete_credential','Delete Credential','6d41a6b1-e427-4e98-9839-3febcee98979',1,0,'delete_credential',100),('e748fe3b-895e-4813-9776-be10994e6332','CONFIGURE_TOTP','Configure OTP','6d41a6b1-e427-4e98-9839-3febcee98979',1,0,'CONFIGURE_TOTP',10),('fd47d36d-b4f2-4df5-8581-27ecc96b3455','VERIFY_EMAIL','Verify Email','6d41a6b1-e427-4e98-9839-3febcee98979',1,0,'VERIFY_EMAIL',50);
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
INSERT INTO `SCOPE_MAPPING` VALUES ('5a45851a-be1b-4a97-9b79-d94f343416ca','4c9c6475-da2f-4a38-8874-9a288adaaaba'),('5a45851a-be1b-4a97-9b79-d94f343416ca','9bea161c-3131-4ca0-a35d-89627c256286');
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
-- Table structure for table `SERVER_CONFIG`
--

DROP TABLE IF EXISTS `SERVER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `SERVER_CONFIG` (
  `SERVER_CONFIG_KEY` varchar(255) NOT NULL,
  `VALUE` longtext NOT NULL,
  `VERSION` int DEFAULT '0',
  PRIMARY KEY (`SERVER_CONFIG_KEY`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `SERVER_CONFIG`
--

LOCK TABLES `SERVER_CONFIG` WRITE;
/*!40000 ALTER TABLE `SERVER_CONFIG` DISABLE KEYS */;
INSERT INTO `SERVER_CONFIG` VALUES ('crt_jgroups','{\"prvKey\":\"MIIEpAIBAAKCAQEAldbF40Qq5OzQ7VmW3dLsFhyeTEtley+SbV9SSCJ8MgBKzTNF+VkKM29x6UM25aScGNbyYTOqg5opwU+HJZ6vkvo5W6qw2gAjZOvJaCkYuNLPO0QrAj4dqE97FpcYIjeWNNdd0UXXUHvjmSR/nqssnnH1rTDnWXCg+KxUZBiYhHL7WyxL6VXsbCgUZWH8oAmp0+LEegTBQKePgTkAkyF4nRh5zz+u3oSEdpf+ssnRMGS4YnQ9yLeYct9PrWl4Gt8bTJ0fKDg6z8cQX8kaW5+8RC5sEHfsuGwrt4pum4glWqUIWhJq9VR1o7VohK4jrf1vQqDbl7o4srJbajKjin3JwwIDAQABAoIBAA7TeN0rSjtAm3kAxlwd71z4vp5kpMlIRGrXZbgxgVcejvLi7JI8QeAjr4JvM31hiPiEPD4V81H2Qm9tmRJwiIWN23hl2VNDdD0bf4rzlg34/fxVRb7WZUTZfcpsb5I4gdT/V7nJ+VYYtsUucVpCgbW5J6ACw2wm0tFdloluTZkSnf2A/zx1EmKBkv/aICviUsiovQN2AUPK4lPplS0cJXEzCQZa5Y2Qze4R5cqzaGJ/jCCTs7zQPNsRhdVqBqFIyPsrQ++XdqErCduervarJMnDUFKY75QqeqBwfqT3L0heW0P5Oy3yBwnPB+OoYwzLpKe9vMqpKbt2wtSHTfMlnqECgYEA0VZsIjJ6XSFKVSKqpoR61/1AJ02BNY8m0OfJ6AjM49HekIqqvbq9bohVhXCVsi5rfvU6IE/kJ4VUMftTUowqo7E5WgCatRP8l7CkGCzXzSlQezVAMega6P3jpRTjmBf27eZ2fOECNu2qfiuQJW810qfNWq7CVrMKyfMl6Mj7XmkCgYEAtz0jdbDlw67TUXTIO14fyCrEmqOySPUpcPshuqlICCW3d8fBm6pUfRCPOU6vEIlHk3vQbxdy0AtEtGk3VSRmvPv+xM4agAzWsgGUO9iH8uliWIdDwBYqGAAWklt8uNyNYKgEFFOLFJTnqRqMFPAPYKzxsjcVWBCjB6MFyfM9+UsCgYEArJNemeKbVeN38C+gF57n1uAE32HZv1nAWkB8BzoaD0aZAPgQQlGMkW77cgKapkX2gLeRr8mtAZe9DWdwDYFYNZKJAVW2NMnBVxxca0Gston0u13vCjWa2bFU1mceKei3vPBdhh3JQZc1Esa/Et1Xtc54UOX5eJgpsMsu2XW3JOECgYEAmlqQEkXPZoVQUR+UxB3Hm/Aa6UDXoAmUvS1u/jQ3D1XmNKo6dwyGW0ululqDseRSPPRhYhNYjdPQLkErcTdWq/+CXvpW7GLkP9KAseD2tDLQu05GTfrdvpXkbalPaNGw7ijaNt0hHVdJxfMs6T5HVeKZPsyT2Dk7e+VhrPqPy/0CgYAKrTgCBAnRniViknOHV0N1L0snQapQZbCAS3cfpCWowpTqyn56rz3AW2l50oNRoZmDO9n7YZMcpkinAf2Dh8Zcjw3qcuql6NGRwTGfLWeyjR3dty87Gw5gQX9qWklbgH/KAVEBwokyNZ+QYkyxu4MeiFk//XFmDQUZN7/8pIhtCw==\",\"pubKey\":\"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAldbF40Qq5OzQ7VmW3dLsFhyeTEtley+SbV9SSCJ8MgBKzTNF+VkKM29x6UM25aScGNbyYTOqg5opwU+HJZ6vkvo5W6qw2gAjZOvJaCkYuNLPO0QrAj4dqE97FpcYIjeWNNdd0UXXUHvjmSR/nqssnnH1rTDnWXCg+KxUZBiYhHL7WyxL6VXsbCgUZWH8oAmp0+LEegTBQKePgTkAkyF4nRh5zz+u3oSEdpf+ssnRMGS4YnQ9yLeYct9PrWl4Gt8bTJ0fKDg6z8cQX8kaW5+8RC5sEHfsuGwrt4pum4glWqUIWhJq9VR1o7VohK4jrf1vQqDbl7o4srJbajKjin3JwwIDAQAB\",\"crt\":\"MIICnTCCAYUCBgGh84TIEzANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdqZ3JvdXBzMB4XDTI2MTExOTExMTM0N1oXDTI3MDExODExMTUyN1owEjEQMA4GA1UEAwwHamdyb3VwczCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJXWxeNEKuTs0O1Zlt3S7BYcnkxLZXsvkm1fUkgifDIASs0zRflZCjNvcelDNuWknBjW8mEzqoOaKcFPhyWer5L6OVuqsNoAI2TryWgpGLjSzztEKwI+HahPexaXGCI3ljTXXdFF11B745kkf56rLJ5x9a0w51lwoPisVGQYmIRy+1ssS+lV7GwoFGVh/KAJqdPixHoEwUCnj4E5AJMheJ0Yec8/rt6EhHaX/rLJ0TBkuGJ0Pci3mHLfT61peBrfG0ydHyg4Os/HEF/JGlufvEQubBB37LhsK7eKbpuIJVqlCFoSavVUdaO1aISuI639b0Kg25e6OLKyW2oyo4p9ycMCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAF+DAQUjIk5gs0NqYBSVH0jl0K8fxSX9ISdA2cm1B5NIyT7rLHUOKBcUsvFKbeHKoqvDnUO6mcudeOWpFq+K370xEl5aClOmgtOn1lwjmi8pEWS883zaNaCDV8QuD26Pd7G8ilNyuiCLMI36/GNJsVdBahfstRkUuQuX7SBvB8Jt4dDaPx1aUuyhIbw7EtOM9nMHiNNvL91xkZe9NVFAfyaz5WtDeHUfTobTfEXH1novAoeA13NRgJI2il+I5Fetwyd5unhSlDnJT6uVTOmXG88uNsBwxR5IFSQsZE3mper4OkpBZZx3dxB9bw5GT6b8SDK2n1GBc1P4KLs3ktHpkBg==\",\"alias\":\"00750ef6-7628-4ded-b2e1-7490bda16cf4\",\"generatedMillis\":1795086927963}',0);
/*!40000 ALTER TABLE `SERVER_CONFIG` ENABLE KEYS */;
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
INSERT INTO `WEB_ORIGINS` VALUES ('9d357e3b-3809-448c-9a8b-ca901f6cfcb6','+');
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

-- Dump completed on 2026-11-19 11:15:33
