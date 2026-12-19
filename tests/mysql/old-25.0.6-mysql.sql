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
INSERT INTO `AUTHENTICATION_EXECUTION` VALUES ('02f8ffd5-6c67-413d-beb6-bb1e26648958',NULL,'client-secret-jwt','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','ac0efe51-1cd7-4c73-a286-705656e8f276',2,30,0,NULL,NULL),('0ab5556b-9371-40e4-8b25-6c9357ffa445',NULL,NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','bc27d965-f1c5-48c0-8e6d-dcb4c7d216db',2,20,1,'ce17d2c8-eb62-4a92-b048-591852622846',NULL),('12893275-6ccc-4538-96a7-61a53a74b123',NULL,NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','f75dd316-be95-4e04-bfae-a907690c7ec4',1,40,1,'d45964ac-cc97-45ed-a128-f9c306bcc208',NULL),('376f90ba-1b6b-4262-971a-a2fb3bb1d9b7',NULL,'direct-grant-validate-otp','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','43874abe-469a-4a21-9116-e64b7291b3eb',0,20,0,NULL,NULL),('3951b07c-19c0-4de7-b6d3-63f010a3dcfe',NULL,'client-secret','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','ac0efe51-1cd7-4c73-a286-705656e8f276',2,10,0,NULL,NULL),('398ba13b-9be9-46f2-9260-e24bcdfbc7c8',NULL,'auth-username-password-form','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','b4a16f38-c3f3-4017-aa71-2c39e45dc5b3',0,10,0,NULL,NULL),('3a05581a-e707-4ed2-8927-05fdf1b1a346',NULL,'conditional-user-configured','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','95dafeeb-8eed-4410-b636-8bec6d8fe923',0,10,0,NULL,NULL),('3c7121d0-2ea0-4316-87ba-4c1f7daee0a0',NULL,'docker-http-basic-authenticator','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','2522f35e-e52c-4284-b4f3-cf66af8e61c8',0,10,0,NULL,NULL),('41615e8d-264c-4308-b747-bc1cefd87a00',NULL,NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','2dff15de-5297-4fa5-886e-fd6c53d01d7f',1,20,1,'6e27d6e6-2485-4492-b903-107cb63e2461',NULL),('4a333831-e0b0-4520-8ac8-e3742fc69f68',NULL,'idp-confirm-link','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','ce17d2c8-eb62-4a92-b048-591852622846',0,10,0,NULL,NULL),('4bf020bc-2ef5-4c73-8be7-db56a9e96f24',NULL,NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','e7afc87a-b662-4e1d-a6ec-a9fee4dae1d3',2,30,1,'b4a16f38-c3f3-4017-aa71-2c39e45dc5b3',NULL),('53e07273-9ad7-43e9-8cf2-8d2cd86fff35',NULL,NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','b4a16f38-c3f3-4017-aa71-2c39e45dc5b3',1,20,1,'95dafeeb-8eed-4410-b636-8bec6d8fe923',NULL),('5c5753b9-ba96-4f1d-aa30-108977027fe2',NULL,'registration-terms-and-conditions','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','3dd244df-e7cc-485f-9d76-796f8251b969',3,70,0,NULL,NULL),('5cfb31ba-2af7-4f40-aa88-aec3edcd7738',NULL,'conditional-user-configured','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','43874abe-469a-4a21-9116-e64b7291b3eb',0,10,0,NULL,NULL),('617707dc-7652-4376-9ba7-33441bc60d2e',NULL,NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','abb3b13f-fc45-4515-a4dd-c5b7f69870e4',1,30,1,'43874abe-469a-4a21-9116-e64b7291b3eb',NULL),('7f985bbb-e2e7-4380-8e9d-cfa273fc08cf',NULL,'reset-credential-email','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','f75dd316-be95-4e04-bfae-a907690c7ec4',0,20,0,NULL,NULL),('80a4d468-c55e-41d0-9c96-45dfdbbadb80',NULL,'reset-credentials-choose-user','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','f75dd316-be95-4e04-bfae-a907690c7ec4',0,10,0,NULL,NULL),('8d3e3dcc-53a0-4716-9fcc-5fa6e53ecd12',NULL,'idp-email-verification','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','12ee12dd-1225-42ed-ac73-89a12eacb376',2,10,0,NULL,NULL),('8ea96e67-4a81-4fa4-b675-1a57e2fc66b7',NULL,'idp-review-profile','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','f29d8403-18f6-4550-ab88-6347a6cdd3b1',0,10,0,NULL,'2d7e2039-199b-4731-b516-11fcaba4f77a'),('94c5509b-5545-4f61-bdfb-b755cc67ad82',NULL,'client-jwt','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','ac0efe51-1cd7-4c73-a286-705656e8f276',2,20,0,NULL,NULL),('9ccdbcf4-ee09-427f-9ca1-5f98ea63575f',NULL,'idp-username-password-form','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','2dff15de-5297-4fa5-886e-fd6c53d01d7f',0,10,0,NULL,NULL),('afb83077-a1fb-4d71-8e5b-ad69fe8827fa',NULL,NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','f29d8403-18f6-4550-ab88-6347a6cdd3b1',0,20,1,'bc27d965-f1c5-48c0-8e6d-dcb4c7d216db',NULL),('b1b965d0-c2af-416e-aade-6e15c8864374',NULL,'idp-create-user-if-unique','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','bc27d965-f1c5-48c0-8e6d-dcb4c7d216db',2,10,0,NULL,'f8bba261-969a-494e-8fb2-b824e1c57f42'),('b298b64f-e4e9-4350-bf30-17216beda2eb',NULL,'registration-user-creation','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','3dd244df-e7cc-485f-9d76-796f8251b969',0,20,0,NULL,NULL),('b4fc6350-18ab-4bc5-acd8-e9cd89ebad14',NULL,'direct-grant-validate-username','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','abb3b13f-fc45-4515-a4dd-c5b7f69870e4',0,10,0,NULL,NULL),('ba064b1c-da5f-4c50-8886-4b2cdaa2fa3e',NULL,NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','12ee12dd-1225-42ed-ac73-89a12eacb376',2,20,1,'2dff15de-5297-4fa5-886e-fd6c53d01d7f',NULL),('c2a78311-fd47-4c8c-84ec-20ee62b955cc',NULL,'http-basic-authenticator','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','cab724ce-4ef9-4a77-b09f-26fd9fddba06',0,10,0,NULL,NULL),('c34ae970-b127-41a6-9be5-8fc591a48f5b',NULL,'auth-otp-form','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','95dafeeb-8eed-4410-b636-8bec6d8fe923',0,20,0,NULL,NULL),('c5434665-4e37-4a35-9933-bd17dc38c0da',NULL,'auth-otp-form','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','6e27d6e6-2485-4492-b903-107cb63e2461',0,20,0,NULL,NULL),('c997458e-df31-4106-9b9e-f759213a406d',NULL,'registration-password-action','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','3dd244df-e7cc-485f-9d76-796f8251b969',0,50,0,NULL,NULL),('cb458e59-4456-485b-a64b-40ea0237998b',NULL,'reset-password','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','f75dd316-be95-4e04-bfae-a907690c7ec4',0,30,0,NULL,NULL),('cf9d9227-1fec-4ab9-9c8e-bfb068f1ca4d',NULL,'conditional-user-configured','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','6e27d6e6-2485-4492-b903-107cb63e2461',0,10,0,NULL,NULL),('d79f2454-1e74-4626-aa5c-817b5f76b639',NULL,'conditional-user-configured','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','d45964ac-cc97-45ed-a128-f9c306bcc208',0,10,0,NULL,NULL),('d815ac6a-02b2-4789-9b18-0c63eee4263d',NULL,'registration-recaptcha-action','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','3dd244df-e7cc-485f-9d76-796f8251b969',3,60,0,NULL,NULL),('d93f3170-c6e9-4e34-b6d6-3860f983308f',NULL,'registration-page-form','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','ab186e70-59c4-4328-a40c-33868d33a843',0,10,1,'3dd244df-e7cc-485f-9d76-796f8251b969',NULL),('dd50dcf5-ba09-4e99-a27f-a8fb78942b86',NULL,'auth-cookie','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','e7afc87a-b662-4e1d-a6ec-a9fee4dae1d3',2,10,0,NULL,NULL),('dd6b1847-0133-4d49-9383-f2cda4e3aef0',NULL,NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','ce17d2c8-eb62-4a92-b048-591852622846',0,20,1,'12ee12dd-1225-42ed-ac73-89a12eacb376',NULL),('e8f1a5ca-2dfc-4640-8b29-675fb0751157',NULL,'direct-grant-validate-password','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','abb3b13f-fc45-4515-a4dd-c5b7f69870e4',0,20,0,NULL,NULL),('ed56f4c5-7213-4606-97ed-b10112be5614',NULL,'client-x509','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','ac0efe51-1cd7-4c73-a286-705656e8f276',2,40,0,NULL,NULL),('f0e7ce1d-8287-4086-b242-a7f3d372f7b2',NULL,'auth-spnego','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','e7afc87a-b662-4e1d-a6ec-a9fee4dae1d3',3,20,0,NULL,NULL),('faa10209-df45-4fda-a7af-64c2b8827819',NULL,'reset-otp','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','d45964ac-cc97-45ed-a128-f9c306bcc208',0,20,0,NULL,NULL),('ff902f16-f6e4-45e2-a33f-6fdfc68ad2c8',NULL,'identity-provider-redirector','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','e7afc87a-b662-4e1d-a6ec-a9fee4dae1d3',2,25,0,NULL,NULL);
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
INSERT INTO `AUTHENTICATION_FLOW` VALUES ('12ee12dd-1225-42ed-ac73-89a12eacb376','Account verification options','Method with which to verity the existing account','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',0,1),('2522f35e-e52c-4284-b4f3-cf66af8e61c8','docker auth','Used by Docker clients to authenticate against the IDP','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',1,1),('2dff15de-5297-4fa5-886e-fd6c53d01d7f','Verify Existing Account by Re-authentication','Reauthentication of existing account','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',0,1),('3dd244df-e7cc-485f-9d76-796f8251b969','registration form','registration form','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','form-flow',0,1),('43874abe-469a-4a21-9116-e64b7291b3eb','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',0,1),('6e27d6e6-2485-4492-b903-107cb63e2461','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',0,1),('95dafeeb-8eed-4410-b636-8bec6d8fe923','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',0,1),('ab186e70-59c4-4328-a40c-33868d33a843','registration','registration flow','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',1,1),('abb3b13f-fc45-4515-a4dd-c5b7f69870e4','direct grant','OpenID Connect Resource Owner Grant','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',1,1),('ac0efe51-1cd7-4c73-a286-705656e8f276','clients','Base authentication for clients','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','client-flow',1,1),('b4a16f38-c3f3-4017-aa71-2c39e45dc5b3','forms','Username, password, otp and other auth forms.','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',0,1),('bc27d965-f1c5-48c0-8e6d-dcb4c7d216db','User creation or linking','Flow for the existing/non-existing user alternatives','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',0,1),('cab724ce-4ef9-4a77-b09f-26fd9fddba06','saml ecp','SAML ECP Profile Authentication Flow','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',1,1),('ce17d2c8-eb62-4a92-b048-591852622846','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',0,1),('d45964ac-cc97-45ed-a128-f9c306bcc208','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',0,1),('e7afc87a-b662-4e1d-a6ec-a9fee4dae1d3','browser','browser based authentication','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',1,1),('f29d8403-18f6-4550-ab88-6347a6cdd3b1','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',1,1),('f75dd316-be95-4e04-bfae-a907690c7ec4','reset credentials','Reset credentials for a user if they forgot their password or something','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','basic-flow',1,1);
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
INSERT INTO `AUTHENTICATOR_CONFIG` VALUES ('2d7e2039-199b-4731-b516-11fcaba4f77a','review profile config','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3'),('f8bba261-969a-494e-8fb2-b824e1c57f42','create unique user config','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3');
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
INSERT INTO `AUTHENTICATOR_CONFIG_ENTRY` VALUES ('2d7e2039-199b-4731-b516-11fcaba4f77a','missing','update.profile.on.first.login'),('f8bba261-969a-494e-8fb2-b824e1c57f42','false','require.password.update.after.registration');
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
INSERT INTO `CLIENT` VALUES ('147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,0,'master-realm',0,0,NULL,NULL,1,NULL,0,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL,0,0,0,'master Realm',0,'client-secret',NULL,NULL,NULL,1,0,0,0),('2c6c32ad-d288-4d65-a7ef-000ee50356f7',1,0,'security-admin-console',0,1,NULL,'/admin/master/console/',0,NULL,0,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','openid-connect',0,0,0,'${client_security-admin-console}',0,'client-secret','${authAdminUrl}',NULL,NULL,1,0,0,0),('59614e16-d697-41e4-9a3d-245467c7b763',1,0,'account',0,1,NULL,'/realms/master/account/',0,NULL,0,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','openid-connect',0,0,0,'${client_account}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),('74dbdfc3-5945-4ece-924b-58a74313dd6e',1,0,'account-console',0,1,NULL,'/realms/master/account/',0,NULL,0,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','openid-connect',0,0,0,'${client_account-console}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),('c4735c86-26f3-47b1-97e5-875964b425f5',1,0,'broker',0,0,NULL,NULL,1,NULL,0,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','openid-connect',0,0,0,'${client_broker}',0,'client-secret',NULL,NULL,NULL,1,0,0,0),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99',1,0,'admin-cli',0,1,NULL,NULL,0,NULL,0,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','openid-connect',0,0,0,'${client_admin-cli}',0,'client-secret',NULL,NULL,NULL,0,0,1,0);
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
INSERT INTO `CLIENT_ATTRIBUTES` VALUES ('2c6c32ad-d288-4d65-a7ef-000ee50356f7','pkce.code.challenge.method','S256'),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','post.logout.redirect.uris','+'),('59614e16-d697-41e4-9a3d-245467c7b763','post.logout.redirect.uris','+'),('74dbdfc3-5945-4ece-924b-58a74313dd6e','pkce.code.challenge.method','S256'),('74dbdfc3-5945-4ece-924b-58a74313dd6e','post.logout.redirect.uris','+');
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
INSERT INTO `CLIENT_SCOPE` VALUES ('0e2682e2-349f-49c8-8e27-e949bdf8a4b1','acr','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),('3be0f4f1-133b-476d-a203-4c6ca855a94c','basic','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','OpenID Connect scope for add all basic claims to the token','openid-connect'),('3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7','offline_access','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','OpenID Connect built-in scope: offline_access','openid-connect'),('40328ef5-d259-49e9-84e4-fd307242015e','web-origins','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','OpenID Connect scope for add allowed web origins to the access token','openid-connect'),('450e46b6-e3a9-46ab-a317-37865e43458b','phone','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','OpenID Connect built-in scope: phone','openid-connect'),('4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb','profile','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','OpenID Connect built-in scope: profile','openid-connect'),('7d207e59-a51b-426c-b584-82f437c908aa','email','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','OpenID Connect built-in scope: email','openid-connect'),('8223852c-d2c5-4065-979a-dd23c3e07a97','address','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','OpenID Connect built-in scope: address','openid-connect'),('971a1591-11ad-486f-b9fb-5403c05a1629','role_list','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','SAML role list','saml'),('ba6be4da-3a21-4b54-8b46-c7db7e785cd3','roles','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','OpenID Connect scope for add user roles to the access token','openid-connect'),('ee4bfcd8-17f8-4b93-9e29-1a35de9511c1','microprofile-jwt','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','Microprofile - JWT built-in scope','openid-connect');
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
INSERT INTO `CLIENT_SCOPE_ATTRIBUTES` VALUES ('0e2682e2-349f-49c8-8e27-e949bdf8a4b1','false','display.on.consent.screen'),('0e2682e2-349f-49c8-8e27-e949bdf8a4b1','false','include.in.token.scope'),('3be0f4f1-133b-476d-a203-4c6ca855a94c','false','display.on.consent.screen'),('3be0f4f1-133b-476d-a203-4c6ca855a94c','false','include.in.token.scope'),('3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7','${offlineAccessScopeConsentText}','consent.screen.text'),('3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7','true','display.on.consent.screen'),('40328ef5-d259-49e9-84e4-fd307242015e','','consent.screen.text'),('40328ef5-d259-49e9-84e4-fd307242015e','false','display.on.consent.screen'),('40328ef5-d259-49e9-84e4-fd307242015e','false','include.in.token.scope'),('450e46b6-e3a9-46ab-a317-37865e43458b','${phoneScopeConsentText}','consent.screen.text'),('450e46b6-e3a9-46ab-a317-37865e43458b','true','display.on.consent.screen'),('450e46b6-e3a9-46ab-a317-37865e43458b','true','include.in.token.scope'),('4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb','${profileScopeConsentText}','consent.screen.text'),('4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb','true','display.on.consent.screen'),('4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb','true','include.in.token.scope'),('7d207e59-a51b-426c-b584-82f437c908aa','${emailScopeConsentText}','consent.screen.text'),('7d207e59-a51b-426c-b584-82f437c908aa','true','display.on.consent.screen'),('7d207e59-a51b-426c-b584-82f437c908aa','true','include.in.token.scope'),('8223852c-d2c5-4065-979a-dd23c3e07a97','${addressScopeConsentText}','consent.screen.text'),('8223852c-d2c5-4065-979a-dd23c3e07a97','true','display.on.consent.screen'),('8223852c-d2c5-4065-979a-dd23c3e07a97','true','include.in.token.scope'),('971a1591-11ad-486f-b9fb-5403c05a1629','${samlRoleListScopeConsentText}','consent.screen.text'),('971a1591-11ad-486f-b9fb-5403c05a1629','true','display.on.consent.screen'),('ba6be4da-3a21-4b54-8b46-c7db7e785cd3','${rolesScopeConsentText}','consent.screen.text'),('ba6be4da-3a21-4b54-8b46-c7db7e785cd3','true','display.on.consent.screen'),('ba6be4da-3a21-4b54-8b46-c7db7e785cd3','false','include.in.token.scope'),('ee4bfcd8-17f8-4b93-9e29-1a35de9511c1','false','display.on.consent.screen'),('ee4bfcd8-17f8-4b93-9e29-1a35de9511c1','true','include.in.token.scope');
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
INSERT INTO `CLIENT_SCOPE_CLIENT` VALUES ('147e9217-2170-4cc7-85e3-712cc9cb3e3e','0e2682e2-349f-49c8-8e27-e949bdf8a4b1',1),('147e9217-2170-4cc7-85e3-712cc9cb3e3e','3be0f4f1-133b-476d-a203-4c6ca855a94c',1),('147e9217-2170-4cc7-85e3-712cc9cb3e3e','3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7',0),('147e9217-2170-4cc7-85e3-712cc9cb3e3e','40328ef5-d259-49e9-84e4-fd307242015e',1),('147e9217-2170-4cc7-85e3-712cc9cb3e3e','450e46b6-e3a9-46ab-a317-37865e43458b',0),('147e9217-2170-4cc7-85e3-712cc9cb3e3e','4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb',1),('147e9217-2170-4cc7-85e3-712cc9cb3e3e','7d207e59-a51b-426c-b584-82f437c908aa',1),('147e9217-2170-4cc7-85e3-712cc9cb3e3e','8223852c-d2c5-4065-979a-dd23c3e07a97',0),('147e9217-2170-4cc7-85e3-712cc9cb3e3e','ba6be4da-3a21-4b54-8b46-c7db7e785cd3',1),('147e9217-2170-4cc7-85e3-712cc9cb3e3e','ee4bfcd8-17f8-4b93-9e29-1a35de9511c1',0),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','0e2682e2-349f-49c8-8e27-e949bdf8a4b1',1),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','3be0f4f1-133b-476d-a203-4c6ca855a94c',1),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7',0),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','40328ef5-d259-49e9-84e4-fd307242015e',1),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','450e46b6-e3a9-46ab-a317-37865e43458b',0),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb',1),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','7d207e59-a51b-426c-b584-82f437c908aa',1),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','8223852c-d2c5-4065-979a-dd23c3e07a97',0),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','ba6be4da-3a21-4b54-8b46-c7db7e785cd3',1),('2c6c32ad-d288-4d65-a7ef-000ee50356f7','ee4bfcd8-17f8-4b93-9e29-1a35de9511c1',0),('59614e16-d697-41e4-9a3d-245467c7b763','0e2682e2-349f-49c8-8e27-e949bdf8a4b1',1),('59614e16-d697-41e4-9a3d-245467c7b763','3be0f4f1-133b-476d-a203-4c6ca855a94c',1),('59614e16-d697-41e4-9a3d-245467c7b763','3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7',0),('59614e16-d697-41e4-9a3d-245467c7b763','40328ef5-d259-49e9-84e4-fd307242015e',1),('59614e16-d697-41e4-9a3d-245467c7b763','450e46b6-e3a9-46ab-a317-37865e43458b',0),('59614e16-d697-41e4-9a3d-245467c7b763','4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb',1),('59614e16-d697-41e4-9a3d-245467c7b763','7d207e59-a51b-426c-b584-82f437c908aa',1),('59614e16-d697-41e4-9a3d-245467c7b763','8223852c-d2c5-4065-979a-dd23c3e07a97',0),('59614e16-d697-41e4-9a3d-245467c7b763','ba6be4da-3a21-4b54-8b46-c7db7e785cd3',1),('59614e16-d697-41e4-9a3d-245467c7b763','ee4bfcd8-17f8-4b93-9e29-1a35de9511c1',0),('74dbdfc3-5945-4ece-924b-58a74313dd6e','0e2682e2-349f-49c8-8e27-e949bdf8a4b1',1),('74dbdfc3-5945-4ece-924b-58a74313dd6e','3be0f4f1-133b-476d-a203-4c6ca855a94c',1),('74dbdfc3-5945-4ece-924b-58a74313dd6e','3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7',0),('74dbdfc3-5945-4ece-924b-58a74313dd6e','40328ef5-d259-49e9-84e4-fd307242015e',1),('74dbdfc3-5945-4ece-924b-58a74313dd6e','450e46b6-e3a9-46ab-a317-37865e43458b',0),('74dbdfc3-5945-4ece-924b-58a74313dd6e','4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb',1),('74dbdfc3-5945-4ece-924b-58a74313dd6e','7d207e59-a51b-426c-b584-82f437c908aa',1),('74dbdfc3-5945-4ece-924b-58a74313dd6e','8223852c-d2c5-4065-979a-dd23c3e07a97',0),('74dbdfc3-5945-4ece-924b-58a74313dd6e','ba6be4da-3a21-4b54-8b46-c7db7e785cd3',1),('74dbdfc3-5945-4ece-924b-58a74313dd6e','ee4bfcd8-17f8-4b93-9e29-1a35de9511c1',0),('c4735c86-26f3-47b1-97e5-875964b425f5','0e2682e2-349f-49c8-8e27-e949bdf8a4b1',1),('c4735c86-26f3-47b1-97e5-875964b425f5','3be0f4f1-133b-476d-a203-4c6ca855a94c',1),('c4735c86-26f3-47b1-97e5-875964b425f5','3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7',0),('c4735c86-26f3-47b1-97e5-875964b425f5','40328ef5-d259-49e9-84e4-fd307242015e',1),('c4735c86-26f3-47b1-97e5-875964b425f5','450e46b6-e3a9-46ab-a317-37865e43458b',0),('c4735c86-26f3-47b1-97e5-875964b425f5','4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb',1),('c4735c86-26f3-47b1-97e5-875964b425f5','7d207e59-a51b-426c-b584-82f437c908aa',1),('c4735c86-26f3-47b1-97e5-875964b425f5','8223852c-d2c5-4065-979a-dd23c3e07a97',0),('c4735c86-26f3-47b1-97e5-875964b425f5','ba6be4da-3a21-4b54-8b46-c7db7e785cd3',1),('c4735c86-26f3-47b1-97e5-875964b425f5','ee4bfcd8-17f8-4b93-9e29-1a35de9511c1',0),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','0e2682e2-349f-49c8-8e27-e949bdf8a4b1',1),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','3be0f4f1-133b-476d-a203-4c6ca855a94c',1),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7',0),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','40328ef5-d259-49e9-84e4-fd307242015e',1),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','450e46b6-e3a9-46ab-a317-37865e43458b',0),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb',1),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','7d207e59-a51b-426c-b584-82f437c908aa',1),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','8223852c-d2c5-4065-979a-dd23c3e07a97',0),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','ba6be4da-3a21-4b54-8b46-c7db7e785cd3',1),('d8819ad7-57a5-4a7f-9aaa-a8d88a7e4c99','ee4bfcd8-17f8-4b93-9e29-1a35de9511c1',0);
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
INSERT INTO `CLIENT_SCOPE_ROLE_MAPPING` VALUES ('3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7','1e3085e0-964b-471f-a0f6-4456466e9aa2');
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
INSERT INTO `COMPONENT` VALUES ('00ee6694-cea4-47fb-ba55-c4db67e72da5','rsa-enc-generated','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','rsa-enc-generated','org.keycloak.keys.KeyProvider','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL),('0a778838-440f-477e-9adb-5d72a7d005eb','Allowed Client Scopes','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','anonymous'),('15415cf4-36ab-40bd-9bc0-dd280018fa0c','Allowed Protocol Mapper Types','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','anonymous'),('222229ca-9be9-4e3d-bb5e-c04dc05ae625','Consent Required','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','anonymous'),('6d7357f4-0fda-4427-8826-1a3216131d57','Allowed Client Scopes','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','authenticated'),('8da4c0f9-c4a1-41ed-b915-7b59e8a3a9a6','Max Clients Limit','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','anonymous'),('8e821412-b627-47ab-a8b5-7b5e213863f2','Trusted Hosts','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','anonymous'),('9c41b11c-6771-4bcf-930e-41d73f572c1f','rsa-generated','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','rsa-generated','org.keycloak.keys.KeyProvider','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL),('9de6e2a7-cfc2-4786-bcc9-e86d01bf7b19',NULL,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','declarative-user-profile','org.keycloak.userprofile.UserProfileProvider','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL),('c4e0a3c0-fd7a-4444-a73c-550c5577cc07','Allowed Protocol Mapper Types','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','authenticated'),('c742eccd-5c1b-4e6e-ad36-38589f2abed1','Full Scope Disabled','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','anonymous'),('e8660e94-0183-4538-8b74-5e3ec735e792','aes-generated','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','aes-generated','org.keycloak.keys.KeyProvider','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL),('fcd16345-f4e6-4c5f-8b2b-ab46703fc549','hmac-generated-hs512','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','hmac-generated','org.keycloak.keys.KeyProvider','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL);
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
INSERT INTO `COMPONENT_CONFIG` VALUES ('003e629f-4fe8-4550-9e3e-850d3035a8a4','e8660e94-0183-4538-8b74-5e3ec735e792','kid','0787622f-6db4-47b7-bdec-2862a49781a4'),('01c43b35-fb16-45e4-ad8e-3bd6305d5535','fcd16345-f4e6-4c5f-8b2b-ab46703fc549','kid','bc114f2f-9390-44e6-901c-9ec725bb8585'),('09b3a1f6-24a4-4c95-9ff4-0093dba44764','15415cf4-36ab-40bd-9bc0-dd280018fa0c','allowed-protocol-mapper-types','saml-role-list-mapper'),('0d001a62-7307-4717-b7b5-a65b579b3465','9c41b11c-6771-4bcf-930e-41d73f572c1f','keyUse','SIG'),('118520aa-99a9-4cfe-b5d3-c2c4140d094d','c4e0a3c0-fd7a-4444-a73c-550c5577cc07','allowed-protocol-mapper-types','oidc-address-mapper'),('17e25877-4874-48ec-926a-2968f886d617','00ee6694-cea4-47fb-ba55-c4db67e72da5','keyUse','ENC'),('2490f2ab-72c7-4bd7-9ba7-e1db4e5a0859','8e821412-b627-47ab-a8b5-7b5e213863f2','client-uris-must-match','true'),('25873f19-f378-457b-9307-99489c6cf429','e8660e94-0183-4538-8b74-5e3ec735e792','priority','100'),('26513c36-e328-4960-8927-4af14274e416','00ee6694-cea4-47fb-ba55-c4db67e72da5','algorithm','RSA-OAEP'),('29ebd16c-bd6e-43b4-aa4c-52a683cdab8d','c4e0a3c0-fd7a-4444-a73c-550c5577cc07','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('2b3be0a0-44ca-4ddb-aec0-d3776b6f329e','8e821412-b627-47ab-a8b5-7b5e213863f2','host-sending-registration-request-must-match','true'),('42be9c55-5740-4614-8c16-57a22f2abfa1','00ee6694-cea4-47fb-ba55-c4db67e72da5','privateKey','MIIEpAIBAAKCAQEA64UL2thIKImiATDQ1RzpRIN09MvMBXJj7J1FO6/NfixlXr4EYlvOLmkSgYdfKwyW8msadN6Kd2fDrexNuO4vNvIHJf2mucHW7xyBbO0PsnVd9uJTGVJlbalzJLwdooOoUTq0rySksIMHzyjdnNWmfFIC8hqM98XNRzgJprPP3WMGFU4r1/0x0K+b1/jOil/0s71eBnr4cLIRSv7LOMrGUfjvSci/CPv1r55WlMtr0EQ9VzG8KUm8vsz5dL9G3b+Sj+MoCpEYnON07sqx0gofSU6ZVJ8Ost3iu3HcC099U25TMuBVxbmRadezrdR9ldXht+RfmIYQ1RlWQDvtnhJWNwIDAQABAoIBAEgPiTUIf+uHUP40RXEvS2AfKKXNxTrVaSV4aTp9683zH4EBeq3tkQQ6OeNP3Bp726OIiavAe3VVVlXcu1sd5WxWWUGSfnTPjkfS3PbLAcaEip+DWBGjWE1ZT1WqCRc0WUehQq9j8s/fB4Cm7EeUR0A6h5Qz83XMG6byymErGyqND3qCZTBBxSCC/Qs8dVUp9JVdrQZAzbJ045iqIYmGhr6RGPM2otNzRRjPe4z9DNYPHWjVzS0I626Ka2qSf/gaP/KPwob6DpVms3quK6ImoVyYddeZXDHjPPvHHUJB8CbGmcOipotdkAihTjA2WiNGC/8sWC25fj9ef25Cmqfw/GECgYEA/GPkTfjx024FbKVtQ4ru6f5Auxh2lehofCYm/Q40tAftvOTsRo/lgRFHblsM5VPQqrQpjXGqaJu1iq8V4GZ6Qj58dCz42ByZz9g7oka87Sjb3MTxtD0fYe7ttGXmOLGFx+VX15YkYTbiE/p08hvU5hyVosofFGNFtZrpc06/yR0CgYEA7uNiaiuOcMqi3KT3sjJdW8/2P4C1vfPAPJLR2npaN5r8wEE4uRjz0zGpOQ8YbnHhlBE+v2fUIE+MJbu671gKVJjmJwnPvfrvS7PtTSCKygK0LHLiq5B1pQSjSuqD8gwx+NBCjdZ4Fm7lMf0okQWrm5WvkbrsoSAcDmEsKmiA0GMCgYEArV+FJha7L6zlJwPgMcSPZ8eS+bLNSx7SH24p3C1VANJtehObRsF0Oxv+gI0lJ6dSsOB/pr0M/TzxESpCkdpzY2v/G+MEsZe8BO2Z0VhcUWF+3oGfM1vFYgW53fEdm5Y+utkNZXeq1+jWlji2+tUpg0TheWj0vpGPAjg+40mWLvUCgYBXguTij+I2X4UZ3zT+CoU4xQ4oZTYux8R8bCyEJJ44EIbWxw3IgOORUnfzdxw0GXPRkh+ybo6+52UnzYXFeDMQmpJ1apq3td1Dlj4wKuOs7SCjx9JRlzIBqZlIMHD1kpIb2+8FlrOXRDih/2OE/NbIwCT49ckJnYGpot9TCcVmkQKBgQDZdIxj33P3oAUAhqPJN1zWmvvYjqS7ZRgjpG796zplfDEzR3JMi6rpoxwGwh1/YEDFAhgd/IRqX2hIXveuLqq3pO33Rr3kATmTmHf8gbLXgLgrtkxZjFg3Fke/XMVFSEJ6w1qJxySdFqyJ1uqm2OgF/GI0Zh5c7Iz5EVHFEUAYlA=='),('4bea32ee-0944-467b-ad60-cd4be4a18baf','15415cf4-36ab-40bd-9bc0-dd280018fa0c','allowed-protocol-mapper-types','oidc-address-mapper'),('55745475-bae1-4219-9680-557d091360aa','6d7357f4-0fda-4427-8826-1a3216131d57','allow-default-scopes','true'),('5f65876f-0ad1-4f1c-b7a3-da792897f0f1','15415cf4-36ab-40bd-9bc0-dd280018fa0c','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),('5fa1476a-297f-42a8-b47a-f2d5b139c057','c4e0a3c0-fd7a-4444-a73c-550c5577cc07','allowed-protocol-mapper-types','saml-user-property-mapper'),('60dcd6ed-c7f3-47f7-af62-1a289bc6eefe','15415cf4-36ab-40bd-9bc0-dd280018fa0c','allowed-protocol-mapper-types','oidc-full-name-mapper'),('6b6921f9-11c5-455e-aef9-35c24cb1ed8e','8da4c0f9-c4a1-41ed-b915-7b59e8a3a9a6','max-clients','200'),('6e915959-6515-4f2f-8a0c-04dd40e83515','15415cf4-36ab-40bd-9bc0-dd280018fa0c','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('77d4f47d-5f29-4dcd-847e-b673708426bc','c4e0a3c0-fd7a-4444-a73c-550c5577cc07','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('795f8528-644e-4187-8415-c19d91167f3d','fcd16345-f4e6-4c5f-8b2b-ab46703fc549','priority','100'),('a306532e-2c63-4548-b693-496c2a1ddc8e','c4e0a3c0-fd7a-4444-a73c-550c5577cc07','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('a3ac03b8-fcee-44a8-b42c-760b97ecfb9a','15415cf4-36ab-40bd-9bc0-dd280018fa0c','allowed-protocol-mapper-types','saml-user-property-mapper'),('ae9c814d-80b7-48c2-9481-649b8386cfe4','c4e0a3c0-fd7a-4444-a73c-550c5577cc07','allowed-protocol-mapper-types','saml-role-list-mapper'),('aee4fe45-6042-4621-9529-f8aa825aafb6','e8660e94-0183-4538-8b74-5e3ec735e792','secret','GEmbLxxmSAqrJl8ySdQJww'),('b30a2b20-ceb0-4b95-81a4-393d02f5ec12','15415cf4-36ab-40bd-9bc0-dd280018fa0c','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('be9281cf-a29a-4e61-b798-7d5a6bbbb599','15415cf4-36ab-40bd-9bc0-dd280018fa0c','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('c315ecad-f193-449c-b950-382cdd6f5681','0a778838-440f-477e-9adb-5d72a7d005eb','allow-default-scopes','true'),('c36b7e70-0746-444b-9c87-281dc14ef947','c4e0a3c0-fd7a-4444-a73c-550c5577cc07','allowed-protocol-mapper-types','oidc-full-name-mapper'),('ce1fb70e-8012-49d6-b687-aecc1a7133d9','9c41b11c-6771-4bcf-930e-41d73f572c1f','priority','100'),('cf185d08-999f-42e6-84d1-73a1931b8d54','9c41b11c-6771-4bcf-930e-41d73f572c1f','privateKey','MIIEpAIBAAKCAQEArnkEvcikDfznRUqpZ9RirtMQC8tm3qfLmn+cl4uH9349ENSvKuyVQgWxxMdQ6nFA4Jzk70n2D5CaJ/LBBvKZcXymOfO5Kks2egv7mWA9Lvy1ZahsWb8Xhp8aMuwYyWGveYmDla6x37ERHmHpH0pZqZDzZsbT4H9UjLMFkp/Bm2ptFOR/5ANJYYKvRNUqOGXM1Jvv77OC67U8sU/JMLaF6DK1YcE74QRO/c0fkiczR/IheDZyj+1L946IHHRxsOcdTKfzoeIBY/eQ1SjHFkzR2nhYnRSPj+G8l7XCygl9728IiezZ6E1Ib04xjWx0RW6Dm7LLc44cui9t2IT7XscZfwIDAQABAoIBAETNTGVa3fb2KG1Wx/897bxrVwSPrX1YRh4i/Kl2SKP8kDA27uzKZwGmJTgoMWyCRMdOl6kVTYdNyry+KgiHWqM6OILZ7ccT6eOvHgSZwwboeNAh3rh1dt2LmFVEbXHcp8oRxGYegd5ogQuuKLRCKaGIm7OH7L22+KyTXDs57KtQYgEJMyn5X58zhjONTPqKrR8YQNLdkmCNuO+wwjPXrcD0IDa1Ppyop3wGmJYRhzNozjh7/zMhjUE8g9yQmsuLuGYE8sPkxQshL6jANyjZVJrU6BXeIfjLewoxEBnGyvACG72xxvBMgZzTzyAXDkJEKIUx92fCQnok1VdXOeeOgoECgYEA2FX1ylav3UOSoMaa0jYnwvp4j/fWctA1PkDhKOOT3ikJ2kXPd+BNd7QkCbnGKRGLyGcMmI/q/QTJpQ6Hgt/1mDWp2kwzkbpXZHcwSSZoPksiP+/4a28yEGHKP2I+g5DpvNCWizT7tG5xPFCgKhBywWl/ulSNouMvGC35cNxRhfECgYEAznYnckgPiI9ijSKgP0k1mi3EcMbd19KYB6g+RKYbyOeEIlyX9+OjgPvILsz8i4fS23207dwGRE1J42Z6EvNFZqSCoMFrTn/rvsChriWdrXioSKvHyWczGgb3artyVfLG89fzPsqVHYTzL8K9VDfkPCPpKk3HhDeHNtaZec0QZm8CgYAH3A+i+0VGZ6cTGkQTsQ3+wnTQ3jM3VqMokNjdUG9V2e3WtUSVWVvXJn9Mrygo489NR5kojcn+yUa+LWn08kgM8J4sJSqWd8unBcGGVtPgt4AWDJTc6lxKRhM//ETDKOelCXr+sb0XUA/jHhbDkHdq2XdfgKTorxJN8ZWnaQm5MQKBgQCrOOPn7Akt2LQDljbNpVpV3iTu3o42oclBeG8DobqjOBWmJaJGi7waiTTwU0ISOXdOXodBSFrOJEbl1yPgOW5R/Jb02NO0S3RoQvsTINEOf2UYt5W92t9Pc32XP5NH4krLCUoKxhk6XPsNnfRENwIKOkHxuoV/ikmR2hF4KO+z8wKBgQCuKfiUP/vj+728JgR1GJ9xvt5rBFFmHYrr45/Tt5CrI/mcDu89xSzUWXfz0heCwREv7Dfn90RC1sJvh8pALWfuzzugz33ZdGO243cFSUZdz7Aa7lXpbPSI5yPZfHVGeM+GPb+jpThCKC1V0Lb2HFsWbwnaSS/+6vZMbZeApGdlKg=='),('ec8ef26f-0a8c-4120-8a96-dd8a31aa5e96','00ee6694-cea4-47fb-ba55-c4db67e72da5','priority','100'),('f055a2c3-ad87-4f0d-8480-607f4b4c7423','00ee6694-cea4-47fb-ba55-c4db67e72da5','certificate','MIICmzCCAYMCBgGh9K43GDANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTYzODQwWhcNMzYxMTE5MTY0MDIwWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDrhQva2EgoiaIBMNDVHOlEg3T0y8wFcmPsnUU7r81+LGVevgRiW84uaRKBh18rDJbyaxp03op3Z8Ot7E247i828gcl/aa5wdbvHIFs7Q+ydV324lMZUmVtqXMkvB2ig6hROrSvJKSwgwfPKN2c1aZ8UgLyGoz3xc1HOAmms8/dYwYVTivX/THQr5vX+M6KX/SzvV4GevhwshFK/ss4ysZR+O9JyL8I+/WvnlaUy2vQRD1XMbwpSby+zPl0v0bdv5KP4ygKkRic43TuyrHSCh9JTplUnw6y3eK7cdwLT31TblMy4FXFuZFp17Ot1H2V1eG35F+YhhDVGVZAO+2eElY3AgMBAAEwDQYJKoZIhvcNAQELBQADggEBAN15wpbSlvjyW7r/agfrAllmLojlBXwAwbBGLlnvp8bMX+2kDisNzCeL0Sjl+kojBDCXdbIHkPL2GKQ2Xr8qvGJy0EZhdzBxIQdMe2tnwhSagGAglO+O0dpjXlzB6V0RIwQMOem4Jzup+xmkh7jZg+h9+C4cQCsDzG+B/rTaAFmXXJIA+HFN/3XjMsrJYI9wqxZNs19W4Jzr3o+nBVrwwe0/qB3oJOWc1tFo0+jeUeZ0t0WvGeLjjrESDE2aDerl0L8iGAAvaAa2HoITovtFNZobdSPQtsMqSx68DAcCqr1S747qHgI/eMgZhoYBXqjUsYmJ4QIvy+YIBcc36IS6+fc='),('f0a80479-2eb7-482d-818e-b13c4dbb5d6a','9de6e2a7-cfc2-4786-bcc9-e86d01bf7b19','kc.user.profile.config','{\"attributes\":[{\"name\":\"username\",\"displayName\":\"${username}\",\"validations\":{\"length\":{\"min\":3,\"max\":255},\"username-prohibited-characters\":{},\"up-username-not-idn-homograph\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"email\",\"displayName\":\"${email}\",\"validations\":{\"email\":{},\"length\":{\"max\":255}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"firstName\",\"displayName\":\"${firstName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"lastName\",\"displayName\":\"${lastName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false}],\"groups\":[{\"name\":\"user-metadata\",\"displayHeader\":\"User metadata\",\"displayDescription\":\"Attributes, which refer to user metadata\"}]}'),('f3aae0c6-0ba8-435c-8ba1-b20895c296af','9c41b11c-6771-4bcf-930e-41d73f572c1f','certificate','MIICmzCCAYMCBgGh9K42bTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTYzODQwWhcNMzYxMTE5MTY0MDIwWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCueQS9yKQN/OdFSqln1GKu0xALy2bep8uaf5yXi4f3fj0Q1K8q7JVCBbHEx1DqcUDgnOTvSfYPkJon8sEG8plxfKY587kqSzZ6C/uZYD0u/LVlqGxZvxeGnxoy7BjJYa95iYOVrrHfsREeYekfSlmpkPNmxtPgf1SMswWSn8Gbam0U5H/kA0lhgq9E1So4ZczUm+/vs4LrtTyxT8kwtoXoMrVhwTvhBE79zR+SJzNH8iF4NnKP7Uv3jogcdHGw5x1Mp/Oh4gFj95DVKMcWTNHaeFidFI+P4byXtcLKCX3vbwiJ7NnoTUhvTjGNbHRFboObsstzjhy6L23YhPtexxl/AgMBAAEwDQYJKoZIhvcNAQELBQADggEBAJdQIV+4lW+XUrZPjzMuuEJ850fybRfk6Evxo3j6rOKPFlCqoox+JE2jfNERd5ADTdu/SyPsNFM1krdNqs7hFvg76Gk3DGCL5ojcTfygRLP/9TzSyQFMLLjPWeLLPL30V6SJb76ir3MWzK9UxK3ad759arQBh5Hzi0tE77ClQNDh7ju5oeyB5/WskhtM93/7nfo9ue3H2nmacqHlnRonblJRxoc2xmQCvzifysDpuDlhesS9mHsJV67evWi81ax10ctk7nVeVcut+WV/2xTLHHg4u0S/I0J/F5A+4BLJRGyKi6Ig0vVrvReYgW2BObs8rWpQ+TnkimBmqof68Wjc2xo='),('fcc37824-0074-421e-b437-fd48c3432d74','fcd16345-f4e6-4c5f-8b2b-ab46703fc549','secret','4Rk4VtjB_FtGmsP0fB9obbt-u6-4PUs5BOEkucX1zu1e9pAL0eZfFBEbO_cM-hGvBKLiw0ZPXfv0O2XSuQJFZ6ukExh9e_hBmqRcCVYJluE7FWqJCtYxK9iX6WQD4eulQ9htfCFfe1h4YZnx5Daf9MhJyq2g87de9F-SRIYrnxM'),('fdb7d5b4-66dc-4e94-aed8-8b0d7d7bf135','c4e0a3c0-fd7a-4444-a73c-550c5577cc07','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),('ffe5e57a-daec-4317-a33d-ff121e3bb86e','fcd16345-f4e6-4c5f-8b2b-ab46703fc549','algorithm','HS512');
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
INSERT INTO `COMPOSITE_ROLE` VALUES ('0659dc0e-b369-4b8e-9c19-46f4208a822c','39fdaf75-4bc7-432b-8169-4fb1f7fa62e1'),('0659dc0e-b369-4b8e-9c19-46f4208a822c','57c2d5aa-48c0-4620-893c-358e0b57403e'),('15a32a72-54c8-49e3-a9c9-0ad9325a236a','1e3085e0-964b-471f-a0f6-4456466e9aa2'),('15a32a72-54c8-49e3-a9c9-0ad9325a236a','4118dbb4-8581-4991-bc43-b1254eb08f38'),('15a32a72-54c8-49e3-a9c9-0ad9325a236a','815fc566-c453-45a6-9a2f-0d6c12f38114'),('15a32a72-54c8-49e3-a9c9-0ad9325a236a','e50fc9fa-9da2-4ffd-a628-a00586e144db'),('23888bef-4f1f-46f1-a908-893cfe01c354','0659dc0e-b369-4b8e-9c19-46f4208a822c'),('23888bef-4f1f-46f1-a908-893cfe01c354','17af5d81-8ee1-4c96-86af-17d86f1613ae'),('23888bef-4f1f-46f1-a908-893cfe01c354','1cfe5704-470d-4109-a127-0af236bef34b'),('23888bef-4f1f-46f1-a908-893cfe01c354','20b4aacb-d02d-4e84-90fd-dc5327b3044a'),('23888bef-4f1f-46f1-a908-893cfe01c354','228d9289-6bfa-4148-a21a-41cd532d8687'),('23888bef-4f1f-46f1-a908-893cfe01c354','2629cca9-e7f7-4c96-8a5e-484326aef05a'),('23888bef-4f1f-46f1-a908-893cfe01c354','29e5f579-d58c-419c-b6d1-198cd9c6485e'),('23888bef-4f1f-46f1-a908-893cfe01c354','39fdaf75-4bc7-432b-8169-4fb1f7fa62e1'),('23888bef-4f1f-46f1-a908-893cfe01c354','454353f4-8e2c-4170-8777-7391f2e1bcbe'),('23888bef-4f1f-46f1-a908-893cfe01c354','57c2d5aa-48c0-4620-893c-358e0b57403e'),('23888bef-4f1f-46f1-a908-893cfe01c354','6bc9b238-c744-4dbc-9ac3-f34ebacea33c'),('23888bef-4f1f-46f1-a908-893cfe01c354','7b48a79e-ad1a-4f1a-9840-62f0cb56cad1'),('23888bef-4f1f-46f1-a908-893cfe01c354','862b3dee-ac25-4074-bd4c-458a95ee4779'),('23888bef-4f1f-46f1-a908-893cfe01c354','ae9d51e3-048a-4fff-91de-afe35e3a9d3c'),('23888bef-4f1f-46f1-a908-893cfe01c354','bf5e2b92-d2b5-40b8-a206-e84cfa4082bb'),('23888bef-4f1f-46f1-a908-893cfe01c354','c9839e0e-6e9c-40e7-a971-74e6e47d6a92'),('23888bef-4f1f-46f1-a908-893cfe01c354','d57726de-c709-413d-a783-c2002d4ae76f'),('23888bef-4f1f-46f1-a908-893cfe01c354','e78b9362-8195-4b5d-a308-a557515bd132'),('23888bef-4f1f-46f1-a908-893cfe01c354','f69670a4-538c-4109-b935-f6a350ae7cb2'),('3376623a-73ff-4876-bcc3-42dec776264f','6bf5e0f8-0764-4ed4-b579-7753f9660fb1'),('4118dbb4-8581-4991-bc43-b1254eb08f38','12b4c13a-4364-400b-8a63-a8eb00d0f971'),('454353f4-8e2c-4170-8777-7391f2e1bcbe','2629cca9-e7f7-4c96-8a5e-484326aef05a');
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
INSERT INTO `DATABASECHANGELOG` VALUES ('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-19 16:40:01',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-19 16:40:01',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-19 16:40:02',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-19 16:40:02',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-19 16:40:03',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-19 16:40:03',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-19 16:40:04',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-19 16:40:04',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-19 16:40:04',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-19 16:40:04',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-19 16:40:05',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-19 16:40:05',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-19 16:40:05',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 16:40:05',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 16:40:05',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 16:40:05',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 16:40:05',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-19 16:40:06',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 16:40:06',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 16:40:06',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 16:40:06',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 16:40:06',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-19 16:40:06',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-19 16:40:07',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-19 16:40:07',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106399337'),('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-19 16:40:07',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-19 16:40:07',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-19 16:40:07',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-19 16:40:08',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-19 16:40:08',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-19 16:40:08',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-19 16:40:08',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:40:08',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:40:08',34,'MARK_RAN','9:3a32bace77c84d7678d035a7f5a8084e','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:40:09',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:40:09',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:40:09',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5106399337'),('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-19 16:40:09',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-19 16:40:09',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 16:40:09',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 16:40:09',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 16:40:09',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 16:40:10',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-19 16:40:10',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:40:10',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:40:10',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:40:10',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:40:11',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:40:11',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 16:40:12',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 16:40:12',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-19 16:40:12',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 16:40:12',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106399337'),('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 16:40:12',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 16:40:12',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 16:40:12',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 16:40:12',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 16:40:14',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-19 16:40:14',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-19 16:40:14',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 16:40:14',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 16:40:14',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-19 16:40:14',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-19 16:40:14',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 16:40:14',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 16:40:15',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 16:40:15',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 16:40:15',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 16:40:15',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-19 16:40:15',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106399337'),('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-19 16:40:15',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.25.1',NULL,NULL,'5106399337'),('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:40:15',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106399337'),('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:40:15',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106399337'),('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:40:15',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106399337'),('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:40:16',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:40:16',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.25.1',NULL,NULL,'5106399337'),('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 16:40:16',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5106399337'),('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 16:40:16',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 16:40:16',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 16:40:16',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:40:16',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5106399337'),('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:40:16',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5106399337'),('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:40:16',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5106399337'),('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:40:16',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5106399337'),('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:40:16',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106399337'),('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-19 16:40:16',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.25.1',NULL,NULL,'5106399337'),('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 16:40:16',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 16:40:16',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.25.1',NULL,NULL,'5106399337'),('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:40:16',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:40:16',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:40:16',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106399337'),('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:40:16',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:40:16',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.25.1',NULL,NULL,'5106399337'),('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:40:17',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.25.1',NULL,NULL,'5106399337'),('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:40:17',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:40:17',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5106399337'),('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:40:17',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106399337'),('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:40:17',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:40:17',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:40:17',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:40:17',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:40:17',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5106399337'),('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:40:17',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-19 16:40:17',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-19 16:40:17',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106399337'),('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-19 16:40:17',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106399337'),('18.0.15-30992-index-consent','keycloak','META-INF/jpa-changelog-18.0.15.xml','2026-11-19 16:40:17',107,'EXECUTED','9:80071ede7a05604b1f4906f3bf3b00f0','createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE','',NULL,'4.25.1',NULL,NULL,'5106399337'),('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-19 16:40:17',108,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 16:40:17',109,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5106399337'),('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 16:40:17',110,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5106399337'),('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 16:40:17',111,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-19 16:40:17',112,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 16:40:17',113,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.25.1',NULL,NULL,'5106399337'),('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 16:40:17',114,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 16:40:17',115,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 16:40:17',116,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 16:40:17',117,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.25.1',NULL,NULL,'5106399337'),('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 16:40:17',118,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106399337'),('24.0.0-9758','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 16:40:18',119,'EXECUTED','9:502c557a5189f600f0f445a9b49ebbce','addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('24.0.0-9758-2','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 16:40:18',120,'EXECUTED','9:bf0fdee10afdf597a987adbf291db7b2','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('24.0.0-26618-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 16:40:18',121,'EXECUTED','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('24.0.0-26618-reindex','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 16:40:18',122,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('24.0.2-27228','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 16:40:18',123,'EXECUTED','9:eaee11f6b8aa25d2cc6a84fb86fc6238','customChange','',NULL,'4.25.1',NULL,NULL,'5106399337'),('24.0.2-27967-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 16:40:18',124,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('24.0.2-27967-reindex','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 16:40:18',125,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106399337'),('25.0.0-28265-tables','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:40:18',126,'EXECUTED','9:deda2df035df23388af95bbd36c17cef','addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.25.1',NULL,NULL,'5106399337'),('25.0.0-28265-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:40:18',127,'EXECUTED','9:3e96709818458ae49f3c679ae58d263a','createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106399337'),('25.0.0-28265-index-cleanup','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:40:18',128,'EXECUTED','9:8c0cfa341a0474385b324f5c4b2dfcc1','dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION; dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION; dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION; dropIndex ...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('25.0.0-28265-index-2-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:40:18',129,'EXECUTED','9:b7ef76036d3126bb83c2423bf4d449d6','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106399337'),('25.0.0-28265-index-2-not-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:40:18',130,'MARK_RAN','9:23396cf51ab8bc1ae6f0cac7f9f6fcf7','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106399337'),('25.0.0-org','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:40:18',131,'EXECUTED','9:5c859965c2c9b9c72136c360649af157','createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN','',NULL,'4.25.1',NULL,NULL,'5106399337'),('unique-consentuser','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:40:18',132,'MARK_RAN','9:5857626a2ea8767e9a6c66bf3a2cb32f','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('unique-consentuser-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:40:18',133,'EXECUTED','9:b79478aad5adaa1bc428e31563f55e8e','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.25.1',NULL,NULL,'5106399337'),('25.0.0-28861-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:40:18',134,'EXECUTED','9:b9acb58ac958d9ada0fe12a5d4794ab1','createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET','',NULL,'4.25.1',NULL,NULL,'5106399337');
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
INSERT INTO `DEFAULT_CLIENT_SCOPE` VALUES ('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','0e2682e2-349f-49c8-8e27-e949bdf8a4b1',1),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','3be0f4f1-133b-476d-a203-4c6ca855a94c',1),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','3c0dbc4f-ef39-4ced-9ef8-4fbbe59fddb7',0),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','40328ef5-d259-49e9-84e4-fd307242015e',1),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','450e46b6-e3a9-46ab-a317-37865e43458b',0),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb',1),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','7d207e59-a51b-426c-b584-82f437c908aa',1),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','8223852c-d2c5-4065-979a-dd23c3e07a97',0),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','971a1591-11ad-486f-b9fb-5403c05a1629',1),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','ba6be4da-3a21-4b54-8b46-c7db7e785cd3',1),('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','ee4bfcd8-17f8-4b93-9e29-1a35de9511c1',0);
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
INSERT INTO `KEYCLOAK_ROLE` VALUES ('0659dc0e-b369-4b8e-9c19-46f4208a822c','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_view-users}','view-users','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('12b4c13a-4364-400b-8a63-a8eb00d0f971','59614e16-d697-41e4-9a3d-245467c7b763',1,'${role_manage-account-links}','manage-account-links','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','59614e16-d697-41e4-9a3d-245467c7b763',NULL),('15a32a72-54c8-49e3-a9c9-0ad9325a236a','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',0,'${role_default-roles}','default-roles-master','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL,NULL),('17af5d81-8ee1-4c96-86af-17d86f1613ae','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',0,'${role_create-realm}','create-realm','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL,NULL),('1cfe5704-470d-4109-a127-0af236bef34b','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_view-authorization}','view-authorization','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('1e3085e0-964b-471f-a0f6-4456466e9aa2','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',0,'${role_offline-access}','offline_access','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL,NULL),('20b4aacb-d02d-4e84-90fd-dc5327b3044a','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_manage-events}','manage-events','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('228d9289-6bfa-4148-a21a-41cd532d8687','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_manage-users}','manage-users','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('23888bef-4f1f-46f1-a908-893cfe01c354','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',0,'${role_admin}','admin','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL,NULL),('2629cca9-e7f7-4c96-8a5e-484326aef05a','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_query-clients}','query-clients','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('29e5f579-d58c-419c-b6d1-198cd9c6485e','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_manage-authorization}','manage-authorization','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('2ee54b6c-5fdf-42ae-8db6-a66bbd3021ec','59614e16-d697-41e4-9a3d-245467c7b763',1,'${role_delete-account}','delete-account','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','59614e16-d697-41e4-9a3d-245467c7b763',NULL),('3376623a-73ff-4876-bcc3-42dec776264f','59614e16-d697-41e4-9a3d-245467c7b763',1,'${role_manage-consent}','manage-consent','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','59614e16-d697-41e4-9a3d-245467c7b763',NULL),('3398a658-12b5-4c57-9457-a0c903f1be3a','c4735c86-26f3-47b1-97e5-875964b425f5',1,'${role_read-token}','read-token','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','c4735c86-26f3-47b1-97e5-875964b425f5',NULL),('39fdaf75-4bc7-432b-8169-4fb1f7fa62e1','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_query-users}','query-users','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('4118dbb4-8581-4991-bc43-b1254eb08f38','59614e16-d697-41e4-9a3d-245467c7b763',1,'${role_manage-account}','manage-account','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','59614e16-d697-41e4-9a3d-245467c7b763',NULL),('454353f4-8e2c-4170-8777-7391f2e1bcbe','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_view-clients}','view-clients','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('57c2d5aa-48c0-4620-893c-358e0b57403e','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_query-groups}','query-groups','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('6bc9b238-c744-4dbc-9ac3-f34ebacea33c','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_impersonation}','impersonation','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('6bf5e0f8-0764-4ed4-b579-7753f9660fb1','59614e16-d697-41e4-9a3d-245467c7b763',1,'${role_view-consent}','view-consent','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','59614e16-d697-41e4-9a3d-245467c7b763',NULL),('7b48a79e-ad1a-4f1a-9840-62f0cb56cad1','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_query-realms}','query-realms','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('815fc566-c453-45a6-9a2f-0d6c12f38114','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',0,'${role_uma_authorization}','uma_authorization','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',NULL,NULL),('82fa347a-c337-4d23-9d3a-7b7e9189e10b','59614e16-d697-41e4-9a3d-245467c7b763',1,'${role_view-groups}','view-groups','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','59614e16-d697-41e4-9a3d-245467c7b763',NULL),('862b3dee-ac25-4074-bd4c-458a95ee4779','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_view-events}','view-events','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('ae9d51e3-048a-4fff-91de-afe35e3a9d3c','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_create-client}','create-client','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('bf5e2b92-d2b5-40b8-a206-e84cfa4082bb','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_manage-realm}','manage-realm','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('c9839e0e-6e9c-40e7-a971-74e6e47d6a92','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_view-realm}','view-realm','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('d57726de-c709-413d-a783-c2002d4ae76f','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_manage-clients}','manage-clients','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('e50fc9fa-9da2-4ffd-a628-a00586e144db','59614e16-d697-41e4-9a3d-245467c7b763',1,'${role_view-profile}','view-profile','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','59614e16-d697-41e4-9a3d-245467c7b763',NULL),('e6b40814-cf45-43a1-8b31-5b8e95f4a567','59614e16-d697-41e4-9a3d-245467c7b763',1,'${role_view-applications}','view-applications','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','59614e16-d697-41e4-9a3d-245467c7b763',NULL),('e78b9362-8195-4b5d-a308-a557515bd132','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_view-identity-providers}','view-identity-providers','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL),('f69670a4-538c-4109-b935-f6a350ae7cb2','147e9217-2170-4cc7-85e3-712cc9cb3e3e',1,'${role_manage-identity-providers}','manage-identity-providers','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','147e9217-2170-4cc7-85e3-712cc9cb3e3e',NULL);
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
INSERT INTO `MIGRATION_MODEL` VALUES ('u8moh','25.0.6',1795106418);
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
  PRIMARY KEY (`USER_SESSION_ID`,`CLIENT_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`OFFLINE_FLAG`),
  KEY `IDX_US_SESS_ID_ON_CL_SESS` (`USER_SESSION_ID`)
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
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_ORG_NAME` (`REALM_ID`,`NAME`),
  UNIQUE KEY `UK_ORG_GROUP` (`GROUP_ID`)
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
  PRIMARY KEY (`ID`,`NAME`)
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
INSERT INTO `PROTOCOL_MAPPER` VALUES ('0ab02e88-ba5a-49f7-8c53-20a0b8e9872b','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('146efc70-8fee-4851-8bd3-679407c47568','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('1f63d812-85dc-4be5-a1d5-95f8e328fb45','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('214b834e-9c74-4e66-8336-fd738d56224c','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('2363a118-fc57-42e1-9bef-f1346a22785b','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('34ef9b71-a8cb-41e1-87eb-e9161cab29cd','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'450e46b6-e3a9-46ab-a317-37865e43458b'),('4419aed1-4da0-45a3-98c1-d0ba9258c027','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'ba6be4da-3a21-4b54-8b46-c7db7e785cd3'),('4cdbf25d-7a4e-4683-acf7-f7f43f735b81','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('4dd916b2-c190-4a45-8132-3af9464eea92','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'40328ef5-d259-49e9-84e4-fd307242015e'),('5a5fdb9b-79ee-430e-8ab6-7a1d75e5688c','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('67521359-a396-4b5d-aaae-916539aacf33','full name','openid-connect','oidc-full-name-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('72727dd1-8a7e-4ca0-902b-8e5bdbc0f264','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'ba6be4da-3a21-4b54-8b46-c7db7e785cd3'),('8199dbe5-183e-4600-9bde-99ee746b6280','audience resolve','openid-connect','oidc-audience-resolve-mapper','74dbdfc3-5945-4ece-924b-58a74313dd6e',NULL),('8b6a11c5-816f-495a-8061-40b03756aafa','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'ba6be4da-3a21-4b54-8b46-c7db7e785cd3'),('908fcd5d-c782-4233-aa90-dadd7e4ba5f2','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'ee4bfcd8-17f8-4b93-9e29-1a35de9511c1'),('938de6e2-eb7d-410f-968a-e17b1c46c1ba','role list','saml','saml-role-list-mapper',NULL,'971a1591-11ad-486f-b9fb-5403c05a1629'),('95fb7a7f-6da0-4592-b286-e039254cafc8','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ee4bfcd8-17f8-4b93-9e29-1a35de9511c1'),('98f39c3e-181d-4cf3-9135-cddd8c2d58a1','acr loa level','openid-connect','oidc-acr-mapper',NULL,'0e2682e2-349f-49c8-8e27-e949bdf8a4b1'),('a7f589a9-aad1-4dac-af2c-a22d559b1313','locale','openid-connect','oidc-usermodel-attribute-mapper','2c6c32ad-d288-4d65-a7ef-000ee50356f7',NULL),('a83d4b0c-3e10-4f84-9cca-23f8e7573874','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('b0b5c445-e45b-4a4a-9c27-c5745c064fe0','auth_time','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'3be0f4f1-133b-476d-a203-4c6ca855a94c'),('b0ffce7c-29ca-4afa-a15a-1ddbb31c91d5','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','address','openid-connect','oidc-address-mapper',NULL,'8223852c-d2c5-4065-979a-dd23c3e07a97'),('bd99ea20-1bc7-4a2f-aa8d-7a1d17aac8e3','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'450e46b6-e3a9-46ab-a317-37865e43458b'),('dd2715b2-7b52-42fc-b169-64b65d5e8fff','sub','openid-connect','oidc-sub-mapper',NULL,'3be0f4f1-133b-476d-a203-4c6ca855a94c'),('de3f1a96-027c-4841-8637-1892bc4d3727','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('e59894e7-40a8-4e44-a8d7-7dbb60f481e6','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('f55a4501-9059-467a-b786-f0dc850bfd32','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'7d207e59-a51b-426c-b584-82f437c908aa'),('f5b3c3d9-5f0b-4907-9a72-24c4d4e63ab7','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb'),('fa9ca85c-f5c1-4bd7-b29c-63f7ab57fd08','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'7d207e59-a51b-426c-b584-82f437c908aa'),('fe3ef515-05d5-43d6-9ba3-19250b224a43','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4fa3b82f-c72a-42c1-b2f9-c08b2abf1afb');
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
INSERT INTO `PROTOCOL_MAPPER_CONFIG` VALUES ('0ab02e88-ba5a-49f7-8c53-20a0b8e9872b','true','access.token.claim'),('0ab02e88-ba5a-49f7-8c53-20a0b8e9872b','gender','claim.name'),('0ab02e88-ba5a-49f7-8c53-20a0b8e9872b','true','id.token.claim'),('0ab02e88-ba5a-49f7-8c53-20a0b8e9872b','true','introspection.token.claim'),('0ab02e88-ba5a-49f7-8c53-20a0b8e9872b','String','jsonType.label'),('0ab02e88-ba5a-49f7-8c53-20a0b8e9872b','gender','user.attribute'),('0ab02e88-ba5a-49f7-8c53-20a0b8e9872b','true','userinfo.token.claim'),('146efc70-8fee-4851-8bd3-679407c47568','true','access.token.claim'),('146efc70-8fee-4851-8bd3-679407c47568','picture','claim.name'),('146efc70-8fee-4851-8bd3-679407c47568','true','id.token.claim'),('146efc70-8fee-4851-8bd3-679407c47568','true','introspection.token.claim'),('146efc70-8fee-4851-8bd3-679407c47568','String','jsonType.label'),('146efc70-8fee-4851-8bd3-679407c47568','picture','user.attribute'),('146efc70-8fee-4851-8bd3-679407c47568','true','userinfo.token.claim'),('1f63d812-85dc-4be5-a1d5-95f8e328fb45','true','access.token.claim'),('1f63d812-85dc-4be5-a1d5-95f8e328fb45','family_name','claim.name'),('1f63d812-85dc-4be5-a1d5-95f8e328fb45','true','id.token.claim'),('1f63d812-85dc-4be5-a1d5-95f8e328fb45','true','introspection.token.claim'),('1f63d812-85dc-4be5-a1d5-95f8e328fb45','String','jsonType.label'),('1f63d812-85dc-4be5-a1d5-95f8e328fb45','lastName','user.attribute'),('1f63d812-85dc-4be5-a1d5-95f8e328fb45','true','userinfo.token.claim'),('214b834e-9c74-4e66-8336-fd738d56224c','true','access.token.claim'),('214b834e-9c74-4e66-8336-fd738d56224c','preferred_username','claim.name'),('214b834e-9c74-4e66-8336-fd738d56224c','true','id.token.claim'),('214b834e-9c74-4e66-8336-fd738d56224c','true','introspection.token.claim'),('214b834e-9c74-4e66-8336-fd738d56224c','String','jsonType.label'),('214b834e-9c74-4e66-8336-fd738d56224c','username','user.attribute'),('214b834e-9c74-4e66-8336-fd738d56224c','true','userinfo.token.claim'),('2363a118-fc57-42e1-9bef-f1346a22785b','true','access.token.claim'),('2363a118-fc57-42e1-9bef-f1346a22785b','given_name','claim.name'),('2363a118-fc57-42e1-9bef-f1346a22785b','true','id.token.claim'),('2363a118-fc57-42e1-9bef-f1346a22785b','true','introspection.token.claim'),('2363a118-fc57-42e1-9bef-f1346a22785b','String','jsonType.label'),('2363a118-fc57-42e1-9bef-f1346a22785b','firstName','user.attribute'),('2363a118-fc57-42e1-9bef-f1346a22785b','true','userinfo.token.claim'),('34ef9b71-a8cb-41e1-87eb-e9161cab29cd','true','access.token.claim'),('34ef9b71-a8cb-41e1-87eb-e9161cab29cd','phone_number_verified','claim.name'),('34ef9b71-a8cb-41e1-87eb-e9161cab29cd','true','id.token.claim'),('34ef9b71-a8cb-41e1-87eb-e9161cab29cd','true','introspection.token.claim'),('34ef9b71-a8cb-41e1-87eb-e9161cab29cd','boolean','jsonType.label'),('34ef9b71-a8cb-41e1-87eb-e9161cab29cd','phoneNumberVerified','user.attribute'),('34ef9b71-a8cb-41e1-87eb-e9161cab29cd','true','userinfo.token.claim'),('4419aed1-4da0-45a3-98c1-d0ba9258c027','true','access.token.claim'),('4419aed1-4da0-45a3-98c1-d0ba9258c027','resource_access.${client_id}.roles','claim.name'),('4419aed1-4da0-45a3-98c1-d0ba9258c027','true','introspection.token.claim'),('4419aed1-4da0-45a3-98c1-d0ba9258c027','String','jsonType.label'),('4419aed1-4da0-45a3-98c1-d0ba9258c027','true','multivalued'),('4419aed1-4da0-45a3-98c1-d0ba9258c027','foo','user.attribute'),('4cdbf25d-7a4e-4683-acf7-f7f43f735b81','true','access.token.claim'),('4cdbf25d-7a4e-4683-acf7-f7f43f735b81','zoneinfo','claim.name'),('4cdbf25d-7a4e-4683-acf7-f7f43f735b81','true','id.token.claim'),('4cdbf25d-7a4e-4683-acf7-f7f43f735b81','true','introspection.token.claim'),('4cdbf25d-7a4e-4683-acf7-f7f43f735b81','String','jsonType.label'),('4cdbf25d-7a4e-4683-acf7-f7f43f735b81','zoneinfo','user.attribute'),('4cdbf25d-7a4e-4683-acf7-f7f43f735b81','true','userinfo.token.claim'),('4dd916b2-c190-4a45-8132-3af9464eea92','true','access.token.claim'),('4dd916b2-c190-4a45-8132-3af9464eea92','true','introspection.token.claim'),('5a5fdb9b-79ee-430e-8ab6-7a1d75e5688c','true','access.token.claim'),('5a5fdb9b-79ee-430e-8ab6-7a1d75e5688c','profile','claim.name'),('5a5fdb9b-79ee-430e-8ab6-7a1d75e5688c','true','id.token.claim'),('5a5fdb9b-79ee-430e-8ab6-7a1d75e5688c','true','introspection.token.claim'),('5a5fdb9b-79ee-430e-8ab6-7a1d75e5688c','String','jsonType.label'),('5a5fdb9b-79ee-430e-8ab6-7a1d75e5688c','profile','user.attribute'),('5a5fdb9b-79ee-430e-8ab6-7a1d75e5688c','true','userinfo.token.claim'),('67521359-a396-4b5d-aaae-916539aacf33','true','access.token.claim'),('67521359-a396-4b5d-aaae-916539aacf33','true','id.token.claim'),('67521359-a396-4b5d-aaae-916539aacf33','true','introspection.token.claim'),('67521359-a396-4b5d-aaae-916539aacf33','true','userinfo.token.claim'),('72727dd1-8a7e-4ca0-902b-8e5bdbc0f264','true','access.token.claim'),('72727dd1-8a7e-4ca0-902b-8e5bdbc0f264','true','introspection.token.claim'),('8b6a11c5-816f-495a-8061-40b03756aafa','true','access.token.claim'),('8b6a11c5-816f-495a-8061-40b03756aafa','realm_access.roles','claim.name'),('8b6a11c5-816f-495a-8061-40b03756aafa','true','introspection.token.claim'),('8b6a11c5-816f-495a-8061-40b03756aafa','String','jsonType.label'),('8b6a11c5-816f-495a-8061-40b03756aafa','true','multivalued'),('8b6a11c5-816f-495a-8061-40b03756aafa','foo','user.attribute'),('908fcd5d-c782-4233-aa90-dadd7e4ba5f2','true','access.token.claim'),('908fcd5d-c782-4233-aa90-dadd7e4ba5f2','groups','claim.name'),('908fcd5d-c782-4233-aa90-dadd7e4ba5f2','true','id.token.claim'),('908fcd5d-c782-4233-aa90-dadd7e4ba5f2','true','introspection.token.claim'),('908fcd5d-c782-4233-aa90-dadd7e4ba5f2','String','jsonType.label'),('908fcd5d-c782-4233-aa90-dadd7e4ba5f2','true','multivalued'),('908fcd5d-c782-4233-aa90-dadd7e4ba5f2','foo','user.attribute'),('938de6e2-eb7d-410f-968a-e17b1c46c1ba','Role','attribute.name'),('938de6e2-eb7d-410f-968a-e17b1c46c1ba','Basic','attribute.nameformat'),('938de6e2-eb7d-410f-968a-e17b1c46c1ba','false','single'),('95fb7a7f-6da0-4592-b286-e039254cafc8','true','access.token.claim'),('95fb7a7f-6da0-4592-b286-e039254cafc8','upn','claim.name'),('95fb7a7f-6da0-4592-b286-e039254cafc8','true','id.token.claim'),('95fb7a7f-6da0-4592-b286-e039254cafc8','true','introspection.token.claim'),('95fb7a7f-6da0-4592-b286-e039254cafc8','String','jsonType.label'),('95fb7a7f-6da0-4592-b286-e039254cafc8','username','user.attribute'),('95fb7a7f-6da0-4592-b286-e039254cafc8','true','userinfo.token.claim'),('98f39c3e-181d-4cf3-9135-cddd8c2d58a1','true','access.token.claim'),('98f39c3e-181d-4cf3-9135-cddd8c2d58a1','true','id.token.claim'),('98f39c3e-181d-4cf3-9135-cddd8c2d58a1','true','introspection.token.claim'),('a7f589a9-aad1-4dac-af2c-a22d559b1313','true','access.token.claim'),('a7f589a9-aad1-4dac-af2c-a22d559b1313','locale','claim.name'),('a7f589a9-aad1-4dac-af2c-a22d559b1313','true','id.token.claim'),('a7f589a9-aad1-4dac-af2c-a22d559b1313','true','introspection.token.claim'),('a7f589a9-aad1-4dac-af2c-a22d559b1313','String','jsonType.label'),('a7f589a9-aad1-4dac-af2c-a22d559b1313','locale','user.attribute'),('a7f589a9-aad1-4dac-af2c-a22d559b1313','true','userinfo.token.claim'),('a83d4b0c-3e10-4f84-9cca-23f8e7573874','true','access.token.claim'),('a83d4b0c-3e10-4f84-9cca-23f8e7573874','birthdate','claim.name'),('a83d4b0c-3e10-4f84-9cca-23f8e7573874','true','id.token.claim'),('a83d4b0c-3e10-4f84-9cca-23f8e7573874','true','introspection.token.claim'),('a83d4b0c-3e10-4f84-9cca-23f8e7573874','String','jsonType.label'),('a83d4b0c-3e10-4f84-9cca-23f8e7573874','birthdate','user.attribute'),('a83d4b0c-3e10-4f84-9cca-23f8e7573874','true','userinfo.token.claim'),('b0b5c445-e45b-4a4a-9c27-c5745c064fe0','true','access.token.claim'),('b0b5c445-e45b-4a4a-9c27-c5745c064fe0','auth_time','claim.name'),('b0b5c445-e45b-4a4a-9c27-c5745c064fe0','true','id.token.claim'),('b0b5c445-e45b-4a4a-9c27-c5745c064fe0','true','introspection.token.claim'),('b0b5c445-e45b-4a4a-9c27-c5745c064fe0','long','jsonType.label'),('b0b5c445-e45b-4a4a-9c27-c5745c064fe0','AUTH_TIME','user.session.note'),('b0ffce7c-29ca-4afa-a15a-1ddbb31c91d5','true','access.token.claim'),('b0ffce7c-29ca-4afa-a15a-1ddbb31c91d5','nickname','claim.name'),('b0ffce7c-29ca-4afa-a15a-1ddbb31c91d5','true','id.token.claim'),('b0ffce7c-29ca-4afa-a15a-1ddbb31c91d5','true','introspection.token.claim'),('b0ffce7c-29ca-4afa-a15a-1ddbb31c91d5','String','jsonType.label'),('b0ffce7c-29ca-4afa-a15a-1ddbb31c91d5','nickname','user.attribute'),('b0ffce7c-29ca-4afa-a15a-1ddbb31c91d5','true','userinfo.token.claim'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','true','access.token.claim'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','true','id.token.claim'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','true','introspection.token.claim'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','country','user.attribute.country'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','formatted','user.attribute.formatted'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','locality','user.attribute.locality'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','postal_code','user.attribute.postal_code'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','region','user.attribute.region'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','street','user.attribute.street'),('ba34ec74-30e9-4390-ad0d-7a73771d7ca7','true','userinfo.token.claim'),('bd99ea20-1bc7-4a2f-aa8d-7a1d17aac8e3','true','access.token.claim'),('bd99ea20-1bc7-4a2f-aa8d-7a1d17aac8e3','phone_number','claim.name'),('bd99ea20-1bc7-4a2f-aa8d-7a1d17aac8e3','true','id.token.claim'),('bd99ea20-1bc7-4a2f-aa8d-7a1d17aac8e3','true','introspection.token.claim'),('bd99ea20-1bc7-4a2f-aa8d-7a1d17aac8e3','String','jsonType.label'),('bd99ea20-1bc7-4a2f-aa8d-7a1d17aac8e3','phoneNumber','user.attribute'),('bd99ea20-1bc7-4a2f-aa8d-7a1d17aac8e3','true','userinfo.token.claim'),('dd2715b2-7b52-42fc-b169-64b65d5e8fff','true','access.token.claim'),('dd2715b2-7b52-42fc-b169-64b65d5e8fff','true','introspection.token.claim'),('de3f1a96-027c-4841-8637-1892bc4d3727','true','access.token.claim'),('de3f1a96-027c-4841-8637-1892bc4d3727','website','claim.name'),('de3f1a96-027c-4841-8637-1892bc4d3727','true','id.token.claim'),('de3f1a96-027c-4841-8637-1892bc4d3727','true','introspection.token.claim'),('de3f1a96-027c-4841-8637-1892bc4d3727','String','jsonType.label'),('de3f1a96-027c-4841-8637-1892bc4d3727','website','user.attribute'),('de3f1a96-027c-4841-8637-1892bc4d3727','true','userinfo.token.claim'),('e59894e7-40a8-4e44-a8d7-7dbb60f481e6','true','access.token.claim'),('e59894e7-40a8-4e44-a8d7-7dbb60f481e6','middle_name','claim.name'),('e59894e7-40a8-4e44-a8d7-7dbb60f481e6','true','id.token.claim'),('e59894e7-40a8-4e44-a8d7-7dbb60f481e6','true','introspection.token.claim'),('e59894e7-40a8-4e44-a8d7-7dbb60f481e6','String','jsonType.label'),('e59894e7-40a8-4e44-a8d7-7dbb60f481e6','middleName','user.attribute'),('e59894e7-40a8-4e44-a8d7-7dbb60f481e6','true','userinfo.token.claim'),('f55a4501-9059-467a-b786-f0dc850bfd32','true','access.token.claim'),('f55a4501-9059-467a-b786-f0dc850bfd32','email','claim.name'),('f55a4501-9059-467a-b786-f0dc850bfd32','true','id.token.claim'),('f55a4501-9059-467a-b786-f0dc850bfd32','true','introspection.token.claim'),('f55a4501-9059-467a-b786-f0dc850bfd32','String','jsonType.label'),('f55a4501-9059-467a-b786-f0dc850bfd32','email','user.attribute'),('f55a4501-9059-467a-b786-f0dc850bfd32','true','userinfo.token.claim'),('f5b3c3d9-5f0b-4907-9a72-24c4d4e63ab7','true','access.token.claim'),('f5b3c3d9-5f0b-4907-9a72-24c4d4e63ab7','locale','claim.name'),('f5b3c3d9-5f0b-4907-9a72-24c4d4e63ab7','true','id.token.claim'),('f5b3c3d9-5f0b-4907-9a72-24c4d4e63ab7','true','introspection.token.claim'),('f5b3c3d9-5f0b-4907-9a72-24c4d4e63ab7','String','jsonType.label'),('f5b3c3d9-5f0b-4907-9a72-24c4d4e63ab7','locale','user.attribute'),('f5b3c3d9-5f0b-4907-9a72-24c4d4e63ab7','true','userinfo.token.claim'),('fa9ca85c-f5c1-4bd7-b29c-63f7ab57fd08','true','access.token.claim'),('fa9ca85c-f5c1-4bd7-b29c-63f7ab57fd08','email_verified','claim.name'),('fa9ca85c-f5c1-4bd7-b29c-63f7ab57fd08','true','id.token.claim'),('fa9ca85c-f5c1-4bd7-b29c-63f7ab57fd08','true','introspection.token.claim'),('fa9ca85c-f5c1-4bd7-b29c-63f7ab57fd08','boolean','jsonType.label'),('fa9ca85c-f5c1-4bd7-b29c-63f7ab57fd08','emailVerified','user.attribute'),('fa9ca85c-f5c1-4bd7-b29c-63f7ab57fd08','true','userinfo.token.claim'),('fe3ef515-05d5-43d6-9ba3-19250b224a43','true','access.token.claim'),('fe3ef515-05d5-43d6-9ba3-19250b224a43','updated_at','claim.name'),('fe3ef515-05d5-43d6-9ba3-19250b224a43','true','id.token.claim'),('fe3ef515-05d5-43d6-9ba3-19250b224a43','true','introspection.token.claim'),('fe3ef515-05d5-43d6-9ba3-19250b224a43','long','jsonType.label'),('fe3ef515-05d5-43d6-9ba3-19250b224a43','updatedAt','user.attribute'),('fe3ef515-05d5-43d6-9ba3-19250b224a43','true','userinfo.token.claim');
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
INSERT INTO `REALM` VALUES ('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',60,300,60,NULL,NULL,NULL,1,0,0,NULL,'master',0,NULL,0,0,0,0,'EXTERNAL',1800,36000,0,0,'147e9217-2170-4cc7-85e3-712cc9cb3e3e',1800,0,NULL,0,0,0,0,0,1,30,6,'HmacSHA1','totp','e7afc87a-b662-4e1d-a6ec-a9fee4dae1d3','ab186e70-59c4-4328-a40c-33868d33a843','abb3b13f-fc45-4515-a4dd-c5b7f69870e4','f75dd316-be95-4e04-bfae-a907690c7ec4','ac0efe51-1cd7-4c73-a286-705656e8f276',2592000,0,900,1,0,'2522f35e-e52c-4284-b4f3-cf66af8e61c8',0,0,0,0,'15a32a72-54c8-49e3-a9c9-0ad9325a236a');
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
INSERT INTO `REALM_ATTRIBUTE` VALUES ('_browser_header.contentSecurityPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),('_browser_header.contentSecurityPolicyReportOnly','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',''),('_browser_header.referrerPolicy','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','no-referrer'),('_browser_header.strictTransportSecurity','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','max-age=31536000; includeSubDomains'),('_browser_header.xContentTypeOptions','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','nosniff'),('_browser_header.xFrameOptions','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','SAMEORIGIN'),('_browser_header.xRobotsTag','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','none'),('_browser_header.xXSSProtection','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','1; mode=block'),('bruteForceProtected','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','false'),('defaultSignatureAlgorithm','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','RS256'),('displayName','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','Keycloak'),('displayNameHtml','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),('failureFactor','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','30'),('firstBrokerLoginFlowId','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','f29d8403-18f6-4550-ab88-6347a6cdd3b1'),('maxDeltaTimeSeconds','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','43200'),('maxFailureWaitSeconds','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','900'),('maxTemporaryLockouts','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','0'),('minimumQuickLoginWaitSeconds','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','60'),('offlineSessionMaxLifespan','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','5184000'),('offlineSessionMaxLifespanEnabled','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','false'),('permanentLockout','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','false'),('quickLoginCheckMilliSeconds','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','1000'),('realmReusableOtpCode','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','false'),('waitIncrementSeconds','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','60');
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
INSERT INTO `REALM_EVENTS_LISTENERS` VALUES ('068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3','jboss-logging');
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
INSERT INTO `REALM_REQUIRED_CREDENTIAL` VALUES ('password','password',1,1,'068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3');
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
INSERT INTO `REDIRECT_URIS` VALUES ('2c6c32ad-d288-4d65-a7ef-000ee50356f7','/admin/master/console/*'),('59614e16-d697-41e4-9a3d-245467c7b763','/realms/master/account/*'),('74dbdfc3-5945-4ece-924b-58a74313dd6e','/realms/master/account/*');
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
INSERT INTO `REQUIRED_ACTION_PROVIDER` VALUES ('0f88471e-1046-413c-bd37-1ed2f5f6dba4','delete_account','Delete Account','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',0,0,'delete_account',60),('154ecd77-0e4d-4a88-bf0b-04988b616b78','delete_credential','Delete Credential','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',1,0,'delete_credential',100),('1a799da0-bbdc-4976-8539-08608fd65931','TERMS_AND_CONDITIONS','Terms and Conditions','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',0,0,'TERMS_AND_CONDITIONS',20),('56c0b732-8245-4230-93a6-cbcdbe9f6ef1','UPDATE_PROFILE','Update Profile','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',1,0,'UPDATE_PROFILE',40),('5fa8dc09-ac34-4441-8d2f-8dd106073616','VERIFY_EMAIL','Verify Email','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',1,0,'VERIFY_EMAIL',50),('87e9223f-52c5-440f-9f30-6b12426d889f','VERIFY_PROFILE','Verify Profile','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',1,0,'VERIFY_PROFILE',90),('a77eaec0-982a-4198-bd81-c9989d3b9e27','webauthn-register-passwordless','Webauthn Register Passwordless','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',1,0,'webauthn-register-passwordless',80),('af8b1c7c-39ae-4dc0-bdff-bfd0bc99ee7a','update_user_locale','Update User Locale','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',1,0,'update_user_locale',1000),('c9670dcb-71f4-404f-a37e-d59c96c8cf29','webauthn-register','Webauthn Register','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',1,0,'webauthn-register',70),('e1377782-03fe-41d5-ae3e-68734b6af7b3','UPDATE_PASSWORD','Update Password','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',1,0,'UPDATE_PASSWORD',30),('e5717d33-4f35-4bf3-af6e-58b672226b1f','CONFIGURE_TOTP','Configure OTP','068e6e20-e467-46a5-8ca8-bb6fc4b5d4c3',1,0,'CONFIGURE_TOTP',10);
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
INSERT INTO `SCOPE_MAPPING` VALUES ('74dbdfc3-5945-4ece-924b-58a74313dd6e','4118dbb4-8581-4991-bc43-b1254eb08f38'),('74dbdfc3-5945-4ece-924b-58a74313dd6e','82fa347a-c337-4d23-9d3a-7b7e9189e10b');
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
INSERT INTO `WEB_ORIGINS` VALUES ('2c6c32ad-d288-4d65-a7ef-000ee50356f7','+');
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

-- Dump completed on 2026-11-19 16:40:32
